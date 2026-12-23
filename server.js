require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');

const Company = require('./models/Company');
const Trip = require('./models/Trip');

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/routelog';
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || 'http://localhost:5173';
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || 'info@codecups.in').trim().toLowerCase();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '999888777');
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_DAYS = Number(process.env.TOKEN_TTL_DAYS) || 365;
const TOKEN_TTL_MS = TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000;
const AUTH_COOKIE_NAME = 'routelog_token';

const UPLOADS_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

app.use(
  cors({
    origin: CLIENT_ORIGIN === '*' ? true : [CLIENT_ORIGIN, 'http://127.0.0.1:5173'],
    credentials: true
  })
);
app.use(express.json());

function signAuthToken(email) {
  const exp = Date.now() + TOKEN_TTL_MS;
  const payload = Buffer.from(JSON.stringify({ email, exp })).toString('base64url');
  const signature = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payload)
    .digest('base64url');
  return { token: `${payload}.${signature}`, expiresAt: new Date(exp).toISOString() };
}

function verifyAuthToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, signature] = parts;
  const expected = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payload)
    .digest('base64url');

  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || !data.email || !data.exp || Date.now() > data.exp) {
      return null;
    }
    return data;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    out[key] = val;
  }
  return out;
}

function extractToken(req) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  if (cookies[AUTH_COOKIE_NAME]) {
    return cookies[AUTH_COOKIE_NAME];
  }
  return null;
}

function requireAuth(req, res, next) {
  const token = extractToken(req);
  const session = verifyAuthToken(token);
  if (!session) {
    return res.status(401).json({ error: 'Authentication required. Please log in.' });
  }
  req.user = session;
  next();
}

function safeEqualText(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a)).digest();
  const hashB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

app.use('/uploads', requireAuth, express.static(UPLOADS_DIR));

const ALLOWED_IMAGE_MIME = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/gif'
]);

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase() || '.jpg';
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024 }, // 10 MB
  fileFilter: (_req, file, cb) => {
    if (!ALLOWED_IMAGE_MIME.has(file.mimetype)) {
      return cb(new Error('Only image files (PNG, JPG, JPEG, WEBP, GIF) are allowed for route upload.'));
    }
    cb(null, true);
  }
});

function getTodayDateString() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function buildEventDate(tripDate, hour12, minute, period) {
  const [y, m, d] = tripDate.split('-').map(Number);
  let h24 = hour12 % 12;
  if (period === 'PM') h24 += 12;
  return new Date(y, m - 1, d, h24, minute, 0, 0);
}

function formatTimeDisplay(hour12, minute, period) {
  return `${String(hour12).padStart(2, '0')}:${String(minute).padStart(2, '0')} ${period}`;
}

function removeUploadedFile(routeImage) {
  if (!routeImage || !routeImage.storedName) return;
  const fullPath = path.join(UPLOADS_DIR, path.basename(routeImage.storedName));
  if (fs.existsSync(fullPath)) {
    try {
      fs.unlinkSync(fullPath);
    } catch {
      // Ignore file removal error
    }
  }
}

function parseTripTime(body) {
  const hour = Number(body.hour);
  const minute = Number(body.minute);
  const period = String(body.period || '').trim().toUpperCase();

  if (!Number.isInteger(hour) || hour < 1 || hour > 12) {
    return { error: 'Hour must be between 1 and 12.' };
  }
  if (!Number.isInteger(minute) || minute < 0 || minute > 59) {
    return { error: 'Minute must be between 0 and 59.' };
  }
  if (period !== 'AM' && period !== 'PM') {
    return { error: 'Please select AM or PM.' };
  }

  return {
    hour,
    minute,
    period,
    display: formatTimeDisplay(hour, minute, period)
  };
}

function parseGuardValue(value) {
  if (typeof value === 'boolean') return value;
  const normalized = String(value ?? '').trim().toLowerCase();
  if (normalized === 'yes' || normalized === 'true' || normalized === '1') return true;
  if (normalized === 'no' || normalized === 'false' || normalized === '0') return false;
  return null;
}

function buildTripFilter(query) {
  const filter = {};
  const { from, to, company, tripType, guard } = query;

  if (from || to) {
    filter.eventAt = {};
    if (from) {
      const fromDate = new Date(from);
      if (!Number.isNaN(fromDate.getTime())) filter.eventAt.$gte = fromDate;
    }
    if (to) {
      const toDate = new Date(to);
      if (!Number.isNaN(toDate.getTime())) filter.eventAt.$lte = toDate;
    }
    if (Object.keys(filter.eventAt).length === 0) delete filter.eventAt;
  }

  if (company && company !== 'ALL') {
    filter.company = new RegExp(`^${String(company).trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i');
  }
  if (tripType === 'Pickup' || tripType === 'Drop') {
    filter.tripType = tripType;
  }
  if (guard === 'yes') filter.guard = true;
  if (guard === 'no') filter.guard = false;

  return filter;
}

function escapeCsvCell(value) {
  const str = String(value ?? '');
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

async function seedDefaultCompanies() {
  const count = await Company.countDocuments();
  if (count === 0) {
    await Company.insertMany([
      { name: 'WTI Encehng Anuj' },
      { name: 'WTI Zomato' },
      { name: 'Avon' },
      { name: 'WTI IBM' },
      { name: 'SCS Neeraj' },
      { name: 'Avon' }
    ]);
  }
}

async function ensureCompanyExists(companyName) {
  const clean = String(companyName || '').trim();
  if (!clean) return;
  const exists = await Company.findOne({
    name: new RegExp(`^${clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i')
  });
  if (!exists) {
    await Company.create({ name: clean });
  }
}

// Health check (public)
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    today: getTodayDateString(),
    dbState: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
  });
});

// Login (issues 1-year token + HttpOnly cookie)
app.post('/api/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const emailOk = safeEqualText(email, ADMIN_EMAIL);
  const passwordOk = safeEqualText(password, ADMIN_PASSWORD);
  if (!emailOk || !passwordOk) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const { token, expiresAt } = signAuthToken(email);
  res.cookie(AUTH_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: TOKEN_TTL_MS,
    path: '/'
  });

  res.json({ token, email, expiresAt });
});

// Check current session
app.get('/api/auth/me', (req, res) => {
  const token = extractToken(req);
  const session = verifyAuthToken(token);
  if (!session) {
    return res.status(401).json({ authenticated: false });
  }
  res.json({
    authenticated: true,
    email: session.email,
    expiresAt: new Date(session.exp).toISOString()
  });
});

// Logout
app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie(AUTH_COOKIE_NAME, { path: '/' });
  res.json({ ok: true });
});

// Protect all remaining API endpoints
app.use('/api', requireAuth);

// Get companies
app.get('/api/companies', async (_req, res) => {
  try {
    const docs = await Company.find().sort({ name: 1 }).lean();
    res.json({ companies: docs.map((c) => c.name) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Add company
app.post('/api/companies', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Company name is required.' });
    if (name.length > 80) return res.status(400).json({ error: 'Company name must be 80 characters or fewer.' });

    const existing = await Company.findOne({
      name: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i')
    });
    if (!existing) {
      await Company.create({ name });
    }
    const docs = await Company.find().sort({ name: 1 }).lean();
    res.status(existing ? 200 : 201).json({
      company: existing ? existing.name : name,
      companies: docs.map((c) => c.name)
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// List trips
app.get('/api/trips', async (req, res) => {
  try {
    const filter = buildTripFilter(req.query);
    const trips = await Trip.find(filter).sort({ eventAt: -1, createdAt: -1 }).lean();
    res.json({ trips, today: getTodayDateString() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Create trip (always uses current day as tripDate)
app.post('/api/trips', upload.single('routeImage'), async (req, res) => {
  try {
    const parsedTime = parseTripTime(req.body);
    if (parsedTime.error) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: parsedTime.error });
    }

    const tripType = String(req.body.tripType || '').trim();
    if (tripType !== 'Pickup' && tripType !== 'Drop') {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Trip type must be either Pickup or Drop.' });
    }

    const company = String(req.body.company || '').trim();
    if (!company) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Please select or enter a company name.' });
    }

    const guard = parseGuardValue(req.body.guard);
    if (guard === null) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Please select Guard: Yes or No.' });
    }

    const note = String(req.body.note || '').trim();
    if (note.length > 1000) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Note must be 1000 characters or fewer.' });
    }

    // Current day automatically selected (never entered by user)
    const tripDate = getTodayDateString();
    const eventAt = buildEventDate(tripDate, parsedTime.hour, parsedTime.minute, parsedTime.period);

    const routeImage = req.file
      ? {
        originalName: req.file.originalname,
        storedName: req.file.filename,
        mimeType: req.file.mimetype,
        size: req.file.size,
        url: `/uploads/${req.file.filename}`
      }
      : null;

    await ensureCompanyExists(company);

    const trip = await Trip.create({
      tripDate,
      time: parsedTime,
      eventAt,
      tripType,
      company,
      guard,
      routeImage,
      note
    });

    const companies = (await Company.find().sort({ name: 1 }).lean()).map((c) => c.name);
    res.status(201).json({ trip, companies });
  } catch (err) {
    if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
    res.status(500).json({ error: err.message });
  }
});

// Update trip (keeps its original tripDate)
app.put('/api/trips/:id', upload.single('routeImage'), async (req, res) => {
  try {
    const trip = await Trip.findById(req.params.id);
    if (!trip) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(404).json({ error: 'Trip not found.' });
    }

    const parsedTime = parseTripTime(req.body);
    if (parsedTime.error) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: parsedTime.error });
    }

    const tripType = String(req.body.tripType || '').trim();
    if (tripType !== 'Pickup' && tripType !== 'Drop') {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Trip type must be either Pickup or Drop.' });
    }

    const company = String(req.body.company || '').trim();
    if (!company) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Company name is required.' });
    }

    const guard = parseGuardValue(req.body.guard);
    if (guard === null) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Please select Guard: Yes or No.' });
    }

    const note = String(req.body.note || '').trim();
    if (note.length > 1000) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Note must be 1000 characters or fewer.' });
    }

    if (req.body.removeRoute === 'true' && trip.routeImage) {
      removeUploadedFile(trip.routeImage);
      trip.routeImage = null;
    }

    if (req.file) {
      if (trip.routeImage) removeUploadedFile(trip.routeImage);
      trip.routeImage = {
        originalName: req.file.originalname,
        storedName: req.file.filename,
        mimeType: req.file.mimetype,
        size: req.file.size,
        url: `/uploads/${req.file.filename}`
      };
    }

    trip.time = parsedTime;
    trip.eventAt = buildEventDate(trip.tripDate, parsedTime.hour, parsedTime.minute, parsedTime.period);
    trip.tripType = tripType;
    trip.company = company;
    trip.guard = guard;
    trip.note = note;

    await ensureCompanyExists(company);
    await trip.save();

    const companies = (await Company.find().sort({ name: 1 }).lean()).map((c) => c.name);
    res.json({ trip, companies });
  } catch (err) {
    if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
    res.status(500).json({ error: err.message });
  }
});

// Delete trip
app.delete('/api/trips/:id', async (req, res) => {
  try {
    const trip = await Trip.findByIdAndDelete(req.params.id);
    if (!trip) return res.status(404).json({ error: 'Trip not found.' });
    if (trip.routeImage) removeUploadedFile(trip.routeImage);
    res.json({ deletedId: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Company-wise report
app.get('/api/report', async (req, res) => {
  try {
    const filter = buildTripFilter(req.query);
    const trips = await Trip.find(filter).sort({ eventAt: -1, createdAt: -1 }).lean();

    const map = new Map();
    let pickupCount = 0;
    let dropCount = 0;
    let guardYesCount = 0;
    let routesUploaded = 0;

    for (const trip of trips) {
      if (trip.tripType === 'Pickup') pickupCount += 1;
      else dropCount += 1;
      if (trip.guard) guardYesCount += 1;
      if (trip.routeImage) routesUploaded += 1;

      const key = trip.company.trim();
      if (!map.has(key)) {
        map.set(key, {
          company: key,
          totalEntries: 0,
          pickups: 0,
          drops: 0,
          guardYes: 0,
          guardNo: 0,
          routesUploaded: 0,
          lastEventAt: trip.eventAt
        });
      }

      const row = map.get(key);
      row.totalEntries += 1;
      if (trip.tripType === 'Pickup') row.pickups += 1;
      else row.drops += 1;
      if (trip.guard) row.guardYes += 1;
      else row.guardNo += 1;
      if (trip.routeImage) row.routesUploaded += 1;
      if (new Date(trip.eventAt) > new Date(row.lastEventAt)) {
        row.lastEventAt = trip.eventAt;
      }
    }

    const total = trips.length;
    const companyBreakdown = Array.from(map.values())
      .map((row) => ({
        ...row,
        workSharePercent: total > 0 ? Number(((row.totalEntries / total) * 100).toFixed(1)) : 0
      }))
      .sort((a, b) => b.totalEntries - a.totalEntries || a.company.localeCompare(b.company));

    res.json({
      summary: {
        totalEntries: total,
        pickupCount,
        dropCount,
        guardYesCount,
        guardNoCount: total - guardYesCount,
        activeCompanies: companyBreakdown.length,
        routesUploaded
      },
      companyBreakdown,
      trips
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Export CSV
app.get('/api/report/csv', async (req, res) => {
  try {
    const filter = buildTripFilter(req.query);
    const trips = await Trip.find(filter).sort({ eventAt: -1, createdAt: -1 }).lean();

    const header = ['Date', 'Time', 'Type', 'Company', 'Guard', 'Route Image', 'Note'];
    const lines = [header.map(escapeCsvCell).join(',')];

    for (const t of trips) {
      lines.push(
        [
          t.tripDate,
          t.time?.display || '',
          t.tripType,
          t.company,
          t.guard ? 'Yes' : 'No',
          t.routeImage ? t.routeImage.originalName : '',
          t.note || ''
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    }

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="company-work-report.csv"');
    res.send(lines.join('\r\n'));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Global error handler (handles multer errors cleanly)
app.use((err, _req, res, _next) => {
  if (err instanceof multer.MulterError) {
    return res.status(400).json({ error: err.message });
  }
  if (err) {
    return res.status(400).json({ error: err.message || 'Bad request.' });
  }
  res.status(500).json({ error: 'Internal server error.' });
});

async function start() {
  try {
    await mongoose.connect(MONGODB_URI);
    console.log('Connected to MongoDB');
    await seedDefaultCompanies();
    app.listen(PORT, () => {
      console.log(`RouteLog backend running at http://localhost:${PORT}`);
    });
  } catch (err) {
    console.error('Failed to connect to MongoDB:', err.message);
    process.exit(1);
  }
}

start();
