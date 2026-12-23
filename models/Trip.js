const mongoose = require('mongoose');

const routeImageSchema = new mongoose.Schema(
  {
    originalName: { type: String, required: true },
    storedName: { type: String, required: true },
    mimeType: { type: String, required: true },
    size: { type: Number, required: true },
    url: { type: String, required: true }
  },
  { _id: false }
);

const tripSchema = new mongoose.Schema(
  {
    tripDate: {
      type: String,
      required: true,
      index: true // YYYY-MM-DD (auto-assigned as current day on create)
    },
    time: {
      hour: { type: Number, required: true, min: 1, max: 12 },
      minute: { type: Number, required: true, min: 0, max: 59 },
      period: { type: String, required: true, enum: ['AM', 'PM'] },
      display: { type: String, required: true }
    },
    eventAt: {
      type: Date,
      required: true,
      index: true
    },
    tripType: {
      type: String,
      required: true,
      enum: ['Pickup', 'Drop']
    },
    company: {
      type: String,
      required: true,
      trim: true,
      maxlength: 80,
      index: true
    },
    guard: {
      type: Boolean,
      required: true,
      default: false
    },
    routeImage: {
      type: routeImageSchema,
      default: null
    },
    note: {
      type: String,
      trim: true,
      maxlength: 1000,
      default: ''
    }
  },
  { timestamps: true }
);

module.exports = mongoose.model('Trip', tripSchema);
