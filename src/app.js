'use strict';
const express = require('express');
const cors    = require('cors');
const helmet  = require('helmet');
const morgan  = require('morgan');

const authRoutes    = require('./routes/auth');
const orgRoutes     = require('./routes/organizations');
const userRoutes    = require('./routes/users');
const projectRoutes = require('./routes/projects');
const phaseRoutes   = require('./routes/phases');
const wpRoutes      = require('./routes/workpackages');
const taskRoutes    = require('./routes/tasks');
const riskRoutes    = require('./routes/risks');
const licenseRoutes = require('./routes/licenses');

const { notFound, errorHandler } = require('./middleware/errors');

const app = express();

// ── Security ──────────────────────────────────────────────────
app.use(helmet());
app.use(cors({
  origin: process.env.CLIENT_URL || 'http://localhost:5173',
  credentials: true,
}));

// ── Body parsing ───────────────────────────────────────────────
app.use(express.json({ limit: '2mb' }));

// ── Logging ────────────────────────────────────────────────────
if (process.env.NODE_ENV !== 'test') {
  app.use(morgan('combined'));
}

// ── Health check ───────────────────────────────────────────────
app.get('/health', (_req, res) => res.json({ ok: true, ts: new Date() }));

// ── API Routes ─────────────────────────────────────────────────
app.use('/api/auth',         authRoutes);
app.use('/api/organizations',orgRoutes);
app.use('/api/users',        userRoutes);
app.use('/api/projects',     projectRoutes);
app.use('/api/phases',       phaseRoutes);
app.use('/api/work-packages',wpRoutes);
app.use('/api/tasks',        taskRoutes);
app.use('/api/risks',        riskRoutes);
app.use('/api/admin/licenses', licenseRoutes);  // super_admin only

// ── Error handling ─────────────────────────────────────────────
app.use(notFound);
app.use(errorHandler);

module.exports = app;
