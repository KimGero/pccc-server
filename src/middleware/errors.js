const notFound = (req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` });
};

const errorHandler = (err, req, res, _next) => {
  console.error(`[${new Date().toISOString()}] ERROR:`, err.message, err.stack);

  // Postgres-specific error codes
  if (err.code === '23503') {
    return res.status(409).json({ error: 'Referenced resource does not exist' });
  }
  if (err.code === '23505') {
    return res.status(409).json({ error: 'Duplicate entry: a record with these details already exists' });
  }
  if (err.code === '22P02') {
    return res.status(400).json({ error: 'Invalid UUID format' });
  }

  const status = err.status || err.statusCode || 500;
  res.status(status).json({
    error: status === 500 ? 'Internal server error' : err.message,
  });
};

module.exports = { notFound, errorHandler };
