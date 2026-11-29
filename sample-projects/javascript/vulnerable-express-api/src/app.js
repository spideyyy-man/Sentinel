const express = require('express');
const ordersRouter = require('./routes/ordersRoute');
const { applySecurityConfig } = require('./config/securityConfig');

const app = express();
applySecurityConfig(app);
app.use(express.json());

app.use('/api', ordersRouter);

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

module.exports = app;
