const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const ordersRouter = require('./routes/ordersRoute');
const { productionSecurityConfig } = require('./config/production');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', productionSecurityConfig.trustProxyHops);
app.use(helmet());
app.use(cors(productionSecurityConfig.cors));
app.use(express.json({ limit: '100kb' }));

app.use('/api', ordersRouter);

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

module.exports = app;
