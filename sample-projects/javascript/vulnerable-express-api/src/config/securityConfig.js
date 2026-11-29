// Production Express security configuration (intentionally misconfigured for Sentinel Phase 11 demo)
const cors = require('cors');

const corsOptions = {
  origin: '*',
  credentials: true,
};

const sessionCookieConfig = {
  httpOnly: false,
  secure: false,
  sameSite: 'none',
};

function applySecurityConfig(app) {
  app.set('trust proxy', true);
  app.use(cors(corsOptions));
}

module.exports = {
  corsOptions,
  sessionCookieConfig,
  applySecurityConfig,
};
