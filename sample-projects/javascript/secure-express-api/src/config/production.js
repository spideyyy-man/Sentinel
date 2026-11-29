// Hardened Express production security configuration (negative control)
const ALLOWED_ORIGINS = ['https://portal.example.com'];

const productionSecurityConfig = {
  environment: 'production',
  trustProxyHops: 1,
  cors: {
    origin: ALLOWED_ORIGINS,
    credentials: true,
  },
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
  },
};

module.exports = {
  ALLOWED_ORIGINS,
  productionSecurityConfig,
};
