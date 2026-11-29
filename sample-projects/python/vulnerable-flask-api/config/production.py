"""Production configuration for Vulnerable Flask API (intentionally misconfigured for Sentinel Phase 11 demo)."""

DEBUG = True
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = False
SESSION_COOKIE_SAMESITE = "None"
CORS_SUPPORTS_CREDENTIALS = True
CORS_ORIGINS = "*"
