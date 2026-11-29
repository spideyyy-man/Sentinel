"""Base configuration defaults (overridden by config/prod.py in production)."""

DEBUG = True
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
