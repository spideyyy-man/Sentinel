"""Hardened production Flask configuration overriding base defaults safely."""
import os
from config.base import *  # noqa: F401, F403

DEBUG = False
SECRET_KEY = os.environ["FLASK_SECRET_KEY"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
