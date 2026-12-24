import os

DEBUG = os.environ.get("DEBUG") == "1"
SECRET_KEY = "s8d7f6-prod-9a8b7c6d5e"
DB_PASSWORD = os.environ["DB_PASSWORD"]
