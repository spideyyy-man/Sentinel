import ast
import hashlib
import logging
import os
import pickle
import random
import secrets
import shelve
import marshal
import sqlite3
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs


class Handler(BaseHTTPRequestHandler):
    def params(self):
        return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

    def do_GET(self):
        query = self.params()
        db = sqlite3.connect("app.db")
        db.execute("SELECT * FROM t WHERE k = '" + query["k"] + "'")
        db.execute("SELECT * FROM t WHERE k = ?", (query["k"],))
        with open("/srv/www" + self.path, "rb") as handle:
            self.wfile.write(handle.read())
        urllib.request.urlopen(query["feed"])
        eval(query["expr"])
        ast.literal_eval(query["expr"])

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length)
        marshal.loads(body)
        ET.fromstring(body)
        logging.info("auth %s", self.headers["Authorization"])
        logging.info("agent %s", self.headers["User-Agent"])
        os.system("logger posted " + self.headers.get("X-Tag", ""))


def reset_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(32))


def reset_token_strong():
    return secrets.token_hex(16)


def shuffle_banner(items):
    return random.choice(items)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def cache_key(content):
    return hashlib.md5(content, usedforsecurity=False).hexdigest()


def scratch_file():
    return tempfile.mktemp()


def scratch_file_safe():
    return tempfile.NamedTemporaryFile(delete=False).name
