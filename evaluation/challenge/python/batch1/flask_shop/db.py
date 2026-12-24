import sqlite3
from flask import g


def conn():
    if "db" not in g:
        g.db = sqlite3.connect("shop.sqlite3")
    return g.db


def run(statement, params=()):
    cur = conn().cursor()
    cur.execute(statement, params)
    return cur.fetchall()
