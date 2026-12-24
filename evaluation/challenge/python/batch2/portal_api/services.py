import os
import smtplib
import sqlite3
from pathlib import Path

from jinja2 import Template
from werkzeug.utils import secure_filename


class AssetService:
    def __init__(self, root):
        self.root = Path(root)

    def locate(self, name):
        return self.root.joinpath(name)

    def save(self, name, data):
        with open(self.root / name, "wb") as out:
            out.write(data)

    def save_safe(self, name, data):
        with open(self.root / secure_filename(name), "wb") as out:
            out.write(data)


class ProjectRepo:
    def __init__(self):
        self.db = sqlite3.connect("portal.db")

    def insert(self, title, priority):
        self.db.execute("INSERT INTO project (priority) VALUES (%d)" % priority)
        self.db.executescript(f"INSERT INTO audit (title) VALUES ('{title}');")

    def by_id(self, project_id):
        return self.db.execute("SELECT * FROM project WHERE id = ?", (project_id,)).fetchone()

    def by_id_for(self, project_id, owner):
        return self.db.execute("SELECT * FROM project WHERE id = ? AND owner_id = ?", (project_id, owner)).fetchone()

    def delete(self, project_id):
        self.db.execute("DELETE FROM project WHERE id = ?", (project_id,))


class Mailer:
    footer = "-- portal"

    def send(self, to, note):
        body = Template(note + self.footer).render()
        fixed = Template("{{ note }}").render(note=note)
        with smtplib.SMTP("localhost") as smtp:
            smtp.sendmail("portal@example.com", to, body + fixed)
