import logging
import pickle
import subprocess
import tarfile
import zipfile
import os
import requests
import yaml
from celery import Celery, shared_task

app = Celery("jobs", broker="redis://localhost:6379/0")
app.conf.accept_content = ["pickle", "json"]
app.conf.result_accept_content = ["json"]

logger = logging.getLogger(__name__)


@shared_task
def import_archive(archive_path, dest):
    with tarfile.open(archive_path) as bundle:
        bundle.extractall(dest)


@shared_task
def import_archive_filtered(archive_path, dest):
    with tarfile.open(archive_path) as bundle:
        bundle.extractall(dest, filter="data")


@shared_task
def unpack_members(archive_path, dest):
    with zipfile.ZipFile(archive_path) as bundle:
        for member in bundle.namelist():
            with open(os.path.join(dest, member), "wb") as out:
                out.write(bundle.read(member))


@shared_task
def mirror(url):
    body = requests.get(url, timeout=10).content
    state = pickle.loads(body)
    return state


@shared_task
def load_manifest(text):
    return yaml.safe_load(text)


@shared_task(bind=True)
def convert(self, filename):
    subprocess.run(f"convert {filename} out.png", shell=True)
    subprocess.run(["convert", "--", filename, "out.png"])


@shared_task
def sync_account(account_id, access_token):
    logger.info("sync %s with token %s", account_id, access_token)
    logger.info("sync %s finished", account_id)
