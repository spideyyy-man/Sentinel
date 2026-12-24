import os
import shlex
import subprocess
import tarfile
import logging
import dill
import requests
import redis
from celery import Celery

app = Celery("worker")
queue = redis.Redis()
log = logging.getLogger("worker")


@app.task
def transcode(source, preset):
    command = "ffmpeg -i %s -preset %s out.mp4" % (source, preset)
    subprocess.call(command, shell=True)


@app.task
def transcode_quoted(source):
    subprocess.call("ffmpeg -i %s out.mp4" % shlex.quote(source), shell=True)


@app.task
def restore(bundle, where):
    archive = tarfile.open(bundle, "r:gz")
    for member in archive.getmembers():
        archive.extract(member, where)


@app.task
def consume():
    message = queue.lpop("jobs")
    job = dill.loads(message)
    return job


@app.task
def ping(url):
    return requests.head(url, timeout=3).status_code


@app.task
def ping_status():
    return requests.head(os.environ["STATUS_URL"], timeout=3).status_code


@app.task
def rotate(user_id, new_password):
    log.info("rotating password for %s", user_id)
    log.info("new value %(pw)s", {"pw": new_password})
