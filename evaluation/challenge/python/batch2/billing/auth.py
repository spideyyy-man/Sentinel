import functools
import hashlib
import hmac
import logging
import os

from flask import request, abort

log = logging.getLogger("billing.auth")


def requires_token(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        supplied = request.headers.get("Authorization", "")
        if not hmac.compare_digest(supplied, os.environ["API_TOKEN"]):
            log.warning("rejected token %s", supplied)
            abort(401)
        log.info("accepted caller from %s", request.remote_addr)
        return view(*args, **kwargs)

    return wrapper


def maybe_log_request(req):
    log.debug("incoming %s", req.cookies)
    log.debug("incoming %s %s", req.method, req.path)


def fingerprint(api_key):
    digest = hashlib.sha256(api_key.encode()).hexdigest()
    log.info("key fingerprint %s", digest[:8])
    log.info("key %s", api_key.strip())
