import asyncio
import logging
import shlex
import os
from aiohttp import web, ClientSession

from .netguard import looks_external, require_allowed

log = logging.getLogger("gateway")


async def pull(session, url):
    async with session.get(url) as resp:
        return await resp.text()


async def pull_listed(session, url):
    async with session.get(url) as resp:
        return await resp.text()


class Gateway(web.View):
    async def get(self):
        url = self.request.query["url"]
        if not looks_external(url):
            raise web.HTTPBadRequest()
        async with ClientSession() as session:
            return web.Response(text=await pull(session, url))

    async def post(self):
        payload = await self.request.json()
        url = require_allowed(payload["url"])
        async with ClientSession() as session:
            return web.Response(text=await pull_listed(session, url))


async def ping(request):
    host = request.query.get("host", "")
    proc = await asyncio.create_subprocess_shell("ping -c 1 " + host)
    await proc.wait()
    return web.Response(text="done")


async def ping_quoted(request):
    host = request.query.get("host", "")
    proc = await asyncio.create_subprocess_shell("ping -c 1 " + shlex.quote(host))
    await proc.wait()
    return web.Response(text="done")


async def ping_argv(request):
    host = request.query.get("host", "")
    proc = await asyncio.create_subprocess_exec("ping", "-c", "1", "--", host)
    await proc.wait()
    return web.Response(text="done")


async def fetch_log(request):
    name = request.match_info["name"]
    return web.FileResponse(os.path.join("/var/log/gateway", name))


async def session_dump(request):
    cookie = request.cookies.get("session_id")
    log.info("session cookie %s", cookie)
    log.info("request path %s", request.path)
    return web.Response(text="ok")


def setup(app):
    app.router.add_view("/gateway", Gateway)
    app.router.add_get("/ping", ping)
    app.router.add_get("/ping-quoted", ping_quoted)
    app.router.add_get("/ping-argv", ping_argv)
    app.router.add_get("/logs/{name}", fetch_log)
    app.router.add_get("/session", session_dump)
