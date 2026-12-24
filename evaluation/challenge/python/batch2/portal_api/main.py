import logging
import os
import subprocess
from typing import Annotated, Optional

import httpx
from fastapi import FastAPI, APIRouter, Depends, Form, HTTPException, Header, UploadFile, File, Request
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import text

from .security import get_identity
from .services import Mailer, AssetService, ProjectRepo

app = FastAPI()
router = APIRouter(dependencies=[Depends(get_identity)])
log = logging.getLogger("portal")
assets = AssetService("/srv/assets")

CurrentUser = Annotated[dict, Depends(get_identity)]


class Login(BaseModel):
    email: str
    password: str


class Project(BaseModel):
    title: str
    homepage: str
    priority: int = 1


@app.post("/login")
async def login(body: Login):
    log.info("login %s", body.email)
    log.info("login body %s", body.model_dump())


@router.post("/assets")
async def upload(file: UploadFile = File(...)):
    assets.save(file.filename, await file.read())
    assets.save_safe(file.filename, b"")


@router.get("/assets/{name}")
async def fetch(name: str):
    return FileResponse(assets.locate(name))


@router.post("/projects")
async def create(project: Project, repo: Annotated[ProjectRepo, Depends()]):
    repo.insert(project.title, project.priority)
    async with httpx.AsyncClient(timeout=3) as http:
        await http.get(project.homepage)


@router.get("/projects/{project_id}")
async def read(project_id: int, identity: CurrentUser, repo: ProjectRepo = Depends()):
    return repo.by_id(project_id)


@router.get("/my-projects/{project_id}")
async def read_own(project_id: int, identity: CurrentUser, repo: ProjectRepo = Depends()):
    return repo.by_id_for(project_id, identity["id"])


@router.get("/banner", response_class=HTMLResponse)
async def banner(msg: str = ""):
    return HTMLResponse(content=f"<div class='b'>{msg}</div>")


@router.get("/lookup")
async def lookup(x_target: Optional[str] = Header(None)):
    async with httpx.AsyncClient() as http:
        reply = await http.request("GET", x_target)
    return reply.status_code


@router.get("/dns")
async def dns(request: Request):
    host = request.query_params.get("host")
    out = subprocess.check_output(f"dig {host}", shell=True)
    safe = subprocess.check_output(["dig", "--", host])
    return out + safe


@router.post("/notify")
async def notify(to: str = Form(...), note: str = Form(...)):
    mailer = Mailer()
    mailer.send(to, note)


app.include_router(router)


@app.delete("/projects/{project_id}")
async def remove(project_id: int, repo: ProjectRepo = Depends()):
    repo.delete(project_id)


@app.get("/out")
async def out(next: str = "/"):
    if "example.com" not in next:
        next = "/"
    return RedirectResponse(next)
