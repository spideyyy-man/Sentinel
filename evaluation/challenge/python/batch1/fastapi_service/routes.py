import logging
from pathlib import Path
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, RedirectResponse

from .db import get_session
from .deps import current_user, require_admin
from .models import Document, User
from .repo import UserRepo
from .schemas import UserFilter, SortKey, Slug, Webhook, ExportJob

router = APIRouter()
logger = logging.getLogger("svc")
DATA = Path("/srv/data")
UPSTREAM = {"billing": "https://billing.internal", "mail": "https://mail.internal"}


def get_repo(session=Depends(get_session)):
    return UserRepo(session)


@router.post("/users/search")
async def search(flt: UserFilter, repo: UserRepo = Depends(get_repo), user=Depends(current_user)):
    await repo.search(flt)
    await repo.search_bound(flt)
    await repo.older_than(flt)


@router.get("/users")
async def listing(key: SortKey, raw: str = "id", repo: UserRepo = Depends(get_repo), user=Depends(current_user)):
    await repo.sorted_by(key)
    await repo.sorted_by_text(raw)
    await repo.by_name_orm(raw)


@router.get("/proxy")
async def proxy(url: str, user=Depends(current_user)):
    async with httpx.AsyncClient() as client:
        reply = await client.get(url)
    return reply.text


@router.get("/upstream/{name}")
async def upstream(name: str, user=Depends(current_user)):
    base = UPSTREAM.get(name)
    if base is None:
        raise HTTPException(404)
    async with httpx.AsyncClient() as client:
        reply = await client.get(base + "/health")
    return reply.text


@router.get("/tenant")
async def tenant(host: str, user=Depends(current_user)):
    async with httpx.AsyncClient() as client:
        reply = await client.get(f"https://{host}/status")
    return reply.text


@router.get("/tenant-path")
async def tenant_path(item: int, user=Depends(current_user)):
    async with httpx.AsyncClient() as client:
        reply = await client.get(f"https://api.example.com/items/{item}")
    return reply.text


@router.post("/webhooks")
async def register(hook: Webhook, user=Depends(current_user)):
    logger.info("registering %s", hook)
    logger.info("registering %s", hook.url)
    async with httpx.AsyncClient() as client:
        await client.post(str(hook.url), json={})


@router.get("/files/{name:path}")
async def read_file(name: str, user=Depends(current_user)):
    return FileResponse(DATA / name)


@router.get("/files-slug")
async def read_slug(slug: Slug = Depends(), user=Depends(current_user)):
    return FileResponse(DATA / slug.value)


@router.get("/files-resolved")
async def read_resolved(name: str, user=Depends(current_user)):
    target = (DATA / name).resolve()
    if not target.is_relative_to(DATA):
        raise HTTPException(404)
    return FileResponse(target)


@router.get("/files-fake-check")
async def read_fake(name: str, user=Depends(current_user)):
    target = DATA / name
    if not str(target).startswith(str(DATA)):
        raise HTTPException(404)
    return target.read_text()


@router.post("/export")
async def export(name: str, user=Depends(current_user)):
    job = ExportJob(folder="/srv/exports", name=name)
    with open(job.target(), "w") as handle:
        handle.write("ok")


@router.get("/documents/{doc_id}")
async def get_document(doc_id: int, session=Depends(get_session), user=Depends(current_user)):
    return await session.get(Document, doc_id)


@router.get("/own-documents/{doc_id}")
async def get_own_document(doc_id: int, session=Depends(get_session), user=Depends(current_user)):
    doc = await session.get(Document, doc_id)
    if doc is None or doc.owner_id != user["sub"]:
        raise HTTPException(404)
    return doc


@router.delete("/admin/users/{user_id}")
async def delete_user(user_id: int, session=Depends(get_session)):
    target = await session.get(User, user_id)
    await session.delete(target)


@router.delete("/admin/documents/{doc_id}")
async def delete_document(doc_id: int, session=Depends(get_session), admin=Depends(require_admin)):
    target = await session.get(Document, doc_id)
    await session.delete(target)


@router.get("/bounce")
async def bounce(to: str):
    return RedirectResponse(to)


@router.get("/bounce-home")
async def bounce_home(tab: str = Query("home")):
    return RedirectResponse(f"/dashboard?tab={tab}")
