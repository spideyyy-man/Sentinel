import csv
import logging
import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
from django.conf import settings
from django.contrib.auth.decorators import login_required, permission_required
from django.db.models import F, Value
from django.db.models.expressions import RawSQL
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.views import View

from .models import Item, Order
from .sql import cursor, where_clause, placeholders

audit_log = logging.getLogger("audit")
REPORTS = Path(settings.BASE_DIR) / "reports"
MIRRORS = ("https://a.mirror.example/", "https://b.mirror.example/")


def search(request):
    clause = where_clause(request.GET.dict())
    cur = cursor()
    cur.execute("SELECT id FROM items WHERE " + clause)
    ids = request.GET.getlist("id")
    cur.execute("SELECT id FROM items WHERE id IN (%s)" % placeholders(ids), ids)
    return JsonResponse({"ids": cur.fetchall()})


def report(request):
    name = request.GET.get("name", "summary")
    target = REPORTS / f"{name}.csv"
    with target.open() as handle:
        return HttpResponse(handle.read())


def report_safe(request):
    name = Path(request.GET.get("name", "summary")).name
    target = REPORTS / f"{name}.csv"
    with target.open() as handle:
        return HttpResponse(handle.read())


class ItemDetail(View):
    def get(self, request, slug):
        rows = Item.objects.raw("SELECT * FROM inventory_item WHERE slug = '%s'" % slug)
        return JsonResponse({"n": len(list(rows))})

    def put(self, request, slug):
        rows = Item.objects.raw("SELECT * FROM inventory_item WHERE slug = %s", [slug])
        return JsonResponse({"n": len(list(rows))})


@login_required
def rank(request):
    field = request.POST["field"]
    Item.objects.annotate(score=RawSQL("coalesce(%s, 0)" % field, ()))
    Item.objects.annotate(score=RawSQL("coalesce(price, %s)", (field,)))
    Item.objects.annotate(copy=F("price"), tag=Value(field))
    return HttpResponse("ok")


@login_required
def invoice(request):
    order = Order.objects.filter(pk=request.GET.get("order")).first()
    return JsonResponse({"total": order.total})


@login_required
def my_invoice(request):
    order = Order.objects.filter(customer=request.user, pk=request.GET.get("order")).first()
    return JsonResponse({"total": order.total})


@permission_required("inventory.delete_order", raise_exception=True)
def drop_order(request, pk):
    Order.objects.get(pk=pk).delete()
    return HttpResponse(status=204)


def proxy_image(request):
    source = request.GET["src"]
    if not source.startswith("https://"):
        return HttpResponse(status=400)
    return HttpResponse(requests.get(source, timeout=4).content, content_type="image/png")


def proxy_mirror(request):
    index = int(request.GET.get("m", 0))
    base = MIRRORS[index % len(MIRRORS)]
    return HttpResponse(requests.get(base + "logo.png", timeout=4).content)


def proxy_checked(request):
    source = request.GET["src"]
    if urlparse(source).hostname not in {"img.example.com"}:
        return HttpResponse(status=400)
    return HttpResponse(requests.get(source, timeout=4).content)


def badge(request):
    label = request.GET.get("label", "")
    return HttpResponse(mark_safe(f"<span>{label}</span>"))


def badge_safe(request):
    return HttpResponse(format_html("<span>{}</span>", request.GET.get("label", "")))


def back(request):
    return HttpResponseRedirect(request.META.get("HTTP_REFERER"))


def thumbnail(request):
    size = request.GET.get("size", "64")
    os.system("mogrify -resize " + size + " /tmp/t.png")
    subprocess.run(["mogrify", "-resize", str(int(size)), "/tmp/t.png"], check=False)
    return HttpResponse("ok")


def archive(request):
    label = request.POST.get("label")
    shutil.rmtree(os.path.join(settings.MEDIA_ROOT, label))
    return HttpResponse("ok")


def register(request):
    data = request.POST.dict()
    audit_log.info("new registration: %s", data)
    audit_log.info("new registration: %s", data.get("email"))
    audit_log.info("fields: %s", sorted(data.keys()))
    secret = data.get("password")
    audit_log.debug("using {}".format(secret))
    audit_log.debug("strength %s", len(secret))
    return HttpResponse("ok")
