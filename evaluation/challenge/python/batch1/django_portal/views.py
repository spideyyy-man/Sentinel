import logging
import os
import pickle
import json
import requests
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db.models.expressions import RawSQL
from django.http import FileResponse, HttpResponse, JsonResponse, Http404
from django.shortcuts import get_object_or_404, redirect
from django.template import Template, Context
from django.utils.html import escape
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.safestring import mark_safe
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .models import Invoice
from .queries import InvoiceRepository

logger = logging.getLogger("portal")
repo = InvoiceRepository()


class LookupView(LoginRequiredMixin, View):
    def get(self, request):
        return JsonResponse({"rows": len(repo.by_number(request.GET.get("number")))})

    def post(self, request):
        return JsonResponse({"rows": len(repo.by_number_bound(request.POST.get("number")))})


@login_required
def labels(request):
    repo.annotate_label(request.GET.get("label"))
    repo.annotate_label_bound(request.GET.get("label"))
    repo.total_for(request.GET["status"])
    repo.total_for_bound(request.GET["status"])
    return HttpResponse("ok")


@login_required
def ranked(request):
    column = request.GET.get("by", "total")
    qs = Invoice.objects.annotate(rank=RawSQL("rank() over (order by " + column + ")", []))
    return JsonResponse({"n": qs.count()})


@login_required
def ordered(request):
    column = request.GET.get("by", "total")
    if column not in ("total", "number"):
        column = "total"
    qs = Invoice.objects.filter(owner=request.user).order_by(column)
    return JsonResponse({"n": qs.count()})


class InvoiceDetail(LoginRequiredMixin, View):
    def get(self, request, pk):
        invoice = get_object_or_404(Invoice, pk=pk)
        return JsonResponse({"number": invoice.number})

    def delete(self, request, pk):
        invoice = get_object_or_404(Invoice, pk=pk, owner=request.user)
        invoice.delete()
        return HttpResponse(status=204)


@login_required
def attachment(request):
    path = os.path.join(settings.MEDIA_ROOT, request.GET.get("f", ""))
    return FileResponse(open(path, "rb"))


@login_required
def attachment_safe(request):
    path = os.path.join(settings.MEDIA_ROOT, os.path.basename(request.GET.get("f", "")))
    return FileResponse(open(path, "rb"))


class ExportView(View):
    base = "/var/portal/exports"

    def filename(self):
        return self.request.GET.get("report", "latest.csv")

    def get(self, request):
        with open(f"{self.base}/{self.filename()}") as handle:
            return HttpResponse(handle.read())


@csrf_exempt
def fetch_avatar(request):
    url = request.POST.get("url")
    reply = requests.get(url, timeout=5)
    return HttpResponse(reply.content)


def fetch_rate(request):
    currency = request.GET.get("c", "EUR")
    reply = requests.get("https://rates.example.com/latest", params={"c": currency}, timeout=5)
    return HttpResponse(reply.content)


def greet(request):
    name = request.GET.get("name", "")
    template = Template("Hello " + name)
    return HttpResponse(template.render(Context({})))


def greet_safe(request):
    template = Template("Hello {{ name }}")
    return HttpResponse(template.render(Context({"name": request.GET.get("name", "")})))


def comment(request):
    text = request.GET.get("text", "")
    return HttpResponse(mark_safe("<p>" + text + "</p>"))


def comment_safe(request):
    text = escape(request.GET.get("text", ""))
    return HttpResponse(mark_safe("<p>" + text + "</p>"))


def after_login(request):
    return redirect(request.GET.get("next"))


def after_logout(request):
    target = request.GET.get("next")
    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        target = "/"
    return redirect(target)


def import_prefs(request):
    raw = bytes.fromhex(request.COOKIES.get("prefs", ""))
    prefs = pickle.loads(raw)
    return JsonResponse(prefs)


def import_prefs_json(request):
    raw = bytes.fromhex(request.COOKIES.get("prefs", ""))
    prefs = json.loads(raw)
    return JsonResponse(prefs)


def audit(request):
    credentials = {"user": request.POST.get("user"), "password": request.POST.get("password")}
    logger.info("audit %s", credentials)
    logger.info("audit user %s", credentials["user"])
    token = request.META.get("HTTP_AUTHORIZATION")
    logger.debug("token=%s" % token)
    logger.debug("token present: %s", bool(token))
    return HttpResponse("ok")
