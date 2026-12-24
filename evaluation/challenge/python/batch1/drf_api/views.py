import logging
import requests
from urllib.parse import quote
from django.db import connection
from rest_framework import viewsets, permissions
from rest_framework.decorators import api_view, permission_classes, action
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Account, Note
from .permissions import IsOwner
from .serializers import AccountSerializer, NoteSerializer, SearchSerializer

log = logging.getLogger(__name__)


class AccountViewSet(viewsets.ModelViewSet):
    queryset = Account.objects.all()
    serializer_class = AccountSerializer
    permission_classes = [permissions.AllowAny]


class NoteViewSet(viewsets.ModelViewSet):
    serializer_class = NoteSerializer
    permission_classes = [permissions.IsAuthenticated, IsOwner]

    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)

    @action(detail=False)
    def find(self, request):
        term = request.query_params.get("term", "")
        qs = self.get_queryset().extra(where=["title LIKE '%%" + term + "%%'"])
        return Response(NoteSerializer(qs, many=True).data)

    @action(detail=False)
    def find_safe(self, request):
        term = request.query_params.get("term", "")
        qs = self.get_queryset().filter(title__icontains=term)
        return Response(NoteSerializer(qs, many=True).data)


class ReportView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        data = SearchSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        term = data.validated_data["term"]
        year = data.validated_data["year"]
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM notes WHERE year = %d" % year)
            cursor.execute("SELECT * FROM notes WHERE body LIKE '%%%s%%'" % term)
            return Response(cursor.fetchall())


@api_view(["POST"])
@permission_classes([permissions.AllowAny])
def webhook_test(request):
    target = request.data.get("callback")
    requests.post(target, json={"ping": True}, timeout=3)
    return Response({"sent": True})


@api_view(["GET"])
def profile_lookup(request):
    handle = request.query_params.get("handle", "")
    reply = requests.get("https://social.example.com/u/" + quote(handle, safe=""), timeout=3)
    log.info("lookup %s by %s", handle, request.user.pk)
    log.info("lookup request data %s", request.data)
    return Response(reply.json())


@api_view(["DELETE"])
@permission_classes([permissions.AllowAny])
def purge_account(request, pk):
    Account.objects.filter(pk=pk).delete()
    return Response(status=204)


@api_view(["DELETE"])
@permission_classes([permissions.IsAdminUser])
def purge_account_admin(request, pk):
    Account.objects.filter(pk=pk).delete()
    return Response(status=204)
