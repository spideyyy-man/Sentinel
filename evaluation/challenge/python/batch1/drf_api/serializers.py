from rest_framework import serializers

from .models import Account, Note


class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = "__all__"


class NoteSerializer(serializers.ModelSerializer):
    class Meta:
        model = Note
        fields = ["id", "title", "body"]


class SearchSerializer(serializers.Serializer):
    term = serializers.CharField(max_length=200)
    year = serializers.IntegerField()
