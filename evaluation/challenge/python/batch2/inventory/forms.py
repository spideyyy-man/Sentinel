from django import forms

from .models import Item, Profile


class ItemForm(forms.ModelForm):
    class Meta:
        model = Item
        exclude = []


class ProfileForm(forms.ModelForm):
    class Meta:
        model = Profile
        fields = ("nickname", "avatar")
