from django.urls import path

from . import views

urlpatterns = [
    path("items/<str:slug>/", views.ItemDetail.as_view()),
    path("search/", views.search),
    path("report/", views.report),
]
