from django.urls import path

from fleetsec.staging import health
from .urls import urlpatterns as application_urls

urlpatterns = [path("healthz/", health, name="staging-health"), *application_urls]
