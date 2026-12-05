from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView
from rest_framework.routers import SimpleRouter

from .api import AccionViewSet, IncidenteViewSet, LoginView, MeView, RefreshView

router = SimpleRouter()
router.register("incidentes", IncidenteViewSet, basename="api-incidente")
router.register("acciones", AccionViewSet, basename="api-accion")

urlpatterns = [
    path("token/", LoginView.as_view(), name="api-token"),
    path("token/refresh/", RefreshView.as_view(), name="api-token-refresh"),
    path("me/", MeView.as_view(), name="api-me"),
    path("openapi/", SpectacularAPIView.as_view(), name="api-openapi"),
    path("", include(router.urls)),
]
