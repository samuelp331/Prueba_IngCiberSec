from django.http import HttpResponse
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt


# ruleid: fleetsec-django-no-csrf-exempt
@csrf_exempt
def vista_insegura(request):
    return HttpResponse("Ejemplo de prueba")


# ok: fleetsec-django-no-csrf-exempt
def vista_con_csrf(request):
    return HttpResponse("Ejemplo de prueba")


def html_inseguro(texto):
    # ruleid: fleetsec-django-no-mark-safe
    return mark_safe(texto)


def html_con_escape(texto):
    # ok: fleetsec-django-no-mark-safe
    return format_html("<p>{}</p>", texto)

from rest_framework import permissions, views  # noqa: E402
from rest_framework.decorators import api_view, permission_classes  # noqa: E402
from rest_framework.permissions import AllowAny  # noqa: E402


# ruleid: fleetsec-drf-no-anonymous-api
class VistaAnonima(views.APIView):
    permission_classes = [permissions.AllowAny]


# ruleid: fleetsec-drf-no-anonymous-api
class VistaAnonimaTupla(views.APIView):
    permission_classes = (AllowAny,)


# ruleid: fleetsec-drf-no-anonymous-api
class VistaSinAutenticacion(views.APIView):
    authentication_classes = ()


# ok: fleetsec-drf-no-anonymous-api
class VistaAutenticada(views.APIView):
    permission_classes = (permissions.IsAuthenticated,)


# ruleid: fleetsec-drf-no-anonymous-api
@permission_classes([AllowAny])
@api_view(["GET"])
def funcion_anonima(request):
    return HttpResponse("Ejemplo de prueba")


# ok: fleetsec-drf-no-anonymous-api
@api_view(["GET"])
def funcion_autenticada(request):
    return HttpResponse("Ejemplo de prueba")


# ruleid: fleetsec-drf-no-anonymous-api
REST_FRAMEWORK_INSEGURO = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],
}

# ok: fleetsec-drf-no-anonymous-api
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
