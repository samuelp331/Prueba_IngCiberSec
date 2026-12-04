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