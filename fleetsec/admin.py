from django.contrib import admin

from .models import AccionIncidente, Incidente


admin.site.site_header = "FleetSec — Gestión de incidentes"
admin.site.site_title = "FleetSec"
admin.site.index_title = "Panel de seguridad"


@admin.register(Incidente)
class IncidenteAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "titulo",
        "prioridad",
        "estado",
        "hipotesis",
        "responsable",
        "actualizado_en",
    )
    list_filter = ("prioridad", "estado", "hipotesis")
    search_fields = ("titulo", "descripcion")
    readonly_fields = ("creado_en", "actualizado_en")
    list_select_related = ("responsable",)
    actions = None

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AccionIncidente)
class AccionIncidenteAdmin(admin.ModelAdmin):
    list_display = ("id", "incidente", "tipo", "autor", "creado_en")
    list_filter = ("tipo",)
    search_fields = ("descripcion", "incidente__titulo")
    readonly_fields = ("autor", "creado_en")
    list_select_related = ("incidente", "autor")
    actions = None

    def save_model(self, request, obj, form, change):
        if not change:
            obj.autor = request.user
        super().save_model(request, obj, form, change)

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False