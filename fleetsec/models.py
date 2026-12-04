from decimal import Decimal

from django.conf import settings
from django.core.validators import MinValueValidator
from django.db import models
from django.utils import timezone


class Incidente(models.Model):
    class Prioridad(models.TextChoices):
        BAJA = "baja", "Baja"
        MEDIA = "media", "Media"
        ALTA = "alta", "Alta"
        CRITICA = "critica", "Crítica"

    class Estado(models.TextChoices):
        NUEVO = "nuevo", "Nuevo"
        INVESTIGACION = "investigacion", "En investigación"
        CONTENIDO = "contenido", "Contenido"
        CERRADO = "cerrado", "Cerrado"

    class Hipotesis(models.TextChoices):
        PENDIENTE = "pendiente", "Pendiente de verificar"
        CONFIRMADA = "confirmada", "Confirmada"
        DESCARTADA = "descartada", "Descartada"

    titulo = models.CharField(max_length=200)
    descripcion = models.TextField(max_length=5000)

    alerta_recibida_en = models.DateTimeField(default=timezone.now)

    prioridad = models.CharField(
        max_length=10,
        choices=Prioridad.choices,
        default=Prioridad.ALTA,
    )
    estado = models.CharField(
        max_length=20,
        choices=Estado.choices,
        default=Estado.NUEVO,
    )
    hipotesis = models.CharField(
        max_length=20,
        choices=Hipotesis.choices,
        default=Hipotesis.PENDIENTE,
    )

    responsable = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="incidentes_asignados",
        limit_choices_to={"is_active": True, "is_staff": True},
        null=True,
        blank=True,
    )

    volumen_saliente_gb = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        validators=[MinValueValidator(Decimal("0"))],
        null=True,
        blank=True,
        help_text="Volumen reportado; no implica exfiltración confirmada.",
    )

    creado_en = models.DateTimeField(auto_now_add=True)
    actualizado_en = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-creado_en"]
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(volumen_saliente_gb__gte=0)
                    | models.Q(volumen_saliente_gb__isnull=True)
                ),
                name="incidente_volumen_no_negativo",
            ),
        ]

    def __str__(self):
        return self.titulo


class AccionIncidente(models.Model):
    class Tipo(models.TextChoices):
        INVESTIGACION = "investigacion", "Investigación"
        CONTENCION = "contencion", "Contención"
        RECUPERACION = "recuperacion", "Recuperación"
        NOTA = "nota", "Nota de seguimiento"

    incidente = models.ForeignKey(
        Incidente,
        on_delete=models.PROTECT,
        related_name="acciones",
    )

    tipo = models.CharField(max_length=20, choices=Tipo.choices)
    descripcion = models.TextField(max_length=5000)

    referencia_evidencia = models.CharField(
        max_length=200,
        blank=True,
        help_text="Identificador de evidencia. No incluyas claves o tokens.",
    )

    autor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="acciones_incidentes",
        editable=False,
    )

    creado_en = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-creado_en"]
        verbose_name = "acción de incidente"
        verbose_name_plural = "acciones de incidentes"

    def __str__(self):
        return f"{self.get_tipo_display()} — incidente {self.incidente_id}"