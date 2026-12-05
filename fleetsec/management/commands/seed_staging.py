import os

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from fleetsec.models import AccionIncidente, Incidente


class Command(BaseCommand):
    help = "Crea datos ficticios y una cuenta Analista solo en staging."

    @transaction.atomic
    def handle(self, *args, **options):
        if not getattr(settings, "STAGING_ENABLED", False):
            raise CommandError("seed_staging solo se permite con settings_staging.")

        username = os.environ.get("STAGING_DAST_USERNAME", "dast-analista")
        password = os.environ.get("STAGING_DAST_PASSWORD", "")
        if not username or len(password) < 32:
            raise CommandError("Se requiere un usuario y una clave temporal de al menos 32 caracteres.")

        users = get_user_model()
        user = users.objects.filter(username=username).first()
        if user and (user.is_staff or user.is_superuser):
            raise CommandError("No se puede reutilizar una cuenta administrativa para DAST.")

        call_command("crear_roles", verbosity=0)
        if user is None:
            user = users(username=username)
        user.is_active = True
        user.set_password(password)
        user.save()
        user.groups.set([Group.objects.get(name="Analista")])
        user.user_permissions.clear()

        for number in range(1, 4):
            incident, _ = Incidente.objects.get_or_create(
                titulo=f"DAST-DEMO-{number:03d}",
                defaults={
                    "descripcion": "Datos ficticios para pruebas automatizadas.",
                    "prioridad": Incidente.Prioridad.MEDIA,
                    "volumen_saliente_gb": "1.00",
                },
            )
            AccionIncidente.objects.get_or_create(
                incidente=incident,
                referencia_evidencia=f"DAST-DEMO-EVID-{number:03d}",
                defaults={
                    "tipo": AccionIncidente.Tipo.NOTA,
                    "descripcion": "Seguimiento ficticio para DAST.",
                    "autor": user,
                },
            )
        self.stdout.write(self.style.SUCCESS("Staging inicializado con datos ficticios."))
