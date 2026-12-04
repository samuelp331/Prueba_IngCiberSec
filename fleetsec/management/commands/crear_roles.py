from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction


class Command(BaseCommand):
    help = "Crea o actualiza los roles del MVP de FleetSec."

    @transaction.atomic
    def handle(self, *args, **options):
        roles = {
            "Analista": [
                "view_incidente",
                "add_incidente",
                "change_incidente",
                "view_accionincidente",
                "add_accionincidente",
            ],
            "Lector": [
                "view_incidente",
                "view_accionincidente",
            ],
        }

        for nombre, codigos in roles.items():
            grupo, _ = Group.objects.get_or_create(name=nombre)

            permisos = Permission.objects.filter(
                content_type__app_label="fleetsec",
                codename__in=codigos,
            )

            if permisos.count() != len(codigos):
                raise CommandError(
                    "Faltan permisos. Ejecuta migrate antes de crear_roles."
                )

            grupo.permissions.set(permisos)

        self.stdout.write(self.style.SUCCESS("Roles configurados."))
