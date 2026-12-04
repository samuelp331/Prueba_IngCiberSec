from decimal import Decimal

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse

from .models import AccionIncidente, Incidente


class FleetSecTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("crear_roles", verbosity=0)

        User = get_user_model()

        cls.analista = User.objects.create_user(
            username="analista",
            is_staff=True,
        )
        cls.analista.groups.add(Group.objects.get(name="Analista"))

        cls.lector = User.objects.create_user(
            username="lector",
            is_staff=True,
        )
        cls.lector.groups.add(Group.objects.get(name="Lector"))

        cls.incidente = Incidente.objects.create(
            titulo="Posible compromiso AWS",
            descripcion="Alerta pendiente de verificación.",
            volumen_saliente_gb=Decimal("45.70"),
        )

        cls.accion = AccionIncidente.objects.create(
            incidente=cls.incidente,
            tipo=AccionIncidente.Tipo.NOTA,
            descripcion="Se recibió la alerta.",
            autor=cls.analista,
        )

    def test_visitante_debe_iniciar_sesion(self):
        url = reverse("admin:incidentes_incidente_changelist")
        response = self.client.get(url)

        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login/", response.url)

    def test_lector_puede_consultar(self):
        self.client.force_login(self.lector)

        response = self.client.get(
            reverse("admin:incidentes_incidente_changelist")
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, self.incidente.titulo)

    def test_lector_no_puede_crear_incidentes(self):
        self.client.force_login(self.lector)

        response = self.client.post(
            reverse("admin:incidentes_incidente_add"),
            {"titulo": "Intento no autorizado"},
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(Incidente.objects.count(), 1)

    def test_lector_no_puede_modificar_incidentes(self):
        self.client.force_login(self.lector)

        response = self.client.post(
            reverse(
                "admin:incidentes_incidente_change",
                args=[self.incidente.pk],
            ),
            {"titulo": "Cambio no autorizado"},
        )

        self.assertEqual(response.status_code, 403)

        self.incidente.refresh_from_db()
        self.assertEqual(self.incidente.titulo, "Posible compromiso AWS")

    def test_analista_crea_accion_sin_suplantar_autor(self):
        self.client.force_login(self.analista)

        response = self.client.post(
            reverse("admin:incidentes_accionincidente_add"),
            {
                "incidente": self.incidente.pk,
                "tipo": AccionIncidente.Tipo.INVESTIGACION,
                "descripcion": "Se solicitó revisar los eventos.",
                "referencia_evidencia": "DEMO-EVID-001",
                "autor": self.lector.pk,
                "_save": "Guardar",
            },
        )

        self.assertEqual(response.status_code, 302)

        accion = AccionIncidente.objects.get(
            referencia_evidencia="DEMO-EVID-001"
        )
        self.assertEqual(accion.autor, self.analista)
        self.assertIsNotNone(accion.creado_en)

    def test_lector_no_puede_crear_acciones(self):
        self.client.force_login(self.lector)

        response = self.client.post(
            reverse("admin:incidentes_accionincidente_add"),
            {
                "incidente": self.incidente.pk,
                "tipo": AccionIncidente.Tipo.NOTA,
                "descripcion": "Intento no autorizado",
            },
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(AccionIncidente.objects.count(), 1)

    def test_acciones_no_se_modifican_ni_eliminan(self):
        self.client.force_login(self.analista)

        for operacion in ("change", "delete"):
            with self.subTest(operacion=operacion):
                url = reverse(
                    f"admin:incidentes_accionincidente_{operacion}",
                    args=[self.accion.pk],
                )
                response = self.client.post(
                    url,
                    {"descripcion": "Alterada", "post": "yes"},
                )
                self.assertEqual(response.status_code, 403)

        self.accion.refresh_from_db()
        self.assertEqual(self.accion.descripcion, "Se recibió la alerta.")

    def test_volumen_negativo_es_invalido(self):
        self.incidente.volumen_saliente_gb = Decimal("-1")

        with self.assertRaises(ValidationError):
            self.incidente.full_clean()

    def test_estado_invalido_es_rechazado(self):
        self.incidente.estado = "estado_inventado"

        with self.assertRaises(ValidationError):
            self.incidente.full_clean()

    def test_post_sin_csrf_es_rechazado(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.analista)

        response = client.post(
            reverse("admin:incidentes_accionincidente_add"),
            {
                "incidente": self.incidente.pk,
                "tipo": AccionIncidente.Tipo.NOTA,
                "descripcion": "Solicitud sin token",
            },
        )

        self.assertEqual(response.status_code, 403)