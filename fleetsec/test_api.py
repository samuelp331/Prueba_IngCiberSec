from datetime import timedelta
import secrets

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.core.management import call_command
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from .models import AccionIncidente, Incidente


class ApiTests(APITestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("crear_roles", verbosity=0)
        cls.password = secrets.token_urlsafe(32)
        users = get_user_model()
        cls.analista = users.objects.create_user(
            username="api_analista", password=cls.password, is_staff=True,
        )
        cls.lector = users.objects.create_user(username="api_lector", is_staff=True)
        cls.sin_rol = users.objects.create_user(username="api_sin_rol")
        cls.analista.groups.add(Group.objects.get(name="Analista"))
        cls.lector.groups.add(Group.objects.get(name="Lector"))
        cls.incidente = Incidente.objects.create(titulo="Prueba", descripcion="Inicial")
        cls.accion = AccionIncidente.objects.create(
            incidente=cls.incidente, tipo="nota", descripcion="Seguimiento",
            autor=cls.analista,
        )

    def setUp(self):
        cache.clear()

    def login_as(self, user):
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {AccessToken.for_user(user)}")

    def test_login_me_refresh(self):
        response = self.client.post("/api/token/", {
            "username": self.analista.username, "password": self.password,
        }, format="json")
        self.assertEqual(response.status_code, 200)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {response.data['access']}")
        me = self.client.get("/api/me/")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.data, {
            "id": self.analista.id, "username": self.analista.username,
            "roles": ["Analista"],
        })
        refreshed = self.client.post("/api/token/refresh/", {
            "refresh": response.data["refresh"],
        }, format="json")
        self.assertEqual(refreshed.status_code, 200)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {refreshed.data['access']}")
        self.assertEqual(self.client.get("/api/me/").status_code, 200)

    def test_bad_password(self):
        response = self.client.post("/api/token/", {
            "username": self.analista.username, "password": secrets.token_urlsafe(16),
        })
        self.assertEqual(response.status_code, 401)

    def test_anonymous_requests_rejected(self):
        for url in ("/api/me/", "/api/incidentes/", "/api/acciones/"):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 401)

    def test_session_alone_does_not_authenticate_api(self):
        self.client.force_login(self.analista)
        self.assertEqual(self.client.get("/api/me/").status_code, 401)

    def test_invalid_expired_and_tampered_tokens(self):
        expired = AccessToken.for_user(self.analista)
        expired.set_exp(lifetime=timedelta(seconds=-1))
        token = str(AccessToken.for_user(self.analista))
        header, payload, signature = token.split(".")
        tampered = f"{header}.{payload}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}"
        for value in ("invalid", str(expired), tampered):
            with self.subTest(value=value[:10]):
                self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {value}")
                self.assertEqual(self.client.get("/api/me/").status_code, 401)

    def test_inactive_user_rejected(self):
        self.login_as(self.analista)
        self.analista.is_active = False
        self.analista.save(update_fields=["is_active"])
        self.assertEqual(self.client.get("/api/me/").status_code, 401)

    def test_refresh_token_cannot_be_used_as_access_token(self):
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {RefreshToken.for_user(self.analista)}",
        )
        self.assertEqual(self.client.get("/api/me/").status_code, 401)
        response = self.client.post("/api/token/refresh/", {
            "refresh": str(AccessToken.for_user(self.analista)),
        }, format="json")
        self.assertEqual(response.status_code, 401)

    def test_token_endpoint_throttles_requests(self):
        for _ in range(20):
            self.assertEqual(self.client.post("/api/token/", {}, format="json").status_code, 400)
        self.assertEqual(self.client.post("/api/token/", {}, format="json").status_code, 429)

    def test_user_without_role_cannot_read_models(self):
        self.login_as(self.sin_rol)
        for url in ("/api/incidentes/", "/api/acciones/"):
            self.assertEqual(self.client.get(url).status_code, 403)

    def test_reader_can_read_but_not_write(self):
        self.login_as(self.lector)
        for url in ("/api/incidentes/", "/api/acciones/"):
            self.assertEqual(self.client.get(url).status_code, 200)
            self.assertEqual(self.client.post(url, {}, format="json").status_code, 403)
        detail = f"/api/incidentes/{self.incidente.pk}/"
        self.assertEqual(self.client.get(detail).status_code, 200)
        self.assertEqual(self.client.patch(detail, {"titulo": "Cambio"}).status_code, 403)

    def test_analyst_can_create_and_update_incident(self):
        self.login_as(self.analista)
        response = self.client.post("/api/incidentes/", {
            "titulo": "Alerta", "descripcion": "Revisar", "volumen_saliente_gb": "1.50",
        }, format="json")
        self.assertEqual(response.status_code, 201, response.data)
        detail = f"/api/incidentes/{response.data['id']}/"
        response = self.client.patch(detail, {"estado": "investigacion"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["estado"], "investigacion")

    def test_incident_validation(self):
        self.login_as(self.analista)
        for field, value in (
            ("volumen_saliente_gb", "-1"), ("estado", "invalido"),
            ("titulo", ""), ("responsable", self.sin_rol.pk),
        ):
            with self.subTest(field=field):
                response = self.client.post("/api/incidentes/", {
                    "titulo": "Alerta", "descripcion": "Revisar", field: value,
                }, format="json")
                self.assertEqual(response.status_code, 400)
                self.assertIn(field, response.data)

    def test_action_author_cannot_be_spoofed(self):
        self.login_as(self.analista)
        response = self.client.post("/api/acciones/", {
            "incidente": self.incidente.pk, "tipo": "nota", "descripcion": "Prueba",
            "autor": self.lector.pk,
        }, format="json")
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(AccionIncidente.objects.get(pk=response.data["id"]).autor, self.analista)

    def test_delete_and_action_updates_not_exposed_even_for_superuser(self):
        self.analista.is_superuser = True
        self.analista.save(update_fields=["is_superuser"])
        self.login_as(self.analista)
        self.assertEqual(self.client.delete(f"/api/incidentes/{self.incidente.pk}/").status_code, 405)
        url = f"/api/acciones/{self.accion.pk}/"
        self.assertEqual(self.client.delete(url).status_code, 405)
        self.assertEqual(self.client.patch(url, {"descripcion": "Cambio"}).status_code, 405)

    def test_openapi_matches_routes_and_authentication(self):
        response = self.client.get("/api/openapi/?format=json")
        self.assertEqual(response.status_code, 200)
        schema = response.data
        paths = schema["paths"]
        self.assertEqual(set(paths), {
            "/api/token/", "/api/token/refresh/", "/api/me/",
            "/api/incidentes/", "/api/incidentes/{id}/",
            "/api/acciones/", "/api/acciones/{id}/",
        })
        self.assertEqual(set(paths["/api/incidentes/{id}/"]), {"get", "put", "patch"})
        self.assertEqual(set(paths["/api/acciones/{id}/"]), {"get"})
        self.assertEqual(paths["/api/me/"]["get"]["security"], [{"jwtAuth": []}])
        self.assertEqual(schema["components"]["securitySchemes"]["jwtAuth"]["scheme"], "bearer")
        self.assertIn("requestBody", paths["/api/incidentes/"]["post"])
        self.assertIn("parameters", paths["/api/incidentes/{id}/"]["get"])
