import os
import secrets
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import DatabaseError
from django.test import TestCase, override_settings

from .models import AccionIncidente, Incidente


class StagingTests(TestCase):
    def setUp(self):
        self.password = secrets.token_urlsafe(32)
        self.environment = patch.dict(os.environ, {
            "STAGING_DAST_USERNAME": "dast-analista",
            "STAGING_DAST_PASSWORD": self.password,
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_seed_refuses_normal_settings(self):
        with self.assertRaisesMessage(CommandError, "solo se permite"):
            call_command("seed_staging")
        self.assertFalse(get_user_model().objects.exists())

    @override_settings(STAGING_ENABLED=True)
    def test_seed_is_repeatable_and_account_has_least_privilege(self):
        call_command("seed_staging")
        call_command("seed_staging")
        user = get_user_model().objects.get(username="dast-analista")
        self.assertTrue(user.check_password(self.password))
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertEqual(list(user.groups.values_list("name", flat=True)), ["Analista"])
        self.assertTrue(user.has_perm("fleetsec.add_incidente"))
        self.assertFalse(user.has_perm("fleetsec.delete_incidente"))
        self.assertEqual(Incidente.objects.count(), 3)
        self.assertEqual(AccionIncidente.objects.count(), 3)
        self.assertFalse(AccionIncidente.objects.exclude(autor=user).exists())

    @override_settings(STAGING_ENABLED=True)
    def test_seed_does_not_modify_administrative_account(self):
        user = get_user_model().objects.create_user(username="dast-analista", is_staff=True)
        with self.assertRaisesMessage(CommandError, "administrativa"):
            call_command("seed_staging")
        user.refresh_from_db()
        self.assertTrue(user.is_staff)
        self.assertFalse(Incidente.objects.exists())

    @override_settings(STAGING_ENABLED=True)
    def test_seed_requires_strong_temporary_password(self):
        with patch.dict(os.environ):
            os.environ.pop("STAGING_DAST_PASSWORD", None)
            with self.assertRaises(CommandError):
                call_command("seed_staging")

    def test_health_is_not_exposed_in_normal_settings(self):
        self.assertEqual(self.client.get("/healthz/").status_code, 404)

    @override_settings(ROOT_URLCONF="config.urls_staging", STAGING_COMMIT="a" * 40)
    def test_health_identifies_commit_and_is_not_cached(self):
        response = self.client.get("/healthz/")
        self.assertEqual(response.json(), {"status": "ok", "commit": "a" * 40})
        self.assertIn("no-store", response["Cache-Control"])

    @override_settings(ROOT_URLCONF="config.urls_staging", STAGING_COMMIT="a" * 40)
    def test_unhealthy_database_is_not_ready(self):
        with patch("fleetsec.staging.connection.cursor", side_effect=DatabaseError):
            self.assertEqual(self.client.get("/healthz/").status_code, 503)
