"""Staging desechable y local al runner; no usar para hosting publico."""
import re

from django.core.exceptions import ImproperlyConfigured

from .settings import *  # noqa: F403
from .settings import BASE_DIR, os

STAGING_ENABLED = True
DEBUG = False
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
ROOT_URLCONF = "config.urls_staging"

STAGING_COMMIT = os.environ.get("STAGING_COMMIT", "")
if not re.fullmatch(r"[0-9a-f]{40}", STAGING_COMMIT):
    raise ImproperlyConfigured("STAGING_COMMIT debe ser el SHA completo del checkout.")

database_path = os.environ.get("STAGING_DB_PATH")
if not database_path:
    raise ImproperlyConfigured("STAGING_DB_PATH es obligatorio.")
database_path = Path(database_path).resolve()  # noqa: F405
if database_path == (BASE_DIR / "db.sqlite3").resolve():
    raise ImproperlyConfigured("Staging no puede usar la base de datos local.")
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": database_path,
        "OPTIONS": {"timeout": 30},
    },
}
