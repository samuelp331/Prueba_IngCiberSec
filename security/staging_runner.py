"""Preparacion y comprobacion del staging temporal de GitHub Actions."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def dast_credential(secret_value):
    """Credencial de la cuenta DAST: GitHub Secret si existe; si no, efimera por ejecucion."""
    if secret_value:
        if len(secret_value) < 32 or "\r" in secret_value or "\n" in secret_value:
            raise ValueError("El secret STAGING_DAST_PASSWORD debe tener al menos 32 caracteres en una linea.")
        return secret_value, "github-secret"
    # Forks y repositorios sin el secret configurado: nunca se usa un valor fijo.
    return secrets.token_urlsafe(48), "ephemeral"


def prepare_environment(directory, commit, secret_value=None):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Se requiere un SHA completo.")
    temporary = Path(tempfile.mkdtemp(prefix="fleetsec-staging-", dir=directory)).resolve()
    password, source = dast_credential(secret_value)
    return {
        "DJANGO_SETTINGS_MODULE": "config.settings_staging",
        "DJANGO_SECRET_KEY": secrets.token_urlsafe(64),
        "STAGING_COMMIT": commit,
        "STAGING_DB_PATH": str(temporary / "staging.sqlite3"),
        "STAGING_DAST_USERNAME": "dast-analista",
        "STAGING_DAST_PASSWORD": password,
        "STAGING_DAST_CREDENTIAL_SOURCE": source,
        "STAGING_URL": "http://127.0.0.1:8000",
    }


def export_environment(values):
    for key in ("DJANGO_SECRET_KEY", "STAGING_DAST_PASSWORD"):
        print(f"::add-mask::{values[key]}")
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as output:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                raise ValueError("Valor de entorno no valido.")
            output.write(f"{key}={value}\n")


def request_json(base, path, *, data=None, token=None):
    parsed = urlsplit(base)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError("El staging temporal solo admite loopback HTTP.")
    if parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("URL de staging no valida.")
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode()
    request = Request(base.rstrip("/") + path, data=body, headers=headers)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        # No registrar cuerpos ni cabeceras: pueden contener credenciales.
        return error.code, {}


def mask_token(value):
    # Registrar el secreto antes de cualquier uso; no imprimirlo fuera de Actions.
    if os.environ.get("GITHUB_ACTIONS") == "true" and isinstance(value, str) and value:
        escaped = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::add-mask::{escaped}", flush=True)


def authenticate(base, username, password, *, include_refresh=False):
    status, _ = request_json(base, "/api/me/")
    if status != 401:
        raise ValueError("El endpoint de identidad no rechaza peticiones anonimas.")
    status, tokens = request_json(base, "/api/token/", data={
        "username": username, "password": password,
    })
    if not isinstance(tokens, dict):
        raise ValueError("Respuesta de autenticacion no valida.")
    for key in ("access", "refresh"):
        mask_token(tokens.get(key))
    token = tokens.get("access")
    if status != 200 or not isinstance(token, str) or not token.strip():
        raise ValueError("No se pudo obtener un JWT para la cuenta DAST.")
    status, identity = request_json(base, "/api/me/", token=token)
    if status != 200 or not isinstance(identity, dict) or identity.get("username") != username or identity.get("roles") != ["Analista"]:
        raise ValueError("La identidad autenticada no es el Analista de pruebas.")
    if include_refresh:
        refresh = tokens.get("refresh")
        if not isinstance(refresh, str) or not refresh.strip():
            raise ValueError("La API no emitio un token de renovacion.")
        return token, refresh
    return token


def verify(base, commit, username, password, *, wait_seconds=45):
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            status, health = request_json(base, "/healthz/")
            if status == 200:
                break
        except (URLError, TimeoutError, ConnectionError):
            pass
        if time.monotonic() >= deadline:
            raise ValueError("Staging no alcanzo el estado saludable.")
        time.sleep(1)
    if health != {"status": "ok", "commit": commit}:
        raise ValueError("El commit servido no coincide con el checkout.")

    token = authenticate(base, username, password)

    fixture_ids = {}
    for resource in ("incidentes", "acciones"):
        status, page = request_json(base, f"/api/{resource}/", token=token)
        if status != 200 or page.get("count") != 3 or len(page.get("results", [])) != 3:
            raise ValueError(f"Faltan datos ficticios de {resource}.")
        fixture_ids[resource] = [item["id"] for item in page["results"]]

    status, schema = request_json(base, "/api/openapi/?format=json")
    if status != 200 or not schema.get("openapi") or "/api/incidentes/" not in schema.get("paths", {}):
        raise ValueError("Staging no sirve el contrato OpenAPI esperado.")
    return {"status": "ready", "commit": commit, "url": base,
            "username": username, "fixtures": fixture_ids,
            "openapi": "/api/openapi/?format=json"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("prepare", "verify"))
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            commit = os.environ.get("SOURCE_SHA") or os.environ["GITHUB_SHA"]
            checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            if checkout != commit:
                raise ValueError("El checkout no corresponde a GITHUB_SHA.")
            values = prepare_environment(os.environ["RUNNER_TEMP"], commit,
                                         os.environ.get("STAGING_DAST_PASSWORD_SECRET"))
            export_environment(values)
            print(f"Credencial DAST: {values['STAGING_DAST_CREDENTIAL_SOURCE']}.")
        else:
            result = verify(os.environ["STAGING_URL"], os.environ["STAGING_COMMIT"],
                            os.environ["STAGING_DAST_USERNAME"], os.environ["STAGING_DAST_PASSWORD"])
            if os.environ.get("FLEETSEC_IMAGE_ID"):
                result["image_id"] = os.environ["FLEETSEC_IMAGE_ID"]
            result["credential_source"] = os.environ.get("STAGING_DAST_CREDENTIAL_SOURCE", "unknown")
            output = Path("reports/staging.json")
            output.parent.mkdir(exist_ok=True)
            output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            print(f"Staging listo para DAST. Commit verificado: {result['commit']}")
    except (ValueError, KeyError, URLError, TimeoutError) as error:
        raise SystemExit(f"Comprobacion de staging fallida: {error}") from None


if __name__ == "__main__":
    main()
