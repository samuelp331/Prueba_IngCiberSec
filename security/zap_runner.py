"""Ejecuta ZAP AF contra staging local y conserva solo evidencia saneada."""
import argparse
from html import escape
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid
from urllib.parse import urlsplit

import jwt
import yaml

try:
    from .staging_runner import authenticate, request_json
    from .zap_policy import evaluate
    from .zap.coverage import save_report
    from .zap.gate import main as gate_main
except ImportError:
    from staging_runner import authenticate, request_json
    from zap_policy import evaluate
    from zap.coverage import save_report
    from zap.gate import main as gate_main

ROOT = Path(__file__).resolve().parents[1]
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
SCAN_TIMEOUT_SECONDS = 720
TOKEN_MARGIN_SECONDS = 60


def staging_host(base):
    parsed = urlsplit(base)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}
            or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
        raise ValueError("ZAP solo puede analizar la raiz del staging loopback.")
    return parsed.hostname


def ensure_token_budget(token):
    # La firma se valida en la API mediante /api/me/. Aqui solo leemos la
    # expiracion para planificar el timeout; esto no autentica al usuario.
    claims = jwt.decode(token, options={"verify_signature": False})
    expiration = claims.get("exp")
    if not isinstance(expiration, (int, float)) or expiration - time.time() < SCAN_TIMEOUT_SECONDS + TOKEN_MARGIN_SECONDS:
        raise ValueError("El JWT no tiene vigencia suficiente para completar ZAP.")


def write_safe_html(output, result):
    # Solo datos ya saneados por zap_policy; nunca convertir el informe crudo.
    content = escape(json.dumps(result, indent=2, ensure_ascii=False))
    output.write_text(
        '<!doctype html><html lang="es"><meta charset="utf-8">'
        '<title>FleetSec DAST</title><h1>FleetSec: resultado DAST</h1>'
        '<p>Resumen saneado de cobertura, autenticacion y hallazgos.</p>'
        f'<pre>{content}</pre></html>', encoding="utf-8",
    )


def build_plan(base, schema, fixture, token, credentials=None):
    staging_host(base)
    plan = yaml.safe_load((ROOT / "security/zap/automation.yaml").read_text())
    plan["env"]["contexts"] = [{
        "name": "fleetsec", "urls": [base + "/api/"],
        "includePaths": ["^" + re.escape(base) + r"/api/.*$"],
    }]
    plan["jobs"][0]["parameters"]["targetUrl"] = base
    for job in plan['jobs']:
        if job['type'] == 'report':
            job['sites'] = [base]
    incident = fixture["fixtures"]["incidentes"][0]
    action = fixture["fixtures"]["acciones"][0]
    payload = {"titulo": "DAST-DEMO-ZAP", "descripcion": "Solicitud ficticia de ZAP"}
    requests = [
        ("GET", "/api/me/", None, 200),
        ("GET", "/api/incidentes/", None, 200),
        ("POST", "/api/incidentes/", payload, 201),
        ("GET", f"/api/incidentes/{incident}/", None, 200),
        ("PUT", f"/api/incidentes/{incident}/", payload, 200),
        ("PATCH", f"/api/incidentes/{incident}/", {"estado": "investigacion"}, 200),
        ("GET", "/api/acciones/", None, 200),
        ("POST", "/api/acciones/", {"incidente": incident, "tipo": "nota", "descripcion": "Prueba ZAP"}, 201),
        ("GET", f"/api/acciones/{action}/", None, 200),
    ]
    if credentials:
        # Las operaciones publicas de emision y renovacion tambien forman parte del
        # contrato: se ejercitan con la cuenta DAST efimera para no reducir el denominador.
        requests += [
            ("POST", "/api/token/", {"username": credentials["username"], "password": credentials["password"]}, 200),
            ("POST", "/api/token/refresh/", {"refresh": credentials["refresh"]}, 200),
        ]
    for method, path, data, status in requests:
        item = {"url": base + path, "method": method, "responseCode": status,
                "headers": [f"Authorization: Bearer {token}", "Content-Type: application/json"]}
        if data is not None:
            item["data"] = json.dumps(data)
        plan["jobs"][1]["requests"].append(item)
    return plan


def prepare(private, base):
    fixture = json.loads((ROOT / "reports/staging.json").read_text())
    if fixture["commit"] != os.environ["STAGING_COMMIT"] or fixture["url"] != base:
        raise ValueError("La evidencia de staging no corresponde a esta ejecucion.")
    status, schema = request_json(base, "/api/openapi/?format=json")
    committed = yaml.safe_load((ROOT / "security/openapi.yaml").read_text(encoding="utf-8"))
    if status != 200 or schema != committed:
        raise ValueError("El contrato servido no coincide con el contrato versionado.")
    username, password = os.environ["STAGING_DAST_USERNAME"], os.environ["STAGING_DAST_PASSWORD"]
    token, refresh = authenticate(base, username, password, include_refresh=True)
    ensure_token_budget(token)
    credentials = {"username": username, "password": password, "refresh": refresh}
    (private / "openapi.json").write_text(json.dumps(schema), encoding="utf-8")
    # plan.yaml queda en el directorio privado temporal: contiene JWT y credencial efimera.
    (private / "plan.yaml").write_text(yaml.safe_dump(build_plan(base, schema, fixture, token, credentials)), encoding="utf-8")
    return schema, token


def run_scan():
    base = os.environ["STAGING_URL"].rstrip("/")
    output = ROOT / "reports/dast.json"
    output.parent.mkdir(exist_ok=True)
    result = {"schema_version": 1, "complete": False, "passed": False,
              "errors": ["El escaneo no pudo iniciarse."], "findings": [], "coverage": None,
              "scan_ok": False, "auth_ok": False}
    prepared = False
    try:
        with tempfile.TemporaryDirectory(prefix="fleetsec-zap-", dir=os.environ.get("RUNNER_TEMP")) as directory:
            private = Path(directory)
            schema, token = prepare(private, base)
            prepared = True
            environment = dict(os.environ, ZAP_AUTH_HEADER="Authorization",
                               ZAP_AUTH_HEADER_VALUE=f"Bearer {token}", ZAP_AUTH_HEADER_SITE=staging_host(base))
            name = "fleetsec-zap-" + uuid.uuid4().hex
            network = os.environ.get("ZAP_DOCKER_NETWORK", "host")
            if network != "host" and not re.fullmatch(r"container:fleetsec-staging-[0-9a-f]{32}", network):
                raise ValueError("Red ZAP invalida.")
            uid, gid = getattr(os, 'getuid', lambda: 1000)(), getattr(os, 'getgid', lambda: 1000)()
            command = ["docker", "run", "--rm", "--name", name, "--network", network,
                       "--user", f"{uid}:{gid}", "-e", "HOME=/tmp",
                       "-e", "ZAP_AUTH_HEADER", "-e", "ZAP_AUTH_HEADER_VALUE", "-e", "ZAP_AUTH_HEADER_SITE",
                       "-v", f"{private.resolve()}:/zap/wrk:rw", ZAP_IMAGE,
                       "zap.sh", "-cmd", "-silent", "-dir", "/tmp/zap-home", "-autorun", "/zap/wrk/plan.yaml"]
            # Logs, plan y HAR pueden contener tokens; nunca se publican.
            with (private / "zap.log").open("w", encoding="utf-8") as log:
                try:
                    execution = subprocess.run(command, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=SCAN_TIMEOUT_SECONDS)
                    scan_ok = execution.returncode == 0
                except subprocess.TimeoutExpired:
                    scan_ok = False
                finally:
                    subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30)
            status, identity = request_json(base, "/api/me/", token=token)
            auth_ok = status == 200 and identity.get("username") == os.environ["STAGING_DAST_USERNAME"] and identity.get("roles") == ["Analista"]
            def read(name):
                path = private / name
                return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
            result = evaluate(schema, read("coverage.har"), read("zap.json"), base, token,
                              scan_ok=scan_ok, auth_ok=auth_ok,
                              evidence=json.loads((ROOT / "security/zap/severity-evidence.json").read_text(encoding="utf-8")))
            if not (private / "zap.html").is_file() or not (private / "zap.html").stat().st_size:
                result["complete"] = result["passed"] = False
                result["errors"].append("ZAP no genero el informe HTML.")
    except Exception as error:
        # El texto de excepciones HTTP/subprocess podria contener secretos.
        result["complete"] = result["passed"] = False
        result["errors"] = [f"Fallo de ejecucion DAST ({type(error).__name__})."]
    result["commit"] = os.environ["STAGING_COMMIT"]
    result["image"] = ZAP_IMAGE
    if os.environ.get("FLEETSEC_IMAGE_ID"):
        result["application_image_id"] = os.environ["FLEETSEC_IMAGE_ID"]
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    save_report(output.with_name("coverage.json"), result["coverage"], commit=result["commit"])
    write_safe_html(output.with_suffix(".html"), result)
    print(json.dumps({"complete": result["complete"], "coverage": result["coverage"], "errors": result["errors"]}))
    # Las Issues se procesan antes de aplicar el gate final, incluso si hay HIGH.
    # Conservar el fallo de ejecucion aunque existan informes parciales. El
    # workflow procesa sus Issues y el gate con always(), sin ocultar este fallo.
    return 0 if prepared and result["complete"] else 1


def gate():
    raise SystemExit(gate_main([]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("run", "gate", "image"))
    action = parser.parse_args().command
    if action == "image":
        print(ZAP_IMAGE)
    elif action == "gate":
        gate()
    else:
        raise SystemExit(run_scan())
