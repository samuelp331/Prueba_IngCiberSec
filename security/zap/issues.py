"""Crea o actualiza Issues MEDIUM a partir del resumen saneado, nunca del HAR."""
import json
import argparse
import os
from pathlib import Path
import re
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

import yaml

try:
    from .presentation import public_finding
except ImportError:
    from presentation import public_finding

LABEL = "security/medium"
ROOT = Path(__file__).resolve().parents[2]


def github(method, path, data=None):
    repository = os.environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Repositorio invalido.")
    body = json.dumps(data).encode() if data is not None else None
    request = Request(f"https://api.github.com/repos/{repository}/{path}", data=body, method=method,
                      headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                               "Accept": "application/vnd.github+json", "Content-Type": "application/json",
                               "X-GitHub-Api-Version": "2022-11-28"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as response:
                return json.load(response)
        except HTTPError as error:
            error.close()
            # Una respuesta 5xx al crear una Issue puede llegar despues de haberla
            # creado. No repetir escrituras a ciegas: la siguiente ejecucion busca
            # primero su huella y asi evita duplicados tras errores ambiguos.
            if method != "GET" or error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
            time.sleep(2 ** attempt)


def publish(summary, api=github, *, schema=None):
    if summary.get("schema_version") != 1 or summary.get("commit") != os.environ["GITHUB_SHA"]:
        raise ValueError("El resumen DAST no corresponde al commit actual.")
    repository, run_id = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_RUN_ID"]
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
            or not re.fullmatch(r"\d+", run_id) or not re.fullmatch(r"[0-9a-f]{40}", summary["commit"])):
        raise ValueError("Contexto GitHub invalido.")
    if schema is None:
        schema = yaml.safe_load((ROOT / "security/openapi.yaml").read_text(encoding="utf-8"))
    # Validar todo antes de hacer escrituras. Descartar campos adicionales, incluso
    # descripciones y referencias recibidas: solo se publica texto del catalogo.
    medium = {item["fingerprint"]: public_finding(item, schema)
              for item in summary["findings"] if item["risk"] == "MEDIUM"}
    if not medium:
        print("Sin hallazgos MEDIUM para registrar.")
        return
    try:
        api("GET", "labels/" + quote(LABEL, safe=""))
    except HTTPError as error:
        error.close()
        if error.code != 404:
            raise
        try:
            api("POST", "labels", {"name": LABEL, "color": "FBCA04", "description": "Hallazgos DAST de severidad MEDIUM"})
        except HTTPError as creation_error:
            creation_error.close()
            if creation_error.code != 422:
                raise
            api("GET", "labels/" + quote(LABEL, safe=""))
    existing = []
    page = 1
    while True:
        # Buscar tambien Issues sin etiqueta: si alguien la retiro, restaurarla
        # sin crear un duplicado. Orden estable durante la paginacion.
        batch = api("GET", f"issues?state=all&sort=created&direction=asc&per_page=100&page={page}")
        existing.extend(item for item in batch if "pull_request" not in item)
        if len(batch) < 100:
            break
        page += 1
    run = f"https://github.com/{repository}/actions/runs/{run_id}"
    for finding in medium.values():
        marker = f"<!-- fleetsec-dast:{finding['fingerprint']} -->"
        body = (
            f"{marker}\nHallazgo MEDIUM de OWASP ZAP.\n\n"
            f"- Regla: {finding['rule']}\n- Operacion: `{finding['method']} {finding['path']}`\n"
            f"- Parametro: `{finding['parameter'] or '(sin parametro)'}`\n"
            f"\nDescripcion: {finding['description']}\n\nSolucion: {finding['solution']}\n\n"
            f"- Referencia y remediacion: {finding['reference']}\n"
            f"- Commit: `{summary['commit']}`\n- Ejecucion: {run}\n\n"
            "Consultar el artefacto dast para cobertura y estado del escaneo. "
            "No se incluyen credenciales, payloads ni trafico crudo."
        )
        issue = next((item for item in existing if marker in (item.get("body") or "")), None)
        if issue:
            api("PATCH", f"issues/{issue['number']}", {"body": body, "state": "open"})
            api("POST", f"issues/{issue['number']}/labels", {"labels": [LABEL]})
        else:
            created = api("POST", "issues", {"title": f"[DAST MEDIUM] ZAP {finding['rule']} - {finding['method']} {finding['path']}",
                                              "body": body, "labels": [LABEL]})
            existing.append(created)
    print(f"Issues MEDIUM procesadas: {len(medium)}.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", nargs="?", default=str(ROOT / "reports/dast.json"))
    args = parser.parse_args(argv)
    try:
        publish(json.loads(Path(args.report).read_text(encoding="utf-8")))
    except Exception as error:
        print(f"No se pudieron registrar Issues DAST ({type(error).__name__}).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
