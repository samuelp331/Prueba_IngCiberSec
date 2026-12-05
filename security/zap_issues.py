"""Crea o actualiza Issues MEDIUM a partir del resumen saneado, nunca del HAR."""
import json
import os
from pathlib import Path
import re
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

LABEL = "security/medium"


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
            if error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
            time.sleep(2 ** attempt)


def publish(summary, api=github):
    if summary.get("schema_version") != 1 or summary.get("commit") != os.environ["GITHUB_SHA"]:
        raise ValueError("El resumen DAST no corresponde al commit actual.")
    medium = [item for item in summary["findings"] if item["risk"] == "MEDIUM"]
    if not medium:
        print("Sin hallazgos MEDIUM para registrar.")
        return
    try:
        api("GET", "labels/" + quote(LABEL, safe=""))
    except HTTPError as error:
        if error.code != 404:
            raise
        try:
            api("POST", "labels", {"name": LABEL, "color": "FBCA04", "description": "Hallazgos DAST de severidad MEDIUM"})
        except HTTPError as creation_error:
            if creation_error.code != 422:
                raise
            api("GET", "labels/" + quote(LABEL, safe=""))
    existing = []
    page = 1
    while True:
        batch = api("GET", f"issues?state=all&labels={quote(LABEL, safe='')}&per_page=100&page={page}")
        existing.extend(item for item in batch if "pull_request" not in item)
        if len(batch) < 100:
            break
        page += 1
    run = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    for finding in medium:
        marker = f"<!-- fleetsec-dast:{finding['fingerprint']} -->"
        body = (
            f"{marker}\nHallazgo MEDIUM de OWASP ZAP.\n\n"
            f"- Regla: {finding['rule']}\n- Operacion: `{finding['method']} {finding['path']}`\n"
            f"- Referencia y remediacion: {finding['reference']}\n"
            f"- Commit: `{summary['commit']}`\n- Ejecucion: {run}\n\n"
            "Consultar el artefacto dast para cobertura y estado del escaneo. "
            "No se incluyen credenciales, payloads ni trafico crudo."
        )
        issue = next((item for item in existing if marker in (item.get("body") or "")), None)
        if issue:
            api("PATCH", f"issues/{issue['number']}", {"body": body, "state": "open"})
        else:
            created = api("POST", "issues", {"title": f"[DAST MEDIUM] ZAP {finding['rule']} - {finding['method']} {finding['path']}",
                                              "body": body, "labels": [LABEL]})
            existing.append(created)
    print(f"Issues MEDIUM procesadas: {len(medium)}.")


if __name__ == "__main__":
    try:
        publish(json.loads(Path("reports/dast.json").read_text()))
    except Exception as error:
        raise SystemExit(f"No se pudieron registrar Issues DAST ({type(error).__name__}).") from None
