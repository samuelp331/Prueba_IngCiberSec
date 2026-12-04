import hashlib
import json
import re
import sys
from datetime import date
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


ROOT = Path(__file__).resolve().parents[1]


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def stop(message):
    raise SystemExit(message)


def sast_gate(report_path):
    report = read_json(report_path)

    if report.get("errors"):
        stop("SAST bloqueado: Semgrep reportó errores de análisis.")

    if not report.get("paths", {}).get("scanned"):
        stop("SAST bloqueado: no hay archivos analizados.")

    exceptions = read_json(ROOT / "security/sast-exceptions.json")

    if not isinstance(exceptions, list):
        stop("El archivo de excepciones debe contener una lista.")

    approved = set()

    for item in exceptions:
        for field in ("fingerprint", "razon", "fecha", "responsable"):
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                stop(f"Excepción inválida: falta {field}.")

        if not re.fullmatch(r"[0-9a-f]{64}", item["fingerprint"]):
            stop("Excepción inválida: fingerprint incorrecto.")

        exception_date = date.fromisoformat(item["fecha"])

        if exception_date > date.today():
            stop("Excepción inválida: fecha futura.")

        if item["fingerprint"] in approved:
            stop("Excepción duplicada.")

        approved.add(item["fingerprint"])

    blocked = 0

    # Compatibilidad con severidades antiguas de Semgrep.
    aliases = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
        "INVENTORY": "LOW",
        "EXPERIMENT": "LOW",
    }

    for finding in report.get("results", []):
        raw_severity = finding["extra"]["severity"].upper()
        severity = aliases.get(raw_severity, raw_severity)

        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            stop(f"Severidad SAST no reconocida: {raw_severity}")

        if severity not in {"HIGH", "CRITICAL"}:
            continue

        relative_path = finding["path"]
        source_path = (ROOT / relative_path).resolve()

        if not source_path.is_relative_to(ROOT):
            stop("Ruta de hallazgo fuera del repositorio.")

        lines = source_path.read_text(encoding="utf-8").splitlines()
        start = finding["start"]["line"]
        end = finding["end"]["line"]
        snippet = "\n".join(lines[start - 1:end])

        identity = {
            "rule": finding["check_id"],
            "path": relative_path,
            "snippet": snippet,
        }

        fingerprint = hashlib.sha256(
            json.dumps(identity, sort_keys=True).encode("utf-8")
        ).hexdigest()

        accepted = fingerprint in approved
        status = "EXCEPCIÓN DOCUMENTADA" if accepted else "BLOQUEADO"

        print(
            f"{status}: {severity} {finding['check_id']} "
            f"{relative_path}:{start}\n"
            f"fingerprint={fingerprint}"
        )

        if not accepted:
            blocked += 1

    if blocked:
        stop(f"SAST rechazado: {blocked} hallazgos HIGH/CRITICAL.")

    print("SAST aprobado.")


def direct_dependencies(path):
    names = set()

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        # En este MVP, requirements-dev.in incluye requirements.in.
        if line == "-r requirements.in":
            continue

        # Las restricciones fijan versiones, no dependencias directas.
        if line == "-c requirements.txt":
            continue

        if line.startswith("-"):
            stop(f"Directiva no soportada en {path}: {line}")

        requirement = Requirement(line)
        names.add(canonicalize_name(requirement.name))

    return names


def locked_packages(path):
    packages = set()

    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(
            r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;\\]+)", line
        )
        if match:
            packages.add(
                (canonicalize_name(match.group(1)), match.group(2))
            )

    if not packages:
        stop(f"No se encontraron paquetes fijados en {path}")

    return packages


def sca_gate(report_path):
    report = read_json(report_path)

    runtime_direct = direct_dependencies(ROOT / "requirements.in")
    dev_direct = runtime_direct | direct_dependencies(
        ROOT / "requirements-dev.in"
    )

    scopes = {
        "runtime/requirements.txt": {
            "direct": runtime_direct,
            "expected": locked_packages(ROOT / "requirements.txt"),
        },
        "development/requirements.txt": {
            "direct": dev_direct,
            "expected": locked_packages(ROOT / "requirements-dev.txt"),
        },
    }

    seen = {scope: set() for scope in scopes}
    blocked = []

    for result in report.get("Results", []):
        target = result.get("Target", "").replace("\\", "/")
        scope = next(
            (
                name for name in scopes
                if target == name or target.endswith("/" + name)
            ),
            None,
        )

        if scope is None:
            continue

        policy = scopes[scope]

        for package in result.get("Packages", []):
            seen[scope].add(
                (
                    canonicalize_name(package["Name"]),
                    package["Version"],
                )
            )

        for vulnerability in result.get("Vulnerabilities", []):
            package = canonicalize_name(vulnerability["PkgName"])
            direct = package in policy["direct"]
            threshold = 8.0 if direct else 9.0

            scores = [
                float(value["V3Score"])
                for value in (vulnerability.get("CVSS") or {}).values()
                if value.get("V3Score") is not None
            ]

            identifier = vulnerability["VulnerabilityID"]
            relation = "directa" if direct else "indirecta"

            if not scores:
                blocked.append(
                    f"{scope}: {package} {identifier}: "
                    "sin CVSSv3; requiere revisión."
                )
                continue

            if any(score < 0 or score > 10 for score in scores):
                stop("SCA bloqueado: puntuación CVSSv3 inválida.")

            # Política conservadora: máximo CVSSv3 disponible.
            score = max(scores)

            print(
                f"{scope}: {package} {identifier} "
                f"{relation} CVSSv3={score} umbral={threshold}"
            )

            if score >= threshold:
                blocked.append(
                    f"{package} {identifier}: "
                    f"{score} >= {threshold} ({relation})"
                )

    for scope, policy in scopes.items():
        missing = policy["expected"] - seen[scope]

        if missing:
            blocked.append(
                f"Cobertura incompleta en {scope}: {sorted(missing)}"
            )

    if blocked:
        stop("SCA rechazado:\n" + "\n".join(blocked))

    print("SCA aprobado.")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in {"sast", "sca"}:
        stop("Uso: python security/gate.py sast|sca reporte.json")

    if sys.argv[1] == "sast":
        sast_gate(sys.argv[2])
    else:
        sca_gate(sys.argv[2])
