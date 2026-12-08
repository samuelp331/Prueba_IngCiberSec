import hashlib
import json
import math
import re
import sys
from datetime import date
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


ROOT = Path(__file__).resolve().parents[1]


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                stop("Informe con claves JSON duplicadas.")
            result[key] = value
        return result
    def invalid_constant(value):
        stop("Informe con numeros JSON no finitos.")
    return json.loads(Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=unique, parse_constant=invalid_constant)


class GateFailure(ValueError):
    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


def stop(message, code=2):
    raise GateFailure(message, code)


def sast_inventory():
    inventory = set()
    for folder in ("config", "fleetsec"):
        for path in (ROOT / folder).rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(ROOT.resolve()):
                stop("SAST no admite fuentes enlazadas fuera del inventario.")
            inventory.add(path.relative_to(ROOT).as_posix())
    if not inventory:
        stop("Inventario SAST vacio.")
    return inventory


def sast_gate(report_path):
    report = read_json(report_path)

    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        stop("SAST bloqueado: falta una lista explicita de resultados.")
    if not isinstance(report.get("errors"), list) or report["errors"]:
        stop("SAST bloqueado: Semgrep reportó errores de análisis.")

    scanned = report.get("paths", {}).get("scanned")
    if not isinstance(scanned, list) or any(not isinstance(p, str) for p in scanned):
        stop("SAST bloqueado: inventario analizado invalido.")
    inventory = sast_inventory()
    if set(scanned) != inventory or len(scanned) != len(set(scanned)):
        stop("SAST bloqueado: archivos omitidos, inexistentes o duplicados.")
    if report.get("skipped_rules") != []:
        stop("SAST bloqueado: reglas omitidas o estado de reglas ausente.")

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

    for finding in report["results"]:
        raw_severity = finding["extra"]["severity"].upper()
        severity = aliases.get(raw_severity, raw_severity)

        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            stop(f"Severidad SAST no reconocida: {raw_severity}")

        relative_path = finding["path"]
        if relative_path not in inventory:
            stop("Hallazgo SAST fuera del inventario analizado.")
        source_path = (ROOT / relative_path).resolve()

        if not source_path.is_relative_to(ROOT):
            stop("Ruta de hallazgo fuera del repositorio.")

        lines = source_path.read_text(encoding="utf-8").splitlines()
        start = finding["start"]["line"]
        end = finding["end"]["line"]
        if type(start) is not int or type(end) is not int or not 1 <= start <= end <= len(lines):
            stop("Rango de lineas SAST invalido.")
        if severity not in {"HIGH", "CRITICAL"}:
            continue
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
        stop(f"SAST rechazado: {blocked} hallazgos HIGH/CRITICAL.", code=1)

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
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2 or not isinstance(report.get("Results"), list):
        stop("SCA bloqueado: informe Trivy ausente o invalido.")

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
        # Entregable 02: la app VAPT es vulnerable a proposito en su codigo, no en sus
        # dependencias; su lockfile se somete a los mismos umbrales que la app principal.
        "vapt/requirements.txt": {
            "direct": direct_dependencies(ROOT / "vapt/requirements.in"),
            "expected": locked_packages(ROOT / "vapt/requirements.txt"),
        },
    }

    seen = {scope: set() for scope in scopes}
    seen_targets = set()
    blocked = []

    for result in report["Results"]:
        target = result.get("Target", "").replace("\\", "/")
        scope = next(
            (
                name for name in scopes
                if target == name or target.endswith("/" + name)
            ),
            None,
        )

        if scope is None or scope in seen_targets or result.get("Type") != "pip" or result.get("Class") != "lang-pkgs":
            stop("SCA bloqueado: destino desconocido, duplicado o de otro analizador.")
        seen_targets.add(scope)

        policy = scopes[scope]

        if not isinstance(result.get("Packages"), list):
            stop("SCA bloqueado: falta inventario de paquetes.")
        for package in result["Packages"]:
            seen[scope].add(
                (
                    canonicalize_name(package["Name"]),
                    package["Version"],
                )
            )

        vulnerabilities = result.get("Vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            stop("SCA bloqueado: lista de vulnerabilidades invalida.")
        for vulnerability in vulnerabilities:
            package = canonicalize_name(vulnerability["PkgName"])
            if (package, vulnerability.get("InstalledVersion")) not in policy["expected"]:
                stop("SCA bloqueado: vulnerabilidad con paquete o relacion desconocida.")
            direct = package in policy["direct"]
            threshold = 8.0 if direct else 9.0

            ratings = vulnerability.get("CVSS")
            if not isinstance(ratings, dict):
                stop("SCA bloqueado: falta CVSSv3.")
            scores = []
            for value in ratings.values():
                if not isinstance(value, dict):
                    stop("SCA bloqueado: CVSS invalido.")
                score = value.get("V3Score")
                if score is not None:
                    if type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 10:
                        stop("SCA bloqueado: puntuacion CVSSv3 invalida.")
                    scores.append(score)

            identifier = vulnerability["VulnerabilityID"]
            relation = "directa" if direct else "indirecta"

            if not scores:
                stop("SCA bloqueado: sin CVSSv3; requiere revision.")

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
        if policy["expected"] != seen[scope]:
            stop("SCA bloqueado: inventario distinto de los lockfiles.")
        if not policy["direct"] <= {name for name, _ in policy["expected"]}:
            stop("SCA bloqueado: dependencia directa sin version bloqueada.")

    if blocked:
        stop("SCA rechazado:\n" + "\n".join(blocked), code=1)

    print("SCA aprobado.")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) != 2 or args[0] not in {"sast", "sca"}:
            stop("Uso: python security/gate.py sast|sca reporte.json")
        (sast_gate if args[0] == "sast" else sca_gate)(args[1])
        return 0
    except GateFailure as error:
        print(str(error))
        return error.code
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("Analisis rechazado: evidencia ausente o invalida.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
