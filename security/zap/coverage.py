"""Cobertura OpenAPI a partir de trafico HAR autenticado de ZAP."""
import argparse
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

import yaml

METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


def operations(schema):
    if not isinstance(schema, dict) or not isinstance(schema.get("paths"), dict):
        raise ValueError("OpenAPI sin inventario valido.")
    result = {}
    for path, item in schema.get("paths", {}).items():
        if not isinstance(item, dict) or "$ref" in item:
            raise ValueError("Resolver referencias de rutas antes de medir cobertura.")
        for method, operation in item.items():
            if method in METHODS:
                if not isinstance(operation, dict) or not isinstance(operation.get("responses"), dict):
                    raise ValueError("Operacion sin respuestas declaradas.")
                result[(method.upper(), path)] = operation
    if not result:
        raise ValueError("OpenAPI sin operaciones.")
    return result


def template_for(path, paths):
    # Primero rutas literales: /items/search/ antes de /items/{id}/.
    for template in sorted(paths, key=lambda value: ("{" in value, value)):
        pattern = "[^/]+".join(re.escape(part) for part in re.split(r"\{[^{}]+\}", template))
        if re.fullmatch(pattern, path):
            return template
    return None


def coverage(schema, har, base, token):
    expected = operations(schema)
    if not isinstance(token, str) or not token.strip():
        raise ValueError("Falta JWT para verificar el trafico autenticado.")
    target = urlsplit(base)
    if target.scheme not in {"http", "https"} or not target.hostname or target.username or target.password:
        raise ValueError("Destino de cobertura invalido.")
    covered = set()
    entries = har.get("log", {}).get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("HAR ausente o invalido.")
    for entry in entries:
        request, response = entry["request"], entry["response"]
        url = urlsplit(request["url"])
        if (url.scheme, url.netloc) != (target.scheme, target.netloc):
            continue
        path = template_for(url.path, schema["paths"])
        key = (request["method"].upper(), path)
        if key not in expected:
            continue
        headers = {h["name"].lower(): h["value"] for h in request.get("headers", [])}
        if headers.get("authorization") != f"Bearer {token}":
            continue
        status = str(response["status"])
        declared = expected[key].get("responses", {})
        if re.fullmatch(r"2\d\d", status) and (status in declared or "2XX" in declared):
            covered.add(key)
    return {
        "evidence_valid": True,
        "total": len(expected), "covered": len(covered),
        "percent": round(100 * len(covered) / len(expected), 2),
        "passed": len(covered) * 100 >= len(expected) * 80,
        "operations": [f"{method} {path}" for method, path in sorted(covered)],
        "missing": [f"{method} {path}" for method, path in sorted(set(expected) - covered)],
    }


def save_report(output, measurement, *, commit=None):
    report = dict(measurement) if measurement is not None else {
        "evidence_valid": False, "passed": False, "total": None,
        "covered": 0, "percent": None, "operations": [], "missing": [],
        "errors": ["No se pudo medir la cobertura: falta inventario o evidencia valida."],
    }
    report["threshold_percent"] = 80
    if commit:
        report["commit"] = commit
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True)
    parser.add_argument("--har", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--token-env", default="ZAP_ACCESS_TOKEN")
    parser.add_argument("--output", default="reports/coverage.json")
    args = parser.parse_args(argv)
    measurement = None
    try:
        schema = yaml.safe_load(Path(args.spec).read_text(encoding="utf-8"))
        har = json.loads(Path(args.har).read_text(encoding="utf-8"))
        measurement = coverage(schema, har, args.base_url, os.environ[args.token_env])
    except (OSError, KeyError, ValueError, TypeError, AttributeError, yaml.YAMLError):
        # No imprimir excepciones que puedan incluir contenido del HAR o JWT.
        pass
    report = save_report(args.output, measurement)
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
