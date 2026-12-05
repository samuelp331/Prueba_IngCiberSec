"""Politica DAST: cobertura real, hallazgos saneados y bloqueo explicito."""
import hashlib
import json
import re
from urllib.parse import urlsplit

METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


def operations(schema):
    result = {}
    for path, item in schema.get("paths", {}).items():
        for method, operation in item.items():
            if method in METHODS:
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
    target = urlsplit(base)
    covered = set()
    entries = har.get("log", {}).get("entries")
    if not isinstance(entries, list):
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
        if status.startswith("2") and (status in declared or "2XX" in declared):
            covered.add(key)
    return {
        "total": len(expected), "covered": len(covered),
        "percent": round(100 * len(covered) / len(expected), 2),
        "passed": len(covered) * 100 >= len(expected) * 80,
        "operations": [f"{method} {path}" for method, path in sorted(covered)],
        "missing": [f"{method} {path}" for method, path in sorted(set(expected) - covered)],
    }


def findings(report, schema, base):
    if "site" not in report or not isinstance(report["site"], list):
        raise ValueError("Informe ZAP ausente o invalido.")
    target = urlsplit(base)
    results = {}
    risks = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}
    for site in report["site"]:
        origin = urlsplit(site["@name"])
        if (origin.scheme, origin.netloc) != (target.scheme, target.netloc):
            raise ValueError("El informe contiene un destino fuera de staging.")
        for alert in site.get("alerts", []):
            risk = risks.get(str(alert["riskcode"]))
            if risk is None:
                raise ValueError("Severidad ZAP desconocida.")
            rule = str(alert["pluginid"])
            if not re.fullmatch(r"\d+", rule):
                raise ValueError("Identificador ZAP invalido.")
            for instance in alert.get("instances", []) or [{}]:
                path = template_for(urlsplit(instance.get("uri", base)).path, schema["paths"])
                method = instance.get("method", "UNKNOWN").upper()
                if method.lower() not in METHODS:
                    method = "UNKNOWN"
                # Nunca publicar query strings, payloads, cabeceras o evidencia cruda.
                identity = {"rule": rule, "method": method, "path": path or "(fuera del contrato)"}
                fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
                finding = {**identity, "risk": risk, "fingerprint": fingerprint,
                           "reference": f"https://www.zaproxy.org/docs/alerts/{rule}/"}
                old = results.get(fingerprint)
                if not old or list(risks.values()).index(risk) > list(risks.values()).index(old["risk"]):
                    results[fingerprint] = finding
    return sorted(results.values(), key=lambda item: item["fingerprint"])


def evaluate(schema, har, report, base, token, *, scan_ok, auth_ok):
    result = {"schema_version": 1, "complete": False, "passed": False,
              "errors": [], "findings": [], "coverage": None}
    if not scan_ok:
        result["errors"].append("ZAP no termino correctamente (error, advertencia o timeout).")
    if not auth_ok:
        result["errors"].append("La identidad JWT no se mantuvo valida al terminar.")
    try:
        result["coverage"] = coverage(schema, har, base, token)
        result["findings"] = findings(report, schema, base)
    except (KeyError, TypeError, ValueError) as error:
        result["errors"].append(f"Evidencia DAST invalida: {type(error).__name__}")
        return result
    result["complete"] = scan_ok and auth_ok
    if not result["coverage"]["passed"]:
        result["errors"].append("Cobertura OpenAPI inferior al 80%.")
    if any(item["risk"] in {"HIGH", "CRITICAL"} for item in result["findings"]):
        result["errors"].append("Hay hallazgos HIGH/CRITICAL.")
    result["passed"] = not result["errors"]
    return result
