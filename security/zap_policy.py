"""Politica DAST: cobertura real, hallazgos saneados y bloqueo explicito."""
import re
from urllib.parse import urlsplit

try:
    from .zap.coverage import METHODS, coverage, operations, template_for
    from .zap.severity import classify
    from .zap.presentation import fingerprint, safe_parameter
except ImportError:
    from zap.coverage import METHODS, coverage, operations, template_for
    from zap.severity import classify
    from zap.presentation import fingerprint, safe_parameter


def findings(report, schema, base):
    if not isinstance(report, dict) or not isinstance(report.get("site"), list) or not report["site"]:
        raise ValueError("Informe ZAP ausente o invalido.")
    target = urlsplit(base)
    results = {}
    risks = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}
    for site in report["site"]:
        origin = urlsplit(site["@name"])
        if (origin.scheme, origin.netloc) != (target.scheme, target.netloc):
            raise ValueError("El informe contiene un destino fuera de staging.")
        if not isinstance(site.get("alerts"), list):
            raise ValueError("Falta la lista de alertas ZAP.")
        for alert in site["alerts"]:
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
                identity = {"rule": rule, "method": method, "path": path or "(fuera del contrato)",
                            "parameter": safe_parameter(instance.get("param", ""), schema)}
                digest = fingerprint(identity)
                finding = {**identity, "risk": risk, "native_risk": risk, "fingerprint": digest,
                           "reference": f"https://www.zaproxy.org/docs/alerts/{rule}/"}
                old = results.get(digest)
                if not old or list(risks.values()).index(risk) > list(risks.values()).index(old["risk"]):
                    results[digest] = finding
    return sorted(results.values(), key=lambda item: item["fingerprint"])


def evaluate(schema, har, report, base, token, *, scan_ok, auth_ok, evidence=None):
    result = {"schema_version": 1, "complete": False, "passed": False,
              "errors": [], "findings": [], "coverage": None,
              "scan_ok": scan_ok is True, "auth_ok": auth_ok is True}
    if not scan_ok:
        result["errors"].append("ZAP no termino correctamente (error, advertencia o timeout).")
    if not auth_ok:
        result["errors"].append("La identidad JWT no se mantuvo valida al terminar.")
    try:
        result["coverage"] = coverage(schema, har, base, token)
        result["findings"] = classify(findings(report, schema, base), [] if evidence is None else evidence)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        result["errors"].append(f"Evidencia DAST invalida: {type(error).__name__}")
        return result
    result["complete"] = scan_ok and auth_ok
    if not result["coverage"]["passed"]:
        result["errors"].append("Cobertura OpenAPI inferior al 80%.")
    if any(item["risk"] in {"HIGH", "CRITICAL"} for item in result["findings"]):
        result["errors"].append("Hay hallazgos HIGH/CRITICAL.")
    result["passed"] = not result["errors"]
    return result
