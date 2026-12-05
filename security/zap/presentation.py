"""Identidades estables y texto publicable sin copiar contenido del trafico."""
import hashlib
import json
import re

FIELDS = ("rule", "method", "path", "parameter")
OUTSIDE = "(fuera del contrato)"


def fingerprint(finding):
    identity = {key: finding[key] for key in FIELDS}
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def parameter_names(schema):
    names = {"Authorization", "Content-Type", "Content-Security-Policy", "X-Frame-Options",
             "X-Content-Type-Options", "Cookie", "Set-Cookie"}

    def visit(value):
        if isinstance(value, dict):
            properties = value.get("properties", {})
            if isinstance(properties, dict):
                names.update(properties)
            for parameter in value.get("parameters", []):
                if isinstance(parameter, dict) and isinstance(parameter.get("name"), str):
                    names.add(parameter["name"])
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(schema)
    return {name for name in names if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name)}


def safe_parameter(raw, schema):
    if not isinstance(raw, str):
        raise ValueError("Parametro ZAP invalido.")
    if not raw or raw in parameter_names(schema):
        return raw
    # Nombres no declarados pueden contener valores o payloads. Se distinguen
    # por su hash, sin copiarlos al artefacto o a GitHub.
    return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


def public_finding(finding, schema):
    identity = {key: finding[key] for key in FIELDS}
    if not isinstance(identity["rule"], str) or not re.fullmatch(r"\d{1,10}", identity["rule"]):
        raise ValueError("Regla invalida.")
    if identity["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "UNKNOWN"}:
        raise ValueError("Metodo invalido.")
    if identity["path"] != OUTSIDE and identity["path"] not in schema["paths"]:
        raise ValueError("Ruta no declarada.")
    parameter = identity["parameter"]
    if not isinstance(parameter, str) or (parameter and parameter not in parameter_names(schema)
                                         and not re.fullmatch(r"sha256:[0-9a-f]{64}", parameter)):
        raise ValueError("Parametro no saneado.")
    digest = fingerprint(identity)
    if finding["fingerprint"] != digest:
        raise ValueError("Huella inconsistente.")
    description, solution = guidance(identity["rule"])
    return {**identity, "fingerprint": digest, "description": description, "solution": solution,
            "reference": f"https://www.zaproxy.org/docs/alerts/{identity['rule']}/"}


def guidance(rule):
    # Texto controlado por el repositorio; nunca desc/solution/evidence del
    # informe crudo, que pueden contener respuestas o credenciales reflejadas.
    if rule == "10038":
        return ("ZAP detecto una incidencia en la politica Content-Security-Policy.",
                "Revisar las cabeceras CSP de esta operacion y definir una politica restrictiva "
                "adecuada al contenido servido; comprobar la variante de la regla y repetir DAST.")
    if rule == "40018":
        return ("ZAP detecto indicios de una posible inyeccion SQL.",
                "Usar consultas parametrizadas u ORM, evitar concatenar entradas en SQL y limitar "
                "los permisos de la cuenta de base de datos. Validar la correccion con DAST.")
    return (f"ZAP detecto un hallazgo de la regla {rule} en la operacion y parametro indicados.",
            "Revisar la causa y la remediacion especifica en la referencia oficial de la regla, "
            "corregir la operacion afectada y repetir el analisis para confirmar su resolucion.")
