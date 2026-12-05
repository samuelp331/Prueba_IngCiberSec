"""Elevaciones revisadas por hallazgo; nunca rebajar la severidad de ZAP.

severity-evidence.json es una lista de registros con fingerprint, vector,
reference (URL HTTPS de evidencia saneada), rationale, reviewer y reviewed_at
(AAAA-MM-DD). La revision debe justificar las ocho metricas para esa operacion;
un CWE o el nombre de una regla, por si solos, no justifican un vector.
No guardar JWT, payloads ni respuestas sensibles en este archivo.
"""
from datetime import date
import re
from urllib.parse import urlsplit

RISKS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def base_score(vector):
    """CVSS 3.1 Base, ecuaciones y Roundup del apendice A de FIRST.

    https://www.first.org/cvss/v3-1/specification-document
    Solo se admiten las ocho metricas Base, sin temporales/ambientales.
    """
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError("Se requiere un vector Base CVSS 3.1.")
    parts = vector.split("/")[1:]
    metrics = dict(part.split(":") for part in parts)
    values = {
        "AV": {"N": .85, "A": .62, "L": .55, "P": .2},
        "AC": {"L": .77, "H": .44},
        "PR": {"N": .85, "L": .62, "H": .27},
        "UI": {"N": .85, "R": .62},
        "S": {"U": 0, "C": 1},
        "C": {"N": 0, "L": .22, "H": .56},
        "I": {"N": 0, "L": .22, "H": .56},
        "A": {"N": 0, "L": .22, "H": .56},
    }
    if len(parts) != 8 or metrics.keys() != values.keys():
        raise ValueError("Vector Base incompleto o con metricas duplicadas.")
    if any(value not in values[key] for key, value in metrics.items()):
        raise ValueError("Valor CVSS invalido.")
    changed = metrics["S"] == "C"
    if changed:
        values["PR"] = {"N": .85, "L": .68, "H": .5}
    weights = {key: values[key][value] for key, value in metrics.items()}
    iss = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weights["AV"] * weights["AC"] * weights["PR"] * weights["UI"]
    raw = min((1.08 if changed else 1) * (impact + exploitability), 10)
    integer = round(raw * 100000)
    return integer / 100000 if integer % 10000 == 0 else (integer // 10000 + 1) / 10


def classify(findings, evidence):
    if not isinstance(evidence, list):
        raise ValueError("La evidencia de severidades debe ser una lista.")
    reviewed = {}
    for record in evidence:
        fields = ("fingerprint", "vector", "reference", "rationale", "reviewer", "reviewed_at")
        if not isinstance(record, dict) or any(not isinstance(record.get(k), str) or not record[k].strip() for k in fields):
            raise ValueError("Revision de severidad incompleta.")
        fingerprint = record["fingerprint"]
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or fingerprint in reviewed:
            raise ValueError("Fingerprint invalido o duplicado.")
        reference = urlsplit(record["reference"])
        if reference.scheme != "https" or not reference.hostname or reference.username or reference.password:
            raise ValueError("La evidencia requiere una referencia HTTPS sin credenciales.")
        if date.fromisoformat(record["reviewed_at"]) > date.today():
            raise ValueError("Fecha de revision futura.")
        reviewed[fingerprint] = {**record, "score": base_score(record["vector"])}
    output = []
    for finding in findings:
        native = finding["native_risk"]
        if native not in RISKS[:-1]:
            raise ValueError("Severidad nativa ZAP invalida.")
        item = {k: v for k, v in finding.items() if k != "severity_evidence"}
        item["risk"] = native
        record = reviewed.get(item["fingerprint"])
        if record:
            score = record["score"]
            rated = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "INFO"
            item["risk"] = max((native, rated), key=RISKS.index)
            item["severity_evidence"] = record
        output.append(item)
    return output
