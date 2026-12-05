"""Gate DAST: falla cerrado ante evidencia invalida o politica incumplida."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

import yaml

try:
    from .coverage import operations
    from .severity import classify
except ImportError:
    from coverage import operations
    from severity import classify

ROOT = Path(__file__).resolve().parents[2]


def check(summary, *, commit, inventory, evidence):
    """Recalcular decisiones; no confiar solamente en el indicador passed."""
    if not isinstance(summary, dict) or summary.get("schema_version") != 1:
        raise ValueError("Informe DAST invalido.")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit) or summary.get("commit") != commit:
        raise ValueError("El informe no corresponde al commit esperado.")
    for field in ("scan_ok", "auth_ok", "complete", "passed"):
        if type(summary.get(field)) is not bool:
            raise ValueError("Falta estado explicito del analisis.")
    if not isinstance(summary.get("errors"), list) or any(not isinstance(e, str) for e in summary["errors"]):
        raise ValueError("Lista de errores invalida.")
    measured = summary["coverage"]
    if not isinstance(measured, dict) or measured.get("evidence_valid") is not True:
        raise ValueError("Falta evidencia de trafico valida.")
    total, covered = measured["total"], measured["covered"]
    if type(total) is not int or type(covered) is not int or not 0 <= covered <= total or total == 0:
        raise ValueError("Inventario o recuento de cobertura invalido.")
    covered_ops, missing = measured["operations"], measured["missing"]
    for group in (covered_ops, missing):
        if not isinstance(group, list) or any(not isinstance(op, str) for op in group) or len(set(group)) != len(group):
            raise ValueError("Operaciones invalidas o duplicadas.")
    if (len(covered_ops) != covered or len(missing) + covered != total
            or set(covered_ops) & set(missing) or set(covered_ops + missing) != set(inventory)):
        raise ValueError("La cobertura no corresponde al contrato OpenAPI.")
    coverage_ok = covered * 100 >= total * 80
    if measured.get("percent") != round(100 * covered / total, 2) or measured.get("passed") is not coverage_ok:
        raise ValueError("Porcentaje de cobertura inconsistente.")
    findings = summary["findings"]
    if not isinstance(findings, list):
        raise ValueError("Lista de hallazgos invalida.")
    seen = set()
    for finding in findings:
        identity = {key: finding[key] for key in ("rule", "method", "path")}
        fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        if finding["fingerprint"] != fingerprint or fingerprint in seen:
            raise ValueError("Identidad de hallazgo invalida o duplicada.")
        seen.add(fingerprint)
    if classify(findings, evidence) != findings:
        raise ValueError("Severidad sin evidencia revisada o clasificacion inconsistente.")
    reasons = []
    if not summary["auth_ok"]:
        reasons.append("Autenticacion fallida.")
    if not summary["scan_ok"] or not summary["complete"]:
        reasons.append("Analisis incompleto.")
    if not coverage_ok:
        reasons.append("Cobertura OpenAPI inferior al 80%.")
    for severity in ("HIGH", "CRITICAL"):
        count = sum(item["risk"] == severity for item in findings)
        if count:
            reasons.append(f"Hallazgos {severity}: {count}.")
    if summary["errors"] or not summary["passed"]:
        reasons.append("El analisis notifico errores o rechazo.")
    return reasons


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", nargs="?", default=str(ROOT / "reports/dast.json"))
    args = parser.parse_args(argv)
    try:
        summary = json.loads(Path(args.report).read_text(encoding="utf-8"))
        schema = yaml.safe_load((ROOT / "security/openapi.yaml").read_text(encoding="utf-8"))
        evidence = json.loads((ROOT / "security/zap/severity-evidence.json").read_text(encoding="utf-8"))
        inventory = {f"{method} {path}" for method, path in operations(schema)}
        reasons = check(summary, commit=os.environ.get("STAGING_COMMIT") or os.environ.get("GITHUB_SHA"),
                        inventory=inventory, evidence=evidence)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError):
        # No publicar texto arbitrario del informe ni excepciones con secretos.
        reasons = ["Informe DAST, contrato, commit o evidencia de severidad invalido."]
    if reasons:
        print("DAST rechazado: " + " ".join(reasons))
        return 1
    print("DAST aprobado: autenticado, completo, cobertura >= 80% y sin HIGH/CRITICAL.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
