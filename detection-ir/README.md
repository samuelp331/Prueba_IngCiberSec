# Entregable 04 — Detección de Amenazas y Respuesta a Incidentes

Artefactos de IR producidos sobre el escenario de breach activo de FleetSec
(detectado a T+02:00 UTC). El informe maestro es **[`IR_REPORT.md`](IR_REPORT.md)**
(también en PDF: [`IR_REPORT.pdf`](../IR_REPORT.pdf), en la raíz del repositorio).

## Contenido

| Requisito | Artefacto |
|-----------|-----------|
| A. IOCs documentados | [`threat-intel/IOCs.md`](threat-intel/IOCs.md) |
| A. Enriquecimiento de IP (VT/AbuseIPDB/Shodan/OTX) | [`threat-intel/ip_enrichment.md`](threat-intel/ip_enrichment.md) |
| A. Threat Intel Set (GuardDuty, TXT) | [`threat-intel/threat-intel-set.txt`](threat-intel/threat-intel-set.txt) |
| A. Carga del set (CLI / Terraform) | [`load_threatintelset_cli.md`](threat-intel/load_threatintelset_cli.md) · [`threatintelset.tf`](threat-intel/threatintelset.tf) |
| B. Reglas Sigma (4) | [`sigma/`](sigma/) |
| C4. Playbook de contención (AWS CLI + rollback) | [`playbook/containment_playbook.md`](playbook/containment_playbook.md) |
| C5. Mapeo MITRE ATT&CK v14 (9 técnicas) | [`IR_REPORT.md`](IR_REPORT.md) §5 |
| C6. RCA | [`IR_REPORT.md`](IR_REPORT.md) §6 |
| C7. Resumen ejecutivo CEO | [`IR_REPORT.md`](IR_REPORT.md) §1 |
| C8. Plan de remediación P1/P2/P3 | [`IR_REPORT.md`](IR_REPORT.md) §7 |

## Reglas Sigma

| Archivo | Detección | Nivel |
|---------|-----------|-------|
| `sigma/rule1_iam_admin_policy_offhours.yml` | AdministratorAccess a usuario IAM 00:00–06:00 UTC | high |
| `sigma/rule2_cloudtrail_deletetrail.yml` | DeleteTrail / tampering de logging | critical |
| `sigma/rule3_app_sqli.yml` | Patrones SQLi en query params | high |
| `sigma/rule4_s3_bulk_getobject.yml` | S3 bulk GetObject (>100 / 5 min) | high |

Las etiquetas ATT&CK de las reglas siguen la versión vigente que valida `sigma check`
(ATT&CK v20.1). El mapeo de `IR_REPORT.md` §5 usa v14; la única diferencia que afecta a
estas reglas es T1562.008 (Defense Evasion, v14), hoy T1685.002 (Defense Impairment).

## Regenerar el PDF

```bash
report/build_pdf.sh
```

## Nota

Los campos de reputación en `ip_enrichment.md` quedan como `<completar>`: se
rellenan ejecutando los comandos indicados con API keys *free tier*. No se
incluyen cifras de reputación inventadas.
