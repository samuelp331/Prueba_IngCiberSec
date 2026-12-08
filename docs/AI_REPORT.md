# Reporte de uso de IA

Este informe dice qué herramientas de IA se usaron, para qué, qué se verificó de forma
independiente y qué límites tiene ese uso. Se basa en el historial Git: los commits
asistidos llevan el trailer `Co-Authored-By: Claude …`.

## Herramientas

| Herramienta | Modelo | Dónde |
|---|---|---|
| Claude Code (CLI / app de escritorio, Anthropic) | Claude Opus 4.8 | Entregable 02, en su repositorio original (`entregable-02-vapt`): los 44 commits importados en `vapt/` llevan el trailer |
| Claude Code (app de escritorio, Anthropic) | Claude Opus 5.5 | Auditoría y remediación de E01/E03, protección de ramas, integración del monorepo (E02 + E04), pipeline unificado, ADRs, diagramas, compose y esta documentación |

Medición sobre `feature/final-submission`: **133 de 194 commits** llevan trailer de Claude.
Los 14 commits del Entregable 04 (`76665cb`…`ec3f531`) **no** lo llevan, así que este
informe no les atribuye asistencia de IA. Si la hubo, el responsable debe declararla aquí:
`<COMPLETAR por el autor si aplica>`.

## Para qué se usó

1. **Auditoría** (`AUDITORIA_ENTREGABLES.md`): contrastar cada requisito del enunciado con el
   código, ejecutando las herramientas en lugar de suponer resultados.
2. **Remediación e integración**: commits atómicos con Conventional Commits. Entre ellos, las
   correcciones de CI encontradas al ejecutar en GitHub:
   - Gitleaks sin informe en Linux por `--cap-drop ALL`;
   - el gate que contaba su propio check como un job;
   - el payload 422 de la protección de ramas.
3. **E02 VAPT**: scaffolding de la app Flask, los 10 PoC, las 24 pruebas y el informe.
   Después, en el monorepo: portabilidad de los PoC V04/V06, el lockfile con hashes y los
   hallazgos bonus B01–B04.
4. **E04**: corrección de etiquetas ATT&CK y de la regla 4 (correlación `event_count`), el
   validador `check_sigma.py`, el endurecimiento del bucket del Threat Intel Set y la
   sincronización del informe.
5. **Documentación**: ADRs, diagramas Mermaid, README, guion del video y este informe.

## Qué se verificó de forma independiente (no por afirmación de la IA)

Ninguna afirmación de cumplimiento se basa solo en el texto generado. Cada una está
respaldada por la ejecución de la herramienta, con la salida guardada en el repositorio:

| Afirmación | Verificación | Evidencia |
|---|---|---|
| Terraform válido y plan sin errores | `terraform validate` / `plan` reales (1.13.5, AWS 6.22.1) | `docs/evidence/terraform-*.txt` |
| Checkov sin fallos | Checkov 3.2.495 sobre el código y el plan; Threat Intel Set 19/0 | `docs/evidence/checkov.txt`, `reports/iac/` en CI |
| 10/10 PoC y remediaciones | `poc/run_all.py` y `pytest` en Windows, en `python:3.12` y en compose | `vapt/evidence/`, `docs/evidence/docker-compose.txt` |
| CVSS correctos | Los 10 vectores (y los 4 bonus) recalculados con la librería `cvss` (FIRST v3.1) | Coinciden con el informe |
| Sigma válidas | pySigma 2.4.0: 0 errores, 0 issues; conversión a Splunk | `detection-ir/evidence/` |
| Sin secretos | Gitleaks fijado por digest sobre todo el historial (incluido el E02 importado) | `reports/secrets.json`, 6 falsos positivos documentados |
| Workflows válidos | `actionlint` 1.7.8 (con shellcheck): 0 errores | Salida en el informe de entrega |
| Protección de ramas y DAST real | Lectura de la API de GitHub y run real con `credential_source: github-secret`, cobertura 11/11 | Runs de GitHub Actions |

La revisión humana (samuelp331) aprobó cada PR integrado en `main`. Los cambios de política
requieren además dos owners.

## Limitaciones conocidas

- **La IA se equivoca.** Durante el trabajo propuso, por ejemplo, un payload de protección de
  ramas inválido (HTTP 422) y una etiqueta ATT&CK obsoleta. Se detectaron porque se
  ejecutaron las herramientas reales. Lo que no se ejecutó no se da por cumplido.
- **No hay acceso a AWS.** `apply`, la puntuación de Security Hub y el comportamiento real
  de WAF/GuardDuty quedan **pendientes de evidencia de ejecución**.
- **Sin API keys de inteligencia de amenazas.** La reputación de IP (VirusTotal, AbuseIPDB,
  Shodan, OTX) está como `<completar>` con los comandos listos; no se inventaron cifras.
- **Break-glass sin demostración real.** Requiere un tercer owner (ADR-0006).
- **El tiempo del pipeline unificado** debe medirse en GitHub tras el push. La última
  medición real (209–219 s) es anterior a la integración de E02/E04.
- La IA no aprobó revisiones, no gestionó permisos de GitHub en nombre de nadie, no hizo
  merge sin confirmación explícita y no usó `--no-verify`.
