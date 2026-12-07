# Plan de remediación: Entregables 01 y 03

Origen: `AUDITORIA_ENTREGABLES.md` (2026-12-07) más los requisitos originales.
Rama: `fix/remediacion-entregables`. Cada tarea corresponde a un commit atómico en formato
Conventional Commits.

**Herramientas disponibles:** Terraform 1.13.5 y Checkov 3.2.495 (`.iac-tools/`), Docker 29.4.1
(Semgrep, Trivy y Gitleaks se usan con las imágenes fijadas por digest en `security/tools.json`),
Node.js y Python 3.12.
**No disponibles:** `gh`, `actionlint` y `pre-commit`, que no se instalan en el sistema. Los workflows se
validan con un parser YAML y con las pruebas de estructura de `security/test_zap_workflow.py`.

**Verificación común:**
- Terraform: `terraform fmt -check` y `validate`; además `infra/evaluate.py`, que ejecuta plan,
  Checkov HCL y plan, controles y pruebas.
- Python: `python -m unittest discover -s security` y `manage.py test`.
- Gitleaks: el hook versionado `.githooks/pre-commit` escanea cada commit.

Estado: `[ ]` pendiente · `[x]` hecho · `[~]` requiere una acción externa (cuenta, GitHub o AWS).

## A. Versionar el trabajo existente (gap G1)

El código ya auditado se versiona en commits lógicos antes de modificarlo.

| ID | Requisito | Cambio | Archivos | Verificación | Commit |
|---|---|---|---|---|---|
| [x] R01 | G1 | Ignorar la caché local de escáneres | `.gitignore` | `git status` | `chore(git): ignore local security scanner cache` |
| [x] R02 | E01-0 | Dependencias de ejecución gunicorn y psycopg con hashes | `requirements*.in/txt` | SCA aprobado | `build(app): add gunicorn and psycopg runtime dependencies` |
| [x] R03 | E01-C6 | Contraseña de test generada en memoria | `fleetsec/test_aws_config.py` | `manage.py test` | `test(app): generate aws settings test password at runtime` |
| [x] R04 | E01-C6 | Fixture con forma de JWT ensamblado en ejecución | `security/test_zap_issues.py` | unittest | `test(dast): assemble jwt-shaped redaction fixture at runtime` |
| [x] R05 | E01-C2 | Imagen no-root fijada por digest, con bundle CA de RDS | `Dockerfile`, `.dockerignore`, `config/rds-ca.pem` | `docker build` | `build(container): add digest-pinned non-root application image` |
| [x] R06 | E01-C2 | Política que rechaza FROM sin tag más digest, o con `latest` | `security/container_policy.py`, test | unittest y policy | `feat(container): reject unpinned or latest dockerfile base images` |
| [x] R07 | E01-A5 | Validación de CycloneDX contra el esquema oficial | `security/sbom.py`, `security/schemas/` | unittest | `feat(sbom): validate cyclonedx sbom against official schema` |
| [x] R08 | E01-A1/A2/A4 | Semgrep y Trivy fijados, con gates fail-closed | `security/gate.py`, `ci_scan.py`, `probe_sast.py`, `tools.json`, `test_gate.py` | `ci_scan.py sast/sca` | `feat(sast): run pinned semgrep and trivy behind fail-closed gates` |
| [x] R09 | E01-C1 | Build más Trivy image con gate CRITICAL | `security/container_scan.py`, `test_supply_chain.py` | `container_scan.py` | `feat(container): scan built image with trivy critical gate` |
| [x] R10 | E01-C5/C6 | Gitleaks fijado con reglas AWS, JWT y BD | `security/gitleaks.toml`, `secrets_scan.py`, `secret-exceptions.json`, `probe_secrets.py` | probe | `feat(secrets-scan): detect aws keys, jwt and database passwords` |
| [x] R11 | E01-C4 | Hook pre-commit versionado | `.githooks/pre-commit`, `install_hooks.py`, `probe_hook.py` | `probe_hook.py` | `feat(secrets-scan): add versioned pre-commit hook for staged secrets` |
| [x] R12 | E01-B3 | Staging que arranca la imagen escaneada | `security/staging_container.py`, `staging_runner.py`, `zap_runner.py` | unittest | `feat(dast): run staging from the scanned application image` |
| [x] R13 | E01-C3 | Check Checkov propio para 22/3389 abiertos | `infra/checks/checkov/`, `infra/probe_checkov.py`, `infra/evaluate.py`, tests | evaluator | `feat(iac): block public ssh and rdp with custom checkov check` |
| [x] R14 | E01-D1 | Gate confiable con 2 owners, Issue CRITICAL y registro auditable | `security/review_gate.py`, `github_api.py`, `break_glass_request.py`, `branch_protection.py`, `review-policy.json`, `.github/CODEOWNERS`, test | unittest | `feat(break-glass): add two-owner trusted review gate` |
| [x] R15 | E01-0 | Workflow con jobs paralelos, IaC reutilizable y revisión confiable | `.github/workflows/*.yaml`, `security/ci_environment.py`, `security/test_zap_workflow.py` | YAML y unittest | `ci(pipeline): run parallel security jobs and trusted review` |
| [x] R16 | Docs | Documentación existente de API, operación y staging | `docs/API.md`, `docs/SECURITY-OPERATIONS.md`, `docs/STAGING.md`, `docs/DAST.md` | revisión | `docs(pipeline): add security operations, dast and api guides` |
| [x] R17 | E03 docs | README del módulo IaC | `infra/README.md` | revisión | `docs(iac): add security baseline readme` |

## B. Terraform (E03)

| ID | Requisito | Cambio | Archivos | Verificación | Commit |
|---|---|---|---|---|---|
| [x] R20 | E03-A IAM root keys | Regla Config `IAM_ROOT_ACCESS_KEY_CHECK` en la región principal | `regional/config.tf`, `infra/checks/controls.py` | evaluator (CONFIG_RULES) | `feat(config): add iam root access key check managed rule` |
| [x] R21 | E03-B metric filters | Filtro y alarma para `DisableKey` y `ScheduleKeyDeletion` (CIS 4.7) | `monitoring.tf`, `infra/checks/metric_filters.py`, test | evaluator (METRIC_PATTERN) | `feat(cloudtrail): alarm on kms key disable or scheduled deletion` |
| [x] R22 | E03-B GuardDuty | `EBS_MALWARE_PROTECTION` en cada región | `regional/guardduty.tf`, `controls.py`, test | evaluator | `feat(guardduty): enable ebs malware protection in every region` |
| [x] R23 | E03-C CommonRuleSet | `rule_action_override` COUNT solo para `SizeRestrictions_BODY`, justificado | `waf-acl/main.tf`, `controls.py`, test | evaluator (WAF_BLOCK, WAF_COUNT_ALLOWLIST) | `feat(waf): count common rule body size limit for incident payloads` |

## C. Pipeline (E01)

| ID | Requisito | Cambio | Archivos | Verificación | Commit |
|---|---|---|---|---|---|
| [x] R30 | E01-A5 | SBOM (fs e imagen) solo si el gate aprueba | `security/ci_scan.py`, `security/container_scan.py` | `ci_scan.py sca` y `container_scan.py` | `fix(sbom): generate sboms only after passing gates` |
| [x] R31 | E01-A5 | Artifacts de SBOM separados y solo `if: success()` | `.github/workflows/test_build.yaml`, test | YAML y unittest | `ci(sbom): publish sbom artifacts only on successful builds` |
| [x] R32 | E01-B4 | Requests ZAP a `/api/token/` y `/api/token/refresh/` (11/11) | `security/zap_runner.py`, `security/staging_runner.py`, tests | unittest | `feat(dast): exercise token endpoints for full openapi coverage` |
| [x] R33 | E01-B2 | Credencial DAST leída de un GitHub Secret, con respaldo efímero | `security/staging_runner.py`, test | unittest | `feat(dast): read dast credential from github secret when present` |
| [x] R34 | E01-B2 | Pasar `secrets.STAGING_DAST_PASSWORD` al job | `.github/workflows/test_build.yaml` | YAML | `ci(dast): provide dast credential from repository secret` |
| [x] R35 | E01-D3 | Gitleaks incremental en PR (rango base..head) | `security/secrets_scan.py`, test | unittest | `perf(secrets-scan): scan only pull request commits on pr events` |
| [x] R36 | E01-D3 | Pasar el rango del PR al job de secretos | `.github/workflows/test_build.yaml` | YAML | `perf(pipeline): pass pull request range to incremental secret scan` |
| [x] R37 | E01-D2 | Job IaC limitado a 15 minutos | `.github/workflows/iac.yaml` | YAML | `ci(iac): cap infrastructure validation at 15 minutes` |
| [x] R38 | E01-C4 | `.pre-commit-config.yaml` como alternativa estándar | `.pre-commit-config.yaml` | YAML | `chore(secrets-scan): add pre-commit framework configuration` |
| [x] R39 | E01-A3 | Regla Semgrep DRF: sin `AllowAny` ni autenticación vacía | `security/semgrep/` | `semgrep --test`, SAST | `test(sast): add drf rule against anonymous api views` |
| [x] R40 | E01-A2 | Responsable humano en las excepciones de secretos | `security/secret-exceptions.json` | `secrets_scan.py` | `fix(secrets-scan): assign accountable reviewer to exceptions` |

Commits adicionales surgidos al verificar: `ci(break-glass): fail when the trusted sha cannot be resolved` (SC2155 detectado por actionlint) y `test(sast): accept blocked outcome when semgrepignore is ignored` (el probe esperaba solo exit 2; Semgrep fijado escanea igualmente el archivo y lo bloquea con exit 1).

## D. Documentación

| ID | Requisito | Cambio | Archivos | Commit |
|---|---|---|---|---|
| [x] R50 | E01-A2 | Registro central de supresiones con razón, fecha y responsable | `docs/SUPPRESSIONS.md` | `docs(suppressions): add central suppression register` |
| [x] R51 | E03-B tabla | CIS 5.4 corregido a 5.3; filas nuevas (clave root, CMK, WAF COUNT, malware EBS) | `infra/README.md` | `docs(iac): update compliance matrix and waf decisions` |
| [x] R52 | Docs | DAST y entorno alineados con el workflow actual | `docs/DAST.md`, `docs/GITHUB_ENVIRONMENT.md` | `docs(dast): align dast guide with current workflow` |
| [x] R53 | E01-D2/D3 | Optimizaciones (caché, paralelismo, incremental) y presupuesto | `docs/SECURITY-OPERATIONS.md` | `docs(pipeline): document pipeline optimizations and budget` |
| [x] R54 | E01-0 | README raíz vigente, que deja de estar ignorado | `.gitignore`, `README.md` | `docs(readme): add project overview and security pipeline guide` |

## E. Evidencias y cierre

| ID | Requisito | Cambio | Commit |
|---|---|---|---|
| [x] R60 | E03-0.4 (G2) | Regenerar `infra/evidence/latest` con salidas reales | `test(iac): refresh evaluator evidence after remediation` |
| [x] R61 | Evidencia | `docs/evidence/*.txt` con salidas reales de validate, plan, checkov, semgrep y gitleaks | `docs(evidence): add tool outputs` |
| [x] R62 | Auditoría | Reauditar todos los requisitos | `docs(audit): update audit report after remediation` |

## F. Acciones externas (no las puede hacer este repositorio por sí solo)

| ID | Requisito | Acción | Responsable |
|---|---|---|---|
| [~] X1 | E01-D1 | Sustituir `@owner1 @owner2` por dos cuentas reales con permiso de escritura (CODEOWNERS y `review-policy.json`) | Propietario del repo |
| [~] X2 | E01-D1 | `python security/branch_protection.py --app-id <ID> --apply` con token administrativo | Propietario del repo |
| [~] X3 | E01-B2 | Crear el secret `STAGING_DAST_PASSWORD` (≥ 32 caracteres aleatorios) | Propietario del repo |
| [~] X4 | E01-D2, B6 | Ejecutar CI en GitHub y guardar los runs (tiempo, artifacts, Issues) | Propietario del repo |
| [~] X5 | E03-B | Score de Security Hub, credential report y pruebas WAF en una cuenta AWS real | Propietario y cuenta AWS |
