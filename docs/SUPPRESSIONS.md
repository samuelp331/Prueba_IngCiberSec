# Registro central de supresiones

Este archivo es el índice único de toda supresión, excepción o regla
degradada que hay en el repositorio. Cada entrada tiene también su
justificación junto al código. Sin una fila aquí, la supresión no se
acepta en revisión.

Cada supresión debe declarar, como mínimo:

- **Razón:** por qué el hallazgo no aplica o se acepta.
- **Control compensatorio:** qué lo cubre igualmente.
- **Fecha:** cuándo se registró.
- **Responsable:** quién responde de ella.
- **Revisión:** cuándo vence o se revisa.

Los gates rechazan las excepciones a las que les falta alguno de los
campos que validan.

| Herramienta | Mecanismo | Entradas activas | Validación automática |
|---|---|---|---|
| Semgrep | `security/sast-exceptions.json` (fingerprint, razon, fecha, responsable) | 0 | `security/gate.py`; `nosemgrep` desactivado con `--disable-nosem`; `.semgrepignore` detectado por `probe_sast.py` |
| Trivy (SCA e imagen) | Ninguno: `--ignorefile /dev/null` | 0 | `security/ci_scan.py`, `security/container_scan.py` |
| ZAP | `security/zap/severity-evidence.json` | 0 | `security/zap/gate.py` |
| ZAP | Regla desactivada en `policyDefinition.rules` de `security/zap/automation.yaml` | 1 | `security/test_zap.py` (`test_only_registered_rules_are_disabled`) exige que coincida con esta página |
| Gitleaks | Allowlist de ruta en `security/gitleaks.toml` | 1 | `security/secrets_scan.py` |
| Gitleaks | Excepciones por fingerprint de commit en `security/secret-exceptions.json` | 6 | `security/secrets_scan.py` (fingerprint, reason, date, reviewer) |
| Checkov | `#checkov:skip` inline + `infra/checks/exceptions.json` | 24 | `infra/tests/test_pipeline.py` (ejecutado por `infra/evaluate.py`) exige que skips inline y registro coincidan |
| Checkov (E04) | `#checkov:skip` inline en `detection-ir/threat-intel/threatintelset.tf` | 2 | Job IaC del pipeline (`checkov -d detection-ir/threat-intel`); registro en esta página |
| AWS WAF | `rule_action_override` COUNT en `waf-acl/main.tf` | 1 | `infra/checks/controls.py` (`WAF_COUNT_ALLOWLIST`) |

## Alcance SAST: `vapt/` (Entregable 02)

| ID | Alcance | Razón | Control compensatorio | Fecha | Responsable | Revisión |
|---|---|---|---|---|---|---|
| S-SAST-01 | `vapt/app/` fuera del inventario Semgrep | Es la aplicación vulnerable a propósito del VAPT: cada hallazgo SAST sería una de las 10 vulnerabilidades documentadas. No se despliega a producción. | Job Tests: 10/10 PoC en modo vulnerable y 24 tests en `SECURE_MODE=1`; SCA y SBOM del lockfile del VAPT; Gitleaks sobre todo el historial | 2026-12-07 | samuelp331 | 2027-03-07 |

## DAST (ZAP)

| ID | Alcance | Razón | Control compensatorio | Fecha | Responsable | Revisión |
|---|---|---|---|---|---|---|
| S-DAST-01 | ZAP 40045 (Spring4Shell, CVE-2022-22965) desactivada en el escaneo activo | No aplica: la vulnerabilidad es de Spring Framework sobre JVM y la API es Django/Python, sin Java en la imagen. Daba un falso positivo HIGH intermitente en `POST /api/token/` (runs 48034268836 y 48041718935; los runs 48010125206 y 48037082859, con el mismo código, salieron limpios). La regla alerta si `class.module.classLoader.DefaultAssertionStatus=nonsense` devuelve 400 y la petición de control `aaa=bbb` no. El ataque recibe 400 porque faltan credenciales, y el control a veces recibe 429 del throttle `jwt` (20/min). | El resto de reglas de inyección siguen activas en Low/Medium; SCA con Trivy y el SBOM confirman que no hay dependencias Java; el throttle de `/api/token/` se mantiene (`fleetsec/test_api.py`) | 2026-12-08 | samuelp331 | 2027-03-08 o si se añade un componente JVM |

## Gitleaks

| ID | Alcance | Razón | Fecha | Responsable | Inline |
|---|---|---|---|---|---|
| S-GL-01 | `security/schemas/spdx.schema.json` (ruta exacta) | Esquema SPDX vendorizado. `generic-api-key` interpreta como clave una secuencia de identificadores de licencia de la enumeración SPDX. No contiene credenciales. | 2026-12-07 | samuelp331 | `security/gitleaks.toml` (`[[allowlists]]`) |

Las seis excepciones siguientes están ligadas a una revisión histórica
concreta: el fingerprint incluye el SHA del commit. Si el mismo valor
aparece en un commit nuevo, la excepción no lo cubre.

| Fingerprint (commit:archivo:regla:línea) | Razón | Fecha | Responsable |
|---|---|---|---|
| `20ed9a2…:infra/evidence/latest/source.json:generic-api-key:22` | SHA256 público de `secrets.tf`; es una huella de integridad | 2026-12-06 | samuelp331 (revisión técnica asistida por IA) |
| `3490c0b…:fleetsec/test_aws_config.py:fleetsec-db-password:15` | Literal de prueba sin BD ni credencial provisionada | 2026-12-06 | samuelp331 (revisión técnica asistida por IA) |
| `2b998c8…:security/test_zap_issues.py:generic-api-key:71` | Cadena de prueba de redacción; no es un JWT firmado | 2026-12-06 | samuelp331 (revisión técnica asistida por IA) |
| `018f39a…:app/config.py:fleetsec-aws-access-key:23` (E02, hoy `vapt/`) | V10 intencional: clave de ejemplo publicada por la documentación de AWS, sin cuenta asociada | 2026-12-07 | samuelp331 (revisión técnica asistida por IA) |
| `3315ed9…:evidence/poc_vulnerable.txt:jwt:9` (E02) | Token `alg:none` del PoC V02, firma vacía; no es un secreto | 2026-12-07 | samuelp331 (revisión técnica asistida por IA) |
| `2499fd9…:report/VAPT_REPORT.md:jwt:108` (E02) | El mismo token `alg:none` citado en el informe VAPT | 2026-12-07 | samuelp331 (revisión técnica asistida por IA) |

Las rutas de las filas E02 son las originales del repositorio importado: `git subtree add` conserva
esos commits sin reescribir, así que su fingerprint no lleva el prefijo `vapt/`.

## AWS WAF

| ID | Regla | Acción | Razón | Control compensatorio | Fecha | Responsable | Revisión |
|---|---|---|---|---|---|---|---|
| W-COUNT-01 | `AWSManagedRulesCommonRuleSet` / `SizeRestrictions_BODY` | COUNT | `descripcion` admite 5000 caracteres y un JSON válido de incidente con acciones puede superar el límite de 8 KB de la regla. | La API valida longitudes después de autenticar. El resto del CommonRuleSet, SQLi y KnownBadInputs se mantienen en BLOCK. Un test de mutación rechaza cualquier otro override. | 2026-12-07 | samuelp331 | 2027-03-07 |

## Checkov

Cada fila tiene su `#checkov:skip=<ID>:<razón>` en el recurso indicado,
dentro de `modules/security-baseline/`. Todas se registraron el 2026-12-06,
su responsable es **FleetSec DevSecOps** (samuelp331) y se revisan como
tarde el **2027-03-06**. Los datos completos están en
`infra/checks/exceptions.json`.

En la tabla, `CKV_AWS_19` y `CKV_AWS_145` documentan la excepción SSE-S3
de los buckets `access` y `alb`. AWS exige SSE-S3 en los destinos de logs
de acceso de S3 y de ALB. Los demás buckets usan SSE-KMS con CMK.

| Check | Archivo | Recurso | Razón | Control compensatorio | Revisión |
|---|---|---|---|---|---|
| `CKV_AWS_305` | `ecs.tf` | `aws_cloudfront_distribution.api` | API paths have no default index document. | API routing acceptance | 2027-03-06 |
| `CKV_AWS_310` | `ecs.tf` | `aws_cloudfront_distribution.api` | One Multi-AZ ALB origin; automatic CloudFront failover cannot recover API writes. | Two-AZ ECS and RDS; disaster recovery runbook pending AWS | 2027-03-06 |
| `CKV_AWS_374` | `ecs.tf` | `aws_cloudfront_distribution.api` | WAF enforces CO PE US and narrow geography-only exceptions; duplicate CDN geofilter would prevent those exceptions. | GEO_COUNTRIES and GEO_NO_BYPASS mutation tests | 2027-03-06 |
| `CKV_AWS_378` | `ecs.tf` | `aws_lb_target_group.api` | HTTP only inside private app subnets on port 8000 from ALB SG; viewer and origin connections require TLS. | SG_OPEN and network reference tests; consider service TLS before production | 2027-03-06 |
| `CKV_AWS_116` | `secrets.tf` | `aws_lambda_function.rotation` | Secrets Manager invokes the four steps synchronously; asynchronous DLQ is not used for these failures. | Rotation retries are idempotent; operational rotation-failure alert acceptance | 2027-03-06 |
| `CKV_AWS_50` | `secrets.tf` | `aws_lambda_function.rotation` | Database rotation does not export credential-bearing execution traces to X-Ray. | CloudWatch encrypted function logs and rotation tests | 2027-03-06 |
| `CKV_AWS_272` | `secrets.tf` | `aws_lambda_function.rotation` | No AWS Signer account for the offline artifact; package SHA256 is recorded. | Enable signed release pipeline before production; this is a documented hardening gap | 2027-03-06 |
| `CKV2_AWS_57` | `secrets.tf` | `aws_secretsmanager_secret.django` | Django signing-key rollover requires coordinated SECRET_KEY_FALLBACKS and JWT session policy, not database rotation. | Manual coordinated rollover before production; DB secrets both rotate at 30 days | 2027-03-06 |
| `CKV2_AWS_3` | `regional/guardduty.tf` | `aws_guardduty_detector.main` | Standalone account scope has no AWS Organizations administrator/member relationship. | REGIONAL_COVERAGE and GUARDDUTY_ENABLED; centralization not claimed | 2027-03-06 |
| `CKV2_AWS_48` | `regional/config.tf` | `aws_config_configuration_recorder.main` | Global IAM recording is enabled only in the home region, not duplicated regionally. | All supported regional resources enabled; home-region global recording test | 2027-03-06 |
| `CKV_AWS_26` | `regional/main.tf` | `aws_sns_topic.alerts` | Checkov plan treats a new CMK ARN as absent before apply. | SNS key reference and annual rotation tests | 2027-03-06 |
| `CKV_AWS_144` | `s3.tf` | `aws_s3_bucket.main` | Cross-region S3 replication is outside the declared storage architecture; regional detection is not replication. | Versioning, 365-day COMPLIANCE audit lock, seven-day RDS backups; regional disaster test pending | 2027-03-06 |
| `CKV_AWS_19` | `s3.tf` | `aws_s3_bucket.main` | SSE-KMS on audit telemetry uploads cdn; ALB and S3 access-log sinks require SSE-S3. Checkov cannot resolve the per-instance encryption graph. | S3_ENCRYPTION and CMK_USE check every planned encryption instance; only alb/access are exempt | 2027-03-06 |
| `CKV_AWS_145` | `s3.tf` | `aws_s3_bucket.main` | SSE-KMS on audit telemetry uploads cdn; ALB and S3 access-log sinks require SSE-S3. Checkov cannot resolve the per-instance encryption graph. | S3_ENCRYPTION and CMK_USE check every planned encryption instance; only alb/access are exempt | 2027-03-06 |
| `CKV_AWS_21` | `s3.tf` | `aws_s3_bucket.main` | Checkov plan loses for_each associations to standalone bucket controls. | S3_VERSIONING S3_PUBLIC_BLOCK S3_ARCHIVE and complete attachment-set tests | 2027-03-06 |
| `CKV2_AWS_6` | `s3.tf` | `aws_s3_bucket.main` | Checkov plan loses for_each associations to standalone bucket controls. | S3_VERSIONING S3_PUBLIC_BLOCK S3_ARCHIVE and complete attachment-set tests | 2027-03-06 |
| `CKV2_AWS_61` | `s3.tf` | `aws_s3_bucket.main` | Checkov plan loses for_each associations to standalone bucket controls. | S3_VERSIONING S3_PUBLIC_BLOCK S3_ARCHIVE and complete attachment-set tests | 2027-03-06 |
| `CKV_AWS_18` | `s3.tf` | `aws_s3_bucket.main` | Access is the terminal S3 logging sink; logging it into itself or another cyclic sink is prohibited. | Five source buckets log to access; CloudTrail audit chain is separate | 2027-03-06 |
| `CKV2_AWS_65` | `s3.tf` | `aws_s3_bucket_ownership_controls.main` | Only cdn permits ACLs because CloudFront legacy log delivery requires them. Other buckets enforce ownership. | Planned ownership assertions; AWS canonical log-delivery grants are not public access | 2027-03-06 |
| `CKV2_AWS_76` | `ecs.tf` | `aws_lb.public` | Plan graph cannot link the new ALB through a child-module WAF ARN. | WAF_ASSOCIATION and WAF_BLOCK check the configuration references and expanded rules | 2027-03-06 |
| `CKV2_AWS_47` | `ecs.tf` | `aws_cloudfront_distribution.api` | Plan graph cannot link the distribution through a child-module WAF ARN. | WAF_ASSOCIATION and WAF_BLOCK check the configuration references and expanded rules | 2027-03-06 |
| `CKV2_AWS_45` | `regional/config.tf` | `aws_config_configuration_recorder_status.main` | Plan graph cannot link the new regional recorder ID to its enabled status. | CONFIG_ENABLED CONFIG_GLOBAL_HOME and regional coverage checks | 2027-03-06 |
| `CKV2_AWS_62` | `s3.tf` | `aws_s3_bucket.main` | Plan graph cannot link for_each bucket notification resources. | BUCKET_ATTACHMENTS verifies all six eventbridge notification instances | 2027-03-06 |
| `CKV2_AWS_5` | `network.tf` | `aws_security_group.service` | Plan graph cannot link unknown SG IDs to new workload resources. | SG_ATTACHMENTS verifies ALB ECS RDS endpoint and Lambda references | 2027-03-06 |

## Checkov — Threat Intel Set (Entregable 04)

`detection-ir/threat-intel/threatintelset.tf` queda fuera del módulo `security-baseline`. Sus
skips se registran aquí y el pipeline los ejecuta con `checkov -d detection-ir/threat-intel`.

| Check | Recurso | Razón | Control compensatorio | Fecha | Responsable | Revisión |
|---|---|---|---|---|---|---|
| `CKV_AWS_144` | `aws_s3_bucket.ti` | El feed es un TXT que se regenera desde Git, la fuente de verdad. Replicarlo entre regiones no aporta recuperación. | Versionado + lifecycle de 90 días; el archivo vive en el repositorio | 2026-12-07 | samuelp331 | 2027-03-07 |
| `CKV2_AWS_62` | `aws_s3_bucket.ti` | Es un único objeto que gestiona Terraform; no hay consumidores que necesiten notificación. | Data events de CloudTrail y logging de acceso S3 | 2026-12-07 | samuelp331 | 2027-03-07 |

## Cómo añadir una supresión

1. Antes de suprimir, corrige la causa si es posible.
2. Añade la justificación inline con razón, fecha y responsable.
3. Añade la entrada al registro de la herramienta (`*-exceptions.json`,
   `gitleaks.toml` o `exceptions.json`).
4. Añade una fila en este archivo, en el mismo commit
   (`fix(<scope>): …` o `docs(suppressions): …`).
5. Revisa las entradas antes de su fecha de revisión. Las vencidas se
   eliminan o se renuevan con una nueva justificación.
