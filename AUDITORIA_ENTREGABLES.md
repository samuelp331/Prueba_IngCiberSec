# Auditoría de entregables: FleetSec (Entregable 01 y Entregable 03)

- **Fecha de la auditoría inicial:** 2026-12-07, sobre `feat/security-gates` (`20ed9a2`) con muchos cambios sin commit
- **Fecha de la reauditoría:** 2026-12-07, sobre la rama `fix/remediacion-entregables`, después de ejecutar `REMEDIATION_PLAN.md`
- **Alcance:** verificación con evidencia ejecutada en local. Las salidas reales están en `docs/evidence/` y en `infra/evidence/latest/`.
- **Leyenda:** ✅ CUMPLE · 🟡 PARCIAL · ❌ NO CUMPLE · ⚪ NO VERIFICABLE LOCALMENTE
- **Puntuación:** ✅ = 1, 🟡 = 0,5, ❌ = 0. Los ⚪ se excluyen del denominador y se listan aparte.

---

## 1. Resumen ejecutivo

| Entregable / sección | Requisitos | ✅ | 🟡 | ❌ | ⚪ | Cumplimiento | Antes |
|---|---|---|---|---|---|---|---|
| **E01 total** | 22 | 20 | 1 | 0 | 1 | **97,6 %** (20,5 / 21) | 88 % |
| E01-0 Base | 2 | 2 | 0 | 0 | 0 | 100 % | 100 % |
| E01-A SAST + SCA | 5 | 5 | 0 | 0 | 0 | 100 % | 80 % |
| E01-B DAST autenticado | 6 | 6 | 0 | 0 | 0 | 100 % | 92 % |
| E01-C Contenedor, IaC, secretos | 6 | 6 | 0 | 0 | 0 | 100 % | 100 % |
| E01-D Operación | 3 | 1 | 1 | 0 | 1 | 75 % (1,5 / 2) | 50 % |
| **E03 total** | 36 | 36 | 0 | 0 | 0 | **100 %** (36 / 36) | 92 % |
| E03-0 Base | 4 | 4 | 0 | 0 | 0 | 100 % | 88 % |
| E03-A Controles de infraestructura | 18 | 18 | 0 | 0 | 0 | 100 % | 94 % |
| E03-B Monitoreo y cumplimiento | 8 | 8 | 0 | 0 | 0 | 100 % | 88 % |
| E03-C WAF | 6 | 6 | 0 | 0 | 0 | 100 % | 92 % |

> Todo lo que se puede cerrar desde el repositorio está cerrado. Lo que falta depende de acciones del
> propietario en GitHub, que el código no puede hacer:
>
> - **D1** (🟡): cuentas reales en CODEOWNERS y protección de ramas aplicada.
> - **D2** (⚪): un run real que mida el tiempo total.
>
> Los controles operativos de AWS (score de Security Hub, credential report, WAF real) siguen
> pendientes de evidencia en una cuenta real, como ya declara `infra/README.md`.

### Estado de los gaps críticos de la auditoría inicial

| Gap | Estado | Cierre |
|---|---|---|
| G1. E01 sin versionar ni publicar | ✅ Cerrado | Todo el trabajo está en commits atómicos de `fix/remediacion-entregables`; la rama se publica con push. No existe aún un run de Actions (ver D2) |
| G2. Evidencia IaC en FAIL | ✅ Cerrado | `infra/evidence/latest` regenerada: `result.json` = PASS, Checkov 350/0 y 428/0 |
| G3. Break-glass no operativo | 🟡 Externo | El código y el payload de protección están listos. Faltan cuentas reales (X1) y `branch_protection.py --apply` (X2) |
| G4. Riesgo de superar 15 min | 🟡 Mitigado | IaC ahora tiene 15 min (antes 30). El presupuesto de 900 s lo impone `review_gate.py` y las optimizaciones están documentadas. Falta medirlo en un run real |
| G5. Desviaciones literales | ✅ Cerrado | El SBOM solo se genera en éxito. La credencial DAST viene de un GitHub Secret. CommonRuleSet tiene un `rule_action_override` justificado. Existe la regla `IAM_ROOT_ACCESS_KEY_CHECK` |

---

## 2. Tabla detallada por requisito

### Entregable 01: pipeline DevSecOps

#### 0. Base

| ID | Requisito | Estado | Evidencia | Gap restante |
|---|---|---|---|---|
| E01-0.1 | Aplicación mínima funcional | ✅ | Django + DRF en `fleetsec/` y `config/`. `manage.py test`: **Ran 35 tests, OK**. OpenAPI con 11 operaciones. El `README.md` raíz está versionado y vigente (ya no aparece en `.gitignore`) | — |
| E01-0.2 | Workflows del pipeline | ✅ | `test_build.yaml` (jobs tests, sast, sca, container, secrets, iac y summary), `iac.yaml` y `security_review.yaml`, todos versionados. `actionlint`: exit 0 | — |

#### A. SAST + SCA

| ID | Requisito | Estado | Evidencia | Gap restante |
|---|---|---|---|---|
| A1 | Semgrep con gate que falla con HIGH/CRITICAL | ✅ | `ci_scan.py sast`: `semgrep scan --config security/semgrep/fleetsec.yaml --disable-nosem --strict`, offline (`--network none`). Gate en `gate.py` (exit 1 si hay HIGH/CRITICAL). Ejecutado: `SAST aprobado.` (`docs/evidence/semgrep.txt`) | Solo usa reglas propias (3). Los rulesets del registry exigirían red en el job (decisión de diseño; ver riesgos) |
| A2 | Supresiones documentadas (razón, fecha, responsable) | ✅ | Registro central `docs/SUPPRESSIONS.md`: Gitleaks S-GL-01 (allowlist de ruta) y 3 excepciones por fingerprint de commit; 24 skips de Checkov con su registro en `infra/checks/exceptions.json`; override WAF W-COUNT-01. Semgrep, Trivy y ZAP: 0. Las excepciones de secretos tienen responsable humano (`samuelp331`). Las justificaciones inline siguen junto al código | — |
| A3 | ≥ 2 reglas Semgrep propias, relevantes y con tests | ✅ | 3 reglas: `fleetsec-django-no-csrf-exempt`, `fleetsec-django-no-mark-safe` y `fleetsec-drf-no-anonymous-api` (CWE-306: `AllowAny`, `authentication_classes` vacías, decorador `@permission_classes` y `DEFAULT_PERMISSION_CLASSES`). `semgrep --test`: **3/3 All tests passed**. La regla nueva no produce falsos positivos en el código real: las vistas de token heredan de simplejwt | — |
| A4 | Trivy/DC: CVSSv3 ≥ 8.0 en directas y ≥ 9.0 en indirectas | ✅ | `gate.py` (`threshold = 8.0 if direct else 9.0`, con el máximo V3Score y bloqueo si falta CVSSv3). Ejecutado: `SCA aprobado` | — |
| A5 | SBOM CycloneDX JSON en cada build exitoso, publicado como artifact | ✅ | `ci_scan.py` genera `sbom.cdx.json` solo `if code == 0` y borra antes los restos de ejecuciones previas. `container_scan.py` genera el SBOM de imagen solo sin CRITICAL. Artifacts `sbom-*` y `sbom-image-*` con `if: success()` (`test_build.yaml:110`, `:176`), separados de la evidencia `always()`. Test: `test_sbom_artifacts_are_published_only_after_successful_gates` | — |

#### B. DAST autenticado

| ID | Requisito | Estado | Evidencia | Gap restante |
|---|---|---|---|---|
| B1 | ZAP Automation Framework (plan YAML) | ✅ | `security/zap/automation.yaml`, ejecutado con `-autorun`. Imagen fijada por digest | — |
| B2 | Bearer JWT inyectado por script; credencial desde un secret, no hardcodeada | ✅ | `secrets.STAGING_DAST_PASSWORD` llega solo al paso de preparación (`test_build.yaml:147`). `staging_runner.dast_credential` lo valida (≥ 32 caracteres, sin CR/LF) y lo enmascara. Si falta el secret, usa una clave efímera. `staging.json` registra `credential_source`. JWT vía `ZAP_AUTH_HEADER`. Test: el workflow tiene una sola referencia `${{ secrets.` | Crear el secret en el repositorio (X3) |
| B3 | Objetivo = staging | ✅ | Contenedor efímero de la imagen escaneada (`staging_container.py`, `--read-only --cap-drop ALL`, loopback). Comprobación de revisión y JWT con `staging_runner.py verify` | — |
| B4 | Spec OpenAPI y cobertura ≥ 80 % medida | ✅ | `build_plan` añade `POST /api/token/` (credencial DAST) y `POST /api/token/refresh/` (refresh): **11/11 = 100 %** frente al 81,82 % anterior. Test: `test_token_endpoints_complete_openapi_coverage`. El gate ≥ 80 % sigue en `zap/gate.py` | Falta la cifra 11/11 de un run real de ZAP (operativo) |
| B5 | HIGH/CRITICAL hacen fallar | ✅ | `zap/gate.py` (exit 1) y la revisión de confianza | — |
| B6 | MEDIUM → Issue con label `security/medium`, `issues: write` | ✅ | `zap/issues.py` (`LABEL = "security/medium"`), invocado desde `security_review.yaml`, único workflow con `issues: write` | Falta una Issue real (⚪ operativo, X4) |

#### C. Contenedor, IaC y secretos

| ID | Requisito | Estado | Evidencia | Gap restante |
|---|---|---|---|---|
| C1 | Trivy image bloquea CRITICAL | ✅ | `container_scan.py`. Ejecutado: CRITICAL 0 | — |
| C2 | FROM con tag pinneado y control que lo imponga | ✅ | `Dockerfile` con tag + digest y `container_policy.py` | — |
| C3 | Checkov sobre el TF de E03, bloquea 22/3389 abiertos, sin soft-fail | ✅ | `infra/evaluate.py`: Checkov HCL **350/0** y plan **428/0**, sin `--soft-fail`. Sonda: **16 inseguras bloqueadas, 4 seguras aprobadas** (`infra/evidence/latest/checkov-probe.json`, `docs/evidence/checkov.txt`) | — |
| C4 | Gitleaks/Trufflehog como pre-commit hook | ✅ | Hook nativo `.githooks/pre-commit` (activo: bloqueó un falso positivo real durante esta remediación) más `.pre-commit-config.yaml` (`fleetsec-gitleaks-staged`). Instalación documentada en el README raíz | — |
| C5 | Gitleaks como stage del pipeline | ✅ | Job `secrets`: historial completo en push y `--range base..head` en pull_request. Ejecutado: `0 hallazgos activos; 3 falsos positivos documentados` (`docs/evidence/gitleaks.txt`) | — |
| C6 | Detección de claves AWS, JWT y contraseñas de BD | ✅ | `security/gitleaks.toml` (reglas por defecto más 4 propias). `probe_secrets.py`: AWS, JWT y BD bloqueados | — |

#### D. Operación

| ID | Requisito | Estado | Evidencia | Gap restante |
|---|---|---|---|---|
| D1 | Break-glass: CODEOWNERS + 2 aprobadores, Issue CRITICAL automática, registro auditable | 🟡 | 2 aprobadores sin autoaprobación (`review_gate.py`, `review-policy.json`). Payload de protección con 2 revisiones y CODEOWNERS (`branch_protection.py`). Issue `[CRITICAL][break-glass]` y commit en `security-audit`. Tras el fallo SC2155, el break-glass falla si no puede resolver el SHA de confianza | **Externo:** `CODEOWNERS` sigue con `@owner1 @owner2` (X1) y la protección no está aplicada (X2). Necesita cuentas reales y un token administrativo |
| D2 | Pipeline ≤ 15 min | ⚪ | Presupuesto de 900 s impuesto por `review_gate.py`. Timeouts: tests 8, sast 8, sca 10, container 15, secrets 8, **iac 15** (antes 30), summary 2 | Solo se puede medir en un run real de GitHub Actions (X4) |
| D3 | Optimizaciones documentadas: caché, paralelización, incremental | ✅ | Gitleaks incremental en PR (`secrets_scan.py --range`, `test_build.yaml:210`), hook incremental, caché de pip y de las bases de Trivy, jobs paralelos y concurrencia con cancelación. Tabla en `docs/SECURITY-OPERATIONS.md` («Tiempo, caches y alcance») | No hay caché de capas Docker (no hace falta para cumplir) |

### Entregable 03: hardening AWS (`modules/security-baseline`)

#### 0. Base

| ID | Requisito | Estado | Evidencia |
|---|---|---|---|
| E03-0.1 | Módulo escrito desde cero | ✅ | Solo submódulos locales (`./regional`, `./waf-acl`) y ningún `source` del registry |
| E03-0.2 | `terraform validate` pasa | ✅ | `Success! The configuration is valid.` (`docs/evidence/terraform-validate.txt`); `validate.json`: 0 errores, 0 warnings |
| E03-0.3 | `terraform plan` sin errores | ✅ | Plan offline con credenciales ficticias: exit 0, **221 altas, 0 bajas** (`docs/evidence/terraform-plan.txt`, `infra/evidence/latest/plan.json`) |
| E03-0.4 | Salida de validate y Checkov en el repo | ✅ | `infra/evidence/latest/` regenerada (`result.json`: PASS) y `docs/evidence/*.txt` con salidas reales |

#### A. Controles de infraestructura

| ID | Requisito | Estado | Evidencia / cambio |
|---|---|---|---|
| IAM-1 | Root sin access keys (Config rule o documentación) | ✅ | **Nuevo:** `IAM_ROOT_ACCESS_KEY_CHECK` (`regional/config.tf:33`), solo en la región principal (`:37`). Control `CONFIG_RULES` con test de mutación `test_negative_root_access_key_rule_missing` |
| IAM-2 | Password policy 14 / 90 / 24 | ✅ | `iam.tf` |
| IAM-3 | Roles ECS separados, mínimo privilegio, sin `*` | ✅ | Sin cambios. Los wildcards de Resource restantes los exige AWS (`ecr:GetAuthorizationToken`, ENI de Lambda con condición) |
| S3-1 | Account public access block (4 flags) | ✅ | `s3.tf` |
| S3-2 | SSE-KMS con CMK propia, no AES256 | ✅ | `audit`, `telemetry`, `uploads` y `cdn` usan `aws:kms` con la CMK `s3`. `access` y `alb` usan SSE-S3 porque AWS no admite SSE-KMS en los destinos de logs de ALB ni de server access logging. La excepción está documentada (CKV_AWS_19/145 en `docs/SUPPRESSIONS.md`) y verificada por `S3_ENCRYPTION`/`CMK_USE` |
| S3-3 | Versionado + Glacier a 180 días | ✅ | `s3.tf` |
| S3-4 | Bucket de logs con Object Lock COMPLIANCE | ✅ | `s3.tf` (`COMPLIANCE`, 365 días) |
| VPC-1 | 3 capas en ≥ 2 AZ | ✅ | `network.tf`, `variables.tf` |
| VPC-2 | NACL restrictiva en data | ✅ | `network.tf` |
| VPC-3 | Flow Logs a S3 y a CloudWatch | ✅ | `network.tf` |
| VPC-4 | Ningún SG con 0.0.0.0/0 o ::/0 (salvo ALB 80/443) | ✅ | Reglas SG→SG; Checkov CKV_AWS_24/25/260 y CKV_FLEETSEC_1 pasan |
| RDS-1 | Multi-AZ, cifrado con CMK de RDS, privado, backup ≥ 7 | ✅ | `rds.tf` |
| RDS-2 | `rds.force_ssl = 1` + `log_connections = 1` | ✅ | `rds.tf` |
| KMS-1 | CMK por servicio: rds, s3, ecs | ✅ | `kms.tf` |
| KMS-2 | Rotación en todas | ✅ | `kms.tf`, `regional/main.tf`, `waf-acl/main.tf` |
| KMS-3 | Sin `Principal: "*"` en key policies | ✅ | Principals explícitos |
| SM-1 | Rotación de la credencial RDS cada 30 días | ✅ | `secrets.tf` |
| SM-2 | ECS lee el secreto por IAM role | ✅ | `ecs.tf`, `iam.tf` |

#### B. Monitoreo y cumplimiento

| ID | Requisito | Estado | Evidencia / cambio |
|---|---|---|---|
| MON-1 | CloudTrail multirregión con validación | ✅ | `cloudtrail.tf` |
| MON-2 | Metric filters + alarmas (root, IAM, SG, KMS) | ✅ | **Nuevo:** `kms_deletion` (`DisableKey` o `ScheduleKeyDeletion`, CIS 4.7) en `monitoring.tf:8`, con fixtures positivos y negativos en `metric_filters.py` |
| MON-3 | Config: recorder, delivery channel y status | ✅ | `regional/config.tf` |
| MON-4 | Las 6 reglas Config managed | ✅ | Las 6 más `IAM_ROOT_ACCESS_KEY_CHECK` |
| MON-5 | GuardDuty en todas las regiones con S3 y Malware Protection | ✅ | Detector por región declarada con S3 Protection. **Nuevo:** `EBS_MALWARE_PROTECTION` en cada región (`regional/guardduty.tf:18`). Malware Protection for S3 en `uploads`. Controles `GUARDDUTY_FEATURE` y `REGIONAL_COVERAGE` con mutación `test_negative_malware_protection_missing`. Hay que declarar el inventario real de regiones en el despliegue (X5) |
| MON-6 | EventBridge severidad ≥ 7 → SNS | ✅ | `regional/guardduty.tf` |
| MON-7 | Security Hub FSBP + CIS 1.4.0, objetivo ≥ 80 % documentado | ✅ | `regional/securityhub.tf`. El score real está pendiente (⚪ operativo, X5) |
| MON-8 | Tabla de cumplimiento ≥ 10 controles (CIS 1.4, ISO 27001:2022, Ley 1581) | ✅ | `infra/README.md`: SG por defecto corregido a **CIS 5.3**. Filas nuevas: clave root (1.4, regla Config), deshabilitar/borrar CMK (4.7), override COUNT; la fila de GuardDuty incluye malware EBS. 25 filas |

#### C. WAF

| ID | Requisito | Estado | Evidencia / cambio |
|---|---|---|---|
| WAF-1 | WAFv2 en CloudFront (us-east-1) y ALB (REGIONAL) | ✅ | `waf.tf`, `ecs.tf` |
| WAF-2 | SQLi y KnownBadInputs en BLOCK | ✅ | `override_action none` sin overrides; el control lo exige |
| WAF-3 | CommonRuleSet con justificación COUNT/BLOCK por regla | ✅ | **Nuevo:** `rule_action_override` COUNT solo para `SizeRestrictions_BODY` (`waf-acl/main.tf:76`), con justificación inline W-COUNT-01. El resto está en BLOCK, con la tabla por regla en `infra/README.md`. El control `WAF_COUNT_ALLOWLIST` y su test de mutación rechazan cualquier otro override |
| WAF-4 | Rate limit 1000 / 5 min en el endpoint de auth | ✅ | `waf-acl/main.tf` |
| WAF-5 | Geo-restricción solo CO, PE, US | ✅ | `waf-acl/main.tf` |
| WAF-6 | Impacto VPN y estrategia de excepciones | ✅ | `infra/README.md`, IP set `/28` con propietario y caducidad |

---

## 3. Salida de comandos ejecutados en la reauditoría

| Comando | Resultado |
|---|---|
| `python manage.py test` | `Ran 35 tests … OK` |
| `python -m unittest discover -s security -p "test_*.py"` | `Ran 72 tests … OK` |
| `semgrep --test security/semgrep` (imagen por digest) | `3/3: ✓ All tests passed` |
| `security/ci_scan.py sast` | `SAST aprobado.` exit 0 |
| `security/probe_sast.py` | `nosem bloqueado, exclusion detectada y fuentes seguras aprobadas` (probe corregido en esta remediación) |
| `security/secrets_scan.py` | `0 hallazgos activos; 3 falsos positivos documentados.` |
| `actionlint` (imagen por digest) | exit 0 |
| `infra/evaluate.py --evidence infra/evidence/latest` | exit 0 · fmt ✅ · init ✅ · validate ✅ · plan ✅ (221 altas) · Checkov HCL **350/0** · Checkov plan **428/0** · sonda 16/4 · controles PASS · **41 tests OK** |

Las salidas completas sin editar están en `docs/evidence/terraform-validate.txt`,
`terraform-plan.txt`, `checkov.txt`, `semgrep.txt` y `gitleaks.txt`.

---

## 4. Evidencia pendiente (solo obtenible en GitHub o AWS)

| ID | Requisito | Cómo obtenerla |
|---|---|---|
| X1 | D1: CODEOWNERS reales | Sustituir `@owner1 @owner2` en `.github/CODEOWNERS` y en `security/review-policy.json` por dos cuentas con permiso de escritura |
| X2 | D1: protección de ramas | Primero el payload: `python security/branch_protection.py --app-id <ID>`. Después la comprobación: `… --preflight`. Por último, con un token administrativo: `… --apply`. Capturar Settings → Branches |
| X3 | B2: secret DAST | `gh secret set STAGING_DAST_PASSWORD` (≥ 32 caracteres aleatorios). Comprobar `credential_source: github-secret` en el artifact `container-dast-*` |
| X4 | D2, B4, B6 | Push de la rama y PR a `develop`/`main`. Guardar el enlace al run de `FleetSec CI` y a `FleetSec trusted review`, que da el tiempo en segundos. Guardar `coverage.json` (11/11) y la Issue `security/medium`, si la hay |
| X5 | MON-5, MON-7, IAM-1 | En una cuenta AWS real: `terraform apply` con las regiones habilitadas, el score de Security Hub tras 24 h, el credential report de root y una prueba WAF contra los dos endpoints |
