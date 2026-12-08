# FleetSec — Prueba de Ingeniería en Ciberseguridad

Monorepo con los cinco criterios de la prueba sobre **FleetSec**, una plataforma de gestión
de flotas. Contiene una API Django/DRF con JWT, un pipeline DevSecOps que la protege, una
aplicación vulnerable auditada (VAPT), un baseline de hardening en AWS con Terraform y la
respuesta a un breach activo.

> **Estado de la evidencia.** Todo lo marcado ✅ se verificó ejecutando la herramienta; la
> salida está en el repositorio. Lo que depende de GitHub o de una cuenta AWS y aún no tiene
> run real está marcado como **pendiente de evidencia de ejecución**.

## 1. Visión general

| Entregable | Carpeta | Artefactos clave |
|---|---|---|
| 01 — Pipeline DevSecOps (25 %) | `.github/workflows/`, `security/`, `config/`, `fleetsec/` | [`test_build.yaml`](.github/workflows/test_build.yaml), [`security_review.yaml`](.github/workflows/security_review.yaml), [`SECURITY-OPERATIONS.md`](docs/SECURITY-OPERATIONS.md), [`DAST.md`](docs/DAST.md), [`SUPPRESSIONS.md`](docs/SUPPRESSIONS.md) |
| 02 — VAPT (25 %) | `vapt/` | [`VAPT_REPORT.md`](vapt/report/VAPT_REPORT.md) · [**PDF**](vapt/report/VAPT_REPORT.pdf), [`poc/`](vapt/poc/), [`tests/`](vapt/tests/), [`evidence/`](vapt/evidence/) |
| 03 — Hardening AWS (20 %) | `modules/security-baseline/`, `infra/` | [`infra/README.md`](infra/README.md) (matriz CIS v1.4 / ISO 27001:2022 / Ley 1581), [`docs/evidence/`](docs/evidence/) (validate, plan, Checkov) |
| 04 — Detección e IR (20 %) | `detection-ir/` | [`IR_REPORT.md`](detection-ir/IR_REPORT.md) · [**PDF**](detection-ir/report/IR_REPORT.pdf), [`sigma/`](detection-ir/sigma/), [`playbook/`](detection-ir/playbook/containment_playbook.md), [`threat-intel/`](detection-ir/threat-intel/) |
| 05 — Documentación (10 %) | `docs/`, este README | [`adr/`](docs/adr/), [`diagrams/`](docs/diagrams/), [`AI_REPORT.md`](docs/AI_REPORT.md), [`VIDEO_SCRIPT.md`](docs/VIDEO_SCRIPT.md) |

El enunciado nombra las carpetas `app/` y `terraform/`. En este repositorio la API vive en la
raíz (`config/`, `fleetsec/`) y el Terraform en `modules/security-baseline/` + `infra/`.
Moverlos rompería rutas que validan los gates y las pruebas, y no aporta control adicional.

## 2. Setup

Requisitos: Python 3.12+, Docker y Git. Para IaC, además Terraform 1.13.5 y Checkov 3.2.495.

### 2.1 Pipeline

Se ejecuta solo en cada push y en cada PR a `main`/`develop`. Para lanzarlo a mano:
**Actions → FleetSec CI → Run workflow**. Localmente, cada gate tiene su script:

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements-dev.txt
git config core.hooksPath .githooks          # hook pre-commit: Gitleaks sobre el índice
python -m unittest discover -s security -p "test_*.py"
python security/ci_scan.py sast              # Semgrep
python security/ci_scan.py sca               # Trivy + SBOM CycloneDX (API y VAPT)
python security/container_scan.py            # build + Trivy de imagen
python security/secrets_scan.py              # Gitleaks del historial
```

### 2.2 Levantar la app

Local (API Django, SQLite):

```powershell
$env:DJANGO_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(64))"
python manage.py migrate
python manage.py runserver
```

**docker-compose (bonus).** Levanta la API en modo staging (el objetivo del DAST, endurecida
como en CI) y la app VAPT vulnerable. El perfil `secure` añade la VAPT remediada. Todo se
publica solo en `127.0.0.1` y los secretos se generan al vuelo:

```powershell
$env:STAGING_COMMIT = git rev-parse HEAD
$env:DJANGO_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(64))"
$env:STAGING_DAST_PASSWORD = python -c "import secrets; print(secrets.token_urlsafe(24))"
docker compose --profile secure up --build
```

| Servicio | URL | Modo |
|---|---|---|
| `api` | <http://127.0.0.1:8000/healthz/> | Staging; `/api/*` exige JWT (`dast-analista`) |
| `vapt` | <http://127.0.0.1:5000/> | **Vulnerable** (`SECURE_MODE=0`) |
| `vapt-secure` | <http://127.0.0.1:5001/> | Remediada (`SECURE_MODE=1`) |

Verificación real: [`docs/evidence/docker-compose.txt`](docs/evidence/docker-compose.txt)
(401 sin token, 200 con JWT, 10/10 PoC en la vulnerable y 0/10 en la remediada).

### 2.3 PoCs y tests del VAPT

```powershell
cd vapt
python -m pip install --require-hashes -r requirements.txt
$env:PYTHONPATH = "."
python poc/run_all.py                 # levanta la app vulnerable y ejecuta los 10 PoC (10/10)
$env:SECURE_MODE = "1"; python -m pytest -v   # 24 pruebas de remediación
python poc/bonus_findings.py          # 4 hallazgos bonus que siguen abiertos en modo seguro
```

### 2.4 Terraform y Checkov

```powershell
terraform -chdir=infra/examples/offline init -input=false -backend-config="path=$env:TEMP/fleetsec.tfstate"
terraform -chdir=infra/examples/offline validate
terraform -chdir=infra/examples/offline plan -input=false -refresh=false -lock=false
checkov -d infra/examples/offline --framework terraform --external-checks-dir infra/checks/checkov
checkov -d detection-ir/threat-intel --framework terraform
python infra/evaluate.py              # todo lo anterior + Checkov del plan + controles propios
```

El ejemplo offline usa credenciales **ficticias** y `skip_*`: valida y planifica sin cuenta
AWS. Detalle en [`infra/README.md`](infra/README.md#reproducir-la-evaluación).

### 2.5 Reglas Sigma y Threat Intel Set

```powershell
python -m pip install --require-hashes -r detection-ir/requirements.txt
python detection-ir/check_sigma.py    # 32 validadores pySigma + ATT&CK v20.1 fijado por SHA-256
```

Para convertirlas a un SIEM: `sigma convert -t splunk --without-pipeline detection-ir/sigma/`
(salida en [`detection-ir/evidence/`](detection-ir/evidence/)). Para cargar el Threat Intel
Set en GuardDuty: por CLI con
[`load_threatintelset_cli.md`](detection-ir/threat-intel/load_threatintelset_cli.md), o por
Terraform con [`threatintelset.tf`](detection-ir/threat-intel/threatintelset.tf).

## 3. Diagrama de arquitectura de seguridad — actual frente a objetivo

Verde: implementado hoy en el repositorio. Ámbar discontinuo: propuesto en el plan P1/P2/P3
del E04. PNG y fuentes en [`docs/diagrams/`](docs/diagrams/).

```mermaid
flowchart LR
  subgraph ACTUAL["ACTUAL — durante el breach (RCA E04)"]
    direction TB
    a1["IAM: sin MFA, cuenta de servicio con AdministratorAccess, sin SCP"]
    a2["Red: sin control de egreso; 49 GB a Tor"]
    a3["Datos: Decrypt permitido al principal escalado"]
    a4["CI/CD: imagen :latest pública sin firmar"]
    a5["Detección: respuesta humana a las 2 h"]
  end
  subgraph OBJ["OBJETIVO"]
    direction TB
    subgraph L1["CI/CD"]
      c1["Gitleaks pre-commit · SAST · SCA+SBOM · Trivy · DAST · IaC · 2 CODEOWNERS"]
      c2["Firma + admission control ECR (P2)"]
    end
    subgraph L2["Red"]
      n1["WAF BLOCK · VPC 3 capas sin NAT · VPC endpoints · SG encadenados"]
      n2["DNS Firewall + egress allowlist (P1)"]
    end
    subgraph L3["IAM"]
      i1["Roles mínimos · política de contraseñas"]
      i2["MFA + SCP + boundaries (P1) · JIT (P3)"]
    end
    subgraph L4["Datos"]
      d1["CMK por servicio sin Principal * · Secrets Manager · Object Lock"]
      d2["Macie + DLP (P2/P3)"]
    end
    subgraph L5["Detección"]
      e1["CloudTrail · GuardDuty + Threat Intel Set · EventBridge → SNS · 4 Sigma"]
      e2["Aislamiento automático (P2)"]
    end
  end
  a4 --> L1
  a2 --> L2
  a1 --> L3
  a3 --> L4
  a5 --> L5
  classDef gap fill:#fce8e6,stroke:#c5221f,color:#5c0b0a;
  classDef impl fill:#e6f4ea,stroke:#1e8e3e,color:#0d3b1e;
  classDef prop fill:#fff4e5,stroke:#e37400,color:#4a2800,stroke-dasharray: 5 3;
  class a1,a2,a3,a4,a5 gap;
  class c1,n1,i1,d1,e1 impl;
  class c2,n2,i2,d2,e2 prop;
```

![Arquitectura objetivo por capas](docs/diagrams/security-architecture.png)

## 4. ADRs

Siete decisiones en [`docs/adr/`](docs/adr/README.md): stack de la app vulnerable, quality
gates y umbrales CVSS, diseño de `security-baseline`, WAF COUNT frente a BLOCK, detección con
Sigma + GuardDuty, break-glass y pipeline único del monorepo.

## 5. Video

🔗 <PEGAR URL YOUTUBE NO LISTADO>

Guion con tiempos: [`docs/VIDEO_SCRIPT.md`](docs/VIDEO_SCRIPT.md).

## 6. Reporte de IA

[`docs/AI_REPORT.md`](docs/AI_REPORT.md): herramientas, uso, verificación independiente
y limitaciones.

## 7. Desafíos y próximos pasos

**Desafíos resueltos**

- **Bloqueo circular del gate de confianza.** `review_gate.py` corre desde `main` con un
  inventario fijo de jobs, así que E02/E04 se integraron como pasos y no como jobs
  ([ADR-0007](docs/adr/ADR-0007-monorepo-pipeline-unico.md)).
- **Historial importado con valores de demostración.** Gitleaks marcaba la clave de ejemplo
  de AWS y tokens `alg:none` del E02. Se documentaron como excepciones ligadas a su commit,
  sin allowlists globales ni `--no-verify`.
- **Fallos que solo aparecían en un runner Linux real.** Gitleaks no generaba informe con
  `--cap-drop ALL`, el gate contaba su propio check como job y la protección de ramas
  devolvía 422. Se corrigieron con pruebas de regresión.
- **ATT&CK cambia bajo los pies.** v20 renumeró T1562.008. El validador fija v20.1 por
  SHA-256.

**Próximos pasos**

1. Medir en GitHub el tiempo real del pipeline unificado (**pendiente de evidencia de
   ejecución**; la última medición, antes de la integración, fue de 209–219 s).
2. Añadir un tercer owner y ejecutar la demostración real del break-glass.
3. Desplegar en una cuenta AWS: `apply`, puntuación de Security Hub y prueba de WAF y
   GuardDuty (**pendiente de evidencia de ejecución**).
4. Completar el enriquecimiento de IP (VirusTotal, AbuseIPDB, Shodan, OTX) con API keys.
5. Implementar P1 (MFA + SCP, DNS Firewall) y P2 (aislamiento automático, firma de imágenes).
6. Corregir los hallazgos bonus B01–B04 de la app VAPT.

## 8. Matriz de cumplimiento

| Criterio | Expectativa mínima | Dónde se evidencia | Estado |
|---|---|---|---|
| **01 Pipeline** | Todos los stages activos | [`test_build.yaml`](.github/workflows/test_build.yaml): Tests, SAST, SCA, Container and DAST, Secrets, IaC | ✅ |
| | Quality gates, 0 CRITICAL/HIGH sin supresión documentada | [`gate.py`](security/gate.py), [`SUPPRESSIONS.md`](docs/SUPPRESSIONS.md) (razón, fecha y responsable), [ADR-0002](docs/adr/ADR-0002-quality-gates-umbrales-cvss.md) | ✅ |
| | SBOM en cada build | Artefacto `sbom-<run>`: CycloneDX 1.7 de la API y del VAPT; `image-sbom` de la imagen | ✅ local · run real tras push |
| | Break-glass documentado | [ADR-0006](docs/adr/ADR-0006-break-glass.md), [`SECURITY-OPERATIONS.md`](docs/SECURITY-OPERATIONS.md#break-glass-operativo), [`review_gate.py`](security/review_gate.py) | ✅ documentado · demo real pendiente (3.er owner) |
| | ≤ 15 min documentado | Presupuesto de 900 s medido por el gate; optimizaciones en [`SECURITY-OPERATIONS.md`](docs/SECURITY-OPERATIONS.md#tiempo-caches-y-alcance) | ✅ 209–219 s antes de la integración · **pendiente** tras ella |
| | Gitleaks pre-commit + stage | [`.githooks/pre-commit`](.githooks/pre-commit), job Secrets | ✅ |
| | Checkov bloquea SG 0.0.0.0/0 en 22/3389 | [`probe_checkov.py`](infra/probe_checkov.py) (16 variantes bloqueadas) | ✅ |
| | DAST autenticado contra staging | [`DAST.md`](docs/DAST.md); run real con `credential_source: github-secret`, cobertura 11/11 | ✅ |
| **02 VAPT** | ≥ 7/10 tipos con PoC real | 10/10: [`poc/run_all.py`](vapt/poc/run_all.py), [`poc_vulnerable.txt`](vapt/evidence/poc_vulnerable.txt) | ✅ |
| | Vectores CVSSv3 correctos | 10/10 recalculados con la librería `cvss` (FIRST v3.1) | ✅ |
| | ≥ 8 remediados con prueba | 10/10, 24 tests: [`tests/`](vapt/tests/), [`tests_secure.txt`](vapt/evidence/tests_secure.txt) | ✅ |
| | Reporte ejecutivo y PDF versionado | [`VAPT_REPORT.md`](vapt/report/VAPT_REPORT.md) §1, [`VAPT_REPORT.pdf`](vapt/report/VAPT_REPORT.pdf) | ✅ |
| | Bonus: hallazgos adicionales | B01–B04 en el informe §5, [`bonus_findings.py`](vapt/poc/bonus_findings.py) | ✅ |
| **03 Hardening** | `terraform validate`/`plan` sin errores | [`terraform-validate.txt`](docs/evidence/terraform-validate.txt), [`terraform-plan.txt`](docs/evidence/terraform-plan.txt) | ✅ |
| | Controles implementados | [`modules/security-baseline/`](modules/security-baseline/), [`controls.py`](infra/checks/controls.py) | ✅ código · `apply` pendiente |
| | Tabla CIS AWS v1.4 / ISO 27001:2022 / Ley 1581 | [`infra/README.md`](infra/README.md#matriz-de-alcance-estático-y-normativo) | ✅ |
| | Salida de Checkov | [`checkov.txt`](docs/evidence/checkov.txt) (código y plan, 0 fallos) | ✅ |
| | Security Hub score | — | **Pendiente de evidencia de ejecución** |
| **04 Detección e IR** | IOCs enriquecidos | [`IOCs.md`](detection-ir/threat-intel/IOCs.md), [`ip_enrichment.md`](detection-ir/threat-intel/ip_enrichment.md) (comandos listos) | ✅ IOCs · reputación **pendiente** (API keys) |
| | ≥ 3 reglas Sigma válidas | 4 reglas, 0 errores/0 issues: [`sigma_check.txt`](detection-ir/evidence/sigma_check.txt) | ✅ |
| | Playbook CLI exacto con rollback | [`containment_playbook.md`](detection-ir/playbook/containment_playbook.md) (5 pasos, rollback en cada uno) | ✅ |
| | ≥ 6 técnicas ATT&CK | 9 técnicas: [`IR_REPORT.md`](detection-ir/IR_REPORT.md) §5 | ✅ |
| | Resumen CEO | [`IR_REPORT.md`](detection-ir/IR_REPORT.md) §1 y [PDF](detection-ir/report/IR_REPORT.pdf) | ✅ |
| **05 Documentación** | README completo | Este archivo (8 secciones) | ✅ |
| | Conventional Commits | `git log --oneline` (commits atómicos con `Refs:`) | ✅ |
| | ADRs | 7 en [`docs/adr/`](docs/adr/) | ✅ |
| | Diagrama | [`docs/diagrams/`](docs/diagrams/) (Mermaid + PNG) | ✅ |
| | Video | Sección 5 | **Pendiente:** URL del autor |

Auditoría detallada previa: [`AUDITORIA_ENTREGABLES.md`](AUDITORIA_ENTREGABLES.md).
Plan de remediación: [`REMEDIATION_PLAN.md`](REMEDIATION_PLAN.md).
