# FleetSec — Prueba de Ingeniería en Ciberseguridad

FleetSec es una API Django + Django REST Framework para registrar incidentes de
flota, con autenticación JWT (simplejwt) y roles por grupo. El repositorio
contiene dos entregables:

| Entregable | Contenido | Documentación |
|---|---|---|
| 01: pipeline DevSecOps | GitHub Actions con tests, SAST, SCA, imagen, DAST autenticado, secretos e IaC; revisión de confianza e Issues automáticos | [docs/SECURITY-OPERATIONS.md](docs/SECURITY-OPERATIONS.md), [docs/DAST.md](docs/DAST.md) |
| 03: baseline de seguridad AWS | Módulo Terraform `modules/security-baseline`: KMS, CloudTrail, Config, GuardDuty, Security Hub, WAF, S3, RDS y ECS, evaluado sin cuenta AWS | [infra/README.md](infra/README.md) |

Registro de supresiones: [docs/SUPPRESSIONS.md](docs/SUPPRESSIONS.md). API:
[docs/API.md](docs/API.md).

## Pipeline de seguridad

`.github/workflows/test_build.yaml` se ejecuta en cada push y en cada pull
request hacia `main` o `develop`. Sus jobs corren en paralelo y `CI summary`
falla si alguno falla, se cancela o se omite.

| Job | Herramienta (fijada por digest o SHA) | Gate |
|---|---|---|
| Tests | `manage.py test` y unittests de seguridad | Cualquier fallo |
| SAST | Semgrep con reglas propias (`security/semgrep/`), sin `nosemgrep` | HIGH/CRITICAL o archivo sin analizar |
| SCA | Trivy fs sobre `requirements*.txt` y SBOM CycloneDX | CVSS ≥ 8.0 en dependencia directa o ≥ 9.0 en transitiva; el SBOM solo se publica si el gate aprueba |
| Container and DAST | Trivy sobre la imagen y ZAP autenticado contra esa misma imagen | CRITICAL en la imagen; HIGH en DAST; cobertura OpenAPI < 80 % |
| Secrets | Gitleaks: historial completo en push, commits del PR en pull request | Cualquier hallazgo no documentado |
| IaC | `infra/evaluate.py`: fmt, validate, plan offline, Checkov y controles propios | Cualquier fallo; límite de 15 min |

`security_review.yaml` (`workflow_run`) es el único workflow con permisos de
escritura. Verifica la procedencia de los artefactos, el presupuesto de 900 s y
las revisiones requeridas. También crea los Issues MEDIUM de DAST y gestiona el
break-glass.

## Puesta en marcha local

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements-dev.txt
```

```powershell
git config core.hooksPath .githooks
```

El hook `pre-commit` ejecuta Gitleaks (imagen fijada, requiere Docker) sobre el
contenido del índice y bloquea el commit si encuentra secretos. Si usas el
framework [pre-commit](https://pre-commit.com), `.pre-commit-config.yaml`
ejecuta el mismo script:

```powershell
pre-commit install
```

No uses `--no-verify`. Si el hook bloquea un falso positivo, documenta la
excepción como indica [docs/SUPPRESSIONS.md](docs/SUPPRESSIONS.md).

Pruebas y gates locales (requieren Docker para los analizadores):

```powershell
python manage.py test
```

```powershell
python -m unittest discover -s security -p "test_*.py"
```

```powershell
python security/ci_scan.py sast
```

```powershell
python security/secrets_scan.py
```

La evaluación de infraestructura con Terraform y Checkov locales se describe en
[infra/README.md](infra/README.md#reproducir-la-evaluación).

## Dependencias

`requirements.in` declara las dependencias directas de la aplicación y
`requirements-dev.in` añade las herramientas de desarrollo. Los archivos `.txt`
fijan versiones y hashes, incluidas las dependencias indirectas. Para
regenerarlos, en un entorno de mantenimiento:

```powershell
python -m piptools compile --upgrade --generate-hashes --output-file=requirements.txt requirements.in
```

```powershell
python -m piptools compile --upgrade --generate-hashes --allow-unsafe --strip-extras --output-file=requirements-dev.txt requirements-dev.in
```

## Acciones pendientes fuera del repositorio

- Sustituir los propietarios de ejemplo de `.github/CODEOWNERS` por cuentas reales.
- Aplicar la protección de ramas con `security/branch_protection.py`.
- Crear el secret `STAGING_DAST_PASSWORD`.
- Obtener evidencia de runs reales en GitHub y de una cuenta AWS.

Los pasos están en [docs/SECURITY-OPERATIONS.md](docs/SECURITY-OPERATIONS.md) y
en [infra/README.md](infra/README.md).
