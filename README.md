# FleetSec — Prueba de Ingeniería en Ciberseguridad

FleetSec es una API Django + Django REST Framework para registrar incidentes de
flota, con autenticación JWT (simplejwt) y roles por grupo. Este README es el
documento maestro de la entrega: reúne el setup, el estado de seguridad, las
decisiones de arquitectura, el reporte de uso de IA y los próximos pasos de los
cuatro entregables.

| Entregable | Contenido | Ubicación / Documentación |
|---|---|---|
| **01 — Pipeline DevSecOps** | GitHub Actions con tests, SAST, SCA, imagen, DAST autenticado, secretos e IaC; revisión de confianza e Issues automáticos | Este repo · [docs/SECURITY-OPERATIONS.md](docs/SECURITY-OPERATIONS.md), [docs/DAST.md](docs/DAST.md) |
| **02 — Análisis y remediación de vulnerabilidades (VAPT)** | App propia con 10 vulnerabilidades, PoCs ejecutables, remediaciones (flag `SECURE_MODE`), pytest y reporte VAPT en PDF | Repositorio `entregable-02-vapt` (clonar) |
| **03 — Baseline de seguridad AWS** | Módulo Terraform `modules/security-baseline`: KMS, CloudTrail, Config, GuardDuty, Security Hub, WAF, S3, RDS y ECS, evaluado sin cuenta AWS | Este repo · [infra/README.md](infra/README.md) |
| **04 — Detección y respuesta a incidentes** | IOCs, threat intel, 4 reglas Sigma, playbook de contención AWS CLI + rollback e informe IR (MITRE, RCA, resumen CEO) en PDF | Carpeta `detection-ir/` |

Registro de supresiones: [docs/SUPPRESSIONS.md](docs/SUPPRESSIONS.md). API:
[docs/API.md](docs/API.md).

---

## 1. Instrucciones de setup

### 1.1 Entregables 01 y 03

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

### 1.2 Entregable 02 — VAPT (repositorio aparte)

```bash
git clone https://github.com/samuelp331/entregable-02-vapt.git
cd entregable-02-vapt
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

```bash
# Explotar las 10 vulnerabilidades contra la app en vivo
python poc/run_all.py
```

```bash
# Validar que cada remediación bloquea el payload (SECURE_MODE=1)
pytest -q
```

El reporte completo está en `report/VAPT_REPORT.pdf`.

### 1.3 Entregable 04 — Detección e IR (carpeta `detection-ir/`)

```bash
# Validar reglas Sigma y JSON de políticas
python -c "import yaml,glob; [yaml.safe_load(open(f)) for f in glob.glob('detection-ir/sigma/*.yml')]"
```

El informe de incidente está en `detection-ir/report/IR_REPORT.pdf`; el playbook
de contención en `detection-ir/playbook/containment_playbook.md`.

### 1.4 Pipeline de seguridad (E01)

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

### 1.5 Dependencias

`requirements.in` declara las dependencias directas de la aplicación y
`requirements-dev.in` añade las herramientas de desarrollo. Los archivos `.txt`
fijan versiones y hashes. Para regenerarlos, en un entorno de mantenimiento:

```powershell
python -m piptools compile --upgrade --generate-hashes --output-file=requirements.txt requirements.in
```

```powershell
python -m piptools compile --upgrade --generate-hashes --allow-unsafe --strip-extras --output-file=requirements-dev.txt requirements-dev.in
```

---

## 2. Diagrama: estado actual vs. objetivo de seguridad

**Estado inicial (antes de la intervención)** — la aplicación corría con
despliegue manual, sin controles automatizados y con superficie expuesta:

```mermaid
flowchart LR
    Dev[Desarrollador] -->|push directo a main| Repo[(Repositorio)]
    Repo -->|build manual| Img[Imagen :latest]
    Img --> Prod[Producción]
    subgraph Riesgos
      R1[Sin SAST/SCA/DAST]
      R2[Secretos en código]
      R3[IaC sin validar · SG 0.0.0.0/0]
      R4[Sin trazabilidad ni alarmas]
      R5[Sin detección ni playbook IR]
    end
    Prod -.-> R1 & R2 & R3 & R4 & R5
```

**Estado objetivo (implementado)** — todo cambio atraviesa gates automáticos,
la infraestructura nace endurecida y hay detección + respuesta:

```mermaid
flowchart LR
    Dev[Desarrollador] -->|PR + 2 revisores code-owner| PR{Pull Request}
    PR --> Gates[["Gates paralelos:\nSAST · SCA · SBOM\nContainer · DAST autenticado\nSecrets · IaC"]]
    Gates -->|aprueba| Review[security_review\nprocedencia + break-glass]
    Review --> Img[Imagen pinned @sha256]
    Img --> AWS[["Baseline AWS endurecido:\nKMS CMK · CloudTrail + alarmas\nConfig · GuardDuty · SecurityHub\nWAF · S3/RDS privados cifrados"]]
    AWS --> Detect[["Detección:\n4 reglas Sigma · Threat Intel\nIOCs → GuardDuty"]]
    Detect --> IR[["Respuesta:\nPlaybook AWS CLI + rollback\nMITRE ATT&CK · RCA"]]
```

| Dimensión | Estado inicial | Estado objetivo (este trabajo) |
|---|---|---|
| Entrega de código | Push directo, sin revisión | PR obligatorio, 2 revisores code-owner, ramas protegidas |
| Seguridad del código | Sin análisis | SAST + SCA + SBOM + secretos con gates que bloquean |
| Runtime | Imagen `:latest`, sin DAST | Imagen pinned por digest + DAST autenticado ZAP (cobertura ≥ 80 %) |
| Infraestructura | Manual, sin cifrado garantizado | Terraform endurecido (KMS CMK, S3/RDS privados, WAF, Multi-AZ) validado offline |
| Visibilidad | Sin logs centralizados | CloudTrail multi-región + Config + GuardDuty + SecurityHub + alarmas SNS |
| Respuesta a incidentes | Ad-hoc | Reglas Sigma, threat intel, playbook con rollback, mapeo MITRE |

---

## 3. ADRs — decisiones clave de arquitectura

> Formato: contexto → decisión → consecuencia. Cada ADR refleja una disyuntiva
> real resuelta en la entrega.

### ADR-01 — Flag `SECURE_MODE` para demostrar vulnerabilidad y remediación en un mismo código (E02)
- **Contexto:** el entregable exige probar la vulnerabilidad *y* su corrección.
- **Decisión:** cada vulnerabilidad vive detrás de un flag `SECURE_MODE`; `0`
  ejecuta la ruta vulnerable, `1` la remediada. Los PoCs atacan `0`; los tests
  verifican que `1` bloquea el payload sin romper el flujo legítimo.
- **Consecuencia:** evidencia reproducible de antes/después sin mantener dos
  bases de código; el evaluador alterna con una variable de entorno.

### ADR-02 — Umbral SCA diferenciado: 8.0 directo / 9.0 transitivo
- **Contexto:** bloquear por cualquier CVE satura al equipo; ignorarlos es
  negligente.
- **Decisión:** `security/gate.py` falla con CVSS ≥ 8.0 en dependencias
  **directas** (`requirements.in`) y ≥ 9.0 en transitivas, por el menor control
  sobre estas últimas.
- **Consecuencia:** prioriza lo accionable; las transitivas de severidad alta
  pero no crítica quedan como deuda documentada, no como bloqueo ciego.

### ADR-03 — WAF CommonRuleSet en BLOCK con override COUNT acotado (W-COUNT-01)
- **Contexto:** `SizeRestrictions_BODY` del CommonRuleSet rechaza bodies > 8 KB;
  los campos `Incidente`/`AccionIncidente` admiten descripciones largas con
  escapes que superan ese límite tras autenticar.
- **Decisión:** el grupo entero permanece en BLOCK; **solo** la subregla
  `SizeRestrictions_BODY` pasa a COUNT, documentado en el código y con fecha de
  revisión (2027-03-07).
- **Consecuencia:** se evita un falso positivo que rompería la app sin abrir un
  hueco general; la excepción es mínima, trazable y caduca.

### ADR-04 — Evaluación de infraestructura offline, sin cuenta AWS
- **Contexto:** no se dispone de una cuenta AWS para desplegar.
- **Decisión:** `infra/evaluate.py` corre `fmt`, `validate`, `plan` offline,
  Checkov y controles propios; la tabla de cumplimiento marca `FAIL`/`N/A` los
  controles que **no** pueden probarse sin cuenta (claves root, MFA root, score
  Security Hub).
- **Consecuencia:** se acredita el diseño sin simular evidencia operativa; se
  distingue explícitamente "detección modelada" de "control operativo".

### ADR-05 — Break-glass con Issue `[CRITICAL]` y doble revisión code-owner
- **Contexto:** una excepción de emergencia no puede saltarse el control sin
  dejar rastro.
- **Decisión:** `security_review.yaml` es el único workflow con permisos de
  escritura; una excepción abre un Issue `[CRITICAL][break-glass]` y exige 2
  revisores code-owner, `dismiss_stale_reviews` y `enforce_admins`.
- **Consecuencia:** el break-glass es auditable y temporal; ningún actor único
  (ni admin) puede eludir la revisión.

### ADR-06 — `eventHour` como campo derivado del SIEM en reglas Sigma (E04)
- **Contexto:** la detección "fuera de horario" necesita la hora del evento,
  pero CloudTrail entrega `eventTime` (ISO-8601), no una hora desglosada.
- **Decisión:** las reglas documentan `eventHour` como **campo derivado** y
  especifican su creación (`eval eventHour=strftime(_time,"%H")` en Splunk o
  *runtime field* en Elastic) antes de evaluar la condición.
- **Consecuencia:** se evita un falso negativo silencioso (una regla que parsea
  pero nunca dispara); la cobertura es real, no aparente. Ver §5.

### ADR-07 — Remediación XXE con `defusedxml.ElementTree` (no `defusedxml.lxml`)
- **Contexto:** `defusedxml.lxml` está marcado como deprecado/sin soporte.
- **Decisión:** el parser seguro usa `defusedxml.ElementTree.fromstring`.
- **Consecuencia:** la remediación no depende de un módulo sin mantenimiento.

---

## 4. Video de sustentación

🎥 **Enlace al video:** _(pendiente — reemplazar por la URL de YouTube/Drive no listado)_

`https://<completar-enlace-del-video>`

## 5. Reporte de IA

### 5.1 Herramientas y tareas concretas donde apliqué IA

| Herramienta | Tarea concreta (no genérica) | Qué hice yo (criterio / verificación) |
|---|---|---|
| Claude, Codex | Auditoria y checklist de los entregables | realicé multiples auditrias para la comprobacion y automatizacion de pruebas, para lklevar un flujo de trabajo más agil evitando errores y requisitos faltantes |
| Claude (Claude Code) | **E02:** app Flask con las 10 vulnerabilidades (`app/security.py`, `app/vulns/v01..v10`) | Ejecuté los PoCs (10/10 explotadas) y `pytest` (24/24) para confirmar que cada fix bloquea el payload y permite el flujo legítimo |
| Claude | **E02:** PoCs ejecutables (`poc/vNN_*.py`, `run_all.py`) y tests | Corrí todo contra la app en vivo; verifiqué que la evidencia fuera salida real, no inventada |
| Claude | **E04:** 4 reglas Sigma, playbook AWS CLI con rollback, threat-intel set + Terraform, informe IR | Validé parseo YAML/JSON, revisé cada comando AWS CLI y recalculé el mapeo ATT&CK contra la línea de tiempo |
| Claude | **E02/E04:** reportes en Markdown → **PDF** (pandoc + Chrome headless) | Verifiqué PDF con texto seleccionable y encoding correcto |
| Claude | Agrupacion de reportes y generacion de readme | Revisé cada reporte generado por la documentacion y la compacté en un unico readme para formato de entrega, revisé que la informacion no tuviera huecos argumentales y fuera acorde a lo realizado |
| Semgrep / Trivy / Checkov / Gitleaks | **E01/E03:** SAST/SCA, imagen, IaC y secretos | Interpreté hallazgos y ajusté umbrales/supresiones (razón·fecha·responsable), no los acepté a ciegas |
| `whois`/VirusTotal/AbuseIPDB/Shodan/OTX | **E04:** enriquecimiento de IOCs | Dejé los comandos y ejecuté las consultas; la IA no rellenó puntuaciones de reputación |

### 5.2 Una alucinación / error de seguridad generado por la IA (detección y corrección)

**Caso — generacion de payloads**

La IA generó un payload de protección de ramas que enviaba simultáneamente contexts y checks; GitHub lo rechazó con HTTP 422. Mi criterio fue exigir evidencia de ejecución antes de considerar aplicada la protección. La corrección conservó únicamente checks, vinculados a la aplicación correspondiente, y añadió una prueba de regresión.


### 5.3 Tareas de ciberseguridad que NO delegaría a IA sin supervisión

No delegaría sin revisión humana:

- Aceptación y puntuación final de riesgo (CVSS/criticidad): la IA genera pruebas que se consideran perfectas en el entorno, siempre tiende a generar las condiciones donde no se generan errores lo que hace que la aceptacion sea enmascarada
- Ejecución de comandos de contención en producción: Pueden generar perdida de informacion, un 'rm -rf' mal enrutado puede perder todo un proyecto.
- Generar commits: un commit sin supervision generan situaciones que no se requerian o errores de desarrollo, haceindo el historial de commits más extenso y sucio
- Despliegue de reglas de detección a producción: una regla mal construida da falsa sensación de cobertura o inunda de falsos positivos.
- Manejo/rotación de secretos y cambios de políticas IAM en producción.
- Clasificación final verdadero/falso positivo de un hallazgo.


---

## 6. Desafíos y próximos pasos

### 6.1 Desafíos encontrados

- **Evaluar infraestructura sin cuenta AWS:** se resolvió con `plan` offline +
  Checkov + controles propios, declarando honestamente qué no puede probarse
  (ver tabla de cumplimiento en [infra/README.md](infra/README.md)).
- **Falsos negativos silenciosos en detección:** las reglas de la IA parecían
  correctas pero referenciaban campos inexistentes (ver §5.2 / ADR-06).
- **DAST autenticado:** mantener el JWT Bearer válido durante el escaneo ZAP sin
  exponer credenciales exigió un flujo de autenticación dedicado y cobertura
  OpenAPI ≥ 80 %.
- **Equilibrio del WAF:** bloquear ataques sin romper la app legítima obligó a la
  excepción acotada W-COUNT-01 (ADR-03).

### 6.2 Próximos pasos

Fuera del repositorio / requieren cuenta o runs reales:

- Sustituir los propietarios de ejemplo de `.github/CODEOWNERS` por cuentas reales.
- Aplicar la protección de ramas con `security/branch_protection.py`.
- Crear el secret `STAGING_DAST_PASSWORD`.
- Obtener evidencia de runs reales en GitHub Actions y desplegar el baseline en
  una cuenta AWS para medir el score real de Security Hub (objetivo ≥ 80 %).

De contenido:

- Completar los campos `<completar>` de reputación en
  `detection-ir/threat-intel/ip_enrichment.md` ejecutando las consultas
  VirusTotal/AbuseIPDB/Shodan/OTX con API keys *free tier* (no se incluyen cifras
  inventadas).
- Cerrar los `FAIL`/`N/A` de la tabla de cumplimiento (claves root, MFA root,
  score Security Hub) una vez exista cuenta AWS.
- Automatizar el despliegue de las reglas Sigma al SIEM con validación de esquema
  previa.

Los detalles operativos están en
[docs/SECURITY-OPERATIONS.md](docs/SECURITY-OPERATIONS.md) y en
[infra/README.md](infra/README.md).
