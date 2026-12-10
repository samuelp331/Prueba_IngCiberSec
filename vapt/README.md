# Entregable 02 — Análisis y Remediación de Vulnerabilidades (VAPT)

Aplicación vulnerable **propia y mínima** (Python / Flask / SQLite) que implementa, demuestra y
remedia las 10 clases de vulnerabilidad del entregable. Un único código base alterna entre la
versión vulnerable y la remediada con la variable `SECURE_MODE`, de modo que la corrección queda
lado a lado con el defecto.

- 📄 **Reporte VAPT completo:** [`report/VAPT_REPORT.md`](report/VAPT_REPORT.md)
- 🧪 **PoC reales (transcripción):** [`evidence/poc_vulnerable.txt`](evidence/poc_vulnerable.txt)
- ✅ **Validación de fixes (transcripción):** [`evidence/tests_secure.txt`](evidence/tests_secure.txt)

## Estado

| | |
|---|---|
| Vulnerabilidades demostradas con PoC | **10 / 10** |
| Vulnerabilidades remediadas | **10 / 10** (mínimo exigido: 8) |
| Pruebas de validación | **24 passed** |
| Hallazgos bonus (abiertos en modo seguro) | **4** (B01–B04, informe §5) |

## Integración en el monorepo

Este directorio se importó con `git subtree` desde `entregable-02-vapt`, con sus 44 commits.
Su workflow propio se fusionó en el pipeline raíz (`.github/workflows/test_build.yaml`): el
job **Tests** ejecuta los 10 PoC, los 24 tests en `SECURE_MODE=1` y `poc/bonus_findings.py`,
y el job **SCA** analiza `requirements.txt` (lockfile con hashes; los rangos están en
`requirements.in`) y publica su SBOM CycloneDX. `docker compose up` desde la raíz levanta
esta app en <http://127.0.0.1:5000>.

## Instalación y uso

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Ejecutar la app:

```bash
SECURE_MODE=0 python run.py   # versión VULNERABLE (para los PoC)
SECURE_MODE=1 python run.py   # versión REMEDIADA
```

Ejecutar todos los PoC contra la app vulnerable (la levanta y la apaga sola):

```bash
PYTHONPATH=. python poc/run_all.py
```

Ejecutar la suite de validación de las remediaciones:

```bash
SECURE_MODE=1 PYTHONPATH=. python -m pytest -v
```

## Hallazgos

| ID | Vulnerabilidad | CWE | CVSS v3.1 | OWASP 2021 | Módulo | PoC | Test |
|----|----------------|-----|-----------|------------|--------|-----|------|
| V01 | SQL Injection | CWE-89 | 9.8 | A03 | `app/vulns/v01_sqli.py` | `poc/v01_sqli.py` | `tests/test_v01_sqli.py` |
| V02 | JWT `alg:none` | CWE-345 | 9.1 | A07 | `app/vulns/v02_jwt.py` | `poc/v02_jwt.py` | `tests/test_v02_jwt.py` |
| V03 | SSRF | CWE-918 | 8.8 | A10 | `app/vulns/v03_ssrf.py` | `poc/v03_ssrf.py` | `tests/test_v03_ssrf.py` |
| V04 | XXE | CWE-611 | 8.6 | A05 | `app/vulns/v04_xxe.py` | `poc/v04_xxe.py` | `tests/test_v04_xxe.py` |
| V05 | Mass Assignment | CWE-915 | 8.1 | A08 | `app/vulns/v05_mass_assignment.py` | `poc/v05_mass_assignment.py` | `tests/test_v05_mass_assignment.py` |
| V06 | Path Traversal | CWE-22 | 7.5 | A01 | `app/vulns/v06_path_traversal.py` | `poc/v06_path_traversal.py` | `tests/test_v06_path_traversal.py` |
| V07 | Missing Rate Limiting | CWE-307 | 7.5 | A07 | `app/vulns/v07_rate_limit.py` | `poc/v07_rate_limit.py` | `tests/test_v07_rate_limit.py` |
| V08 | Logging de PII | CWE-359 | 7.5 | A09 | `app/vulns/v08_pii_logging.py` | `poc/v08_pii_logging.py` | `tests/test_v08_pii_logging.py` |
| V09 | IDOR | CWE-639 | 6.5 | A01 | `app/vulns/v09_idor.py` | `poc/v09_idor.py` | `tests/test_v09_idor.py` |
| V10 | Hardcoded Credentials | CWE-798 | 9.0 | A07 | `app/vulns/v10_hardcoded_creds.py` | `poc/v10_hardcoded_creds.py` | `tests/test_v10_hardcoded_creds.py` |

## Estructura

```
app/                      aplicación Flask (factory + config + seguridad)
  config.py               flag SECURE y secretos hardcodeados (V10)
  database.py             esquema y datos semilla SQLite
  security.py             JWT, guard SSRF y redacción de PII (variantes vuln/segura)
  vulns/vNN_*.py          un módulo por hallazgo (blueprint autodescubierto)
poc/                      PoC ejecutables, uno por hallazgo + run_all.py
tests/                    pruebas de validación de las remediaciones (pytest)
report/VAPT_REPORT.md     reporte VAPT (resumen ejecutivo, fichas, superficie de ataque)
evidence/                 transcripciones reales de PoC y pruebas
```

## Advertencia

Esta aplicación es **deliberadamente insegura** y contiene credenciales de demostración en el
código (hallazgo V10) y un archivo señuelo `secret_internal.txt`. Es solo para fines educativos:
**no exponerla a redes no confiables** y no reutilizar ninguno de sus valores.
