# ADR-0001 — Stack de la aplicación vulnerable del VAPT

- **Estado:** Aceptado (2026-12-07)
- **Entregable:** 02 — VAPT (`vapt/`)

## Contexto

El Entregable 02 exige explotar al menos 7 de 10 tipos de vulnerabilidad con un PoC real,
remediar al menos 8 con una prueba y entregar un informe con CVSS v3.1. Hacía falta un
objetivo controlado: auditar la API de producción (Django, Entregable 01) no permitía
introducir fallos a propósito sin contaminar el código que el pipeline protege.

## Decisión

Una aplicación propia y mínima en **Python 3 / Flask / SQLite** con un único binario y un
flag `SECURE_MODE`:

- `SECURE_MODE=0`: las 10 vulnerabilidades (V01–V10) están activas y `poc/run_all.py` debe
  explotar 10/10.
- `SECURE_MODE=1`: cada endpoint usa la ruta remediada y `pytest` valida las 10 correcciones
  (24 pruebas: payload malicioso rechazado + flujo legítimo aceptado).

Cada vulnerabilidad vive en su propio módulo `app/vulns/vNN_*.py`. Los blueprints se
descubren automáticamente, así que la versión vulnerable y la remediada se pueden comparar
en el mismo diff.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| DVWA / Juice Shop | El código no es propio. No permite escribir y probar la remediación, ni medir la regresión de cada fix. |
| Fallos inyectados en la API Django | Mezcla código vulnerable con el que protegen los gates del E01 y obliga a suprimir hallazgos SAST reales. |
| Dos aplicaciones separadas (vulnerable y segura) | Duplican el código. El revisor no ve el antes y el después en el mismo archivo. |

## Consecuencias

- El mismo PoC sirve como prueba de explotación y como prueba de regresión.
- SAST no se aplica a `vapt/app/`, que es vulnerable por diseño (S-SAST-01 en
  `docs/SUPPRESSIONS.md`). Lo compensan los PoC, los tests, SCA con SBOM y Gitleaks.
- La app solo se publica en `127.0.0.1` (compose y CI). No se despliega nunca.
- Las contraseñas en texto plano y los demás hallazgos bonus (B01–B04) siguen abiertos y
  documentados en el informe.
