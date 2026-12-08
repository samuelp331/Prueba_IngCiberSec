# ADR-0002 — Quality gates y umbrales CVSS del pipeline

- **Estado:** Aceptado (2026-12-07)
- **Entregable:** 01 — Pipeline DevSecOps

## Contexto

Un gate que bloquea por cualquier hallazgo se acaba desactivando. Uno que solo informa no
protege nada. Cada herramienta tenía que tener un criterio de bloqueo explícito, verificable
y sin atajos (`nosem`, ignorefiles, `|| true`).

## Decisión

| Stage | Herramienta (fijada por digest) | Bloquea |
|---|---|---|
| SAST | Semgrep + reglas propias | HIGH/CRITICAL; inventario de fuentes incompleto; `nosem` desactivado |
| SCA | Trivy fs sobre los lockfiles (API y VAPT) | CVSSv3 ≥ 8.0 en dependencia directa o ≥ 9.0 en transitiva; falta de CVSSv3; inventario distinto del lock |
| Imagen | Trivy sobre la imagen exportada | Cualquier CRITICAL; FROM sin digest |
| DAST | ZAP autenticado (JWT real) | HIGH/CRITICAL; cobertura autenticada incompleta |
| Secretos | Gitleaks (hook pre-commit + historial en CI) | Cualquier hallazgo sin excepción ligada a commit |
| IaC | Checkov (código y plan) + controles propios | Cualquier fallo sin skip registrado; SG con 0.0.0.0/0 en 22/3389 |

- Los umbrales de SCA (8.0 / 9.0) los fija el enunciado del Entregable 01 (A4). Se toma el
  máximo `V3Score` disponible.
- El SBOM CycloneDX 1.7 se publica **solo** si el gate SCA aprueba. Se valida contra el
  esquema oficial y queda ligado al lock y al commit.
- Toda supresión lleva razón, fecha, responsable y revisión, inline y en
  `docs/SUPPRESSIONS.md`. Los validadores rechazan las que no tienen esos campos.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| Bloquear todo HIGH en SCA | Lo contradice el umbral pedido y bloquea por CVE transitivos sin ruta explotable. |
| Gates en modo aviso (`continue-on-error`) | No impiden integrar. Las pruebas del workflow lo prohíben. |
| Herramientas por etiqueta (`:latest`) | No es reproducible. Una imagen comprometida entraría sin revisión. |

## Consecuencias

- Una dependencia directa con CVSS 7.x pasa SCA. Queda visible en `sca.json` y debe
  revisarse.
- Cualquier excepción nueva exige un PR que toca rutas de política, y por tanto dos owners.
- Los umbrales se versionan en código (`security/gate.py`) y tienen pruebas de frontera
  (7.9/8.0, 8.9/9.0).
