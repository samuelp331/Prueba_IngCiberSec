# ADR-0007 — Monorepo con un único pipeline y un inventario de jobs fijo

- **Estado:** Aceptado (2026-12-07)
- **Entregables:** 01–05

## Contexto

Los entregables 02 (VAPT) y 04 (IR) venían de repositorios con su propio workflow.
Integrarlos en un monorepo podía duplicar pipelines o abrir huecos. Además,
`security/review_gate.py` corre siempre desde la rama predeterminada y rechaza cualquier
run cuyo conjunto de jobs no coincida exactamente con `JOBS`.

## Decisión

- El E02 entra en `vapt/` con **`git subtree`**, conservando sus 44 commits originales. Su
  workflow se elimina y sus controles pasan al pipeline raíz.
- **No se añaden jobs.** VAPT (PoC 10/10, pytest seguro, bonus) va en el job *Tests*.
  Su SCA y SBOM van en *SCA*. Checkov del Threat Intel Set y `check_sigma.py` van en *IaC*.
- Cada entregable usa un venv aislado con `--require-hashes` y sus propios lockfiles.
- No se usan filtros `paths`: un check requerido filtrado queda pendiente y bloquea el
  merge. El paralelismo entre jobs mantiene el pipeline dentro del presupuesto.
- `security/test_monorepo_workflow.py` exige que los nombres de job sigan coincidiendo con
  `review_gate.JOBS`.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| Jobs nuevos `vapt` y `detection` | El gate de `main` rechazaría el PR que los introduce (bloqueo circular). Requeriría dos PR coordinados y aprobaciones adicionales. |
| Mantener los workflows por carpeta | GitHub solo ejecuta `.github/` de la raíz; quedarían como código muerto y duplicado. |
| Copiar los archivos sin historial | Pierde los commits atómicos del E02, que son evidencia del criterio de documentación. |

## Consecuencias

- El job *Tests* tarda más (unos 30–60 s más), pero corre en paralelo con *Container and
  DAST*, que es el más lento.
- Añadir jobs en el futuro exige primero cambiar `JOBS` en `main`, en un PR propio revisado
  por dos owners.
- El tiempo real del pipeline unificado queda **pendiente de evidencia de ejecución** en
  GitHub. La última medición, antes de la integración, fue de 209–219 s.
