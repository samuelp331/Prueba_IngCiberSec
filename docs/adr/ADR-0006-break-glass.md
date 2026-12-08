# ADR-0006 — Break-glass del pipeline

- **Estado:** Aceptado (2026-12-07). Demostración real pendiente de un tercer owner.
- **Entregable:** 01 — Pipeline DevSecOps

## Contexto

El pipeline debe terminar en 15 minutos o menos. Si un incidente obliga a integrar un
cambio urgente con el CI lento, hace falta una excepción. Una excepción mal diseñada (un
admin que salta la protección o un `--no-verify`) es una puerta trasera sin rastro.

## Decisión

- **Alcance mínimo:** solo exceptúa el **presupuesto de tiempo** (900 s). Ningún fallo de
  tests, SAST, SCA, imagen, DAST, IaC, secretos o integridad de política es exceptuable
  (`never_bypass` en `security/review-policy.json`).
- **Dos aprobadores CODEOWNERS:** ambos owners incluyen en una revisión APPROVED del SHA
  un marcador generado por `security/break_glass_request.py`. El marcador vincula SHA,
  run, intento, solicitante, motivo y vencimiento (24 h como máximo). El autor y el
  solicitante no cuentan como aprobadores.
- **Antes del check verde**, el workflow de confianza crea un Issue
  `[CRITICAL][break-glass]` con la etiqueta `security/critical` y añade un registro JSON
  append-only en la rama `security-audit`. Si cualquiera de los dos falla, la excepción se
  rechaza.
- Un workflow programado cada 5 minutos revoca los checks vencidos.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| Bypass de administrador en la protección de ramas | No deja registro auditado ni exige dos personas. `enforce_admins` está activo. |
| Etiqueta `skip-ci` | Cualquiera con escritura salta todos los controles. |
| Excepción por control de seguridad | Convierte el break-glass en una forma de ignorar vulnerabilidades. |

## Consecuencias

- Con dos owners, el autor de un PR de política no reúne dos aprobaciones válidas. La
  demostración real necesita un tercer owner: **pendiente de evidencia de ejecución**.
- La revocación depende del scheduler de GitHub, que puede retrasarse; no es instantánea.
- La lógica tiene pruebas unitarias (`security/test_review_gate.py`). La creación real del
  Issue y del registro solo se verifica en GitHub.
