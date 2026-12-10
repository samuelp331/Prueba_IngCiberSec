# ADR-0004 — WAF: BLOCK por defecto y un único override COUNT

- **Estado:** Aceptado (2026-12-07), revisión 2027-03-07
- **Entregable:** 03 — Hardening AWS (`modules/security-baseline/waf-acl/`)

## Contexto

Las reglas administradas de AWS WAF se pueden desplegar en COUNT (solo métricas) o en
BLOCK. Desplegar todo en COUNT es habitual "para no romper nada". En la práctica deja la
API sin protección indefinidamente. La API de incidentes acepta descripciones de hasta 5000
caracteres, y un JSON de incidente con acciones puede superar los 8 KB que inspecciona
`SizeRestrictions_BODY`.

## Decisión

- Todas las reglas y grupos administrados (CommonRuleSet, KnownBadInputs, SQLi,
  rate limit de autenticación y restricción geográfica) van en **BLOCK**.
- **Un solo override COUNT**, a nivel de regla individual: `SizeRestrictions_BODY`
  (W-COUNT-01). Va con razón, control compensatorio (la API valida longitudes después de
  autenticar), responsable y fecha de revisión.
- `infra/checks/controls.py` (`WAF_COUNT_ALLOWLIST`) falla si aparece cualquier otro
  COUNT o un grupo completo en COUNT. Una prueba de mutación lo verifica.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| Todo en COUNT durante un periodo de observación | Sin fecha de salida verificable, se queda en COUNT. |
| Desactivar `SizeRestrictions_BODY` | Pierde las métricas de cuerpos grandes; COUNT las conserva. |
| Subir el límite con una regla propia | WAF solo inspecciona los primeros bytes del cuerpo. Una regla propia no resuelve la inspección y añade mantenimiento. |

## Consecuencias

- Los cuerpos grandes legítimos pasan. Los maliciosos los siguen bloqueando las demás
  reglas (SQLi, KnownBadInputs) sobre la parte inspeccionada.
- Cualquier COUNT nuevo exige cambiar la allowlist del control, y por tanto un PR que
  revisen dos owners.
- La efectividad real en AWS (falsos positivos) queda pendiente de evidencia de ejecución.
