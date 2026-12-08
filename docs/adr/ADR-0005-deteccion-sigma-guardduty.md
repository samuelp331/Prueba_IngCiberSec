# ADR-0005 — Detección: reglas Sigma + GuardDuty Threat Intel Set

- **Estado:** Aceptado (2026-12-07)
- **Entregable:** 04 — Detección e IR (`detection-ir/`)

## Contexto

El incidente pasó por cinco momentos detectables: login desde Tor sin MFA,
`AttachUserPolicy AdministratorAccess` fuera de horario, 387 `GetObject` en 8 minutos,
exfiltración hacia `185.220.101.22` y un intento de `DeleteTrail`. GuardDuty solo detectó
la parte de red y tarde. Hacía falta detección portable entre SIEMs y que los IOCs del
incidente se aprovecharan en AWS.

## Decisión

1. **Reglas Sigma** como formato de detección. Son independientes del SIEM y se convierten a
   Splunk, Elastic y otros con pySigma. Hay cuatro reglas: admin fuera de horario,
   manipulación de CloudTrail, SQLi en la aplicación y lectura masiva de S3. La última se
   expresa como **correlación `event_count`** (la sintaxis `| count()` está obsoleta).
2. **Validación en CI** con `detection-ir/check_sigma.py`: los 32 validadores de pySigma y
   las etiquetas contra **ATT&CK v20.1 fijado por SHA-256**, para que una versión nueva de
   MITRE no cambie el resultado sin cambios en el repositorio.
3. **GuardDuty Threat Intel Set** con las IP del incidente (exit nodes de Tor), cargado por
   CLI o Terraform en un bucket con CMK propia, versionado y logging.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| Consultas nativas de un único SIEM | Quedan atadas a un proveedor; Sigma genera esas consultas. |
| Solo GuardDuty | No ve la lógica de negocio (horario, cuentas de servicio) ni los logs de la aplicación. |
| `sigma check` sin fijar ATT&CK | Resultado no reproducible: ATT&CK v20 renumeró T1562.008 como T1685.002. |

## Consecuencias

- Las etiquetas de las reglas siguen ATT&CK v20.1. El mapeo del informe usa v14 y la
  equivalencia está documentada.
- La regla 1 necesita un campo `eventHour` derivado en el SIEM. La regla 4 necesita los Data
  Events de S3 activos en CloudTrail.
- El enriquecimiento de reputación de IP (VirusTotal, AbuseIPDB, Shodan, OTX) queda
  **pendiente**. Los comandos están documentados y requieren API keys; no se inventan cifras.
