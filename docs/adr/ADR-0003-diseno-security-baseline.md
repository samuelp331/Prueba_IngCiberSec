# ADR-0003 — Diseño del módulo `security-baseline`

- **Estado:** Aceptado (2026-12-07)
- **Entregable:** 03 — Hardening AWS (`modules/security-baseline/`, `infra/`)

## Contexto

El incidente del Entregable 04 mostró tres fallos encadenados. Un principal comprometido
podía descifrar datos (`kms:Decrypt` en T+00:58). El tráfico saliente no tenía control
(exfiltración a Tor). La auditoría podía alterarse. El baseline debía cerrar esos tres
caminos y mapear cada control a CIS AWS v1.4, ISO 27001:2022 y la Ley 1581.

## Decisión

1. **Una CMK por servicio** (`rds`, `s3`, `ecs`), con rotación anual y key policies de
   principales explícitos: sin `Principal "*"` y sin `kms:*`. El acceso de los servicios
   AWS se condiciona con `kms:ViaService`, `aws:SourceArn` o el contexto de cifrado.
2. **VPC de tres capas** (`public` / `app` / `data`) en dos AZ, sin IP pública automática.
   La capa `data` no tiene ruta a internet. ECS sale por VPC endpoints (ECR, Logs, Secrets
   Manager, ECS), no por NAT abierto.
3. **Security groups encadenados** (alb → app → data, endpoints, rotation), sin
   `0.0.0.0/0` de entrada salvo HTTPS en el ALB. `infra/probe_checkov.py` demuestra que
   Checkov bloquea 16 variantes de SSH/RDP abiertos.
4. **Auditoría inmutable:** CloudTrail multirregión con validación de integridad y un bucket
   cifrado; Config, GuardDuty y Security Hub en las regiones activas.

## Alternativas consideradas

| Alternativa | Motivo del descarte |
|---|---|
| Una CMK compartida | Un `kms:Decrypt` comprometido abre todos los datos. Es justo el radio de impacto del incidente. |
| Claves gestionadas por AWS (`aws/s3`) | Su key policy no se controla y no se pueden separar los consumidores. |
| VPC de dos capas | La base de datos compartiría tabla de rutas con la aplicación. |
| NAT gateway sin restricción | Deja abierta la vía de exfiltración (T1041) que usó el atacante. |

## Consecuencias

- Hay más claves y políticas que mantener; las prueban `infra/checks/controls.py` y
  Checkov sobre el plan.
- Algunos sinks de logs (ALB, access logs de S3) exigen SSE-S3. Son las excepciones
  CKV_AWS_19 y CKV_AWS_145, registradas.
- El plan se valida offline con credenciales ficticias. El `apply` y la puntuación de
  Security Hub quedan **pendientes de evidencia de ejecución** en una cuenta real.
