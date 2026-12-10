# A. Indicadores de Compromiso (IOCs)

Incidente FleetSec — breach activo detectado a **T+02:00 UTC** (2 horas de
actividad). Todos los IOCs provienen de la línea de tiempo del escenario.

## A.1 Indicadores de red (IP)

| Indicador | Tipo | Dirección | Contexto en el incidente |
|-----------|------|-----------|--------------------------|
| `185.220.101.22` | IPv4 pública — **nodo de salida Tor** (AS 213151) | Entrante + saliente | Login de consola (T+00:00) y destino de exfiltración ~49 GB sobre :443 (T+01:10) |
| `10.0.2.45` | IPv4 privada (RFC1918, subred *app* 10.0.2.0/24) | Interna (origen) | Host comprometido que exfiltra 49 GB hacia la IP Tor. Corresponde al EC2 `i-0abc1234def56789` |

> `185.220.101.22` es el único indicador para blocklist / Threat Intel Set.
> `10.0.2.45` es un **activo propio comprometido**: no se bloquea en feeds, se
> aísla y se investiga (ver playbook).

## A.2 Identidades IAM

| Indicador | Tipo | Contexto |
|-----------|------|----------|
| Usuario IAM del login inicial | Principal comprometido | `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` desde Tor (T+00:00). El `userName` exacto está en `userIdentity` del CloudTrail del evento de login |
| `svc-monitoring` | Usuario de servicio abusado | Objetivo de `CreateLoginProfile` (T+00:15, persistencia) y `AttachUserPolicy → AdministratorAccess` (T+00:22, escalada) |

## A.3 Imágenes / contenedores

| Indicador | Tipo | Contexto |
|-----------|------|----------|
| `docker.io/attacker/exfil:latest` | Imagen de contenedor maliciosa | Registrada como ECS Task Definition en producción (T+01:40). Uso de `:latest` (no pinneada) desde un registry público no confiable |

## A.4 Recursos AWS afectados

| Indicador | Tipo | Contexto |
|-----------|------|----------|
| `fleetpay-prod-drivers` | Bucket S3 (datos de conductores/pagos) | 387 `GetObject` en 8 min, **45.7 GB** descargados (T+00:35) |
| `prod-data-key` | CMK de KMS | 12 `kms:Decrypt` (T+00:58) para descifrar los objetos exfiltrados |
| `i-0abc1234def56789` | Instancia EC2 | `Trojan:EC2/DNSDataExfiltration` (T+01:50); origen del tráfico saliente |

## A.5 Patrones de comportamiento (TTP de comportamiento)

| Patrón | Evidencia | Observación |
|--------|-----------|-------------|
| **Volumen** | 45.7 GB leídos de S3 + ~49 GB salientes | Exfiltración masiva; el egreso supera lo descargado (compresión/empaquetado + ruido) |
| **Velocidad** | 387 `GetObject` / 8 min (~48/min); escalada en 22 min | Ritmo automatizado, no humano interactivo |
| **Horario** | Toda la actividad 00:00–02:00 UTC | Fuera de horario laboral (madrugada), típico para evadir detección — alimenta la Regla Sigma 1 |
| **Anonimización** | Origen vía Tor (AS 213151) | Ocultamiento de origen; alta señal de malicia |
| **Anti-forensics** | `DeleteTrail` (T+01:45) | Intento de borrar auditoría (bloqueado por SCP) |
| **Doble canal de exfiltración** | HTTPS a Tor (:443) + DNS exfil | Redundancia del atacante ante bloqueos |

## A.6 Resumen para máquina (copiar a SIEM/feeds)

```
# IPs maliciosas (externas)
185.220.101.22

# Host interno comprometido (aislar, NO blocklist)
10.0.2.45  -> i-0abc1234def56789

# Imágenes de contenedor maliciosas
docker.io/attacker/exfil:latest

# Identidades a contener
iam-user: svc-monitoring
iam-user: <principal-del-login-inicial>  # ver userIdentity del evento T+00:00

# Recursos impactados
s3-bucket: fleetpay-prod-drivers
kms-cmk:  prod-data-key
ec2:      i-0abc1234def56789
```
