# Informe de Respuesta a Incidentes — Breach FleetSec

**Incidente:** Acceso no autorizado, escalada a administrador y exfiltración de datos de producción.
**Detección:** T+02:00 UTC · **Duración del breach:** ~2 horas activas · **Severidad:** CRÍTICA.
**Clasificación de datos:** datos personales y de pago de conductores (aplica **Ley 1581/2012**).
**Autor:** Samuel Posada · **Fecha:** 2026-12-07

**Artefactos adjuntos de este entregable:**
- IOCs: [`threat-intel/IOCs.md`](threat-intel/IOCs.md) · Enriquecimiento: [`threat-intel/ip_enrichment.md`](threat-intel/ip_enrichment.md)
- Threat Intel Set GuardDuty: [`threat-intel/threat-intel-set.txt`](threat-intel/threat-intel-set.txt) · carga [CLI](threat-intel/load_threatintelset_cli.md) / [Terraform](threat-intel/threatintelset.tf)
- Reglas Sigma: [`sigma/`](sigma/) (4 reglas) · Playbook: [`playbook/containment_playbook.md`](playbook/containment_playbook.md)

---

## 1. Resumen ejecutivo (para dirección / CEO)

**Qué ocurrió.** Durante la madrugada (entre las 00:00 y las 02:00 UTC), un atacante ingresó a
nuestra nube usando **credenciales válidas robadas**, ocultando su ubicación real mediante la red
de anonimato Tor. En cuestión de minutos **se otorgó a sí mismo permisos de administrador** y
**copió aproximadamente 46 GB de datos de conductores y pagos**, sacándolos de la empresa (unos
49 GB de salida) en alrededor de dos horas. También intentó **borrar los registros de auditoría**
para ocultar el rastro, pero un control de seguridad se lo impidió, por lo que conservamos la
traza completa de lo sucedido.

**Qué datos se expusieron.** El repositorio afectado es el bucket **`fleetpay-prod-drivers`**, que
contiene **datos personales y financieros de conductores**. Se confirma lectura masiva y salida de
esa información hacia infraestructura del atacante.

**Impacto regulatorio (Ley 1581 de 2012).** Se trata de un **incidente de seguridad sobre datos
personales**. Por el principio de seguridad y el deber de reporte, debemos **notificar a la
Superintendencia de Industria y Comercio (SIC) dentro de los 15 días hábiles**, evaluar la
**notificación a los titulares** afectados y documentar la gestión del incidente. El
incumplimiento expone a la empresa a sanciones.

**Tres acciones inmediatas.**
1. **Contener** (en ejecución): cortar los accesos del atacante, aislar el servidor comprometido y
   preservar la evidencia con valor legal.
2. **Activar el frente legal/regulatorio**: iniciar el reporte a la SIC y preparar la comunicación
   a los titulares afectados.
3. **Blindar**: rotación total de credenciales, **MFA obligatorio** para todos los accesos y
   **bloqueo de salida de datos** hacia destinos no autorizados.

---

## 2. Línea de tiempo del incidente

| Tiempo UTC | Fuente | Evento | Fase |
|------------|--------|--------|------|
| T+00:00 | GuardDuty | Console login success desde `185.220.101.22` (Tor, AS213151) | Acceso inicial |
| T+00:15 | CloudTrail | `iam:CreateLoginProfile` → `svc-monitoring` | Persistencia |
| T+00:22 | CloudTrail | `iam:AttachUserPolicy` → AdministratorAccess sobre `svc-monitoring` | Escalada |
| T+00:35 | CloudTrail | `s3:GetObject` ×387 / 8 min · `fleetpay-prod-drivers` · 45.7 GB | Recolección |
| T+00:58 | CloudTrail | `kms:Decrypt` ×12 sobre CMK `prod-data-key` | Recolección |
| T+01:10 | VPC Flow | `10.0.2.45:39201 → 185.220.101.22:443` · 38 min · ~49 GB | Exfiltración |
| T+01:40 | CloudTrail | `ecs:RegisterTaskDefinition` imagen `docker.io/attacker/exfil:latest` | Ejecución |
| T+01:45 | CloudTrail | `cloudtrail:DeleteTrail` — **BLOQUEADO por SCP** | Evasión de defensas |
| T+01:50 | GuardDuty | `Trojan:EC2/DNSDataExfiltration` — `i-0abc1234def56789` | Exfiltración (DNS) |
| T+02:00 | — | Alerta recibida por el equipo IR | Respuesta |

---

## 3. IOCs y Threat Intelligence (resumen)

Detalle completo en [`threat-intel/IOCs.md`](threat-intel/IOCs.md). Síntesis:

- **IP externa maliciosa:** `185.220.101.22` (nodo de salida Tor, AS213151) — login inicial y
  destino de exfiltración. **Único indicador cargado al Threat Intel Set de GuardDuty.**
- **Host interno comprometido:** `10.0.2.45` = EC2 `i-0abc1234def56789` (se aísla, no se blocklist).
- **Identidades:** usuario del login inicial (ver `userIdentity` del evento T+00:00) y `svc-monitoring`.
- **Imagen maliciosa:** `docker.io/attacker/exfil:latest`.
- **Recursos:** bucket `fleetpay-prod-drivers`, CMK `prod-data-key`, EC2 `i-0abc1234def56789`.
- **Comportamiento:** 45.7 GB leídos / 49 GB salientes, 48 GetObject/min, horario 00:00–02:00 UTC,
  anonimización Tor, doble canal de exfiltración (HTTPS + DNS), anti-forensics.

El enriquecimiento de la IP (VirusTotal / AbuseIPDB / Shodan / OTX, *free tier*) se realiza con los
comandos de [`threat-intel/ip_enrichment.md`](threat-intel/ip_enrichment.md).

---

## 4. Reglas de detección (Sigma)

Cuatro reglas en [`sigma/`](sigma/). Resumen:

| # | Regla | Fuente | Nivel | Técnica |
|---|-------|--------|-------|---------|
| 1 | AdministratorAccess a usuario IAM fuera de horario (00:00–06:00 UTC) | CloudTrail | high | T1098 |
| 2 | Intento de DeleteTrail / tampering de logging (anti-forensics) | CloudTrail | **critical** | T1562.008 (v14) = T1685.002 (v20.1) |
| 3 | Patrones de SQL Injection en parámetros de query | App logs | high | T1190 |
| 4 | S3 bulk GetObject (>100 llamadas / 5 min, mismo IAM user y bucket), como correlación `event_count` | CloudTrail | high | T1530 |

El texto completo de las reglas se incluye en el **Anexo A**. Las cuatro pasan `sigma check` (pySigma 2.4.0,
0 errores, 0 issues) y se convierten a Splunk SPL: [`evidence/`](evidence/).

---

## 5. Mapeo MITRE ATT&CK v14

| # | Técnica (ID) | Táctica | Manifestación en el incidente | Mitigación / control |
|---|--------------|---------|-------------------------------|----------------------|
| 1 | **T1078.004** Valid Accounts: Cloud Accounts | Initial Access | Login de consola válido desde Tor (T+00:00), sin reto MFA | MFA obligatorio (M1032), acceso condicional, deshabilitar credenciales sin uso |
| 2 | **T1098.001** Account Manipulation: Additional Cloud Credentials | Persistence | `CreateLoginProfile` sobre `svc-monitoring` (T+00:15) | Permisos mínimos sobre `iam:CreateLoginProfile`, alerta sobre cuentas de servicio |
| 3 | **T1098** Account Manipulation | Privilege Escalation | `AttachUserPolicy → AdministratorAccess` (T+00:22) | Permission boundaries, SCP que niegue adjuntar admin a cuentas de servicio |
| 4 | **T1530** Data from Cloud Storage | Collection | 387 `GetObject` / 45.7 GB en `fleetpay-prod-drivers` (T+00:35); `kms:Decrypt` (T+00:58) | Políticas de bucket de mínimo privilegio, Macie, alertas de descarga masiva (Regla 4) |
| 5 | **T1610** Deploy Container | Execution | `RegisterTaskDefinition` con `attacker/exfil:latest` (T+01:40) | Allowlist de ECR, imágenes firmadas, prohibir `:latest` y registries públicos |
| 6 | **T1041** Exfiltration Over C2 Channel | Exfiltration | ~49 GB a `185.220.101.22:443` (T+01:10) | Egress allowlist en NAT, DLP, bloqueo de Tor (Threat Intel Set) |
| 7 | **T1048.003** Exfiltration Over Alternative Protocol: DNS | Exfiltration | `Trojan:EC2/DNSDataExfiltration` (T+01:50) | Route53 Resolver DNS Firewall, monitoreo de volumen DNS |
| 8 | **T1562.008** Impair Defenses: Disable/Modify Cloud Logs | Defense Evasion | `DeleteTrail` (T+01:45, bloqueado por SCP) | SCP deny `cloudtrail:DeleteTrail`/`StopLogging` (funcionó), CloudTrail a bucket WORM |
| 9 | **T1090.003** Proxy: Multi-hop Proxy | Command & Control | Origen vía Tor (AS213151) | Threat Intel Set / bloqueo de exits Tor, GuardDuty |

(9 técnicas; el mínimo exigido es 6.)

---

## 6. Análisis de Causa Raíz (RCA)

### 6.1 Vector inicial (hipótesis justificada)

**Hipótesis:** compromiso de **credenciales válidas de un usuario IAM sin MFA**, reutilizadas desde
Tor. La evidencia que la sustenta:

- GuardDuty reporta un **login exitoso** (`ConsoleLoginSuccess.B`), no un intento fallido: el
  atacante **ya poseía credenciales válidas**.
- La ausencia de reto/anomalía MFA indica que la cuenta **no tenía MFA forzado**.
- El ritmo **scripteado** (escalada completa en 22 minutos, 48 GetObject/min) sugiere automatización
  preparada con credenciales conocidas de antemano.

**Origen más probable de la fuga de credenciales:** access key de larga vida filtrada (código/CI,
repositorio, laptop con infostealer) o phishing de contraseña de consola. Enlaza con el
Entregable 02, donde se demostró el riesgo de **credenciales hardcodeadas** (CWE-798).

### 6.2 Attack path completo

```
[Initial Access]  Login IAM válido vía Tor (T+00:00)
      ↓
[Persistence]     CreateLoginProfile en svc-monitoring (T+00:15)  → segundo punto de apoyo
      ↓
[Priv-Esc]        AttachUserPolicy AdministratorAccess (T+00:22)  → control total
      ↓
[Collection]      387 s3:GetObject en fleetpay-prod-drivers, 45.7 GB (T+00:35)
      ↓            + kms:Decrypt ×12 sobre prod-data-key (T+00:58)
      ↓
[Exfiltration 1]  49 GB 10.0.2.45 → 185.220.101.22:443 (T+01:10)
      ↓
[Execution]       ecs:RegisterTaskDefinition attacker/exfil:latest en prod (T+01:40)
      ↓
[Defense Evasion] cloudtrail:DeleteTrail — BLOQUEADO por SCP (T+01:45)
      ↓
[Exfiltration 2]  DNS data exfiltration desde i-0abc1234def56789 (T+01:50)
```

### 6.3 Por qué fallaron los controles existentes

1. **Sin MFA** en usuarios IAM → el acceso con credenciales válidas no encontró barrera.
2. **IAM sobre-permisivo:** `svc-monitoring` (cuenta de servicio) pudo recibir un login profile y
   `AdministratorAccess`. No había **SCP ni permission boundary** que impidiera la escalada.
3. **Sin respuesta automatizada:** GuardDuty disparó desde T+00:00, pero la respuesta humana llegó a
   T+02:00 → **2 horas de dwell time**. Existía la detección, faltaba la automatización.
4. **Sin control de egreso / DLP:** 49 GB salieron a una IP Tor arbitraria por :443 y por DNS sin
   impedimento (faltaba egress allowlist en NAT y DNS Firewall).
5. **S3 sin detección de anomalías:** no hubo throttling ni alerta por descarga masiva.
6. **KMS:** la key policy permitía `Decrypt` al principal escalado; el cifrado en reposo no protegió
   porque el atacante tenía permisos de administrador.
7. **ECS sin admission control:** se permitió una imagen `:latest`, pública y sin firmar desde
   `docker.io` en producción.

**Lo que SÍ funcionó:** la **SCP que bloqueó `DeleteTrail`** preservó la integridad de la auditoría
— por eso existe esta línea de tiempo completa. El bucket WORM/Object Lock protege la evidencia.

---

## 7. Plan de remediación post-incidente

**Esfuerzo:** S ≤ 2 días · M ~1–2 semanas · L > 2 semanas.

### P1 — Crítico (0–72 h)
| Acción | Esfuerzo | Responsable |
|--------|----------|-------------|
| MFA obligatorio en todos los usuarios IAM; eliminar access keys sin uso | M | Cloud / IAM |
| Rotar todas las credenciales y la CMK `prod-data-key`; auditar grants KMS | M | SecOps |
| SCP: negar `AttachUserPolicy` de admin a cuentas de servicio + permission boundaries | M | Cloud Platform |
| Egress allowlist en NAT + bloqueo de Tor (Threat Intel Set) + Route53 DNS Firewall | M | Network / SecOps |
| Confirmar erradicación: revocar sesiones, revisar otros usuarios/roles y la task ECS maliciosa | S | IR |

### P2 — Alto (2–4 semanas)
| Acción | Esfuerzo | Responsable |
|--------|----------|-------------|
| Respuesta automatizada: EventBridge + Lambda ante GuardDuty HIGH+ (aislamiento automático) | L | SecOps / Dev |
| Rebuild de mínimo privilegio de roles/usuarios de servicio (quitar `iam:Create*`/`Attach*`) | L | Cloud |
| Protección de datos S3: Macie + alerta de descarga masiva (desplegar Regla Sigma 4) | L | Data / Sec |
| Admission control ECS/ECR: solo imágenes firmadas desde ECR; prohibir `:latest` y registries públicos | M | Platform |
| Desplegar las 4 reglas Sigma en el SIEM y afinar falsos positivos | M | SecOps |

### P3 — Medio (1–3 meses)
| Acción | Esfuerzo | Responsable |
|--------|----------|-------------|
| Programa IR: runbooks, tabletop/purple team trimestral, métricas MTTD/MTTR | L | CISO |
| Zero-trust / acceso JIT: eliminar credenciales de larga vida, IAM Identity Center + sesiones cortas | L | Cloud / IAM |
| Feeds de threat intel continuos (MISP/OTX) integrados a GuardDuty | M | SecOps |
| Revisión de arquitectura de datos: tokenización de datos de pago, CMK por servicio, DLP de salida | L | Arquitectura |

---

## Anexo A — Reglas Sigma (texto completo)

Copia literal de los archivos de [`sigma/`](sigma/), incluida aquí para quien lea el PDF.

### Regla 1 — `rule1_iam_admin_policy_offhours.yml`

```yaml
title: IAM AdministratorAccess Attached to User Outside Business Hours
id: 7f3b1c20-1a2b-4c3d-9e10-aa11bb22cc01
status: experimental
description: >
  Detecta la adjunción de una política administrativa (AdministratorAccess /
  IAMFullAccess) a un usuario IAM entre las 00:00 y 06:00 UTC. Una escalada de
  privilegios legítima rara vez ocurre fuera de horario laboral; en este
  incidente corresponde a T+00:22 (AttachUserPolicy AdministratorAccess sobre
  svc-monitoring).
references:
  - https://attack.mitre.org/techniques/T1098/
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html
author: Samuel Posada
date: 2026/12/07
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_action:
    eventSource: iam.amazonaws.com
    eventName: AttachUserPolicy
  selection_policy:
    requestParameters.policyArn|endswith:
      - ':policy/AdministratorAccess'
      - ':policy/IAMFullAccess'
      - ':policy/PowerUserAccess'
  selection_offhours:
    # eventHour = hora UTC (0-23) derivada de eventTime por el SIEM/pipeline.
    # En Splunk: eval eventHour=strftime(_time,"%H"). En Elastic: runtime field.
    eventHour:
      - 0
      - 1
      - 2
      - 3
      - 4
      - 5
  condition: selection_action and selection_policy and selection_offhours
fields:
  - userIdentity.arn
  - requestParameters.userName
  - requestParameters.policyArn
  - sourceIPAddress
falsepositives:
  - Automatización o mantenimiento planificado en la ventana 00:00-06:00 UTC
    (debería usar roles, no adjuntar políticas a usuarios).
level: high
tags:
  - attack.privilege-escalation
  - attack.persistence
  - attack.t1098
```

### Regla 2 — `rule2_cloudtrail_deletetrail.yml`

```yaml
title: CloudTrail Logging Tampering / Trail Deletion Attempt (Anti-Forensics)
id: 7f3b1c20-1a2b-4c3d-9e10-aa11bb22cc02
status: stable
description: >
  Detecta intentos de deshabilitar, detener o eliminar la auditoría de
  CloudTrail. Es una acción clásica de anti-forensics (defense evasion). La
  regla dispara tanto si la acción tiene éxito como si es denegada (p. ej.
  bloqueada por una SCP, como en T+01:45 DeleteTrail — BLOQUEADO por SCP).
references:
  # ATT&CK v20 dividió Defense Evasion: T1562.008 (v14, usado en IR_REPORT.md) es hoy T1685.002
  # "Disable or Modify Cloud Log" bajo la táctica Defense Impairment (TA0112).
  - https://attack.mitre.org/techniques/T1685/002/
  - https://attack.mitre.org/versions/v14/techniques/T1562/008/
author: Samuel Posada
date: 2026/12/07
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - DeleteTrail
      - StopLogging
      - UpdateTrail
      - PutEventSelectors
  condition: selection
fields:
  - userIdentity.arn
  - eventName
  - requestParameters.name
  - errorCode
  - errorMessage
  - sourceIPAddress
falsepositives:
  - Decomisión o reconfiguración legítima de un trail mediante gestión de cambios
    (debe existir ticket de cambio asociado).
level: critical
tags:
  - attack.defense-impairment
  - attack.t1685.002
```

### Regla 3 — `rule3_app_sqli.yml`

```yaml
title: SQL Injection Patterns in Web Query Parameters
id: 7f3b1c20-1a2b-4c3d-9e10-aa11bb22cc03
status: experimental
description: >
  Detecta payloads típicos de inyección SQL en la cadena de consulta / parámetros
  GET de los logs de aplicación (FleetSec). Complementa al Entregable 02, donde el
  endpoint /api/products/search era vulnerable a SQLi (CWE-89).
references:
  - https://attack.mitre.org/techniques/T1190/
  - https://owasp.org/Top10/A03_2021-Injection/
author: Samuel Posada
date: 2026/12/07
logsource:
  category: webserver
detection:
  keywords:
    - "UNION SELECT"
    - "union select"
    - "' OR '1'='1"
    - "' OR 1=1"
    - "') OR ('"
    - "information_schema"
    - "xp_cmdshell"
    - "SLEEP("
    - "BENCHMARK("
    - "WAITFOR DELAY"
    - "'--"
    - "/*!"
  condition: keywords
fields:
  - c-uri-query
  - c-ip
  - cs-username
  - sc-status
falsepositives:
  - Escáneres de seguridad autorizados (DAST/pentest) — deben estar en allowlist.
  - Contenido legítimo que contenga estas cadenas en parámetros (poco frecuente).
level: high
tags:
  - attack.initial-access
  - attack.t1190
```

### Regla 4 — `rule4_s3_bulk_getobject.yml`

```yaml
title: S3 GetObject Data Event by IAM Principal
id: 7e9fe282-ed72-471e-96a6-6f1a024a57c2
name: aws_s3_getobject_data_event
status: experimental
description: >
  Regla base (no alerta sola): cada lectura s3:GetObject registrada como Data
  Event de CloudTrail. La alerta la emite la correlación de abajo, que cuenta
  estos eventos por principal y bucket.
references:
  - https://attack.mitre.org/techniques/T1530/
author: Samuel Posada
date: 2026/12/07
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: GetObject
  condition: selection
fields:
  - userIdentity.arn
  - requestParameters.bucketName
  - sourceIPAddress
falsepositives:
  - Toda lectura legítima de objetos; por eso solo alimenta la correlación.
level: informational
tags:
  - attack.collection
  - attack.t1530
---
title: S3 Bulk GetObject From Single IAM Principal (Possible Data Exfiltration)
id: 7f3b1c20-1a2b-4c3d-9e10-aa11bb22cc04
status: experimental
description: >
  Regla de umbral: más de 100 llamadas s3:GetObject en 5 minutos desde el mismo
  principal IAM contra el mismo bucket. Indica recolección masiva / staging previo
  a exfiltración. En este incidente: T+00:35, 387 GetObject en 8 min sobre
  fleetpay-prod-drivers (45.7 GB). Requiere tener habilitados los Data Events de
  S3 en CloudTrail. Usa la sintaxis de correlación de Sigma (event_count), que
  reemplaza a la agregación "| count() by" obsoleta.
references:
  - https://attack.mitre.org/techniques/T1530/
  - https://sigmahq.io/docs/meta/correlations.html
author: Samuel Posada
date: 2026/12/07
correlation:
  type: event_count
  rules:
    - aws_s3_getobject_data_event
  group-by:
    - userIdentity.arn
    - requestParameters.bucketName
  timespan: 5m
  condition:
    gt: 100
falsepositives:
  - Trabajos batch/ETL o backups legítimos (deben correr bajo roles dedicados y
    estar en allowlist por ARN de principal).
level: high
tags:
  - attack.collection
  - attack.exfiltration
  - attack.t1530
```
