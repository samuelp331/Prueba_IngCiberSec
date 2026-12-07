# FleetSec — entregable 03

Módulo reutilizable en `modules/security-baseline`, ejemplo evaluable **sin cuenta AWS**
en `infra/examples/offline` y gate independiente en `.github/workflows/iac.yaml`.
No se ha desplegado infraestructura. Un plan offline no demuestra que AWS aceptará un
despliegue ni que un control funciona en producción.

## Arquitectura y alcance

```mermaid
flowchart LR
  U[Visitante] --> CF[CloudFront + WAF global]
  CF -->|HTTPS + cabecera de origen| ALB[ALB + WAF regional / public]
  ALB -->|8000 / referencia SG| ECS[ECS Fargate / app]
  ECS -->|PostgreSQL TLS / 5432| DB[RDS Multi-AZ / data]
  ECS --> EP[Endpoints privados ECR, S3, Logs y Secrets]
  ROT[Lambda de rotación / app] --> DB
  ROT --> SM[Secrets Manager]
  ROT -->|Nuevo despliegue| ECS
  CT[CloudTrail multirregión] --> AUD[S3 auditoría / COMPLIANCE]
  CT --> CW[CloudWatch / filtros / alarmas]
  CW --> SNS[SNS regional cifrado]
  GD[GuardDuty regional] --> EB[EventBridge HIGH y CRITICAL]
  EB --> SNS
```

- Capa `public`: dos subredes, ALB con entrada 443 exclusivamente desde el prefix
  list administrado de CloudFront. Ninguna regla SG permite `0.0.0.0/0` ni `::/0`.
- Capa `app`: dos subredes privadas, dos tareas Fargate y Lambda. Endpoints privados
  y políticas específicas; no NAT ni ruta al Internet Gateway.
- Capa `data`: dos subredes privadas, RDS y NACL de entrada 5432 desde app; salida
  efímera 1024–65535 a esas mismas subredes para respuestas. No ruta pública.
- SG predeterminado sin reglas; permisos explícitos de entrada y salida entre SG.
  Las respuestas de SG son stateful. DNS del resolver VPC tiene tratamiento propio
  de AWS; un SG no es un filtro DNS.
- Flow Logs completos a CloudWatch y a S3. CloudTrail registra lectura/escritura de
  administración, eventos globales y objetos del bucket de cargas.
- CMK independientes `rds`, `s3`, `ecs`, todas con rotación de 365 días. ECS usa su
  CMK para secretos, logs y almacenamiento efímero Fargate. Las claves regionales
  adicionales cifran SNS y los logs de cada WAF.

El ejemplo declara **dos regiones**, `us-east-1` y `us-west-2`. Las dos AZ de la
carga (`us-east-1a/b`) no constituyen cobertura regional. `regions` debe coincidir
con `enabled_regions`; ambas son un inventario ficticio en el ejemplo. No se afirma
cobertura de todas las regiones de una cuenta desconocida.

El proveedor AWS 6 permite `region` en recursos regionales. El submódulo `regional`
se instancia por cada región declarada: detector GuardDuty, S3 Protection, Malware Protection EBS, SNS,
Config y Security Hub. Los roles de entrega tienen nombres distintos por región
porque cada uno corresponde a una regla diferente. Política de contraseñas, S3
Block Public Access de cuenta y service-linked role de Config se crean una vez.
Config registra IAM global solo en la región principal; sus tres reglas de IAM
tampoco se duplican. La Web ACL `CLOUDFRONT` usa el alias `aws.edge` en `us-east-1`.
Los proveedores se configuran exclusivamente en la raíz del ejemplo.

Antes de extender el alcance, obtener el inventario de regiones habilitadas y
contrastar la [disponibilidad de GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_regions.html)
y las reglas de Config. No se omiten capacidades silenciosamente. China/GovCloud
no están soportadas por este módulo de partición `aws`; las regiones opt-in no
inventariadas no forman parte de la evaluación. CloudFront legacy logging exige
un destino en una región no opt-in. Estas limitaciones deben revisarse al ampliar
el alcance.

## Reproducir la evaluación

Versiones fijadas: Terraform **1.13.5**, proveedor AWS **6.22.1**, Checkov
**3.2.495**, Python **3.12.12** para CI. Node.js ejecuta la prueba de la función
CloudFront. El lockfile contiene hashes oficiales de proveedor para Linux y Windows.
La instalación de herramientas, proveedores, paquetes y CA requiere Internet;
**la planificación no necesita acceso a AWS**. El código no contiene data sources
AWS, contraseñas ni versiones de secretos.

Desde la raíz, en Linux/macOS con Terraform y Node disponibles:

```bash
python3.12 -m venv .iac-tools/checkov
.iac-tools/checkov/bin/python -m pip install -r infra/checkov-requirements.txt -r infra/rotation-requirements.txt
python3.12 infra/build_rotation.py
export PATH="$PWD/.iac-tools/checkov/bin:$PATH"
python infra/evaluate.py
```

En este workspace Windows las herramientas ya instaladas permiten:

```powershell
.iac-tools/checkov/Scripts/python.exe infra/evaluate.py --terraform .iac-tools/terraform.exe --checkov-script .iac-tools/checkov/Scripts/checkov
```

Para reconstruir la Lambda: `python infra/build_rotation.py`. Se empaquetan
`pg8000` y sus dependencias puramente Python fijadas, el código y el bundle CA
oficial RDS. Boto3 lo proporciona el runtime Lambda. No se generan credenciales
durante el build. Los hashes del bundle y del ZIP quedan registrados; una nueva
publicación de la CA puede cambiar el ZIP aun con el mismo código.

`evaluate.py` ejecuta, en orden, `terraform fmt -check`, `init`, `validate -json`,
`plan`, `show -json`, Checkov sobre HCL y sobre el plan y `unittest`. Usa un archivo
de estado local nuevo por ejecución y elimina variables de credenciales AWS del
entorno hijo. Conserva cada código de salida y devuelve error si falla cualquier
paso. Nunca ejecuta apply. Los cuatro switches `skip_*` del proveedor omiten
validación de credenciales, cuenta, metadatos y región. `-refresh=false` se utiliza
además, pero no se considera por sí solo garantía contra consultas remotas.

Comandos básicos equivalentes, después del build, desde la raíz:

```bash
terraform fmt -check -recursive modules
terraform fmt -check -recursive infra/examples
terraform -chdir=infra/examples/offline init -input=false -lockfile=readonly
terraform -chdir=infra/examples/offline validate
terraform -chdir=infra/examples/offline plan -input=false -refresh=false -out=../../.work/offline.tfplan
terraform -chdir=infra/examples/offline show -json ../../.work/offline.tfplan > infra/.work/plan.json
checkov -d infra/examples/offline --framework terraform --skip-download
checkov -f infra/.work/plan.json --framework terraform_plan --repo-root-for-plan-enrichment infra/examples/offline --skip-download
python -m unittest discover -s infra/tests -v
```

Crear `infra/.work` antes de los comandos manuales. Usar una copia nueva del ejemplo
sin estado previo, o preferir el evaluador, que crea un estado nuevo automáticamente.
Para conservar una nueva evidencia versionable, añadir
`--evidence infra/evidence/latest` al evaluador. Por defecto escribe en `reports/iac`.

## Evidencias y límites

Resultado de la ejecución local del 6 de diciembre de 2026:

| Comprobación | Resultado observado |
|---|---|
| Terraform fmt / init / validate | Exit 0; validate sin errores ni advertencias |
| Terraform plan | Exit 0; 216 altas, cero modificaciones y cero eliminaciones |
| Checkov HCL | Exit 0; 338 aprobadas, cero fallos, 32 omisiones justificadas |
| Checkov plan JSON enriquecido | Exit 0; 415 aprobadas, cero fallos, 71 omisiones justificadas |
| Pruebas de infraestructura | 36 aprobadas, incluidas mutaciones y ejecución JavaScript de IP real |
| Regresión FleetSec | 35 aprobadas |
| Regresión de herramientas de seguridad | 45 aprobadas |
| Verificación operativa AWS | FAIL: evidencia ausente; no hay cuenta disponible |

Los números cuentan comprobaciones, no controles normativos independientes. Las
omisiones por recurso instanciado explican parte de la diferencia entre HCL y plan.
El workflow fue creado y revisado localmente; no se ejecutó GitHub Actions ni se
publicó código. `regression.json` registra las pruebas de la aplicación y el hash
del workflow de seguridad existente.

[Evidencias reales](evidence/latest/) contiene versiones, códigos de salida,
resumen de validate y plan, Checkov, pruebas, hashes y resultado. `source.json`
identifica exactamente los archivos de controles/módulo/pruebas evaluados.
`plan.json` **en esa carpeta es solo un resumen**, nunca el JSON de Terraform.
Planes binarios, JSON completo, estados, stdout/stderr crudos y ZIP quedan en
directorios ignorados. CI publica exclusivamente una lista de informes saneados
con `if: always()` y no usa credenciales ni permisos de escritura GitHub.

Las Actions están fijadas a SHA completos contrastados con sus repositorios:
[checkout](https://github.com/actions/checkout/commit/11d5960a326750d5838078e36cf38b85af677262),
[setup-python](https://github.com/actions/setup-python/commit/a26af69be951a213d495a4c3e4e4022e16d87065),
[setup-terraform](https://github.com/hashicorp/setup-terraform/commit/b9cd54a3c349d3f38e8881555d616ced269862dd)
y [upload-artifact](https://github.com/actions/upload-artifact/commit/ea165f8d65b6e75b540449e92b4886f43607fa02).
El workflow SAST/SCA/DAST existente no se modifica.

Checkov no resuelve todas las asociaciones de recursos nuevos con `for_each` ni
todos los ARN desconocidos antes del despliegue. Se usa enriquecimiento del plan
con HCL para conservar las anotaciones de excepción. No se usa `--deep-analysis`:
en esta versión cambia la ruta de enriquecimiento y no conserva las excepciones
de la misma manera. No se modifica el plan para sustituir ARN desconocidos.

Cada supresión está en el recurso concreto y en
[exceptions.json](checks/exceptions.json), con motivo, responsable funcional,
compensación y revisión. La prueba de registro exige correspondencia y fecha
vigente. Los controles compensatorios examinan el plan real y su grafo de
referencias y tienen pruebas negativas. Las omisiones **no son aprobaciones**.
No hay `soft-fail`, `continue-on-error`, exclusión global de checks ni ocultación de
códigos de salida. La cantidad de pruebas aprobadas no es un score de Security Hub.

`validate` comprueba esquema/sintaxis. `plan` comprueba la construcción del grafo
sin AWS, con los valores ficticios completos. Checkov y las pruebas verifican la
configuración estática. Ninguna de estas herramientas acredita autorización IAM
efectiva, entrega de logs, MFA root, rotación real, disponibilidad de capacidad,
certificados, cuotas, rendimiento ni disponibilidad del motor en una región.

## IAM, KMS y excepciones de servicios

- Los roles de tarea y ejecución están separados para el servicio API. El rol
  de tarea no tiene permisos de identidad; la inyección de secretos corresponde
  al execution role y solo a los dos secretos requeridos. Para otro servicio,
  crear otro par de roles; no reutilizar estos roles entre servicios.
- `ecr:GetAuthorizationToken` necesita Resource `*`; su statement no permite
  ninguna otra acción. El endpoint ECR repite únicamente esa excepción.
- AWS documenta seis acciones EC2 de gestión de ENI para Lambda sobre Resource
  `*`. Se restringen a la región de la carga y se deniegan al código de la función
  mediante `lambda:SourceFunctionArn`, permitiendo al servicio administrar la red.
  La prueba de mínimo privilegio exige exactamente la lista permitida, sin
  ampliaciones. [Permisos y mitigación oficial](https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html).
- El endpoint S3 admite `GetObject` únicamente al bucket regional `starport` de
  capas ECR. Su Principal global permite las descargas prefirmadas del servicio;
  no otorga lectura a buckets del proyecto. No hay permisos administrativos
  gestionados adjuntos a los roles de aplicación.
- Resource `*` dentro de una key policy significa **esta clave**. No equivale a
  Principal AWS `*`, que está prohibido. Administradores son ARN de roles explícitos,
  incluyendo el rol legítimo de despliegue; conservan `PutKeyPolicy` y operaciones
  de recuperación, sin `kms:*`. Grants de recursos AWS están condicionados. Los
  grants Fargate se limitan al clúster y cuenta según la
  [política oficial](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-create-storage-key.html).
  Las claves principales también autorizan crear/actualizar/eliminar sus alias a
  esos administradores. AWS exige permiso tanto sobre la clave como sobre el ARN
  del alias; este último debe estar en la política IAM del rol de despliegue
  preexistente. Una prueba negativa detecta la pérdida del permiso en la key policy.
  [Permisos oficiales de alias](https://docs.aws.amazon.com/kms/latest/developerguide/alias-access.html).
- SNS cifrado usa un rol de EventBridge dedicado, con confianza limitada a la
  regla y permisos sobre el tópico/clave concretos. Se evita la condición
  `SourceAccount` que AWS no soporta en la key policy del flujo directo
  EventBridge→SNS. [Restricción KMS](https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html)
  y [roles para targets SNS](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html).
- El rol service-linked de Config usa permisos de inventario mantenidos por AWS;
  no es un rol de aplicación ni puede sustituirse por un inventario incompleto para
  conseguir permisos aparentemente más pequeños. Adoptar/importar el rol existente
  en una cuenta que ya use Config, en lugar de intentar duplicarlo.

## Almacenamiento y logging

`audit`, `telemetry`, `uploads` y `cdn` usan SSE-KMS. `audit` tiene Object Lock
COMPLIANCE por **365 días**: no puede acortarse o eludirse para objetos protegidos.
Todos los buckets tienen versionado, Block Public Access, denegación sin TLS,
transición Glacier a 180 días y eliminación de multipart incompletos tras siete días.
No se programó borrado de objetos ni replicación entre regiones.

`alb` y `access` usan **SSE-S3**, porque es el cifrado admitido por sus mecanismos
de entrega. Ninguno tiene Object Lock. Cinco buckets entregan access logs a
`access`, que es el destino terminal sin logging recursivo. Flow Logs y Config se
entregan a `telemetry`, separado del archivo bloqueado. CloudFront legacy requiere
ACL en `cdn`; los demás buckets usan BucketOwnerEnforced. La distribución configura
la entrega al canonical log-delivery account de AWS. El principal de entrega KMS
es explícito. Verificar permisos efectivos y recepción después del despliegue.

Fuentes: [ALB y SSE-S3](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html),
[access logs de S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html),
[CloudFront legacy ACL/KMS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging-legacy-s3.html).

## RDS, rotación y contrato de la imagen

PostgreSQL **16.10**, familia `postgres16`, almacenamiento/Performance Insights y
secreto administrativo cifrados; Multi-AZ, acceso privado, backups de siete días,
protección de borrado, snapshot final y enhanced monitoring. `rds.force_ssl=1`
**exige TLS**; `log_connections=1` registra conexiones. Ambos son parámetros de
PostgreSQL/RDS documentados, no se sustituye TLS por un parámetro inventado.
Comprobar disponibilidad regional con `describe-db-engine-versions` y el catálogo
`describe-engine-default-parameters --db-parameter-group-family postgres16` antes
de desplegar. El plan offline no hace esas consultas.
[TLS RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html),
[logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_LogAccess.Concepts.PostgreSQL.Query_Logging.html),
[versiones](https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-versions.html).

RDS administra y rota `fleetsec_admin` cada 30 días. El usuario de aplicación
`fleetsec_app` se crea/actualiza mediante una Lambda con los cuatro pasos
`createSecret`, `setSecret`, `testSecret`, `finishSecret`. Contraseña aleatoria solo
durante ejecución AWS; SQL escapado, host/usuario fijados y TLS con verificación de
nombre y CA. Se otorga CONNECT, USAGE y DML sobre tablas/secuencias; no DDL,
superusuario, creación de roles ni migraciones. El secreto inicial puede estar
vacío: el primer ciclo crea AWSPENDING y el usuario antes de promover AWSCURRENT.

`finishSecret` promueve la versión y solicita `forceNewDeployment` de ECS, incluso
en el reintento posterior a una promoción ya completada. La inyección de secretos
ocurre al arrancar una tarea; **no actualiza procesos existentes**. La estrategia
es de usuario único: las conexiones nuevas pueden fallar entre cambio de clave y
rollout, aunque las sesiones existentes sobrevivan. No se afirma rotación sin
interrupción. Para SLA más estricto, implementar y probar usuarios alternos.

Preparación operativa pendiente: imagen privada real por digest en ECR con
dependencias Django/PostgreSQL y servidor WSGI, usuario 10001, raíz de solo lectura,
CA en `/app/rds-ca.pem`, puerto 8000 y uso de `config.settings_aws`. Ejecutar
migraciones mediante un proceso administrativo controlado, nunca desde el task
role de runtime. Inicializar la clave de firma Django fuera de Terraform. La
configuración AWS es optativa y no cambia desarrollo ni staging. `/healthz/`
comprueba una conexión de base de datos; no muestra detalles internos.

Para un primer despliegue real debe diseñarse la secuencia de bootstrap: secretos,
esquema y servicio antes de aceptar tráfico; el primer `finishSecret` puede
necesitar reintento si ECS todavía no existe. No se autoriza ni ofrece un apply
automático. Tras un fallo de rotación, inspeccionar etapas y logs, probar AWSPENDING
con acceso controlado y reintentar los pasos idempotentes; no borrar etiquetas o
restaurar claves antiguas sin evaluar qué contraseña está activa en PostgreSQL.

Fuentes: [rotación RDS administrada](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html),
[calendario administrado](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_managed.html),
[contrato de cuatro pasos](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_lambda-functions.html).

## WAF e IP real

Ambas Web ACL están asociadas: regional→ALB y global→distribución. SQLi,
KnownBadInputs y CommonRuleSet conservan su acción BLOCK mediante `override_action
none`. No hay desactivación de grupos. **Existe un único override COUNT**, a nivel de
regla individual: `SizeRestrictions_BODY` de CommonRuleSet (W-COUNT-01, ver
[`docs/SUPPRESSIONS.md`](../docs/SUPPRESSIONS.md)). SQLi y KnownBadInputs no tienen
ningún override. Las reglas
administradas siguen su versión predeterminada AWS; revisar cambios del proveedor
de reglas y tráfico legítimo antes de promover una actualización.

Decisiones propias para cada regla de CommonRuleSet, según su
[inventario oficial](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html):

| Regla | Decisión | Motivo para FleetSec |
|---|---|---|
| NoUserAgent_HEADER | BLOCK | Los clientes deben identificarse. |
| UserAgent_BadBots_HEADER | BLOCK | Los escáneres autorizados usan un entorno y ventana controlados. |
| SizeRestrictions_QUERYSTRING | BLOCK | Limitar consultas desproporcionadas. |
| SizeRestrictions_Cookie_HEADER | BLOCK | Cookies acotadas; API usa JWT. |
| SizeRestrictions_BODY | **COUNT** (W-COUNT-01) | `descripcion` admite 5000 caracteres y un JSON válido de incidente con acciones puede superar 8 KB; la API valida longitudes tras autenticar. |
| SizeRestrictions_URIPATH | BLOCK | Rutas API cortas. |
| EC2MetaDataSSRF_BODY | BLOCK | Ningún cuerpo debe solicitar metadatos. |
| EC2MetaDataSSRF_COOKIE | BLOCK | Cookies no son destinos de red. |
| EC2MetaDataSSRF_URIPATH | BLOCK | Las rutas no consultan metadatos. |
| EC2MetaDataSSRF_QUERYARGUMENTS | BLOCK | Los filtros no consultan metadatos. |
| GenericLFI_QUERYARGUMENTS | BLOCK | No se aceptan rutas de archivos como filtros. |
| GenericLFI_URIPATH | BLOCK | Impedir traversal de rutas. |
| GenericLFI_BODY | BLOCK | No se incluyen archivos desde JSON. |
| RestrictedExtensions_URIPATH | BLOCK | No publicar archivos de configuración. |
| RestrictedExtensions_QUERYARGUMENTS | BLOCK | No solicitar configuración por parámetros. |
| GenericRFI_QUERYARGUMENTS | BLOCK | Los filtros no cargan código remoto. |
| GenericRFI_BODY | BLOCK | No ejecutar contenido remoto desde cuerpos. |
| GenericRFI_URIPATH | BLOCK | No hay rutas de inclusión remota. |
| CrossSiteScripting_COOKIE | BLOCK | No se necesita marcado activo en cookies. |
| CrossSiteScripting_QUERYARGUMENTS | BLOCK | Los filtros no ejecutan scripts. |
| CrossSiteScripting_BODY | BLOCK | No admitir scripts como contenido activo. |
| CrossSiteScripting_URIPATH | BLOCK | Las rutas no contienen código ejecutable. |

Toda excepción COUNT debe identificar **regla individual**, motivo, control
compensatorio, responsable, fecha y revisión, inline en `waf-acl/main.tf` y en
`docs/SUPPRESSIONS.md`. El control `WAF_COUNT_ALLOWLIST` de `infra/checks/controls.py`
falla si aparece cualquier override distinto de los aprobados, si se cambia la acción
del grupo o si SQLi/KnownBadInputs reciben overrides (test de mutación).

Autenticación: 1.000 solicitudes por IP en ventana de 300 segundos para
`/api/token/` y `/api/token/refresh/`, incluyendo sus variantes de barra final y
normalización de URI. Es un límite aproximado de AWS WAF, no un contador exacto ni
sustituto del throttling de Django. En CloudFront se usa la IP de conexión. Una
CloudFront Function sobrescribe `x-fleetsec-client-ip` con `event.viewer.ip`, y el
WAF regional usa esa cabecera. Una prueba ejecuta el JavaScript e intenta falsificar
el valor. No se usa la primera IP de `X-Forwarded-For` enviada por el cliente.

El ALB requiere además el prefix list CloudFront y una cabecera de origen secreta;
su listener responde 403 por defecto. CloudFront sobrescribe esa cabecera al enviar
al origen. Para producción sustituir el valor ficticio por un valor impredecible,
rotarlo coordinadamente y proteger estado/configuración de CloudFront; cualquiera
con acceso a ese secreto y una distribución propia podría intentar suplantar el
origen. Probar ese escenario y el rechazo de acceso directo al ALB.
[Patrón oficial de restricción](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/restrict-access-to-load-balancer.html).

Geografía: solo CO, PE y US; `geo_exception_cidrs` está vacío y acepta únicamente
IPv4 /28 o más específico. Registrar cada excepción con propietario, ticket,
justificación y caducidad antes de añadirla. La excepción solo evita el bloqueo
geográfico; no usa una acción ALLOW temprana y mantiene SQLi, grupos administrados
y rate limiting. VPN/proxies pueden cambiar el país observado y usuarios tras NAT
comparten cuota; geografía no prueba residencia, identidad ni legitimidad.

## Detección, centralización y verificaciones operativas

Config habilita recorder, canal y estado. Identificadores oficiales:
`CLOUD_TRAIL_ENABLED`, `ENCRYPTED_VOLUMES`, `GUARDDUTY_ENABLED_CENTRALIZED`,
`S3_BUCKET_PUBLIC_READ_PROHIBITED`, `IAM_PASSWORD_POLICY`, `ROOT_ACCOUNT_MFA_ENABLED`,
`IAM_ROOT_ACCESS_KEY_CHECK`.
Las reglas IAM se evalúan en la región principal. `IAM_PASSWORD_POLICY` recibe
14/90/24 y booleanos en minúscula. Las demás usan parámetros opcionales omitidos.
Son **detección**, no remediación. `ENCRYPTED_VOLUMES` queda instalado como guardrail;
sin volúmenes EBS propios su evaluación de recursos puede ser N/A.

Referencias: [CloudTrail](https://docs.aws.amazon.com/config/latest/developerguide/cloudtrail-enabled.html),
[EBS](https://docs.aws.amazon.com/config/latest/developerguide/encrypted-volumes.html),
[GuardDuty centralizado](https://docs.aws.amazon.com/config/latest/developerguide/guardduty-enabled-centralized.html),
[S3 público](https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-public-read-prohibited.html),
[contraseñas](https://docs.aws.amazon.com/config/latest/developerguide/iam-password-policy.html),
[MFA root](https://docs.aws.amazon.com/config/latest/developerguide/root-account-mfa-enabled.html),
[claves root](https://docs.aws.amazon.com/config/latest/developerguide/iam-root-access-key-check.html).

`CentralMonitoringAccount` es opcional y **no se suministra**: el alcance es una
cuenta independiente; el nombre de la regla no crea una organización ni centraliza
findings. Para centralización real se necesitan Organizations, administrador
delegado/miembros, configuración en cada región y el parámetro con cuentas
autorizadas. Verificar soporte: esta regla no está disponible en todas las regiones
nuevas enumeradas en la documentación oficial.

S3 Protection analiza eventos de acceso, **no es un antivirus de objetos**. Malware
Protection for S3 protege todos los objetos del bucket `uploads`, con rol propio y
etiquetado de resultados; no escanea auditoría ni logs. FleetSec actual no implementa
carga/lectura de archivos desde ese bucket: la integración y cuarentena antes de
consumo quedan pendientes. Malware Protection EBS (`EBS_MALWARE_PROTECTION`) está
habilitado en el detector de cada región como guardrail: las tareas Fargate actuales no
tienen volúmenes EC2 gestionados por el cliente, pero cualquier instancia futura queda
cubierta por escaneo iniciado por GuardDuty. HIGH/CRITICAL se encaminan con
severidad 7–10 a SNS. Confirmar la suscripción de correo y simular findings reales.
[Mecanismo antimalware](https://docs.aws.amazon.com/guardduty/latest/ug/how-malware-protection-for-s3-gdu-works.html).

Pendiente en una cuenta real, con evidencia fechada y responsable:

1. Inventario regional y aceptación de IAM/KMS, endpoints, grants y servicios.
2. Credential report de IAM: fila root sin claves activas; `get-account-summary`
   y configuración de MFA root. No generar claves root para comprobarlo.
3. Entrega CloudTrail/S3/CloudWatch, validación de digest, Flow Logs y retención real.
4. Reproducir fixtures con `aws logs test-metric-filter`, generar eventos controlados
   y verificar filtros, alarmas y recepción SNS. El evaluador local no reemplaza esa API.
5. Probar failover/restauración RDS, rechazo de conexiones sin TLS y rotación completa
   con recuperación de tareas ECS y errores controlados.
6. DAST contra WAF real: SQLi, malos inputs, límites en ambos endpoints, cabeceras
   falsas, acceso directo al ALB, países y excepciones. Medir falsos positivos.
7. Confirmar recorder/reglas de Config y detectores/features por región; probar malware
   con archivo de prueba autorizado y comprobar cuarentena antes del consumo.
8. Security Hub: esperar evaluación de controles FSBP y CIS 1.4, revisar por región
   controles habilitados y findings, y exportar el score con denominador/fecha.
   **Objetivo ≥80 %; score actual no medido.** No convertir Checkov a ese score.
9. Resolver endurecimientos documentados: firma AWS Signer, rollover coordinado de
   clave Django, TLS hasta contenedor si el análisis de riesgo lo requiere y plan DR
   regional. No afirmar que estas recomendaciones están implementadas.

## Matriz de alcance estático y normativo

PASS significa criterio satisfecho con evidencia **del alcance indicado**; FAIL
incluye evidencia requerida ausente; N/A requiere justificación. Las referencias
son orientación técnica, no equivalencias automáticas ni certificación. Se
contrastaron los números CIS con la
[tabla oficial de Security Hub para CIS v1.4](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html).
La rotación de contraseña IAM de 90 días es requisito del enunciado, no se atribuye
a CIS 1.4 un requisito eliminado. Multi-AZ, WAF y rotación de secretos se marcan sin
equivalencia directa cuando corresponde.

ISO 27001:2022 exige un SGSI y evaluación de riesgos, no solamente recursos cloud:
[ficha oficial ISO](https://www.iso.org/standard/27001). Los identificadores de
Anexo A son asociaciones orientativas; contrastar la norma licenciada y la
declaración de aplicabilidad. Los principios de seguridad/confidencialidad de
[Ley 1581, art. 4 g/h](https://jurinfo.jep.gov.co/Normograma/compilacion/docs/ley_1581_2012.htm)
y el deber de seguridad del art. 17 d no se agotan con cifrado o una región AWS.
Consentimiento, finalidad, derechos de titulares, encargados y transferencias
internacionales necesitan evaluación jurídica separada. No se declara cumplimiento legal.

| Control | Recurso | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 | Evidencia | Estado | Limitación |
|---|---|---|---|---|---|---|---|
| Contraseña 14 / reutilización 24 | IAM password policy | 1.8, 1.9 | A.5.17, A.8.5 | Art. 4 g | IAM_PASSWORD + mutaciones | PASS | Estático; no inspección de usuarios |
| Caducidad 90 días | IAM password policy | Sin equivalencia directa | A.5.17 | Art. 4 g | IAM_PASSWORD | PASS | Criterio del enunciado |
| Sin permisos administrativos globales de aplicación | Roles y policies | 1.16 | A.5.15, A.8.2 | Art. 4 g/h | IAM_LEAST_PRIVILEGE | PASS | Excepciones ENI/ECR explícitas; IAM efectivo pendiente |
| Detección de claves root activas | Regla Config `IAM_ROOT_ACCESS_KEY_CHECK` | 1.4 | A.8.2 | Art. 4 g | CONFIG_RULES + mutación | PASS | Detección modelada, región principal |
| Ausencia de claves root activas | Cuenta IAM | 1.4 | A.8.2 | Art. 4 g | Sin credential report | FAIL | No hay cuenta AWS |
| MFA root operativo | Cuenta IAM / Config | 1.5 | A.8.5 | Art. 4 g | Regla modelada; MFA no observado | FAIL | No se confunde detección con habilitación |
| Rotación anual CMK | KMS | 3.8 | A.8.24 | Art. 4 g | CMK_ROTATION / CMK_USE | PASS | No prueba decrypt/grants reales |
| RDS cifrado | DB instance | 2.3.1 | A.8.24 | Art. 4 g/h | RDS_PRIVATE_ENCRYPTED_HA | PASS | TLS, failover y restore operativos pendientes |
| RDS Multi-AZ privado | DB / data | Sin equivalencia directa | A.8.14, A.8.22 | Art. 4 g | RDS_DATA_NETWORK + mutaciones | PASS | Sin capacidad/provisión real |
| S3 sin acceso público | Cuenta / buckets | 2.1.5 | A.5.15 | Art. 4 g/h | S3_PUBLIC_BLOCK | PASS | No prueba de acceso externo real |
| TLS S3 | Bucket policies | 2.1.2 | A.8.24 | Art. 4 g | S3_TLS + mutación | PASS | Logs contienen datos sujetos a gestión de privacidad |
| Archivo inmutable | Object Lock audit | Sin equivalencia directa | A.8.15, A.8.13 | Art. 4 g | AUDIT_RETENTION | PASS | 365 días es decisión técnica, no plazo legal impuesto |
| SG predeterminado cerrado | VPC default SG | 5.3 | A.8.20, A.8.22 | Art. 4 g | SG_DEFAULT_DENY / SG_OPEN | PASS | No prueba de paquetes reales |
| Flow Logs | VPC / S3 / CW | 3.9 | A.8.15 | Art. 4 g | DUAL_FLOW_LOGS | PASS | Recepción pendiente |
| CloudTrail multi / validación / KMS | Trail | 3.1, 3.2, 3.7 | A.8.15, A.8.24 | Art. 4 g | CLOUDTRAIL / eventos / destinos | PASS | Digest y entrega aún no observados |
| Config habilitado | Recorder / canal | 3.5 | A.8.16 | Art. 4 g | CONFIG_ENABLED / CONFIG_RULES | PASS | Detección no remediación |
| Alarma uso root | Filtro + alarma + SNS | 4.3 | A.8.16 | Art. 4 g | Fixtures positivos/negativos | PASS | Evaluación local; evento AWS pendiente |
| Alarma IAM / SG | Filtros + alarmas | 4.4, 4.10 | A.8.16 | Art. 4 g | Fixtures y mutaciones | PASS | No acredita todos los filtros CIS |
| DisableKeyRotation | Filtro + alarma | Sin equivalencia directa | A.8.16, A.8.24 | Art. 4 g | Fixture KMS | PASS | Complementa 4.7 |
| Deshabilitar / borrar CMK | Filtro + alarma `kms_deletion` | 4.7 | A.8.16, A.8.24 | Art. 4 g | METRIC_PATTERN + fixtures | PASS | Evaluación local; evento AWS pendiente |
| WAF, autenticación y geografía | Dos ACL asociadas | Sin equivalencia directa | A.8.20, A.8.26 | Art. 4 g | WAF_BLOCK / AUTH_RATE / GEO_COUNTRIES | PASS | Sin prueba en el servicio AWS |
| Override COUNT justificado | CommonRuleSet `SizeRestrictions_BODY` | Sin equivalencia directa | A.8.20 | Art. 4 g | WAF_COUNT_ALLOWLIST + mutación | PASS | Excepción W-COUNT-01; revisar 2027-03-07 |
| GuardDuty regional / S3 y EBS malware | Detectores / plan S3 / feature EBS | Sin equivalencia directa | A.8.7, A.8.16 | Art. 4 g | REGIONAL_COVERAGE / GUARDDUTY_FEATURE / recursos | PASS | Inventario ficticio; malware real no probado |
| EBS propio cifrado | Regla Config | Sin recurso EBS propio | A.8.24 | Art. 4 g | Arquitectura Fargate | N/A | Regla instalada, no hay volumen que evaluar |
| Score Security Hub ≥80 % | FSBP + CIS 1.4 | Estándar suscrito | No equivalencia de score | No equivalencia | Sin medición AWS | FAIL | Suscripciones modeladas no acreditan score |

Las referencias ISO concretas son un mapeo de diseño, no una auditoría de controles.
La conformidad operativa global permanece **FAIL por ausencia de evidencia AWS**,
aunque la evaluación estática termine en PASS.

## Datos ficticios que deben sustituirse

Cuenta `111122223333`, rol administrador, lista de regiones habilitadas, AZ, prefix
lists de CloudFront/S3, certificados ACM (el del borde en us-east-1), zona DNS,
dominios `.invalid`, email, repositorio/digest de imagen y cabecera de origen.
Los nombres de buckets deben ser globalmente únicos. No usar este ejemplo como
raíz de producción: revisar backend remoto seguro, permisos de despliegue,
recursos preexistentes, CA, paquete firmado, secretos iniciales, políticas
organizacionales, costes y aceptación operativa antes de crear una raíz real.

No se ejecutó `terraform apply` ni `git push`.
