# C4. Playbook de Contención — FleetSec IR

Ejecutar en orden. Cada paso trae **comando exacto**, **verificación** y
**rollback** (para revertir si se confirma falso positivo). Variables comunes:

```bash
export AWS_REGION=us-east-1
export IAM_USER=svc-monitoring
export INSTANCE_ID=i-0abc1234def56789
export EVIDENCE_BUCKET=fleetsec-ir-evidence      # bucket WORM con Object Lock COMPLIANCE
export QUARANTINE_SG=sg-0quarantine00000000      # SG sin ingress/egress (pre-creado)
```

> Antes de tocar nada destructivo, **preservar evidencia volátil** (paso 5) puede
> adelantarse si hay riesgo de pérdida. El orden recomendado por defecto es
> 1→5 porque cortar el acceso frena la exfiltración en curso.

---

## Paso 1 — Revocar credenciales del principal comprometido

Desactivar las access keys de `svc-monitoring` y eliminar el **login profile**
que creó el atacante (T+00:15).

```bash
# 1a. Listar y desactivar TODAS las access keys del usuario
aws iam list-access-keys --user-name "$IAM_USER" \
  --query 'AccessKeyMetadata[].AccessKeyId' --output text | tr '\t' '\n' | \
while read AK; do
  aws iam update-access-key --user-name "$IAM_USER" --access-key-id "$AK" --status Inactive
  echo "desactivada: $AK"
done

# 1b. Eliminar el login profile (consola) creado por el atacante
aws iam delete-login-profile --user-name "$IAM_USER"
```

**Verificación**
```bash
aws iam list-access-keys --user-name "$IAM_USER" --query 'AccessKeyMetadata[].Status'
aws iam get-login-profile --user-name "$IAM_USER" 2>&1 | grep -q NoSuchEntity && echo "login profile eliminado"
```

**Rollback** (si fue falso positivo)
```bash
aws iam update-access-key --user-name "$IAM_USER" --access-key-id "$AK" --status Active
# El login profile NO se recrea: svc-monitoring es cuenta de servicio y no debe tener consola.
```

---

## Paso 2 — Desactivar / neutralizar el usuario IAM

IAM no tiene un flag "disable user": se **quita el admin** y se adjunta una
política de **deny-all** (cuarentena) que anula cualquier permiso heredado.

```bash
# 2a. Quitar AdministratorAccess (adjuntado por el atacante en T+00:22)
aws iam detach-user-policy --user-name "$IAM_USER" \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# 2b. Adjuntar deny-all como política inline de cuarentena
aws iam put-user-policy --user-name "$IAM_USER" \
  --policy-name QuarantineDenyAll \
  --policy-document file://policies/quarantine-deny-all.json
```

**Verificación**
```bash
aws iam list-attached-user-policies --user-name "$IAM_USER"       # no debe aparecer AdministratorAccess
aws iam list-user-policies --user-name "$IAM_USER"                # debe aparecer QuarantineDenyAll
```

**Rollback**
```bash
aws iam delete-user-policy --user-name "$IAM_USER" --policy-name QuarantineDenyAll
# Reatar solo las políticas legítimas originales de la cuenta de servicio (NO AdministratorAccess).
```

---

## Paso 3 — Revocar sesiones activas (tokens STS vigentes)

Desactivar las keys no mata los tokens temporales ya emitidos. Se adjunta una
política que **deniega todo** a sesiones emitidas antes de ahora
(`aws:TokenIssueTime`). Aplicar al usuario y a cualquier rol que haya asumido
(p. ej. el role del EC2 comprometido).

```bash
# Ajustar el timestamp del archivo a "ahora" (UTC) antes de aplicar.
aws iam put-user-policy --user-name "$IAM_USER" \
  --policy-name RevokeActiveSessions \
  --policy-document file://policies/revoke-sessions.json

# Si el atacante asumió un role (p. ej. del EC2), aplicar también ahí:
# aws iam put-role-policy --role-name <ROLE> \
#   --policy-name RevokeActiveSessions --policy-document file://policies/revoke-sessions.json
```

**Verificación**
```bash
aws iam get-user-policy --user-name "$IAM_USER" --policy-name RevokeActiveSessions \
  --query 'PolicyDocument.Statement[0].Condition'
# Las llamadas con tokens antiguos deben empezar a fallar con AccessDenied explícito.
```

**Rollback**
```bash
aws iam delete-user-policy --user-name "$IAM_USER" --policy-name RevokeActiveSessions
```

---

## Paso 4 — Aislar la EC2 a un SG de cuarentena

Mover `i-0abc1234def56789` a un Security Group **sin reglas** (corta ingress y
egress, incl. el canal a Tor y la exfil DNS). **No terminar** la instancia:
se necesita para forense.

```bash
# 4a. Registrar los SG actuales (para rollback) ANTES de cambiarlos
aws ec2 describe-instance-attribute --instance-id "$INSTANCE_ID" --attribute groupSet \
  --query 'Groups[].GroupId' --output text | tee /tmp/original_sgs_${INSTANCE_ID}.txt

# 4b. Reemplazar por el SG de cuarentena
aws ec2 modify-instance-attribute --instance-id "$INSTANCE_ID" --groups "$QUARANTINE_SG"
```

**Verificación**
```bash
aws ec2 describe-instance-attribute --instance-id "$INSTANCE_ID" --attribute groupSet \
  --query 'Groups[].GroupId'      # debe listar solo $QUARANTINE_SG
```

**Rollback**
```bash
aws ec2 modify-instance-attribute --instance-id "$INSTANCE_ID" \
  --groups $(cat /tmp/original_sgs_${INSTANCE_ID}.txt)
```

> Alternativa más fuerte: NACL de cuarentena en la subred, o quitar la ruta a
> IGW/NAT. El SG de cuarentena es el mínimo reversible.

---

## Paso 5 — Preservar evidencia (snapshots EBS + logs a bucket WORM)

```bash
# 5a. Snapshot de todos los volúmenes EBS de la instancia
for VOL in $(aws ec2 describe-volumes \
      --filters "Name=attachment.instance-id,Values=$INSTANCE_ID" \
      --query 'Volumes[].VolumeId' --output text); do
  aws ec2 create-snapshot --volume-id "$VOL" \
    --description "IR-${INSTANCE_ID}-$(date -u +%Y%m%dT%H%M%SZ)" \
    --tag-specifications 'ResourceType=snapshot,Tags=[{Key=incident,Value=FleetSec-breach},{Key=legal-hold,Value=true}]'
done

# 5b. Exportar hallazgos GuardDuty del incidente
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty list-findings --detector-id "$DETECTOR_ID" \
  --finding-criteria '{"Criterion":{"resource.instanceDetails.instanceId":{"Eq":["'"$INSTANCE_ID"'"]}}}' \
  --query 'FindingIds' --output json > guardduty_findings_ids.json

# 5c. Copiar logs (CloudTrail / VPC Flow / app) al bucket WORM (Object Lock COMPLIANCE)
aws s3 cp s3://<cloudtrail-bucket>/AWSLogs/ "s3://${EVIDENCE_BUCKET}/cloudtrail/" --recursive
aws s3 cp s3://<flowlogs-bucket>/        "s3://${EVIDENCE_BUCKET}/vpcflow/"    --recursive
```

**Verificación**
```bash
aws ec2 describe-snapshots --filters "Name=tag:incident,Values=FleetSec-breach" \
  --query 'Snapshots[].{Id:SnapshotId,State:State,Vol:VolumeId}'
aws s3api get-object-lock-configuration --bucket "$EVIDENCE_BUCKET"   # Mode: COMPLIANCE
```

**Rollback**
```bash
# La evidencia NO se revierte. Si un snapshot se creó por error:
aws ec2 delete-snapshot --snapshot-id <snap-id>
# Nota: los objetos en el bucket WORM NO pueden borrarse hasta expirar la
# retención (Object Lock COMPLIANCE) — es intencional (cadena de custodia).
```

---

## Acciones de seguimiento (post-contención inmediata)

```bash
# Deregistrar la task definition maliciosa de ECS (imagen docker.io/attacker/exfil)
aws ecs deregister-task-definition --task-definition <familia:revision>
# Rotar la CMK comprometida y auditar grants
aws kms list-grants --key-id prod-data-key
# Forzar rotación de TODAS las credenciales de la cuenta y revisar otros usuarios/roles.
```
