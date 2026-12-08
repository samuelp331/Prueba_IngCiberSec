# Carga del Threat Intel Set en GuardDuty (AWS CLI)

GuardDuty consume un **ThreatIntelSet**: un archivo de texto (formato `TXT`) con
**una IP o CIDR por línea**, sin comentarios ni cabeceras. El archivo
[`threat-intel-set.txt`](threat-intel-set.txt) contiene los indicadores de este
incidente.

> Nota: un ThreatIntelSet solo acepta direcciones IP y rangos CIDR. Los demás
> IOCs (usuarios IAM, imágenes Docker, hashes) se gestionan en reglas de
> detección / SIEM, no aquí.

## 1. Obtener el ID del detector

```bash
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
echo "$DETECTOR_ID"
```

## 2. Publicar el feed en un bucket S3

```bash
TI_BUCKET=fleetsec-threat-intel
aws s3 cp threat-intel-set.txt "s3://${TI_BUCKET}/guardduty/threat-intel-set.txt"
```

## 3. Crear y activar el ThreatIntelSet

```bash
aws guardduty create-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --name "FleetSec-Tor-Exit-and-C2" \
  --format TXT \
  --location "https://s3.amazonaws.com/${TI_BUCKET}/guardduty/threat-intel-set.txt" \
  --activate
```

## 4. Actualizar el feed (cuando se añadan indicadores)

```bash
# Vuelve a subir el TXT y refresca el set por su ID.
aws s3 cp threat-intel-set.txt "s3://${TI_BUCKET}/guardduty/threat-intel-set.txt"

TI_SET_ID=$(aws guardduty list-threat-intel-sets --detector-id "$DETECTOR_ID" \
  --query 'ThreatIntelSetIds[0]' --output text)

aws guardduty update-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --threat-intel-set-id "$TI_SET_ID" \
  --location "https://s3.amazonaws.com/${TI_BUCKET}/guardduty/threat-intel-set.txt" \
  --activate
```

## 5. Verificar

```bash
aws guardduty get-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --threat-intel-set-id "$TI_SET_ID"
# Status esperado: ACTIVE
```

A partir de la activación, cualquier tráfico hacia/desde las IPs del set genera
hallazgos GuardDuty del tipo `*:EC2/*!DNS` / `UnauthorizedAccess:*` con el
`threatIntelDetails` correspondiente.
