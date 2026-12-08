# A. Enriquecimiento de IP con Threat Intelligence

> **Plantilla para completar.** Los campos de reputación (`<completar>`) se
> rellenan ejecutando los comandos indicados con tus API keys *free tier*. No se
> incluyen cifras inventadas: ejecuta la consulta y pega el valor real.
>
> Exporta tus claves antes de correr los comandos:
> ```bash
> export VT_API_KEY=...        # VirusTotal
> export ABUSEIPDB_KEY=...     # AbuseIPDB
> export SHODAN_KEY=...        # Shodan
> export OTX_KEY=...           # AlienVault OTX
> ```

## Objetivo principal: `185.220.101.22`

| Campo | Valor | Fuente / cómo obtenerlo |
|-------|-------|--------------------------|
| Geolocalización | `<completar>` (país/ciudad) | `ipinfo.io` / MaxMind |
| ASN | **AS213151** `<confirmar nombre>` | `whois` / BGP. AS213151 aloja infraestructura Tor |
| Tipo | Nodo de salida **Tor** (confirmar) | AbuseIPDB `isTor` / listas de exits del Tor Project |
| VirusTotal (detecciones) | `<completar>` p. ej. `n/90` | API v3 |
| AbuseIPDB (confidence) | `<completar>` `/100` | API v2 |
| Shodan (puertos/tags) | `<completar>` | API host |
| OTX / MISP (pulsos) | `<completar>` (nº de pulses) | API OTX / feed MISP |
| **Veredicto** | `<completar>` (p. ej. MALICIOSO — anonimizador/C2) | Síntesis de lo anterior |

### Comandos de consulta (free tier)

**Geolocalización y ASN (sin API key):**
```bash
curl -s "https://ipinfo.io/185.220.101.22/json"
whois 185.220.101.22 | grep -Ei 'netname|origin|country|org'
```

**VirusTotal (API v3):**
```bash
curl -s --header "x-apikey: $VT_API_KEY" \
  "https://www.virustotal.com/api/v3/ip_addresses/185.220.101.22" \
  | jq '{malicious:.data.attributes.last_analysis_stats.malicious,
         suspicious:.data.attributes.last_analysis_stats.suspicious,
         as_owner:.data.attributes.as_owner,
         country:.data.attributes.country}'
```

**AbuseIPDB (API v2):**
```bash
curl -s -G "https://api.abuseipdb.com/api/v2/check" \
  --data-urlencode "ipAddress=185.220.101.22" -d maxAgeInDays=90 \
  -H "Key: $ABUSEIPDB_KEY" -H "Accept: application/json" \
  | jq '{score:.data.abuseConfidenceScore, isTor:.data.isTor,
         country:.data.countryCode, isp:.data.isp, reports:.data.totalReports}'
```

**Shodan:**
```bash
curl -s "https://api.shodan.io/shodan/host/185.220.101.22?key=$SHODAN_KEY" \
  | jq '{org, asn, ports, tags, country_name, hostnames}'
```

**AlienVault OTX (pulsos / reputación):**
```bash
curl -s -H "X-OTX-API-KEY: $OTX_KEY" \
  "https://otx.alienvault.com/api/v1/indicators/IPv4/185.220.101.22/general" \
  | jq '{pulses:.pulse_info.count, reputation, asn, country_name=.country_name}'
```

**MISP (si hay instancia propia):**
```bash
curl -s -H "Authorization: $MISP_KEY" -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"returnFormat":"json","value":"185.220.101.22"}' \
  "https://<tu-misp>/attributes/restSearch"
```

## `10.0.2.45` — host interno (no enriquecer en feeds externos)

Es una IP privada RFC1918 (subred *app*). No tiene reputación pública: el
enriquecimiento aquí es **interno** — identificar el activo y su dueño:

```bash
# ¿Qué instancia/ENI tiene esa IP privada?
aws ec2 describe-network-interfaces \
  --filters "Name=addresses.private-ip-address,Values=10.0.2.45" \
  --query 'NetworkInterfaces[].{ENI:NetworkInterfaceId,Instance:Attachment.InstanceId,SG:Groups[].GroupId}'
# Esperado: instancia i-0abc1234def56789
```

> Conclusión de diseño: el **único indicador para el GuardDuty Threat Intel Set
> es `185.220.101.22`** (ver `threat-intel-set.txt`). El host interno se trata en
> el playbook de contención.
