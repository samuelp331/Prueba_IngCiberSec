# Guion del video (≤ 10 min, YouTube no listado)

> **Recordatorio permanente:** rostro visible con la **cámara activa durante todo el video**.
> Usa una superposición tipo picture-in-picture (OBS: fuente "Dispositivo de captura de video"
> en una esquina, sin tapar el texto). Comprueba la cámara antes de cada bloque; si se corta,
> repite la toma.

**Duración objetivo:** 9:30 (deja 30 s de margen). **Resolución:** 1080p y terminal con fuente
de 16 pt o más.

## Preparación (antes de grabar)

```powershell
git switch feature/final-submission
$env:STAGING_COMMIT = git rev-parse HEAD
$env:DJANGO_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(64))"
$env:STAGING_DAST_PASSWORD = python -c "import secrets; print(secrets.token_urlsafe(24))"
docker compose --profile secure up --build -d
```

Pestañas abiertas:

1. `docs/diagrams/security-architecture.png`
2. `docs/diagrams/actual-vs-objetivo.png`
3. GitHub → Actions con el último run verde de `FleetSec CI`
4. VS Code con `vapt/app/vulns/v01_sqli.py` y `vapt/app/security.py`
5. `detection-ir/IR_REPORT.md`

---

## 1. Arquitectura de seguridad general — 0:00 a 2:00

| Tiempo | En pantalla | Qué decir |
|---|---|---|
| 0:00–0:15 | Cámara a pantalla completa y luego el README (tabla de visión general) | "Soy Samuel Posada. Este monorepo contiene los cuatro entregables de FleetSec: pipeline DevSecOps, VAPT, hardening en AWS y respuesta al incidente." |
| 0:15–1:15 | `security-architecture.png`, recorriendo las capas de abajo arriba | "Seis capas. CI/CD: hook de Gitleaks, seis stages y un gate de confianza con dos CODEOWNERS. Perímetro: CloudFront y WAF en BLOCK, con un único override COUNT justificado. VPC de tres capas sin NAT, que sale por endpoints. Una CMK por servicio sin `Principal *`. Detección: CloudTrail con Object Lock, GuardDuty con Threat Intel Set y cuatro reglas Sigma. En verde lo que está en el código; en ámbar lo propuesto." |
| 1:15–2:00 | `actual-vs-objetivo.png` | "A la izquierda, lo que falló en el breach: sin MFA, sin control de egreso, Decrypt al principal escalado, una imagen `:latest` y dos horas de respuesta. A la derecha, el control que lo cierra y su prioridad, P1 a P3. Lo único que funcionó, la SCP contra DeleteTrail, se mantiene." |

## 2. Demo del pipeline en ejecución — 2:00 a 4:30

| Tiempo | En pantalla | Qué decir |
|---|---|---|
| 2:00–2:30 | GitHub Actions: grafo de jobs del run | "Un solo workflow para todo el monorepo. Tests, SAST, SCA, imagen con DAST, secretos e IaC corren en paralelo; el resumen exige que todos aprueben." |
| 2:30–3:15 | Job *Tests* → pasos VAPT; job *IaC* → Sigma y Checkov | "Aquí entra el Entregable 02: diez de diez PoC sobre la app vulnerable y veinticuatro tests en modo seguro. En IaC, Checkov sobre el Terraform, que bloquea SSH y RDP abiertos a internet, y la validación de Sigma contra ATT&CK fijado por hash." |
| 3:15–3:45 | Quality gate: `security/gate.py` (umbrales) o un run fallido de ejemplo | "El gate bloquea por CVSS ≥ 8 en dependencias directas y ≥ 9 en transitivas, por CRITICAL en la imagen y por HIGH en SAST y DAST. Toda supresión necesita razón, fecha y responsable: `docs/SUPPRESSIONS.md`." |
| 3:45–4:10 | Artefactos del run: `sbom-…` con los dos SBOM | "Cada build aprobado publica un SBOM CycloneDX 1.7 de la API y otro del VAPT, validados contra el esquema y ligados al commit." |
| 4:10–4:30 | Duración del run y check `security/merge-gate` | "El gate de confianza mide el tiempo real entre el primer y el último job. El presupuesto es de 900 segundos y este run tardó *[leer el valor real del run]*. Pasarse solo se permite con un break-glass aprobado por dos owners, con Issue CRITICAL y registro auditado." |

## 3. Dos vulnerabilidades explotadas y parcheadas — 4:30 a 7:30

**Recomendación:** **V01 SQL Injection** (9.8, la más grave y visual) y **V02 JWT `alg:none`**
(9.1, autenticación rota; se encadena con V10).

### V01 — SQL Injection (4:30–6:00)

| Tiempo | En pantalla | Qué decir |
|---|---|---|
| 4:30–4:55 | `vapt/app/vulns/v01_sqli.py`: rama vulnerable (f-string) frente a rama segura (`?`) | "El término de búsqueda se concatena en el SQL. La versión segura usa un parámetro enlazado; es el mismo archivo y el flag `SECURE_MODE` elige la rama." |
| 4:55–5:25 | Terminal: `docker compose exec vapt python -c "import poc.v01_sqli as p; p.run('http://127.0.0.1:5000')"` | "Contra la app vulnerable, el `UNION SELECT` devuelve usuarios y contraseñas." |
| 5:25–5:45 | El mismo comando con `vapt-secure` | "Contra la remediada, el payload se trata como texto literal: cero filas." |
| 5:45–6:00 | `vapt/tests/test_v01_sqli.py` y `pytest tests/test_v01_sqli.py -v` | "Dos tests: el payload no filtra credenciales y la búsqueda legítima sigue funcionando. CVSS 9.8, vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`." |

### V02 — JWT `alg:none` (6:00–7:30)

| Tiempo | En pantalla | Qué decir |
|---|---|---|
| 6:00–6:25 | `vapt/app/security.py`: `verify_token_vulnerable` frente a `verify_token_secure` | "La versión vulnerable confía en el `alg` que manda el cliente; con `none` no verifica la firma. La segura fija HS256 en el servidor." |
| 6:25–6:55 | `docker compose exec vapt python -c "import poc.v02_jwt as p; p.run('http://127.0.0.1:5000')"` | "Fabrico un token sin firma con `role: admin`, y `/api/admin` responde 200." |
| 6:55–7:15 | El mismo comando con `vapt-secure` | "En modo seguro el token se rechaza. La clave ya no está en el código, que era V10: sale del entorno o de Secrets Manager." |
| 7:15–7:30 | `pytest tests/test_v02_jwt.py -v` (3 tests) | "Se rechaza `alg:none`, el admin legítimo entra y un usuario normal no llega a admin. CVSS 9.1." |

## 4. Respuesta al breach — 7:30 a 9:30

| Tiempo | En pantalla | Qué decir |
|---|---|---|
| 7:30–7:55 | `IR_REPORT.md` §2, línea de tiempo | "Login desde Tor sin MFA a T+0, login profile a T+15, AdministratorAccess a T+22, 387 GetObject a T+35, exfiltración de 49 GB y un DeleteTrail que bloqueó la SCP." |
| 7:55–8:20 | `threat-intel/IOCs.md` y `threat-intel-set.txt` | "Los IOCs (IP de Tor, el usuario, la imagen maliciosa) alimentan el Threat Intel Set de GuardDuty, cargado por CLI o Terraform. El enriquecimiento de reputación queda pendiente de API keys." |
| 8:20–8:50 | `sigma/` y `evidence/sigma_check.txt` | "Cuatro reglas Sigma, una por fase: admin fuera de horario, manipulación de CloudTrail, SQLi y lectura masiva de S3 como correlación. Cero errores en `sigma check`." |
| 8:50–9:15 | `playbook/containment_playbook.md`, un paso con su rollback | "Playbook de contención con AWS CLI exacto: desactivar claves, cuarentena deny-all, revocar sesiones, aislar la EC2 y preservar evidencia. Cada paso tiene su rollback." |
| 9:15–9:30 | §5 MITRE (9 técnicas) y la cámara en grande para cerrar | "Nueve técnicas de ATT&CK, de T1078.004 a T1090.003, y un plan P1, P2 y P3. Gracias." |

---

## Lista de comprobación final

- [ ] Cámara visible en **todos** los bloques (revisa la grabación completa antes de subirla).
- [ ] Duración ≤ 10:00.
- [ ] Ningún secreto en pantalla: no abras `.env` ni muestres las variables exportadas.
- [ ] Visibilidad en YouTube: **No listado**.
- [ ] Pegar la URL en el README (sección "Video") en lugar del placeholder.
