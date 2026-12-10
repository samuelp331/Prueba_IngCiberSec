# Reporte VAPT — FleetSec Demo

**Aplicación objetivo:** FleetSec Demo (aplicación propia mínima, Python 3 / Flask / SQLite)
**Alcance:** API HTTP local `http://127.0.0.1:5000`, código fuente completo del repositorio.
**Modo de prueba:** un único binario con flag `SECURE_MODE` (`0` = vulnerable, `1` = remediado).
**Metodología:** VAPT gris — revisión de código + explotación dinámica (PoC ejecutados por HTTP).
**Fecha:** 2026-12-07 · **Responsable:** Samuel Posada
**Evidencia cruda:** [`evidence/poc_vulnerable.txt`](../evidence/poc_vulnerable.txt) (PoC) · [`evidence/tests_secure.txt`](../evidence/tests_secure.txt) (validación de fixes)

> Nota de alcance: las contraseñas se almacenan en texto plano en la base de datos de
> demostración a propósito, para hacer tangibles V01 (exfiltración) y V08 (logging de PII). El
> almacenamiento en texto plano es en sí mismo un defecto, pero queda fuera de los 10 hallazgos
> rastreados; en producción se usaría `argon2`/`bcrypt`.

---

## 1. Resumen ejecutivo

**Riesgo global: CRÍTICO.** La aplicación auditada presenta 10 vulnerabilidades confirmadas con
prueba de concepto real, 4 de ellas de severidad **CRÍTICA**. En su estado vulnerable, un atacante
remoto y **sin autenticación** puede robar la base de datos completa de usuarios, hacerse pasar por
el administrador y leer archivos internos del servidor. No se requiere ninguna condición especial:
basta con enviar peticiones HTTP.

**Los tres hallazgos más graves:**

1. **Robo total de la base de datos (V01 – Inyección SQL, 9.8).** Con un solo enlace manipulado se
   extraen todos los usuarios con sus contraseñas, correos y cédulas.
2. **Suplantación del administrador (V02 + V10 – sesiones falsificables, 9.1 / 9.0).** El sistema
   acepta credenciales de sesión falsas, y además la llave que las firma está publicada en el
   propio código, de modo que cualquiera con acceso al repositorio puede fabricar una sesión de
   administrador válida.
3. **Acceso a la red interna (V03 – SSRF, 8.8).** El servidor puede ser obligado a consultar
   servicios internos y servicios de metadatos de la nube, exponiendo credenciales de
   infraestructura.

**Acción inmediata recomendada:** desplegar la versión remediada (`SECURE_MODE=1`), **rotar de
inmediato** la llave JWT y las credenciales AWS que estuvieron en el código, y trasladar todos los
secretos a un gestor (AWS Secrets Manager). Estas tres acciones neutralizan los cuatro hallazgos
críticos. El resto de correcciones ya está implementado y probado en este mismo repositorio.

**Postura tras remediación:** 10/10 vulnerabilidades corregidas, validadas con 24 pruebas
automáticas (payload malicioso → rechazado; flujo legítimo → OK).

| Severidad | Cantidad | Hallazgos |
|-----------|----------|-----------|
| CRÍTICA   | 4 | V01, V02, V10 (y V03 en el límite alto) |
| ALTA      | 5 | V03, V04, V05, V06, V07, V08 |
| MEDIA     | 1 | V09 |

---

## 2. Fichas por hallazgo

Los *vector strings* son CVSS v3.1. Donde el PoC demuestra un impacto mayor que la referencia del
enunciado, se indica.

---

### V01 — SQL Injection (CWE-89)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → **9.8 CRÍTICA** |
| **OWASP 2021** | A03:2021 – Injection |
| **CWE** | CWE-89 |
| **Endpoint** | `GET /api/products/search?q=` (sin autenticación) |
| **Impacto C/I/D** | C: alta · I: alta · D: alta (SQLite permite lectura/escritura) |
| **Ley 1581** | Exposición de datos personales (correos, cédulas) → viola el principio de seguridad (art. 4 lit. g) |

**PoC ejecutado**
```
GET /api/products/search?q=x%' UNION SELECT id, username || ':' || password, 0 FROM users -- 
```
Salida real:
```
[V01] extracted credentials from users table: ['alice:Alice#2024', 'bob:Bob#Secret9', 'admin:S3cr3t-Admin!']
[V01] RESULT: VULNERABLE - data exfiltrated
```

**Causa raíz** (`app/vulns/v01_sqli.py`): el término de búsqueda se concatena en la consulta.
```python
sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
```

**Remediación:** consulta parametrizada; el término siempre es dato, nunca código.
```python
conn.execute("SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{q}%",))
```
**Validación** (`tests/test_v01_sqli.py`): el payload UNION no devuelve filas de `users`; la
búsqueda legítima `q=GPS` sigue devolviendo el producto.

---

### V02 — Broken Authentication / JWT `alg:none` (CWE-345)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` → **9.1 CRÍTICA** |
| **OWASP 2021** | A07:2021 – Identification and Authentication Failures |
| **CWE** | CWE-345 (Insufficient Verification of Data Authenticity) |
| **Endpoint** | `GET /api/admin`, `GET /api/me` (Bearer JWT) |
| **Impacto C/I/D** | C: alta · I: alta · D: nula |
| **Ley 1581** | Acceso no autorizado a datos de terceros |

**PoC ejecutado** — token forjado con `alg:none` y firma vacía:
```
[V02] forged alg:none token: <header {"alg":"none","typ":"JWT"}>.<payload {"sub":"3","role":"admin"}>.<firma vacía>
[V02] GET /api/admin -> 200 {"message":"welcome admin","secret":"fleet master config"}
[V02] RESULT: VULNERABLE - forged admin accepted
```

> El token se muestra decodificado para no versionar un JWT literal; la cadena completa está en
> [`evidence/poc_vulnerable.txt`](../evidence/poc_vulnerable.txt) y la regenera `poc/v02_jwt.py`.

**Causa raíz** (`app/security.py`, `verify_token_vulnerable`): se confía en el `alg` que envía el
cliente; con `alg:none` no se verifica la firma.

**Remediación:** algoritmo fijado en el servidor y firma siempre verificada.
```python
def verify_token_secure(token):
    return jwt.decode(token, Config.JWT_SECRET, algorithms=["HS256"])
```
**Validación** (`tests/test_v02_jwt.py`): token `alg:none` → 401; login real de admin → 200; usuario
normal no alcanza `/api/admin` → 403.

---

### V03 — Server-Side Request Forgery (CWE-918)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` → **8.8 ALTA** |
| **OWASP 2021** | A10:2021 – Server-Side Request Forgery |
| **CWE** | CWE-918 |
| **Endpoint** | `GET /api/fetch?url=` (sin autenticación) |
| **Impacto C/I/D** | C: alta · I: media · D: media |
| **Ley 1581** | Indirecto (exposición de credenciales de infraestructura) |

**PoC ejecutado** — se obliga al servidor a leer el servicio de metadatos interno (equivalente a
`169.254.169.254` en producción):
```
[V03] GET /api/fetch?url=http://127.0.0.1:5000/internal/metadata
[V03] server fetched internal resource -> {"AccessKeyId":"ASIAINTERNALONLYKEY","SecretAccessKey":"internal-only-secret-should-never-leak",...}
[V03] RESULT: VULNERABLE - internal creds leaked
```

**Causa raíz** (`app/vulns/v03_ssrf.py`): `requests.get(url)` sobre una URL arbitraria del cliente.

**Remediación:** validación de URL — solo `http(s)` y se rechaza todo host que resuelva a direcciones
privadas/loopback/link-local/reservadas (`app/security.py::is_safe_url`).
**Validación** (`tests/test_v03_ssrf.py`): fetch a loopback → 400; `169.254.169.254` y `file://`
bloqueados; host público permitido.

---

### V04 — XML External Entity (CWE-611)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L` → **8.6 ALTA** |
| **OWASP 2021** | A05:2021 – Security Misconfiguration |
| **CWE** | CWE-611 |
| **Endpoint** | `POST /api/import` (sin autenticación) |
| **Impacto C/I/D** | C: alta · I: baja · D: baja (posible DoS billion-laughs) |
| **Ley 1581** | Lectura de archivos con posibles datos personales |

**PoC ejecutado** — entidad externa que lee un archivo local:
```
[V04] POST /api/import with external entity -> file:///home/user/entregable-02-vapt/secret_internal.txt
[V04] disclosed file content:
FLEETSEC-INTERNAL (demo target for V04 XXE and V06 Path Traversal)
db_password=Pg#Intern4l-DEMO
flag=INTERNAL_FILE_DISCLOSED
```

**Causa raíz** (`app/vulns/v04_xxe.py`): `etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)`.

**Remediación:** parser de `defusedxml` (`defusedxml.ElementTree.fromstring`), que prohíbe DTD y
entidades externas.
**Validación** (`tests/test_v04_xxe.py`): XXE → 400 y sin fuga; XML legítimo → se parsea.

---

### V05 — Mass Assignment (CWE-915)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` → **8.1 ALTA** |
| **OWASP 2021** | A08:2021 – Software and Data Integrity Failures |
| **CWE** | CWE-915 |
| **Endpoint** | `POST /api/profile` (Bearer JWT) |
| **Impacto C/I/D** | C: alta · I: alta · D: nula |
| **Ley 1581** | Escalada de rol → acceso indebido a datos personales |

**PoC ejecutado** — alice (rol `user`) se autoconcede `admin`:
```
[V05] before: {'id': 1, 'role': 'user', 'username': 'alice'}
[V05] POST /api/profile {'role':'admin'} -> {'updated': {'id': 1, 'role': 'admin', ...}}
[V05] after: {'id': 1, 'role': 'admin', 'username': 'alice'}
[V05] RESULT: VULNERABLE - privilege escalated
```

**Causa raíz** (`app/vulns/v05_mass_assignment.py`): se escribe en la fila todo campo del body
(incluido `role`).

**Remediación:** allowlist explícita `{"username", "email"}`; cualquier otro campo se ignora.
**Validación** (`tests/test_v05_mass_assignment.py`): enviar `role=admin` no cambia el rol; cambiar
`email` sí se aplica.

---

### V06 — Path Traversal (CWE-22)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` → **7.5 ALTA** |
| **OWASP 2021** | A01:2021 – Broken Access Control |
| **CWE** | CWE-22 |
| **Endpoint** | `GET /api/download?file=` (sin autenticación) |
| **Impacto C/I/D** | C: alta · I: nula · D: nula |
| **Ley 1581** | Lectura de archivos del servidor (posibles datos personales) |

**PoC ejecutado**
```
[V06] GET /api/download?file=../../../../../../../../etc/passwd
[V06] /etc/passwd first line: root:x:0:0:root:/root:/bin/bash
[V06] RESULT: VULNERABLE - arbitrary file read
```

**Causa raíz** (`app/vulns/v06_path_traversal.py`): `os.path.join(FILES_DIR, name)` sin validar.

**Remediación:** se resuelve la ruta real y se exige que quede dentro de `FILES_DIR`.
**Validación** (`tests/test_v06_path_traversal.py`): `../../etc/passwd` → 400; `welcome.txt` → 200.

---

### V07 — Missing Rate Limiting (CWE-307)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` → **7.5 ALTA** |
| **OWASP 2021** | A07:2021 – Identification and Authentication Failures |
| **CWE** | CWE-307 |
| **Endpoint** | `POST /api/login` (sin autenticación) |
| **Impacto C/I/D** | C: alta (compromiso de cuentas) · I: nula · D: nula |
| **Ley 1581** | Facilita acceso no autorizado a datos personales |

**PoC ejecutado** — fuerza bruta sin bloqueo:
```
[V07] attempt 1..7 -> 401
[V07] attempt 8 'Bob#Secret9' -> 200 SUCCESS
[V07] RESULT: VULNERABLE - brute forced in 8 tries
```

**Causa raíz** (`app/vulns/v07_rate_limit.py`): login sin contador de intentos.

**Remediación:** contador por `(ip, usuario)`; tras 5 fallos en 300 s se responde 429; el contador
se limpia en un login exitoso.
**Validación** (`tests/test_v07_rate_limit.py`): 5 intentos → 401 y el 6.º → 429; login correcto → 200.

---

### V08 — Logging de PII en texto plano (CWE-359 / Ley 1581)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` → **7.5 ALTA** |
| **OWASP 2021** | A09:2021 – Security Logging and Monitoring Failures (sec. A02 Cryptographic Failures) |
| **CWE** | CWE-359 |
| **Endpoint** | `POST /api/support` y `POST /api/login` (escriben al log) |
| **Impacto C/I/D** | C: alta · I: nula · D: nula |
| **Ley 1581** | **Infracción directa:** tratamiento inseguro de datos personales (correo, cédula) |

**PoC ejecutado** — PII en claro en `evidence/app.log`:
```
INFO support ticket received: {'name': 'Carlos Ruiz', 'email': 'carlos.ruiz@example.co', 'cedula': '1098765432', 'message': 'mi clave es Hola#2024'}
WARNING notify agent about ticket from carlos.ruiz@example.co
```

**Causa raíz** (`app/__init__.py`): los *handlers* de log no filtran PII.

**Remediación:** `PIIRedactor` (`app/security.py`) adjunto a **todos los handlers** en modo seguro;
redacta correos, cédulas, JWT y pares `password/secret/token` en **todos los niveles**.
**Validación** (`tests/test_v08_pii_logging.py`): `redact_pii()` elimina los 4 tipos de PII; tras
`POST /api/support` la línea escrita no contiene cédula ni correo y muestra `[REDACTED-*]`.

---

### V09 — Insecure Direct Object Reference (CWE-639)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` → **6.5 MEDIA** |
| **OWASP 2021** | A01:2021 – Broken Access Control |
| **CWE** | CWE-639 |
| **Endpoint** | `GET /api/orders/<id>` (Bearer JWT) |
| **Impacto C/I/D** | C: alta · I: nula · D: nula |
| **Ley 1581** | Acceso a datos personales (dirección) de otro titular |

**PoC ejecutado** — alice lee el pedido de bob:
```
[V09] alice GET /api/orders/2 -> 200 {"order":{"address":"Carrera 9 #10-11, Medellin","id":2,"user_id":2,...}}
[V09] RESULT: VULNERABLE - read another user order
```

**Causa raíz** (`app/vulns/v09_idor.py`): se devuelve el pedido por id sin comprobar propiedad.

**Remediación:** se exige `order.user_id == usuario_autenticado` (admin exceptuado).
**Validación** (`tests/test_v09_idor.py`): alice→pedido de bob → 403; alice→su pedido → 200.

---

### V10 — Hardcoded Credentials (CWE-798)

| Campo | Valor |
|-------|-------|
| **CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → **9.8** (ref. enunciado **9.0 CRÍTICA**) |
| **OWASP 2021** | A07:2021 – Identification and Authentication Failures |
| **CWE** | CWE-798 |
| **Endpoint** | `GET /api/integration/status`; impacto cruzado sobre `GET /api/admin` |
| **Impacto C/I/D** | C: alta · I: alta · D: alta |
| **Ley 1581** | Compromiso total → acceso a todos los datos personales |

**Evidencia en repo** (`app/config.py`): `HARDCODED_JWT_SECRET`, `HARDCODED_AWS_ACCESS_KEY_ID`,
`HARDCODED_AWS_SECRET_ACCESS_KEY`, `HARDCODED_ADMIN_PASSWORD`.

**PoC ejecutado** — se lee el secreto del código y se forja un JWT **correctamente firmado**:
```
[V10] secret recovered from app/config.py: 'sup3r-s3cr3t-jwt-key-DO-NOT-SHARE'
[V10] forged HS256 admin token accepted -> 200 {"message":"welcome admin",...}
[V10] integration status: {'access_key_id': 'AKIA...MPLE', 'source': 'hardcoded-in-source'}
[V10] RESULT: VULNERABLE - secret in source enables forgery
```
> El secreto en el código anula incluso la corrección de V02: aunque la firma se verifique, la
> llave es pública. Por eso la remediación obliga a **rotar y externalizar** el secreto.

**Remediación:** los secretos se cargan desde variables de entorno / gestor de secretos
(`app/config.py`, rama `SECURE`); **nunca** se mueven a otro archivo del repo.
**Validación** (`tests/test_v10_hardcoded_creds.py`): en modo seguro `Config.JWT_SECRET` ≠ el
secreto del código; un token forjado con el secreto filtrado → 401; la integración reporta
`source == "environment"`.

---

## 3. Mapa de superficie de ataque

| # | Endpoint | Método | Auth requerida | Hallazgo | Estado vulnerable | Estado remediado |
|---|----------|--------|----------------|----------|-------------------|------------------|
| 1 | `/` | GET | No | — | Info | OK |
| 2 | `/api/products/search` | GET | No | V01 | Exfiltración SQL | Parametrizado ✅ |
| 3 | `/api/login` | POST | No | V07 (+V02/V08) | Fuerza bruta | Throttling 429 ✅ |
| 4 | `/api/me` | GET | **Sí (JWT)** | V02 | Token falsificable | HS256 verificado ✅ |
| 5 | `/api/admin` | GET | **Sí (JWT admin)** | V02, V10 | Admin suplantable | Firma + rol ✅ |
| 6 | `/api/fetch` | GET | No | V03 | SSRF a interno | Guard de IP ✅ |
| 7 | `/internal/metadata` | GET | No (interno) | objetivo V03 | Expuesto vía SSRF | No alcanzable ✅ |
| 8 | `/api/import` | POST | No | V04 | XXE lee archivos | defusedxml ✅ |
| 9 | `/api/profile` | POST | **Sí (JWT)** | V05 | Escalada de rol | Allowlist ✅ |
| 10 | `/api/download` | GET | No | V06 | Path traversal | Confinado ✅ |
| 11 | `/api/support` | POST | No | V08 | PII en log | Redacción ✅ |
| 12 | `/api/orders/<id>` | GET | **Sí (JWT)** | V09 | IDOR | Chequeo de dueño ✅ |
| 13 | `/api/integration/status` | GET | No | V10 | Secreto en código | Desde entorno ✅ |

Cobertura: **13/13 endpoints auditados**, 10 con hallazgo confirmado.

---

## 4. Remediación — resumen

- **Cubiertas: 10/10** (el mínimo exigido era ≥ 8/10), todas en código propio.
- Cada corrección trae **dos pruebas**: (1) payload malicioso → rechazo y (2) flujo legítimo → OK.
  Resultado: `24 passed` ([`evidence/tests_secure.txt`](../evidence/tests_secure.txt)).
- **V10:** los secretos se migran a **variables de entorno / AWS Secrets Manager**; no se mueven a
  otro archivo del repositorio. Acción operativa obligatoria: **rotar** la llave JWT y las llaves
  AWS que estuvieron versionadas.
- **V08:** `PIIRedactor` se instala en **todos los handlers** de logging, redactando correo, cédula,
  JWT y contraseñas en todos los niveles, con prueba unitaria y de integración.

### Cómo reproducir
```bash
python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

# PoC sobre la app vulnerable (genera evidence/poc_vulnerable.txt)
PYTHONPATH=. python poc/run_all.py

# Validación de las remediaciones
SECURE_MODE=1 PYTHONPATH=. python -m pytest -v
```

---

## 5. Hallazgos adicionales (bonus)

Defectos fuera de los 10 tipos rastreados que **siguen abiertos con `SECURE_MODE=1`**. Se
reproducen con [`poc/bonus_findings.py`](../poc/bonus_findings.py), que arranca la app remediada
en el puerto 5055; la transcripción real está en
[`evidence/bonus_findings.txt`](../evidence/bonus_findings.txt) (4/4 reproducidos). El script no
imprime valores secretos, solo longitudes y booleanos.

| ID | Hallazgo | CWE | CVSS v3.1 | Evidencia | Remediación propuesta |
|----|----------|-----|-----------|-----------|-----------------------|
| B01 | Contraseñas guardadas y comparadas en texto plano | CWE-256 | `CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N` → **4.4 MEDIA** | 3 usuarios, 0 hashes; el login acepta el valor de la columna (200) | `argon2id`/`bcrypt` con sal, comparación en tiempo constante, migración al siguiente login |
| B02 | Texto de excepciones devuelto al cliente | CWE-209 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` → **5.3 MEDIA** | XML malformado → `ParseError: no element found: line 1, column 10` | Mensaje genérico + ID de correlación; detalle solo en el log interno |
| B03 | Sin cabeceras de seguridad HTTP | CWE-693 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N` → **4.2 MEDIA** | Faltan CSP, `X-Content-Type-Options`, `X-Frame-Options` y HSTS | `after_request` con las cuatro cabeceras (o Flask-Talisman) |
| B04 | El índice anónimo revela el modo y el mapa de módulos | CWE-200 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` → **5.3 MEDIA** | `GET /` sin auth devuelve `secure_mode` y 10 nombres de módulo | Devolver solo un healthcheck mínimo |

Las puntuaciones se recalcularon con la librería `cvss` (implementación de la especificación
FIRST v3.1). B01 exige leer la base de datos (por ejemplo, encadenado con V01), de ahí `PR:H` y
`AC:H`. Estos hallazgos se documentan, pero no se corrigen en este entregable.

```bash
PYTHONPATH=. python poc/bonus_findings.py
```
