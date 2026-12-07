# API de FleetSec

La API usa JWT Bearer. Las sesiones del administrador no autentican solicitudes
a `/api/`. El administrador conserva su autenticacion y proteccion CSRF.

## Instalacion local (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements-dev.txt
$env:DJANGO_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(64))"
python manage.py migrate
python manage.py crear_roles
python manage.py createsuperuser
python manage.py runserver
```

Usa una clave estable en cada entorno; cambiarla invalida los JWT existentes.
Desde `/admin/`, crea un usuario de prueba activo y asignale el grupo `Analista`
o `Lector`. No uses el superusuario como identidad del futuro escaner DAST.

## Operaciones

| Metodo | Ruta | Acceso |
| --- | --- | --- |
| POST | `/api/token/` | Credenciales de usuario activo |
| POST | `/api/token/refresh/` | Token de renovacion valido |
| GET | `/api/me/` | JWT valido |
| GET | `/api/incidentes/` | Permiso view_incidente |
| POST | `/api/incidentes/` | Permiso add_incidente |
| GET | `/api/incidentes/{id}/` | Permiso view_incidente |
| PUT, PATCH | `/api/incidentes/{id}/` | Permiso change_incidente |
| GET | `/api/acciones/` | Permiso view_accionincidente |
| POST | `/api/acciones/` | Permiso add_accionincidente |
| GET | `/api/acciones/{id}/` | Permiso view_accionincidente |
| GET | `/api/openapi/` | Publico, contrato sin datos de incidentes |

Los permisos son globales sobre todos los incidentes, igual que los grupos del
administrador; no hay aislamiento por propietario. El Lector consulta y el
Analista crea/actualiza incidentes y agrega acciones. No se exponen borrados ni
actualizaciones de acciones. El servidor asigna el autor de cada accion.

Las listas usan paginacion de 50 elementos (`?page=2`). Las respuestas incluyen
`count`, `next`, `previous` y `results`.

## Obtener un JWT y consultar identidad

```powershell
$base = "http://127.0.0.1:8000"
$credencial = Get-Credential -Message "Usuario de prueba de FleetSec"
$body = @{
    username = $credencial.UserName
    password = $credencial.GetNetworkCredential().Password
} | ConvertTo-Json
$tokens = Invoke-RestMethod "$base/api/token/" -Method Post -ContentType "application/json" -Body $body
$headers = @{ Authorization = "Bearer $($tokens.access)" }
Invoke-RestMethod "$base/api/me/" -Headers $headers
Invoke-RestMethod "$base/api/incidentes/" -Headers $headers
```

El acceso dura 15 minutos y la renovacion 8 horas. Para obtener otro access token:

```powershell
$body = @{ refresh = $tokens.refresh } | ConvertTo-Json
$renovado = Invoke-RestMethod "$base/api/token/refresh/" -Method Post -ContentType "application/json" -Body $body
$headers = @{ Authorization = "Bearer $($renovado.access)" }
```

Un futuro analisis DAST de mas de 15 minutos debe renovar el token. No se ha
implementado logout con revocacion: los refresh tokens caducan a las 8 horas.
No guardes tokens en Git ni en artefactos. Usa HTTPS en staging.
Los endpoints de emision y renovacion limitan solicitudes a 20/min por IP con
la cache de Django; para multiples procesos se necesita cache compartida o un
limite adicional en el proxy.

## Crear un incidente y una accion

```powershell
$body = @{ titulo = "Alerta de prueba"; descripcion = "Validacion DAST"; prioridad = "alta" } | ConvertTo-Json
$incidente = Invoke-RestMethod "$base/api/incidentes/" -Method Post -Headers $headers -ContentType "application/json" -Body $body
$body = @{ incidente = $incidente.id; tipo = "nota"; descripcion = "Seguimiento de prueba" } | ConvertTo-Json
Invoke-RestMethod "$base/api/acciones/" -Method Post -Headers $headers -ContentType "application/json" -Body $body
```

Los campos de solo lectura (id, autor, fechas de creacion/actualizacion) no se
aceptan como cambios. Un responsable debe ser un usuario activo con is_staff.
Los valores negativos de volumen y las opciones no reconocidas se rechazan.

## OpenAPI y validacion

El contrato se genera desde las vistas y serializers; incluye JWT, rutas,
parametros, enumeraciones, cuerpos de solicitud y respuestas. Para JSON:
`/api/openapi/?format=json`. El endpoint del contrato se excluye del inventario
de operaciones de negocio y autenticacion (11 operaciones).

```powershell
python manage.py spectacular --validate --fail-on-warn --file security/openapi.yaml
python manage.py test
```

El esquema no demuestra por si mismo cobertura DAST. Esta entrega prepara la
API; el despliegue staging y la medicion con ZAP se integran por separado.
El pipeline valida el esquema y comprueba que coincide con `security/openapi.yaml`;
regenera ese archivo cuando cambies las rutas o serializers.
