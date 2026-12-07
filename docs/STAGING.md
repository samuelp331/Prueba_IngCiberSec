# Staging temporal en GitHub Actions

Este entorno es una instancia de prueba dentro del runner, sin hosting externo,
URL publica ni coste de servidor adicional. Consume los minutos normales de
Actions. Solo existe mientras dura el job `staging`.

## Flujo implementado

1. `quality` ejecuta las pruebas, SAST, SCA y la validacion de OpenAPI.
2. Si pasa, `staging` hace checkout explicito de `github.sha` e instala los
   requisitos de aplicacion con hashes. Solo se ejecuta en `main`, por push o
   `workflow_dispatch`; los pull requests ejecutan `quality`.
3. Se generan claves nuevas y un directorio privado temporal en `RUNNER_TEMP`.
4. Se aplican migraciones sobre una base SQLite nueva y se ejecuta `seed_staging`.
5. Se inicia Django en `http://127.0.0.1:8000` con `DEBUG=False`, sin autoreload.
6. Se comprueban el SHA, el rechazo de acceso anonimo, JWT, identidad Analista,
   tres incidentes, tres acciones y disponibilidad de OpenAPI.
7. Se publica `reports/staging.json`, sin claves ni JWT, y se detiene el servidor.

No hay que configurar secretos nuevos ni contratar un servicio. Las variables
SEMGREP_IMAGE y TRIVY_IMAGE del job quality siguen siendo necesarias.
Tras hacer push de estos commits a main, Actions ejecutara el flujo.

## Aislamiento y datos

- Configuracion: `config.settings_staging`, con rutas de salud propias.
- Base de datos: archivo exclusivo por ejecucion. No se permite usar `db.sqlite3`
  del proyecto. No se copia ningun dato real.
- Cuenta: `dast-analista`, activa, grupo Analista, sin is_staff ni is_superuser.
- Credenciales: generadas en cada job y enmascaradas. Se comparten entre sus pasos
  mediante GITHUB_ENV; nunca se incluyen en el informe publicado.
- Semilla: tres incidentes DAST-DEMO y tres acciones ficticias. El comando es
  repetible y rechaza ejecutarse con la configuracion normal.
- `/healthz/` existe solo en staging y devuelve estado de la conexion a la base
  y SHA. El helper comprueba primero que HEAD coincide con GITHUB_SHA y despues
  que la instancia devuelve ese mismo SHA.

El servidor usa `runserver` exclusivamente para esta prueba local y desechable;
no es un servidor para exposicion publica ni representa la infraestructura de
produccion. HTTP queda limitado a loopback. Un staging externo requeriria HTTPS,
un servidor WSGI/ASGI de despliegue y una base apropiada para ese entorno.

## Proximo paso: integrar DAST

Insertar ZAP en el lugar indicado del job `staging`, despues de la verificacion
y antes de publicar evidencias/detener el servidor. Cada job de Actions tiene
su propia maquina: un job separado con `needs: staging` no puede acceder al
localhost de esta instancia.

En el runner Ubuntu, ejecutar el contenedor ZAP con `--network host` permite
usar `STAGING_URL=http://127.0.0.1:8000`. Las variables disponibles son:

| Variable | Uso |
| --- | --- |
| STAGING_URL | URL base de la API |
| STAGING_COMMIT | SHA completo del checkout |
| STAGING_DAST_USERNAME | Usuario de pruebas |
| STAGING_DAST_PASSWORD | Clave temporal para obtener JWT |
| STAGING_DB_PATH | Base exclusiva de esa ejecucion |

Solicitar un token a `/api/token/` justo antes del escaneo, validar `/api/me/`
y usar `/api/openapi/?format=json` como contrato. Los access tokens duran
15 minutos: un escaneo mas largo requiere renovacion. El timeout actual del job
es de 15 minutos y debe ajustarse al integrar ZAP.

Esta etapa no ejecuta ZAP, no calcula cobertura del 80 % y no crea Issues:
esos controles pertenecen a la siguiente entrega DAST. El acceso de Analista
incluye las operaciones que expone la API; no hay endpoints de borrado ni
actualizacion de acciones.

## Evidencia y diagnostico

El artefacto `staging-<SHA>` contiene la revision, URL local, usuario e IDs de
los registros de prueba. No hay URL accesible despues de terminar el job.
Si falla la preparacion, no se publica un informe de exito.
El log del servidor queda en RUNNER_TEMP/fleetsec-staging.log durante el job;
no se publica automaticamente porque en futuros escaneos puede contener datos
de solicitudes. El runner elimina el entorno al finalizar y el paso final
detiene explicitamente el proceso incluso si otro paso falla.

## Verificacion local

Con el entorno virtual activado y DJANGO_SECRET_KEY configurada:

```powershell
python manage.py test
python -m unittest discover -s security -p 'test_*.py'
```

Tambien se verifico el ciclo completo local con una base temporal y peticiones
HTTP reales. La ejecucion en GitHub queda pendiente de subir los commits.
