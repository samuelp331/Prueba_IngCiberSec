# DAST autenticado con ZAP

## Ejecucion

El DAST corre en el job `container` ("Container and DAST") de `test_build.yaml`
en cada push, en cada pull request hacia main o develop y en ejecuciones manuales.
Va en paralelo con tests, SAST, SCA, secretos e IaC:

1. Construye la imagen y la escanea con Trivy. CRITICAL bloquea antes del DAST.
2. `staging_runner.py prepare` genera la configuracion enmascarada del staging
   efimero. La credencial DAST sale del secret `STAGING_DAST_PASSWORD`; si el
   secret no existe, se usa una clave efimera aleatoria.
3. `staging_container.py start` arranca la **misma imagen escaneada** en un
   contenedor aislado.
4. `staging_runner.py verify` comprueba el SHA desplegado, el JWT y el contrato
   OpenAPI servido.
5. Descarga ZAP desde GHCR usando el digest fijado en `security/zap_runner.py`.
6. Ejecuta el plan Automation Framework de `security/zap/automation.yaml`.
7. `security/zap/gate.py` aplica el gate y publica el resumen saneado.
8. Detiene el staging aunque el analisis falle.

Los Issues MEDIUM no se crean desde este job, que solo tiene `contents: read`. Los
crea el workflow de confianza `security_review.yaml` (`workflow_run`), que es el
unico con `issues: write` y procesa el artefacto saneado `dast.json`. No se usa
un PAT. GitHub Issues debe estar habilitado. La imagen ZAP se verifico contra el
manifiesto oficial `ghcr.io/zaproxy/zaproxy:stable`; el workflow ejecuta el
digest, no la etiqueta mutable.

La concurrencia por evento y ref cancela las ejecuciones obsoletas de la misma
rama.

## Plan y autenticacion

El runner completa el plan con el destino exacto de staging y IDs reales de los
datos de prueba. Importa OpenAPI, ejecuta solicitudes con cuerpos validos, exporta
el trafico de cobertura, realiza el escaneo activo y espera al analisis pasivo.
El JWT se aplica a las solicitudes con Authorization Bearer. La identidad se
comprueba antes y despues del analisis.

El contenedor usa `--network host` en Ubuntu para alcanzar el loopback del runner.
No se expone un puerto publico. El secret `STAGING_DAST_PASSWORD` solo llega al
paso de preparacion, que lo enmascara antes de exportarlo. Es la unica referencia
`${{ secrets.* }}` del workflow, y un test lo verifica.

El escaneo tiene un timeout externo de 12 minutos, inferior a los 15 minutos de
vida del access token. Una ejecucion incompleta o con errores/advertencias del
Automation Framework bloquea, aunque no se hayan encontrado vulnerabilidades.
El plan tambien ejercita `POST /api/token/refresh/`. Aun asi, si el plan crece,
revisar la vida del token antes de aumentar el timeout. El job completo esta
limitado a 15 minutos (`timeout-minutes: 15`).

La politica activa usa fuerza Low y umbral Medium con dos hilos por host. Esto
reduce la carga en la instancia SQLite de prueba; no representa una auditoria
exhaustiva ni certifica ausencia de vulnerabilidades.

## Cobertura verificable

El denominador contiene todas las operaciones `metodo + plantilla de ruta` del
OpenAPI versionado. No se eliminan operaciones para alcanzar el umbral.
Una operacion cuenta una sola vez si el HAR exportado por ZAP demuestra:

- Destino exacto de staging.
- Metodo y ruta coincidentes con el contrato.
- Cabecera con el JWT de esta ejecucion.
- Respuesta 2xx documentada en OpenAPI.

Las rutas concretas se relacionan con sus plantillas: `/api/incidentes/1/`
corresponde a `/api/incidentes/{id}/`. Repeticiones, 401, 403, 404 y 500 no suman.
Se exporta el trafico despues de las solicitudes validas y antes de los ataques,
para que las respuestas a payloads de ataque no inflen la cobertura.

El contrato actual tiene 11 operaciones y el plan las cubre todas (11/11,
100 %):

- Las 9 operaciones protegidas, con Bearer JWT.
- `POST /api/token/`, con la credencial DAST.
- `POST /api/token/refresh/`, con el refresh token emitido en la preparacion.

Las peticiones de token se hacen dentro de ZAP y quedan en el HAR. Un JWT
obtenido fuera de ZAP no cuenta como cobertura. Si la API crece, amplia tambien
las solicitudes de `build_plan`; no reduzcas el denominador.

## Gate e Issues

- Cobertura menor del 80 %: bloquea.
- HIGH o CRITICAL: bloquea.
- MEDIUM: el workflow de confianza crea o actualiza una Issue con la etiqueta
  `security/medium`.
- Sin informe, HAR invalido, identidad incorrecta, timeout o error de ZAP: bloquea.
- Un error al registrar Issues tambien falla el job.

ZAP usa niveles nativos INFO, LOW, MEDIUM y HIGH. Se bloquea su nivel maximo HIGH;
el lector tambien rechaza un valor CRITICAL normalizado (riskcode 4), sin inventar
una puntuacion CVSS. Los valores de riesgo desconocidos se rechazan.

Las Issues se identifican por regla + metodo + plantilla de ruta. Hallazgos de la
misma regla en esa operacion se agrupan. Una Issue existente se actualiza; si se
habia cerrado y reaparece, se reabre. No se cierran Issues automaticamente al
desaparecer un hallazgo. Se procesan MEDIUM antes del gate para registrarlos incluso
cuando coexisten con HIGH.

## Evidencia

El artefacto `container-dast-<run_id>-<intento>` contiene `reports/dast.json`: revision, imagen, resultado,
operaciones cubiertas/pendientes y hallazgos agrupados con enlaces a sus reglas.
No publica cabeceras, query strings, cuerpos, payloads ni evidencias reflejadas.

El HAR, plan con JWT, logs y JSON original de ZAP se guardan en un directorio
temporal fuera del repositorio y se eliminan al terminar. No usar un upload de
`reports/**` o del directorio temporal para publicar trafico sin saneamiento.

## Pruebas

```powershell
python -m unittest discover -s security -p 'test_*.py'
python manage.py test
```

Las pruebas cubren los umbrales, conteo de operaciones, rechazo de evidencia
invalida, saneamiento y deduplicacion de Issues mediante una API simulada. No crean
Issues reales durante las pruebas locales.

Validacion local del 5 de diciembre de 2026: se ejecuto la imagen fijada contra
una copia temporal de FleetSec dentro de Docker. ZAP termino correctamente,
con JWT valido al finalizar y cobertura de 9/11 operaciones (81,82 %). No hubo
HIGH, CRITICAL ni MEDIUM; se registraron hallazgos LOW e informativos. Esta
prueba no sustituye la primera ejecucion del workflow en GitHub. Fue anterior
a anadir las peticiones de token al plan. La cobertura 11/11 esta verificada por
`security/test_zap.py` (`test_token_endpoints_complete_openapi_coverage`) y queda
pendiente de evidencia en un run real.

Fuentes del plan:
- https://www.zaproxy.org/docs/desktop/addons/automation-framework/
- https://www.zaproxy.org/docs/desktop/addons/import-export/automation/
- https://www.zaproxy.org/docs/getting-further/authentication/handling-auth-yourself/
