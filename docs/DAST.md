# DAST autenticado con ZAP

## Ejecucion

Tras un push a main o una ejecucion manual sobre main:

1. `quality` debe aprobar.
2. El job `staging` prepara la base temporal, el usuario Analista y verifica el SHA.
3. Descarga ZAP desde GHCR usando el digest fijado en `security/zap_runner.py`.
4. Obtiene un JWT nuevo, valida la identidad y el contrato OpenAPI servido.
5. Ejecuta el plan Automation Framework de `security/zap/automation.yaml`.
6. Procesa Issues MEDIUM, aplica el gate y publica el resumen saneado.
7. Detiene staging aunque el analisis falle.

No hay pasos manuales por ejecucion ni secretos nuevos que configurar. GitHub
Issues debe estar habilitado en el repositorio y la politica de la organizacion
debe permitir `issues: write` al GITHUB_TOKEN. No se usa un PAT. La imagen se
verifico contra el manifiesto oficial `ghcr.io/zaproxy/zaproxy:stable`; el workflow
ejecuta el digest, no la etiqueta mutable.

El analisis solo se ejecuta en main, no en pull requests. La concurrencia del job
serializa los escaneos de la misma rama para evitar carreras al crear Issues.

## Plan y autenticacion

El runner completa el plan con el destino exacto de staging y IDs reales de los
datos de prueba. Importa OpenAPI, ejecuta solicitudes con cuerpos validos, exporta
el trafico de cobertura, realiza el escaneo activo y espera al analisis pasivo.
El JWT se aplica a las solicitudes con Authorization Bearer. La identidad se
comprueba antes y despues del analisis.

El contenedor usa `--network host` en Ubuntu para alcanzar el loopback del runner.
No se expone un puerto publico. Las credenciales solo se pasan al contenedor ZAP;
GITHUB_TOKEN solo esta disponible en el paso de Issues.

El escaneo tiene un timeout externo de 12 minutos, inferior a los 15 minutos de
vida del access token. Una ejecucion incompleta o con errores/advertencias del
Automation Framework bloquea, aunque no se hayan encontrado vulnerabilidades.
Si el plan crece y requiere mas tiempo, implementar renovacion JWT antes de
aumentar el timeout. El job completo dispone de 30 minutos.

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

El contrato actual tiene 11 operaciones. Las solicitudes de prueba cubren 9
operaciones protegidas (81,82 %). Las dos operaciones de emision/renovacion de
tokens permanecen en el denominador y pueden figurar como pendientes: obtener
un JWT fuera de ZAP no cuenta como cobertura de ZAP. Al ampliar la API, ampliar
tambien las solicitudes de `build_plan`; no reducir el denominador.

## Gate e Issues

- Cobertura menor del 80 %: bloquea.
- HIGH o CRITICAL: bloquea.
- MEDIUM: crea o actualiza una Issue con etiqueta `security/medium`.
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

El artefacto `dast-<SHA>` contiene `reports/dast.json`: revision, imagen, resultado,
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
prueba no sustituye la primera ejecucion del workflow en GitHub.

Fuentes del plan:
- https://www.zaproxy.org/docs/desktop/addons/automation-framework/
- https://www.zaproxy.org/docs/desktop/addons/import-export/automation/
- https://www.zaproxy.org/docs/getting-further/authentication/handling-auth-yourself/
