# Environment staging

El job `staging` declara `environment: staging`. GitHub crea el Environment al
ejecutar el job si todavia no existe (si el plan y la visibilidad del repositorio
admiten Environments). Tambien puede crearse en Settings > Environments > New
environment con el nombre `staging`.

El Environment no es un servidor: la aplicacion sigue siendo temporal y local
al runner. No tiene una URL publica ni existe despues de terminar el job.
El workflow ya limita este job a main y no lo ejecuta en pull requests.
La creacion automatica no agrega reglas de proteccion ni secretos. Las reglas
adicionales, si se desean, se administran en Settings > Environments.

## Configuracion efectiva del entorno temporal

| Valor | Procedencia |
| --- | --- |
| STAGING_URL | `http://127.0.0.1:8000`, generado por staging_runner.py |
| OpenAPI | `/api/openapi/?format=json` sobre STAGING_URL |
| ZAP_IMAGE | Digest oficial fijado en security/zap_runner.py |
| STAGING_DAST_USERNAME | Cuenta temporal `dast-analista` creada en la base de pruebas |
| STAGING_DAST_PASSWORD | Clave aleatoria nueva por ejecucion; enmascarada en logs |
| JWT | Solicitado a la API al comenzar ZAP; no se guarda como secret permanente |

No crear secretos DAST_USERNAME/DAST_PASSWORD ni variables STAGING_URL,
OPENAPI_URL/ZAP_IMAGE en GitHub para este diseno: el workflow no los consume.
La tabla de variables y secretos para una URL persistente corresponde a un
staging externo, que no fue la opcion elegida. Mover una URL o imagen a GitHub
Variables requeriria adaptar y validar el codigo que la utiliza.

Las credenciales temporales se comparten entre pasos del mismo job mediante
GITHUB_ENV, no entre jobs ni como GitHub Environment Secrets. El JWT y el trafico
completo no se publican en artefactos.

Siguen siendo necesarias las variables SEMGREP_IMAGE y TRIVY_IMAGE del job quality,
configuradas a nivel de repositorio porque quality no utiliza este Environment.
Para crear Issues MEDIUM se usa GITHUB_TOKEN con `issues: write`, ya declarado
en el workflow, y GitHub Issues debe estar habilitado.

## Activacion

1. Subir el commit que agrega la referencia a main.
2. Esperar a que quality apruebe y el job staging empiece.
3. Comprobar Settings > Environments > staging y la ejecucion de Actions.

No es necesario introducir contrasenas manualmente. La URL localhost de la
ejecucion no es accesible desde el navegador de tu equipo.

Referencia: https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments
