# Configuracion de GitHub para el DAST

El staging del DAST no es un servidor ni un GitHub Environment. Es un contenedor
efimero de la imagen escaneada, local al runner del job `container`. No tiene
URL publica y desaparece al terminar el job. El workflow no declara
`environment:`, asi que no hace falta crear ningun Environment.

## Secret del repositorio

| Secret | Uso | Valor |
| --- | --- | --- |
| `STAGING_DAST_PASSWORD` | Clave de la cuenta temporal `dast-analista` del staging efimero | 32 caracteres aleatorios o mas, en una sola linea |

Se crea en Settings > Secrets and variables > Actions > New repository secret.
Desde la CLI:

```powershell
gh secret set STAGING_DAST_PASSWORD
```

Solo el paso "Prepare masked staging credentials" recibe el secret. Ese paso
lo valida (longitud y ausencia de saltos de linea) y lo enmascara con
`::add-mask::` antes de exportarlo. `reports/staging.json` registra
`credential_source` con el valor `github-secret` o `ephemeral`; nunca registra
la clave.

Si el secret no existe, por ejemplo en un fork o en un pull request sin acceso
a secrets, el runner genera una clave efimera aleatoria para esa ejecucion. El
DAST no se omite.

## Configuracion efectiva del entorno temporal

| Valor | Procedencia |
| --- | --- |
| STAGING_URL | `http://127.0.0.1:8000`: contenedor publicado solo en loopback por `staging_container.py` |
| OpenAPI | `/api/openapi/?format=json` sobre STAGING_URL |
| ZAP_IMAGE | Digest oficial fijado en `security/zap_runner.py` |
| Imagenes Semgrep, Trivy y Gitleaks | Digests fijados en `security/tools.json` (no son variables de GitHub) |
| STAGING_DAST_USERNAME | Cuenta temporal `dast-analista`, creada en la base de pruebas |
| STAGING_DAST_PASSWORD | Secret del repositorio, o clave efimera si falta; enmascarada en los logs |
| JWT y refresh | Se solicitan a la API en cada ejecucion; nunca se guardan como secret |

No crees variables STAGING_URL, OPENAPI_URL, ZAP_IMAGE, SEMGREP_IMAGE ni
TRIVY_IMAGE: el workflow no las consume.

Los Issues MEDIUM los crea `security_review.yaml` con el `GITHUB_TOKEN` y
`issues: write`, declarado solo en ese workflow de confianza. GitHub Issues debe
estar habilitado en el repositorio.

## Activacion

1. Crea el secret `STAGING_DAST_PASSWORD`.
2. Haz push de una rama o abre un pull request hacia main o develop.
3. En Actions > FleetSec CI > Container and DAST, comprueba el gate DAST.
4. En el artefacto `container-dast-*`, comprueba que `staging.json` contiene
   `"credential_source": "github-secret"`.

Referencia: https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions
