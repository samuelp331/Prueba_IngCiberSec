# Desarrollo e integración segura

Los cambios se preparan en `feat/*` o `fix/*`, se integran mediante PR a `develop`
y después mediante PR a `main`. Cada push ejecuta tests, SAST, SCA, imagen + DAST,
secretos e IaC. Los PR a `develop` y `main` vuelven a ejecutar todos los controles.
`CI summary` falla si algún job falla, se cancela o se omite.

## Activación en GitHub

Los archivos locales no activan protecciones remotas. Antes de declarar protegido
el repositorio final:

1. Revisar los mensajes y crear los commits atómicos. No incluir README ni documentos
   pendientes de entregables anteriores. Publicar después la rama de trabajo.
2. Confirmar que `owner1` y `owner2` son cuentas reales con permiso de escritura.
   CODEOWNERS usa ambos nombres por petición del propietario; no concede permisos.
   La integración disponible devolvió HTTP 403 al consultarlos el 2026-12-06.
3. Revisar e instalar inicialmente estos workflows en la rama predeterminada y en
   `develop`. `workflow_run` solo funciona cuando el workflow de revisión existe en
   la rama predeterminada. Esta instalación inicial exige revisión administrativa;
   no se presenta como una ejecución ya protegida por el nuevo gate.
4. Ejecutar CI y `FleetSec trusted review`. Obtener el `app.id` real del check
   `security/merge-gate` (App `github-actions`) mediante la API de check-runs.
5. Con `GITHUB_REPOSITORY` y un `GITHUB_TOKEN` administrativo en el entorno, usar:

   ```text
   python security/branch_protection.py --app-id ID_REAL
   python security/branch_protection.py --app-id ID_REAL --preflight
   python security/branch_protection.py --app-id ID_REAL --apply
   ```

   La primera orden solo imprime el payload. La segunda consulta prerrequisitos.
   La tercera modifica y vuelve a leer ambas protecciones: check requerido ligado
   a la App, rama actualizada, dos revisiones, CODEOWNERS, descarte de aprobaciones
   obsoletas, aprobación del último push, conversaciones resueltas y aplicación a
   administradores, sin force push ni eliminación. Si una rama falla después de
   aplicar la anterior, revisar el estado remoto antes de reintentar.
6. Demostrar en PR de prueba que cada control negativo impide integrar. La creación
   real de Issues y las protecciones requieren verificación en GitHub; las pruebas
   unitarias locales no sustituyen esa demostración.

Los cambios de políticas, scripts de seguridad, workflows, dependencias e IaC
requieren dos owners distintos, con permiso real de escritura, revisiones del SHA
actual y sin autoaprobación. Una vez recibidas las revisiones, volver a ejecutar
**FleetSec trusted review → Run workflow**, en la rama predeterminada, indicando
el `run_id` de CI. Las revisiones no reconstruyen CI ni cambian ese run_id.

## Separación de permisos

CI ejecuta código de las ramas con `contents: read`. La revisión privilegiada
ejecuta únicamente código de la rama predeterminada; lee artefactos como JSON
limitado y nunca extrae ni ejecuta su contenido. Verifica SHA, intento, jobs,
digest del artefacto cuando GitHub lo proporciona, imagen y staging.
Los Issues MEDIUM se publican allí con `security/medium`, contenido saneado y
deduplicación. No se entrega un token de escritura al staging ni al PR de un fork.

## Gates y evidencias

- SAST: dos reglas propias, sin `nosem` efectivo; inventario exacto de todos los
  Python de `config/` y `fleetsec/`. Omitir archivos, reglas o informes bloquea.
  Se escanea una copia de fuentes para evitar recorrer caches y entornos locales.
- SCA: CVSSv3 finito, directo >= 8 e indirecto >= 9 bloquean. Inventarios y versiones
  deben coincidir con los locks; puntuación o relación desconocida bloquea.
- Imagen: todos los FROM requieren tag explícito y digest. Trivy escanea el
  archivo exportado de la imagen construida; se verifica la relación entre índice
  OCI, manifiesto y digest de configuración. CRITICAL bloquea. UNKNOWN se conserva
  como no clasificado en `container.json`; no equivale a ausencia de vulnerabilidad.
  Los demás niveles también permanecen visibles. SBOM CycloneDX 1.7 se valida con
  esquemas oficiales locales y se vincula al lock, imagen y SHA.
- DAST: corre sobre esa misma imagen, con usuario sin privilegios, raíz de solo
  lectura y BD temporal. JWT real, rechazo anónimo y contrato desplegado se
  verifican antes del escaneo. Se cuentan operaciones HTTP ejercitadas y
  autenticadas; importar OpenAPI no cuenta como cobertura. HIGH/CRITICAL bloquean.
- IaC: fmt, init, validate, plan sin AWS, Checkov de código y plan, pruebas propias.
  Una prueba real del cargador Checkov exige bloquear 16 reglas SSH/RDP abiertas
  (incluye rangos y todos los protocolos) y aceptar cuatro reglas HTTPS seguras.
  Falta de reglas, recursos, informes o errores de parsing bloquean.
- Secretos: Gitleaks por digest, historial alcanzable desde HEAD completo en CI,
  sin permitir anotaciones inline de exclusión. Solo se publican identificadores,
  rutas, líneas y huellas. Las tres excepciones históricas son falsos positivos
  sintéticos o hashes. Las tres del historial importado del Entregable 02 son
  valores de demostración (clave de ejemplo de AWS y tokens `alg:none` sin firma).
  Cada una fija commit, ruta y regla, motivo, fecha y revisor.

## Monorepo: cobertura por entregable

Un solo pipeline raíz cubre los cuatro entregables. Los entregables 02 y 04 se
añaden como pasos de jobs existentes, no como jobs nuevos. `review_gate.py` se
ejecuta desde la rama predeterminada y exige un inventario exacto de jobs
(`JOBS`); un job nuevo haría que el gate de `main` rechazara el propio PR que lo
introduce. `security/test_monorepo_workflow.py` mantiene esa correspondencia.

| Entregable | Job | Control |
|---|---|---|
| 01 API `config/` + `fleetsec/` | Tests, SAST, SCA, Container and DAST, Secrets | Tests, Semgrep, Trivy + SBOM, imagen + ZAP autenticado, Gitleaks |
| 02 VAPT `vapt/` | Tests | 10/10 PoC en modo vulnerable, 24 tests en `SECURE_MODE=1`, hallazgos bonus |
| 02 VAPT `vapt/` | SCA | Lockfile con hashes bajo los mismos umbrales; SBOM CycloneDX propio (`vapt-sbom.cdx.json`) |
| 03 Terraform `modules/` + `infra/` | IaC | fmt, validate, plan offline, Checkov de código y plan (SSH/RDP abiertos bloquean), pruebas |
| 04 IR `detection-ir/` | IaC | Checkov del Threat Intel Set; `check_sigma.py` con ATT&CK v20.1 fijado por SHA-256 |
| Todo el repositorio | Secrets | Gitleaks del historial completo, incluido el historial importado del E02 |

SAST no se aplica a `vapt/app/`: esa aplicación contiene las 10 vulnerabilidades
a propósito y su evidencia de control son los PoC y los tests de remediación. La
exclusión está registrada en [`SUPPRESSIONS.md`](SUPPRESSIONS.md).

Instalar el hook por clon con `python security/install_hooks.py`. Requiere Python,
Git y Docker disponibles en PATH; escanea los bytes del índice, no archivos sin
staging. CI vuelve a escanear el historial aunque se omita el hook local.
`python security/probe_secrets.py` comprueba AWS, JWT, contraseña BD y caso seguro
con datos efímeros. No se publican sus valores.

## Break-glass operativo

Solo admite exceder el presupuesto de ejecución de 900 segundos. Ningún fallo de
tests, seguridad, evidencia o integridad de políticas es exceptuable. Requiere un
PR abierto, solicitante con escritura, motivo explícito y vencimiento de hasta 24 h.

Preparar la solicitud sin escrituras:

```text
python security/break_glass_request.py --sha SHA --run-id RUN --attempt ATTEMPT --requester USER --reason "Motivo operativo concreto" --expires-at UTC_ISO8601
```

Ambos owners deben incluir el marcador exacto producido en sus revisiones
APPROVED del SHA. El marcador vincula motivo, vencimiento, solicitante, run,
intento y control; cambiar cualquiera invalida las aprobaciones. Autor y
solicitante no pueden aprobar su propia excepción. Después ejecutar manualmente
el workflow de revisión con los mismos valores. Antes del check exitoso se crea
Issue con `security/critical` y se agrega un archivo nuevo al historial de
`security-audit`; si cualquiera falla, la excepción se rechaza.

La vigencia se comprueba al concederla. Un workflow programado cada cinco minutos
revoca checks vencidos. GitHub puede retrasar schedules: la revocación **no tiene
garantía instantánea**. Proteger también `security-audit` frente a reescritura y
eliminación administrativa según la política del repositorio final.

## Tiempo, caches y alcance

Presupuesto: **900 segundos** (`maximum_runtime_seconds` en
`security/review-policy.json`). Lo mide `review_gate.py` (`runtime_seconds`)
como tiempo de pared entre el inicio del primer job y el fin del último job de
CI, sin sumar jobs paralelos. Si una ejecución lo supera, el workflow de
confianza la rechaza. Solo el break-glass descrito arriba admite esa excepción,
nunca un fallo de seguridad. La cola y la revisión privilegiada posterior son
tiempos adicionales y se miden aparte.

| Optimización | Dónde | Efecto |
|---|---|---|
| Jobs independientes en paralelo | `test_build.yaml`: tests, sast, sca, container (+DAST), secrets e iac sin `needs` entre sí; solo `summary` espera | El tiempo total es el del job más lento, no la suma |
| Caché de pip por lock | `actions/setup-python` con `cache: pip` y `cache-dependency-path` | Evita descargar dependencias con hash en cada job |
| Caché de bases Trivy por digest | `actions/cache` en `.security-cache/trivy` (SCA e imagen), clave ligada a `security/tools.json` | Evita descargar la base de vulnerabilidades completa |
| Imágenes fijadas por digest | `security/tools.json`, `zap_runner.py` | Sin resolución de etiquetas; capas reutilizables |
| SAST sobre copia de fuentes | `ci_scan.py sast` copia `config/`, `fleetsec/` y reglas | No recorre `.venv`, cachés ni historial Git |
| Gitleaks incremental en PR | `secrets_scan.py --range base..head` en eventos `pull_request` | Escanea solo los commits del PR; en push a ramas se analiza el historial completo |
| Hook incremental | `.githooks/pre-commit` / `.pre-commit-config.yaml`: Gitleaks solo sobre el índice | Commits locales en segundos |
| Concurrencia con cancelación | `concurrency: cancel-in-progress` por evento y ref | Ejecuciones obsoletas de la misma rama no consumen runners |
| Venvs aislados por entregable | `.vapt-venv` (Tests) y `.sigma-venv` (IaC) con `--require-hashes` | El VAPT y pySigma no contaminan las dependencias de la API ni del escáner |
| Sin filtros `paths` | `on:` sin `paths`/`paths-ignore` | Un check requerido filtrado queda pendiente y bloquea el merge; con jobs paralelos todo el pipeline cabe en el presupuesto |
| Timeouts por job | tests 8, sast 8, sca 10, container+DAST 15, secrets 8, iac 15, summary 2 (minutos); ZAP 720 s | Un job colgado falla rápido en lugar de agotar las 6 h por defecto |

La reducción del alcance es solo temporal: Gitleaks en PR analiza los commits
nuevos, porque la rama base ya se escaneó en su push. Ningún control se omite
según las rutas modificadas.

Los timeouts no prueban que se cumplan 15 minutos. Esa evidencia solo la dan
los runs reales, con el tiempo calculado por el workflow de confianza.

Registrar runs reales con cache fría y caliente después de publicar. La validación
local usa cambios todavía sin commit: el SHA de HEAD identifica su base, no afirma
que los archivos pendientes estén publicados. Repetir CI sobre los SHA definitivos.
No se ha hecho `terraform apply`, push, merge ni pruebas de Issues reales.

Referencias: [protección de ramas](https://docs.github.com/en/rest/branches/branch-protection),
[seguridad de Actions](https://docs.github.com/en/actions/reference/security/secure-use),
[workflow_run](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows),
[políticas Python Checkov](https://www.checkov.io/3.Custom%20Policies/Python%20Custom%20Policies.html).
