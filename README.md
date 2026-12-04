# Prueba_IngCiberSec

Aplicacion Django de prueba para practicar pipelines de seguridad, sin despliegue
a produccion.

## Dependencias

- `requirements.in`: Django, la unica dependencia directa de la aplicacion.
- `requirements-dev.in`: agrega Bandit (analisis estatico) y pip-audit
  (vulnerabilidades de dependencias), respetando las versiones de la aplicacion.
- Los archivos `.txt` fijan versiones y hashes, incluyendo dependencias indirectas
  necesarias para Django y las herramientas de seguridad.

Instalar en un entorno virtual:

```powershell
python -m pip install --require-hashes -r requirements-dev.txt
```

Para actualizar los archivos de dependencias, instalar `pip-tools` en un entorno
de mantenimiento y regenerar primero las dependencias de la aplicacion:

```powershell
python -m pip install pip-tools
python -m piptools compile --upgrade --generate-hashes --output-file=requirements.txt requirements.in
python -m piptools compile --upgrade --generate-hashes --allow-unsafe --strip-extras --output-file=requirements-dev.txt requirements-dev.in
```

## Pipeline

GitHub Actions comprueba el proyecto y sus migraciones, ejecuta las pruebas,
analiza el codigo con Bandit y audita las dependencias con pip-audit.
Genera una `DJANGO_SECRET_KEY` temporal para las pruebas; para ejecutar Django
localmente, define esa variable en tu terminal.

No se ejecuta `check --deploy`, porque esta prueba no despliega a produccion.
