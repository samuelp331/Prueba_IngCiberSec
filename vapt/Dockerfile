FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# FleetSec VAPT demo (Entregable 02). INTENTIONALLY VULNERABLE when SECURE_MODE=0:
# publish it only on 127.0.0.1 and never deploy it.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 SECURE_MODE=0
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.txt \
    && groupadd --gid 10002 vapt \
    && useradd --uid 10002 --gid vapt --no-create-home vapt
COPY --chown=10002:10002 app /app/app
COPY --chown=10002:10002 files /app/files
COPY --chown=10002:10002 poc /app/poc
COPY --chown=10002:10002 tests /app/tests
COPY --chown=10002:10002 run.py secret_internal.txt /app/
# evidence/ holds app.log (V08). Created here so a named volume mounted on it inherits
# the non-root owner instead of root.
RUN mkdir /app/evidence && chown 10002:10002 /app /app/evidence
USER 10002:10002
EXPOSE 5000
# run.py binds 127.0.0.1; inside the container the port must listen on all interfaces.
CMD ["python", "-c", "from app import create_app; create_app().run(host='0.0.0.0', port=5000)"]
