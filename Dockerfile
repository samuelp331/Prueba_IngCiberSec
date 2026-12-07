FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG VCS_REF
LABEL org.opencontainers.image.source="https://github.com/samuelp331/Prueba_IngCiberSec" \
      org.opencontainers.image.revision="${VCS_REF}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.txt \
    && groupadd --gid 10001 fleetsec \
    && useradd --uid 10001 --gid fleetsec --no-create-home fleetsec
COPY config /app/config
COPY config/rds-ca.pem /app/rds-ca.pem
COPY fleetsec /app/fleetsec
COPY manage.py /app/manage.py
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-"]
