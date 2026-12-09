# One hardened image for every AEGIS service (gateways, origin, edges, monitor, demo app);
# the compose `command` selects the role. The web console is pre-built into aegis/web
# (rebuild with `make web`), so no Node.js is needed in the image.
# BASE_IMAGE lets the installer fall back to a registry mirror if Docker Hub rate-limits (HTTP 429)
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY aegis ./aegis
COPY scripts ./scripts

# Default non-root user; docker-compose overrides it with LOCAL_UID:LOCAL_GID so
# that mounted key files keep their strict host permissions.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin aegis
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys,os; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/' + os.environ.get('HEALTH_PATH','healthz'), timeout=2).status < 500 else 1)"
CMD ["python", "-m", "uvicorn", "--factory", "aegis.platform.app:app_factory", "--host", "0.0.0.0", "--port", "8000"]
