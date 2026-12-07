# One hardened image for every AEGIS service; the command selects the role.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY aegis ./aegis

# Default non-root user; docker-compose overrides it with LOCAL_UID:LOCAL_GID so
# that mounted key files keep their strict host permissions.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin aegis
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/' + __import__('os').environ.get('HEALTH_PATH','healthz'), timeout=2).status < 500 else 1)"
CMD ["python", "-m", "uvicorn", "--factory", "aegis.gateway.app:app_factory", "--host", "0.0.0.0", "--port", "8000"]
