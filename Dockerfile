# syntax=docker/dockerfile:1
FROM python:3.12.4-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    VSS_HOST=0.0.0.0 \
    VSS_PORT=8000 \
    VSS_DATABASE_PATH=/data/vss.db

WORKDIR /app
COPY pyproject.toml README.md ./
COPY python ./python
RUN pip install --upgrade pip && pip install ".[api]"

RUN useradd --create-home --uid 10001 vss && mkdir -p /data && chown -R vss:vss /data
USER vss
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["python", "-m", "vss_cli", "serve"]