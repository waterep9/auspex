FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AUSPEX_DB=/data/auspex.db \
    AUSPEX_TOKEN_FILE=/data/admin.token \
    AUSPEX_WORKER=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 auspex \
    && mkdir -p /data && chown -R auspex:auspex /data /app

USER auspex
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status==200 else 1)"

CMD ["python", "-m", "uvicorn", "auspex.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
