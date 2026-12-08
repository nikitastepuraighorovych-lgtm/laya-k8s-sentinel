FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    SENTINEL_LISTEN_HOST=0.0.0.0 \
    SENTINEL_LISTEN_PORT=8080

WORKDIR /app

RUN groupadd -r sentinel --gid 10001 && useradd -r -g sentinel --uid 10001 sentinel

COPY sentinel /app/sentinel
COPY laya_engine /app/laya_engine

RUN chown -R sentinel:sentinel /app

USER 10001:10001
EXPOSE 8080

ENTRYPOINT ["python3", "-m", "sentinel.main"]
