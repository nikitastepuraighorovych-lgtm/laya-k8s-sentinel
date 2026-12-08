FROM python:3.11-slim

ARG BUILD_BACKEND=laya
ARG LAYA_MODEL_ID=convaiinnovations/laya
ARG PRELOAD_MODEL=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    LAYA_HOST=127.0.0.1 \
    LAYA_PORT=8090 \
    LAYA_BACKEND=${BUILD_BACKEND} \
    LAYA_MODEL_ID=${LAYA_MODEL_ID} \
    LAYA_MODEL_PATH=/models/laya-int8.onnx \
    LAYA_TOKENIZER_PATH=/models/tokenizer \
    LAYA_CPU_THREADS=2 \
    HF_HOME=/models/hf-cache \
    TORCH_HOME=/tmp/torch \
    TMPDIR=/tmp

WORKDIR /app

RUN groupadd -r sentinel --gid 10001 && useradd -r -g sentinel --uid 10001 sentinel \
    && mkdir -p /models/hf-cache

COPY laya_engine/requirements.txt /app/requirements.txt
COPY laya_engine/requirements-laya.txt /app/requirements-laya.txt

RUN if [ "${BUILD_BACKEND}" = "laya" ]; then \
      pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu torch \
      && pip install --no-cache-dir -r /app/requirements-laya.txt; \
    else \
      pip install --no-cache-dir -r /app/requirements.txt; \
    fi

RUN if [ "${BUILD_BACKEND}" = "laya" ] && [ "${PRELOAD_MODEL}" = "true" ]; then \
      python3 -c "import laya; (laya.Agent('${LAYA_MODEL_ID}') if hasattr(laya, 'Agent') else laya.Router())"; \
    fi \
    && chown -R sentinel:sentinel /models

COPY --chown=sentinel:sentinel laya_engine /app/laya_engine

USER 10001:10001
EXPOSE 8090

ENTRYPOINT ["python3", "-m", "laya_engine.server"]
