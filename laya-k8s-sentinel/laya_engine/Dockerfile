FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    LAYA_HOST=127.0.0.1 \
    LAYA_PORT=8090 \
    LAYA_BACKEND=onnx \
    LAYA_MODEL_PATH=/models/laya-int8.onnx \
    LAYA_TOKENIZER_PATH=/models/tokenizer \
    LAYA_CPU_THREADS=2

WORKDIR /app

RUN groupadd -r sentinel --gid 10001 && useradd -r -g sentinel --uid 10001 sentinel

COPY laya_engine/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY laya_engine /app/laya_engine

# Bake pre-exported INT8 ONNX weights into the image when building production images:
#   python3 -m laya_engine.export_onnx --output-dir ./models
# COPY models/ /models/
RUN mkdir -p /models && chown -R sentinel:sentinel /app /models

USER 10001:10001
EXPOSE 8090

ENTRYPOINT ["python3", "-m", "laya_engine.server"]
