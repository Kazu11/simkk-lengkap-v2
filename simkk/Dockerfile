FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements.txt backend/requirements-model.txt ./
RUN pip install --no-cache-dir -r requirements.txt
# Model CodeBERT (opsional, besar). Bangun dengan: docker build --build-arg WITH_MODEL=1 .
ARG WITH_MODEL=0
RUN if [ "$WITH_MODEL" = "1" ]; then pip install --no-cache-dir -r requirements-model.txt; fi
COPY backend/ ./
RUN useradd -m simkk && chown -R simkk /app
USER simkk
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
