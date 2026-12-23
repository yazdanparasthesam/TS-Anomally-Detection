FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY anomaly ./anomaly
COPY config/settings.yaml ./config/settings.yaml
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 app
USER app
EXPOSE 8000
CMD ["uvicorn", "anomaly.api:app", "--host", "0.0.0.0", "--port", "8000"]
