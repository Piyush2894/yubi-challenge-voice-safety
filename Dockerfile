FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install curl for container health checks
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip==24.0 \
    && pip install -r requirements.txt

COPY src/ ./src/
COPY dashboard/ ./dashboard/
COPY sample_data/ ./sample_data/
COPY scripts/ ./scripts/
COPY benchmarks/ ./benchmarks/
COPY tests/ ./tests/
COPY pyproject.toml README.md SUBMISSION.md ./

RUN mkdir -p /app/data && chmod 777 /app/data

EXPOSE 8000 8501

CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
