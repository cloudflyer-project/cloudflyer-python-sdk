FROM python:3.10-slim-bookworm

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY cfsolver cfsolver

RUN pip install --no-cache-dir ".[proxy]"

EXPOSE 8080

CMD ["python", "-m", "cfsolver", "proxy", "-H", "0.0.0.0", "-P", "8080"]
