FROM python:3.12.7-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN useradd --create-home --shell /bin/bash auditor && \
    mkdir -p /home/auditor/.mcp-auditor && \
    chown -R auditor:auditor /home/auditor /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

USER auditor

ENTRYPOINT ["mcp-auditor"]
