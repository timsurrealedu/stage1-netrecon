FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap dnsutils \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash recon
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
COPY lab ./lab

RUN pip install --no-cache-dir . \
    && mkdir -p /app/artifacts \
    && chown -R recon:recon /app

USER recon
ENV NETRECON_BASE_DIR=/app
ENV NETRECON_ARTIFACTS_DIR=/app/artifacts

ENTRYPOINT ["netrecon-mcp"]
