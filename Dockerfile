FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends dnsutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY merchant_guard ./merchant_guard
COPY README.md LICENSE ./

ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "-m", "merchant_guard.cli"]
