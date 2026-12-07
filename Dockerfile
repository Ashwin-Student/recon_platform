FROM golang:bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
ENV GOTOOLCHAIN=auto
ENV CGO_ENABLED=0
ENV GOBIN=/opt/pd-bin

RUN mkdir -p /opt/pd-bin && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

FROM python:3.12-slim
WORKDIR /app

COPY --from=builder /opt/pd-bin /opt/pd-bin
ENV PATH="/opt/pd-bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev gcc ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
