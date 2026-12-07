# Automated Recon & Vulnerability Triage Platform

A modular, container-native reconnaissance, attack-surface diffing, and guardrailed vulnerability verification platform built with **Python 3.12**, **FastAPI**, **PostgreSQL**, and **ProjectDiscovery** CLI tools (`subfinder`, `dnsx`, `httpx`, `nuclei`).

## Architecture & Security Guardrails

1. **Deny-First Scope Enforcement (`app/core/scope.py`):** Evaluates every discovered hostname and CIDR target against program allowlists and blocklists before DNS resolution, HTTP probing, or template verification.
2. **Async Recon Pipeline (`app/scanners/runner.py`):** Executes `subfinder` -> `dnsx` -> `httpx` via `asyncio.create_subprocess_exec` (zero `shell=True` usage) with strict timeouts and rate limits.
3. **Attack Surface Diff Engine (`app/core/diff.py`):** Tracks newly discovered subdomains, endpoints, HTTP status shifts, technology additions, and SHA-256 response body changes across scans.
4. **Declarative YAML Hypothesis Rules (`rules/hypotheses.yaml`):** Maps endpoint paths, query parameters, and status codes to ranked review hypotheses (IDOR, SSRF/Redirect, exposed Swagger/Actuator surfaces).
5. **Controlled Nuclei Verification (`app/scanners/verifier.py`):** Restricts active checks to verified hypotheses, maps rules to non-intrusive template tags, excludes `dos,fuzz,intrusive,bruteforce` tags, and records reproduction evidence.
6. **Structured Reporting (`app/core/reporter.py`):** Exports JSON and Markdown assessment reports via `/api/v1/programs/{id}/report`.
7. **DevSecOps CI Pipeline (`.github/workflows/devsecops.yml`):** Runs `pytest` unit tests, SHA-pinned **Semgrep** SAST, and **Trivy** container vulnerability scanning on every push to `main`.

## Quickstart

    git clone https://github.com/Ashwin-Student/recon_platform.git
    cd recon_platform
    cp .env.example .env
    docker compose up -d

- **Interactive API Docs:** `http://localhost:8000/docs`
- **Run Test Suite:** `docker compose exec api pytest -v`
- **Export Markdown Report:** `curl "http://localhost:8000/api/v1/programs/1/report?format=markdown"`
