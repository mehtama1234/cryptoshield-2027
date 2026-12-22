# Multi-stage hardened non-root production container for CryptoShield 2027 Control Plane
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CS27_HOST=0.0.0.0 \
    CS27_PORT=8727

RUN groupadd -r cs27 && useradd -r -g cs27 -u 10001 cs27

WORKDIR /app
COPY pyproject.toml README.md AGENTS.md ARCHITECTURE.md ./
COPY cryptoshield ./cryptoshield
COPY academy ./academy
COPY web ./web
COPY docs ./docs
COPY sample_enterprise_repo ./sample_enterprise_repo

RUN chown -R cs27:cs27 /app
USER cs27

EXPOSE 8727

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8727/api/health', timeout=3)"

ENTRYPOINT ["python", "-m", "cryptoshield"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8727"]
