# Multi-stage production Dockerfile for archsim v1.0.0
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --upgrade pip && pip install .


FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ARCHSIM_LLM_DISABLED=1

RUN groupadd --gid 10001 archsim && \
    useradd --uid 10001 --gid 10001 --create-home --home-dir /home/archsim archsim

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY examples ./examples

RUN chown -R archsim:archsim /app
USER archsim

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:8000/health', timeout=3)"]

CMD ["archsim", "serve", "--host", "0.0.0.0", "--port", "8000"]
