FROM ghcr.io/astral-sh/uv:0.6.14 AS uv-bin
FROM python:3.12.9-slim-bookworm

ARG HUB_UID=1000
ARG HUB_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:${PATH}" \
    HUB_HOST=0.0.0.0 \
    HUB_PORT=8787 \
    HUB_DB_PATH=/app/data/hub.db

WORKDIR /app

COPY --from=uv-bin /uv /usr/local/bin/uv

RUN groupadd --system --gid "${HUB_GID}" hub \
    && useradd --system --uid "${HUB_UID}" --gid "${HUB_GID}" --create-home hub

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY docs ./docs
COPY scripts ./scripts

RUN uv sync --frozen --no-dev --no-editable \
    && mkdir -p /app/data /app/docs/specs \
    && chown -R "${HUB_UID}:${HUB_GID}" /app

USER ${HUB_UID}:${HUB_GID}

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import json, os, urllib.request; p = os.environ.get('HUB_PORT', '8787'); d = json.loads(urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=2).read()); assert d.get('status') == 'ok'"

CMD ["sh", "-c", "exec uvicorn hub.main:create_app --factory --host \"${HUB_HOST:-0.0.0.0}\" --port \"${HUB_PORT:-8787}\""]
