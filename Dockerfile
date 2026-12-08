FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY configs ./configs
RUN uv sync --frozen --no-dev --extra postgres --extra serve
ENV PATH="/app/.venv/bin:$PATH" PYDANTIC_AI_NO_BANNER=1
USER nobody
EXPOSE 8000
CMD ["uvicorn", "pca.service.app:app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8000"]
