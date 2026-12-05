# WebGuild cloud: one image for the dashboard (default) and the worker.
#   docker build -t webguild .
#   docker run ... webguild                      # dashboard on port 8000
#   docker run ... webguild webguild-cloud worker
# The full setup (PostgreSQL, HTTPS, backups) is deploy/docker-compose.yml.

FROM python:3.13-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir build==1.2.2
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m build --wheel --outdir /wheels

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
COPY --from=build /wheels /wheels
RUN pip install "$(ls /wheels/webguild-*.whl)[cloud]" && rm -rf /wheels \
    && useradd --system --uid 10001 --home-dir /data --create-home webguild
USER webguild
WORKDIR /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)" || exit 1
CMD ["webguild-cloud", "web", "--host", "0.0.0.0", "--port", "8000"]
