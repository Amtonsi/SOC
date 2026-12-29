FROM python:3.12.16-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.lock .
RUN --mount=type=bind,source=build/wheels,target=/wheels,readonly \
    if ls /wheels/*.whl >/dev/null 2>&1; then export PIP_NO_INDEX=1 PIP_FIND_LINKS=/wheels; fi && \
    python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.lock && python -m pip check
COPY soc/ soc/
COPY agents/windows/ agents/windows/
COPY agents/linux/ agents/linux/
COPY tools/__init__.py tools/windows.py tools/
COPY manifests/windows-agents.json manifests/linux-agents.json manifests/
COPY VERSION .
USER 11000:11000
CMD ["python", "-m", "uvicorn","soc.api:app","--host","0.0.0.0","--port","8080","--no-access-log","--no-proxy-headers","--no-server-header"]
