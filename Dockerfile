# Flambe: one image, two roles (web and worker), chosen by the compose command.
#
# Same shape as cairn and skerry: a build stage that installs the Python packages,
# and a runtime stage that gets only the installed result, runs as a pinned
# non-root uid, and carries no compiler.
#
# The base tag pins the Alpine line, not just the Python line, so a rebuild can't
# move branches under you. Move it on purpose when its Alpine branch reaches end
# of support (https://alpinelinux.org/releases/); 3.24 is supported to 2028-06-01.
# Override PYTHON_IMAGE to build from an internal mirror.
ARG PYTHON_IMAGE=python:3.12-alpine3.24

# ─── Build stage ──────────────────────────────────────────────────────────────
FROM ${PYTHON_IMAGE} AS build

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /src
COPY requirements.lock ./
RUN pip install --prefix=/install -r requirements.lock

COPY pyproject.toml README.md VERSION ./
COPY src ./src
RUN pip install --prefix=/install --no-deps .


# ─── Runtime base ─────────────────────────────────────────────────────────────
FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# The uid and gid are pinned so they can't shift between base image updates.
RUN addgroup -g 10001 -S flambe \
 && adduser -u 10001 -S -G flambe -h /app -s /sbin/nologin flambe

COPY --from=build /install /usr/local

WORKDIR /app
# scripts/update.sh reads this from the running container to report what is deployed.
COPY VERSION ./


# ─── Tests (docker-compose.test.yml) ──────────────────────────────────────────
FROM runtime AS test
COPY requirements-test.lock ./
RUN pip install -r requirements-test.lock
COPY tests ./tests
USER flambe
CMD ["pytest", "-p", "no:warnings", "-p", "no:cacheprovider"]


# ─── Application (the default target) ─────────────────────────────────────────
FROM runtime AS app
USER flambe

# Documentation only. The real port comes from $PORT (docker-compose.yml), and it
# stays above 1024 because a non-root process can't bind a privileged port.
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,sys,urllib.request as u; sys.exit(0 if u.urlopen('http://127.0.0.1:%s/api/v1/health' % os.environ.get('PORT','8000'), timeout=4).status == 200 else 1)"

# The proxy in front (Stile or Caddy) is the only thing that reaches this port;
# docker-compose.yml publishes nothing on the host. uvicorn reads which peers it
# trusts for X-Forwarded-For and X-Forwarded-Proto from FORWARDED_ALLOW_IPS.
CMD ["sh", "-c", "exec uvicorn flambe.web.app:app --host 0.0.0.0 --port \"${PORT:-8000}\" --proxy-headers --no-server-header"]
