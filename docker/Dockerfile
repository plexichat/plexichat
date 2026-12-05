FROM python:3.14.8-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# ``libbrotli1`` is named explicitly rather than left to curl's dependency:
# CVE-2026-111497 is an out-of-bounds write in the Brotli decoder, fixed for
# trixie in the security update ``1.1.0-2+deb13u1``. Debian's main archive still
# carries ``1.1.0-2+b7``, and apt only upgrades a package that is asked for by
# name (or pulled in by a newer dependency), so an image built from a base that
# already has the old library would keep it. Naming it installs the security
# candidate; ``docker run --rm <image> dpkg -l libbrotli1`` should show
# ``+deb13u1``.
# `apt-get upgrade` is not optional hygiene here: the pinned base image still
# ships stale copies of packages that receive security fixes via
# trixie-security (observed on python:3.14.8-slim-trixie: apt/ca-certificates,
# liblzma5, zlib1g). A plain `apt-get install` does not touch those already on
# the image, so they would stay vulnerable in every build until the base tag
# moves. `upgrade` only refreshes already-installed packages (no new packages,
# no removals), so it cannot change the dependency set we assemble above.
# DEBIAN_FRONTEND keeps tzdata's reconfiguration non-interactive.
RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        ffmpeg \
        libpq-dev \
        libopus-dev \
        libsrtp2-dev \
        libvpx-dev \
        libbrotli1 \
        curl \
    && apt-get upgrade -y \
    && apt-mark manual libpq5 libopus0 libsrtp2-1 libvpx9 \
    && rm -rf /var/lib/apt/lists/*

# Mark the runtime shared libraries as manually installed BEFORE the build-dep
# purge below. `apt-get purge --auto-remove` would otherwise treat libpq5,
# libopus0, libsrtp2-1 and libvpx9 as orphaned dependencies of the *-dev
# packages and remove them, breaking every compiled extension (psycopg, av,
# aiortc) at runtime. The compiler toolchain, VCS client and C headers are NOT
# needed once the wheels are built and are dropped at the end of this layer.
COPY requirements/base.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt \
    && export DEBIAN_FRONTEND=noninteractive \
    && apt-get purge -y --auto-remove \
        build-essential git libpq-dev libopus-dev libsrtp2-dev libvpx-dev \
    && rm -rf /var/lib/apt/lists/*

# Run the internet-facing FastAPI process as a dedicated non-root user.
#
# Volume ownership notes:
#   - The compose stack mounts the named volume plexichat_home at
#     $HOME/.plexichat (/home/plexichat/.plexichat). Creating that directory
#     owned by UID/GID 10001 in the image means the first-time named-volume
#     population inherits correct ownership, so the app can write
#     data/media/logs/temp there.
#   - It must NOT live under /root: /root is mode 0700 owned by root, so this
#     unprivileged user cannot traverse it, and the server dies on startup with
#     PermissionError while creating /root/.plexichat/logs.
#   - One-shot init steps intentionally stay root: cert-init is a separate
#     container, and deploy tooling invokes config generation with
#     `docker run --user 0` (it writes to host bind mounts).
#
# The user is created *before* the source copy on purpose: `COPY --chown`
# below carries ownership in the layer it already writes. A trailing
# `chown -R /app` instead rewrote the metadata of every file after the copy,
# which stored a second full copy of the tree in its own ~400 MB layer.
RUN useradd --uid 10001 --user-group --create-home --shell /usr/sbin/nologin plexichat \
    && mkdir -p /home/plexichat/.plexichat \
    && chown -R plexichat:plexichat /home/plexichat

COPY --chown=10001:10001 . /app

USER plexichat

EXPOSE 8000
EXPOSE 30000-30100/udp

# Match the generous backend healthcheck budget in docker-compose.yml. N
# workers warming together contend for DB/Valkey; the old 15s/5s/10s/3 probe
# marked healthy replicas unhealthy on one slow response. This image-level
# probe is the fallback for deployments that don't override it in compose, so
# it must carry the same scaled-out budget as the canonical compose file.
HEALTHCHECK --interval=20s --timeout=10s --start-period=20s --retries=5 \
    CMD curl -sf http://localhost:8000/api/v1/ready

CMD ["python", "main.py"]
