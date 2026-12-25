# kilocker-sidecar container image (linux/amd64).
#
# Built by build.sh next to this file, reproducibly: one commit gives one image digest and one kilocker_client
# wheel sha256 on any machine (RELEASE.md: how to check a release). The build context is `git archive` of
# kilocker_client/ and packaging/sidecar/ alone, so no server code can enter the image:
#   packaging/sidecar/build.sh --out <dir>
#
# What makes it reproducible: base pinned by digest; dependencies pinned by hash (requirements.txt, binary
# wheels only, no dependency resolution); the client installed from a wheel built here by a hash-pinned
# setuptools under umask 0022 with SOURCE_DATE_EPOCH (build.sh: time of the last commit that changed
# kilocker_client/ or packaging/sidecar/); no bytecode written; no useradd (USER 10001, no /etc/passwd entry,
# so nothing records the build date); BuildKit pinned in build.sh with rewrite-timestamp, so layer mtimes
# and the config's created time are that same time.
#
# Run beside the gateway; it must only be reachable by the gateway, never published to the internet:
#   docker run --user "$(stat -c %u /secure/app.key)" -e KILOCKER_CLIENT_ID -e KILOCKER_CLIENT_SECRET \
#              -e KILOCKER_APP_KEY_FILE=/k/app.key -v /secure/app.key:/k/app.key:ro kilocker-sidecar:<version>
# (--user: only its owner can read app.key; the image's own user is 10001)
ARG BASE=python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

# The wheel is pure Python: built on the build machine's own platform, the same bytes on any of them.
FROM --platform=$BUILDPLATFORM ${BASE} AS wheel
ARG SOURCE_DATE_EPOCH
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore
COPY packaging/sidecar/build-requirements.txt /b/build-requirements.txt
RUN pip install --no-compile --no-deps --only-binary=:all: --require-hashes -r /b/build-requirements.txt
COPY kilocker_client/ /b/src/
# File modes go into the wheel and setuptools creates its build copies under the umask: fix both.
RUN umask 0022 \
 && find /b/src -type d -exec chmod 0755 {} + \
 && find /b/src -type f -exec chmod 0644 {} + \
 && pip wheel --no-deps --no-build-isolation --no-index -w /dist /b/src

FROM scratch AS dist
COPY --from=wheel /dist/ /

FROM ${BASE}
ENV PYTHONDONTWRITEBYTECODE=1
RUN --mount=type=bind,source=packaging/sidecar/requirements.txt,target=/tmp/requirements.txt \
    --mount=type=bind,from=wheel,source=/dist,target=/tmp/dist \
    umask 0022 && export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore \
 && pip install --no-compile --no-deps --only-binary=:all: --require-hashes -r /tmp/requirements.txt \
 && pip install --no-compile --no-deps --no-index /tmp/dist/kilocker_client-*.whl

USER 10001
ENV KILOCKER_LISTEN=0.0.0.0:8787 \
    KILOCKER_ENDPOINT=delegate.kilocker.com:443 \
    PYTHONUNBUFFERED=1
EXPOSE 8787

# 200 when KiLocker is reachable right now, 503 (unhealthy) otherwise.
HEALTHCHECK --interval=30s --timeout=15s --start-period=30s --start-interval=2s --retries=3 \
  CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['KILOCKER_LISTEN'].rpartition(':')[2] + '/healthz', timeout=12)"]

ENTRYPOINT ["kilocker-sidecar"]
