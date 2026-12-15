# syntax=docker/dockerfile:1.7
# Commit image for SDRangel's protocol-library fuzz targets (modemdr/dab/drm, meshcore/meshtastic, sdrbase/util decoders incl. ACARS and BGL, recording headers, radiopaging, httpserver).
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# Qt5 Core/Gui/Network headers+libs (qtbase5-dev; -private-dev for the QZipReader waypoints.cpp uses),
# Qt5 Positioning (waypoints.h), Boost headers (FileRecord CRC32) + pkg-config.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends qtbase5-dev qtbase5-private-dev qtpositioning5-dev libboost-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
USER mayhem

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
