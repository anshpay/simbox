# syntax=docker/dockerfile:1.7
# Clean-room MIT-licensed container image for simbox.
# Contains ZERO proprietary Apple binaries, SDKs, Xcode files, or Simulator runtimes.
# Users supply their own lawfully obtained Apple tools at runtime on the /data volume.

# Use the target platform throughout. Ubuntu supplies native tini, FUSE and
# Mesa (including lavapipe) for both linux/amd64 and linux/arm64.
FROM ubuntu:24.04 AS base

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

ARG TARGETARCH
RUN test "${TARGETARCH:-$(dpkg --print-architecture)}" = "$(dpkg --print-architecture)" \
    && apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        iproute2 \
        libfuse2t64 \
        libvulkan1 \
        mesa-vulkan-drivers \
        openssh-client \
        python3 \
        python3-pip \
        tini \
        util-linux \
        vulkan-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml LICENSE NOTICE.md TRADEMARK.md README.md ./
COPY src ./src

RUN python3 -m pip install --no-deps . \
    && mkdir -p /data/simbox /data/xdg /data/config /data/x86sim /data/simbox/imports

ENV SIMBOX_HOME=/data/simbox \
    XDG_DATA_HOME=/data/xdg \
    XDG_CONFIG_HOME=/data/config \
    X86SIM_DATA=/data/x86sim \
    X86SIM_DEVICEMODELS=/data/x86sim/devicemodels \
    APPIMAGE_EXTRACT_AND_RUN=1 \
    SIMBOX_AUTO_BOOTSTRAP=0 \
    SIMBOX_AUTO_INSTALL_ENGINE=1 \
    PORT=8080

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python3 -c "import os, urllib.request; p = os.environ.get('PORT') or os.environ.get('SIMBOX_PORT') or '8080'; urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=3).read()"

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["simbox", "serve", "start"]

# Default CPU / lavapipe software-Vulkan target (works headless without /dev/dri or /dev/fuse).
FROM base AS cpu
LABEL org.opencontainers.image.title="simbox" \
      org.opencontainers.image.description="Clean-room Linux orchestrator & onboarding gateway for Apple Simulators and Swift/xtool dev loops" \
      org.opencontainers.image.source="https://github.com/anshpay/simbox" \
      org.opencontainers.image.licenses="MIT"

# Hardware NVIDIA Vulkan GPU target (RunPod, Fly.io GPUs, Vast.ai, NVIDIA Container Toolkit).
FROM cpu AS gpu
ENV NVIDIA_VISIBLE_DEVICES=all \
    NVIDIA_DRIVER_CAPABILITIES=compute,utility,graphics \
    __GL_SHADER_DISK_CACHE=1 \
    __GL_SHADER_DISK_CACHE_SIZE=4294967296 \
    __GL_SHADER_DISK_CACHE_PATH=/data/x86sim/nv-shader-cache \
    SIMBOX_GPU=auto
LABEL org.opencontainers.image.title="simbox-gpu" \
      org.opencontainers.image.description="Clean-room simbox image configured for NVIDIA hardware Vulkan Metal acceleration"

# Source-based PaaS builds use the CPU image by default.
FROM cpu AS runtime
