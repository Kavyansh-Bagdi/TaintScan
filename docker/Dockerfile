
FROM eclipse-temurin:17-jdk-jammy

LABEL description="Android static and taint analysis pipeline"

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    maven \
    wget \
    unzip \
    git \
    curl \
    bash \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies
COPY docker/requirements.txt /tmp/requirements.txt

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir \
       -r /tmp/requirements.txt

ENV PATH="/opt/venv/bin:${PATH}"

# Workspace
WORKDIR /workspace

# Directories populated by volume mounts
RUN mkdir -p \
    /workspace/tools \
    /workspace/data \
    /workspace/results \
    /workspace/logs \
    /workspace/scripts

# Copy orchestration scripts from project root
COPY scripts/ /workspace/scripts/

COPY docker/entrypoint.sh /workspace/entrypoint.sh

RUN chmod +x /workspace/entrypoint.sh \
    && chmod +x /workspace/scripts/*.sh 2>/dev/null || true

ENV ANDROID_JARS=/workspace/tools/android-platforms

ENTRYPOINT ["/workspace/entrypoint.sh"]
