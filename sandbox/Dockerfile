FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

# Install base OS tools for execution
RUN apt-get update && apt-get install -y \
    coreutils \
    git \
    ripgrep \
    tree \
    jq \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install static analysis tools
RUN pip install --no-cache-dir \
    semgrep==1.188.0 \
    bandit==1.9.4 \
    detect-secrets==1.5.0

WORKDIR /workspace
CMD ["tail", "-f", "/dev/null"]
