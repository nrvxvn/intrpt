FROM rust:1.97-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev libudev-dev ca-certificates bzip2 curl && rm -rf /var/lib/apt/lists/*
RUN cargo install cargo-build-sbf --version 4.6.0 --locked
ENV SOLANA_PLATFORM_TOOLS_DIR=/opt/platform-tools
# Installs platform-tools and, while the image is still writable, links the `+solana` rustup toolchain:
# cargo-build-sbf cannot create that link at container runtime, where the root filesystem is read-only.
RUN mkdir /tmp/x && cd /tmp/x && cargo init -q --lib && cargo build-sbf --install-only
RUN cd /tmp/x && cargo build-sbf --skip-tools-install && rustup toolchain list | grep -q sbpf-solana
