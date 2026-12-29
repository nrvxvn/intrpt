FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 unzip curl git && rm -rf /var/lib/apt/lists/*
# Prebuilt CLI (the alternative, `cargo install --git aptos-core aptos`, builds the whole aptos-core workspace):
# pinned by version and sha256 per architecture, never by the moving `latest` tag.
ARG APTOS_VERSION=9.7.0
RUN set -e; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      arm64) file=aptos-cli-${APTOS_VERSION}-Linux-aarch64.zip; sha=83fe896fa22642432d82424bd14c1ae198a975bdbe36277e64dd4cc367850c5c ;; \
      amd64) file=aptos-cli-${APTOS_VERSION}-Linux-x86_64.zip; sha=dc75cbd6f60c98201e1f17d1ea0e431c8fb9d89e43b1b595debe0f20f6a5a787 ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/aptos.zip "https://github.com/aptos-labs/aptos-core/releases/download/aptos-cli-v${APTOS_VERSION}/${file}"; \
    echo "${sha}  /tmp/aptos.zip" | sha256sum -c -; \
    unzip -q /tmp/aptos.zip -d /usr/local/bin; \
    chmod +x /usr/local/bin/aptos; \
    rm /tmp/aptos.zip
