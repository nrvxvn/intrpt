# trixie, not bookworm (as the other Dockerfiles use): the prebuilt `sui` binary needs GLIBC >= 2.39, which
# bookworm's 2.36 does not have -- confirmed by hand, the binary fails to even start on bookworm.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tar curl git && rm -rf /var/lib/apt/lists/*
# Prebuilt CLI release, pinned by tag and sha256 per architecture, never the moving `mainnet`/`testnet` branch tip.
# The archive bundles several binaries (sui-node, sui-faucet, move-analyzer, ...); only `sui` (the CLI, `sui move
# build`/`sui move test`) is kept.
ARG SUI_TAG=mainnet-v1.86.1
RUN set -e; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      arm64) file=sui-${SUI_TAG}-ubuntu-aarch64.tgz; sha=0774521abe77948a1ea94e49c38888e73120f6751aeb97fb8fa3f9f0ab96ab94 ;; \
      amd64) file=sui-${SUI_TAG}-ubuntu-x86_64.tgz; sha=9a632333709e0b61703e0cf63def76082ebec2b14dbc33aedf734107d41139f0 ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/sui.tgz "https://github.com/MystenLabs/sui/releases/download/${SUI_TAG}/${file}"; \
    echo "${sha}  /tmp/sui.tgz" | sha256sum -c -; \
    mkdir -p /tmp/sui-extract; \
    tar -xzf /tmp/sui.tgz -C /tmp/sui-extract ./sui; \
    mv /tmp/sui-extract/sui /usr/local/bin/sui; \
    chmod +x /usr/local/bin/sui; \
    rm -rf /tmp/sui.tgz /tmp/sui-extract
# A directory holding only `sui` and `git`, nothing else: sui.py's run_sui() uses this (not the system PATH, which
# also has bash/perl/curl/etc) as PATH for the untrusted network/offline phases, a structural block against a
# resolver binary (`r.<name> = ...` in a Move.toml) that a bare name lookup could otherwise find and run. git
# itself still works restricted to this PATH: its own protocol helpers (git-remote-https) are found via git's
# compiled-in --exec-path, not a further $PATH lookup -- confirmed by hand.
RUN mkdir -p /opt/intrpt-bin && ln -s /usr/local/bin/sui /opt/intrpt-bin/sui && ln -s "$(command -v git)" /opt/intrpt-bin/git
