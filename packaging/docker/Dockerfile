# syntax=docker/dockerfile:1
# DotEngram (.dotengram) Multi-Stage Minimal Container Image (`docker pull dotengram/dotengram`)
# Build from repository root:
#   docker build -f packaging/docker/Dockerfile -t dotengram/dotengram:1.0.0 .
# Run against a mounted repo:
#   docker run --rm -v "$PWD:/workspace" dotengram/dotengram:1.0.0 setup --dir /workspace

FROM rust:1.88-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE NOTICE ./
COPY src/ ./src/
COPY integrations/ ./integrations/
COPY tests/ ./tests/

ENV RUSTFLAGS="-C target-feature=+crt-static"

RUN cargo build --release && \
    mkdir -p /out && \
    cp target/release/dotengram /out/dotengram && \
    /out/dotengram --version && \
    /out/dotengram security-selftest && \
    /out/dotengram ed25519-selftest && \
    /out/dotengram audit-selftest

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="DotEngram (dotengram)" \
      org.opencontainers.image.description="Swappable single-file Rust memory cartridges for AI agents (zero Python, zero daemon)" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.url="https://dotengram.com" \
      org.opencontainers.image.source="https://github.com/DotEngram/dotengram" \
      org.opencontainers.image.vendor="DotEngram <dev@dotengram.com>" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/dotengram /usr/local/bin/dotengram
COPY --from=builder /src/LICENSE /src/NOTICE /usr/share/licenses/dotengram/

USER nonroot:nonroot
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/dotengram"]
CMD ["--help"]
