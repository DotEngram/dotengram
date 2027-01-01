# syntax=docker/dockerfile:1
# DotEngram (.engram) Multi-Stage Minimal Container Image (`docker pull dotengram/engram`)
# Build from repository root:
#   docker build -f packaging/docker/Dockerfile -t dotengram/engram:2.5.0 .
# Run against a mounted repo:
#   docker run --rm -v "$PWD:/workspace" dotengram/engram:2.5.0 setup --dir /workspace

FROM rust:1.85-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
COPY tests/ ./tests/

RUN cargo build --release && \
    mkdir -p /out && \
    cp target/release/engram /out/engram && \
    /out/engram --version && \
    /out/engram security-selftest && \
    /out/engram ed25519-selftest && \
    /out/engram audit-selftest

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="DotEngram (engram)" \
      org.opencontainers.image.description="Swappable single-file Rust memory cartridges for AI agents (zero Python, zero daemon)" \
      org.opencontainers.image.version="2.5.0" \
      org.opencontainers.image.url="https://dotengram.com" \
      org.opencontainers.image.source="https://github.com/DotEngram/engram" \
      org.opencontainers.image.vendor="DotEngram <dev@dotengram.com>" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/engram /usr/local/bin/engram

USER nonroot:nonroot
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/engram"]
CMD ["--help"]
