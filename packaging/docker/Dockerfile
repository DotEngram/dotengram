# syntax=docker/dockerfile:1
# DotEngram (.engram) Multi-Stage Minimal Container Image (`docker pull dotengram/engram`)
# Build from repository root:
#   docker build -f packaging/docker/Dockerfile -t dotengram/engram:2.4.0 .
# Run against a mounted repo:
#   docker run --rm -v "$PWD:/workspace" dotengram/engram:2.4.0 setup --dir /workspace

FROM alpine:3.21 AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY src/ ./src/
COPY include/ ./include/

RUN mkdir -p /out && \
    gcc -std=c11 -O3 -static -DNO_AVX2 \
        -Wpedantic -pedantic-errors -Wall -Wextra -Werror -Wvla \
        src/engram.c -lm -pthread -o /out/engram && \
    strip /out/engram && \
    /out/engram --version && \
    /out/engram security-selftest && \
    /out/engram ed25519-selftest && \
    /out/engram audit-selftest

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="DotEngram (engram)" \
      org.opencontainers.image.description="Swappable single-file C11 memory cartridges for AI agents (zero Python, zero daemon)" \
      org.opencontainers.image.version="2.4.0" \
      org.opencontainers.image.url="https://dotengram.com" \
      org.opencontainers.image.source="https://github.com/DotEngram/engram" \
      org.opencontainers.image.vendor="DotEngram <dev@dotengram.com>" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/engram /usr/local/bin/engram

USER nonroot:nonroot
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/engram"]
CMD ["--help"]
