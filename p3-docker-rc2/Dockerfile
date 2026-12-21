# P3 Docker RC.2 — multi-stage source-build image (reproducible build path).
#
# Stage `builder`: Debian bookworm-slim + pinned Rust 1.100.1 (rustup) compiles
# the P3 binaries from the copied workspace and its vendored crates
# (`build/workspace/vendor`, offline). Stage `runtime`: slim Debian, non-root
# uid 10001, only binaries/entrypoint/healthcheck/sql. No credentials or
# secrets are baked into image layers.
#
# NOTE (delivery environment): Docker build network here repeatedly stalled
# on Debian apt index downloads, so the official RC run used the
# prebuilt-binary fallback image (`Dockerfile.fast`, same vendored workspace
# and Rust 1.100.1 compiled in WSL). On a network with working apt, build with:
#   docker build -t p3-runtime:local -f Dockerfile .
# See docs/05 and KNOWN_LIMITATIONS for the exact distinction.
FROM debian:bookworm-slim AS builder
ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g; s|security.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::ForceIPv4=true -o Acquire::http::Timeout=25 -o Acquire::Retries=3 update \
 && apt-get -o Acquire::ForceIPv4=true -o Acquire::http::Timeout=25 install -y --no-install-recommends ca-certificates curl build-essential pkg-config \
 && rm -rf /var/lib/apt/lists/*
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh \
 && sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain 1.100.1 --no-modify-path \
 && rustc --version && cargo --version
WORKDIR /src
COPY build/workspace/ ./
RUN cargo build --release --offline \
      -p p3-node -p p3-scheduler -p p3-verify -p p3-bench -p p3-docker-tools

FROM debian:bookworm-slim AS runtime
COPY --from=builder /src/target/release/p3-node /usr/local/bin/p3-node
COPY --from=builder /src/target/release/p3-scheduler /usr/local/bin/p3-scheduler
COPY --from=builder /src/target/release/p3-verify /usr/local/bin/p3-verify
COPY --from=builder /src/target/release/p3-bench /usr/local/bin/p3-bench
COPY --from=builder /src/target/release/p3-docker-tools /usr/local/bin/p3-docker-tools
COPY scripts/p3-entrypoint /usr/local/bin/p3-entrypoint
COPY scripts/p3-healthcheck /usr/local/bin/p3-healthcheck
COPY build/workspace/sql /app/sql
RUN chmod 0755 /usr/local/bin/p3-node /usr/local/bin/p3-scheduler /usr/local/bin/p3-verify \
      /usr/local/bin/p3-bench /usr/local/bin/p3-docker-tools /usr/local/bin/p3-entrypoint /usr/local/bin/p3-healthcheck \
 && mkdir -p /app /evidence /work && chown -R 10001:10001 /app /evidence /work
USER 10001:10001
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/p3-entrypoint"]
CMD ["/usr/local/bin/p3-verify", "--help"]
