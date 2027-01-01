# AutoYou Connect host in a container.
# Build from the AutoYou-Connect directory:
#   docker build -f platforms/docker/Dockerfile -t autoyou-connect .
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
ARG CARGO_BUILD_JOBS=4
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libdbus-1-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY apps/ apps/
COPY vendor/ vendor/
RUN cargo build --release --locked -p autoyou-connect-cli

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libdbus-1-3 && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data --create-home connect
COPY --from=build /src/target/release/autoyou-connect /usr/local/bin/autoyou-connect
COPY LICENSE NOTICE THIRD-PARTY-NOTICES.md /usr/share/doc/autoyou-connect/
COPY vendor/dimpl/LICENSE-MIT.txt vendor/dimpl/LICENSE-APACHE.txt /usr/share/doc/autoyou-connect/licenses/dimpl/
COPY docs/launch/dependencies.json /usr/share/doc/autoyou-connect/licenses/dependencies.json
COPY licenses/cargo-notices.zip /usr/share/doc/autoyou-connect/licenses/cargo-notices.zip
USER connect
ENV AUTOYOU_CONNECT_HOME=/data
VOLUME ["/data"]
# Fixed UDP port so it can be published; advertise the Docker host address
# with --advertise HOST_IP:7400 when peers connect directly.
EXPOSE 7400/udp
STOPSIGNAL SIGINT
ENTRYPOINT ["autoyou-connect"]
CMD ["host", "--space", "--dashboard", "off", "--no-browser"]

# The test harness is a separate target. Python is not in the runtime image.
# Run with --network none and a writable /tmp to exercise real loopback peers.
FROM runtime AS smoke
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
COPY scripts/smoke_binary.py /opt/autoyou-connect/smoke_binary.py
USER connect
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "/opt/autoyou-connect/smoke_binary.py", "--binary", "/usr/local/bin/autoyou-connect"]
CMD []

# Keep the default build free of test-only packages and harnesses.
FROM runtime AS release
