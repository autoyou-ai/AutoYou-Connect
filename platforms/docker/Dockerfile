# AutoYou Connect host in a container.
# Build from the AutoYou-Connect directory:
#   docker build -f platforms/docker/Dockerfile -t autoyou-connect .
FROM rust:1.91-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libdbus-1-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p autoyou-connect-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libdbus-1-3 && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data --create-home connect
COPY --from=build /src/target/release/autoyou-connect /usr/local/bin/autoyou-connect
COPY LICENSE NOTICE THIRD-PARTY-NOTICES.md /usr/share/doc/autoyou-connect/
COPY vendor/dimpl/LICENSE-MIT.txt vendor/dimpl/LICENSE-APACHE.txt /usr/share/doc/autoyou-connect/licenses/dimpl/
COPY docs/launch/dependencies.json /usr/share/doc/autoyou-connect/licenses/dependencies.json
USER connect
ENV AUTOYOU_CONNECT_HOME=/data
VOLUME ["/data"]
# Fixed UDP port so it can be published; advertise the Docker host address
# with --advertise HOST_IP:7400 when peers connect directly.
EXPOSE 7400/udp
ENTRYPOINT ["autoyou-connect"]
CMD ["host", "--space", "--security", "link", "--dashboard", "off", "--no-browser"]
