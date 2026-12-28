# Optional, independently hosted relay. No Connect profiles or model files.
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
ARG CARGO_BUILD_JOBS=3
RUN cargo install --locked --version '=1.3.0' --features server --root /opt/iroh iroh-relay && \
    cp "$CARGO_HOME"/registry/src/*/iroh-relay-1.3.0/LICENSE-BSD3 /opt/iroh/LICENSE-BSD3
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
COPY --from=build /opt/iroh/bin/iroh-relay /usr/local/bin/
COPY --from=build /opt/iroh/LICENSE-BSD3 /usr/share/doc/iroh-relay/
COPY start.sh /usr/local/bin/start-relay
RUN sed -i 's/\r$//' /usr/local/bin/start-relay && chmod 0555 /usr/local/bin/start-relay
USER 65532:65532
EXPOSE 8443/tcp
ENTRYPOINT ["/usr/local/bin/start-relay"]
