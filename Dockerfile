FROM rust:1.100.0-bookworm AS rust-build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY server server
COPY worker worker
COPY star-engine star-engine
COPY migrations migrations
COPY checks checks
COPY contracts contracts
COPY auditledger auditledger
COPY windows-agent/target/release/auditledger-agent.exe windows-agent/target/release/auditledger-agent.exe
COPY linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent
RUN cargo build --release --locked -p auditledger-server -p audit-worker
RUN /src/target/release/auditledger-server native-payload-smoke

FROM debian:bookworm-slim AS api
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl fonts-dejavu-core libodbc2 libssl3 openssh-client openscap-scanner socat \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --no-create-home --shell /usr/sbin/nologin audit
COPY --from=rust-build /src/target/release/auditledger-server /usr/local/bin/auditledger-server
COPY scripts/compose/api-entrypoint.sh /usr/local/bin/audit-api-entrypoint
RUN chmod 0755 /usr/local/bin/audit-api-entrypoint
USER audit
ENTRYPOINT ["auditledger-server"]
CMD ["serve"]

FROM debian:bookworm-slim AS worker
RUN useradd --system --no-create-home --shell /usr/sbin/nologin audit
COPY --from=rust-build /src/target/release/audit-worker /usr/local/bin/audit-worker
USER audit
ENTRYPOINT ["audit-worker"]
CMD ["serve"]
