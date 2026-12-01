FROM ghcr.io/astral-sh/uv:0.13.10 AS uv

FROM rust:1.100.0-bookworm AS worker-build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY worker worker
COPY star-engine star-engine
RUN cargo build --release --locked -p audit-worker

FROM python:3.14.9-slim-bookworm AS api
COPY --from=uv /uv /bin/uv
COPY --from=worker-build /src/target/release/libaudit_worker.so /usr/local/lib/libaudit_worker.so
WORKDIR /app
ENV UV_PROJECT_ENVIRONMENT=/opt/audit-env PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ENV AUDIT_NATIVE_WINDOWS_RANGES=/usr/local/lib/libaudit_worker.so
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core openssh-client openscap-scanner libodbc2 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-python-downloads
COPY auditledger auditledger
COPY checks checks
COPY contracts contracts
COPY migrations migrations
RUN useradd --system --no-create-home --shell /usr/sbin/nologin audit
USER audit
ENTRYPOINT ["/opt/audit-env/bin/python", "-m", "auditledger"]
CMD ["serve"]

FROM debian:bookworm-slim AS worker
RUN useradd --system --no-create-home --shell /usr/sbin/nologin audit
COPY --from=worker-build /src/target/release/audit-worker /usr/local/bin/audit-worker
USER audit
ENTRYPOINT ["audit-worker"]
CMD ["serve"]
