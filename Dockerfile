FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS chef
RUN cargo install cargo-chef --locked --version 0.1.78
WORKDIR /src

FROM chef AS plan
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# Dependencies build in their own layer, so a cached image build reuses them
# until Cargo.lock or a manifest changes.
FROM chef AS build
ARG FEATURES=""
COPY --from=plan /src/recipe.json recipe.json
RUN if [ -n "$FEATURES" ]; then \
        cargo chef cook --locked --release -p axion-follow --features "$FEATURES" --recipe-path recipe.json; \
    else \
        cargo chef cook --locked --release -p axion-follow --recipe-path recipe.json; \
    fi
COPY . .
ARG GIT_SHA
# Removing target leaves only the binary in the layer each commit caches.
RUN if [ -n "$FEATURES" ]; then \
        cargo build --locked --release -p axion-follow --features "$FEATURES"; \
    else \
        cargo build --locked --release -p axion-follow; \
    fi \
    && cp target/release/axion-follow /usr/bin/ && rm -rf target && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /usr/bin/axion-follow /usr/bin/axion-follow
# Named volumes mounted at /data take this owner, the nonroot user.
COPY --from=build --chown=65532:65532 /data /data
ENTRYPOINT ["/usr/bin/axion-follow"]
