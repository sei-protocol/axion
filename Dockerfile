FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS chef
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
        cargo build --locked --release -p axion-follow --bin axion --features "$FEATURES"; \
    else \
        cargo build --locked --release -p axion-follow --bin axion; \
    fi \
    && cp target/release/axion /usr/bin/ && rm -rf target && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /usr/bin/axion /usr/bin/axion
# Named volumes mounted at /data take this owner, the nonroot user.
COPY --from=build --chown=65532:65532 /data /data
ENTRYPOINT ["/usr/bin/axion"]
