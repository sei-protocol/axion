FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS chef
RUN cargo install cargo-chef --locked --version 0.1.78
WORKDIR /src

FROM chef AS plan
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# Dependencies build in their own layer, so a cached image build reuses them
# until Cargo.lock or a manifest changes.
FROM chef AS build
COPY --from=plan /src/recipe.json recipe.json
RUN cargo chef cook --locked --release -p seth-follow --recipe-path recipe.json
COPY . .
ARG GIT_SHA
# Removing target leaves only the binary in the layer each commit caches.
RUN cargo build --locked --release -p seth-follow \
    && cp target/release/seth-follow /usr/bin/ && rm -rf target && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /usr/bin/seth-follow /usr/bin/seth-follow
# Named volumes mounted at /data take this owner, the nonroot user.
COPY --from=build --chown=65532:65532 /data /data
ENTRYPOINT ["/usr/bin/seth-follow"]
