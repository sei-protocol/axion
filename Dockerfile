FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS build
WORKDIR /src
COPY . .
ARG GIT_SHA
RUN cargo build --locked --release -p seth-follow && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/seth-follow /usr/bin/seth-follow
# Named volumes mounted at /data take this owner, the nonroot user.
COPY --from=build --chown=65532:65532 /data /data
ENTRYPOINT ["/usr/bin/seth-follow"]
