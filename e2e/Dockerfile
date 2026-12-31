# The webhook of the end-to-end test, built from the root of the repository.
FROM rust:1.101-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --example challtestsrv

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/examples/challtestsrv /webhook
ENTRYPOINT ["/webhook"]
