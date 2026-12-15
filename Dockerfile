FROM rust:1.98-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY web/ web/
RUN cargo build --locked --release

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
WORKDIR /app
RUN mkdir /data && chown 1000:1000 /data && chmod 700 /data
COPY --from=build /build/target/release/nostreka-connect /usr/local/bin/
COPY LICENSE TRADEMARK.md ./
ENV CONNECT_BIND=0.0.0.0 CONNECT_DATA_DIR=/data
USER 1000:1000
EXPOSE 8765
CMD ["nostreka-connect"]
