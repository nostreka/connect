FROM rust:1.98-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS deps
WORKDIR /build
COPY Cargo.toml Cargo.lock LICENSE ./
RUN mkdir src && printf 'fn main() {}\n' > src/main.rs
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    mkdir .cargo && cargo vendor --locked --versioned-dirs vendor > .cargo/config.toml
ARG CARGO_BUILD_JOBS=4
RUN --network=none cargo build --frozen --release

FROM deps AS sources-build
COPY .github/rust-sources.py ./
RUN python3 rust-sources.py && \
    chmod 644 COPYRIGHT-library.html licenses/* && \
    tar --sort=name --mtime=@0 --owner=0 --group=0 -I 'gzip -n -1' -cf rust-sources.tar.gz \
        .cargo vendor rust-src.tar.xz THIRD_PARTY_NOTICES COPYRIGHT-library.html licenses

FROM scratch AS sources
COPY --from=sources-build /build/THIRD_PARTY_NOTICES /build/rust-sources.tar.gz /

FROM deps AS build
COPY src/ src/
COPY web/ web/
ARG CARGO_BUILD_JOBS=4
RUN --network=none rm -rf target/release/nostreka-connect target/release/deps/nostreka_connect* target/release/.fingerprint/nostreka-connect-* && \
    touch src/main.rs && cargo build --frozen --release

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
WORKDIR /app
RUN mkdir /data && chown 1000:1000 /data && chmod 700 /data && \
    mkdir -p /usr/share/doc/nostreka-connect && \
    dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' \
        > /usr/share/doc/nostreka-connect/system-packages.tsv && \
    printf '%s\n' 'Find connect.tar.gz, rust-sources.tar.gz and system-sources.tar beside the matching OCI archive.' \
        'For a registry image, match its digest in image.txt at https://github.com/nostreka/connect/releases.' \
        'See /app/THIRD_PARTY_NOTICES and /usr/share/doc/*/copyright for licenses.' > SOURCES
COPY --from=build /build/target/release/nostreka-connect /usr/local/bin/
COPY --chmod=0644 LICENSE TRADEMARK.md web/OFL.txt ./
COPY --from=sources-build /build/THIRD_PARTY_NOTICES /build/COPYRIGHT-library.html ./
COPY --from=sources-build /build/licenses/ ./licenses/
ENV CONNECT_BIND=0.0.0.0 CONNECT_DATA_DIR=/data
USER 1000:1000
EXPOSE 8765 3478/udp
CMD ["nostreka-connect"]
