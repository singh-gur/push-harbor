# syntax=docker/dockerfile:1
# Pushharbor native relay (SQLite or PostgreSQL). Build: docker build -t pushharbor-native .
# Run:   docker run -p 8080:8080 -v pushharbor-data:/data \
#          -e PUSHHARBOR_ORIGIN=https://push.example.com \
#          -e PUSHHARBOR_FCM_SERVICE_ACCOUNT_FILE=/run/secrets/fcm.json \
#          -v ./service-account.json:/run/secrets/fcm.json:ro pushharbor-native
# Several instances / no persistent disk: -e PUSHHARBOR_DATABASE_URL=postgres://user:pass@host/db

FROM rust:1.100-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p pushharbor-native \
    && cp target/release/pushharbor-native /pushharbor-native \
    && mkdir /data

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:46bae1955087b0be4992274c775bbc94896c664fad4a45c0ab0cbbb6d4cf47ea
COPY --from=build /pushharbor-native /usr/local/bin/pushharbor-native
# SQLite lives on this volume; owned by the image's non-root user (65532).
COPY --from=build --chown=65532:65532 /data /data
ENV PUSHHARBOR_LISTEN=0.0.0.0:8080 \
    PUSHHARBOR_DATABASE_URL=sqlite:///data/pushharbor.db
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pushharbor-native"]
