# syntax=docker/dockerfile:1
# Builds the Validthru server. Build the agent with:
#   docker build --target agent -t validthru-agent .

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
ENV CGO_ENABLED=0
RUN LDFLAGS="-s -w \
      -X github.com/AaronDennis07/Validthru/internal/version.Version=${VERSION} \
      -X github.com/AaronDennis07/Validthru/internal/version.Commit=${COMMIT} \
      -X github.com/AaronDennis07/Validthru/internal/version.Date=${DATE}" && \
    go build -trimpath -ldflags "$LDFLAGS" -o /out/validthru ./cmd/validthru && \
    go build -trimpath -ldflags "$LDFLAGS" -o /out/validthru-agent ./cmd/validthru-agent && \
    mkdir -p /out/data

# Agent image: runs as root by default because certificate files on the host
# are often root-readable only. Override with --user if yours are not.
FROM gcr.io/distroless/static-debian12 AS agent
COPY --from=build /out/validthru-agent /usr/local/bin/validthru-agent
ENTRYPOINT ["/usr/local/bin/validthru-agent"]
CMD ["-config", "/etc/validthru/agent.yaml"]

# Server image (default target).
FROM gcr.io/distroless/static-debian12:nonroot AS server
COPY --from=build /out/validthru /usr/local/bin/validthru
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV VALIDTHRU_DATA_DIR=/data \
    VALIDTHRU_LISTEN=:8080
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=10s CMD ["/usr/local/bin/validthru", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/validthru"]
