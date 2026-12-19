FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/nexora-relay ./cmd/nexora-relay

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S relay && adduser -S -G relay relay \
    && mkdir -p /var/lib/nexora-relay && chown -R relay:relay /var/lib/nexora-relay
COPY --from=build /out/nexora-relay /usr/local/bin/nexora-relay
USER relay
ENV NEXORA_RELAY_LISTEN_ADDR=0.0.0.0:19090 \
    NEXORA_RELAY_DATA_DIR=/var/lib/nexora-relay
VOLUME ["/var/lib/nexora-relay"]
EXPOSE 19090
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:19090/healthz || exit 1
ENTRYPOINT ["nexora-relay"]
