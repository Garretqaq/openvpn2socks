FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ovpn-socks5 ./cmd/ovpn-socks5

FROM alpine:3.21
RUN apk add --no-cache openvpn ca-certificates tzdata

COPY --from=builder /out/ovpn-socks5 /usr/local/bin/ovpn-socks5
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 1080 8080 8081
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
