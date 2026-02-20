FROM golang:1.24-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY vendor/ ./vendor/
COPY egress-proxy/ ./egress-proxy/
RUN go build -mod=vendor -o /out/egress-proxy ./egress-proxy/cmd/egressproxy

FROM alpine:3.19
WORKDIR /app
COPY --from=build /out/egress-proxy /app/egress-proxy
ENTRYPOINT ["/app/egress-proxy"]
