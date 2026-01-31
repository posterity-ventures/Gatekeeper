FROM golang:1.22-alpine AS build

WORKDIR /src
ENV GOFLAGS=-mod=mod
COPY go.mod ./
COPY api/ ./api/
RUN go build -o /out/gatekeeper ./api/cmd/gatekeeper

FROM alpine:3.19
RUN adduser -D -g '' gk && \
    mkdir -p /var/log/gatekeeper && \
    chown -R gk:gk /var/log/gatekeeper
WORKDIR /app
COPY --from=build /out/gatekeeper /app/gatekeeper
EXPOSE 8080
USER gk
ENTRYPOINT ["/app/gatekeeper"]
