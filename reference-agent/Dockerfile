FROM golang:1.22-alpine AS build

WORKDIR /src
ENV GOFLAGS=-mod=mod
COPY go.mod ./
COPY reference-agent/ ./reference-agent/
RUN go build -o /out/reference-agent ./reference-agent

FROM alpine:3.19
WORKDIR /app
COPY --from=build /out/reference-agent /app/reference-agent
ENTRYPOINT ["/app/reference-agent"]
