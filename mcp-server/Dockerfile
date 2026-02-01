FROM golang:1.22-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY vendor/ ./vendor/
COPY mcp-server/ ./mcp-server/
RUN go build -mod=vendor -o /out/mcp-server ./mcp-server/cmd/mcpserver

FROM alpine:3.19
RUN adduser -D -g '' gk
WORKDIR /app
COPY --from=build /out/mcp-server /app/mcp-server
EXPOSE 8081
USER gk
ENTRYPOINT ["/app/mcp-server"]
