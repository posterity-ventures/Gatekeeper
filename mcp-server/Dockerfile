FROM golang:1.22-alpine AS build

WORKDIR /src
ENV GOFLAGS=-mod=mod
COPY go.mod ./
COPY mcp-server/ ./mcp-server/
RUN go build -o /out/mcp-server ./mcp-server/cmd/mcpserver

FROM alpine:3.19
RUN adduser -D -g '' gk
WORKDIR /app
COPY --from=build /out/mcp-server /app/mcp-server
EXPOSE 8081
USER gk
ENTRYPOINT ["/app/mcp-server"]
