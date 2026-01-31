FROM golang:1.22-alpine AS build

WORKDIR /src
ENV GOFLAGS=-mod=mod
COPY go.mod ./
COPY runner/ ./runner/
RUN go build -o /out/runner ./runner/cmd/runner

FROM alpine:3.19
RUN adduser -D -u 1000 -g '' runner
WORKDIR /app
COPY --from=build /out/runner /app/runner
EXPOSE 7070
USER 1000:1000
ENTRYPOINT ["/app/runner"]
