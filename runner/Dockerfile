FROM golang:1.24-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY vendor/ ./vendor/
COPY runner/ ./runner/
RUN go build -mod=vendor -o /out/runner ./runner/cmd/runner

FROM alpine:3.19
RUN adduser -D -u 1000 -g '' runner
WORKDIR /app
COPY --from=build /out/runner /app/runner
EXPOSE 7070
USER 1000:1000
ENTRYPOINT ["/app/runner"]
