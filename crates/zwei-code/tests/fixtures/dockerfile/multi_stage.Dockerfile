FROM golang:1.22 AS build
USER root
RUN go build -o /app ./...
FROM alpine:3.20
COPY --from=build /app /app
USER app:app
