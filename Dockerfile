FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/connect-backend ./cmd/server

FROM alpine:3.24
# hadolint ignore=DL3018
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates ffmpeg \
    && addgroup -g 1000 app && adduser -D -u 1000 -G app app
USER 1000:1000
COPY --from=builder /out/connect-backend /usr/local/bin/connect-backend
EXPOSE 3112 9090
ENTRYPOINT ["/usr/local/bin/connect-backend"]
