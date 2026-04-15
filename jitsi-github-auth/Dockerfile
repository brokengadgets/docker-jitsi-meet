FROM golang:1.22-alpine AS builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /jitsi-github-auth .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /jitsi-github-auth /usr/local/bin/jitsi-github-auth

EXPOSE 9090
ENTRYPOINT ["jitsi-github-auth"]
