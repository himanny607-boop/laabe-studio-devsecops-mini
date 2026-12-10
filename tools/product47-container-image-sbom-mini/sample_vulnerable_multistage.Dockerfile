FROM golang:1.22 AS builder
ARG API_SECRET=demo_build_secret
WORKDIR /src
COPY . .
RUN chmod +s /src/helper

FROM alpine:3.20 AS runtime
COPY --from=builder /src/id_rsa /app/id_rsa
ENTRYPOINT ["/app/server"]
