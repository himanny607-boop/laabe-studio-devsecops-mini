FROM golang:1.22@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS builder
WORKDIR /src
COPY cmd/ /src/cmd/
RUN go build -o /out/server ./cmd/server

FROM scratch AS runtime
COPY --from=builder /out/server /server
USER 65532:65532
HEALTHCHECK --interval=30s CMD ["/server", "--health"]
ENTRYPOINT ["/server"]
