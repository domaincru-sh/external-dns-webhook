# domaincrush webhook provider for external-dns.
#   docker build -t external-dns-webhook .
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY *.go ./
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /external-dns-webhook .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /external-dns-webhook /external-dns-webhook
USER 65532:65532
EXPOSE 8888 8080
ENTRYPOINT ["/external-dns-webhook"]
