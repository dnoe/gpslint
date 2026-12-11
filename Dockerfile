FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/gpslint ./cmd/gpslint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/gpslint"
LABEL org.opencontainers.image.description="Teltonika, Queclink, GT06 & CalAmp GPS binary decoder, simulator & MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/gpslint"
COPY --from=builder /out/gpslint /usr/local/bin/gpslint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/gpslint", "mcp"]
