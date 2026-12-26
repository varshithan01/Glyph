FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY opa/ ./opa/
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/glyph-proxy ./cmd/glyph-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/glyph-proxy /glyph-proxy
EXPOSE 8080
ENTRYPOINT ["/glyph-proxy"]
