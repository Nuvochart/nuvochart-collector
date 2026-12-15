# Nuvochart on-prem collector.
#   docker build -t nuvochart-collector .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data" -e NC_SNMP_AUTH -e NC_SNMP_PRIV nuvochart-collector run -config /data/collector.json -every 1h
FROM golang:1.26-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/nuvochart-collector .

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/nuvochart-collector /usr/local/bin/nuvochart-collector
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/nuvochart-collector"]
CMD ["version"]
