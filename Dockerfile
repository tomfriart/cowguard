FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# a failing test stops the image build
RUN go test ./...
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" -o /cowguard .

FROM alpine:3.22
# upgrade first: the base image can be days behind Alpine's security fixes
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata nftables
COPY --from=build /cowguard /usr/local/bin/cowguard
VOLUME /data
ENTRYPOINT ["/usr/local/bin/cowguard"]
