FROM golang:1.26 AS build
WORKDIR /src
COPY range/vulnapp/main.go .
RUN go mod init vulnapp 2>/dev/null; CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vulnapp .

FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/vulnapp /usr/local/bin/vulnapp
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vulnapp"]
