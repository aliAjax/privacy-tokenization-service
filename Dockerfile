FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/token-service ./cmd/server
FROM scratch
COPY --from=build /out/token-service /token-service
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/token-service"]
