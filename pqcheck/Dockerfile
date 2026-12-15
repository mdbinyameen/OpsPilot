FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN go build -o /out/pqcheck .

FROM alpine:3.20
COPY --from=build /out/pqcheck /usr/local/bin/pqcheck
ENTRYPOINT ["pqcheck"]
