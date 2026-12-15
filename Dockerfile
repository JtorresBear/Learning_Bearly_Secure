FROM golang:1.27.0-alpine as build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/bearly-secure ./cmd/server && CGO_ENABLED=0 go build -o /out/bearly-attacker-lab ./cmd/attackerlab
