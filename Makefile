.PHONY: build run

build:
	@go build -trimpath -ldflags="-s -w" -o ./out/api ./cmd/api

run: build
	@./out/api