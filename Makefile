.PHONY: build run

build:
	@go build -o ./out/api ./cmd

run: build
	@./out/api