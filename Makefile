.DEFAULT_GOAL := help
.PHONY: help build run stop logs

help:
	@echo "Usage: make <target>"
	@echo ""
	@echo "Available targets:"
	@echo "  build   Build the Docker image"
	@echo "  run     Run the container"
	@echo "  stop    Stop and remove the container"
	@echo "  logs    Follow container logs"

build:
	docker build -f docker/Dockerfile -t gost-verify .

run:
	docker run -d --name gost-verify -p 8000:8000 gost-verify

stop:
	docker stop gost-verify || true
	docker rm gost-verify   || true

logs:
	docker logs -f gost-verify