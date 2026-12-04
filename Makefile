.PHONY: up down build test test-local logs clean

up:
	docker compose up -d --build

down:
	docker compose down

build:
	docker compose build

logs:
	docker compose logs -f

test:
	docker compose --profile test run --rm tests

test-local:
	python3 -m pytest tests -q

clean:
	docker compose down -v
