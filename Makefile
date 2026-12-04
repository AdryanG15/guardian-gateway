.PHONY: install run test docker-up docker-down demo clean

install:
	python3 -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -r requirements-dev.txt

run:
	.venv/bin/uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --reload

test:
	.venv/bin/pytest

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

demo:
	./scripts/demo.sh

clean:
	rm -rf .pytest_cache __pycache__ app/__pycache__ tests/__pycache__
