PY ?= .venv/Scripts/python.exe
ifeq ($(OS),Windows_NT)
  PY := .venv/Scripts/python.exe
else
  PY := .venv/bin/python
endif

.PHONY: install test lint scenarios seed serve bench docker-build docker-up

install:
	python -m venv .venv
	$(PY) -m pip install --proxy "" -e ".[dev]"

test:
	$(PY) -m pytest tests

lint:
	$(PY) -m pyflakes src tests scripts

scenarios:
	$(PY) scripts/scenarios.py

seed:
	$(PY) -m auspex.cli seed

serve:
	$(PY) -m auspex.cli serve --host 127.0.0.1 --port 8080

bench:
	$(PY) scripts/bench.py --base-url http://127.0.0.1:8080 --token-file data/admin.token --concurrency 1,4,8 --seconds 3

docker-build:
	docker build -t auspex-risk:1.0.0 .

docker-up:
	docker compose up -d
