.PHONY: install lint test eval serve docker-up

install:
	python -m pip install -e ".[local,dev]"

lint:
	ruff check src tests evals scripts

test:
	pytest -v

eval:
	python -m evals.runner --ci --fail-under-recall 0.85 --fail-under-abstention 0.90 --max-leakage 0.0

serve:
	uvicorn copilot.app:create_app --factory --reload --port 8000

docker-up:
	docker compose up --build
