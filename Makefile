.PHONY: run eval test lint benchmark stop

run:
	@echo "=== Building and starting Yubi Voice Safety Auditor services ==="
	docker compose up -d --build
	@echo "=== Waiting for API readiness, ingesting sample datasets, and running smoke checks ==="
	docker compose exec -T api python scripts/run_e2e_smoke.py --base-url http://localhost:8000 --timeout 90
	@echo ""
	@echo "=== Deployment Ready ==="
	@echo "API Docs (Swagger):  http://localhost:8000/docs"
	@echo "API Health Check:    http://localhost:8000/health"
	@echo "API Metrics:         http://localhost:8000/api/v1/metrics"
	@echo "Streamlit Dashboard: http://localhost:8501"

eval:
	docker compose run --rm --no-deps api python scripts/run_offline_eval.py

test:
	docker compose run --rm --no-deps api pytest -v

lint:
	docker compose run --rm --no-deps api ruff check src dashboard tests scripts benchmarks

benchmark:
	docker compose run --rm --no-deps api python benchmarks/benchmark_scale.py --analysis-count 100000 --e2e-count 5000 --workers 8

stop:
	docker compose down -v
