PYTHON ?= /opt/homebrew/bin/python3.11
CHART_DIR := charts/laya-sentinel

.PHONY: test eval run-local helm-deps helm-lint helm-template docker-build smoke-cluster
test:
	$(PYTHON) -m unittest discover -s tests -v

eval:
	$(PYTHON) evals/run_eval.py

run-local:
	SENTINEL_IN_CLUSTER=false SENTINEL_LAYA_MODE=inprocess LAYA_BACKEND=heuristic $(PYTHON) -m sentinel.main

helm-deps:
	helm dependency update $(CHART_DIR)

helm-lint:
	helm lint $(CHART_DIR)

helm-template:
	helm template sentinel $(CHART_DIR) > /dev/null
	helm template sentinel $(CHART_DIR) --set sentinel.mode=alert-only > /dev/null

docker-build:
	docker build -f laya_engine/Dockerfile -t laya-sentinel-engine:0.1.0 .
	docker build -f sentinel/Dockerfile -t laya-sentinel-controller:0.1.0 .

smoke-cluster:
	bash ./scripts/smoke-test-cluster.sh
