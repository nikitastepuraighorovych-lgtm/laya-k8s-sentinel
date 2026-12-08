PYTHON ?= /opt/homebrew/bin/python3.11
CHART_DIR := charts/laya-sentinel

.PHONY: test eval eval-laya run-local helm-deps helm-lint helm-template docker-build smoke-cluster test-falco-live test-laya-sidecar test-webhook

test:
	$(PYTHON) -m unittest discover -s tests -v

eval:
	$(PYTHON) evals/run_eval.py

eval-laya:
	docker build -f laya_engine/Dockerfile --build-arg BUILD_BACKEND=laya --build-arg PRELOAD_MODEL=true -t laya-sentinel-engine:laya-eval .
	docker run --rm --entrypoint python3 -v "$(PWD)/evals:/evals:ro" -v "$(PWD)/sentinel:/app/sentinel:ro" laya-sentinel-engine:laya-eval /evals/run_eval.py --backend laya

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

test-falco-live:
	bash ./scripts/test-falco-live.sh

test-laya-sidecar:
	bash ./scripts/test-laya-sidecar.sh

test-webhook:
	$(PYTHON) scripts/test-webhook.py
