# laya-k8s-sentinel

Autonomous Kubernetes **cluster defense and self-healing controller** powered by the **LAYA** (`convaiinnovations/laya`) non-autoregressive System 1 decision classifier, packaged on top of your Helm chart template ([`charts/laya-sentinel`](charts/laya-sentinel)).

## Architecture

```text
          SECURITY TELEMETRY                      RELIABILITY TELEMETRY
  ┌──────────────────────────────┐        ┌──────────────────────────────────┐
  │ Falco (modern eBPF DaemonSet)│        │ K8s API Watcher + metrics-server │
  │ + K8s Privileged Pod Watcher │        │ + node-problem-detector + Alerts │
  └──────────────┬───────────────┘        └────────────────┬─────────────────┘
                 │ POST /webhook/falco                     │ Poll / Webhook
                 ▼                                         ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                   DEPLOYMENT: laya-sentinel (Python 3.11)                  │
│                                                                            │
│   Controller Container (0.1 CPU / 128 Mi req)                              │
│    • Correlator & Debouncer (storm filter + sanitized <=1000 char digest)  │
│    • Localhost HTTP ──► [ laya-engine Sidecar: INT8 ONNX on CPU ]          │
│    • Policy Gate (mode, Tier-0 shield, GitOps guard, circuit breaker)      │
│    • Dual Executors:                                                       │
│        ├─ Security (NetworkPolicy quarantine, forensic snapshot+kill,      │
│        │            re-exploit scale-to-0, container-escape node cordon)   │
│        └─ Ops      (wait, pod restart, deployment rollback, scale, cordon) │
└───────────────┬──────────────────────────┬────────────────────────┬────────┘
                ▼                          ▼                        ▼
      K8s Enforcement               CRD Audit Trail           Alerts & Metrics
  NetworkPolicy / Pods /       AutopilotPolicy (CRD)      /metrics (Prometheus)
   Deployments / Nodes         IncidentRecord  (CRD)       Webhook + K8s Events
```

## Quickstart (Helm)

```bash
# 1. Fetch conditional subcharts (falco, node-problem-detector, metrics-server)
helm dependency update charts/laya-sentinel

# 2. Default install: full autonomous defense + ops healing
helm install laya-sentinel charts/laya-sentinel \
  --namespace autopilot-system --create-namespace

# 3. Guarded mode (auto-executes pod/rollout actions; alerts on node cordon / workload scale-to-0)
helm install laya-sentinel charts/laya-sentinel \
  --namespace autopilot-system --create-namespace \
  --set sentinel.mode=guarded

# 4. Alert-only mode (renders strictly read-only RBAC on pods/deployments/nodes/networkpolicies)
helm install laya-sentinel charts/laya-sentinel \
  --namespace autopilot-system --create-namespace \
  --set sentinel.mode=alert-only \
  --set sentinel.notifications.webhookUrl=https://hooks.slack.com/services/...
```

## Local Development & Verification

```bash
# Run unit and end-to-end tests
make test

# Run Ops + Security eval fixtures (including context-stuffing resistance)
make eval

# Lint & render Helm chart (autonomous + alert-only modes)
make helm-lint
make helm-template
```

## Exporting LAYA to CPU INT8 ONNX

For low-footprint production deployments without PyTorch or GPUs (~520 MB weights, ~1–1.5 GB RAM):

```bash
pip install torch transformers onnx onnxruntime laya
python3 -m laya_engine.export_onnx --model-id convaiinnovations/laya --output-dir ./models
```
