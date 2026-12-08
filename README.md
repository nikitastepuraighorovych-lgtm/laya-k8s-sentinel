# laya-k8s-sentinel

Autonomous Kubernetes **cluster defense (runtime security)** and **self-healing (operations)** controller powered by the **LAYA** (`convaiinnovations/laya`) non-autoregressive System 1 classifier model, packaged as a Helm chart (`charts/laya-sentinel`).

---

## What It Is & Why LAYA?

Most AI-for-Kubernetes experiments wrap a slow autoregressive LLM that generates free-form text or YAML — risking hallucinations, unbounded latency, and prompt injection.

`laya-k8s-sentinel` uses **[LAYA (`convaiinnovations/laya`)](https://huggingface.co/convaiinnovations/laya)** as a **fast System 1 classifier** paired with **deterministic Kubernetes playbooks** and a **deterministic safety boundary (`PolicyGate`)**:

- **Typed Decision Primitives (Single Forward Pass):** Instead of generating open-ended commands, the `laya-engine` sidecar evaluates a sanitized `<1200`-character incident digest against fixed schemas (`laya_engine/schemas.py`) using:
  - `choice` — root cause (`ops`) or threat class (`security`) classification
  - `score` — ordinal severity rating (`Low`, `Medium`, `High`, `Critical`)
  - `noul` — calibrated `0.0–1.0` safety / true-positive probability (`auto_safe` / `is_true_positive`)
- **Deterministic Playbooks:** Each classification deterministically maps to a single vetted remediation/containment action (`resolve_ops_action`, `resolve_security_action`), eliminating contradictory action proposals.
- **Forensic-First Security:** Network-isolates compromised pods via `NetworkPolicy` before killing processes, preserving live container state, logs, and memory for incident response.
- **Zero-ML Dependencies in Controller:** `sentinel/` uses Python 3.11 standard library only; the ML runtime runs isolated in the loopback `laya-engine` sidecar (`127.0.0.1:8090`).
- **Multi-Backend Inference:** Ships with `convaiinnovations/laya` pre-baked (`LAYA_BACKEND=laya`), plus optional INT8 ONNX (`LAYA_BACKEND=onnx`) and zero-ML `heuristic` mode (`LAYA_BACKEND=heuristic`) for local dev and unit tests.
- **Built-In Subcharts & Alerts:** Bundles Falco (`modern_ebpf`) and Node Problem Detector via Helm, writes `IncidentRecord` CRDs, exposes Prometheus `/metrics`, and dispatches rich alerts to **Slack, Discord, Telegram, Microsoft Teams, or generic JSON webhooks**.

---

## Architecture

```text
  Telemetry Inputs
  ├── Falco DaemonSet (modern_ebpf) ──> POST /webhook/falco
  ├── Alertmanager (optional)       ──> POST /webhook/alertmanager
  └── K8s ClusterWatcher (15s poll) ──> Pods, Events, Deployments, Nodes (NPD)
                 │
                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ laya-sentinel Pod (autopilot-system, non-root, read-only rootfs)    │
  │                                                                     │
  │  Correlator & Debouncer                                             │
  │  • Filters controller self-noise & control-plane API noise          │
  │  • Builds sanitized <=1200-char digest                              │
  │         │                                                           │
  │         ▼  HTTP on 127.0.0.1:8090 (loopback + exec probes)          │
  │  laya-engine Sidecar (convaiinnovations/laya | onnx | heuristic)    │
  │  • POST /v1/decide/security   POST /v1/decide/ops                   │
  │         │                                                           │
  │         ▼                                                           │
  │  PolicyGate (Deterministic Safety Boundary)                         │
  │  • Mode (autonomous | guarded | alert-only) & per-workload override │
  │  • Tier-0 namespace/label shield & GitOps guard (ArgoCD / Flux)     │
  │  • Confidence bars, cooldowns, global circuit breaker & escalation  │
  │         │                                                           │
  │         ▼                                                           │
  │  SecurityExecutor & OpsExecutor                                     │
  └───────┬──────────────────────────┬───────────────────────┬──────────┘
          │                          │                       │
          ▼                          ▼                       ▼
    K8s Mutations              Observability          Messaging Webhooks
    • NetworkPolicy            • IncidentRecord CRD   • Slack / Discord
    • Pod restart / kill       • /metrics (Prom.)     • Telegram / Teams
    • Rollback / Scale         • /healthz, /readyz    • Generic JSON
    • Cordon Node
```

---

## How It Works: Dual Tracks & Playbooks

### Security Track (Falco + Privileged Pod Watcher)

Evaluated on `POST /v1/decide/security` (`SECURITY_QUESTIONS` -> `resolve_security_action`):

| `threat_class` | Playbook Action | Behavior |
|---|---|---|
| `benign_noise` | `suppress` | Ignore expected package installs / scheduled jobs (no alert sent) |
| `recon` | `monitor` | Log event, record `IncidentRecord`, and notify team |
| `reverse_shell_c2` | `network_quarantine` | Apply deny-all `NetworkPolicy` keeping pod alive for forensics; fallback to `snapshot_and_kill` if `networkPolicyCNI=false` |
| `secret_theft` | `network_quarantine` | Isolate pod network immediately via `NetworkPolicy` (fallback: `snapshot_and_kill`) |
| `data_exfiltration` | `network_quarantine` | Cut outbound exfiltration (`curl` uploads, `rclone`, DNS tunneling) via `NetworkPolicy` |
| `lateral_movement` | `network_quarantine` | Isolate pods probing kubelet `:10250`, etcd `:2379`, cloud IMDS (`169.254.169.254`), or SSH |
| `malware_persistence` | `snapshot_and_kill` | Capture logs and terminate pods dropping binaries in `/tmp`, crontabs, systemd, or `authorized_keys` |
| `cryptominer` | `snapshot_and_kill` | Capture pod logs/metadata then delete miner pod |
| `priv_escalation` | `quarantine_workload` | Scale compromised Deployment/StatefulSet replicas to `0` |
| `destructive_tampering` | `quarantine_workload` | Scale workload to `0` on ransomware encryption, bulk deletes, or `/var/log` wiping |
| `container_escape` | `cordon_node` | Cordon the host node (`spec.unschedulable=true`) |

> **Re-exploitation Escalation:** If a workload triggers `>= reexploitThreshold` (default `3`) security incidents within the escalation window, `PolicyGate` automatically escalates containment to `quarantine_workload` (scale to `0`).

### Operations Track (ClusterWatcher + Alertmanager)

Evaluated on `POST /v1/decide/ops` (`OPS_QUESTIONS` -> `resolve_ops_action`):

| `root_cause` | Playbook Action | Behavior |
|---|---|---|
| `transient_flake` | `wait` | Do nothing for a single probe flake with zero restarts (no alert sent) |
| `resource_exhaustion` (OOM) | `restart_pod` | Delete pod cleanly when `OOMKilled` / exit code `137` / high memory is detected |
| `resource_exhaustion` (CPU/traffic) | `scale_replicas` | Scale Deployment replicas up (capped at `maxReplicasCap`, default `20`) |
| `bad_rollout` | `rollback_revision` | Trigger rollout undo when crashes correlate with a recent revision (`<= 600s`) |
| `deadlock_liveness` | `restart_pod` | Restart hung containers failing repeated liveness probes or hitting thread deadlocks |
| `node_unhealthy` | `cordon_node` | Cordon node suffering disk/PID pressure or NPD kernel deadlock |
| `storage_failure` | `alert_only` | Escalate PVC mount/attach failures, read-only filesystems, or `ENOSPC` volume exhaustion |
| `scheduling_failure` | `alert_only` | Escalate `Unschedulable` pods (`Insufficient cpu/memory`, taints, affinity mismatches) |
| `tls_cert_error` | `alert_only` | Escalate expired `x509` certificates, TLS handshake errors, or `cert-manager` failures |
| `config_error` | `alert_only` | Do not restart loop (`ImagePullBackOff`, missing secret); alert humans |
| `dependency_outage` | `alert_only` | Do not thrash healthy pods when an upstream DB/DNS is down; alert humans |
| `unknown` | `alert_only` | Escalate unexplained crashes to operators |

---

## Safety Guardrails (`PolicyGate`) & Operating Modes

LAYA proposes decisions with calibrated probabilities, but **deterministic code decides whether a mutation runs**. Whenever any guardrail rejects a mutation, `PolicyGate` downgrades the action to `alert_only` and records the block in `sentinel_blocked_total`.

### Operating Modes (`sentinel.mode`)

| Mode | Mutates Cluster? | RBAC Scope | Behavior |
|---|---|---|---|
| `autonomous` (default) | Yes | Targeted write permissions (`pods`, `deployments`, `nodes`, `networkpolicies`, `incidentrecords`) | Executes all approved security containment & ops self-healing playbooks |
| `guarded` | Safe actions only | Same as `autonomous` | Allows `restart_pod`, `scale_replicas`, `rollback_revision`, `network_quarantine`, `snapshot_and_kill`; blocks `cordon_node` and `quarantine_workload` (`-> alert_only`) |
| `alert-only` | No | **Read-only cluster RBAC** (only writes `IncidentRecord` CRDs) | Observes, classifies, records `IncidentRecord`s, and sends alerts without any workload/node mutations |

### Deterministic Guardrails

- **Tier-0 Asset Shield:** Protected namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `autopilot-system`) and workloads labeled/annotated `sentinel.laya.io/critical: "true"` are never mutated.
- **Per-Workload Mode Override:** Annotate any Pod/Deployment with `sentinel.laya.io/mode: alert-only` (or `guarded` / `autonomous`) to override the cluster-wide mode.
- **GitOps Guard:** Workloads carrying ArgoCD or Flux ownership metadata (`argocd.argoproj.io/tracking-id`, `argocd.argoproj.io/instance`, `kustomize.toolkit.fluxcd.io/name`, `helm.toolkit.fluxcd.io/name`) block spec-mutating actions (`rollback_revision`, `scale_replicas`, `quarantine_workload`) so the controller never fights GitOps reconciliation, while still allowing runtime containment (`network_quarantine`, `restart_pod`).
- **Confidence Thresholds:** Requires `opsConfidence >= 0.85`, `securityConfidence >= 0.88`, and `highBlastConfidence >= 0.93` for high-blast actions (`rollback_revision`, `cordon_node`, `quarantine_workload`).
- **Per-Workload Cooldown:** Blocks repeat mutations on the same workload within `cooldownSeconds` (`300s` default).
- **Global Circuit Breaker:** Freezes all autonomous mutations cluster-wide if more than `15%` (`globalCircuitBreakerRatio: 0.15`, minimum `3` distinct failing workloads) fail simultaneously inside a `180s` window.

---

## Quickstart (Helm)

### Prerequisites

- Kubernetes `1.26+` (Linux nodes with kernel `>= 5.8` for Falco `modern_ebpf`)
- `helm` `3.12+` and `kubectl`
- Pre-built multi-container `linux/amd64` images published by CI to GitHub Container Registry:
  - `ghcr.io/nikitastepuraighorovych-lgtm/laya-sentinel-controller:0.1.0`
  - `ghcr.io/nikitastepuraighorovych-lgtm/laya-sentinel-engine:0.1.0`

> **Note on GHCR images:** If the packages under GitHub Packages are set to Private, either change their visibility to Public in GitHub Package settings or configure `imagePullSecrets` in `values.yaml`.

### 1. Fetch Helm Chart Dependencies

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo add deliveryhero https://charts.deliveryhero.io/
helm repo add metrics-server https://kubernetes-sigs.github.io/metrics-server/
helm repo update
helm dependency build charts/laya-sentinel
```

### 2. Install

Start safely in `alert-only` mode (renders read-only RBAC) or install directly in `autonomous` mode:

```bash
# Option A: Start in read-only observation mode
helm upgrade --install laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system --create-namespace \
  --set sentinel.mode=alert-only

# Option B: Install in autonomous mode (default)
helm upgrade --install laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system --create-namespace
```

Switch modes later at any time:

```bash
helm upgrade laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system \
  --reuse-values \
  --set sentinel.mode=guarded   # or autonomous | alert-only
```

### 3. Verify Pods Are Healthy

```bash
kubectl -n autopilot-system get pods
```

Expected:
- `laya-sentinel-...`: `2/2 Running` (`laya-sentinel` controller + `laya-engine` sidecar)
- `laya-sentinel-falco-...`: `1/1 Running` (`modern_ebpf` driver shipping events to `/webhook/falco`)
- `laya-sentinel-node-problem-detector-...`: `1/1 Running`

---

## Messaging Webhook Alerts

`sentinel/notifier.py` dispatches structured alerts to messaging platforms whenever an actionable incident or `alert_only` event occurs (`suppress` and `wait` actions do not notify). Delivery is **fail-soft** with redacted host-only error logs so an unreachable endpoint never delays containment.

### Supported Platforms

| Provider | Detection (`format: "auto"`) | Payload Style |
|---|---|---|
| **Slack** | `hooks.slack.com` / `hooks.slack-gov.com` | Color-coded attachment + Block Kit header & fields |
| **Discord** | `discord.com/api/webhooks/...` | Color embed card with severity badge & structured fields |
| **Telegram** | `api.telegram.org/bot...` | HTML-formatted Bot API `sendMessage` (set `telegramChatId` or `?chat_id=...`) |
| **Microsoft Teams** | `*.webhook.office.com` / `*.logic.azure.com` / `powerplatform.com` | Adaptive Card `v1.4` (`FactSet` + severity header) |
| **Generic JSON** | Any other URL (or `format: "generic"`) | Structured JSON incident payload (`POST`) |

### Test Locally Before Deploying

```bash
python3 scripts/test-webhook.py --url "https://hooks.slack.com/services/..." --track security
python3 scripts/test-webhook.py --url "https://discord.com/api/webhooks/..." --track ops
python3 scripts/test-webhook.py \
  --url "https://api.telegram.org/bot<TOKEN>/sendMessage" \
  --telegram-chat-id "<CHAT_ID>" \
  --track security
```

Or via Make:

```bash
SENTINEL_WEBHOOK_URL="https://discord.com/api/webhooks/..." make test-webhook
```

### Production Setup Using a Kubernetes Secret

Avoid storing webhook tokens in `values.yaml` or Git. Store them in a Kubernetes `Secret` and reference it via `sentinel.notifications.existingSecret`:

```bash
kubectl -n autopilot-system create secret generic sentinel-webhook \
  --from-literal=webhookUrl="https://hooks.slack.com/services/T000/B000/XXXX"
  # For Telegram, also add:
  # --from-literal=telegramChatId="-1001234567890"

helm upgrade laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system \
  --reuse-values \
  --set sentinel.notifications.existingSecret=sentinel-webhook \
  --set sentinel.notifications.minSeverity=High \
  --set sentinel.notifications.clusterName=prod-eu
```

---

## Observability, CRDs & HTTP Endpoints

### Custom Resource Definitions

1. **`IncidentRecord`** (`incidentrecords.sentinel.laya.io`, shortname `inc`, namespaced): audits every classification, policy decision, proposed vs executed action, severity, confidence, and reason.
   ```bash
   kubectl get inc -A
   kubectl describe inc <name> -n <namespace>
   ```
2. **`AutopilotPolicy`** (`autopilotpolicies.sentinel.laya.io`, shortname `apolicy`, namespaced): CRD schema for namespace-scoped policy definitions (`mode`, `defenseEnabled`, `operationsEnabled`, `minConfidence`, `allowedPlaybooks`).

### Controller HTTP Endpoints (`:8080`)

| Endpoint | Purpose |
|---|---|
| `POST /webhook/falco` | Ingests Falco JSON runtime security alerts |
| `POST /webhook/alertmanager` | Ingests Prometheus Alertmanager v4 `alerts[]` webhooks |
| `GET /healthz` | Liveness probe (`{"status": "ok"}`) |
| `GET /readyz` | Readiness probe (`{"status": "ready"}`) |
| `GET /metrics` | Prometheus text exposition format metrics (`0.0.4`) |

### Prometheus Metrics

- `sentinel_incidents_total{track,class}`
- `sentinel_actions_total{track,action}`
- `sentinel_blocked_total{track,reason}`
- `sentinel_notifications_total{provider,status}`
- `sentinel_circuit_breaker_open`

Set `--set metrics.serviceMonitor.enabled=true` to render a Prometheus Operator `ServiceMonitor`.

---

## Configuration Reference

All defaults live in [`charts/laya-sentinel/values.yaml`](charts/laya-sentinel/values.yaml), which renders `/etc/sentinel/policy.json` mounted into the controller. Any `SENTINEL_*` environment variable overrides the ConfigMap (`sentinel/config.py`).

| Helm Value | Default | Env Override | Description |
|---|---|---|---|
| `sentinel.mode` | `autonomous` | `SENTINEL_MODE` | `autonomous`, `guarded`, or `alert-only` |
| `sentinel.layaMode` | `http` | `SENTINEL_LAYA_MODE` | `http` (sidecar) or `inprocess` (local dev) |
| `sentinel.layaUrl` | `http://127.0.0.1:8090` | `SENTINEL_LAYA_URL` | `laya-engine` loopback endpoint |
| `sentinel.defense.enabled` | `true` | `SENTINEL_DEFENSE_ENABLED` | Enable runtime security track |
| `sentinel.operations.enabled` | `true` | `SENTINEL_OPERATIONS_ENABLED` | Enable self-healing operations track |
| `sentinel.networkPolicyCNI` | `true` | `SENTINEL_NETWORK_POLICY_CNI` | Use `NetworkPolicy` for `network_quarantine` |
| `sentinel.cooldownSeconds` | `300` | `SENTINEL_COOLDOWN_SECONDS` | Per-workload mutation cooldown |
| `sentinel.reexploitThreshold` | `3` | `SENTINEL_REEXPLOIT_THRESHOLD` | Hits before scaling workload to `0` |
| `sentinel.globalCircuitBreakerRatio` | `0.15` | `SENTINEL_GLOBAL_CIRCUIT_BREAKER_RATIO` | Fraction of failing workloads to trip freeze |
| `sentinel.maxReplicasCap` | `20` | `SENTINEL_MAX_REPLICAS_CAP` | Max replicas for autonomous scale-up |
| `sentinel.thresholds.opsConfidence` | `0.85` | `SENTINEL_MIN_OPS_CONFIDENCE` | Min confidence for ops actions |
| `sentinel.thresholds.securityConfidence` | `0.88` | `SENTINEL_MIN_SECURITY_CONFIDENCE` | Min true-positive/action confidence |
| `sentinel.thresholds.highBlastConfidence` | `0.93` | `SENTINEL_MIN_HIGH_BLAST_CONFIDENCE` | Min confidence for rollback/cordon/scale-to-0 |
| `sentinel.notifications.webhookUrl` | `""` | `SENTINEL_WEBHOOK_URL` | Outbound Slack/Discord/Telegram/Teams/JSON URL |
| `sentinel.notifications.format` | `auto` | `SENTINEL_WEBHOOK_FORMAT` | `auto`, `slack`, `discord`, `telegram`, `teams`, `generic` |
| `sentinel.notifications.minSeverity` | `Low` | `SENTINEL_MIN_ALERT_SEVERITY` | Minimum severity to notify (`Low`/`Medium`/`High`/`Critical`) |
| `sentinel.notifications.telegramChatId` | `""` | `SENTINEL_TELEGRAM_CHAT_ID` | Telegram target chat ID |
| `sentinel.notifications.clusterName` | `""` | `SENTINEL_CLUSTER_NAME` | Cluster identifier shown in alerts |
| `sentinel.notifications.existingSecret` | `""` | — | K8s Secret name holding `webhookUrl` / `telegramChatId` |
| `falco.enabled` | `true` | — | Deploy Falco DaemonSet (`modern_ebpf`) |
| `node-problem-detector.enabled` | `true` | — | Deploy Node Problem Detector DaemonSet |
| `metrics-server.enabled` | `false` | — | Optionally deploy Kubernetes Metrics Server |

---

## Local Development, Evaluations & Live Cluster Tests

### Common `Makefile` Targets

| Command | Description |
|---|---|
| `make test` | Run all Python unit & end-to-end tests (`tests/`) |
| `make eval` | Run the 48-case classification + 10-case `PolicyGate` eval suite with `heuristic` backend |
| `make eval-laya` | Build `laya-sentinel-engine:laya-eval` and run the 48-case benchmark against real `convaiinnovations/laya` |
| `make run-local` | Start controller locally with `inprocess` + `heuristic` backend (`SENTINEL_IN_CLUSTER=false`) |
| `make helm-deps` | Run `helm dependency update charts/laya-sentinel` |
| `make helm-lint` | Lint the Helm chart |
| `make helm-template` | Render manifests in both default (`autonomous`) and `alert-only` modes |
| `make docker-build` | Build local controller and engine container images |
| `make smoke-cluster` | Deploy to local `minikube` in `alert-only` heuristic mode and verify `/healthz` + `/metrics` |
| `make test-falco-live` | Deploy controller + real Falco `modern_ebpf` on `minikube` and trigger an `IncidentRecord` |
| `make test-laya-sidecar` | Full E2E on `minikube` with real `convaiinnovations/laya` sidecar + live Falco (`cat /etc/shadow`) |
| `make test-webhook` | Send a sample webhook alert using `scripts/test-webhook.py` |

### Optional: Low-Footprint INT8 ONNX Export

For memory-constrained CPU nodes, you can export `convaiinnovations/laya` to quantized INT8 ONNX and run with `LAYA_BACKEND=onnx` (`LAYA_MODEL_DIR=/models`):

```bash
python3 laya_engine/export_onnx.py --model-id convaiinnovations/laya --output-dir ./models
```

---

## CI/CD & Repository Layout

Every push and pull request on `main` runs [`.github/workflows/ci-publish-images.yml`](.github/workflows/ci-publish-images.yml):
1. **`test-and-lint`:** Python 3.11 `unittest`, heuristic `evals/run_eval.py`, `bash -n scripts/*.sh`, `helm dependency build`, `helm lint`, and `helm template` checks.
2. **`publish-images`:** Parallel `linux/amd64` Docker builds pushed to GHCR (`:0.1.0`, `:latest`, `:sha-<short>`, plus semver tags on `v*`).

```text
laya-k8s-sentinel/
├── .github/workflows/
│   └── ci-publish-images.yml      # CI tests, Helm lint & GHCR image publishing
├── charts/laya-sentinel/          # Helm chart + Falco & NPD dependencies + CRDs
│   ├── crds/                      # IncidentRecord & AutopilotPolicy CRDs
│   └── templates/                 # Deployment (2 containers), RBAC, NetworkPolicy, ServiceMonitor
├── evals/
│   ├── incidents.json             # 48 labeled ops & security incidents
│   ├── policy_scenarios.json      # 10 PolicyGate & executor guardrail scenarios
│   └── run_eval.py                # Benchmark runner (--backend heuristic|laya|onnx)
├── laya_engine/
│   ├── backends.py                # heuristic, convaiinnovations/laya, and ONNX Runtime backends
│   ├── export_onnx.py             # Optional FP32 -> INT8 ONNX quantization script
│   ├── schemas.py                 # Typed LAYA questions (choice/score/noul) & deterministic playbooks
│   ├── server.py                  # Loopback HTTP server (127.0.0.1:8090)
│   └── Dockerfile
├── sentinel/
│   ├── config.py                  # ConfigMap JSON + SENTINEL_* env layering
│   ├── correlator.py              # Telemetry normalization, self-noise filtering & debouncing
│   ├── executors.py               # SecurityExecutor & OpsExecutor (mutations + CRDs + alerts)
│   ├── kube_client.py             # In-cluster ServiceAccount REST client (stdlib urllib + ssl)
│   ├── laya_client.py             # HTTP/in-process client for laya-engine
│   ├── main.py                    # Controller entrypoint
│   ├── notifier.py                # Prometheus /metrics + Slack/Discord/Telegram/Teams webhooks
│   ├── policy_gate.py             # Tier-0 shield, GitOps guard, circuit breaker, cooldowns, modes
│   ├── server.py                  # HTTP server (:8080) for webhooks, probes & /metrics
│   ├── watcher.py                 # Periodic pod/deployment/event/node watcher
│   └── Dockerfile
├── scripts/                       # Smoke tests, live Falco + LAYA E2E tests, webhook tester
├── tests/                         # Python unit & E2E test suite
└── Makefile
```
