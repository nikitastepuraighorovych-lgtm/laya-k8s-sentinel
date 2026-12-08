# laya-k8s-sentinel

Autonomous Kubernetes **cluster defense (runtime security)** and **self-healing (operations)** controller powered by the **[LAYA (`convaiinnovations/laya`)](https://huggingface.co/convaiinnovations/laya)** non-autoregressive System 1 classifier model, packaged as a Helm chart (`charts/laya-sentinel`).

## Table of Contents

- [What It Is & Why LAYA?](#what-it-is--why-laya)
- [Architecture & Incident Lifecycle](#architecture--incident-lifecycle)
- [Dual Tracks & Playbooks](#dual-tracks--playbooks)
- [Safety Guardrails (`PolicyGate`) & Operating Modes](#safety-guardrails-policygate--operating-modes)
- [Quickstart & Platform Deployment Guides](#quickstart--platform-deployment-guides)
- [Hands-On Verification & Day-2 Operations Runbook](#hands-on-verification--day-2-operations-runbook)
- [Messaging Webhook Alerts](#messaging-webhook-alerts)
- [Inference Backends & `laya-engine` HTTP API](#inference-backends--laya-engine-http-api)
- [Observability, CRDs & Security Hardening](#observability-crds--security-hardening)
- [Configuration Reference](#configuration-reference)
- [Local Development, Testing & Extending Taxonomies](#local-development-testing--extending-taxonomies)
- [Troubleshooting](#troubleshooting)
- [CI/CD & Repository Layout](#cicd--repository-layout)

---

## What It Is & Why LAYA?

Most AI-for-Kubernetes experiments wrap a slow autoregressive LLM that generates free-form text or YAML — risking hallucinations, unbounded latency, and prompt injection.

`laya-k8s-sentinel` treats LAYA (`convaiinnovations/laya`) as a **fast System 1 classifier** paired with **deterministic Kubernetes playbooks** and a **deterministic safety boundary (`PolicyGate`)**:

- **Typed Decision Primitives (Single Forward Pass):** Instead of generating open-ended shell commands or manifests, the `laya-engine` sidecar evaluates a sanitized `<= 1200`-character incident digest against fixed schemas (`laya_engine/schemas.py`) using:
  - `choice` — `root_cause` (`ops`, 11 classes) or `threat_class` (`security`, 11 classes)
  - `score` — ordinal severity rating (`Low`, `Medium`, `High`, `Critical`)
  - `noul` — calibrated `0.0–1.0` probability (`auto_safe` for ops, `is_true_positive` for security)
- **Deterministic Playbooks:** Every classification deterministically maps to a single vetted Kubernetes action (`resolve_ops_action`, `resolve_security_action`), eliminating contradictory action proposals.
- **Forensic-First Security:** Network-isolates compromised pods via `NetworkPolicy` before killing processes, preserving live container state, logs, and memory for incident response.
- **Zero-ML Dependencies in Controller:** `sentinel/` uses Python 3.11 standard library only (`urllib`, `ssl`, `http.server`); the ML runtime runs isolated in the loopback `laya-engine` sidecar (`127.0.0.1:8090`).
- **Multi-Backend Inference:** Ships with `convaiinnovations/laya` pre-baked (`LAYA_BACKEND=laya`), optional INT8 ONNX (`LAYA_BACKEND=onnx`), and zero-ML `heuristic` mode (`LAYA_BACKEND=heuristic`) for local development and CI.
- **Turnkey Stack:** Bundles Falco (`modern_ebpf`) and Node Problem Detector via Helm subcharts, records `IncidentRecord` CRDs, exposes Prometheus `/metrics`, and dispatches alerts to **Slack, Discord, Telegram, Microsoft Teams, or generic JSON webhooks**.

---

## Architecture & Incident Lifecycle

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
  │  • Resolves container IDs to Pod metadata when Falco fields omit it │
  │  • Builds sanitized <=1200-char digest (anti-injection truncation)  │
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

### End-to-End Walkthroughs

1. **Security Incident (`cat /etc/shadow` in an app container):**
   1. **Detection:** Falco's `modern_ebpf` probe catches `Read sensitive file untrusted` and POSTs JSON to `http://laya-sentinel.autopilot-system.svc.cluster.local:8080/webhook/falco`.
   2. **Correlation:** `sentinel/server.py` skips any self-events from `laya-sentinel` or benign control-plane API calls, resolves pod/deployment metadata (by pod name or container ID), debounces burst duplicates (`20s`), and builds a fixed-budget digest.
   3. **Inference:** `laya-engine` classifies `threat_class = secret_theft`, `is_true_positive >= 0.88`, `severity = High`, and deterministically maps `containment_action = network_quarantine`.
   4. **Policy & Execution:** `PolicyGate` checks mode, protected namespaces, confidence thresholds, and cooldown. In `autonomous`/`guarded` mode (with `networkPolicyCNI=true`), `SecurityExecutor` labels the pod `sentinel.laya.io/quarantined=true` and creates a deny-all `NetworkPolicy` (`sentinel-quarantine-<pod>`). In `alert-only` mode, it records `executedAction=alert_only` without touching the pod.
   5. **Audit & Alert:** Creates a namespaced `IncidentRecord` CRD, increments `sentinel_incidents_total` & `sentinel_actions_total`, emits a Kubernetes `Warning` Event, and sends a formatted Slack/Discord/Telegram/Teams webhook alert.

2. **Operations Incident (`CrashLoopBackOff` right after deploy vs `Pending` pod):**
   - When `ClusterWatcher` sees an actively failing pod with `recent_rollout_age_sec <= 600`, `laya-engine` classifies `root_cause = bad_rollout` -> `rollback_revision` (blocked automatically if the workload is GitOps-managed by ArgoCD or Flux).
   - When a pod stays `Pending` with `PodScheduled=False` (`Unschedulable` due to `Insufficient cpu` or taints), `ClusterWatcher` forwards the scheduler reason/message and `laya-engine` classifies `root_cause = scheduling_failure` -> `alert_only`.

---

## Dual Tracks & Playbooks

### Security Track (11 Classes — Falco + Privileged Pod Watcher)

Evaluated on `POST /v1/decide/security` (`SECURITY_QUESTIONS` -> `resolve_security_action`):

| `threat_class` | Playbook Action | Behavior |
|---|---|---|
| `benign_noise` | `suppress` | Ignore expected package installs (`apt-get`, `apk`) or scheduled backup jobs (no alert sent) |
| `recon` | `monitor` | Log event (`nmap`, `kubectl auth can-i`), record `IncidentRecord`, and notify team |
| `reverse_shell_c2` | `network_quarantine` | Apply deny-all `NetworkPolicy` keeping pod alive for forensics; fallback to `snapshot_and_kill` if `networkPolicyCNI=false` |
| `secret_theft` | `network_quarantine` | Isolate pod network immediately on `/etc/shadow`, service token, or AWS cred reads (fallback: `snapshot_and_kill`) |
| `data_exfiltration` | `network_quarantine` | Cut outbound exfiltration (`tar`/`curl` uploads, `rclone`, `scp`, DNS tunneling) via `NetworkPolicy` |
| `lateral_movement` | `network_quarantine` | Isolate pods probing kubelet (`:10250`), etcd (`:2379`), cloud IMDS (`169.254.169.254`), or internal SSH pivots |
| `malware_persistence` | `snapshot_and_kill` | Capture pod logs and terminate pods dropping binaries in `/tmp`, crontabs, `systemd`, or SSH `authorized_keys` |
| `cryptominer` | `snapshot_and_kill` | Capture pod logs/metadata then delete miner pod (`xmrig`, `stratum+tcp`, `kdevtmpfsi`) |
| `priv_escalation` | `quarantine_workload` | Scale compromised Deployment to `0` + apply `NetworkPolicy` (setuid tampering or `cluster-admin` binding) |
| `destructive_tampering` | `quarantine_workload` | Scale workload to `0` + apply `NetworkPolicy` on ransomware encryption, bulk `rm -rf`, or `/var/log` wiping |
| `container_escape` | `cordon_node` | Cordon the host node (`spec.unschedulable=true`) on `nsenter`, `insmod`, host mounts, or unauthorized privileged pods |

> **Re-exploitation Escalation:** If a workload triggers `>= reexploitThreshold` (default `3`) high-confidence true-positive security hits inside the tracking window (`900s`), `SecurityExecutor` automatically escalates containment to `quarantine_workload` (scale Deployment to `0`).

### Operations Track (11 Classes — ClusterWatcher + Alertmanager)

Evaluated on `POST /v1/decide/ops` (`OPS_QUESTIONS` -> `resolve_ops_action`):

| `root_cause` | Playbook Action | Behavior |
|---|---|---|
| `transient_flake` | `wait` | Do nothing for a single probe flake with zero restarts (no alert sent) |
| `resource_exhaustion` (OOM) | `restart_pod` | Delete pod cleanly when `OOMKilled` / exit code `137` / `>= 92%` memory saturation is detected |
| `resource_exhaustion` (CPU/traffic) | `scale_replicas` | Scale Deployment replicas `+1` (capped at `maxReplicasCap`, default `20`; supports regression revert) |
| `bad_rollout` | `rollback_revision` | Trigger rollout undo when crashes correlate with a recent revision (`<= 600s`) |
| `deadlock_liveness` | `restart_pod` | Restart hung containers failing repeated liveness probes or hitting thread/goroutine deadlocks |
| `node_unhealthy` | `cordon_node` | Cordon node suffering `DiskPressure`, `PIDPressure`, `NotReady`, or NPD `KernelDeadlock` |
| `storage_failure` | `alert_only` | Escalate PVC `FailedMount` / `Multi-Attach`, read-only filesystems, or volume `ENOSPC` to operators |
| `scheduling_failure` | `alert_only` | Escalate `Pending` / `Unschedulable` pods (`Insufficient cpu/memory`, untolerated taints, affinity) |
| `tls_cert_error` | `alert_only` | Escalate expired `x509` certificates, TLS handshake errors, or `cert-manager` failures |
| `config_error` | `alert_only` | Do not thrash loops (`ImagePullBackOff`, `CreateContainerConfigError`, missing secret); alert humans |
| `dependency_outage` | `alert_only` | Do not restart healthy pods when an upstream DB/DNS (`ECONNREFUSED`) is down; alert humans |
| `unknown` | `alert_only` | Escalate unexplained segfaults or ambiguous errors to humans |

---

## Safety Guardrails (`PolicyGate`) & Operating Modes

LAYA proposes decisions with calibrated probabilities, but **deterministic code decides whether a mutation runs**. Whenever any guardrail rejects a mutation, `PolicyGate` downgrades the action to `alert_only` and records the reason in `IncidentRecord.spec.blockedReason` and `sentinel_blocked_total`.

### Operating Modes (`sentinel.mode`)

| Mode | Mutates Cluster? | Dynamic ClusterRole RBAC | Behavior |
|---|---|---|---|
| `autonomous` (default) | Yes | Full Tier 0–4 / Sec 0–4 write permissions for enabled tracks | Executes all approved security containment & ops self-healing playbooks |
| `guarded` | Safe actions only | Omits `nodes` patch and `deployments/scale` rules | Allows `restart_pod`, `scale_replicas`, `rollback_revision`, `network_quarantine`, `snapshot_and_kill`; blocks `cordon_node` & `quarantine_workload` (`-> alert_only`) |
| `alert-only` | No | **Strictly read-only** on cluster workloads/nodes/NetworkPolicies | Observes, classifies, records `IncidentRecord` CRDs + K8s Events, and sends webhook alerts only |

### Deterministic Guardrails

- **Tier-0 Asset Shield:** Protected namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `autopilot-system`) and workloads labeled or annotated `sentinel.laya.io/critical: "true"` are never mutated.
- **Per-Workload Mode Override:** Annotate any Pod/Deployment with `sentinel.laya.io/mode: alert-only` (or `guarded` / `autonomous`) to override the cluster-wide mode for that workload.
- **GitOps Guard:** Workloads carrying ArgoCD or Flux ownership metadata (`argocd.argoproj.io/tracking-id`, `argocd.argoproj.io/instance`, `kustomize.toolkit.fluxcd.io/name`, `helm.toolkit.fluxcd.io/name`) block spec-mutating actions (`rollback_revision`, `scale_replicas`, `quarantine_workload`) while still allowing runtime containment (`network_quarantine`, `restart_pod`).
- **Confidence Thresholds:** Requires `opsConfidence >= 0.85`, `securityConfidence >= 0.88`, and `highBlastConfidence >= 0.93` for high-blast actions (`rollback_revision`, `cordon_node`, `quarantine_workload`).
- **Per-Workload Cooldown:** Blocks repeat mutations on the same `(track, namespace, workload)` within `cooldownSeconds` (`300s` default).
- **Global Circuit Breaker:** Trips a cluster-wide mutation freeze (`sentinel_circuit_breaker_open = 1`) if `> 15%` of workloads (and at least `3` distinct workloads) fail inside a `180s` window.
- **Post-Action Regression Revert (`OpsExecutor`):** Can revert reversible ops actions (`scale_replicas` -> restore previous replica count, `cordon_node` -> uncordon node) if health regresses after verification.

```yaml
# Example: shield a critical payment database while keeping a staging app in alert-only mode
metadata:
  labels:
    sentinel.laya.io/critical: "true"   # Tier-0 shield: never mutated
  annotations:
    sentinel.laya.io/mode: "alert-only" # Per-workload mode override
```

---

## Quickstart & Platform Deployment Guides

### Prerequisites

- Kubernetes `1.26+` (Linux nodes with kernel `>= 5.8` + BTF enabled for Falco `modern_ebpf`)
- `helm` `3.12+` and `kubectl`
- `~2–3 GiB` free node RAM for `laya-sentinel` (`laya-engine` requests `1024Mi` / limit `2560Mi` for `convaiinnovations/laya`) + `192–512Mi` per node for Falco
- Published `linux/amd64` GHCR container images:
  - `ghcr.io/nikitastepuraighorovych-lgtm/laya-sentinel-controller:0.1.0`
  - `ghcr.io/nikitastepuraighorovych-lgtm/laya-sentinel-engine:0.1.0`

### 1. Fetch Helm Chart Dependencies

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo add deliveryhero https://charts.deliveryhero.io/
helm repo add metrics-server https://kubernetes-sigs.github.io/metrics-server/
helm repo update
helm dependency build charts/laya-sentinel
```

### 2. Install (Standard Cluster / Minikube)

Start safely in `alert-only` mode (renders strictly read-only RBAC) or install directly in `autonomous` mode:

```bash
# Option A: Start in read-only observation mode (recommended for first install)
helm upgrade --install laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system --create-namespace \
  --set sentinel.mode=alert-only

# Option B: Install in autonomous mode (default)
helm upgrade --install laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system --create-namespace
```

Switch modes cleanly at any time:

```bash
helm upgrade laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system \
  --reuse-values \
  --set sentinel.mode=guarded   # or autonomous | alert-only
```

### 3. k3s Deployment Notes

k3s uses a non-default containerd socket path (`/run/k3s/containerd/containerd.sock`) instead of `/run/containerd/containerd.sock`. Pass that socket override so Falco can enrich `k8s.ns.name` / `k8s.pod.name` on alerts:

```bash
helm upgrade --install laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system --create-namespace \
  --set sentinel.mode=alert-only \
  --set falco.collectors.containerd.socket=/run/k3s/containerd/containerd.sock
```

Additional k3s checks:
- **CPU architecture:** CI currently publishes `linux/amd64` images only; ARM64 k3s nodes require building/pushing `linux/arm64` images.
- **No NetworkPolicy controller:** Default k3s includes `kube-router` for `NetworkPolicy`. Only if k3s was started with `--disable-network-policy`, pass `--set sentinel.networkPolicyCNI=false --set sentinel.networkPolicy.enabled=false`.

### 4. Private GHCR Images (`imagePullSecrets`)

If your GHCR packages are set to Private on GitHub, either change visibility to Public or create a pull secret:

```bash
kubectl -n autopilot-system create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io \
  --docker-username="<GITHUB_USERNAME>" \
  --docker-password="<GITHUB_PAT_READ_PACKAGES>"

helm upgrade laya-sentinel ./charts/laya-sentinel \
  --namespace autopilot-system \
  --reuse-values \
  --set 'imagePullSecrets[0].name=ghcr-pull'
```

### 5. Optional Prometheus Alertmanager Integration

To feed Alertmanager alerts (e.g., `KubePodCrashLooping`, `HighLatency`) directly into the Ops track:

```yaml
# alertmanager.yaml snippet
receivers:
  - name: laya-sentinel
    webhook_configs:
      - url: http://laya-sentinel.autopilot-system.svc.cluster.local:8080/webhook/alertmanager
        send_resolved: false
```

---

## Hands-On Verification & Day-2 Operations Runbook

### Verify Deployment Health

```bash
kubectl -n autopilot-system get pods
```

Expected:
- `laya-sentinel-...`: `2/2 Running` (`laya-sentinel` controller + `laya-engine` sidecar)
- `laya-sentinel-falco-...`: `1/1 Running` (`modern_ebpf` driver shipping alerts to `/webhook/falco`)
- `laya-sentinel-node-problem-detector-...`: `1/1 Running`

### Safe Live Smoke Test (`alert-only` or `autonomous`)

Trigger a real Falco syscall event (`Read sensitive file untrusted`) in an isolated test namespace and watch `IncidentRecord` creation:

```bash
kubectl create ns sentinel-smoke
kubectl -n sentinel-smoke run victim --image=busybox:1.36 --restart=Never -- sh -c "cat /etc/shadow; sleep 60"

# Watch classified IncidentRecords
kubectl get inc -n sentinel-smoke -w
kubectl describe inc -n sentinel-smoke

# Clean up test namespace
kubectl delete ns sentinel-smoke
```

Inspect controller and LAYA inference logs:

```bash
kubectl -n autopilot-system logs deploy/laya-sentinel -c laya-sentinel --tail=100
kubectl -n autopilot-system logs deploy/laya-sentinel -c laya-engine --tail=50
```

### Day-2 Recovery Commands (After Autonomous Containment)

When `PolicyGate` executes autonomous containment, use standard `kubectl` commands to lift isolation once investigation is complete:

```bash
# 1. Lift per-pod NetworkPolicy quarantine (`network_quarantine`)
kubectl -n <ns> delete networkpolicy sentinel-quarantine-<pod>
kubectl -n <ns> label pod <pod> sentinel.laya.io/quarantined-

# 2. Restore a Deployment scaled to 0 (`quarantine_workload`)
kubectl -n <ns> delete networkpolicy sentinel-quarantine-<deployment>
kubectl -n <ns> scale deployment/<deployment> --replicas=<desired>

# 3. Uncordon a host node (`cordon_node`)
kubectl uncordon <node-name>
```

---

## Messaging Webhook Alerts

`sentinel/notifier.py` dispatches structured alerts to messaging platforms whenever an actionable incident, autonomous mutation, `monitor` event, or `alert_only` downgrade occurs (`suppress` and `wait` actions do not notify). Delivery is **fail-soft** with redacted host-only error logs so an unreachable webhook never blocks containment.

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

Store webhook credentials in a Kubernetes `Secret` and reference it via `sentinel.notifications.existingSecret` (`deployment.yaml` injects `SENTINEL_WEBHOOK_URL` and optional `SENTINEL_TELEGRAM_CHAT_ID` via `secretKeyRef`):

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
  --set sentinel.notifications.clusterName=prod-k3s
```

---

## Inference Backends & `laya-engine` HTTP API

### Backend Comparison (`LAYA_BACKEND`)

| Backend | Model / Runtime | RAM Footprint | Best Used For |
|---|---|---|---|
| `laya` (default) | Official [`convaiinnovations/laya`](https://huggingface.co/convaiinnovations/laya) (PyTorch, pre-baked in Docker image) | `~1.0–2.5 GiB` | Production semantic classification on cluster nodes |
| `onnx` | INT8 quantized ONNX Runtime (`laya_engine/export_onnx.py`) | `~520 MB` weights | Memory-constrained CPU clusters (no PyTorch runtime) |
| `heuristic` | Calibrated deterministic keyword/field classifier | `< 30 MiB` | Local dev (`make run-local`), CI unit tests, smoke tests |

### Sidecar HTTP API (`127.0.0.1:8090`)

`laya-engine` binds strictly to `127.0.0.1:8090` inside the `laya-sentinel` Pod and exposes:

- `GET /healthz` -> `{"status": "ok"}`
- `GET /readyz` -> `{"status": "ready", "backend": "laya"}`
- `POST /v1/decide/security` and `POST /v1/decide/ops` (payload `<= 32 KiB`, `digest` sanitized & truncated to `<= 1200` chars)

Example request & response:

```json
// POST /v1/decide/security
{ "digest": "track=security ns=app workload=Deployment/portal pod=portal-2 rule=Read sensitive file untrusted priority=Warning proc=cat /etc/shadow" }

// 200 OK
{
  "backend": "laya",
  "model": "convaiinnovations/laya",
  "latency_ms": 840.2,
  "answers": {
    "threat_class": { "choice": "secret_theft", "probability": 0.97, "probabilities": { "...": 0.97 } },
    "containment_action": { "choice": "network_quarantine", "probability": 0.97, "probabilities": { "...": 0.97 } },
    "is_true_positive": { "noul": 0.94, "probability": 0.94, "probabilities": { "yes": 0.94, "no": 0.06 } },
    "severity": { "score": "High", "probability": 0.89, "probabilities": {} }
  }
}
```

---

## Observability, CRDs & Security Hardening

### Custom Resource Definitions

1. **`IncidentRecord`** (`incidentrecords.sentinel.laya.io`, shortname `inc`, namespaced):
   ```yaml
   apiVersion: sentinel.laya.io/v1alpha1
   kind: IncidentRecord
   metadata:
     name: sec-victim-1796751624123
     namespace: demo-laya-live
   spec:
     track: security
     workload: victim
     pod: victim-pod
     node: k3s-worker-1
     classification: secret_theft
     confidence: 0.94
     proposedAction: network_quarantine
     executedAction: network_quarantine
     blockedReason: ""
     severity: High
     digest: "track=security ns=demo-laya-live workload=Pod/victim ..."
     forensicLogs: []
   ```
   ```bash
   kubectl get inc -A
   kubectl describe inc <name> -n <namespace>
   ```
2. **`AutopilotPolicy`** (`autopilotpolicies.sentinel.laya.io`, shortname `apolicy`, namespaced): CRD schema for namespace-scoped policy definitions (`mode`, `defenseEnabled`, `operationsEnabled`, `minConfidence`, `allowedPlaybooks`).

### Controller HTTP Endpoints (`:8080`) & Prometheus Metrics

| Endpoint | Purpose |
|---|---|
| `POST /webhook/falco` | Ingests Falco JSON runtime security alerts (`<= 256 KiB`) |
| `POST /webhook/alertmanager` | Ingests Prometheus Alertmanager v4 `alerts[]` webhooks |
| `GET /healthz` | Liveness probe (`{"status": "ok"}`) |
| `GET /readyz` | Readiness probe (`{"status": "ready"}`) |
| `GET /metrics` | Prometheus text exposition format metrics (`0.0.4`) |

Exported metrics:
- `sentinel_incidents_total{track,class}`
- `sentinel_actions_total{track,action}`
- `sentinel_blocked_total{track,reason}`
- `sentinel_notifications_total{provider,status}`
- `sentinel_circuit_breaker_open`

Set `--set metrics.serviceMonitor.enabled=true` to render a Prometheus Operator `ServiceMonitor`.

### Pod & Controller Security Hardening

- **Non-Root Immutable Containers:** Both `laya-sentinel` and `laya-engine` run with `runAsNonRoot: true`, `runAsUser: 10001`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, and `seccompProfile: RuntimeDefault`.
- **Loopback Model Isolation:** `laya-engine` listens only on `127.0.0.1:8090` (not exposed via Service or Ingress) and uses `exec` readiness/liveness probes over loopback.
- **Self-Protection `NetworkPolicy`:** Restricts Pod ingress strictly to TCP port `8080` while permitting egress for Kubernetes API and outbound notifications (`charts/laya-sentinel/templates/networkpolicy.yaml`).
- **Anti-Prompt-Injection Digestion:** `Correlator.build_sanitized_digest()` places trusted K8s/Falco metadata first, strips ASCII control characters, and caps untrusted `raw_args` (`120` chars) and `log_lines` (`120` chars x 5 lines) before `sanitize_digest()` enforces the `1200`-char ceiling.
- **Dynamic Least-Privilege RBAC:** `charts/laya-sentinel/templates/rbac.yaml` drops write/scale/cordon permissions completely in `alert-only` and `guarded` modes.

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
| `sentinel.verifyDelaySeconds` | `60` | `SENTINEL_VERIFY_DELAY_SECONDS` | Post-action verification window |
| `sentinel.watchIntervalSeconds` | `15` | `SENTINEL_WATCH_INTERVAL_SECONDS` | `ClusterWatcher` Kubernetes API polling interval |
| `sentinel.maxReplicasCap` | `20` | `SENTINEL_MAX_REPLICAS_CAP` | Max replicas for autonomous scale-up |
| `sentinel.protectedNamespaces` | `kube-system`, `kube-public`, `kube-node-lease`, `autopilot-system` | `SENTINEL_PROTECTED_NAMESPACES` | Comma-separated Tier-0 protected namespaces |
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

## Local Development, Testing & Extending Taxonomies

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

For memory-constrained CPU nodes, export `convaiinnovations/laya` to quantized INT8 ONNX (`~520 MB`) and run with `LAYA_BACKEND=onnx` (`LAYA_MODEL_PATH=/models/laya-int8.onnx`):

```bash
python3 laya_engine/export_onnx.py --model-id convaiinnovations/laya --output-dir ./models
```

### Extending `threat_class` or `root_cause`

1. Add the class + concise description (keep total prompt compact for LAYA's `~512`-token window) and playbook mapping in [`laya_engine/schemas.py`](laya_engine/schemas.py).
2. Add calibrated fallback rules in `HeuristicBackend` inside [`laya_engine/backends.py`](laya_engine/backends.py).
3. If the signal comes from new Kubernetes Pod/Condition fields, parse and forward them in [`sentinel/kube_client.py`](sentinel/kube_client.py) and [`sentinel/watcher.py`](sentinel/watcher.py).
4. Add labeled cases to [`evals/incidents.json`](evals/incidents.json) and unit tests in `tests/`.
5. Verify with `make test`, `make eval`, and `make eval-laya` (real zero-shot model accuracy check).

---

## Troubleshooting

| Symptom | Likely Cause | Fix / Diagnostic Command |
|---|---|---|
| `laya-sentinel` stays `1/2 Running` or `laya-engine` restarts | Insufficient node RAM (`OOMKilled`) or Pod IP vs loopback probe mismatch | Check `kubectl -n autopilot-system describe pod -l app.kubernetes.io/name=laya-sentinel`. Ensure node has `>= 2.5 GiB` free RAM and chart `values.yaml` uses `exec` probes against `127.0.0.1:8090`. |
| Falco runs, but alerts show `namespace=default` / no pod metadata on **k3s** | Falco looks for `/run/containerd/containerd.sock` while k3s uses `/run/k3s/containerd/containerd.sock` | Upgrade with `--set falco.collectors.containerd.socket=/run/k3s/containerd/containerd.sock`. |
| `ImagePullBackOff` or `exec format error` | GHCR package is Private or node is ARM64 (`linux/amd64` only today) | Make GHCR packages Public or set `imagePullSecrets`; on ARM64 nodes build locally with `make docker-build`. |
| Actions recorded as `alert_only` instead of mutating | Blocked by `PolicyGate` (`alert-only`/`guarded` mode, Tier-0 shield, GitOps label, cooldown, low confidence, or circuit breaker) | Check `kubectl get inc -A -o yaml` -> `spec.blockedReason` and `/metrics` -> `sentinel_blocked_total`. |
| No Slack/Discord/Telegram alerts received | `action` was `suppress`/`wait`, severity below `minSeverity`, missing Telegram `chat_id`, or Secret key mismatch | Verify with `scripts/test-webhook.py`, check Secret keys (`webhookUrl`, `telegramChatId`), and inspect `sentinel_notifications_total` + `kubectl -n autopilot-system logs deploy/laya-sentinel -c laya-sentinel`. |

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
