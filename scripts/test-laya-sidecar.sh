#!/usr/bin/env bash
# End-to-end live test of the real convaiinnovations/laya HTTP sidecar + Falco eBPF
# on a local Kubernetes cluster (minikube, kind, k3d, docker-desktop, colima, or rancher-desktop).
#
# What this tests:
#   1. Builds & loads the laya-sentinel-controller and laya-sentinel-engine (BUILD_BACKEND=laya) images.
#   2. Deploys the 2/2 Pod (controller + real convaiinnovations/laya sidecar on 127.0.0.1:8090) + Falco.
#   3. Verifies laya-engine /readyz reports backend="laya".
#   4. Executes `cat /etc/shadow` inside a live Pod and observes real LAYA inference + remediation.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART_DIR="${ROOT_DIR}/charts/laya-sentinel"
RELEASE="laya-sentinel"
NS="autopilot-system"
DEMO_NS="demo-laya-live"
CTRL_REPO="${CTRL_REPO:-laya-sentinel-controller}"
ENGINE_REPO="${ENGINE_REPO:-laya-sentinel-engine}"
LAYA_MODEL_ID="${LAYA_MODEL_ID:-convaiinnovations/laya}"
SKIP_BUILD="${SKIP_BUILD:-false}"
PRELOAD_MODEL="${PRELOAD_MODEL:-true}"
KEEP_DEMO="${KEEP_DEMO:-false}"
ALLOW_NON_LOCAL_CLUSTER="${ALLOW_NON_LOCAL_CLUSTER:-false}"

if [[ -z "${IMAGE_TAG:-}" ]]; then
  if [[ "$SKIP_BUILD" == "true" ]]; then
    IMAGE_TAG="laya-0.1.0"
  else
    IMAGE_TAG="laya-$(date +%s)"
  fi
fi
ENGINE_TAG="${ENGINE_TAG:-${IMAGE_TAG}}"

OVERLAY_FILE="$(mktemp -t laya-sidecar-values.XXXXXX.yaml)"

log()  { printf "\n==> %s\n" "$*"; }
pass() { printf "  [PASS] %s\n" "$*"; }
fail() { printf "  [FAIL] %s\n" "$*" >&2; exit 1; }

cleanup() {
  rm -f "$OVERLAY_FILE"
  if [[ "$KEEP_DEMO" != "true" ]]; then
    kubectl delete namespace "$DEMO_NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 0. Safety guard: prevent accidentally running drills on a remote prod cluster
# ---------------------------------------------------------------------------
CTX="$(kubectl config current-context 2>/dev/null || true)"
[[ -n "$CTX" ]] || fail "No active kubectl context found. Start minikube/kind first."

if [[ "$ALLOW_NON_LOCAL_CLUSTER" != "true" ]]; then
  case "$CTX" in
    minikube|kind-*|k3d-*|docker-desktop|colima|rancher-desktop) ;;
    *) fail "Refusing to run on non-local context '$CTX'. Set ALLOW_NON_LOCAL_CLUSTER=true to override." ;;
  esac
fi
log "Using kubectl context: $CTX"

# ---------------------------------------------------------------------------
# 1. Build & load controller + real LAYA sidecar images
# ---------------------------------------------------------------------------
if [[ "$SKIP_BUILD" != "true" ]]; then
  log "Building ${CTRL_REPO}:${IMAGE_TAG}"
  docker build -f "${ROOT_DIR}/sentinel/Dockerfile" -t "${CTRL_REPO}:${IMAGE_TAG}" "${ROOT_DIR}"

  log "Building ${ENGINE_REPO}:${ENGINE_TAG} (model=${LAYA_MODEL_ID}, preload=${PRELOAD_MODEL})"
  docker build \
    -f "${ROOT_DIR}/laya_engine/Dockerfile" \
    --build-arg "BUILD_BACKEND=laya" \
    --build-arg "LAYA_MODEL_ID=${LAYA_MODEL_ID}" \
    --build-arg "PRELOAD_MODEL=${PRELOAD_MODEL}" \
    -t "${ENGINE_REPO}:${ENGINE_TAG}" \
    "${ROOT_DIR}"

  if [[ "$CTX" == "minikube" ]]; then
    log "Loading images into minikube"
    minikube image load "${CTRL_REPO}:${IMAGE_TAG}"
    minikube image load "${ENGINE_REPO}:${ENGINE_TAG}"
  elif [[ "$CTX" == kind-* ]]; then
    kind load docker-image "${CTRL_REPO}:${IMAGE_TAG}" --name "${CTX#kind-}"
    kind load docker-image "${ENGINE_REPO}:${ENGINE_TAG}" --name "${CTX#kind-}"
  fi
fi

# ---------------------------------------------------------------------------
# 2. Deploy 2/2 Sentinel + real LAYA sidecar + live Falco DaemonSet
# ---------------------------------------------------------------------------
cat >"$OVERLAY_FILE" <<EOF
image:
  repository: ${CTRL_REPO}
  tag: "${IMAGE_TAG}"
  pullPolicy: IfNotPresent

sentinel:
  mode: autonomous
  layaMode: http
  layaUrl: "http://127.0.0.1:8090"
  cooldownSeconds: 5

sidecarContainers:
  - name: laya-engine
    image:
      repository: ${ENGINE_REPO}
      tag: "${ENGINE_TAG}"
      pullPolicy: IfNotPresent
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop:
          - ALL
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: 10001
    ports:
      - name: laya
        containerPort: 8090
        protocol: TCP
    env:
      - name: LAYA_HOST
        value: "127.0.0.1"
      - name: LAYA_PORT
        value: "8090"
      - name: LAYA_BACKEND
        value: "laya"
      - name: LAYA_MODEL_ID
        value: "${LAYA_MODEL_ID}"
      - name: HF_HOME
        value: "/models/hf-cache"
      - name: TMPDIR
        value: "/tmp"
      - name: LAYA_CPU_THREADS
        value: "2"
    livenessProbe:
      exec:
        command:
          - python3
          - -c
          - "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3)"
      initialDelaySeconds: 20
      periodSeconds: 15
      timeoutSeconds: 5
    readinessProbe:
      exec:
        command:
          - python3
          - -c
          - "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/readyz', timeout=3)"
      initialDelaySeconds: 10
      periodSeconds: 10
      timeoutSeconds: 5
    volumeMounts:
      - name: laya-tmp
        mountPath: /tmp
    resources:
      requests:
        cpu: 250m
        memory: 1024Mi
      limits:
        cpu: 2000m
        memory: 2560Mi

falco:
  enabled: true
node-problem-detector:
  enabled: false
metrics-server:
  enabled: false
EOF

log "Deploying ${RELEASE} with real LAYA sidecar + Falco in autonomous mode"
helm upgrade --install "$RELEASE" "$CHART_DIR" \
  --namespace "$NS" --create-namespace \
  -f "$OVERLAY_FILE" \
  --wait --timeout 300s

log "Checking laya-engine /readyz inside the Sentinel pod"
SENTINEL_POD=$(kubectl get pods -n "$NS" -l "app.kubernetes.io/name=laya-sentinel,app.kubernetes.io/instance=${RELEASE}" -o jsonpath='{.items[0].metadata.name}')
[[ -n "$SENTINEL_POD" ]] || fail "Failed to locate Sentinel pod in ${NS}"
READYZ_OUT=$(kubectl exec -n "$NS" "$SENTINEL_POD" -c laya-engine -- python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8090/readyz', timeout=5).read().decode())")
echo "  /readyz -> ${READYZ_OUT}"
echo "$READYZ_OUT" | grep -q '"backend": "laya"' || fail "Expected laya-engine backend=laya"
pass "laya-engine sidecar is Ready with backend=laya"

log "Waiting for daemonset/${RELEASE}-falco to become ready"
kubectl rollout status "daemonset/${RELEASE}-falco" -n "$NS" --timeout=180s
pass "Falco modern_ebpf DaemonSet is Ready"

# ---------------------------------------------------------------------------
# 3. Trigger real syscall inside live Pod and observe real LAYA inference
# ---------------------------------------------------------------------------
log "Creating sandbox namespace ${DEMO_NS} with victim Deployment"
kubectl delete namespace "$DEMO_NS" --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl create namespace "$DEMO_NS"
kubectl create deployment victim -n "$DEMO_NS" --image=nginx:1.27 --replicas=1
kubectl rollout status deployment/victim -n "$DEMO_NS" --timeout=120s

POD=$(kubectl get pods -n "$DEMO_NS" -l app=victim -o jsonpath='{.items[0].metadata.name}')
[[ -n "$POD" ]] || fail "Failed to find victim pod in ${DEMO_NS}"

log "Executing real security trigger inside ${DEMO_NS}/${POD}: cat /etc/shadow"
kubectl exec -n "$DEMO_NS" "$POD" -- sh -c "cat /etc/shadow >/dev/null 2>&1 || true"

log "Waiting up to 45s for IncidentRecord created via real LAYA inference"
INC_COUNT="0"
for _ in $(seq 1 45); do
  INC_COUNT=$(kubectl get incidentrecords -n "$DEMO_NS" --no-headers 2>/dev/null | wc -l | tr -d ' ')
  if [[ "$INC_COUNT" -ge 1 ]]; then
    break
  fi
  sleep 1
done

if [[ "$INC_COUNT" -lt 1 ]]; then
  log "Recent controller & laya-engine logs for debugging"
  kubectl logs -n "$NS" "$SENTINEL_POD" -c laya-sentinel --tail=25 || true
  kubectl logs -n "$NS" "$SENTINEL_POD" -c laya-engine --tail=25 || true
  fail "Timed out waiting for IncidentRecord in ${DEMO_NS}"
fi
pass "Real LAYA + Falco pipeline processed live incident (${INC_COUNT} IncidentRecord)"

log "IncidentRecords in ${DEMO_NS}"
kubectl get incidentrecords -n "$DEMO_NS" -o wide
log "NetworkPolicies in ${DEMO_NS}"
kubectl get networkpolicy -n "$DEMO_NS" || true
log "Recent laya-engine logs (real model latency & probabilities)"
kubectl logs -n "$NS" "$SENTINEL_POD" -c laya-engine --tail=20
log "Recent laya-sentinel controller logs"
kubectl logs -n "$NS" "$SENTINEL_POD" -c laya-sentinel --tail=20

log "LIVE LAYA SIDECAR + FALCO TEST PASSED"
