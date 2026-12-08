#!/usr/bin/env bash
# End-to-end live Falco eBPF sensor test against a local K8s cluster
# (minikube, kind, k3d, docker-desktop, colima, or rancher-desktop).
#
# Unlike scripts/smoke-test-cluster.sh (which simulates Falco webhooks), this script
# deploys Falco (modern_ebpf) as a DaemonSet and executes `cat /etc/shadow` inside
# a live Pod so Falco's eBPF probe detects the syscall and triggers Sentinel.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART_DIR="${ROOT_DIR}/charts/laya-sentinel"
RELEASE="laya-sentinel"
NS="autopilot-system"
DEMO_NS="demo-falco-live"
IMAGE_REPO="${IMAGE_REPO:-laya-sentinel-controller}"
SKIP_BUILD="${SKIP_BUILD:-false}"
KEEP_DEMO="${KEEP_DEMO:-false}"
ALLOW_NON_LOCAL_CLUSTER="${ALLOW_NON_LOCAL_CLUSTER:-false}"

if [[ -z "${IMAGE_TAG:-}" ]]; then
  if [[ "$SKIP_BUILD" == "true" ]]; then
    IMAGE_TAG="0.1.0"
  else
    # Unique tag per build so minikube/kind never serves a stale cached image
    IMAGE_TAG="falco-$(date +%s)"
  fi
fi

log()  { printf "\n==> %s\n" "$*"; }
pass() { printf "  [PASS] %s\n" "$*"; }
fail() { printf "  [FAIL] %s\n" "$*" >&2; exit 1; }

cleanup() {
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
# 1. Build & load lightweight controller image (in-process heuristic mode)
# ---------------------------------------------------------------------------
if [[ "$SKIP_BUILD" != "true" ]]; then
  log "Building ${IMAGE_REPO}:${IMAGE_TAG}"
  docker build -f "${ROOT_DIR}/sentinel/Dockerfile" -t "${IMAGE_REPO}:${IMAGE_TAG}" "${ROOT_DIR}"
  if [[ "$CTX" == "minikube" ]]; then
    log "Loading image into minikube"
    minikube image load "${IMAGE_REPO}:${IMAGE_TAG}"
  elif [[ "$CTX" == kind-* ]]; then
    kind load docker-image "${IMAGE_REPO}:${IMAGE_TAG}" --name "${CTX#kind-}"
  fi
fi

# ---------------------------------------------------------------------------
# 2. Deploy laya-sentinel + Falco (modern_ebpf) in autonomous mode
# ---------------------------------------------------------------------------
log "Deploying ${RELEASE} with Falco (modern_ebpf) in autonomous mode"
helm upgrade --install "$RELEASE" "$CHART_DIR" \
  --namespace "$NS" --create-namespace \
  --set "image.repository=${IMAGE_REPO}" \
  --set "image.tag=${IMAGE_TAG}" \
  --set "image.pullPolicy=IfNotPresent" \
  --set "sentinel.mode=autonomous" \
  --set "sentinel.layaMode=inprocess" \
  --set "sentinel.cooldownSeconds=5" \
  --set-json "sidecarContainers=[]" \
  --set "falco.enabled=true" \
  --set "node-problem-detector.enabled=false" \
  --set "metrics-server.enabled=false" \
  --wait --timeout 240s

log "Waiting for daemonset/${RELEASE}-falco to become ready"
if ! kubectl rollout status "daemonset/${RELEASE}-falco" -n "$NS" --timeout=180s; then
  echo "--- Last 40 lines of Falco logs ---" >&2
  kubectl logs -n "$NS" -l app.kubernetes.io/name=falco -c falco --tail=40 >&2 || true
  fail "Falco DaemonSet failed to become ready"
fi
pass "Falco modern_ebpf DaemonSet is Ready"

# ---------------------------------------------------------------------------
# 3. Create isolated demo namespace & trigger real syscall inside live Pod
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

# ---------------------------------------------------------------------------
# 4. Poll up to 30s for NetworkPolicy quarantine, Pod label, & IncidentRecord
# ---------------------------------------------------------------------------
log "Waiting for Falco -> Sentinel -> Kubernetes NetworkPolicy quarantine (up to 30s)"
NETPOL_NAME="sentinel-quarantine-${POD}"
QUARANTINED="false"

for _ in $(seq 1 30); do
  HAS_NETPOL=false
  HAS_LABEL=false
  if kubectl get networkpolicy "$NETPOL_NAME" -n "$DEMO_NS" >/dev/null 2>&1; then
    HAS_NETPOL=true
  fi
  Q_VAL=$(kubectl get pod "$POD" -n "$DEMO_NS" -o jsonpath='{.metadata.labels.sentinel\.laya\.io/quarantined}' 2>/dev/null || true)
  if [[ "$Q_VAL" == "true" ]]; then
    HAS_LABEL=true
  fi
  if [[ "$HAS_NETPOL" == "true" && "$HAS_LABEL" == "true" ]]; then
    QUARANTINED="true"
    break
  fi
  sleep 1
done

if [[ "$QUARANTINED" != "true" ]]; then
  echo "--- Recent Falco logs ---" >&2
  kubectl logs -n "$NS" -l app.kubernetes.io/name=falco -c falco --tail=30 >&2 || true
  echo "--- Recent Sentinel controller logs ---" >&2
  kubectl logs -n "$NS" -l "app.kubernetes.io/name=laya-sentinel,app.kubernetes.io/instance=${RELEASE}" --tail=30 >&2 || true
  fail "Timed out waiting for NetworkPolicy ${NETPOL_NAME} and quarantine label on ${POD}"
fi
pass "Live Falco eBPF alert quarantined ${POD} via NetworkPolicy ${NETPOL_NAME}"

INC_COUNT=$(kubectl get incidentrecords -n "$DEMO_NS" --no-headers 2>/dev/null | wc -l | tr -d ' ')
[[ "$INC_COUNT" -ge 1 ]] || fail "Expected >=1 IncidentRecord CRD in ${DEMO_NS}, got ${INC_COUNT}"
pass "Persisted ${INC_COUNT} IncidentRecord CRD(s) in ${DEMO_NS}"

log "Created NetworkPolicy"
kubectl get networkpolicy "$NETPOL_NAME" -n "$DEMO_NS"
log "Created IncidentRecords"
kubectl get incidentrecords -n "$DEMO_NS"
log "Recent Sentinel controller logs"
kubectl logs -n "$NS" -l "app.kubernetes.io/name=laya-sentinel,app.kubernetes.io/instance=${RELEASE}" --tail=20

log "LIVE FALCO EBPF TEST PASSED"
