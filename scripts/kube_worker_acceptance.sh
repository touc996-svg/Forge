#!/usr/bin/env bash
# Owned disposable kind cluster only; never uses the current kubectl context.
# CNI manifest and image are provided and verified by the authorized operator.
set -euo pipefail
umask 077
: "${FORGE_KIND_NODE_IMAGE:?Provide immutable locally available kind node image digest}"
: "${FORGE_KUBE_TEST_IMAGE:?Provide immutable test image with busybox httpd and wget}"
: "${FORGE_KUBE_TEST_ARCHIVE:?Provide locally exported archive for that image}"
: "${FORGE_KUBE_TEST_ARCHIVE_SHA256:?Provide trusted SHA256 for archive}"
: "${FORGE_CNI_MANIFEST:?Provide reviewed local CNI manifest enforcing NetworkPolicy}"
: "${FORGE_CNI_SHA256:?Provide trusted SHA256 for CNI manifest}"
: "${FORGE_CONFIRM_DISPOSABLE_KIND:?Set to yes only for authorized disposable local Docker}"
test "$FORGE_CONFIRM_DISPOSABLE_KIND" = yes
[[ "$FORGE_KIND_NODE_IMAGE" =~ @sha256:[a-f0-9]{64}$ ]]
[[ "$FORGE_KUBE_TEST_IMAGE" =~ @sha256:[a-f0-9]{64}$ ]]
printf '%s  %s\n' "$FORGE_KUBE_TEST_ARCHIVE_SHA256" "$FORGE_KUBE_TEST_ARCHIVE" | sha256sum -c -
printf '%s  %s\n' "$FORGE_CNI_SHA256" "$FORGE_CNI_MANIFEST" | sha256sum -c -
docker info >/dev/null
docker image inspect "$FORGE_KIND_NODE_IMAGE" >/dev/null
OUT="${1:?Provide a new evidence directory}"
mkdir -m 700 "$OUT"; OUT="$(cd "$OUT" && pwd)"
T="$(mktemp -d)"; NAME="forge-drill-$(openssl rand -hex 5)"
export KUBECONFIG="$T/kubeconfig"
cleanup() { kind delete cluster --name "$NAME" >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
cat > "$T/config.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
- role: control-plane
- role: worker
EOF
kind create cluster --name "$NAME" --image "$FORGE_KIND_NODE_IMAGE" --config "$T/config.yaml" --kubeconfig "$KUBECONFIG" --wait 0s
k() { kubectl --kubeconfig "$KUBECONFIG" --context "kind-$NAME" "$@"; }
k apply -f "$FORGE_CNI_MANIFEST"
k wait node --all --for=condition=Ready --timeout=240s
kind load image-archive "$FORGE_KUBE_TEST_ARCHIVE" --name "$NAME"
k create namespace forge-isolation
# Restrict both clients and workload to the worker, with no privilege elevation.
cat > "$T/workloads.yaml" <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: forge-isolation
spec:
  replicas: 2
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web, release: v1}
    spec:
      automountServiceAccountToken: false
      nodeSelector: {kubernetes.io/hostname: "$NAME-worker"}
      securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: web
        image: "$FORGE_KUBE_TEST_IMAGE"
        imagePullPolicy: Never
        command: ["sh","-c","mkdir -p /tmp/www; printf 'forge-v1' > /tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www"]
        ports: [{containerPort: 8080}]
        readinessProbe: {httpGet: {path: /, port: 8080}}
        resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 100m, memory: 64Mi}}
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
        volumeMounts: [{name: tmp, mountPath: /tmp}]
      volumes: [{name: tmp, emptyDir: {sizeLimit: 1Mi}}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: forge-isolation}
spec:
  selector: {app: web}
  ports: [{port: 8080, targetPort: 8080}]
EOF
for CLIENT in allowed denied; do
cat >> "$T/workloads.yaml" <<EOF
---
apiVersion: v1
kind: Pod
metadata: {name: "$CLIENT", namespace: forge-isolation, labels: {client: "$CLIENT"}}
spec:
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: "$NAME-worker"}
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: shell
    image: "$FORGE_KUBE_TEST_IMAGE"
    imagePullPolicy: Never
    command: ["sleep","600"]
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
    resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 100m, memory: 64Mi}}
EOF
done
k apply -f "$T/workloads.yaml"
k -n forge-isolation rollout status deployment/web --timeout=180s
k -n forge-isolation wait pod/allowed pod/denied --for=condition=Ready --timeout=90s
URL="http://$(k -n forge-isolation get svc web -o jsonpath='{.spec.clusterIP}'):8080/"
request() { k -n forge-isolation exec "$1" -- wget -q -T 3 -O - "$URL"; }
test "$(request allowed)" = forge-v1
test "$(request denied)" = forge-v1
cat > "$T/policy.yaml" <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: only-allowed, namespace: forge-isolation}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Ingress]
  ingress:
  - from:
    - podSelector: {matchLabels: {client: allowed}}
    ports: [{protocol: TCP, port: 8080}]
EOF
k apply -f "$T/policy.yaml"
# Give the CNI time to converge, then confirm blocked persisted over 3 attempts.
blocked=0
for _ in $(seq 1 15); do
  if request denied >/dev/null 2>&1; then blocked=0; else blocked=$((blocked+1)); fi
  test "$(request allowed)" = forge-v1
  if [ "$blocked" -ge 3 ]; then break; fi
  sleep 1
done
test "$blocked" -ge 3
# Exercise actual rollout and restoration of a previous ReplicaSet.
k -n forge-isolation patch deployment web --type=json -p='[{"op":"replace","path":"/spec/template/metadata/labels/release","value":"v2"},{"op":"replace","path":"/spec/template/spec/containers/0/command/2","value":"mkdir -p /tmp/www; printf forge-v2 > /tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www"}]'
k -n forge-isolation rollout status deployment/web --timeout=180s
test "$(request allowed)" = forge-v2
k -n forge-isolation rollout undo deployment/web
k -n forge-isolation rollout status deployment/web --timeout=180s
test "$(request allowed)" = forge-v1
if request denied >/dev/null 2>&1; then echo "Isolation lost after rollback" >&2; exit 1; fi
k -n forge-isolation get pods -o json > "$OUT/pods.json"
k -n forge-isolation get deployment web -o json > "$OUT/deployment.json"
k -n forge-isolation get networkpolicy -o json > "$OUT/networkpolicy.json"
printf '%s\n' '{"workload_ready":true,"pre_policy_both_reachable":true,"allowed_after_policy":true,"denied_after_policy":true,"rollout_response_verified":true,"rollback_response_verified":true,"isolation_after_rollback":true}' > "$OUT/receipt.json"
