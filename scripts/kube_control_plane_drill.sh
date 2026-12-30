#!/usr/bin/env bash
# Actual disposable API server, etcd and Helm release objects. No kubelet or CNI:
# never interpret this as workload scheduling, network isolation or runtime acceptance.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${KUBE_APISERVER_BIN:?Verified kube-apiserver path}"
: "${KUBECTL_BIN:?Verified kubectl path}"
: "${ETCD_BIN:?Verified etcd path}"
: "${HELM_BIN:?Verified helm path}"
OUT="${1:?Output directory}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
ETCDPID=""
APIPID=""
cleanup(){ if [[ -n "$APIPID" ]];then kill "$APIPID" 2>/dev/null || true;wait "$APIPID" || true;fi; if [[ -n "$ETCDPID" ]];then kill "$ETCDPID" 2>/dev/null || true;wait "$ETCDPID" || true;fi; rm -rf "$WORK"; }
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash" -subj "/CN=FORGE disposable CA" -keyout "$WORK/ca.key" -out "$WORK/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=127.0.0.1" -keyout "$WORK/server.key" -out "$WORK/server.csr" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > "$WORK/server.ext"
openssl x509 -req -in "$WORK/server.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 1 -extfile "$WORK/server.ext" -out "$WORK/server.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=forge-drill/O=system:masters" -keyout "$WORK/admin.key" -out "$WORK/admin.csr" >/dev/null 2>&1
printf 'extendedKeyUsage=clientAuth\n' > "$WORK/client.ext"
openssl x509 -req -in "$WORK/admin.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 1 -extfile "$WORK/client.ext" -out "$WORK/admin.crt" >/dev/null 2>&1
openssl genrsa -out "$WORK/sa.key" 2048 >/dev/null 2>&1
openssl rsa -in "$WORK/sa.key" -pubout -out "$WORK/sa.pub" >/dev/null 2>&1
"$ETCD_BIN" --name forge-disposable --data-dir "$WORK/etcd" --listen-client-urls https://127.0.0.1:12379 --advertise-client-urls https://127.0.0.1:12379 --listen-peer-urls https://127.0.0.1:12380 --initial-advertise-peer-urls https://127.0.0.1:12380 --initial-cluster forge-disposable=https://127.0.0.1:12380 --cert-file "$WORK/server.crt" --key-file "$WORK/server.key" --client-cert-auth --trusted-ca-file "$WORK/ca.crt" --peer-cert-file "$WORK/server.crt" --peer-key-file "$WORK/server.key" --peer-client-cert-auth --peer-trusted-ca-file "$WORK/ca.crt" > "$WORK/etcd.log" 2>&1 &
ETCDPID=$!
"$KUBE_APISERVER_BIN" --etcd-servers=https://127.0.0.1:12379 --etcd-cafile="$WORK/ca.crt" --etcd-certfile="$WORK/admin.crt" --etcd-keyfile="$WORK/admin.key" --bind-address=127.0.0.1 --advertise-address=127.0.0.1 --secure-port=16443 --tls-cert-file="$WORK/server.crt" --tls-private-key-file="$WORK/server.key" --client-ca-file="$WORK/ca.crt" --authorization-mode=RBAC --anonymous-auth=false --service-cluster-ip-range=10.96.0.0/16 --service-account-issuer=https://127.0.0.1:16443 --service-account-signing-key-file="$WORK/sa.key" --service-account-key-file="$WORK/sa.pub" > "$WORK/api.log" 2>&1 &
APIPID=$!
export KUBECONFIG="$WORK/kubeconfig"
"$KUBECTL_BIN" config set-cluster forge --server=https://127.0.0.1:16443 --certificate-authority="$WORK/ca.crt" --embed-certs=true >/dev/null
"$KUBECTL_BIN" config set-credentials drill --client-certificate="$WORK/admin.crt" --client-key="$WORK/admin.key" --embed-certs=true >/dev/null
"$KUBECTL_BIN" config set-context forge --cluster=forge --user=drill >/dev/null
"$KUBECTL_BIN" config use-context forge >/dev/null
for i in $(seq 1 45); do if "$KUBECTL_BIN" --request-timeout=2s get --raw=/readyz >/dev/null 2>&1; then break;fi;sleep 1;done
if ! "$KUBECTL_BIN" --request-timeout=3s get --raw=/readyz > "$OUT/kubernetes-ready.txt";then tail -30 "$WORK/api.log" >&2;exit 1;fi
"$KUBECTL_BIN" apply -f infrastructure/kubernetes/namespaces-and-quotas.yaml > "$OUT/kubernetes-admission.txt"
"$KUBECTL_BIN" apply -f gitops/policies/network-policies.yaml >> "$OUT/kubernetes-admission.txt"
"$KUBECTL_BIN" apply -f gitops/policies/rbac.yaml >> "$OUT/kubernetes-admission.txt"
"$KUBECTL_BIN" apply -f gitops/policies/immutable-release.yaml >> "$OUT/kubernetes-admission.txt"
"$KUBECTL_BIN" label namespace staging forge.io/release-policy=immutable >> "$OUT/kubernetes-admission.txt"
# A direct bad deployment is denied by the real admission API.
for i in $(seq 1 15); do
 if ! "$KUBECTL_BIN" -n staging create deployment forbidden --image=example:latest --dry-run=server > "$OUT/kubernetes-denied.txt" 2>&1; then break;fi
 sleep 1
done
grep -q "FORGE deployments require immutable" "$OUT/kubernetes-denied.txt"
OLD="sha256:$(printf 'a%.0s' {1..64})"
NEW="sha256:$(printf 'b%.0s' {1..64})"
"$HELM_BIN" install forge-api charts/platform-service -n staging -f gitops/environments/staging/values.yaml --set "image.digest=$OLD" --wait=false > "$OUT/helm-control-plane.txt"
test "$("$KUBECTL_BIN" -n staging get deployment forge-api -o jsonpath='{.spec.template.spec.containers[0].image}')" = "forge-platform-api@$OLD"
"$HELM_BIN" upgrade forge-api charts/platform-service -n staging -f gitops/environments/staging/values.yaml --set "image.digest=$NEW" --wait=false >> "$OUT/helm-control-plane.txt"
test "$("$KUBECTL_BIN" -n staging get deployment forge-api -o jsonpath='{.spec.template.spec.containers[0].image}')" = "forge-platform-api@$NEW"
export FORGE_KUBE_SECRET_DRILL="$("$KUBECTL_BIN" -n forge-system create token forge-operator --duration=10m)"
export FORGE_KUBE_DRILL_CA="$WORK/ca.crt"
observe_drift(){
  PYTHONPATH=portal/forge-api "${FORGE_TEST_PYTHON:-.venv/bin/python}" - "$1" <<'PYDRIFT'
import hashlib,json,os,sys
from app.kube_read import discovery
from app.engineering_workspace import compare
profile={"name":"disposable","host":"127.0.0.1","port":16443,"ca_file":os.environ["FORGE_KUBE_DRILL_CA"],"namespace":"staging","credential_env":"FORGE_KUBE_SECRET_DRILL","cluster_read":False}
payload={"environment":"staging","service":"forge-api","image_digest":"forge-platform-api@sha256:"+"a"*64,"replicas":2}
desired={"payload":payload,"version":1,"digest":hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()}
result=compare(desired,discovery(profile,"deployments"))
assert result["status"]==sys.argv[1],result
print(json.dumps(result,indent=2))
PYDRIFT
}
observe_drift drift > "$OUT/kubernetes-drift-before.json"
"$HELM_BIN" rollback forge-api 1 -n staging --wait=false >> "$OUT/helm-control-plane.txt"
test "$("$KUBECTL_BIN" -n staging get deployment forge-api -o jsonpath='{.spec.template.spec.containers[0].image}')" = "forge-platform-api@$OLD"
observe_drift configuration_matches > "$OUT/kubernetes-drift-after.json"
"$HELM_BIN" history forge-api -n staging -o json > "$OUT/helm-control-plane-history.json"
"$KUBECTL_BIN" get nodes -o json > "$OUT/kubernetes-nodes.json"
"$KUBECTL_BIN" get networkpolicies -A -o json > "$OUT/kubernetes-networkpolicy-objects.json"
"$KUBECTL_BIN" auth can-i get pods --as=system:serviceaccount:forge-system:forge-operator -n development > "$OUT/kubernetes-rbac-allowed.txt"
if "$KUBECTL_BIN" auth can-i get secrets --as=system:serviceaccount:forge-system:forge-operator -n development > "$OUT/kubernetes-rbac-denied.txt"; then exit 1;fi
PYTHONPATH=portal/forge-api "${FORGE_TEST_PYTHON:-.venv/bin/python}" - <<'PYKUBE' > "$OUT/kubernetes-authenticated-discovery.json"
import os,json
from app.kube_read import discovery
profile={"name":"disposable","host":"127.0.0.1","port":16443,"ca_file":os.environ["FORGE_KUBE_DRILL_CA"],"namespace":"staging","credential_env":"FORGE_KUBE_SECRET_DRILL","cluster_read":False}
result=discovery(profile,"deployments")
assert any(x["name"]=="forge-api" and x["images"][0].endswith("a"*64) for x in result["items"])
print(json.dumps(result,indent=2))
PYKUBE
unset FORGE_KUBE_SECRET_DRILL
printf 'Helm install/upgrade/rollback verified actual API declaration digest. No node or workload runtime acceptance.\n' > "$OUT/kubernetes-scope.txt"
