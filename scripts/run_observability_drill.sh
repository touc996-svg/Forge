#!/usr/bin/env bash
# Actual local Prometheus and Grafana, authenticated and disposable.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${PROMETHEUS_BIN:?Verified local prometheus path}"
: "${PROMTOOL_BIN:?Verified local promtool path}"
: "${GRAFANA_HOME:?Verified extracted Grafana directory}"
PYTHON="${FORGE_TEST_PYTHON:-.venv/bin/python}"
OUT="${1:-.forge/observability}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
APIPID=""; PROMPID=""; GRAFPID=""
cleanup(){ for pid in "$GRAFPID" "$PROMPID" "$APIPID"; do if [[ -n "$pid" ]];then kill "$pid" 2>/dev/null || true;wait "$pid" || true;fi;done;rm -rf "$WORK"; }
trap cleanup EXIT
export FORGE_METRICS_TOKEN="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s' "$FORGE_METRICS_TOKEN" > "$WORK/token"
cp observability/prometheus/rules.yml "$WORK/rules.yml"
sed -e 's/15s/1s/g' -e "s|/etc/prometheus/rules.yml|$WORK/rules.yml|" -e "s|/run/secrets/forge_metrics_token|$WORK/token|" -e 's/forge-api:8000/127.0.0.1:18084/' observability/prometheus/prometheus.yml > "$WORK/prometheus.yml"
"$PROMTOOL_BIN" check config "$WORK/prometheus.yml" > "$OUT/promtool.txt"
mkdir -p "$WORK/provisioning/datasources" "$WORK/provisioning/dashboards" "$WORK/dashboards"
sed 's|http://prometheus:9090|http://127.0.0.1:19090|' observability/grafana/provisioning/datasources/forge.yml > "$WORK/provisioning/datasources/forge.yml"
sed "s|/var/lib/grafana/dashboards|$WORK/dashboards|" observability/grafana/provisioning/dashboards/forge.yml > "$WORK/provisioning/dashboards/forge.yml"
cp observability/grafana/forge-dashboard.json "$WORK/dashboards/"
export GF_PATHS_DATA="$WORK/data" GF_PATHS_LOGS="$WORK/logs" GF_PATHS_PROVISIONING="$WORK/provisioning" GF_PATHS_PLUGINS="$WORK/plugins"
export GF_SERVER_HTTP_ADDR=127.0.0.1 GF_SERVER_HTTP_PORT=13000 GF_SECURITY_ADMIN_PASSWORD="$("$PYTHON" -c 'import secrets;print(secrets.token_urlsafe(32))')"
export GF_ANALYTICS_REPORTING_ENABLED=false GF_ANALYTICS_CHECK_FOR_UPDATES=false GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false GF_AUTH_ANONYMOUS_ENABLED=false
PYTHONPATH=portal/forge-api "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 18084 > "$WORK/api.log" 2>&1 &
APIPID=$!
"$PROMETHEUS_BIN" --config.file="$WORK/prometheus.yml" --storage.tsdb.path="$WORK/tsdb" --web.listen-address=127.0.0.1:19090 > "$WORK/prom.log" 2>&1 &
PROMPID=$!
"$GRAFANA_HOME/bin/grafana" server --homepath "$GRAFANA_HOME" > "$WORK/grafana.log" 2>&1 &
GRAFPID=$!
for n in $(seq 1 30);do curl -fs http://127.0.0.1:13000/api/health >/dev/null && curl -fs http://127.0.0.1:19090/-/ready >/dev/null && curl -fs http://127.0.0.1:18084/health >/dev/null && break;sleep 1;done
"$PYTHON" scripts/prometheus_drill.py > "$OUT/prometheus-actual.json"
"$PYTHON" scripts/grafana_drill.py > "$OUT/grafana-actual.json"
