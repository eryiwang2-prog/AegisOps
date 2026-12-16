#!/usr/bin/env bash
# Start the local Docker daemon (if needed), bring up OmniBrain + PostgreSQL,
# then prove health, schema migration, write-through, and restart recovery.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PROJECT="${COMPOSE_PROJECT_NAME:-omnibrain-verify}"
PORT="${OMNIBRAIN_PORT:-18080}"
DB_NAME="${POSTGRES_DB:-omnibrain}"
DB_USER="${POSTGRES_USER:-omnibrain}"
PASSWORD="${POSTGRES_PASSWORD:-omnibrain-verify-$(date +%s)}"
WAIT_DAEMON_SECONDS="${WAIT_DAEMON_SECONDS:-180}"
WAIT_APP_SECONDS="${WAIT_APP_SECONDS:-180}"
KEEP_STACK="${KEEP_STACK:-0}"
CASE_ID="INC-DOCKER-VERIFY-$(date +%Y%m%d-%H%M%S)"
BASE="http://127.0.0.1:${PORT}"

log() { printf '[verify] %s\n' "$*"; }
fail() { printf '[verify] FAIL: %s\n' "$*" >&2; exit 1; }

need() {
  command -v "$1" >/dev/null 2>&1 || fail "缺少命令：$1"
}

wait_for() {
  local seconds="$1" message="$2"
  shift 2
  local i=0
  until "$@"; do
    i=$((i + 1))
    if [ "$i" -ge "$seconds" ]; then
      return 1
    fi
    if [ $((i % 10)) -eq 0 ]; then
      log "仍在等待${message}（${i}s/${seconds}s）"
    fi
    sleep 1
  done
}

daemon_ready() {
  docker info >/dev/null 2>&1
}

start_daemon() {
  if daemon_ready; then
    log "Docker daemon 已在运行"
    return 0
  fi

  log "Docker daemon 未运行，正在启动"
  if docker desktop start >/tmp/omnibrain-docker-desktop.log 2>&1; then
    log "已调用 docker desktop start"
  elif [ "$(uname -s)" = "Darwin" ]; then
    open -a Docker
    log "已打开 Docker.app。若弹出“需要管理员权限”，请在本机输入密码后继续。"
  elif command -v systemctl >/dev/null 2>&1; then
    sudo systemctl start docker
  else
    fail "找不到可启动的 Docker daemon。请先安装并启动 Docker Desktop / dockerd。"
  fi

  if ! wait_for "$WAIT_DAEMON_SECONDS" "Docker daemon" daemon_ready; then
    docker info >/dev/null || true
    fail "Docker daemon 在 ${WAIT_DAEMON_SECONDS}s 内未就绪。macOS 上通常是 Docker Desktop 正在等待管理员授权。"
  fi
  log "Docker daemon 已就绪"
}

app_healthy() {
  local body
  body="$(curl -fsS "$BASE/api/health" 2>/dev/null)" || return 1
  printf '%s' "$body" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") and int(d.get("schemaVersion") or 0) >= 1 else 1)'
}

state_ready() {
  local body
  body="$(curl -fsS "$BASE/api/backend/state" 2>/dev/null)" || return 1
  printf '%s' "$body" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if isinstance(d, dict) and "initialized" in d else 1)'
}

compose() {
  docker compose -p "$PROJECT" "$@"
}

cleanup() {
  if [ "$KEEP_STACK" = "1" ]; then
    log "KEEP_STACK=1，保留验证栈。访问 $BASE"
    return 0
  fi
  log "拆除验证栈"
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
}

need docker
need curl
need python3
docker compose version >/dev/null || fail "需要 Docker Compose 插件"

start_daemon
trap 'status=$?; cleanup; exit "$status"' EXIT

export POSTGRES_DB="$DB_NAME"
export POSTGRES_USER="$DB_USER"
export POSTGRES_PASSWORD="$PASSWORD"
export OMNIBRAIN_PORT="$PORT"

log "构建并启动 Compose 栈（项目 ${PROJECT}，端口 ${PORT}）"
compose up -d --build

if ! wait_for "$WAIT_APP_SECONDS" "应用健康检查" app_healthy; then
  compose logs --tail=80 app postgres >&2 || true
  fail "应用在 ${WAIT_APP_SECONDS}s 内未通过 /api/health"
fi

HEALTH="$(curl -fsS "$BASE/api/health")"
log "健康检查通过：$HEALTH"

SCHEMA="$(compose exec -T postgres psql -U "$DB_USER" -d "$DB_NAME" -Atc "SELECT COALESCE(MAX(version),0) FROM schema_migrations;")"
[ "$SCHEMA" -ge 1 ] || fail "schema_migrations 版本异常：$SCHEMA"
log "PostgreSQL schema_migrations.version=$SCHEMA"

SAVE="$(curl -fsS -X PUT "$BASE/api/backend/state" \
  -H 'content-type: application/json' \
  --data "$(python3 - "$CASE_ID" <<'PY'
import json, sys
case_id = sys.argv[1]
print(json.dumps({
  "cases": [{
    "id": case_id,
    "status": "queued",
    "severity": "high",
    "title": "Docker daemon 启动验证",
    "family": "登录认证",
    "wait": "验证写入",
    "waitMin": 0,
  }],
  "audit": [{"ts": "22:00:00", "actor": "verify", "action": "docker.daemon", "detail": case_id}],
  "ruleHistory": {},
  "riskDrafts": {},
  "ruleCode": {},
  "ingest": {},
  "mcp": {},
  "controlRuns": {},
  "settings": {"state": {"selectedAssetId": "docker-verify"}},
}))
PY
)")"
printf '%s' "$SAVE" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") else 1)' || fail "状态写入失败：$SAVE"
log "已写入验证案件 $CASE_ID"

FOUND="$(compose exec -T postgres psql -U "$DB_USER" -d "$DB_NAME" -Atc "SELECT title FROM cases WHERE id='$CASE_ID';")"
[ "$FOUND" = "Docker daemon 启动验证" ] || fail "案件未落入 PostgreSQL：$FOUND"

REPLAY="$(curl -fsS -X POST "$BASE/api/private-cloud/ssh-replay" \
  -H 'content-type: application/json' \
  --data '{"ruleId":"DET-SSH-BRUTE-001","sourceId":"linux-audit","from":"2026-09-20T06:00:00+08:00","to":"2026-09-20T06:30:00+08:00","maxRows":500}')"
SCANNED="$(printf '%s' "$REPLAY" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("scanned", 0))')"
[ "$SCANNED" -ge 1 ] || fail "SSH 回放未读到日志：$REPLAY"
log "SSH 回放扫描 $SCANNED 行"

log "重启 app 容器，验证数据库恢复"
compose restart app
if ! wait_for "$WAIT_APP_SECONDS" "重启后健康检查" app_healthy; then
  compose logs --tail=80 app >&2 || true
  fail "重启后应用未恢复"
fi
if ! wait_for 30 "重启后状态接口" state_ready; then
  compose logs --tail=80 app >&2 || true
  fail "重启后 /api/backend/state 未返回 JSON"
fi

RESTORED="$(curl -fsS "$BASE/api/backend/state")"
printf '%s' "$RESTORED" | python3 - "$CASE_ID" <<'PY'
import json, sys
payload = json.load(sys.stdin)
case_id = sys.argv[1]
state = payload.get("state") or {}
ids = [c.get("id") for c in state.get("cases") or []]
if not payload.get("initialized"):
    raise SystemExit("重启后 initialized=false")
if case_id not in ids:
    raise SystemExit(f"重启后未恢复案件 {case_id}，现有 {ids[:8]}")
PY
log "重启后已从 PostgreSQL 恢复 $CASE_ID"

log "PASS: Docker daemon 启动、自动迁移、写入与重启恢复均成功"
log "控制台 $BASE  · 健康检查 $BASE/api/health"
