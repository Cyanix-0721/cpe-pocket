#!/system/bin/sh
# H153-381 CPE 面板 Magisk/KernelSU Action 脚本：按一下启动，再按一下停止。
# 注意：本文件必须保持 LF 换行与 0755 权限。
set -u

MODDIR=${0%/*}
BIN="$MODDIR/bin/cpe-pocket"
CFG="$MODDIR/config.toml"
PIDFILE="$MODDIR/cpe-pocket.pid"
LOGFILE="$MODDIR/cpe-pocket.log"

# 从 config.toml 的 listen_addr 里取端口（默认 8088）。
LISTEN=$(sed -n 's/^[[:space:]]*listen_addr[[:space:]]*=[[:space:]]*"[^"]*".*/&/p' "$CFG" 2>/dev/null | sed -n 's/.*"\([^"]*\)".*/\1/p' | head -n 1)
if [ -z "$LISTEN" ]; then
  LISTEN=$(sed -n 's/^[[:space:]]*listen[[:space:]]*=[[:space:]]*"[^"]*".*/&/p' "$CFG" 2>/dev/null | sed -n 's/.*"\([^"]*\)".*/\1/p' | head -n 1)
fi
PORT=${LISTEN##*:}
case "$PORT" in
  ""|*[!0-9]*) PORT=8088 ;;
esac
URL="http://127.0.0.1:$PORT"

stop_running() {
  PID="$1"
  kill "$PID" 2>/dev/null
  i=0
  while [ $i -lt 20 ] && kill -0 "$PID" 2>/dev/null; do
    sleep 0.1
    i=$((i + 1))
  done
  if kill -0 "$PID" 2>/dev/null; then kill -9 "$PID" 2>/dev/null; fi
  rm -f "$PIDFILE"
}

start_server() {
  if [ -f "$PIDFILE" ]; then
    PID=$(cat "$PIDFILE" 2>/dev/null)
    case "$PID" in
      ""|*[!0-9]*) rm -f "$PIDFILE" ;;
      *)
        if kill -0 "$PID" 2>/dev/null; then
          echo "[cpe-pocket] 服务已在运行 (PID: $PID) -> $URL"
          return 0
        else
          rm -f "$PIDFILE"
        fi
        ;;
    esac
  fi

  if [ ! -x "$BIN" ]; then chmod 0755 "$BIN" 2>/dev/null; fi
  if [ ! -x "$BIN" ]; then
    echo "[cpe-pocket] 未找到可执行文件: $BIN"
    echo "请先把 aarch64 静态二进制 cpe-pocket 放入 bin/ 目录"
    return 1
  fi

  umask 077
  nohup "$BIN" --config "$CFG" >"$LOGFILE" 2>&1 &
  NEW_PID=$!
  echo "$NEW_PID" >"$PIDFILE"
  sleep 1

  if kill -0 "$NEW_PID" 2>/dev/null; then
    echo "[cpe-pocket] 服务已启动 (PID: $NEW_PID) -> $URL"
    return 0
  else
    rm -f "$PIDFILE"
    echo "[cpe-pocket] 启动失败，日志: $LOGFILE"
    tail -n 20 "$LOGFILE" 2>/dev/null
    return 1
  fi
}

# KernelSU 内置 WebUI（webroot/index.html）调用：只保证服务在跑，不 toggle，也不拉起浏览器。
if [ "${1:-}" = "--start" ]; then
  start_server || exit 1
  exit 0
fi

if [ -f "$PIDFILE" ]; then
  PID=$(cat "$PIDFILE" 2>/dev/null)
  case "$PID" in
    ""|*[!0-9]*) rm -f "$PIDFILE" ;;
    *)
      if kill -0 "$PID" 2>/dev/null; then
        stop_running "$PID"
        echo "[cpe-pocket] 服务已停止 (PID: $PID)"
        exit 0
      else
        rm -f "$PIDFILE"
      fi
      ;;
  esac
fi

start_server || exit 1
am start -a android.intent.action.VIEW -d "$URL" >/dev/null 2>&1 || true
