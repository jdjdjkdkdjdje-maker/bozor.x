#!/usr/bin/env bash
# BOZOR COPILOT boshqaruv skripti:  ./run.sh start|stop|restart|test|status|report
set -e
cd "$(dirname "$0")"
PORT="${PORT:-8040}"
PIDF="data/server.pid"

pid() { [ -f "$PIDF" ] && cat "$PIDF" 2>/dev/null || true; }

case "${1:-start}" in
  start)
    if [ -n "$(pid)" ] && kill -0 "$(pid)" 2>/dev/null; then echo "ishlayapti (pid $(pid)) :$PORT"; exit 0; fi
    mkdir -p data log
    # setsid — jarayon qobiq (session) dan ajratiladi, shunda terminal yopilsa ham yashaydi
    setsid nohup python3 server.py --port "$PORT" > log/server.log 2>&1 < /dev/null &
    sleep 1.5
    echo "yoqildi: http://localhost:$PORT  (pid $(pid))"
    tail -n 4 log/server.log || true
    ;;
  stop)
    if [ -n "$(pid)" ]; then kill "$(pid)" && echo "to'xtatildi ($(pid))"; else echo "ishlamayapti"; fi
    ;;
  restart) "$0" stop || true; sleep 0.5; "$0" start ;;
  status)
    if [ -n "$(pid)" ] && kill -0 "$(pid)" 2>/dev/null; then
      echo "OK — pid $(pid), port $PORT"
      curl -s "http://127.0.0.1:$PORT/api/orchestrator" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(f"  scope nishonlari: {d[\'scope_count\']} | imzolangan: {d[\'signed\']} | topilmalar: {d[\'findings\']} | gate: {d[\'gate\']}")'
    else echo "to'xtagan"; fi
    ;;
  test) python3 server.py --selftest ;;
  report) python3 server.py --report --out report/report.md; echo "→ report/report.md" ;;
  *) echo "ishlatish: ./run.sh start|stop|restart|status|test|report"; exit 1 ;;
esac
