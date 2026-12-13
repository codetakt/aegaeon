#!/usr/bin/env bash
# Wait for the fixture process to serve /health on its own loopback listener.
set -eu
pid=$1
port=$2
deadline=$((SECONDS + $3))

while kill -0 "$pid" 2>/dev/null && ((SECONDS < deadline)); do
	if lsof -nP -a -p "$pid" -iTCP@127.0.0.1:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
		remaining=$((deadline - SECONDS))
		((remaining > 0)) || break
		if ((remaining > 10)); then
			remaining=10
		fi
		if status=$(curl -q --noproxy '*' --proto '=http' --connect-timeout 2 --max-time "$remaining" \
			-s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/health") && [[ $status == 200 ]]; then
			exit 0
		fi
	fi
	((SECONDS < deadline)) || break
	sleep 1
done
echo "[security] test server did not become healthy on its metrics listener" >&2
exit 1
