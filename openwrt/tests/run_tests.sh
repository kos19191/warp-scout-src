#!/bin/sh
# run_tests.sh — юнит + интеграция wilyscoutd (нужен gcc, python3).
# Запуск: sh tests/run_tests.sh   (из каталога openwrt/)
# PYTHON=/path/to/python — указать интерпретатор с cryptography.
set -e
cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"

echo "== сборка =="
make -C src all

echo
echo "== юнит-тесты (28 проверок) =="
./src/test_unit "${WS_VECTORS:-/tmp/ws_vectors.txt}"

if ! "$PYTHON" -c "import cryptography" 2>/dev/null; then
    echo
    echo "!! python3-cryptography не найден — интеграционные тесты пропущены."
    echo "   установка: python3 -m venv venv && venv/bin/pip install cryptography"
    exit 0
fi

echo
echo "== интеграция: фейковый WARP-сервер =="
PRIV=$("$PYTHON" -c "import base64;k=bytes([(i*2+1)%256 for i in range(32)])[:31]+b'\x00';print(base64.b64encode(k).decode())")
PORT1=34601
PORT2=34602

"$PYTHON" -u ../tools/fake_warp_endpoint.py --test-key --port $PORT1 >/tmp/ws_fk1.log 2>&1 &
FK1=$!
"$PYTHON" -u ../tools/fake_warp_endpoint.py --test-key --port $PORT2 --require-cookie >/tmp/ws_fk2.log 2>&1 &
FK2=$!
trap 'kill $FK1 $FK2 2>/dev/null || true' EXIT
sleep 1.2

PEER=$(grep -o 'peer PublicKey = [A-Za-z0-9+/=]*' /tmp/ws_fk1.log | awk '{print $4}')
if [ -z "$PEER" ]; then
    echo "!! фейковый сервер не поднялся:"; cat /tmp/ws_fk1.log
    exit 1
fi

echo
echo "== проба handshake (обычный режим) =="
./src/test_probe 127.0.0.1 $PORT1 "$PRIV" "$PEER"

echo
echo "== проба handshake (cookie-режим, повтор с mac2) =="
./src/test_probe 127.0.0.1 $PORT2 "$PRIV" "$PEER" expect-cookie

echo
echo "== сканер (2 живых + 1 мёртвый) =="
./src/test_scan "$PEER" "$PRIV" \
    127.0.0.1:$PORT1 127.0.0.1:$PORT2 127.0.0.1:1

echo
echo "== всё зелёное =="
