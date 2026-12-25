#!/usr/bin/env python3
"""
Мини-TURN-сервер для проверки клиента без интернета (и для CI).

Умеет ровно то, что нужно прототипу обхода белых списков:
    Allocate (с long-term credentials и 401-челленджем), Refresh,
    CreatePermission, ChannelBind, ChannelData в обе стороны.
Не умеет (намеренно): TLS-терминацию, TCP-аллокации (RFC 6062), IPv6, квоты,
FINGERPRINT-проверку. Это инструмент проверки, а не продакшн-релей.

    python3 tools/fake_turn.py --port 34590 --user u --pass p --allow-any-peer
    python3 tools/turn_probe.py --turn tcp://127.0.0.1:34590 --user u --pass p \
        --peer 127.0.0.1:34575 --test-peer-key

Сервер релеит ChannelData в настоящий UDP-сокет, поэтому его можно ставить перед
`fake_warp_endpoint.py` и получать полный путь: клиент → TURN(TCP) → WARP(UDP).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from turn_probe import (  # общий код STUN — один источник правды
    A_CHANNEL_NUMBER, A_DATA, A_ERROR_CODE, A_LIFETIME, A_MESSAGE_INTEGRITY, A_NONCE,
    A_REALM, A_REQUESTED_TRANSPORT, A_USERNAME, A_XOR_MAPPED_ADDRESS, A_XOR_PEER_ADDRESS,
    A_XOR_RELAYED_ADDRESS, C_ERROR, C_INDICATION, C_REQUEST, C_SUCCESS, CHANNEL, M_ALLOCATE,
    M_CHANNEL_BIND, M_CREATE_PERMISSION, M_DATA, M_REFRESH, MAGIC, attr, build_message,
    channel_data_header, error_code, get_attr, long_term_key, pad4, parse_message,
    parse_xor_address, stun_type, stun_type_decode, xor_address,
)

DEFAULT_LIFETIME = 600


class Connection(threading.Thread):
    """Одно TCP-соединение = одна аллокация (как у настоящего TURN)."""

    def __init__(self, sock: socket.socket, addr, server: "FakeTurn"):
        super().__init__(daemon=True)
        self.sock = sock
        self.addr = addr
        self.server = server
        self.allocated = False
        self.permissions: set[str] = set()
        self.channels: dict[int, tuple[str, int]] = {}
        self.udp: socket.socket | None = None
        self.rx = bytearray()
        self.closed = False

    # ------------------------------------------------------------- чтение
    def _recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("клиент закрыл соединение")
            buf += chunk
        return buf

    def _read_frame(self) -> tuple[str, bytes]:
        if not self.rx:
            self.rx += self._recv_exact(1)
        if 0x40 <= self.rx[0] <= 0x7F:
            while len(self.rx) < 4:
                self.rx += self._recv_exact(4 - len(self.rx))
            ch, ln = struct.unpack_from("!HH", self.rx, 0)
            total = 4 + ln + ((4 - ln % 4) % 4)
            while len(self.rx) < total:
                self.rx += self._recv_exact(total - len(self.rx))
            payload = bytes(self.rx[4:4 + ln])
            del self.rx[:total]
            return "channel:" + str(ch), payload
        while len(self.rx) < 20:
            self.rx += self._recv_exact(20 - len(self.rx))
        length = struct.unpack_from("!H", self.rx, 2)[0]
        total = 20 + length
        while len(self.rx) < total:
            self.rx += self._recv_exact(total - len(self.rx))
        msg = bytes(self.rx[:total])
        del self.rx[:total]
        return "stun", msg

    # ------------------------------------------------------------- проверка MAC
    def _check_integrity(self, raw: bytes, attrs) -> bool:
        mi = get_attr(attrs, A_MESSAGE_INTEGRITY)
        if mi is None:
            return False
        mi_off = raw.find(struct.pack("!HH", A_MESSAGE_INTEGRITY, 20))
        if mi_off < 0:
            return False
        length_for_mac = mi_off + 24 - 20
        header = raw[:2] + struct.pack("!H", length_for_mac) + raw[4:20]
        key = long_term_key(self.server.user, self.server.realm, self.server.password)
        expect = hmac.new(key, header + raw[20:mi_off], hashlib.sha1).digest()
        return hmac.compare_digest(expect, mi)

    # ------------------------------------------------------------- отправка
    def _send(self, data: bytes):
        try:
            self.sock.sendall(data)
        except OSError:
            self.closed = True

    def _reply(self, method: int, cls: int, txid: bytes, attrs: bytes = b"",
               with_integrity: bool = True):
        key = None
        if with_integrity:
            key = long_term_key(self.server.user, self.server.realm, self.server.password)
        msg = build_message(method, cls, txid, attrs, key)
        # build_message ставит MESSAGE-INTEGRITY последним — для ответа этого достаточно
        self._send(msg)

    def _error(self, method: int, txid: bytes, code: int, reason: str, extra: bytes = b""):
        err = struct.pack("!HBB", 0, code // 100, code % 100) + reason.encode()
        attrs = attr(A_ERROR_CODE, err) + extra
        self._reply(method, C_ERROR, txid, attrs)

    def _challenge(self, method: int, txid: bytes):
        extra = attr(A_REALM, self.server.realm.encode()) + \
            attr(A_NONCE, self.server.nonce.encode())
        self._error(method, txid, 401, "Unauthorized", extra)

    # ------------------------------------------------------------- UDP-релей
    def _ensure_udp(self) -> socket.socket:
        if self.udp is None:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1" if self.server.host in ("0.0.0.0", "") else self.server.host, 0))
            self.udp.settimeout(0.2)
            threading.Thread(target=self._udp_reader, daemon=True).start()
        return self.udp

    def _udp_reader(self):
        """Ответы пира → ChannelData клиенту."""
        assert self.udp is not None
        while not self.closed:
            try:
                data, peer = self.udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            for ch, (ip, port) in list(self.channels.items()):
                if (ip, port) == peer:
                    self._send(channel_data_header(ch, len(data)) + pad4(data))
                    break

    # ------------------------------------------------------------- обработка
    def handle(self, raw: bytes):
        t, _m, txid, attrs = parse_message(raw)
        method, cls = stun_type_decode(t)
        if cls != C_REQUEST:
            return
        name = {
            M_ALLOCATE: "Allocate", M_REFRESH: "Refresh", M_CREATE_PERMISSION: "CreatePermission",
            M_CHANNEL_BIND: "ChannelBind",
        }.get(method, f"method {method:#x}")

        if not self._check_integrity(raw, attrs):
            if not get_attr(attrs, A_USERNAME):
                print(f"  {self.addr}: {name} без учётных данных → 401", flush=True)
                self._challenge(method, txid)
                return
            if get_attr(attrs, A_USERNAME) != self.server.user.encode():
                print(f"  {self.addr}: {name} с чужим username → 401", flush=True)
                self._challenge(method, txid)
                return
            print(f"  {self.addr}: {name} с неверным MESSAGE-INTEGRITY → 401", flush=True)
            self._challenge(method, txid)
            return

        if method == M_ALLOCATE:
            relay = self._ensure_udp()
            self.allocated = True
            mapped = attr(A_XOR_MAPPED_ADDRESS, xor_address(*self.addr[:2]))
            relayed = attr(A_XOR_RELAYED_ADDRESS, xor_address(*relay.getsockname()[:2]))
            life = attr(A_LIFETIME, struct.pack("!I", DEFAULT_LIFETIME))
            self._reply(method, C_SUCCESS, txid, relayed + mapped + life)
            print(f"  {self.addr}: Allocate ok → relayed {relay.getsockname()}", flush=True)
            return

        if not self.allocated:
            self._error(method, txid, 437, "Allocation Mismatch")
            return

        if method == M_REFRESH:
            life = get_attr(attrs, A_LIFETIME)
            value = struct.unpack("!I", life)[0] if life else DEFAULT_LIFETIME
            self._reply(method, C_SUCCESS, txid, attr(A_LIFETIME, struct.pack("!I", value)))
            return

        if method == M_CREATE_PERMISSION:
            peer = get_attr(attrs, A_XOR_PEER_ADDRESS)
            if not peer:
                self._error(method, txid, 400, "Bad Request")
                return
            ip, _port = parse_xor_address(peer)
            if not self.server.peer_allowed(ip):
                self._error(method, txid, 403, "Forbidden")
                print(f"  {self.addr}: CreatePermission {ip} запрещён настройками", flush=True)
                return
            self.permissions.add(ip)
            self._reply(method, C_SUCCESS, txid)
            print(f"  {self.addr}: permission {ip} ok", flush=True)
            return

        if method == M_CHANNEL_BIND:
            ch_raw = get_attr(attrs, A_CHANNEL_NUMBER)
            peer = get_attr(attrs, A_XOR_PEER_ADDRESS)
            if not ch_raw or not peer:
                self._error(method, txid, 400, "Bad Request")
                return
            ch = struct.unpack_from("!H", ch_raw, 0)[0]
            ip, port = parse_xor_address(peer)
            if not self.server.peer_allowed(ip):
                self._error(method, txid, 403, "Forbidden")
                return
            self._ensure_udp()
            self.channels[ch] = (ip, port)
            self.permissions.add(ip)
            self._reply(method, C_SUCCESS, txid)
            print(f"  {self.addr}: ChannelBind {ch:#x} → {ip}:{port}", flush=True)
            return

        self._error(method, txid, 400, "Bad Request")

    def run(self):
        try:
            while not self.closed:
                kind, frame = self._read_frame()
                if kind == "stun":
                    self.handle(frame)
                    continue
                ch = int(kind.split(":", 1)[1])
                peer = self.channels.get(ch)
                udp = self._ensure_udp()
                if peer is None:
                    continue
                if not self.server.peer_allowed(peer[0]):
                    continue
                udp.sendto(frame, peer)
        except (ConnectionError, OSError, ValueError) as e:
            if not self.closed:
                print(f"  {self.addr}: соединение закрыто ({e})", flush=True)
        finally:
            self.closed = True
            for s in (self.sock, self.udp):
                try:
                    if s:
                        s.close()
                except OSError:
                    pass


class FakeTurn:
    def __init__(self, host: str, port: int, user: str, password: str,
                 allow_any_peer: bool, allow_hosts: list[str]):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.realm = "warpscout"
        self.nonce = os.urandom(8).hex()
        self.allow_any_peer = allow_any_peer
        self.allow_hosts = set(allow_hosts)

    def peer_allowed(self, ip: str) -> bool:
        if self.allow_any_peer or not self.allow_hosts:
            return True
        return ip in self.allow_hosts

    def start(self, port: int | None = None) -> int:
        """Поднимает слушающий сокет в фоновом потоке; возвращает настоящий порт."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port if port is None else port))
        srv.listen(16)
        self.srv = srv
        self.port = srv.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self.port

    def _accept_loop(self):
        while True:
            try:
                conn, addr = self.srv.accept()
            except OSError:
                return
            print(f"подключение {addr}", flush=True)
            Connection(conn, addr, self).start()

    def serve(self):
        self.start()
        self.port = self.srv.getsockname()[1]
        print(f"TURN слушает tcp://{self.host}:{self.port} "
              f"(realm={self.realm}, user={self.user})", flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nостановлен", flush=True)


def _warp_loop(server, sock):
    while True:
        try:
            data, addr = sock.recvfrom(2048)
        except OSError:
            return
        reply = server.handle(data, addr)
        if reply:
            sock.sendto(reply, addr)


def selftest() -> int:
    """Проверка без интернета и без фоновых процессов: STUN-типы, XOR-адрес, полный путь.

    Полный путь — это «клиент → TURN(TCP) → UDP-пир»: ровно та схема, которой мы обходим
    белые списки, только пиром выступает фейковый WARP-эндпоинт.
    """
    import fake_warp_endpoint as fw
    from turn_probe import probe_once

    failures: list[str] = []

    for method in (M_ALLOCATE, M_REFRESH, M_CREATE_PERMISSION, M_CHANNEL_BIND, M_DATA):
        for cls in (C_REQUEST, C_INDICATION, C_SUCCESS, C_ERROR):
            if stun_type_decode(stun_type(method, cls)) != (method, cls):
                failures.append(f"тип STUN: method={method:#x} class={cls} не декодируется обратно")
    for ip, port in (("1.2.3.4", 2408), ("162.159.192.1", 65535), ("127.0.0.1", 1)):
        if parse_xor_address(xor_address(ip, port)) != (ip, port):
            failures.append(f"XOR-адрес: {ip}:{port} не восстанавливается")

    warp = fw.FakeWarpServer(fw.TEST_PEER_PRIV, verbose=False)
    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    usock.bind(("127.0.0.1", 0))
    warp_port = usock.getsockname()[1]
    threading.Thread(target=_warp_loop, args=(warp, usock), daemon=True).start()

    turn = FakeTurn("127.0.0.1", 0, "u", "p", True, [])
    port = turn.start(0)
    peer_pub = fw.public_of(fw.TEST_PEER_PRIV)

    r = probe_once(f"tcp://127.0.0.1:{port}", "u", "p", "127.0.0.1", warp_port,
                   peer_pub, os.urandom(32), timeout=2.0)
    if r["kind"] not in ("handshake response", "cookie reply"):
        failures.append(f"полный путь: ожидали handshake response, получили {r['kind']} ({r['note']})")
    else:
        print(f"  полный путь: {r['kind']}, RTT {r['rtt_ms']:.0f} мс через TURN", flush=True)

    bad = probe_once(f"tcp://127.0.0.1:{port}", "u", "wrong", "127.0.0.1", warp_port,
                     peer_pub, os.urandom(32), timeout=2.0)
    if bad["kind"] != "error" or "401" not in bad["note"]:
        failures.append(f"неверный пароль: ожидали 401, получили {bad['kind']} ({bad['note']})")
    else:
        print(f"  неверный пароль: {bad['note']}", flush=True)

    refused = probe_once(f"tcp://127.0.0.1:{port}", "u", "p", "127.0.0.1", 9,  # никто не слушает
                         peer_pub, os.urandom(32), timeout=1.0)
    if refused["kind"] != "silence":
        failures.append(f"мёртвый пир: ожидали silence, получили {refused['kind']} ({refused['note']})")
    else:
        print("  мёртвый пир: тишина (как и должно быть)", flush=True)

    usock.close()
    try:
        turn.srv.close()
    except OSError:
        pass

    print(("ok" if not failures else "ПРОВАЛ"), flush=True)
    for f in failures:
        print(f"  - {f}", flush=True)
    return 0 if not failures else 1


def main():
    ap = argparse.ArgumentParser(description="Мини-TURN-сервер для проверки клиента")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=34590)
    ap.add_argument("--user", default="user")
    ap.add_argument("--pass", dest="password", default="pass")
    ap.add_argument("--allow-any-peer", action="store_true",
                    help="разрешить релеить на любой адрес (по умолчанию — тоже разрешено)")
    ap.add_argument("--allow-host", action="append", default=[],
                    help="ограничить пиров списком IP (можно несколько раз)")
    ap.add_argument("--selftest", action="store_true",
                    help="проверить себя: STUN-типы, XOR-адрес и полный путь TURN → WG-хендшейк")
    args = ap.parse_args()
    if args.selftest:
        sys.exit(selftest())
    FakeTurn(args.host, args.port, args.user, args.password,
             args.allow_any_peer, args.allow_host).serve()


if __name__ == "__main__":
    main()
