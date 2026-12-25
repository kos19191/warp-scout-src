#!/usr/bin/env python3
"""
TURN-клиент + проба WireGuard-хендшейка через TURN (этап 0 для обхода белых списков).

Зачем это нужно
---------------
В режиме «белых списков» мобильный оператор пропускает только TCP 80/443/22 к разрешённым
российским адресам, а UDP режет целиком. Значит WARP (UDP) напрямую недоступен, но его можно
дотянуть через TURN-релей разрешённого сервиса (VK Звонки/Teams, MAX, OK, Телемост, WB Stream):
TURN стоит на «белом» IP, принимает у нас ChannelData по TCP 443 и сам отправляет UDP пиру.

    телефон --TCP:443--> TURN (белый IP) --UDP:2408--> WARP endpoint --> интернет

Этот скрипт проверяет ровно одну вещь, от которой зависит вся схема:
**пускает ли конкретный TURN-релей UDP на 2408 (или другой порт) к Cloudflare и отвечает ли WARP.**

Использование
-------------
    # 1. Локальная проверка логики (без интернета): фейковый TURN + фейковый WARP
    python3 tools/fake_warp_endpoint.py --test-key --port 34575 &
    python3 tools/fake_turn.py --port 34590 --user u --pass p --allow-any-peer &
    python3 tools/turn_probe.py --turn tcp://127.0.0.1:34590 --user u --pass p \
        --peer 127.0.0.1:34575 --test-peer-key

    # 2. Настоящая проверка на живом релее (креды берутся из ссылки на звонок VK/Телемост
    #    тем же способом, что в vk-turn-proxy; сюда их можно передать руками)
    python3 tools/turn_probe.py --turn tcp://155.212.x.x:443 --user <turn_user> --pass <turn_pass> \
        --peer 162.159.192.1:2408 --wg-key <base64 приватного ключа WARP-аккаунта>

    # то же по UDP (если оператор пропускает UDP до белого IP)
    python3 tools/turn_probe.py --turn udp://155.212.x.x:3478 ...

Что означает вывод
------------------
    allocate ok         — релей выдал адрес (TURN жив и принимает наши креды)
    permission ok       — релей разрешил отправку на адрес WARP
    handshake response  — WARP ответил нашему ключу: схема «TURN → WARP» работает
    cookie reply        — WARP жив, но просит cookie (тоже «работает», просто под нагрузкой)
    тишина              — релей не пускает на этот адрес/порт, либо WARP молчит;
                          отличать по шагам выше и по --repeat

Зависимости: pip install cryptography (больше ничего).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import socket
import ssl
import struct
import sys
import threading
import time
from dataclasses import dataclass

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError:  # pragma: no cover
    sys.exit("Нужен пакет cryptography:  pip install --break-system-packages cryptography")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fake_warp_endpoint as fw  # примитивы BLAKE2s/X25519/ChaCha20 и константы WG

# ----------------------------------------------------------------- STUN/TURN

MAGIC = 0x2112A442
MAGIC_BYTES = struct.pack("!I", MAGIC)

# методы
M_BINDING = 0x001
M_ALLOCATE = 0x003
M_REFRESH = 0x004
M_SEND = 0x006
M_DATA = 0x007
M_CREATE_PERMISSION = 0x008
M_CHANNEL_BIND = 0x009

# классы
C_REQUEST = 0
C_INDICATION = 1
C_SUCCESS = 2
C_ERROR = 3

# атрибуты
A_MAPPED_ADDRESS = 0x0001
A_USERNAME = 0x0006
A_MESSAGE_INTEGRITY = 0x0008
A_ERROR_CODE = 0x0009
A_LIFETIME = 0x000D
A_CHANNEL_NUMBER = 0x000C
A_XOR_PEER_ADDRESS = 0x0012
A_DATA = 0x0013
A_REALM = 0x0014
A_NONCE = 0x0015
A_XOR_RELAYED_ADDRESS = 0x0016
A_REQUESTED_TRANSPORT = 0x0019
A_XOR_MAPPED_ADDRESS = 0x0020
A_FINGERPRINT = 0x8028

TRANSPORT_UDP = 17

# публичный ключ Cloudflare WARP (тот же, что в core/EndpointPool.kt)
WARP_PEER_PUBLIC = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="


def stun_type(method: int, msg_class: int) -> int:
    """Кодирование типа сообщения: method раскладывается в два «зубца» битов, класс — в два бита."""
    return ((method & 0x0F80) << 2) | ((method & 0x0070) << 1) | (method & 0x000F) | \
        ((msg_class & 0x2) << 7) | ((msg_class & 0x1) << 4)


def stun_type_decode(t: int) -> tuple[int, int]:
    method = (t & 0x000F) | ((t & 0x00E0) >> 1) | ((t & 0x3E00) >> 2)
    cls = ((t >> 7) & 0x2) | ((t >> 4) & 0x1)
    return method, cls


def pad4(b: bytes) -> bytes:
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


def attr(kind: int, value: bytes) -> bytes:
    return struct.pack("!HH", kind, len(value)) + pad4(value)


def long_term_key(user: str, realm: str, password: str) -> bytes:
    """RFC 5389 §15.4: key = MD5(username ":" realm ":" password)."""
    return hashlib.md5(f"{user}:{realm}:{password}".encode()).digest()


def build_message(method: int, cls: int, txid: bytes | None = None,
                  attrs: bytes = b"", key: bytes | None = None) -> bytes:
    """Собирает STUN-сообщение. MESSAGE-INTEGRITY считается по длине, включающей сам атрибут."""
    txid = txid or os.urandom(12)
    body = attrs
    if key is not None:
        # длина в заголовке при подсчёте MAC = всё, что уже есть + 24 байта (заголовок+значение MI)
        length_for_mac = len(body) + 24
        header = struct.pack("!HHI", stun_type(method, cls), length_for_mac, MAGIC) + txid
        mac = hmac.new(key, header + body, hashlib.sha1).digest()
        body = body + attr(A_MESSAGE_INTEGRITY, mac)
    header = struct.pack("!HHI", stun_type(method, cls), len(body), MAGIC) + txid
    return header + body


def parse_message(data: bytes) -> tuple[int, int, bytes, list[tuple[int, bytes]]]:
    if len(data) < 20:
        raise ValueError("STUN: короткое сообщение")
    t, length, magic = struct.unpack_from("!HHI", data, 0)
    if magic != MAGIC:
        raise ValueError("STUN: не совпал magic cookie")
    txid = data[8:20]
    attrs: list[tuple[int, bytes]] = []
    off = 20
    end = min(len(data), 20 + length)
    while off + 4 <= end:
        kind, alen = struct.unpack_from("!HH", data, off)
        off += 4
        value = data[off:off + alen]
        attrs.append((kind, value))
        off += alen + ((4 - alen % 4) % 4)
    return t, magic, txid, attrs


def get_attr(attrs, kind) -> bytes | None:
    for k, v in attrs:
        if k == kind:
            return v
    return None


def error_code(attrs) -> tuple[int, str]:
    v = get_attr(attrs, A_ERROR_CODE)
    if not v or len(v) < 4:
        return 0, ""
    code = (v[2] & 0x07) * 100 + v[3]
    reason = v[4:].decode("utf-8", "replace")
    return code, reason


def xor_address(ip: str, port: int) -> bytes:
    addr = socket.inet_aton(ip)
    xport = port ^ (MAGIC >> 16)
    xaddr = bytes(a ^ b for a, b in zip(addr, MAGIC_BYTES))
    return struct.pack("!BBH", 0, 0x01, xport) + xaddr


def parse_xor_address(v: bytes) -> tuple[str, int]:
    family = v[1]
    port = struct.unpack_from("!H", v, 2)[0] ^ (MAGIC >> 16)
    if family == 0x01:
        addr = bytes(a ^ b for a, b in zip(v[4:8], MAGIC_BYTES))
        return socket.inet_ntoa(addr), port
    raise ValueError(f"STUN: семейство адреса {family} не поддерживается")


def channel_data_header(channel: int, payload_len: int) -> bytes:
    return struct.pack("!HH", channel, payload_len)


CHANNEL = 0x4000  # первый допустимый номер канала (0x4000..0x7FFF)


# ------------------------------------------------------------------ TURN клиент

class TurnError(RuntimeError):
    pass


@dataclass
class TurnReply:
    code: int
    reason: str


class TurnClient:
    """Минимальный TURN-клиент: Allocate / CreatePermission / ChannelBind / ChannelData.

    Транспорт: TCP (по умолчанию — он и проходит белые списки), TLS или UDP.
    Поддерживаются long-term credentials: на 401 берём realm/nonce и повторяем запрос с
    MESSAGE-INTEGRITY. Больше для проверки схемы ничего не нужно.
    """

    def __init__(self, url: str, user: str = "", password: str = "",
                 timeout: float = 4.0, verbose: bool = True):
        scheme, _, hostport = url.partition("://")
        self.scheme = (scheme or "tcp").lower()
        host, _, port = hostport.rpartition(":")
        if not host:
            host, port = hostport, {"tcp": "3478", "udp": "3478", "tls": "5349"}.get(self.scheme, "3478")
        self.host = host.strip("[]")
        self.port = int(port)
        self.user = user
        self.password = password
        self.realm = ""
        self.nonce = ""
        self.timeout = timeout
        self.verbose = verbose
        self.sock: socket.socket | None = None
        self.channel: int | None = None
        self.peer: tuple[str, int] | None = None
        self.relayed: tuple[str, int] | None = None
        self._rx = bytearray()
        self._lock = threading.Lock()
        self._peer_sock: socket.socket | None = None
        self._rx_thread: threading.Thread | None = None
        self._pending: list[bytes] = []
        self._pending_lock = threading.Lock()
        self._closed = False

    # ------------------------------------------------------------- транспорт
    def connect(self):
        t0 = time.time()
        if self.scheme == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(self.timeout)
            s.connect((self.host, self.port))
        else:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            if self.scheme == "tls":
                ctx = ssl.create_default_context()
                # SNI — имя хоста; для проверки схемы можно отключить проверку сертификата
                s = ctx.wrap_socket(s, server_hostname=self.host)
            s.settimeout(self.timeout)
        self.sock = s
        self.log(f"connect {self.scheme}://{self.host}:{self.port} — {(time.time() - t0) * 1000:.0f} мс")

    def close(self):
        self._closed = True
        for s in (self.sock, self._peer_sock):
            try:
                if s:
                    s.close()
            except OSError:
                pass

    def log(self, msg: str):
        if self.verbose:
            print(f"  {msg}", flush=True)

    # ------------------------------------------------------------- приём
    def _recv_exact(self, n: int) -> bytes:
        assert self.sock is not None
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise TurnError("TURN закрыл соединение")
            buf += chunk
        return buf

    def _read_frame(self) -> tuple[str, bytes]:
        """Читает один кадр: STUN-сообщение или ChannelData (первый байт 0x40..0x7F)."""
        assert self.sock is not None
        if self.scheme == "udp":
            # В UDP границы сообщений задаёт сама датаграмма — резать поток нельзя.
            data = self.sock.recv(4096)
            if not data:
                raise TurnError("TURN закрыл сокет")
            if 0x40 <= data[0] <= 0x7F:
                ch, ln = struct.unpack_from("!HH", data, 0)
                return "channel", bytes([ch >> 8, ch & 0xFF]) + data[4:4 + ln]
            return "stun", data
        if not self._rx:
            head = self._recv_exact(1)
            self._rx += head
        first = self._rx[0]
        if 0x40 <= first <= 0x7F:
            need = 4
            while len(self._rx) < need:
                self._rx += self._recv_exact(need - len(self._rx))
            ch, ln = struct.unpack_from("!HH", self._rx, 0)
            total = 4 + ln + ((4 - ln % 4) % 4)
            while len(self._rx) < total:
                self._rx += self._recv_exact(total - len(self._rx))
            payload = bytes(self._rx[4:4 + ln])
            del self._rx[:total]
            return "channel", bytes([ch >> 8, ch & 0xFF]) + payload
        while len(self._rx) < 20:
            self._rx += self._recv_exact(20 - len(self._rx))
        length = struct.unpack_from("!H", self._rx, 2)[0]
        total = 20 + length
        while len(self._rx) < total:
            self._rx += self._recv_exact(total - len(self._rx))
        msg = bytes(self._rx[:total])
        del self._rx[:total]
        return "stun", msg

    # ------------------------------------------------------------- запросы
    def request(self, method: int, attrs: bytes = b"", retry_auth: bool = True) -> tuple[int, int, list]:
        """Отправляет запрос и ждёт ответ (success/error). Indications игнорируются."""
        key = long_term_key(self.user, self.realm, self.password) if self.realm else None
        txid = os.urandom(12)
        # Настоящий TURN требует USERNAME/REALM/NONCE в КАЖДОМ запросе после челленджа,
        # а не только в первом: без них сервер ответит 400 (или снова 401).
        auth = b""
        if self.realm and self.user:
            auth = attr(A_USERNAME, self.user.encode()) + \
                attr(A_REALM, self.realm.encode()) + \
                attr(A_NONCE, self.nonce.encode())
        msg = build_message(method, C_REQUEST, txid, auth + attrs, key)
        assert self.sock is not None
        if self.scheme == "udp":
            self.sock.send(msg)
        else:
            self.sock.sendall(msg)
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            kind, frame = self._read_frame()
            if kind == "channel":
                # данные от пира, пришедшие раньше ответа — складываем, не теряем
                with self._pending_lock:
                    self._pending.append(frame[2:])
                continue
            try:
                t, _magic, rtxid, rattrs = parse_message(frame)
            except ValueError:
                continue
            if rtxid != txid:
                continue
            m, cls = stun_type_decode(t)
            if m != method:
                continue
            if cls == C_ERROR:
                code, reason = error_code(rattrs)
                if code == 401 and retry_auth and self.user:
                    self.realm = (get_attr(rattrs, A_REALM) or b"").decode("utf-8", "replace")
                    self.nonce = (get_attr(rattrs, A_NONCE) or b"").decode("utf-8", "replace")
                    self.log(f"401 → realm={self.realm!r}, повторяю с MESSAGE-INTEGRITY")
                    return self.request(method, attrs, retry_auth=False)
                return code, cls, rattrs
            return 0, cls, rattrs
        raise TurnError(f"нет ответа на запрос method={method:#x} за {self.timeout} с")

    # ------------------------------------------------------------- операции
    def allocate(self) -> tuple[str, int]:
        attrs = attr(A_REQUESTED_TRANSPORT, struct.pack("!I", TRANSPORT_UDP))
        code, cls, rattrs = self.request(M_ALLOCATE, attrs)
        if code:
            raise TurnError(f"Allocate: {code} {error_code(rattrs)[1]}")
        relayed = get_attr(rattrs, A_XOR_RELAYED_ADDRESS)
        if not relayed:
            raise TurnError("Allocate: нет XOR-RELAYED-ADDRESS в ответе")
        self.relayed = parse_xor_address(relayed)
        life = get_attr(rattrs, A_LIFETIME)
        self.log(f"allocate ok: relayed={self.relayed[0]}:{self.relayed[1]}, "
                 f"lifetime={struct.unpack('!I', life)[0] if life else '?'} с")
        return self.relayed

    def refresh(self, lifetime: int = 600):
        code, _cls, rattrs = self.request(M_REFRESH, attr(A_LIFETIME, struct.pack("!I", lifetime)))
        if code:
            raise TurnError(f"Refresh: {code}")

    def create_permission(self, ip: str):
        attrs = attr(A_XOR_PEER_ADDRESS, xor_address(ip, 0))
        code, _cls, _r = self.request(M_CREATE_PERMISSION, attrs)
        if code:
            raise TurnError(f"CreatePermission {ip}: {code}")

    def channel_bind(self, ip: str, port: int, channel: int = CHANNEL):
        attrs = attr(A_CHANNEL_NUMBER, struct.pack("!HH", channel, 0)) + \
            attr(A_XOR_PEER_ADDRESS, xor_address(ip, port))
        code, _cls, _r = self.request(M_CHANNEL_BIND, attrs)
        if code:
            raise TurnError(f"ChannelBind {ip}:{port}: {code}")
        self.channel = channel
        self.peer = (ip, port)

    def send_channel(self, payload: bytes):
        assert self.sock is not None and self.channel is not None
        frame = channel_data_header(self.channel, len(payload)) + pad4(payload)
        if self.scheme == "udp":
            self.sock.send(frame)
        else:
            self.sock.sendall(frame)

    def recv_peer(self, timeout: float) -> tuple[str, int, bytes] | None:
        """Ждёт данные от пира: ChannelData (обычно) или Data indication."""
        with self._pending_lock:
            if self._pending:
                return (*self.peer, self._pending.pop(0))
        assert self.sock is not None
        self.sock.settimeout(timeout)
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                try:
                    kind, frame = self._read_frame()
                except socket.timeout:
                    return None
                if kind == "channel":
                    return (*self.peer, frame[2:])
                t, _m, _tx, attrs = parse_message(frame)
                m, cls = stun_type_decode(t)
                if m == M_DATA and cls == C_INDICATION:
                    peer = get_attr(attrs, A_XOR_PEER_ADDRESS)
                    data = get_attr(attrs, A_DATA) or b""
                    addr = parse_xor_address(peer) if peer else (self.peer or ("?", 0))
                    return (*addr, data)
            return None
        finally:
            self.sock.settimeout(self.timeout)


# ------------------------------------------------------------ WireGuard-инициация

def build_initiation(client_priv: bytes, peer_pub: bytes, sender_index: int) -> bytes:
    """Handshake Initiation (148 байт) — ровно как в core/Wg.kt, но на Python."""
    eph_priv = os.urandom(32)
    eph_pub = fw.public_of(eph_priv)
    client_pub = fw.public_of(client_priv)

    ck = fw.blake2s(fw.CONSTRUCTION)
    h = fw.blake2s(ck + fw.IDENTIFIER)
    h = fw.blake2s(h + peer_pub)
    h = fw.blake2s(h + eph_pub)
    ck, _ = fw.kdf_two(ck, eph_pub)
    ck, k = fw.kdf_two(ck, fw.dh(eph_priv, peer_pub))
    ct_static, h = fw.aead_seal(k, client_pub, h)
    ck, k = fw.kdf_two(ck, fw.dh(client_priv, peer_pub))
    ts = struct.pack("!QI", 0x400000000000000A + 1, int(time.time() * 1e9) & 0xFFFFFFFF)
    ct_ts, h = fw.aead_seal(k, ts, h)

    msg = bytearray()
    msg += struct.pack("<II", fw.TYPE_INITIATION, sender_index)
    msg += eph_pub
    msg += ct_static
    msg += ct_ts
    mac1 = fw.blake2s(bytes(msg), key=fw.blake2s(fw.LABEL_MAC1 + peer_pub), size=16)
    msg += mac1
    msg += b"\x00" * 16
    return bytes(msg)


def classify_response(pkt: bytes, sender_index: int) -> tuple[str, str]:
    """Что ответил WARP. Ответ должен нести наш sender index в receiver_index."""
    if len(pkt) < 4:
        return "malformed", f"{len(pkt)} байт"
    t = struct.unpack_from("<I", pkt, 0)[0]
    if t == fw.TYPE_RESPONSE and len(pkt) == fw.RESPONSE_LEN:
        receiver = struct.unpack_from("<I", pkt, 8)[0]
        if receiver != sender_index:
            return "mismatch", f"receiver_index={receiver:#x} != {sender_index:#x}"
        return "handshake response", "ответ на нашу инициацию"
    if t == fw.TYPE_COOKIE and len(pkt) == fw.COOKIE_MSG_LEN:
        return "cookie reply", "сервер под нагрузкой, но живой"
    return "чужой пакет", f"type={t:#x} len={len(pkt)}"


# ---------------------------------------------------------------------- проба

def probe_once(turn_url: str, user: str, password: str, peer_host: str, peer_port: int,
               peer_pub: bytes, wg_priv: bytes, timeout: float = 3.0,
               verbose: bool = False) -> dict:
    """Одна попытка: Allocate → Permission → ChannelBind → WG-инициация → ждём ответ.

    Возвращает словарь с полями kind/note/rtt_ms/relayed/t_alloc_ms/t_bind_ms — так и CLI,
    и selftest, и будущий Kotlin-тест говорят об одном и том же.
    """
    c = TurnClient(turn_url, user, password, timeout=timeout, verbose=verbose)
    result = {"kind": "error", "note": "", "rtt_ms": None, "relayed": None,
              "t_alloc_ms": None, "t_bind_ms": None, "bytes": 0}
    try:
        c.connect()
        t0 = time.time()
        result["relayed"] = c.allocate()
        result["t_alloc_ms"] = (time.time() - t0) * 1000
        t0 = time.time()
        c.create_permission(peer_host)
        c.channel_bind(peer_host, peer_port)
        result["t_bind_ms"] = (time.time() - t0) * 1000

        sender = int.from_bytes(os.urandom(4), "little")
        init = build_initiation(wg_priv, peer_pub, sender)
        t0 = time.time()
        c.send_channel(init)
        got = c.recv_peer(timeout)
        if not got:
            result["kind"] = "silence"
            result["note"] = f"нет ответа за {timeout:.1f} с"
            return result
        _ip, _port, payload = got
        result["rtt_ms"] = (time.time() - t0) * 1000
        result["bytes"] = len(payload)
        kind, note = classify_response(payload, sender)
        result["kind"] = kind
        result["note"] = note
        return result
    except Exception as e:  # noqa: BLE001 — прототип: причина важнее типа
        result["kind"] = "error"
        result["note"] = f"{e.__class__.__name__}: {e}"
        return result
    finally:
        c.close()


def probe(args) -> int:
    peer_host, _, peer_port = args.peer.rpartition(":")
    peer_port = int(peer_port or "2408")
    peer_host = peer_host.strip("[]")

    if args.test_peer_key:
        peer_pub = fw.public_of(fw.TEST_PEER_PRIV)
    elif args.peer_pub:
        peer_pub = base64.b64decode(args.peer_pub)
    else:
        peer_pub = base64.b64decode(WARP_PEER_PUBLIC)

    client_priv = base64.b64decode(args.wg_key) if args.wg_key else os.urandom(32)
    print(f"проба: TURN {args.turn} → пир {peer_host}:{peer_port}", flush=True)

    ok = 0
    for attempt in range(1, args.repeat + 1):
        r = probe_once(args.turn, args.user, args.password, peer_host, peer_port,
                       peer_pub, client_priv, timeout=args.timeout, verbose=args.verbose)
        relayed = r["relayed"]
        relay_txt = f"relayed={relayed[0]}:{relayed[1]}, " if relayed else ""
        if r["kind"] in ("handshake response", "cookie reply"):
            ok += 1
            print(f"[{attempt}] {r['kind']}: {r['note']}; {r['bytes']} байт; "
                  f"RTT {r['rtt_ms']:.0f} мс ({relay_txt}"
                  f"allocate {r['t_alloc_ms']:.0f} мс, bind {r['t_bind_ms']:.0f} мс)", flush=True)
        elif r["kind"] == "silence":
            print(f"[{attempt}] тишина: {relay_txt}"
                  f"allocate {r['t_alloc_ms']:.0f} мс, bind {r['t_bind_ms']:.0f} мс — "
                  f"релей не пускает на {peer_host}:{peer_port} или пир молчит", flush=True)
        else:
            print(f"[{attempt}] {r['kind']}: {r['note']}", flush=True)
        if attempt < args.repeat:
            time.sleep(args.pause)

    print(f"\nитог: {ok} из {args.repeat} попыток получили ответ WARP через TURN", flush=True)
    if ok:
        print("схема «TURN → WARP» на этом релее работает: WARP отвечает нашему ключу", flush=True)
        return 0
    print("ответа нет: смотреть шаги allocate/permission выше, менять релей/порт/сеть", flush=True)
    return 2


def main():
    ap = argparse.ArgumentParser(description="Проба WireGuard через TURN (обход белых списков)")
    ap.add_argument("--turn", required=True, help="tcp://host:443 | udp://host:3478 | tls://host:5349")
    ap.add_argument("--user", default="", help="TURN username (long-term credentials)")
    ap.add_argument("--pass", dest="password", default="", help="TURN password")
    ap.add_argument("--peer", default="162.159.192.1:2408", help="адрес WARP-эндпоинта")
    ap.add_argument("--wg-key", help="base64 приватного ключа WARP-аккаунта (иначе случайный)")
    ap.add_argument("--peer-pub", help="base64 публичного ключа пира (по умолчанию ключ Cloudflare WARP)")
    ap.add_argument("--test-peer-key", action="store_true",
                    help="взять ключ фейкового сервера (для локальной проверки с fake_warp_endpoint)")
    ap.add_argument("--repeat", type=int, default=1, help="сколько инициаций отправить")
    ap.add_argument("--pause", type=float, default=0.5, help="пауза между попытками, с")
    ap.add_argument("--timeout", type=float, default=3.0, help="таймаут ожидания, с")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    args.verbose = not args.quiet
    sys.exit(probe(args))


if __name__ == "__main__":
    main()
