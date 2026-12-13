#!/usr/bin/env python3
"""Local TLS camouflage and echo endpoints for CI's disposable REALITY server.

This fixture is test-only, listens on loopback and handles no production data.
"""
import socket
import ssl
import threading


def serve(port, handler):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('127.0.0.1', port))
        server.listen(16)
        while True:
            client, _ = server.accept()
            threading.Thread(target=handler, args=(client,), daemon=True).start()


def echo(client):
    try:
        with client:
            client.settimeout(10)
            while data := client.recv(65536):
                client.sendall(data)
    except OSError:
        pass


def tls(client):
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        # REALITY mirrors TLS handshake record sizes. Without ALPN, OpenSSL's encrypted
        # extensions are shorter than the ones REALITY emits and the handshake fails.
        context.set_alpn_protocols(['h2', 'http/1.1'])
        context.load_cert_chain('/tmp/xray-fixture.crt', '/tmp/xray-fixture.key')
        with context.wrap_socket(client, server_side=True) as stream:
            stream.settimeout(5)
            stream.recv(4096)
    except (OSError, ssl.SSLError):
        client.close()


threading.Thread(target=serve, args=(18181, echo), daemon=True).start()
serve(18443, tls)
