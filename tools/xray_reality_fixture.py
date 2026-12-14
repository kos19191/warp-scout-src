#!/usr/bin/env python3
"""Local TLS camouflage and echo endpoints for CI's disposable REALITY server.

This fixture is test-only, listens on loopback and handles no production data.
"""
import socket
import ssl
import threading


def log(message):
    # The fixture handles disposable test data only. Never log packet contents.
    print(message, flush=True)


def serve(port, handler):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('127.0.0.1', port))
        server.listen(16)
        while True:
            client, _ = server.accept()
            threading.Thread(target=handler, args=(client,), daemon=True).start()


def echo(client):
    log('echo: connected')
    try:
        with client:
            client.settimeout(10)
            while data := client.recv(65536):
                log(f'echo: received {len(data)} bytes')
                client.sendall(data)
    except OSError as error:
        log(f'echo: {type(error).__name__}')
    finally:
        log('echo: closed')


def tls(client):
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        # REALITY mirrors TLS handshake record sizes. Without ALPN, OpenSSL's encrypted
        # extensions are shorter than the ones REALITY emits and the handshake fails.
        context.set_alpn_protocols(['h2', 'http/1.1'])
        context.load_cert_chain('/tmp/xray-fixture.crt', '/tmp/xray-fixture.key')
        with context.wrap_socket(client, server_side=True) as stream:
            log(f'tls: handshake complete, ALPN={stream.selected_alpn_protocol()}')
            stream.settimeout(5)
            stream.recv(4096)
    except (OSError, ssl.SSLError) as error:
        log(f'tls: {type(error).__name__}: {error}')
        client.close()


threading.Thread(target=serve, args=(18181, echo), daemon=True).start()
serve(18443, tls)
