"""Scripted Gemini HTTP responses for loopback-only tests."""
from collections import deque
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
from threading import Thread
from time import sleep
from types import SimpleNamespace
from unittest.mock import patch


@contextmanager
def fake_gemini(*responses):
    """Serve (status, JSON value or raw bytes[, delay]) replies in request order."""
    remaining = deque(responses)
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers['Content-Length'])
            headers = {name.lower(): value for name, value in self.headers.items()}
            requests.append((self.path, headers, self.rfile.read(size)))
            status, body, *delay = remaining.popleft() if remaining else (500, {'unexpected': True})
            if delay:
                sleep(delay[0])
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                # The timeout fixture disconnects before receiving its reply.
                pass

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        address = server.server_address
        connect = socket.socket.connect
        getaddrinfo = socket.getaddrinfo

        def local_connect(client, destination):
            if destination != address:
                raise AssertionError(f'Unexpected test socket destination: {destination!r}')
            return connect(client, destination)

        def local_getaddrinfo(host, port, *args, **kwargs):
            if (host, port) != address:
                raise AssertionError(f'Unexpected test address lookup: {(host, port)!r}')
            return getaddrinfo(host, port, *args, **kwargs)

        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        worker.start()
        try:
            with patch.object(socket.socket, 'connect', local_connect), \
                    patch.object(socket, 'getaddrinfo', local_getaddrinfo):
                yield SimpleNamespace(url=f'http://127.0.0.1:{server.server_port}', requests=requests)
        finally:
            server.shutdown()
            worker.join()


def patch_response(files, explanation='Use the named export.'):
    """Build a Gemini envelope around patch JSON or a raw model text reply."""
    body = files if isinstance(files, str) else json.dumps({'files': files, 'explanation': explanation})
    return {'candidates': [{'content': {'parts': [{'text': body}]}}]}
