"""Shared HTTP framing for the dashboard and the agent's admin routes."""
import json
import re

MAX_ADMIN_BODY = 256 * 1024


class RequestError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def request_length(handler, maximum=MAX_ADMIN_BODY):
    headers = handler.headers
    lengths = headers.get_all('Content-Length', [])
    if headers.get_all('Transfer-Encoding') or len(lengths) > 1:
        raise RequestError(400, 'invalid request framing')
    if not lengths:
        return 0
    raw = lengths[0]
    if not re.fullmatch(r'[0-9]+', raw):
        raise RequestError(400, 'invalid content length')
    length = raw.lstrip('0') or '0'
    if len(length) > len(str(maximum)) or int(length) > maximum:
        raise RequestError(413, 'body too large')
    return int(length)


def read_body(handler, length):
    try:
        body = handler.rfile.read(length)
    except OSError:
        raise RequestError(408, 'could not read request body') from None
    if len(body) != length:
        raise RequestError(400, 'incomplete request body')
    return body


def response(handler, status, value=None, *, headers=(), data=None):
    if data is None:
        data = b'' if value is None else json.dumps(value, allow_nan=False).encode()
        headers = [('Content-Type', 'application/json'), *headers]
    handler.send_response(status)
    for name, value in headers:
        handler.send_header(name, value)
    handler.send_header('Content-Length', str(len(data)))
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('Referrer-Policy', 'no-referrer')
    handler.end_headers()
    if data and handler.command != 'HEAD':
        handler.wfile.write(data)
