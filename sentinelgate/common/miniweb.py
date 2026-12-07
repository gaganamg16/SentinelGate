"""miniweb: a tiny dependency-free asyncio HTTP/1.1 server + keep-alive client.

Why: the whole project runs with only numpy + scikit-learn installed.
Supports keep-alive, JSON helpers and Server-Sent Events (used by the live dashboard).
"""
import asyncio
import json
import urllib.parse
from dataclasses import dataclass, field

REASONS = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 401: "Unauthorized",
           403: "Forbidden", 404: "Not Found", 429: "Too Many Requests",
           500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable"}


@dataclass
class Request:
    method: str
    target: str          # raw path + query
    path: str
    query: dict
    headers: dict        # lower-case names
    header_names: list   # original order (used for client fingerprinting)
    body: bytes
    peer: str

    def json(self):
        try:
            return json.loads(self.body or b"{}")
        except ValueError:
            return {}


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    headers: dict = field(default_factory=dict)
    content_type: str = "application/json"

    @staticmethod
    def json(obj, status=200, headers=None):
        return Response(status, json.dumps(obj).encode(), dict(headers or {}))

    @staticmethod
    def html(text, status=200):
        return Response(status, text.encode(), {}, "text/html; charset=utf-8")

    def encode(self, keep_alive=True):
        lines = [f"HTTP/1.1 {self.status} {REASONS.get(self.status, 'OK')}",
                 f"Content-Type: {self.content_type}",
                 f"Content-Length: {len(self.body)}",
                 f"Connection: {'keep-alive' if keep_alive else 'close'}"]
        lines += [f"{k}: {v}" for k, v in self.headers.items()]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + self.body


class Stream:
    """Server-Sent Events response. `agen` is an async generator yielding str payloads."""

    def __init__(self, agen):
        self.agen = agen

    async def run(self, writer):
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                     b"Cache-Control: no-cache\r\nConnection: close\r\n\r\n")
        await writer.drain()
        async for chunk in self.agen:
            writer.write(f"data: {chunk}\n\n".encode())
            await writer.drain()


async def _serve_conn(reader, writer, handler):
    peer = (writer.get_extra_info("peername") or ("?", 0))[0]
    try:
        while True:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
                break
            lines = head.decode("latin-1").split("\r\n")
            try:
                method, target, _ = lines[0].split(" ", 2)
            except ValueError:
                break
            names, headers = [], {}
            for ln in lines[1:]:
                if not ln:
                    continue
                k, _, v = ln.partition(":")
                k = k.strip().lower()
                names.append(k)
                headers[k] = v.strip()
            n = int(headers.get("content-length", 0) or 0)
            body = await reader.readexactly(n) if n else b""
            u = urllib.parse.urlsplit(target)
            req = Request(method, target, u.path, dict(urllib.parse.parse_qsl(u.query)),
                          headers, names, body, peer)
            try:
                resp = await handler(req)
            except Exception as e:  # never kill the connection loop
                resp = Response.json({"error": "internal", "detail": str(e)}, 500)
            if isinstance(resp, Stream):
                await resp.run(writer)
                break
            keep = headers.get("connection", "").lower() != "close"
            writer.write(resp.encode(keep))
            await writer.drain()
            if not keep:
                break
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def serve(handler, host, port):
    server = await asyncio.start_server(lambda r, w: _serve_conn(r, w, handler), host, port,
                                        limit=2 ** 20, backlog=1024)
    return server


class HttpClient:
    """Minimal keep-alive HTTP client with a connection pool."""

    def __init__(self, host, port):
        self.host, self.port, self.idle = host, port, []

    async def request(self, method, target, headers=None, body=b"", timeout=15.0):
        headers = list(headers or [])
        if not any(k.lower() == "host" for k, _ in headers):
            headers.insert(0, ("Host", f"{self.host}:{self.port}"))
        if body:
            headers.append(("Content-Length", str(len(body))))
        raw = (f"{method} {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers)
               + "\r\n").encode("latin-1") + body
        for attempt in (0, 1):
            reused = bool(self.idle)
            if reused:
                r, w = self.idle.pop()
            else:
                r, w = await asyncio.wait_for(asyncio.open_connection(self.host, self.port), timeout)
            try:
                w.write(raw)
                await w.drain()
                head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout)
                lines = head.decode("latin-1").split("\r\n")
                status = int(lines[0].split(" ", 2)[1])
                hdrs = {}
                for ln in lines[1:]:
                    if ln:
                        k, _, v = ln.partition(":")
                        hdrs[k.strip().lower()] = v.strip()
                n = int(hdrs.get("content-length", 0) or 0)
                data = await asyncio.wait_for(r.readexactly(n), timeout) if n else b""
                if hdrs.get("connection", "keep-alive").lower() == "close" or len(self.idle) > 300:
                    w.close()
                else:
                    self.idle.append((r, w))
                return status, hdrs, data
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                w.close()
                if reused and attempt == 0:
                    continue
                raise
            except asyncio.TimeoutError:
                w.close()
                raise
