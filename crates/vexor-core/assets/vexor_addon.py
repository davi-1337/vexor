"""
Vexor bridge addon for mitmproxy.

Streams every HTTP/WebSocket flow to the Vexor engine over a local TCP socket
(newline-delimited JSON) and lets the engine:

  * intercept, edit, forward or drop requests and responses,
  * push match & replace rules applied on the wire,
  * add / remove listening proxy ports at runtime (one per managed browser,
    which is how Vexor attributes every request to the browser that sent it).

The addon is written to disk and loaded by the engine automatically; it is not
meant to be run by hand. If the engine goes away, mitmproxy shuts down so no
orphaned proxy keeps holding the ports.
"""

import asyncio
import base64
import json
import os
import re
import time
import uuid

from mitmproxy import ctx, http

PROTOCOL_VERSION = 1


def _b64(data):
    if data is None:
        return None
    return base64.b64encode(data).decode("ascii")


def _unb64(data):
    if not data:
        return b""
    return base64.b64decode(data)


def _s(b):
    if isinstance(b, bytes):
        return b.decode("utf-8", "replace")
    return str(b)


def _headers(h):
    return [[_s(k), _s(v)] for k, v in h.fields]


def _mk_headers(pairs):
    return http.Headers([(str(k).encode("utf-8"), str(v).encode("utf-8")) for k, v in pairs])


def _listen_port(flow):
    try:
        mode = flow.client_conn.proxy_mode
        port = mode.listen_port()
        return port
    except Exception:
        return None


def _ser_request(flow):
    r = flow.request
    peer = flow.client_conn.peername
    return {
        "id": flow.id,
        "scheme": r.scheme,
        "host": r.host,
        "port": r.port,
        "method": r.method,
        "path": r.path,
        "http_version": r.http_version,
        "headers": _headers(r.headers),
        "body": _b64(r.raw_content),
        "ts": r.timestamp_start or time.time(),
        "client": f"{peer[0]}:{peer[1]}" if peer else None,
        "listen_port": _listen_port(flow),
        "is_websocket": False,
    }


def _ser_response(flow):
    r = flow.response
    return {
        "status": r.status_code,
        "reason": r.reason,
        "http_version": r.http_version,
        "headers": _headers(r.headers),
        "body": _b64(r.raw_content),
        "ts_start": r.timestamp_start,
        "ts_end": r.timestamp_end or time.time(),
    }


class MatchReplace:
    """Applies engine-provided match & replace rules to requests/responses."""

    def __init__(self):
        self.rules = []

    def set(self, rules):
        compiled = []
        for rule in rules or []:
            if not rule.get("enabled", True):
                continue
            pattern = rule.get("pattern") or ""
            try:
                rx = re.compile(pattern if rule.get("regex") else re.escape(pattern)) if pattern else None
            except re.error:
                continue
            compiled.append((rule.get("target", "req_header"), rx, rule.get("replace") or ""))
        self.rules = compiled

    @staticmethod
    def _headers(msg, rx, repl):
        lines = [f"{_s(k)}: {_s(v)}" for k, v in msg.headers.fields]
        if rx is None:
            if repl:
                lines.append(repl)
        else:
            lines = [rx.sub(repl, line) for line in lines]
            lines = [line for line in lines if line.strip()]
        pairs = []
        for line in lines:
            if ":" in line:
                k, v = line.split(":", 1)
                pairs.append((k.strip(), v.strip()))
        msg.headers = _mk_headers(pairs)

    @staticmethod
    def _body(msg, rx, repl):
        if rx is None:
            return
        try:
            text = msg.get_text(strict=False)
        except Exception:
            return
        if text is None:
            return
        msg.text = rx.sub(repl, text)

    def apply_request(self, flow):
        for target, rx, repl in self.rules:
            if target == "req_header":
                self._headers(flow.request, rx, repl)
            elif target == "req_body":
                self._body(flow.request, rx, repl)
            elif target == "req_first_line" and rx is not None:
                r = flow.request
                line = rx.sub(repl, f"{r.method} {r.path} {r.http_version}")
                parts = line.split(" ")
                if len(parts) >= 2:
                    r.method = parts[0]
                    r.path = parts[1]

    def apply_response(self, flow):
        for target, rx, repl in self.rules:
            if target == "resp_header":
                self._headers(flow.response, rx, repl)
            elif target == "resp_body":
                self._body(flow.response, rx, repl)


class Vexor:
    def __init__(self):
        self.writer = None
        self.pending = {}
        self.intercept_requests = False
        self.intercept_responses = False
        self.mr = MatchReplace()
        self.ever_connected = False
        self._task = None

    # ------------------------------------------------------------------ setup
    def load(self, loader):
        loader.add_option("vexor_bridge", str, "", "host:port of the Vexor engine bridge socket")

    async def running(self):
        if not ctx.options.vexor_bridge:
            ctx.log.warn("vexor: no vexor_bridge option set, running standalone")
            return
        self._task = asyncio.ensure_future(self._connect_loop())

    async def _connect_loop(self):
        host, port = ctx.options.vexor_bridge.rsplit(":", 1)
        deadline = time.time() + 20
        while True:
            try:
                reader, writer = await asyncio.open_connection(host, int(port))
            except OSError:
                if not self.ever_connected and time.time() > deadline:
                    ctx.log.error("vexor: engine bridge unreachable, shutting down")
                    ctx.master.shutdown()
                    return
                await asyncio.sleep(0.25)
                continue
            self.writer = writer
            self.ever_connected = True
            self._send({"type": "hello", "pid": os.getpid(), "protocol": PROTOCOL_VERSION})
            try:
                await self._read_loop(reader)
            except Exception as e:  # noqa
                ctx.log.warn(f"vexor: bridge read error: {e!r}")
            self.writer = None
            for fut in list(self.pending.values()):
                if not fut.done():
                    fut.set_result({"action": "forward"})
            self.pending.clear()
            ctx.log.warn("vexor: engine disconnected, shutting down proxy")
            ctx.master.shutdown()
            return

    async def _read_loop(self, reader):
        while True:
            line = await reader.readline()
            if not line:
                return
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            self._handle(msg)

    def _handle(self, msg):
        kind = msg.get("type")
        if kind == "config":
            if "intercept_requests" in msg:
                self.intercept_requests = bool(msg["intercept_requests"])
            if "intercept_responses" in msg:
                self.intercept_responses = bool(msg["intercept_responses"])
            if "match_replace" in msg:
                self.mr.set(msg["match_replace"])
            if msg.get("modes"):
                modes = list(msg["modes"])
                if list(ctx.options.mode) != modes:
                    try:
                        ctx.options.update(mode=modes)
                    except Exception as e:  # noqa
                        self._send({"type": "log", "level": "error", "msg": f"failed to set modes: {e}"})
            if "ignore_hosts" in msg:
                try:
                    ctx.options.update(ignore_hosts=list(msg["ignore_hosts"]))
                except Exception as e:  # noqa
                    self._send({"type": "log", "level": "error", "msg": f"bad ignore_hosts: {e}"})
        elif kind == "resume":
            fut = self.pending.pop(msg.get("rid"), None)
            if fut is not None and not fut.done():
                fut.set_result(msg)

    def _send(self, obj):
        w = self.writer
        if w is None:
            return
        try:
            w.write(json.dumps(obj, separators=(",", ":")).encode("utf-8") + b"\n")
        except Exception:
            pass

    async def _ask(self, payload):
        if self.writer is None:
            return {"action": "forward"}
        rid = uuid.uuid4().hex
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        payload["rid"] = rid
        self._send(payload)
        return await fut

    # ------------------------------------------------------------------ hooks
    async def request(self, flow: http.HTTPFlow):
        self.mr.apply_request(flow)
        if self.intercept_requests and self.writer is not None:
            res = await self._ask({"type": "intercept", "phase": "request", "flow": _ser_request(flow)})
            action = res.get("action", "forward")
            if action == "drop":
                flow.kill()
                self._send({"type": "error", "id": flow.id, "msg": "dropped by user"})
                return
            edited = res.get("request")
            if edited:
                r = flow.request
                r.method = edited.get("method", r.method)
                if edited.get("scheme"):
                    r.scheme = edited["scheme"]
                if edited.get("host"):
                    r.host = edited["host"]
                if edited.get("port"):
                    r.port = int(edited["port"])
                r.path = edited.get("path", r.path)
                if edited.get("http_version"):
                    r.http_version = edited["http_version"]
                if "headers" in edited:
                    r.headers = _mk_headers(edited["headers"])
                if "body" in edited:
                    r.raw_content = _unb64(edited["body"])
                flow.metadata["vexor_edited"] = True
        payload = {"type": "request", "flow": _ser_request(flow)}
        if flow.metadata.get("vexor_edited"):
            payload["edited"] = True
        self._send(payload)

    async def response(self, flow: http.HTTPFlow):
        self.mr.apply_response(flow)
        if self.intercept_responses and self.writer is not None:
            res = await self._ask({
                "type": "intercept",
                "phase": "response",
                "flow": _ser_request(flow),
                "response": _ser_response(flow),
            })
            action = res.get("action", "forward")
            if action == "drop":
                flow.kill()
                self._send({"type": "error", "id": flow.id, "msg": "response dropped by user"})
                return
            edited = res.get("response")
            if edited:
                r = flow.response
                if "status" in edited:
                    r.status_code = int(edited["status"])
                if "reason" in edited:
                    r.reason = edited["reason"]
                if "headers" in edited:
                    r.headers = _mk_headers(edited["headers"])
                if "body" in edited:
                    r.raw_content = _unb64(edited["body"])
        self._send({"type": "response", "id": flow.id, "response": _ser_response(flow)})

    def error(self, flow: http.HTTPFlow):
        msg = flow.error.msg if flow.error else "unknown error"
        self._send({"type": "error", "id": flow.id, "msg": msg})

    def websocket_start(self, flow: http.HTTPFlow):
        self._send({"type": "ws_start", "id": flow.id})

    def websocket_message(self, flow: http.HTTPFlow):
        m = flow.websocket.messages[-1]
        self._send({
            "type": "ws_message",
            "id": flow.id,
            "from_client": m.from_client,
            "is_text": m.is_text,
            "content": _b64(m.content),
            "ts": m.timestamp,
        })

    def websocket_end(self, flow: http.HTTPFlow):
        ws = flow.websocket
        self._send({"type": "ws_end", "id": flow.id, "code": ws.close_code, "reason": ws.close_reason})

    def tls_failed_client(self, data):
        sni = data.context.client.sni or "?"
        self._send({
            "type": "log",
            "level": "warn",
            "msg": f"client TLS handshake failed for {sni} (client does not trust the Vexor CA?)",
        })


addons = [Vexor()]
