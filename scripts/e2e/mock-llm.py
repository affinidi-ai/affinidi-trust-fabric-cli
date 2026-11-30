#!/usr/bin/env python3
"""A stand-in OpenAI-style model server for scripts/agent-stream-e2e.sh.

It calls no real model and listens on 127.0.0.1 only. Agent Stream sends the
Surface's own model name upstream, so a request picks how the server behaves
with a tag in its last user message:

  no tag         echo: answers "echo: <last user text>", so the script can see
                 exactly what Agent Stream sent upstream, for example whether
                 a guardrail masked a value before the model saw it
  [e2e:fail]     answers HTTP 500 with an OpenAI-style error body
  [e2e:slow]     waits SLOW_SECONDS (environment, default 12), then echoes
  [e2e:badjson]  answers HTTP 200 as application/json with the body `{not json`
  [e2e:tool]     answers with a get_weather tool call instead of text

A request without a tag that sets "stream": true gets the echo as server-sent
events: three or more chat.completion.chunk events, a last chunk with
finish_reason "stop" and a usage block, then `data: [DONE]`, and the
connection closes.

Every chat completion counts as one hit of its mode (echo, stream, fail, slow,
badjson, or tool). GET /e2e/hits returns the counts as JSON, so the script can
tell how many times Agent Stream called the model.

Usage: mock-llm.py PORT
"""

import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1024 * 1024
SLOW_SECONDS = float(os.environ.get("SLOW_SECONDS", "12"))
TAGS = ("fail", "slow", "badjson", "tool")
MODES = ("echo", "stream") + TAGS
MIN_CHUNKS = 3

hits = {mode: 0 for mode in MODES}
hits_lock = threading.Lock()


def last_user_text(messages):
    for message in reversed(messages or []):
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            return " ".join(
                part.get("text", "") for part in content if isinstance(part, dict)
            )
    return ""


def mode_of(request, prompt):
    for tag in TAGS:
        if "[e2e:%s]" % tag in prompt:
            return tag
    if request.get("stream") is True:
        return "stream"
    return "echo"


def count_hit(mode):
    with hits_lock:
        hits[mode] += 1


def usage_of(prompt, reply):
    prompt_tokens = max(1, len(prompt.split()))
    completion_tokens = max(1, len(reply.split()))
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }


def pieces_of(text):
    """Splits text into at least MIN_CHUNKS pieces that join back to it."""
    words = re.findall(r"\S+\s*", text)
    if len(words) >= MIN_CHUNKS:
        return words
    size = max(1, -(-len(text) // MIN_CHUNKS))
    return [text[i : i + size] for i in range(0, len(text), size)] or [""]


def completion_id():
    return "chatcmpl-e2e-%d" % int(time.time() * 1000)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("mock-llm: " + (fmt % args) + "\n")

    def send_raw(self, status, content_type, data):
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status, body):
        self.send_raw(status, "application/json", json.dumps(body).encode())

    def do_GET(self):
        path = self.path.rstrip("/")
        if path in ("/v1/models", "/models"):
            self.send_json(200, {"object": "list", "data": [{"id": "e2e-echo", "object": "model"}]})
        elif path == "/e2e/hits":
            with hits_lock:
                counts = dict(hits)
            self.send_json(200, counts)
        else:
            self.send_json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
            self.send_json(404, {"error": {"message": "not found"}})
            return
        try:
            length = int(self.headers.get("content-length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            self.send_json(400, {"error": {"message": "invalid content-length"}})
            return
        if length > MAX_BODY:
            self.send_json(413, {"error": {"message": "body too large"}})
            return
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.send_json(400, {"error": {"message": "invalid JSON"}})
            return
        prompt = last_user_text(request.get("messages"))
        mode = mode_of(request, prompt)
        count_hit(mode)
        model = request.get("model", "e2e-echo")
        try:
            if mode == "fail":
                self.send_json(
                    500,
                    {"error": {"message": "the mock model failed on purpose", "type": "server_error", "code": "e2e_fail"}},
                )
            elif mode == "badjson":
                self.send_raw(200, "application/json", b"{not json")
            elif mode == "tool":
                self.send_tool_call(model, prompt)
            elif mode == "stream":
                self.send_stream(model, prompt, "echo: " + prompt)
            else:
                if mode == "slow":
                    time.sleep(SLOW_SECONDS)
                self.send_echo(model, prompt, "echo: " + prompt)
        except (BrokenPipeError, ConnectionResetError):
            # Agent Stream gave up first, for example on a slow answer.
            self.close_connection = True

    def send_echo(self, model, prompt, reply):
        self.send_json(
            200,
            {
                "id": completion_id(),
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
                "usage": usage_of(prompt, reply),
            },
        )

    def send_tool_call(self, model, prompt):
        self.send_json(
            200,
            {
                "id": completion_id(),
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_e2e_weather",
                                    "type": "function",
                                    "function": {
                                        "name": "get_weather",
                                        "arguments": json.dumps({"city": "Singapore"}),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": usage_of(prompt, "get_weather Singapore"),
            },
        )

    def send_stream(self, model, prompt, reply):
        # No content-length: the stream ends when the connection closes.
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()
        self.close_connection = True
        base = {"id": completion_id(), "object": "chat.completion.chunk", "created": int(time.time()), "model": model}
        for index, piece in enumerate(pieces_of(reply)):
            delta = {"role": "assistant", "content": piece} if index == 0 else {"content": piece}
            self.send_event(dict(base, choices=[{"index": 0, "delta": delta, "finish_reason": None}]))
            time.sleep(0.02)
        self.send_event(
            dict(base, choices=[{"index": 0, "delta": {}, "finish_reason": "stop"}], usage=usage_of(prompt, reply))
        )
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

    def send_event(self, chunk):
        self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
        self.wfile.flush()


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: mock-llm.py PORT")
    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
