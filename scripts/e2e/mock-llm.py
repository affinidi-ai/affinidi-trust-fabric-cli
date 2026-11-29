#!/usr/bin/env python3
"""A stand-in OpenAI-style model server for scripts/agent-stream-e2e.sh.

It calls no real model. Every chat completion answers with the text of the
last user message it received, prefixed by "echo: ", so the script can see
exactly what Agent Stream sent upstream, for example whether a guardrail
masked a value before the model saw it. It listens on 127.0.0.1 only.

Usage: mock-llm.py PORT
"""

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1024 * 1024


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


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("mock-llm: " + (fmt % args) + "\n")

    def send_json(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/") in ("/v1/models", "/models"):
            self.send_json(200, {"object": "list", "data": [{"id": "e2e-echo", "object": "model"}]})
        else:
            self.send_json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
            self.send_json(404, {"error": {"message": "not found"}})
            return
        length = int(self.headers.get("content-length") or 0)
        if length > MAX_BODY:
            self.send_json(413, {"error": {"message": "body too large"}})
            return
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.send_json(400, {"error": {"message": "invalid JSON"}})
            return
        prompt = last_user_text(request.get("messages"))
        reply = "echo: " + prompt
        prompt_tokens = max(1, len(prompt.split()))
        completion_tokens = max(1, len(reply.split()))
        self.send_json(
            200,
            {
                "id": "chatcmpl-e2e-%d" % int(time.time() * 1000),
                "object": "chat.completion",
                "created": int(time.time()),
                "model": request.get("model", "e2e-echo"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                },
            },
        )


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: mock-llm.py PORT")
    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
