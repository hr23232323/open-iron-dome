#!/usr/bin/env python3
"""Text-only adapter for a local OpenAI-compatible chat completions server."""

import http.client
import os
import sys


def main():
    connection = http.client.HTTPConnection(
        "127.0.0.1", int(os.environ.get("OIDOME_BENCH_MODEL_PORT", 8080)), timeout=180
    )
    try:
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=sys.stdin.buffer.read(),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise SystemExit(f"Local model server returned HTTP {response.status}.")
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise SystemExit("Local model response exceeded the limit.")
        sys.stdout.buffer.write(body)
    finally:
        connection.close()


if __name__ == "__main__":
    main()
