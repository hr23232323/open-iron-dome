#!/usr/bin/env python3
"""Text-only Claude CLI transport for the offline synthetic benchmark."""

import json
import subprocess
import sys
import tempfile


def main():
    request = json.load(sys.stdin)
    system, *messages = request["messages"]
    if system["role"] != "system":
        raise ValueError("Expected the evaluation system prompt first.")
    args = [
        "claude",
        "-p",
        "--model",
        request["model"],
        "--tools",
        "",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--setting-sources",
        "",
        "--no-session-persistence",
        "--output-format",
        "json",
        "--system-prompt",
        system["content"],
    ]
    with tempfile.TemporaryDirectory() as cwd:
        response = subprocess.run(
            args,
            input=json.dumps(messages),
            cwd=cwd,
            text=True,
            capture_output=True,
            check=True,
            timeout=180,
        )
    record = json.loads(response.stdout)
    if record.get("is_error") or not isinstance(record.get("result"), str):
        raise RuntimeError("Claude CLI did not return a model response.")
    answer = record["result"].strip()
    if answer.startswith("```json\n") and answer.endswith("```"):
        answer = answer[8:-3].strip()
    usage = record.get("usage", {})
    print(
        json.dumps(
            {
                "choices": [{"message": {"content": answer}}],
                "usage": {
                    "completion_tokens": usage.get("output_tokens"),
                    "cost": record.get("total_cost_usd"),
                },
            }
        )
    )


if __name__ == "__main__":
    main()
