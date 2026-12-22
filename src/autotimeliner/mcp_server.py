"""Read-only MCP server over a timeline CSV (stdio, JSON-RPC 2.0).

The analyst brings their own AI client; AutoTimeliner stays neutral and
dependency-free. Tools: query_events (deterministic filters),
get_event, summarize_window (counts and top scored events). Nothing here
writes, executes plugins, or reaches the network.
"""
from __future__ import annotations

import json
import sys
from collections import Counter

from .analysis import annotate, apply_filters, load_timeline

_QUERY_PROPS = {k: {"type": "string"} for k in
                ("process", "source", "path", "user", "foreign_addr",
                 "text_contains", "since", "until")}
_QUERY_PROPS["min_score"] = {"type": "integer"}
_QUERY_PROPS["limit"] = {"type": "integer"}

_TOOLS = [
    {"name": "query_events",
     "description": "Query timeline events with deterministic filters "
                    "(process, source, path, user, foreign_addr, "
                    "text_contains, since, until, min_score, limit).",
     "inputSchema": {"type": "object", "properties": _QUERY_PROPS}},
    {"name": "get_event",
     "description": "Fetch one event by event_id.",
     "inputSchema": {"type": "object",
                     "properties": {"event_id": {"type": "string"}},
                     "required": ["event_id"]}},
    {"name": "summarize_window",
     "description": "Counts, top sources and highest-scored events in a "
                    "time window (since/until ISO timestamps, optional).",
     "inputSchema": {"type": "object", "properties": {
         "since": {"type": "string"}, "until": {"type": "string"}}}},
]


def _call(events: list[dict], name: str, args: dict) -> object:
    if name == "query_events":
        return apply_filters(events, args)
    if name == "get_event":
        for event in annotate(events):
            if event["event_id"] == args.get("event_id"):
                return event
        raise ValueError("event_id not found")
    if name == "summarize_window":
        window = apply_filters(events, {k: v for k, v in args.items()
                                        if k in ("since", "until")})
        return {"events": len(window),
                "top_sources": Counter(e["source"] for e in window).most_common(10),
                "top_scored": sorted(window, key=lambda e: -e["interest_score"])[:20]}
    raise ValueError(f"unknown tool {name}")


def serve(path: str, stdin=None, stdout=None) -> None:
    events = load_timeline(path)
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        method, req_id = request.get("method"), request.get("id")
        try:
            if method == "initialize":
                result = {"protocolVersion": "2024-11-05",
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": "autotimeliner",
                                         "version": "2.2.0"}}
            elif method == "tools/list":
                result = {"tools": _TOOLS}
            elif method == "tools/call":
                params = request.get("params") or {}
                value = _call(events, params.get("name", ""),
                              params.get("arguments") or {})
                result = {"content": [{"type": "text",
                                       "text": json.dumps(value, default=str)}]}
            elif method == "notifications/initialized":
                continue
            else:
                raise ValueError(f"unknown method {method}")
            response = {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:  # noqa: BLE001 - JSON-RPC error reply
            response = {"jsonrpc": "2.0", "id": req_id,
                        "error": {"code": -32000, "message": str(exc)}}
        stdout.write(json.dumps(response) + "\n")
        stdout.flush()
