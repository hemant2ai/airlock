"""Minimal zero-dependency OpenTelemetry OTLP/HTTP JSON trace emitter."""

from __future__ import annotations

import json
import os
import secrets
import time
import urllib.request
from pathlib import Path
from typing import Any


def _to_otel_attr(key: str, val: Any) -> dict[str, Any]:
    if isinstance(val, bool):
        return {"key": key, "value": {"boolValue": val}}
    if isinstance(val, int):
        return {"key": key, "value": {"intValue": str(val)}}
    if isinstance(val, float):
        return {"key": key, "value": {"doubleValue": val}}
    return {"key": key, "value": {"stringValue": str(val)}}


def build_otlp_payload(
    service_name: str,
    span_name: str,
    attributes: dict[str, Any],
    *,
    ok: bool = True,
    duration_ns: int = 1_000_000,
) -> dict[str, Any]:
    now_ns = time.time_ns()
    start_ns = max(0, now_ns - max(1, duration_ns))
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": [_to_otel_attr("service.name", service_name)]},
                "scopeSpans": [
                    {
                        "scope": {"name": service_name, "version": "0.1.0"},
                        "spans": [
                            {
                                "traceId": secrets.token_hex(16),
                                "spanId": secrets.token_hex(8),
                                "name": span_name,
                                "kind": 1,
                                "startTimeUnixNano": str(start_ns),
                                "endTimeUnixNano": str(now_ns),
                                "attributes": [_to_otel_attr(k, v) for k, v in attributes.items()],
                                "status": {"code": 1 if ok else 2},
                            }
                        ],
                    }
                ],
            }
        ]
    }


def emit_span(
    service_name: str,
    span_name: str,
    attributes: dict[str, Any],
    *,
    ok: bool = True,
    duration_ns: int = 1_000_000,
) -> bool:
    """Emit an OTLP JSON span if OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_LOCAL_LOG is set."""
    local_log = os.environ.get("OTEL_LOCAL_LOG")
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not local_log and not endpoint:
        return False

    payload = build_otlp_payload(service_name, span_name, attributes, ok=ok, duration_ns=duration_ns)
    if local_log:
        p = Path(local_log)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    if endpoint:
        url = endpoint.rstrip("/") + "/v1/traces"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=2).close()
        except Exception:
            return False
    return True
