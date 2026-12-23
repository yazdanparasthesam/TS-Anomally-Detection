"""Safe, allow-listed normalization for Graylog JSON/JSONL/CSV exports.

Only normalized analysis fields leave this module. Raw messages, headers, cookies,
request bodies, account numbers and phone numbers are never returned or logged.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import ipaddress
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from io import StringIO
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


class GraylogInputError(ValueError):
    """The uploaded export is malformed, too large, or contains no supported rows."""


_UUID = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f-]{27,}$")
_METHOD_PATH = re.compile(r"^([A-Z]+)\s+(\S+)")
_JSON_DECODER = json.JSONDecoder()


def parse_export(text: str, content_type: str = "") -> list[dict[str, Any]]:
    """Parse common Graylog search exports (JSON object/list, NDJSON, or CSV)."""
    if not text.strip():
        raise GraylogInputError("The export is empty")
    if "csv" in content_type.lower() or _looks_like_csv(text):
        try:
            records = list(csv.DictReader(StringIO(text)))
        except csv.Error as exc:
            raise GraylogInputError("The CSV export could not be parsed") from exc
        if not records:
            raise GraylogInputError("The CSV export contains no rows")
        return records
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError:
        decoded = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                decoded.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise GraylogInputError(f"Invalid JSON on line {line_number}") from exc
    if isinstance(decoded, dict):
        if isinstance(decoded.get("messages"), list):
            decoded = decoded["messages"]
        elif isinstance(decoded.get("results"), list):
            decoded = decoded["results"]
        else:
            decoded = [decoded]
    if not isinstance(decoded, list) or not decoded:
        raise GraylogInputError("Expected a JSON object, array, Graylog messages/results array, JSONL, or CSV")
    if not all(isinstance(row, dict) for row in decoded):
        raise GraylogInputError("Every exported row must be a JSON object")
    return decoded


def normalize_records(
    records: Iterable[dict[str, Any]], *, hmac_key: bytes, local_timezone: str = "UTC"
) -> tuple[list[dict[str, Any]], int]:
    """Extract whitelisted access/transaction features and pseudonymize identifiers."""
    try:
        zone = ZoneInfo(local_timezone)
    except ZoneInfoNotFoundError as exc:
        raise GraylogInputError("Configured log timezone is invalid") from exc
    clean: list[dict[str, Any]] = []
    unsupported = 0
    for outer in records:
        fields = _unwrap(outer)
        timestamp = _timestamp(fields, zone)
        if timestamp is None:
            unsupported += 1
            continue
        access = _access_record(fields, timestamp, hmac_key)
        if access is not None:
            clean.append(access)
            continue
        transaction = _transaction_record(fields, timestamp, hmac_key)
        if transaction is not None:
            clean.append(transaction)
        else:
            unsupported += 1
    return clean, unsupported


def _unwrap(outer: dict[str, Any]) -> dict[str, Any]:
    """Flatten a Graylog hit and parse JSON embedded in `message` or `json`."""
    fields = dict(outer)
    for _ in range(3):
        changed = False
        # Search API exports often wrap the actual message once more.
        wrapped = fields.get("message")
        if isinstance(wrapped, dict):
            fields = {**fields, **wrapped}
            changed = True
        for name in ("json", "full_message", "message"):
            value = fields.get(name)
            parsed = _parse_embedded_json(value)
            if parsed:
                fields = {**fields, **parsed}
                changed = True
        if not changed:
            break
    # Preserve any recognized nested event object without retaining it in the output.
    return fields


def _parse_embedded_json(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    start = candidate.find("{")
    if start < 0:
        return None
    try:
        parsed, _ = _JSON_DECODER.raw_decode(candidate[start:])
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _access_record(fields: dict[str, Any], timestamp: datetime, key: bytes) -> dict[str, Any] | None:
    request = _first(fields, "request", "http_request")
    method = _first(fields, "request_method", "http_request_method", "method")
    path = _first(fields, "normalized_path", "uri", "path", "request_uri")
    if request and (not method or not path):
        match = _METHOD_PATH.match(str(request).strip())
        if match:
            method = method or match.group(1)
            path = path or match.group(2)
    status = _number(_first(fields, "response_status", "status", "status_code", "http_status"))
    is_access = any(name in fields for name in ("nginx_access", "external_api_log")) or status is not None and bool(method or path)
    if not is_access:
        return None
    host = _safe_text(_first(fields, "host", "http_host", "virtual_host"), 255) or "unknown"
    source = _first(fields, "remote_addr", "client_ip", "source_ip", "ip")
    if not source:
        forwarded = _first(fields, "http_x_forwarded_for", "x_forwarded_for")
        source = str(forwarded).split(",", 1)[0].strip() if forwarded else ""
    source_raw = _first(fields, "source", "source_name", "pod")
    source_service_name = _source_service(source_raw)
    source_service = _pseudonym(key, "source-service", source_service_name) if source_service_name != "unknown" else "unknown"
    return {
        "timestamp": timestamp.isoformat(),
        "kind": "access",
        "host": host,
        "source_service": source_service,
        "source_instance": _pseudonym(key, "source", _first(fields, "source", "source_name", "pod")) if _first(fields, "source", "source_name", "pod") else "unknown",
        "method": _safe_text(method, 16).upper() or "UNKNOWN",
        "path": normalize_path(path),
        "status": int(status) if status is not None else None,
        "client": _pseudonym(key, "client", source) if source else "unknown",
        "request_time": _number(_first(fields, "request_time", "request-time", "duration")),
        "upstream_status": _status_number(_first(fields, "upstream_status", "upstream-status")),
        "upstream_time": _number(_first(fields, "upstream_response_time", "upstream_response-time")),
        "upstream": _optional_pseudonym(key, "upstream", _first(fields, "upstream_addr", "upstream-address")),
        "http_version": _http_version(_first(fields, "http_version", "http-version", "protocol")),
        "bytes_sent": _number(_first(fields, "body_bytes_sent", "bytes_sent", "response_bytes")),
        "connection_requests": _number(_first(fields, "connection_requests", "connection-requests")),
        "user_agent": _user_agent(_first(fields, "http_user_agent", "user_agent", "http-user-agent")),
    }


def _transaction_record(fields: dict[str, Any], timestamp: datetime, key: bytes) -> dict[str, Any] | None:
    op_code = _first(fields, "op-code", "op_code", "opcode")
    message_name = str(_first(fields, "msg", "event", "event_type") or "")
    if op_code is None and "transaction" not in message_name.lower() and "gateway" not in message_name.lower():
        return None
    lowered = message_name.lower()
    if "response" in lowered or "resp" in lowered:
        event_type = "response"
    elif "request" in lowered or "req" in lowered:
        event_type = "request"
    else:
        event_type = "transaction"
    account = _first(fields, "account-id", "account_id", "account-id-hash")
    mobile = _first(fields, "mobile-number", "mobile_number", "mobile")
    client = _first(fields, "remote_addr", "client_ip", "client-ip", "ip")
    transaction_id = _first(fields, "unique-tran-id", "unique_tran_id", "transaction_id")
    caller_request_id = _first(fields, "caller-req-id", "caller_req_id")
    app_host_request_id = _first(fields, "app-host-request-id", "app_host_request_id")
    host_request_id = _first(fields, "host-req-id", "host_req_id")
    app_host_transaction_id = _first(fields, "app-host-tran-id", "app_host_tran_id")
    app_host_id = _first(fields, "app-host-id", "app_host_id")
    amount = _number(_first(fields, "amount", "applied-amount", "applied_amount"))
    source_name = _source_service(_first(fields, "source", "source_name", "pod"))
    source_fallback = _pseudonym(key, "source-service", source_name) if source_name != "unknown" else "unknown"
    return {
        "timestamp": timestamp.isoformat(),
        "kind": "transaction",
        "event_type": event_type,
        "host": _safe_text(_first(fields, "host", "service") or source_fallback, 255),
        "op_code": _safe_text(op_code, 40) or "unknown",
        "host_id": _safe_text(_first(fields, "host-id", "host_id"), 40) or "unknown",
        "app_host_id": _safe_text(app_host_id, 40) or "unknown",
        "service_code": _safe_text(_first(fields, "service-code", "service_code"), 40) or "unknown",
        "pay_channel": _safe_text(_first(fields, "pay-channel", "pay_channel"), 48) or "unknown",
        "host_request_time": _number(_first(fields, "host-req-time", "host_req_time")),
        "caller_request_id": _optional_pseudonym(key, "caller-request", caller_request_id),
        "app_host_request_id": _optional_pseudonym(key, "app-request", app_host_request_id),
        "host_request_id": _optional_pseudonym(key, "host-request", host_request_id),
        "backend_transaction_id": _optional_pseudonym(key, "backend-transaction", app_host_transaction_id),
        "status": _number(_first(fields, "status-code", "status_code", "response_status")),
        "amount": amount,
        "account": _pseudonym(key, "account", account) if account else "unknown",
        "mobile": _pseudonym(key, "mobile", mobile) if mobile else "unknown",
        "client": _pseudonym(key, "client", client) if client else "unknown",
        "transaction_id": _pseudonym(key, "transaction", transaction_id) if transaction_id else "unknown",
    }


def normalize_path(value: Any) -> str:
    """Drop query strings and replace obvious per-user IDs in URL path segments."""
    text = _safe_text(value, 2048)
    if not text:
        return "/"
    if " " in text:
        match = _METHOD_PATH.match(text)
        text = match.group(2) if match else text
    path = urlsplit(text if text.startswith("/") else "/" + text).path or "/"
    parts = []
    for part in path.split("/"):
        if _UUID.fullmatch(part) or part.isdigit() or "@" in part or re.search(r"(?i)(token|secret|apikey)", part):
            parts.append("{id}")
        else:
            parts.append(part[:100])
    return "/".join(parts)[:512]


def _timestamp(fields: dict[str, Any], zone: ZoneInfo) -> datetime | None:
    value = _first(fields, "nginx_timestamp", "ts", "host-req-time", "timestamp", "time_local", "time")
    if value is None:
        return None
    try:
        if isinstance(value, (int, float)) or str(value).strip().replace(".", "", 1).isdigit():
            number = float(value)
            if number > 10_000_000_000:
                number /= 1000
            return datetime.fromtimestamp(number, UTC)
        text = str(value).strip()
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=zone)
        return dt.astimezone(UTC)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _optional_pseudonym(key: bytes, namespace: str, value: Any) -> str:
    if value in (None, "", 0, "0"):
        return "unknown"
    return _pseudonym(key, namespace, value)


def _pseudonym(key: bytes, namespace: str, value: Any) -> str:
    raw = _safe_text(value, 512)
    if not raw or "*" in raw or raw.count("x") >= max(4, len(raw) // 2):
        # Partially masked IDs (e.g. a transaction reference ending in four digits)
        # are not unique enough for grouping and can produce false replay findings.
        return "unknown"
    digest = hmac.new(key, f"{namespace}:{raw}".encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()[:12]
    return f"{namespace}:{digest}"


def _first(fields: dict[str, Any], *names: str) -> Any:
    normalized = {str(name).lower().replace("-", "_"): value for name, value in fields.items()}
    for name in names:
        value = normalized.get(name.lower().replace("-", "_"))
        if value not in (None, "", "-"):
            return value
    return None


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(str(value).strip().replace(",", ""))
        return parsed if parsed == parsed and abs(parsed) != float("inf") else None
    except (ValueError, TypeError, OverflowError):
        return None


def _status_number(value: Any) -> int | None:
    if value is None:
        return None
    match = re.search(r"\b[1-5]\d\d\b", str(value))
    return int(match.group()) if match else None


def _safe_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "").strip()
    return text[:limit]


def _source_service(value: Any) -> str:
    """Collapse a Kubernetes pod name to its deployment/service for stable grouping."""
    text = _safe_text(value, 255).lower()
    if not text:
        return "unknown"
    try:
        ipaddress.ip_address(text)
        return "source-host"
    except ValueError:
        pass
    text = re.sub(r"-[a-f0-9]{8,10}-[a-z0-9]{5,7}$", "", text)
    return text[:128] or "unknown"


def _http_version(value: Any) -> str:
    text = _safe_text(value, 32).upper()
    if not text:
        return "unknown"
    match = re.search(r"(?:HTTP/)?([0-9]+(?:\.[0-9]+)?)", text)
    return f"HTTP/{match.group(1)}" if match else "invalid"


def _user_agent(value: Any) -> str:
    text = _safe_text(value, 300).lower()
    if not text:
        return "unknown"
    for family in ("unirest", "okhttp", "curl", "python", "crawler", "bot", "java", "mobile", "chrome", "firefox", "safari"):
        if family in text:
            return family
    return "other"


def _looks_like_csv(text: str) -> bool:
    first = text.splitlines()[0] if text.splitlines() else ""
    return "," in first and not first.lstrip().startswith(("{", "["))
