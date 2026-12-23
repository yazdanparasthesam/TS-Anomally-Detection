"""Explainable access-log and transaction anomaly rules for Graylog exports.

This is a shadow-detection feature, not an attack classifier or payment-risk engine.
Every output is aggregated and identifier fields are already HMAC-pseudonymized.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime
from math import log1p
from statistics import median
from typing import Any

from anomaly.graylog import normalize_records


def analyze_graylog_export(
    records: list[dict[str, Any]], *, hmac_key: bytes, local_timezone: str = "UTC"
) -> dict[str, Any]:
    normalized, unsupported = normalize_records(records, hmac_key=hmac_key, local_timezone=local_timezone)
    return analyze_normalized_events(normalized, events_received=len(records), unsupported=unsupported)


def analyze_normalized_events(
    normalized: list[dict[str, Any]], *, events_received: int, unsupported: int
) -> dict[str, Any]:
    """Summarize already-redacted normalized events without re-reading raw messages."""
    if not normalized:
        return {
            "events_received": events_received, "events_analyzed": 0, "unsupported_events": unsupported,
            "access_events": 0, "transaction_events": 0, "alert_count": 0,
            "alerts": [], "timeline": [], "pseudonymization": "HMAC-SHA256",
            "message": "No supported nginx access or transaction events were found. Check the Graylog field mapping.",
        }
    alerts: list[dict[str, Any]] = []
    access = [row for row in normalized if row["kind"] == "access"]
    transactions = [row for row in normalized if row["kind"] == "transaction"]
    _detect_access(access, alerts)
    _detect_transactions(transactions, alerts)
    alerts.sort(key=lambda item: (item["severity"] == "critical", item["score"], item["count"]), reverse=True)
    alerts = alerts[:2000]
    timeline = _timeline(normalized)
    severity = Counter(alert["severity"] for alert in alerts)
    return {
        "events_received": events_received, "events_analyzed": len(normalized),
        "unsupported_events": unsupported, "access_events": len(access),
        "transaction_events": len(transactions), "alert_count": len(alerts),
        "critical_alerts": severity["critical"], "warning_alerts": severity["warning"],
        "alerts": alerts, "timeline": timeline,
        "pseudonymization": "HMAC-SHA256; raw account/mobile/IP values are not returned",
        "message": "Heuristic anomaly findings for review; an anomaly is not proof of an attack or fraud.",
    }


def _detect_access(rows: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> None:
    if not rows:
        return
    by_host_bin: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    by_client_bin: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    by_source_bin: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    by_source_instance_bin: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    by_agent_bin: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    by_upstream_bin: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    by_version_bin: dict[tuple[str, int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        bucket = _bucket(row["timestamp"], 300)
        by_host_bin[(row["host"], bucket)].append(row)
        if row["client"] != "unknown":
            by_client_bin[(row["host"], row["client"], bucket)].append(row)
        if row["source_service"] != "unknown":
            by_source_bin[(row["source_service"], bucket)].append(row)
        if row["source_service"] != "unknown" and row["source_instance"] != "unknown":
            by_source_instance_bin[(row["source_service"], row["source_instance"], bucket)].append(row)
        if row["user_agent"] != "unknown":
            by_agent_bin[(row["host"], row["user_agent"], bucket)].append(row)
        if row["upstream"] != "unknown":
            by_upstream_bin[(row["host"], row["upstream"], bucket)].append(row)
        by_version_bin[(row["host"], bucket, row["http_version"])].append(row)

    hosts = {row["host"] for row in rows}
    # Suspicious methods are contextual signals; ordinary PUT/DELETE APIs are not flagged.
    high_risk_methods = {"TRACE", "CONNECT", "TRACK", "DEBUG"}
    uncommon_methods = {"PROPFIND", "SEARCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"}
    for (host, bucket), events in by_host_bin.items():
        method_counts = Counter(row["method"] for row in events)
        for method in high_risk_methods | uncommon_methods:
            count = method_counts[method]
            if count and (method in high_risk_methods or count >= 5):
                _add(alerts, _alert(
                    _from_bucket(bucket), "unusual_http_method", "warning", method, count, 65,
                    f"Observed {count} {method} requests on this host in 5 minutes; verify whether the method is expected.", host=host,
                ))
    # User-agent families are context, not a blocklist; browsers and automation can both be benign.
    agent_keys = {(host, agent) for host, agent, _ in by_agent_bin if agent != "unknown"}
    for host, agent in agent_keys:
        bins = {bucket: events for (name, family, bucket), events in by_agent_bin.items() if name == host and family == agent}
        counts = [len(events) for events in bins.values()]
        typical = median(counts) if counts else 0
        for bucket, events in bins.items():
            count = len(events)
            z = _robust_z(count, counts)
            if count >= 20 and ((z >= 5 and count >= max(20, typical * 5)) or (len(counts) < 3 and count >= 100)):
                _add(alerts, _alert(
                    _from_bucket(bucket), "user_agent_family_surge", "warning", agent, count,
                    min(100, max(55, z * 8)),
                    f"User-agent family {agent} generated {count} requests/5m to this host (family median {typical:.1f}, robust z={z:.1f}).",
                    host=host, user_agent=agent,
                ))

    # HTTP/0.x and non-empty malformed protocol strings are unusual; missing values are ignored.
    bad_versions = {"HTTP/0.9", "HTTP/0.0", "invalid"}
    by_host_window: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for (host, bucket, _), events in by_version_bin.items():
        by_host_window[(host, bucket)].extend(events)
    for (host, bucket), events in by_host_window.items():
        versions = Counter(row["http_version"] for row in events)
        for version in bad_versions:
            count = versions[version]
            if count >= 5 and count / len(events) >= .5:
                _add(alerts, _alert(
                    _from_bucket(bucket), "unusual_http_version", "warning", version, count, 62,
                    f"{count}/{len(events)} requests in this host bucket used unusual protocol {version}.",
                    host=host, http_version=version,
                ))

    # Credential/authorization endpoint failures are useful brute-force indicators.
    for (host, client, bucket), events in by_client_bin.items():
        statuses = [row["status"] for row in events if row["status"] is not None]
        denied = sum(1 for status in statuses if status in (401, 403))
        if len(statuses) >= 10 and denied >= 10 and denied / len(statuses) >= 0.6:
            _add(alerts, _alert(
                _from_bucket(bucket), "authorization_failure_burst", "warning", client, denied, 72,
                f"Pseudonymous client received {denied}/{len(statuses)} HTTP 401/403 responses in 5 minutes.", host=host,
            ))
    for host in hosts:
        counts = {bucket: len(events) for (name, bucket), events in by_host_bin.items() if name == host}
        reference = list(counts.values())
        med = median(reference) if reference else 0
        for bucket, count in counts.items():
            z = _robust_z(count, reference)
            absolute_fallback = len(reference) < 4 and count >= 1000
            if count >= 30 and ((z >= 5 and count >= max(30, med * 4)) or absolute_fallback):
                _add(alerts, _alert(
                    _from_bucket(bucket), "traffic_surge", "warning", host, count,
                    min(100, max(55, z * 8)),
                    f"{count} requests in 5 minutes; host baseline median {med:.1f}, robust z={z:.1f}.", host=host,
                ))

    # `source` is the Graylog/Kubernetes emitter; collapse replica pod names to a service.
    source_names = {source for source, _ in by_source_bin}
    for source in source_names:
        bins = {bucket: events for (name, bucket), events in by_source_bin.items() if name == source}
        counts = [len(events) for events in bins.values()]
        typical = median(counts) if counts else 0
        for bucket, events in bins.items():
            count = len(events)
            z = _robust_z(count, counts)
            if count >= 30 and ((z >= 5 and count >= max(30, typical * 4)) or (len(counts) < 4 and count >= 500)):
                _add(alerts, _alert(
                    _from_bucket(bucket), "source_service_traffic_surge", "warning", source, count,
                    min(100, max(55, z * 8)),
                    f"Normalized source service {source} emitted {count} access events/5m (median {typical:.1f}, robust z={z:.1f}).",
                    source=source,
                ))

    # A single replica unexpectedly receiving nearly all service traffic can indicate imbalance.
    source_buckets = {(source, bucket) for source, _, bucket in by_source_instance_bin}
    for source, bucket in source_buckets:
        instances = [(instance, events) for (name, instance, time_bucket), events in by_source_instance_bin.items()
                     if name == source and time_bucket == bucket]
        total = sum(len(events) for _, events in instances)
        if len(instances) < 2 or total < 100:
            continue
        instance, events = max(instances, key=lambda item: len(item[1]))
        share = len(events) / total
        if share >= .9:
            _add(alerts, _alert(
                _from_bucket(bucket), "source_instance_traffic_concentration", "warning", instance, len(events), 60,
                f"One pseudonymous replica handled {share:.0%} of {total} events for source service {source} in 5 minutes; inspect load distribution.",
                source=source,
            ))

    clients = {(host, client) for host, client, _ in by_client_bin}
    for host, client in clients:
        bins = {bucket: events for (name, who, bucket), events in by_client_bin.items() if name == host and who == client}
        client_counts = [len(events) for events in bins.values()]
        med = median(client_counts) if client_counts else 0
        for bucket, events in bins.items():
            count = len(events)
            z = _robust_z(count, client_counts)
            if count >= 60 and ((z >= 5 and count >= max(60, med * 5)) or (len(client_counts) < 3 and count >= 200)):
                _add(alerts, _alert(
                    _from_bucket(bucket), "client_request_burst", "warning", client, count,
                    min(100, max(55, z * 8)),
                    f"Pseudonymous client generated {count} requests to this host in 5 minutes (median {med:.1f}, robust z={z:.1f}).",
                    host=host,
                ))

    # High response sizes can point to unusually large pulls/scraping; keep a sizeable floor.
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_host[row["host"]].append(row)
    for host, events in by_host.items():
        sized = [row for row in events if row["bytes_sent"] is not None and row["bytes_sent"] >= 0]
        if len(sized) < 20:
            continue
        byte_values = [log1p(row["bytes_sent"]) for row in sized]
        large_by_bucket: dict[int, list[float]] = defaultdict(list)
        for row, value in zip(sized, byte_values, strict=True):
            if row["bytes_sent"] >= 5 * 1024 * 1024 and _robust_z(value, byte_values) >= 6:
                large_by_bucket[_bucket(row["timestamp"], 300)].append(row["bytes_sent"])
        for bucket, byte_counts in large_by_bucket.items():
            _add(alerts, _alert(
                _from_bucket(bucket), "large_response_volume", "warning", host, len(byte_counts), 62,
                f"{len(byte_counts)} responses were unusually large (at least 5 MiB); exact payload sizes are omitted.", host=host,
            ))

    # `$connection_requests` is a reuse counter, not a request rate. Alert only when
    # extreme reuse accompanies a substantial request burst from the same source.
    for (host, client, bucket), events in by_client_bin.items():
        reuse = [row["connection_requests"] for row in events if row["connection_requests"] is not None]
        if len(events) >= 30 and reuse and max(reuse) >= 100:
            _add(alerts, _alert(
                _from_bucket(bucket), "high_connection_reuse", "warning", client, len(events), 58,
                f"{len(events)} requests and connection_requests reached {max(reuse):.0f}; inspect keepalive/bot behavior.", host=host,
            ))

    # 10-minute source/host windows reveal broad 4xx probing across many distinct routes.
    scan_groups: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row["client"] != "unknown":
            scan_groups[(row["host"], row["client"], _bucket(row["timestamp"], 600))].append(row)
    for (host, client, bucket), events in scan_groups.items():
        paths = {row["path"] for row in events}
        statuses = [row["status"] for row in events if row["status"] is not None]
        failures = sum(1 for status in statuses if 400 <= status < 500)
        ratio = failures / len(statuses) if statuses else 0
        if len(events) >= 20 and len(paths) >= 15 and ratio >= 0.5:
            _add(alerts, _alert(
                _from_bucket(bucket), "route_scan_or_probing", "warning", client, len(events), 78,
                f"{len(paths)} distinct normalized paths in 10 minutes; {ratio:.0%} of HTTP responses were 4xx.", host=host,
            ))

    # Repeated server/upstream failures are service-impact evidence, not by themselves proof of an attack.
    for (host, bucket), events in by_host_bin.items():
        statuses = [row["status"] for row in events if row["status"] is not None]
        upstream = [row["upstream_status"] for row in events if row["upstream_status"] is not None]
        server_failures = sum(1 for status in statuses if status >= 500)
        upstream_failures = sum(1 for status in upstream if status >= 500)
        if len(statuses) >= 20 and server_failures / len(statuses) >= 0.20:
            _add(alerts, _alert(
                _from_bucket(bucket), "http_5xx_surge", "critical" if server_failures / len(statuses) >= 0.5 else "warning",
                host, len(events), min(100, 55 + 90 * server_failures / len(statuses)),
                f"{server_failures}/{len(statuses)} HTTP responses were 5xx ({server_failures / len(statuses):.0%}).", host=host,
            ))
        if len(upstream) >= 20 and upstream_failures / len(upstream) >= 0.20:
            _add(alerts, _alert(
                _from_bucket(bucket), "upstream_5xx_surge", "warning", host, len(upstream),
                min(100, 55 + 90 * upstream_failures / len(upstream)),
                f"{upstream_failures}/{len(upstream)} upstream responses were 5xx ({upstream_failures / len(upstream):.0%}).", host=host,
            ))
    # Pinpoint a failing backend using its per-host HMAC alias, never exposing upstream_addr.
    upstream_bins: dict[tuple[str, str], list[tuple[int, list[dict[str, Any]]]]] = defaultdict(list)
    for (host, backend, bucket), events in by_upstream_bin.items():
        upstream_bins[(host, backend)].append((bucket, events))
    for (host, backend), buckets in upstream_bins.items():
        latency_values = {
            bucket: _quantile([row["upstream_time"] for row in events if row["upstream_time"] is not None and row["upstream_time"] >= 0], .95)
            for bucket, events in buckets
        }
        latency_values = {bucket: value for bucket, value in latency_values.items() if value > 0}
        reference = list(latency_values.values())
        typical_latency = median(reference) if reference else 0
        for bucket, events in buckets:
            statuses = [row["upstream_status"] for row in events if row["upstream_status"] is not None]
            failed = sum(1 for status in statuses if status >= 500)
            if len(statuses) >= 10 and failed / len(statuses) >= .2:
                _add(alerts, _alert(
                    _from_bucket(bucket), "upstream_backend_failure", "warning", backend, len(statuses),
                    min(100, 55 + 90 * failed / len(statuses)),
                    f"Pseudonymous backend had {failed}/{len(statuses)} upstream 5xx responses.",
                    host=host, upstream=backend,
                ))
            p95 = latency_values.get(bucket, 0)
            z = _robust_z(p95, reference)
            significant = p95 >= 2 and ((z >= 5 and p95 >= max(2, typical_latency * 3)) or (len(reference) < 4 and p95 >= 5))
            samples = sum(1 for row in events if row["upstream_time"] is not None and row["upstream_time"] >= 0)
            if samples >= 10 and significant:
                _add(alerts, _alert(
                    _from_bucket(bucket), "upstream_backend_latency", "warning", backend, samples,
                    min(100, max(60, z * 8)),
                    f"Pseudonymous backend p95 was {p95:.2f}s vs its bucket median {typical_latency:.2f}s (robust z={z:.1f}).",
                    host=host, upstream=backend,
                ))

    # Compare each bucket's p95 with the same host's other buckets, plus an absolute floor.
    for host in hosts:
        bins = {bucket: events for (name, bucket), events in by_host_bin.items() if name == host}
        for field, category in (("request_time", "request_latency_spike"), ("upstream_time", "upstream_latency_spike")):
            quantiles = {
                bucket: _quantile([row[field] for row in events if row[field] is not None and row[field] >= 0], .95)
                for bucket, events in bins.items()
            }
            quantiles = {bucket: value for bucket, value in quantiles.items() if value > 0}
            reference = list(quantiles.values())
            typical = median(reference) if reference else 0
            for bucket, p95 in quantiles.items():
                count = sum(1 for row in bins[bucket] if row[field] is not None and row[field] >= 0)
                z = _robust_z(p95, reference)
                significant = p95 >= 2 and ((z >= 5 and p95 >= max(2, typical * 3)) or (len(reference) < 4 and p95 >= 5))
                if count >= 10 and significant:
                    label = "request-time" if field == "request_time" else "upstream-response-time"
                    _add(alerts, _alert(
                        _from_bucket(bucket), category, "warning", host, count, min(100, max(60, z * 8)),
                        f"5-minute {label} p95 was {p95:.2f}s vs host-bucket median {typical:.2f}s (robust z={z:.1f}).",
                        host=host,
                    ))


def _detect_transactions(rows: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> None:
    if not rows:
        return
    requests = [row for row in rows if row["event_type"] != "response"]
    responses = [row for row in rows if row["event_type"] == "response"]
    velocity_groups: dict[tuple[str, str, int, str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    op_buckets: dict[tuple[str, str, str, str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in requests:
        bucket = _bucket(row["timestamp"], 300)
        op_buckets[(row["op_code"], row["host_id"], row["app_host_id"], row["service_code"], row["pay_channel"], bucket)].append(row)
        for dimension in ("account", "mobile", "client"):
            subject = row[dimension]
            if subject != "unknown":
                velocity_groups[(dimension, subject, bucket, row["op_code"], row["host_id"], row["app_host_id"], row["service_code"], row["pay_channel"])].append(row)
    by_subject: dict[tuple[str, str, str, str, str, str, str], list[tuple[int, list[dict[str, Any]]]]] = defaultdict(list)
    for (dimension, subject, bucket, op_code, host_id, app_host_id, service_code, channel), events in velocity_groups.items():
        by_subject[(dimension, subject, op_code, host_id, app_host_id, service_code, channel)].append((bucket, events))
    for (dimension, subject, op_code, host_id, app_host_id, service_code, channel), buckets in by_subject.items():
        counts = [len(events) for _, events in buckets]
        med = median(counts) if counts else 0
        for bucket, events in buckets:
            count = len(events)
            z = _robust_z(count, counts)
            if count >= 10 and ((z >= 5 and count >= max(10, med * 5)) or (len(counts) < 3 and count >= 30)):
                _add(alerts, _alert(
                    _from_bucket(bucket), f"transaction_velocity_{dimension}", "warning", subject, count,
                    min(100, max(58, z * 8)),
                    f"Pseudonymous {dimension} generated {count} requests in 5 minutes (median {med:.1f}, robust z={z:.1f}).",
                    op_code=op_code, host_id=host_id, app_host_id=app_host_id, service_code=service_code, pay_channel=channel,
                ))

    # Request volume is profiled by operation, host, service and payment channel.
    by_operation: dict[tuple[str, str, str, str, str], list[tuple[int, list[dict[str, Any]]]]] = defaultdict(list)
    for (op_code, host_id, app_host_id, service_code, channel, bucket), events in op_buckets.items():
        by_operation[(op_code, host_id, app_host_id, service_code, channel)].append((bucket, events))
    for (op_code, host_id, app_host_id, service_code, channel), buckets in by_operation.items():
        counts = [len(events) for _, events in buckets]
        typical = median(counts) if counts else 0
        for bucket, events in buckets:
            count = len(events)
            z = _robust_z(count, counts)
            if count >= 20 and ((z >= 5 and count >= max(20, typical * 4)) or (len(counts) < 4 and count >= 100)):
                _add(alerts, _alert(
                    _from_bucket(bucket), "transaction_volume_spike", "warning", op_code, count,
                    min(100, max(58, z * 8)),
                    f"Opcode {op_code} volume reached {count} requests/5m (cohort median {typical:.1f}, robust z={z:.1f}).",
                    op_code=op_code, host_id=host_id, app_host_id=app_host_id, service_code=service_code, pay_channel=channel,
                ))

    # Amounts are compared only within operation and payment-channel cohorts.
    amount_groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in requests:
        if row["amount"] is not None and row["amount"] >= 0:
            amount_groups[(row["op_code"], row["host_id"], row["app_host_id"], row["service_code"], row["pay_channel"])].append(row)
    for (op_code, host_id, app_host_id, service_code, channel), events in amount_groups.items():
        if len(events) < 20:
            continue
        values = [log1p(row["amount"]) for row in events]
        for row, value in zip(events, values, strict=True):
            z = _robust_z(value, values)
            if z >= 5:
                _add(alerts, _alert(
                    row["timestamp"], "transaction_amount_outlier", "warning", row["account"], len(events),
                    min(100, z * 8),
                    f"Amount is a robust-z {z:.1f} outlier within opcode {op_code} / channel {channel}; value withheld.",
                    op_code=op_code, host_id=host_id, app_host_id=app_host_id, service_code=service_code, pay_channel=channel,
                ))

    # Nonzero application result codes are a review signal; validate their domain semantics.
    status_groups: dict[tuple[str, str, str, str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in responses:
        key = (row["op_code"], row["host_id"], row["app_host_id"], row["service_code"],
               row["pay_channel"], _bucket(row["timestamp"], 300))
        status_groups[key].append(row)
    for (op_code, host_id, app_host_id, service_code, channel, _), events in status_groups.items():
        known = [row["status"] for row in events if row["status"] is not None]
        nonzero = sum(1 for status in known if status not in (0, 200, 201, 202))
        if len(known) >= 10 and nonzero / len(known) >= 0.5:
            _add(alerts, _alert(
                events[0]["timestamp"], "transaction_response_code_surge", "warning", op_code, len(known), 68,
                f"{nonzero}/{len(known)} response records have a nonzero/non-2xx status code. Confirm application success-code semantics.",
                op_code=op_code, host_id=host_id, app_host_id=app_host_id,
                service_code=service_code, pay_channel=channel,
            ))

    # Repeated request/correlation IDs can indicate retries or replay. Request and
    # response IDs remain namespace-separated HMACs; masked IDs are omitted by parser.
    identifier_specs = (
        ("transaction_id", "repeated_transaction_id", 3),
        ("backend_transaction_id", "repeated_backend_transaction_id", 3),
        ("app_host_request_id", "repeated_app_request_id", 5),
        ("host_request_id", "repeated_host_request_id", 5),
        ("caller_request_id", "repeated_caller_request_id", 5),
    )
    for field, category, threshold in identifier_specs:
        identifiers: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in requests:
            identifier = row[field]
            if identifier != "unknown":
                identifiers[identifier].append(row)
        for identifier, events in identifiers.items():
            if len(events) >= threshold:
                _add(alerts, _alert(
                    events[0]["timestamp"], category, "warning", identifier, len(events), 70,
                    f"The same pseudonymous {field} occurred in {len(events)} request events; review retries/replay and ID semantics.",
                    op_code=events[0]["op_code"], host_id=events[0]["host_id"],
                    app_host_id=events[0]["app_host_id"], service_code=events[0]["service_code"],
                    pay_channel=events[0]["pay_channel"],
                ))


def _timeline(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bins: dict[int, Counter[str]] = defaultdict(Counter)
    for row in rows:
        bucket = _bucket(row["timestamp"], 300)
        bins[bucket]["access" if row["kind"] == "access" else "transaction"] += 1
        if row["kind"] == "access" and row["status"] is not None and row["status"] >= 500:
            bins[bucket]["http_5xx"] += 1
        if row["kind"] == "transaction" and row["event_type"] == "response" and row["status"] not in (None, 0, 200, 201, 202):
            bins[bucket]["transaction_nonzero_responses"] += 1
    return [
        {"timestamp": _from_bucket(bucket), "access_events": values["access"],
         "transaction_events": values["transaction"], "http_5xx": values["http_5xx"],
         "transaction_nonzero_responses": values["transaction_nonzero_responses"]}
        for bucket, values in sorted(bins.items())
    ]


def _alert(timestamp: str, category: str, severity: str, subject: str, count: int,
           score: float, evidence: str, *, host: str = "", op_code: str = "",
           host_id: str = "", app_host_id: str = "", service_code: str = "", pay_channel: str = "",
           source: str = "", user_agent: str = "", http_version: str = "", upstream: str = "") -> dict[str, Any]:
    return {"timestamp": timestamp, "category": category, "severity": severity,
            "subject": subject, "host": host, "op_code": op_code,
            "host_id": host_id, "app_host_id": app_host_id,
            "service_code": service_code, "pay_channel": pay_channel,
            "source": source, "user_agent": user_agent, "http_version": http_version, "upstream": upstream,
            "count": int(count), "score": round(min(100, max(0, score)), 1), "evidence": evidence}


def _add(alerts: list[dict[str, Any]], alert: dict[str, Any]) -> None:
    alerts.append(alert)


def _robust_z(value: float, reference: list[float]) -> float:
    if not reference:
        return 0.0
    center = float(median(reference))
    mad = float(median([abs(item - center) for item in reference]))
    if mad > 1e-12:
        scale = 1.4826 * mad
    else:
        # A zero MAD is common in burst counters (e.g. 20 requests in every baseline
        # bucket). Keep a small floor rather than letting one attack inflate its own SD.
        scale = max(abs(center) * 0.05, 1e-6)
    return max(0.0, (value - center) / scale)


def _quantile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * q))]


def _bucket(timestamp: str, seconds: int) -> int:
    value = datetime.fromisoformat(timestamp)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return int(value.timestamp()) // seconds * seconds


def _from_bucket(bucket: int) -> str:
    return datetime.fromtimestamp(bucket, UTC).isoformat()
