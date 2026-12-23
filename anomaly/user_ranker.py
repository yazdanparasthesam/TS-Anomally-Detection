"""Peer-population Isolation Forest ranking for pseudonymous access/transaction users."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from math import log1p
from statistics import median
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

ACCESS_FEATURES = {
    "access_volume": ["log_access_events", "log_peak_requests_5m"],
    "route_diversity": ["log_distinct_paths", "log_distinct_hosts", "log_method_diversity"],
    "response_errors": ["http_4xx_rate", "http_5xx_rate", "authorization_failure_rate"],
    "latency": ["log_request_time_p95", "log_upstream_time_p95"],
    "response_size": ["log_response_bytes_p95", "log_response_bytes_total"],
    "connection_reuse": ["log_max_connection_requests"],
    "client_fingerprint": ["ua_family_count", "automated_ua_rate", "http_version_count", "backend_count", "source_service_count"],
}
TRANSACTION_FEATURES = {
    "transaction_velocity": ["log_transaction_requests", "log_peak_transactions_5m"],
    "amount_behavior": ["log_mean_amount", "log_max_amount", "amount_cv"],
    "result_codes": ["response_failure_rate", "log_response_events"],
    "operation_mix": ["op_code_count"],
    "service_fanout": ["service_code_count", "host_id_count", "app_host_id_count"],
    "channel_mix": ["pay_channel_count"],
    "transaction_flow": ["transaction_id_reuse_rate", "request_response_gap_rate", "log_request_response_latency_p95"],
}
ALL_FEATURES = {**ACCESS_FEATURES, **TRANSACTION_FEATURES}
MINIMUM_PROFILES = 20


def rank_users(
    events: list[dict[str, Any]], *, selected_groups: list[str], percentile: float = .95,
    min_profiles: int = MINIMUM_PROFILES, seed: int = 42,
) -> dict[str, Any]:
    """Fit separate IF models on per-client and per-account pseudonymous profiles."""
    if not .90 <= percentile <= .99:
        raise ValueError("percentile must be from 0.90 through 0.99")
    if not 10 <= min_profiles <= 10_000:
        raise ValueError("minimum peer profiles must be between 10 and 10,000")
    groups = list(dict.fromkeys(selected_groups))
    unknown = sorted(set(groups) - set(ALL_FEATURES))
    if unknown:
        raise ValueError("unknown feature group(s): " + ", ".join(unknown))

    access_groups = [name for name in groups if name in ACCESS_FEATURES]
    transaction_groups = [name for name in groups if name in TRANSACTION_FEATURES]
    output = {
        "selected_feature_groups": groups,
        "percentile_cutoff": percentile,
        "minimum_peer_profiles": min_profiles,
        "models": {},
        "warning": "Isolation Forest ranks peer outliers from this import; scores are not probabilities or proof of malicious behavior.",
        "identifier_policy": "Subjects are HMAC pseudonyms only. Amount features are log-scaled; original values are not returned.",
    }
    if access_groups:
        cols = [feature for group in access_groups for feature in ACCESS_FEATURES[group]]
        profiles = _access_profiles(events)
        output["models"]["access_clients"] = _fit_profiles(profiles, cols, percentile, min_profiles, seed)
    else:
        output["models"]["access_clients"] = _not_selected("No access feature groups selected")
    if transaction_groups:
        cols = [feature for group in transaction_groups for feature in TRANSACTION_FEATURES[group]]
        profiles = _transaction_profiles(events)
        output["models"]["transaction_accounts"] = _fit_profiles(profiles, cols, percentile, min_profiles, seed + 1)
    else:
        output["models"]["transaction_accounts"] = _not_selected("No transaction feature groups selected")

    flagged = sum(model.get("flagged_profiles", 0) for model in output["models"].values())
    output["flagged_profiles"] = flagged
    ranked_users = sorted(
        [profile for model in output["models"].values() for profile in model.get("profiles", [])],
        key=lambda item: (item["isolation_score"], item["is_anomaly"]), reverse=True,
    )[:200]
    for overall_rank, profile in enumerate(ranked_users, 1):
        profile["overall_rank"] = overall_rank
    output["ranked_users"] = ranked_users
    output["training_status"] = "trained" if any(m.get("status") == "trained" for m in output["models"].values()) else "insufficient_data"
    return output


def _not_selected(reason: str) -> dict[str, Any]:
    return {"status": "not_selected", "reason": reason, "profile_count": 0,
            "feature_names": [], "flagged_profiles": 0, "profiles": []}


def _fit_profiles(
    profiles: list[dict[str, Any]], feature_names: list[str], percentile: float,
    minimum: int, seed: int,
) -> dict[str, Any]:
    if not profiles:
        return {"status": "no_profiles", "reason": "No pseudonymous subjects with these event types were present.",
                "profile_count": 0, "feature_names": feature_names, "flagged_profiles": 0, "profiles": []}
    if len(profiles) < minimum:
        return {"status": "insufficient_profiles", "reason": f"Need at least {minimum} peer profiles; found {len(profiles)}.",
                "profile_count": len(profiles), "feature_names": feature_names, "flagged_profiles": 0, "profiles": []}

    matrix = np.asarray([[float(profile["features"].get(name, 0.0)) for name in feature_names] for profile in profiles], dtype=float)
    varying = np.std(matrix, axis=0) > 1e-10
    matrix = matrix[:, varying]
    names = [name for name, is_varying in zip(feature_names, varying, strict=True) if is_varying]
    if matrix.shape[1] == 0:
        return {"status": "insufficient_variation", "reason": "Selected features are constant across the peer population.",
                "profile_count": len(profiles), "feature_names": [], "flagged_profiles": 0, "profiles": []}

    scaled = RobustScaler(quantile_range=(10, 90)).fit_transform(matrix)
    model = IsolationForest(
        n_estimators=200, max_samples=min(512, len(profiles)), contamination="auto",
        random_state=seed, n_jobs=1,
    ).fit(scaled)
    raw_scores = -model.score_samples(scaled)
    cutoff = float(np.quantile(raw_scores, percentile))
    order = np.argsort(-raw_scores, kind="stable")
    rank = np.empty(len(order), dtype=int)
    rank[order] = np.arange(1, len(order) + 1)
    flagged = raw_scores >= cutoff
    for i, profile in enumerate(profiles):
        feature_details = _feature_deviations(matrix, names, i)
        profile["rank"] = int(rank[i])
        profile["isolation_score"] = round(100 * float(np.mean(raw_scores <= raw_scores[i])), 1)
        profile["isolation_percentile"] = profile["isolation_score"]
        profile["is_anomaly"] = bool(flagged[i])
        profile["top_deviations"] = feature_details[:5]
        profile["selected_features"] = {name: round(float(profile["features"].get(name, 0.0)), 5) for name in names}
        # UI receives pseudonyms and engineered values only, never normalized raw event rows.
        profile.pop("features", None)
    ordered = sorted(profiles, key=lambda item: (item["is_anomaly"], item["isolation_score"]), reverse=True)
    return {"status": "trained", "profile_count": len(profiles), "feature_names": names,
            "percentile_cutoff": percentile, "raw_score_cutoff": round(cutoff, 7),
            "flagged_profiles": int(np.sum(flagged)), "profiles": ordered[:200]}


def _access_profiles(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["kind"] == "access" and event["client"] != "unknown":
            grouped[event["client"]].append(event)
    profiles = []
    automated = {"unirest", "okhttp", "curl", "python", "crawler", "bot", "java"}
    for client, rows in grouped.items():
        statuses = [row["status"] for row in rows if row["status"] is not None]
        request_times = [row["request_time"] for row in rows if row["request_time"] is not None and row["request_time"] >= 0]
        upstream_times = [row["upstream_time"] for row in rows if row["upstream_time"] is not None and row["upstream_time"] >= 0]
        bytes_values = [row["bytes_sent"] for row in rows if row["bytes_sent"] is not None and row["bytes_sent"] >= 0]
        connections = [row["connection_requests"] for row in rows if row["connection_requests"] is not None and row["connection_requests"] >= 0]
        timestamps = [_as_datetime(row["timestamp"]) for row in rows]
        bins = Counter(int(dt.timestamp()) // 300 for dt in timestamps)
        ua = {row["user_agent"] for row in rows if row["user_agent"] != "unknown"}
        features = {
            "log_access_events": log1p(len(rows)),
            "log_peak_requests_5m": log1p(max(bins.values(), default=0)),
            "log_distinct_paths": log1p(len({row["path"] for row in rows if row["path"]})),
            "log_distinct_hosts": log1p(len({row["host"] for row in rows if row["host"] != "unknown"})),
            "log_method_diversity": log1p(len({row["method"] for row in rows if row["method"] != "UNKNOWN"})),
            "http_4xx_rate": _rate(statuses, lambda value: 400 <= value < 500),
            "http_5xx_rate": _rate(statuses, lambda value: value >= 500),
            "authorization_failure_rate": _rate(statuses, lambda value: value in (401, 403)),
            "log_request_time_p95": log1p(_quantile(request_times, .95)),
            "log_upstream_time_p95": log1p(_quantile(upstream_times, .95)),
            "log_response_bytes_p95": log1p(_quantile(bytes_values, .95)),
            "log_response_bytes_total": log1p(sum(bytes_values)),
            "log_max_connection_requests": log1p(max(connections, default=0)),
            "ua_family_count": float(len(ua)),
            "automated_ua_rate": sum(row["user_agent"] in automated for row in rows) / len(rows),
            "http_version_count": float(len({row["http_version"] for row in rows if row["http_version"] != "unknown"})),
            "backend_count": float(len({row["upstream"] for row in rows if row["upstream"] != "unknown"})),
            "source_service_count": float(len({row["source_service"] for row in rows if row["source_service"] != "unknown"})),
        }
        profiles.append({"entity_type": "client", "subject": client, "event_count": len(rows), "features": features})
    return profiles


def _transaction_profiles(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["kind"] != "transaction":
            continue
        if event["account"] != "unknown":
            grouped[("account", event["account"])].append(event)
        elif event["mobile"] != "unknown":
            grouped[("mobile", event["mobile"])].append(event)
    profiles = []
    for (entity_type, subject), rows in grouped.items():
        requests = [row for row in rows if row["event_type"] != "response"]
        responses = [row for row in rows if row["event_type"] == "response"]
        amounts = [row["amount"] for row in requests if row["amount"] is not None and row["amount"] >= 0]
        log_amounts = [log1p(amount) for amount in amounts]
        tx_bins = Counter(int(_as_datetime(row["timestamp"]).timestamp()) // 300 for row in requests)
        response_codes = [row["status"] for row in responses if row["status"] is not None]
        ids: dict[str, Counter[str]] = defaultdict(Counter)
        id_times: dict[str, dict[str, datetime]] = defaultdict(dict)
        for row in rows:
            identifier = row["transaction_id"]
            if identifier != "unknown":
                event_type = row["event_type"]
                ids[identifier][event_type] += 1
                time_key = "response" if event_type == "response" else "request"
                timestamp = _as_datetime(row["timestamp"])
                if time_key not in id_times[identifier] or timestamp < id_times[identifier][time_key]:
                    id_times[identifier][time_key] = timestamp
        known_ids = list(ids)
        reused_ids = sum(1 for identifier in known_ids if ids[identifier]["request"] > 1)
        paired_ids = sum(1 for identifier in known_ids if ids[identifier]["request"] > 0 and ids[identifier]["response"] > 0)
        request_ids = sum(1 for identifier in known_ids if ids[identifier]["request"] > 0)
        latencies = []
        for identifier in known_ids:
            times = id_times[identifier]
            if "request" in times and "response" in times:
                elapsed = (times["response"] - times["request"]).total_seconds()
                if 0 <= elapsed <= 86_400:
                    latencies.append(elapsed)
        mean_amount = sum(log_amounts) / len(log_amounts) if log_amounts else 0.0
        cv = float(np.std(log_amounts) / max(abs(mean_amount), 1e-6)) if len(log_amounts) > 1 else 0.0
        features = {
            "log_transaction_requests": log1p(len(requests)),
            "log_peak_transactions_5m": log1p(max(tx_bins.values(), default=0)),
            "log_mean_amount": mean_amount,
            "log_max_amount": max(log_amounts, default=0.0),
            "amount_cv": cv,
            "response_failure_rate": _rate(response_codes, lambda value: value not in (0, 200, 201, 202)),
            "log_response_events": log1p(len(responses)),
            "op_code_count": float(len({row["op_code"] for row in requests if row["op_code"] != "unknown"})),
            "service_code_count": float(len({row["service_code"] for row in requests if row["service_code"] != "unknown"})),
            "pay_channel_count": float(len({row["pay_channel"] for row in requests if row["pay_channel"] != "unknown"})),
            "host_id_count": float(len({row["host_id"] for row in requests if row["host_id"] != "unknown"})),
            "app_host_id_count": float(len({row["app_host_id"] for row in requests if row["app_host_id"] != "unknown"})),
            "transaction_id_reuse_rate": reused_ids / max(1, len(known_ids)),
            "request_response_gap_rate": 1 - paired_ids / request_ids if request_ids else 0.0,
            "log_request_response_latency_p95": log1p(_quantile(latencies, .95)),
        }
        mobile_ids = sorted({row["mobile"] for row in rows if row["mobile"] != "unknown"})
        profiles.append({"entity_type": entity_type, "subject": subject, "linked_mobile": mobile_ids[0] if mobile_ids else "",
                         "event_count": len(rows), "request_count": len(requests), "features": features})
    return profiles


def _feature_deviations(matrix: np.ndarray, names: list[str], index: int) -> list[dict[str, Any]]:
    deviations = []
    for column, name in enumerate(names):
        values = matrix[:, column].tolist()
        center = float(median(values))
        mad = float(median([abs(value - center) for value in values]))
        scale = max(1.4826 * mad, abs(center) * .05, 1e-6)
        z = (float(matrix[index, column]) - center) / scale
        deviations.append({"feature": name, "value": round(float(matrix[index, column]), 5), "robust_z": round(z, 2)})
    return sorted(deviations, key=lambda item: abs(item["robust_z"]), reverse=True)


def _rate(values: list[float], predicate) -> float:
    return sum(1 for value in values if predicate(value)) / len(values) if values else 0.0


def _quantile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * q))]


def _as_datetime(timestamp: str) -> datetime:
    value = datetime.fromisoformat(timestamp)
    return value if value.tzinfo else value.replace(tzinfo=datetime.now().astimezone().tzinfo)
