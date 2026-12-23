"""Comparative peer and time-series anomaly methods for imported transaction/access logs."""

from __future__ import annotations

import warnings
from collections import Counter, defaultdict
from datetime import UTC, datetime
from math import ceil, log1p
from typing import Any

import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest
from sklearn.mixture import GaussianMixture
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import RobustScaler
from statsmodels.tools.sm_exceptions import ConvergenceWarning
from statsmodels.tsa.seasonal import STL
from statsmodels.tsa.statespace.sarimax import SARIMAX

from anomaly.user_ranker import (
    ACCESS_FEATURES,
    TRANSACTION_FEATURES,
    _access_profiles,
    _transaction_profiles,
)

CATALOG = [
    {"id": "robust_peer", "name": "Robust peer deviation", "family": "Peer baseline", "kind": "profile", "available": True,
     "description": "Median/MAD scaled feature distance within access-client or account peers."},
    {"id": "isolation_forest", "name": "Isolation Forest", "family": "Peer model", "kind": "profile", "available": True,
     "description": "Random-partition isolation score over selected user-profile features."},
    {"id": "local_outlier_factor", "name": "Local Outlier Factor", "family": "Density", "kind": "profile", "available": True,
     "description": "Local density comparison; transductive and cohort-relative."},
    {"id": "dbscan", "name": "DBSCAN", "family": "Clustering", "kind": "profile", "available": True,
     "description": "Density clusters; noise points and distance from assigned-cluster centers are ranked."},
    {"id": "gaussian_mixture", "name": "Gaussian mixture", "family": "Density", "kind": "profile", "available": True,
     "description": "Negative mixture log-likelihood; assumes a mixture of Gaussian feature populations."},
    {"id": "moving_average", "name": "Moving-average forecast", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "One-step trailing-median forecast of hourly account transaction count or log outflow."},
    {"id": "ewma", "name": "EWMA residual", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "Exponentially weighted one-step forecast; requires a sufficiently long hourly series."},
    {"id": "cusum", "name": "CUSUM shift", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "One-sided cumulative standardized positive residuals for sustained increases."},
    {"id": "arima", "name": "ARIMA(1,1,1)", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "Holdout forecast residuals; requires at least 24 consecutive hourly buckets per account."},
    {"id": "sarima", "name": "SARIMA(1,1,0)×(1,0,0,24)", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "Daily seasonal holdout forecast; requires at least 72 consecutive hourly buckets."},
    {"id": "sarimax", "name": "SARIMAX(1,1,0) + hour-of-day terms", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "Seasonal holdout forecast with known sine/cosine hour-of-day exogenous terms; requires 72 buckets."},
    {"id": "stl", "name": "STL seasonal residual", "family": "Time series", "kind": "timeseries", "available": True,
     "description": "Robust 24-hour STL decomposition and extrapolated seasonal/trend holdout residual."},
    {"id": "hdbscan", "name": "HDBSCAN", "family": "Clustering", "kind": "profile", "available": False,
     "description": "Not installed; use DBSCAN as the available density-clustering comparison."},
    {"id": "random_forest", "name": "Random Forest classifier", "family": "Supervised", "kind": "supervised", "available": False,
     "description": "Requires verified transaction outcome labels; this export pipeline has no approved label mapping yet."},
    {"id": "xgboost", "name": "XGBoost classifier", "family": "Supervised", "kind": "supervised", "available": False,
     "description": "Requires verified outcome labels and the optional XGBoost package."},
    {"id": "catboost", "name": "CatBoost classifier", "family": "Supervised", "kind": "supervised", "available": False,
     "description": "Requires verified outcome labels and the optional CatBoost package."},
]
ALGORITHM_BY_ID = {item["id"]: item for item in CATALOG}
MAX_HOURLY_BUCKETS = 24 * 366

DEFAULT_ALGORITHMS = [
    "robust_peer", "isolation_forest", "local_outlier_factor", "dbscan", "gaussian_mixture",
    "moving_average", "ewma", "cusum",
]


def run_comparison(
    events: list[dict[str, Any]], *, algorithms: list[str], selected_groups: list[str],
    percentile: float = .95, min_profiles: int = 20, target: str = "transaction_count", seed: int = 42,
) -> dict[str, Any]:
    if not .90 <= percentile <= .99:
        raise ValueError("percentile must be from 0.90 through 0.99")
    if not 10 <= min_profiles <= 10_000:
        raise ValueError("minimum peer profiles must be between 10 and 10,000")
    if target not in {"transaction_count", "transaction_amount"}:
        raise ValueError("target must be transaction_count or transaction_amount")
    methods = list(dict.fromkeys(algorithms))
    if not methods:
        raise ValueError("Choose at least one algorithm")
    unknown = sorted(set(methods) - set(ALGORITHM_BY_ID))
    if unknown:
        raise ValueError("Unknown algorithm(s): " + ", ".join(unknown))
    groups = list(dict.fromkeys(selected_groups))
    if not groups:
        raise ValueError("Choose at least one feature group")
    feature_map = {**ACCESS_FEATURES, **TRANSACTION_FEATURES}
    unknown_groups = sorted(set(groups) - set(feature_map))
    if unknown_groups:
        raise ValueError("Unknown feature group(s): " + ", ".join(unknown_groups))

    models: list[dict[str, Any]] = []
    selected_peer_methods = [m for m in methods if ALGORITHM_BY_ID[m]["kind"] == "profile" and ALGORITHM_BY_ID[m]["available"]]
    access_groups = [group for group in groups if group in ACCESS_FEATURES]
    tx_groups = [group for group in groups if group in TRANSACTION_FEATURES]
    if selected_peer_methods:
        if access_groups:
            profiles = _access_profiles(events)
            columns = [name for group in access_groups for name in ACCESS_FEATURES[group]]
            for offset, method in enumerate(selected_peer_methods):
                models.append(_fit_peer_model(method, "access_clients", profiles, columns, percentile, min_profiles, seed + offset))
        if tx_groups:
            profiles = _transaction_profiles(events)
            columns = [name for group in tx_groups for name in TRANSACTION_FEATURES[group]]
            for offset, method in enumerate(selected_peer_methods):
                models.append(_fit_peer_model(method, "transaction_accounts", profiles, columns, percentile, min_profiles, seed + 100 + offset))
    for method in methods:
        spec = ALGORITHM_BY_ID[method]
        if spec["kind"] == "supervised" or not spec["available"]:
            status = "requires_labels" if spec["kind"] == "supervised" else "dependency_unavailable"
            models.append(_empty_model(method, "not_run", status, spec["description"]))
        elif spec["kind"] == "timeseries":
            models.append(_fit_time_series(method, events, target, percentile))

    ranked = [dict(profile, algorithm=model["algorithm"], model_name=ALGORITHM_BY_ID[model["algorithm"]]["name"],
                   domain=model["domain"]) for model in models for profile in model.get("profiles", []) if profile.get("is_anomaly")]
    ranked.sort(key=lambda item: (item["score_percentile"], item["is_anomaly"]), reverse=True)
    for rank, row in enumerate(ranked[:300], 1):
        row["overall_rank"] = rank
    trained = sum(model["status"] == "trained" for model in models)
    total_flagged = sum(model.get("flagged_profiles", 0) for model in models)
    return {
        "training_status": "trained" if trained else "insufficient_data",
        "selected_algorithms": methods,
        "selected_feature_groups": groups,
        "target": target,
        "percentile_cutoff": percentile,
        "minimum_peer_profiles": min_profiles,
        "models": models,
        "ranked_findings": ranked[:300],
        "flagged_profiles": total_flagged,
        "ranked_findings_returned": len(ranked[:300]),
        "accuracy_note": "Unsupervised scores are within-model rankings, not probabilities or accuracy. Accuracy requires independently reviewed labels and time-based validation.",
        "target_note": "Transaction amount is log-scaled from the imported amount field; direction is not inferred, so verify it represents outbound value before interpreting it as outflow.",
        "time_series_note": "Hourly gaps are filled with zero; only use exports covering the full interval. Time-series ranking needs at least 10 eligible account histories and tests a 3–24 hour holdout; seasonal methods also require long hourly history.",
    }


def _empty_model(algorithm: str, domain: str, status: str, reason: str) -> dict[str, Any]:
    return {"algorithm": algorithm, "name": ALGORITHM_BY_ID[algorithm]["name"], "family": ALGORITHM_BY_ID[algorithm]["family"],
            "domain": domain, "status": status, "reason": reason, "profile_count": 0,
            "flagged_profiles": 0, "profiles": []}


def _fit_peer_model(
    algorithm: str, domain: str, profiles: list[dict[str, Any]], columns: list[str],
    percentile: float, minimum: int, seed: int,
) -> dict[str, Any]:
    base = _empty_model(algorithm, domain, "insufficient_profiles", "")
    population_count = len(profiles)
    base["profile_count"] = population_count
    base["population_count"] = population_count
    base["feature_names"] = columns
    if population_count < minimum:
        base["reason"] = f"Need at least {minimum} distinct peer profiles; found {population_count}."
        return base
    caps = {"local_outlier_factor": 5_000, "dbscan": 5_000, "gaussian_mixture": 20_000,
            "isolation_forest": 20_000, "robust_peer": 100_000}
    cap = caps[algorithm]
    sampled = population_count > cap
    if sampled:
        rng = np.random.default_rng(seed)
        indices = np.sort(rng.choice(population_count, size=cap, replace=False))
        profiles = [profiles[int(index)] for index in indices]
    base["profile_count"] = len(profiles)
    base["sampled_profiles"] = sampled
    matrix = np.asarray([[float(p["features"].get(name, 0.0)) for name in columns] for p in profiles], dtype=float)
    varying = np.std(matrix, axis=0) > 1e-10
    matrix = matrix[:, varying]
    names = [name for name, keep in zip(columns, varying, strict=True) if keep]
    if matrix.shape[1] == 0:
        base["status"] = "insufficient_variation"
        base["reason"] = "Selected features are constant across this peer population."
        return base
    scaled = RobustScaler(quantile_range=(10, 90)).fit_transform(matrix)
    extra: dict[str, Any] = {}
    try:
        if algorithm == "robust_peer":
            center = np.median(scaled, axis=0)
            spread = np.maximum(1.0, np.median(np.abs(scaled - center), axis=0) * 1.4826)
            scores = np.sqrt(np.mean(((scaled - center) / spread) ** 2, axis=1))
        elif algorithm == "isolation_forest":
            model = IsolationForest(n_estimators=200, contamination="auto", random_state=seed, n_jobs=1).fit(scaled)
            scores = -model.score_samples(scaled)
        elif algorithm == "local_outlier_factor":
            neighbors = min(20, len(profiles) - 1)
            search = NearestNeighbors(n_neighbors=min(neighbors + 2, len(profiles))).fit(scaled)
            distances, indices = search.kneighbors(scaled)
            peer_distances, peer_indices = [], []
            for i, (row_distances, row_indices) in enumerate(zip(distances, indices, strict=True)):
                valid = [(float(distance), int(index)) for distance, index in zip(row_distances, row_indices, strict=True) if index != i]
                valid = valid[:neighbors]
                peer_distances.append([item[0] for item in valid])
                peer_indices.append([item[1] for item in valid])
            k_distances = np.asarray([values[-1] for values in peer_distances], dtype=float)
            local_density = np.asarray([
                1.0 / max(float(np.mean([max(k_distances[j], distance) for distance, j in zip(dists, inds, strict=True)])), 1e-12)
                for dists, inds in zip(peer_distances, peer_indices, strict=True)
            ])
            scores = np.asarray([
                float(np.mean(local_density[peer_indices[i]]) / local_density[i])
                for i in range(len(profiles))
            ])
            extra["neighbors"] = neighbors
        elif algorithm == "dbscan":
            min_samples = min(len(profiles), max(5, int(ceil(.02 * len(profiles)))))
            model = DBSCAN(eps=1.5, min_samples=min_samples).fit(scaled)
            labels = model.labels_
            cluster_count = len(set(labels) - {-1})
            noise_count = int(np.sum(labels == -1))
            extra.update({"cluster_count": cluster_count, "noise_count": noise_count,
                          "eps": 1.5, "min_samples": min_samples})
            if cluster_count == 0:
                base.update({"status": "no_cluster_structure", "reason": "DBSCAN labeled every profile as noise; it did not find a stable density cluster.", **extra})
                return base
            centers = {label: np.mean(scaled[labels == label], axis=0) for label in set(labels) if label >= 0}
            distances = np.zeros(len(profiles), dtype=float)
            for i, label in enumerate(labels):
                if label >= 0:
                    distances[i] = float(np.linalg.norm(scaled[i] - centers[label]))
                else:
                    distances[i] = float(np.max(np.linalg.norm(scaled - scaled[i], axis=1)))
            scores = distances + (labels == -1) * (np.max(distances, initial=0.0) + 1.0)
        elif algorithm == "gaussian_mixture":
            distinct_rows = len(np.unique(scaled, axis=0))
            components = min(3, max(1, len(profiles) // 10), distinct_rows)
            model = GaussianMixture(n_components=components, covariance_type="diag", reg_covar=1e-4,
                                    random_state=seed, n_init=2, max_iter=150).fit(scaled)
            scores = -model.score_samples(scaled)
            extra["components"] = components
        else:
            return _empty_model(algorithm, domain, "not_run", "Algorithm is not implemented.")
    except (ValueError, FloatingPointError, np.linalg.LinAlgError) as exc:
        base["status"] = "training_failed"
        base["reason"] = f"Could not fit this algorithm on the selected cohort ({type(exc).__name__})."
        return base
    flagged = _top_flags(scores, percentile)
    score_ranks = _percentiles(scores)
    rows = []
    for index, profile in enumerate(profiles):
        deviations = _deviations(matrix, names, index)
        rows.append({"entity_type": profile["entity_type"], "subject": profile["subject"],
                     "linked_mobile": profile.get("linked_mobile", ""), "event_count": profile.get("event_count", 0),
                     "request_count": profile.get("request_count", profile.get("event_count", 0)),
                     "score_percentile": round(float(score_ranks[index]), 1), "raw_score": round(float(scores[index]), 6),
                     "is_anomaly": bool(flagged[index]), "top_deviations": deviations[:4],
                     "selected_features": {name: round(float(profile["features"].get(name, 0.0)), 5) for name in names},
                     "reason": "; ".join(f"{d['feature']} robust-z={d['robust_z']}" for d in deviations[:3])})
    rows.sort(key=lambda item: (item["is_anomaly"], item["score_percentile"]), reverse=True)
    reason = f"Randomly sampled {len(profiles)} of {population_count} profiles to bound model runtime." if sampled else ""
    base.update({"status": "trained", "reason": reason, "feature_names": names, "percentile_cutoff": percentile,
                 "flagged_profiles": int(np.sum(flagged)), "profiles": rows[:200], **extra})
    return base


def _fit_time_series(algorithm: str, events: list[dict[str, Any]], target: str, percentile: float) -> dict[str, Any]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event.get("kind") != "transaction" or event.get("event_type") == "response":
            continue
        if event.get("account", "unknown") != "unknown":
            grouped[("account", event["account"])].append(event)
        elif event.get("mobile", "unknown") != "unknown":
            grouped[("mobile", event["mobile"])].append(event)
    min_points = 72 if algorithm in {"sarima", "sarimax"} else 48 if algorithm == "stl" else 24 if algorithm == "arima" else 12
    eligible = []
    for (entity_type, subject), rows in grouped.items():
        by_hour: Counter[int] = Counter()
        amounts: dict[int, float] = defaultdict(float)
        for row in rows:
            timestamp = datetime.fromisoformat(row["timestamp"])
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=UTC)
            hour = int(timestamp.timestamp()) // 3600
            by_hour[hour] += 1
            if row.get("amount") is not None and row["amount"] >= 0:
                amounts[hour] += float(row["amount"])
        if not by_hour:
            continue
        start, end = min(by_hour), max(by_hour)
        span = end - start + 1
        if span > MAX_HOURLY_BUCKETS or span < min_points:
            continue
        if target == "transaction_amount" and not amounts:
            continue
        activity = sum(by_hour.values()) if target == "transaction_count" else sum(amounts.values())
        eligible.append({"entity_type": entity_type, "subject": subject, "event_count": sum(by_hour.values()),
                         "start_hour": start, "end_hour": end, "by_hour": by_hour,
                         "amounts": amounts, "activity": activity})
    # Require multiple account histories; one series cannot establish peer-relative ranks.
    eligible_count = len(eligible)
    if eligible_count < 10:
        spec = _empty_model(algorithm, "transaction_time_series", "insufficient_profiles",
                            f"Need at least 10 eligible account histories; found {eligible_count}.")
        spec.update({"profile_count": eligible_count, "eligible_profile_count": eligible_count,
                     "min_hourly_buckets": min_points})
        return spec
    # Choose the 25 most active eligible series before filling any hourly gaps, bounding memory and fit time.
    eligible.sort(key=lambda item: item["activity"], reverse=True)
    capped = eligible_count > 25
    eligible = eligible[:25]
    series = []
    for profile in eligible:
        hours = range(profile["start_hour"], profile["end_hour"] + 1)
        if target == "transaction_amount":
            values = np.asarray([log1p(profile["amounts"].get(hour, 0.0)) for hour in hours], dtype=float)
        else:
            values = np.asarray([profile["by_hour"].get(hour, 0) for hour in hours], dtype=float)
        series.append({"entity_type": profile["entity_type"], "subject": profile["subject"],
                       "event_count": int(profile["event_count"]), "values": values,
                       "start_hour": profile["start_hour"]})
    spec = _empty_model(algorithm, "transaction_time_series", "insufficient_history", "")
    spec.update({"profile_count": len(series), "eligible_profile_count": eligible_count,
                 "min_hourly_buckets": min_points, "minimum_series_peers": 10,
                 "series_cap": 25 if capped else None})
    if not series:
        spec["reason"] = f"No account/mobile series has the {min_points} consecutive hourly buckets required by this method."
        return spec
    raw_scores = []
    candidates = []
    fit_failures = 0
    for profile in series:
        values = profile["values"]
        horizon = min(24, max(3, len(values) // 5))
        split = len(values) - horizon
        train, actual = values[:split], values[split:]
        if len(train) < 8 or len(actual) < 3:
            continue
        try:
            predictions = _forecast(algorithm, train, horizon, profile["start_hour"] + split)
        except Exception:
            fit_failures += 1
            continue
        residuals = actual[:len(predictions)] - predictions
        scale = _robust_scale(np.diff(train) if len(train) > 1 else train)
        z = np.maximum(0.0, residuals / scale)
        if algorithm == "cusum":
            k = .5
            score = float(np.max(np.cumsum(np.maximum(0, z - k))))
            point_index = int(np.argmax(np.cumsum(np.maximum(0, z - k))))
        else:
            score = float(np.max(z, initial=0.0))
            point_index = int(np.argmax(z)) if len(z) else 0
        timestamp_hour = profile["start_hour"] + split + point_index
        candidates.append({"entity_type": profile["entity_type"], "subject": profile["subject"],
                           "event_count": profile["event_count"], "request_count": profile["event_count"],
                           "observed": round(float(actual[min(point_index, len(actual)-1)]), 5),
                           "expected": round(float(predictions[min(point_index, len(predictions)-1)]), 5),
                           "timestamp": datetime.fromtimestamp(timestamp_hour * 3600, UTC).isoformat(),
                           "raw_score": score, "reason": f"Largest positive holdout residual: {score:.2f} robust scale(s)."})
        raw_scores.append(score)
    if not candidates:
        status = "training_failed" if fit_failures else "insufficient_history"
        reason = (f"All {fit_failures} eligible account fits failed or did not converge."
                  if fit_failures else "Forecast fitting produced no valid account series.")
        spec.update({"status": status, "reason": reason, "fit_failures": fit_failures})
        return spec
    ranks = _percentiles(np.asarray(raw_scores))
    flags = _top_flags(np.asarray(raw_scores), percentile)
    for index, candidate in enumerate(candidates):
        candidate["score_percentile"] = round(float(ranks[index]), 1)
        candidate["is_anomaly"] = bool(flags[index])
    candidates.sort(key=lambda item: (item["is_anomaly"], item["score_percentile"]), reverse=True)
    spec.update({"status": "trained", "reason": "", "fit_failures": fit_failures,
                 "flagged_profiles": sum(c["is_anomaly"] for c in candidates),
                 "percentile_cutoff": percentile, "profiles": candidates})
    notes = []
    if fit_failures:
        notes.append(f"{fit_failures} account series did not fit/converge and were omitted")
    if capped:
        notes.append("only the 25 highest-activity eligible profiles were fit to bound runtime")
    if notes:
        spec["reason"] = "; ".join(notes) + "."
    return spec


def _forecast(algorithm: str, train: np.ndarray, horizon: int, start_hour: int) -> np.ndarray:
    if algorithm == "moving_average":
        window = min(24, len(train))
        state = float(np.mean(train[-window:]))
        output = []
        for _ in range(horizon):
            output.append(state)
        return np.asarray(output)
    if algorithm == "ewma":
        alpha = .3
        state = float(train[0])
        for value in train[1:]:
            state = alpha * float(value) + (1 - alpha) * state
        return np.full(horizon, state, dtype=float)
    if algorithm == "cusum":
        return np.full(horizon, float(np.median(train[-min(24, len(train)): ])), dtype=float)
    if algorithm == "stl":
        fit = STL(train, period=24, robust=True).fit()
        tail = fit.trend[-min(24, len(fit.trend)):]
        slope = float(np.polyfit(np.arange(len(tail)), tail, 1)[0]) if len(tail) > 1 else 0.0
        output = []
        for step in range(horizon):
            trend = float(fit.trend[-1]) + slope * (step + 1)
            seasonal = float(fit.seasonal[(len(train) + step) % 24])
            output.append(max(0.0, trend + seasonal))
        return np.asarray(output)
    seasonal = algorithm == "sarima"
    exog_train = _hour_exog(start_hour - len(train), len(train)) if algorithm == "sarimax" else None
    exog_future = _hour_exog(start_hour, horizon) if algorithm == "sarimax" else None
    order = (1, 1, 1) if algorithm == "arima" else (1, 0, 0) if algorithm == "sarimax" else (1, 1, 0)
    seasonal_order = (1, 0, 0, 24) if seasonal else (0, 0, 0, 0)
    model = SARIMAX(
        train, order=order, seasonal_order=seasonal_order,
        exog=exog_train, enforce_stationarity=False, enforce_invertibility=False,
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ConvergenceWarning)
        result = model.fit(disp=False, maxiter=100, method="lbfgs")
    if not result.mle_retvals.get("converged", True):
        raise RuntimeError("state-space model did not converge")
    forecast = result.get_forecast(steps=horizon, exog=exog_future).predicted_mean
    return np.maximum(0.0, np.asarray(forecast, dtype=float))


def _hour_exog(start_hour: int, length: int) -> np.ndarray:
    hours = np.asarray([(start_hour + i) % 24 for i in range(length)], dtype=float)
    return np.column_stack([np.sin(2 * np.pi * hours / 24), np.cos(2 * np.pi * hours / 24)])


def _deviations(matrix: np.ndarray, names: list[str], index: int) -> list[dict[str, Any]]:
    result = []
    for column, name in enumerate(names):
        values = matrix[:, column]
        center = float(np.median(values))
        scale = max(_robust_scale(values), 1e-6)
        result.append({"feature": name, "value": round(float(matrix[index, column]), 5),
                       "robust_z": round((float(matrix[index, column]) - center) / scale, 2)})
    return sorted(result, key=lambda item: abs(item["robust_z"]), reverse=True)


def _robust_scale(values: np.ndarray) -> float:
    center = float(np.median(values)) if len(values) else 0.0
    mad = float(np.median(np.abs(values - center))) if len(values) else 0.0
    std = float(np.std(values)) if len(values) else 0.0
    return max(1.4826 * mad, std * .1, abs(center) * .05, 1e-6)


def _percentiles(values: np.ndarray) -> np.ndarray:
    return np.asarray([100 * np.mean(values <= value) for value in values], dtype=float)


def _top_flags(values: np.ndarray, percentile: float) -> np.ndarray:
    """Select a bounded top-tail count; suppress all-zero residual populations."""
    flags = np.zeros(len(values), dtype=bool)
    if not len(values) or float(np.max(values)) <= 1e-12:
        return flags
    count = max(1, int(ceil((1 - percentile) * len(values))))
    order = np.argsort(-values, kind="stable")
    flags[order[:count]] = True
    return flags
