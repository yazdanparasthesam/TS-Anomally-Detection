"""Per-vhost seasonal robust statistics plus a gated Isolation Forest ensemble."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from anomaly.config import DetectorConfig

FEATURES = ["log_requests", "log_errors", "error_ratio", "error_rate_of_change", "traffic_rate_of_change"]


class HostModel:
    def __init__(self, config: DetectorConfig, seed: int = 42):
        self.config = config
        self.seed = seed
        self.scaler: RobustScaler | None = None
        self.forest: IsolationForest | None = None
        self.cutoff: float | None = None
        self.ready = False
        self.training_samples = 0

    def fit(self, history: pd.DataFrame, *, cutoff: pd.Timestamp, step_seconds: int) -> bool:
        training = history.loc[pd.to_datetime(history["timestamp"], utc=True) < cutoff].copy()
        if len(training) < self.config.min_training_samples:
            return False
        features = _features(training)
        valid = np.isfinite(features).all(axis=1)
        features = features[valid]
        if len(features) < self.config.min_training_samples or np.all(np.std(features, axis=0) < 1e-8):
            return False
        self.scaler = RobustScaler(quantile_range=(10, 90)).fit(features)
        scaled = self.scaler.transform(features)
        self.forest = IsolationForest(
            n_estimators=160, max_samples=min(512, len(scaled)), contamination="auto",
            random_state=self.seed, n_jobs=1,
        ).fit(scaled)
        scores = -self.forest.score_samples(scaled)
        self.cutoff = float(np.quantile(scores, self.config.isolation_percentile))
        self.training_samples = len(features)
        self.ready = True
        return True

    def score(self, frame: pd.DataFrame) -> np.ndarray:
        if not self.ready or self.forest is None or self.scaler is None or self.cutoff is None:
            return np.zeros(len(frame), dtype=bool)
        values = -self.forest.score_samples(self.scaler.transform(_features(frame)))
        return values >= self.cutoff


def analyze(data: pd.DataFrame, config: DetectorConfig, *, seed: int = 42, step_seconds: int = 60, evaluation_hours: int = 6) -> pd.DataFrame:
    """Return host/time data with explainable daily baseline and confirmed anomaly scores."""
    needed = {"timestamp", "host", "requests", "errors"}
    if not needed.issubset(data.columns):
        raise ValueError(f"data is missing columns: {', '.join(sorted(needed - set(data.columns)))}")
    if data.empty:
        return pd.DataFrame()
    frame = data.copy()
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    frame["host"] = frame["host"].astype(str)
    frame["requests"] = pd.to_numeric(frame["requests"], errors="coerce")
    frame["errors"] = pd.to_numeric(frame["errors"], errors="coerce")
    frame["_data_missing"] = frame["requests"].isna() | frame["errors"].isna()
    frame["requests"] = frame["requests"].fillna(0).clip(lower=0)
    frame["errors"] = frame["errors"].fillna(0).clip(lower=0)
    frame["error_ratio"] = (frame["errors"] / frame["requests"].clip(lower=1e-9)).clip(0, 1)
    results: list[pd.DataFrame] = []
    for host_index, (host, group) in enumerate(frame.groupby("host", sort=True)):
        group = group.sort_values("timestamp").reset_index(drop=True)
        group = _score_host(group, config, seed + host_index, step_seconds, evaluation_hours)
        group["data_missing"] = group["_data_missing"].astype(bool)
        group["host"] = host
        results.append(group)
    return pd.concat(results, ignore_index=True).sort_values(["timestamp", "host"]).reset_index(drop=True)


def _score_host(group: pd.DataFrame, config: DetectorConfig, seed: int, step_seconds: int, evaluation_hours: int) -> pd.DataFrame:
    g = group.copy()
    g["_data_missing"] = g.get("_data_missing", False) | g["requests"].isna() | g["errors"].isna()
    now = g["timestamp"].max()
    evaluation_start = now - pd.Timedelta(hours=evaluation_hours)
    history = g.loc[g["timestamp"] < evaluation_start]
    g["baseline_error_ratio"] = np.nan
    g["baseline_error_rate"] = np.nan
    g["error_z"] = 0.0
    g["error_ratio_z"] = 0.0
    g["traffic_z"] = 0.0
    g["isolation_flag"] = False
    min_samples = config.min_training_samples
    history = history.loc[~history["_data_missing"]]
    history_days = (history["timestamp"].max() - history["timestamp"].min()).total_seconds() / 86400 if len(history) > 1 else 0
    if len(history) < min_samples or history_days < config.min_history_days:
        g["anomaly"] = False
        g["severity"] = "warming_up"
        g["reason"] = f"Collecting history ({len(history)}/{min_samples} samples; {history_days:.1f}/{config.min_history_days} days)"
        g["anomaly_score"] = 0.0
        return g

    interval_minutes = max(1, int(round(step_seconds / 60)))
    tolerance = max(1, int(np.ceil(config.seasonal_tolerance_minutes / interval_minutes)))
    hist = history.assign(_minute=history["timestamp"].dt.hour * 60 + history["timestamp"].dt.minute)
    hist["_ratio"] = hist["error_ratio"]
    hist["_rate"] = hist["errors"]
    minute = g["timestamp"].dt.hour * 60 + g["timestamp"].dt.minute
    baselines_ratio = np.full(len(g), np.nan)
    baselines_rate = np.full(len(g), np.nan)
    zratio = np.zeros(len(g))
    zerror = np.zeros(len(g))
    ztraffic = np.zeros(len(g))
    scale = max(1, int(round(86400 / step_seconds)))
    for idx, row in g.iterrows():
        if row["timestamp"] < evaluation_start:
            continue
        selected = hist.loc[(hist["_minute"] - int(minute.iloc[idx])).abs().le(tolerance)]
        if len(selected) < 10:
            selected = hist
        # Robust empirical baselines for same local clock time, learned only from older data.
        r = selected["_ratio"].to_numpy(float)
        e = selected["_rate"].to_numpy(float)
        baselines_ratio[idx] = float(np.median(r))
        baselines_rate[idx] = float(np.median(e))
        zratio[idx] = _robust_z(float(row["error_ratio"]), r)
        zerror[idx] = _robust_z(float(row["errors"]), e)
        neighbors = hist.iloc[max(0, len(hist) - scale * 7):]
        ztraffic[idx] = _robust_z(float(row["requests"]), neighbors["requests"].to_numpy(float))
    g["baseline_error_ratio"] = baselines_ratio
    g["baseline_error_rate"] = baselines_rate
    g["error_z"] = zerror
    g["error_ratio_z"] = zratio
    g["traffic_z"] = ztraffic

    model = HostModel(config, seed=seed)
    evaluation_mask = g["timestamp"] >= evaluation_start
    model.fit(history, cutoff=evaluation_start, step_seconds=step_seconds)
    if model.ready:
        observed_evaluation = evaluation_mask & ~g["_data_missing"]
        g.loc[observed_evaluation, "isolation_flag"] = model.score(g.loc[observed_evaluation])

    enough_traffic = g["requests"] >= config.min_request_rps
    enough_errors = g["errors"] * 60 >= config.min_error_count
    elevated_ratio = (g["error_ratio"] >= config.min_error_ratio) & (
        g["error_ratio"] - g["baseline_error_ratio"].fillna(0) >= config.min_error_ratio_delta
    )
    conditions = [
        (g["error_z"] >= config.error_z_threshold) & enough_errors,
        (g["error_ratio_z"] >= config.error_ratio_z_threshold) & elevated_ratio & enough_traffic,
    ]
    # IF alone cannot fire an alert: it is a supporting vote. Clear harmful/error spikes still alert.
    statistical = conditions[0] | conditions[1]
    multivariate = (
        g["isolation_flag"]
        & elevated_ratio
        & enough_traffic
        & (g["traffic_z"] >= config.traffic_z_threshold)
    )
    candidate = statistical | multivariate
    candidate &= evaluation_mask & ~g["_data_missing"]
    # Debounce transient single-sample noise while preserving every sustained incident point.
    window = max(1, config.confirmation_window)
    votes = candidate.astype(int).rolling(window, min_periods=1).sum()
    confirmed = candidate & (votes >= max(1, config.confirmation_points))
    g["anomaly"] = confirmed.astype(bool)
    reasons = []
    for i in range(len(g)):
        flags = []
        if statistical.iloc[i] and conditions[0].iloc[i]:
            flags.append("5xx rate is unusually high for this host and time of day")
        if statistical.iloc[i] and conditions[1].iloc[i]:
            flags.append("5xx ratio is above its normal seasonal baseline")
        if multivariate.iloc[i]:
            flags.append("Isolation Forest found an unusual traffic/error pattern")
        if not flags and not model.ready:
            flags.append("Collecting enough history to train the per-host Isolation Forest")
        reasons.append("; ".join(flags))
    g["reason"] = reasons
    g["severity"] = np.where(confirmed, np.where((g["error_ratio"] >= .1) | (g["error_z"] >= 8), "critical", "warning"), "normal")
    g["anomaly_score"] = np.maximum.reduce([
        np.clip(g["error_ratio_z"].to_numpy() / 10, 0, 1),
        np.clip(g["error_z"].to_numpy() / 12, 0, 1),
        np.where(g["isolation_flag"], .55, 0),
    ]) * 100
    if "synthetic_incident" in g:
        g["synthetic_incident"] = g["synthetic_incident"].astype(bool)
    return g


def _features(frame: pd.DataFrame) -> np.ndarray:
    req = frame["requests"].to_numpy(float)
    err = frame["errors"].to_numpy(float)
    ratio = frame["error_ratio"].to_numpy(float)
    err_change = np.r_[0, np.diff(np.log1p(err))]
    req_change = np.r_[0, np.diff(np.log1p(req))]
    return np.column_stack([np.log1p(req), np.log1p(err), ratio, np.clip(err_change, -8, 8), np.clip(req_change, -8, 8)])


def _robust_z(value: float, reference: np.ndarray) -> float:
    if not len(reference):
        return 0.0
    median = float(np.median(reference))
    mad = float(np.median(np.abs(reference - median)))
    if mad < 1e-10:
        sd = float(np.std(reference))
        scale = max(sd, abs(median) * .05, 1e-6)
    else:
        scale = 1.4826 * mad
    return max(0.0, (value - median) / scale)


def public_record(row: Any) -> dict[str, Any]:
    """Convert a dataframe row into a JSON-safe, stable API record."""
    result = dict(row)
    if "_data_missing" in result:
        result["data_missing"] = bool(result.pop("_data_missing"))
    result["timestamp"] = pd.Timestamp(result["timestamp"]).isoformat()
    for key, value in list(result.items()):
        if isinstance(value, (np.bool_, bool)):
            result[key] = bool(value)
        elif isinstance(value, (np.integer, int)):
            result[key] = int(value)
        elif isinstance(value, (np.floating, float)):
            result[key] = None if not np.isfinite(value) else round(float(value), 8)
    return result
