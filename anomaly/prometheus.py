"""Prometheus HTTP API reader with an explicit, validated nginx VTS query."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx
import pandas as pd

from anomaly.config import PrometheusConfig

_LABEL = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_DURATION = re.compile(r"^\d+[smhdw]$")


class PrometheusError(RuntimeError):
    """A Prometheus request failed, returned an API error, or lacked usable data."""


class PrometheusReader:
    def __init__(self, config: PrometheusConfig, *, client: httpx.AsyncClient | None = None):
        if not _LABEL.fullmatch(config.host_label):
            raise ValueError("host_label must be a valid Prometheus label name")
        if not _DURATION.fullmatch(config.rate_window):
            raise ValueError("rate_window must be a Prometheus duration like 5m")
        self.config = config
        self.client = client

    def query(self) -> dict[str, str]:
        """Build one range query per-host. Selectors are supplied as label matchers."""
        cfg = self.config
        labels = [f'{cfg.host_label}=~"{_escape(cfg.host_regex)}"']
        if cfg.instance_regex:
            labels.append(f'instance=~"{_escape(cfg.instance_regex)}"')
        selector = ",".join(labels)
        total = _selector(cfg.total_selector)
        errors = _selector(cfg.error_selector)
        host = cfg.host_label
        metric = _metric(cfg.metric)
        return {
            "requests": f"sum by ({host}) (rate({metric}{{{selector}{total}}}[{cfg.rate_window}]))",
            "errors": f"sum by ({host}) (rate({metric}{{{selector}{errors}}}[{cfg.rate_window}]))",
        }

    async def fetch(self, start: datetime, end: datetime, step: int) -> pd.DataFrame:
        """Return tidy rows (timestamp, host, requests/s, errors/s, error_ratio)."""
        if step < 1 or end <= start:
            raise ValueError("step must be positive and end must follow start")
        own_client = self.client is None
        headers = {"Authorization": f"Bearer {self.config.token}"} if self.config.token else {}
        verify: bool | str = self.config.ca_bundle or self.config.verify_tls
        client = self.client or httpx.AsyncClient(timeout=self.config.timeout_seconds, verify=verify, headers=headers)
        try:
            result: dict[str, dict[tuple[datetime, str], float]] = {}
            for name, query in self.query().items():
                try:
                    response = await client.get(
                        f"{self.config.url.rstrip('/')}/api/v1/query_range",
                        params={"query": query, "start": _iso(start), "end": _iso(end), "step": step},
                    )
                    response.raise_for_status()
                    payload = response.json()
                except (httpx.HTTPError, ValueError) as exc:
                    raise PrometheusError(f"Prometheus {name} query failed: {exc}") from exc
                if payload.get("status") != "success":
                    raise PrometheusError(f"Prometheus {name} query failed: {payload.get('error', 'unknown API error')}")
                result[name] = _parse_matrix(payload.get("data", {}).get("result", []), self.config.host_label)
            return _merge_series(result, start, end, step)
        finally:
            if own_client:
                await client.aclose()


def _parse_matrix(matrix: list[dict[str, Any]], host_label: str) -> dict[tuple[datetime, str], float]:
    points: dict[tuple[datetime, str], float] = {}
    for series in matrix:
        host = str(series.get("metric", {}).get(host_label, "")).strip()
        if not host:
            continue
        for timestamp, value in series.get("values", []):
            try:
                parsed = float(value)
                if pd.notna(parsed):
                    instant = datetime.fromtimestamp(float(timestamp), UTC)
                    key = (instant, host)
                    points[key] = points.get(key, 0.0) + parsed
            except (ValueError, TypeError, OverflowError):
                continue
    return points


def _merge_series(result: dict[str, dict[tuple[datetime, str], float]], start: datetime, end: datetime, step: int) -> pd.DataFrame:
    all_points = {key for series in result.values() for key in series}
    if not all_points:
        raise PrometheusError("Prometheus returned no samples. Check metric, host label, selectors, and time range.")
    hosts = sorted({host for _, host in all_points})
    index = pd.date_range(_utc(start), _utc(end), freq=pd.Timedelta(seconds=step), name="timestamp")
    output = []
    for host in hosts:
        requests = pd.Series({timestamp: value for (timestamp, name), value in result.get("requests", {}).items() if name == host}, dtype="float64").reindex(index)
        errors = pd.Series({timestamp: value for (timestamp, name), value in result.get("errors", {}).items() if name == host}, dtype="float64").reindex(index)
        both_missing = requests.isna() & errors.isna()
        requests = requests.fillna(0).clip(lower=0)
        errors = errors.fillna(0).clip(lower=0)
        error_ratio = (errors / requests.clip(lower=1e-9)).clip(0, 1)
        output.append(pd.DataFrame({"timestamp": index, "host": host, "requests": requests.to_numpy(),
                                    "errors": errors.to_numpy(), "error_ratio": error_ratio.to_numpy(),
                                    "_missing": both_missing.to_numpy()}))
    frame = pd.concat(output, ignore_index=True)
    # Preserve unknown periods as NaN rather than fabricating healthy zero-traffic samples.
    frame.loc[frame["_missing"], ["requests", "errors", "error_ratio"]] = float("nan")
    return frame.drop(columns="_missing")


def _selector(raw: str) -> str:
    value = raw.strip().strip(",")
    if any(c in value for c in "{}\n\r") or "__name__" in value:
        raise ValueError("selectors must be trusted label matchers without braces or newlines")
    return f",{value}" if value else ""


def _metric(raw: str) -> str:
    if not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", raw):
        raise ValueError("metric must be a valid Prometheus metric name")
    return raw


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="seconds")


def default_range(history_days: int, evaluation_hours: int) -> tuple[datetime, datetime]:
    end = datetime.now(UTC).replace(second=0, microsecond=0)
    return end - pd.Timedelta(days=history_days).to_pytimedelta(), end
