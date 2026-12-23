"""Shared refresh/state management for API, background worker, and Grafana."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import pandas as pd

from anomaly.config import Settings
from anomaly.demo import make_demo
from anomaly.detector import analyze, public_record
from anomaly.prometheus import PrometheusReader, default_range

log = logging.getLogger(__name__)


class AnomalyService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.data = pd.DataFrame()
        self.results = pd.DataFrame()
        self.updated_at: datetime | None = None
        self.last_error: str | None = None
        self._refresh_lock = asyncio.Lock()
        self._stop = asyncio.Event()

    async def refresh(self) -> None:
        async with self._refresh_lock:
            try:
                start, end = default_range(self.settings.history_days, self.settings.evaluation_hours)
                if self.settings.source.lower() == "demo":
                    full = await asyncio.to_thread(
                        make_demo, self.settings.history_days, self.settings.evaluation_hours,
                        self.settings.step_seconds, self.settings.random_seed,
                    )
                    # Demo includes an oracle label only to evaluate precision/recall in the UI.
                    self.data = full
                elif self.settings.source.lower() == "prometheus":
                    reader = PrometheusReader(self.settings.prometheus)
                    coarse = await reader.fetch(start, end, self.settings.training_step_seconds)
                    evaluation_start = end - timedelta(hours=self.settings.evaluation_hours)
                    recent = await reader.fetch(evaluation_start, end, self.settings.step_seconds)
                    self.data = pd.concat([
                        coarse[coarse["timestamp"] < pd.Timestamp(evaluation_start)],
                        recent[recent["timestamp"] >= pd.Timestamp(evaluation_start)],
                    ], ignore_index=True)
                else:
                    raise ValueError("ANOMALY_SOURCE must be 'demo' or 'prometheus'")
                if "host" not in self.data:
                    raise ValueError("source data must include a per-host 'host' column")
                hosts = sorted(self.data["host"].dropna().unique())[: self.settings.max_hosts]
                self.data = self.data[self.data["host"].isin(hosts)].copy()
                self.results = await asyncio.to_thread(
                    analyze, self.data, self.settings.detector,
                    seed=self.settings.random_seed, step_seconds=self.settings.step_seconds,
                    evaluation_hours=self.settings.evaluation_hours,
                )
                self.updated_at = datetime.now(UTC)
                self.last_error = None
                log.info("Updated %d hosts and %d samples (%s)", len(hosts), len(self.results), self.settings.source)
            except Exception as exc:
                self.last_error = str(exc)
                log.exception("Anomaly refresh failed")
                if self.results.empty:
                    self.results = pd.DataFrame()

    async def run(self) -> None:
        while not self._stop.is_set():
            await self.refresh()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=max(5, self.settings.refresh_seconds))
            except TimeoutError:
                pass

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        hosts = int(self.results["host"].nunique()) if not self.results.empty else 0
        state = "degraded" if self.last_error else ("ok" if self.updated_at else "starting")
        return {"status": state, "source": self.settings.source,
                "hosts": hosts, "updated_at": self.updated_at.isoformat() if self.updated_at else None,
                "error": self.last_error}

    def anomalies(self, *, host: str | None = None, limit: int = 200, lookback_hours: int = 24) -> list[dict[str, Any]]:
        if self.results.empty:
            return []
        rows = self.results[self.results["timestamp"] >= pd.Timestamp.now(tz="UTC") - pd.Timedelta(hours=lookback_hours)]
        if host:
            rows = rows[rows["host"] == host]
        rows = rows[rows["anomaly"]].sort_values("timestamp", ascending=False).head(limit)
        return [public_record(row) for row in rows.to_dict("records")]

    def series(self, *, host: str | None = None, hours: int = 24, limit: int = 5000) -> list[dict[str, Any]]:
        if self.results.empty:
            return []
        rows = self.results[self.results["timestamp"] >= pd.Timestamp.now(tz="UTC") - pd.Timedelta(hours=hours)]
        if host:
            rows = rows[rows["host"] == host]
        if len(rows) > limit:
            stride = (len(rows) + limit - 1) // limit
            rows = rows.iloc[::stride]
        cols = ["timestamp", "host", "requests", "errors", "error_ratio", "baseline_error_ratio", "anomaly_score", "anomaly", "severity", "reason", "data_missing"]
        return [public_record(row) for row in rows[cols].to_dict("records")]

    def summary(self) -> dict[str, Any]:
        if self.results.empty:
            return {**self.status(), "anomalies": 0, "active_hosts": 0, "hosts": []}
        latest = self.results.sort_values("timestamp").groupby("host", sort=True).tail(1).copy()
        active = latest[latest["anomaly"]]
        latest_records = [public_record(row) for row in latest.sort_values("anomaly_score", ascending=False).to_dict("records")]
        return {**self.status(), "anomalies": len(self.anomalies(lookback_hours=self.settings.evaluation_hours),),
                "active_hosts": int(active["host"].nunique()), "hosts": latest_records,
                "synthetic_data": self.settings.source == "demo",
                "synthetic_incidents": int(self.results.get("synthetic_incident", pd.Series(dtype=bool)).sum())}
