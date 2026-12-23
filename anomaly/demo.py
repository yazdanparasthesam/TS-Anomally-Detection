"""Deterministic synthetic per-vhost traffic. Injected incidents are demo-only."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import numpy as np
import pandas as pd

HOSTS = [
    "api-gateway.example.net", "shop.example.net", "auth.example.net",
    "media.example.net", "checkout.example.net", "docs.example.net",
    "mobile.example.net", "legacy.example.net",
]


def make_demo(history_days: int = 14, evaluation_hours: int = 6, step_seconds: int = 60, seed: int = 42) -> pd.DataFrame:
    """Create repeatable plausible traffic and two marked artificial incident windows."""
    if history_days < 1 or step_seconds < 1:
        raise ValueError("history_days and step_seconds must be positive")
    end = datetime.now(UTC).replace(second=0, microsecond=0)
    start = end - timedelta(days=history_days)
    index = pd.date_range(start, end, freq=pd.Timedelta(seconds=step_seconds), name="timestamp")
    rng = np.random.default_rng(seed)
    day_angle = index.hour.to_numpy() * (2 * np.pi / 24) + index.minute.to_numpy() * (2 * np.pi / 1440)
    weekend_factor = np.where(index.dayofweek.to_numpy() >= 5, .7, 1.0)
    rows = []
    bases = [18, 13, 10, 24, 8, 5, 12, 3]
    for i, (host, base) in enumerate(zip(HOSTS, bases, strict=True)):
        daily = .60 + .55 * np.maximum(np.sin(day_angle - 2.0), 0)
        weekly = weekend_factor if i != 5 else np.where(index.dayofweek.to_numpy() < 5, 1.0, .5)
        requests = base * daily * weekly * rng.lognormal(0, .10, len(index))
        ratio = np.clip((.0025 + .001 * (1 + np.sin(day_angle + i)) / 2) * rng.lognormal(0, .15, len(index)), 0, .02)
        errors = requests * ratio
        synthetic_incident = np.zeros(len(index), dtype=bool)
        # Make an obvious but bounded 5xx outage on the primary demo host in the recent window.
        incident_start = end - timedelta(minutes=91)
        incident_end = end - timedelta(minutes=66)
        incident = (index >= incident_start) & (index < incident_end)
        if i == 1:
            errors[incident] = requests[incident] * .22
            synthetic_incident |= incident
        # A quieter, secondary high-traffic event checks sensitivity on another host.
        spike = (index >= end - timedelta(minutes=31)) & (index < end - timedelta(minutes=18))
        if i == 4:
            requests[spike] *= 4.0
            errors[spike] = requests[spike] * .04
            synthetic_incident |= spike
        for timestamp, req, err, injected in zip(index, requests, errors, synthetic_incident, strict=True):
            rows.append((timestamp, host, float(req), float(err), bool(injected)))
    return pd.DataFrame(rows, columns=["timestamp", "host", "requests", "errors", "synthetic_incident"])
