"""Configuration: YAML defaults overridden by ANOMALY_* environment variables."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class PrometheusConfig(BaseModel):
    url: str = "http://localhost:9090"
    metric: str = "nginx_vts_server_requests_total"
    host_label: str = "host"
    host_regex: str = ".+"
    instance_regex: str = ".*"
    error_code: str = "5xx"
    total_selector: str = ""
    error_selector: str = 'code="5xx"'
    rate_window: str = "5m"
    timeout_seconds: float = 30
    verify_tls: bool = True
    token: str = ""
    ca_bundle: str = ""


class DetectorConfig(BaseModel):
    min_training_samples: int = 500
    min_history_days: int = 5
    min_coverage: float = 0.65
    seasonal_tolerance_minutes: int = 30
    min_request_rps: float = 0.1
    min_error_count: float = 10
    min_error_ratio: float = 0.01
    min_error_ratio_delta: float = 0.01
    error_z_threshold: float = 4.5
    error_ratio_z_threshold: float = 3.0
    traffic_z_threshold: float = 5.0
    isolation_percentile: float = 0.995
    confirmation_points: int = 2
    confirmation_window: int = 3


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ANOMALY_", env_nested_delimiter="__", extra="ignore")

    source: str = "demo"
    prometheus: PrometheusConfig = Field(default_factory=PrometheusConfig)
    history_days: int = 14
    evaluation_hours: int = 6
    step_seconds: int = 60
    training_step_seconds: int = 300
    timezone: str = "UTC"
    refresh_seconds: int = 300
    retrain_seconds: int = 21600
    max_hosts: int = 200
    random_seed: int = 42
    # Set ANOMALY_PRIVACY_HMAC_KEY locally to keep pseudonyms stable across imports/restarts.
    # If unset, the API uses an ephemeral per-process key and identifiers cannot be linked after restart.
    privacy_hmac_key: str = ""
    detector: DetectorConfig = Field(default_factory=DetectorConfig)
    model_config_path: str = "config/settings.yaml"


def load_settings() -> Settings:
    """Merge YAML configuration and the conventional PROMETHEUS_TOKEN secret."""
    path = Path(os.getenv("ANOMALY_CONFIG", "config/settings.yaml"))
    values: dict[str, Any] = {}
    if path.is_file():
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            values = raw
    # Convert ANOMALY_FOO__BAR env vars into nested keys and merge them above YAML.
    def assign_nested(target: dict[str, Any], key_path: list[str], value: Any) -> None:
        cursor = target
        for part in key_path[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[key_path[-1]] = value

    merged = dict(values)
    for key, value in os.environ.items():
        if key.startswith("ANOMALY_") and key != "ANOMALY_CONFIG":
            assign_nested(merged, key.removeprefix("ANOMALY_").lower().split("__"), value)
    settings = Settings(**merged, _env_file=None)
    settings.model_config_path = str(path)
    token = os.getenv("PROMETHEUS_TOKEN")
    if token and not settings.prometheus.token:
        settings.prometheus.token = token
    return settings
