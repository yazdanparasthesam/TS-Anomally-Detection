"""Low-cardinality-per-host Prometheus exposition for Grafana alerting and charts."""

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest


def create_registry():
    registry = CollectorRegistry()
    latest = Gauge("nginx_anomaly_latest_requests_per_second", "Latest per-vhost request rate (requests/s)", ["host"], registry=registry)
    errors = Gauge("nginx_anomaly_latest_5xx_per_second", "Latest per-vhost 5xx rate (responses/s)", ["host"], registry=registry)
    ratio = Gauge("nginx_anomaly_latest_5xx_ratio", "Latest per-vhost 5xx/request ratio [0,1]", ["host"], registry=registry)
    flagged = Gauge("nginx_anomaly_host_flagged", "1 if this vhost's latest sample is anomalous", ["host"], registry=registry)
    score = Gauge("nginx_anomaly_score", "Anomaly score 0-100, by vhost and sample", ["host"], registry=registry)
    return registry, {"requests": latest, "errors": errors, "ratio": ratio, "flagged": flagged, "score": score}


def encode(registry):
    return generate_latest(registry), CONTENT_TYPE_LATEST
