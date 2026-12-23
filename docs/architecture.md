# Architecture and staged rollout

```text
nginx VTS counter ──> Prometheus query_range ──> per-host feature/baseline pipeline
                                                   ├─> /api/series, /api/anomalies
                                                   ├─> local drill-down dashboard
                                                   └─> /metrics scrape ──> Grafana dashboard/alerts
```

## Stages

1. **Demo validation:** confirm synthetic incidents are visible, the UI/API are usable, and dashboards provision cleanly.
2. **Data validation:** check metric type, label names/cardinality, duplicate instances, scrape interval, retention, gaps, and actual PromQL in your Prometheus before enabling live mode.
3. **Shadow period:** run live detection without paging; record operator feedback/incident labels. Tune per-host minimum traffic, seasonal window, detector thresholds and confirmation duration.
4. **Evaluation:** replay known incidents; report precision, recall, lead time and false positives by host/incident type. Compare baseline-only, IF-only and combined output.
5. **Alert delivery:** only after operational review, add Grafana rules on sustained `nginx_anomaly_host_flagged` (with `for:`), contact-point routing, and runbooks. Rate-limit repeated host alerts.

The app is currently stateless: it fits from the configured historical window at refresh time and emits fresh samples. Grafana metrics are scrape-based and are not a durable event store. For future incident audit/export, add durable database/object storage, authenticated alert/event delivery, model version tracking, and offline replay/evaluation before increasing model complexity.
