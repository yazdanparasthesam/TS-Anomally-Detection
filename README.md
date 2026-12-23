# Nginx per-vhost anomaly detection

A runnable, explainable baseline project for detecting suspicious nginx virtual-host traffic **per host** using nginx VTS request counters from Prometheus. It includes a synthetic demo, a Prometheus reader, a FastAPI results API, Prometheus-exported detector metrics, a standalone dashboard, a provisioned Grafana dashboard, tests, and a step-by-step deployment guide.

> **Demo mode is the safe default.** It generates synthetic traffic and deliberately injects two incidents. It does not connect to your Grafana or Prometheus. The demo badge is always visible so example results cannot be mistaken for production findings.

## Start locally (Python)

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
uvicorn anomaly.api:app --host 0.0.0.0 --port 8000
```

Open <http://localhost:8000> for the dark, Grafana-style dashboard and <http://localhost:8000/docs> for the API. Demo data takes a short while to generate/model on first startup. `/healthz` reports whether the first refresh has finished and surfaces any source error. `/readyz` is a readiness check.

Useful endpoints:

| Endpoint | Purpose |
| --- | --- |
| `/api/summary` | Latest per-host status, source, refresh time and demo marker |
| `/api/hosts` | Available virtual-host labels |
| `/api/series?hours=24&host=shop.example.net` | Time series with baselines, scores and reasons |
| `/api/anomalies?lookback_hours=24` | Confirmed anomaly samples, newest first |
| `/api/refresh` | Request a manual refresh (`POST`) |
| `/metrics` | Prometheus scrape target for detector output |
| `POST /api/logs/analyze` | Analyze a sanitized Graylog JSON, JSONL, or CSV export in memory |
| `GET /api/logs/results` | Read aggregated access/transaction findings (pseudonymized identifiers only) |
| `GET /api/logs/isolation-forest/features` | List selectable peer-profile feature groups |
| `POST /api/logs/isolation-forest` | Train separate access-client and transaction-account peer models, then rank outliers |
| `GET /api/logs/isolation-forest` | Read the most recent IF ranks and per-user feature deviations |
| `GET /api/logs/algorithm-lab/catalog` | List supported, label-gated, and optional comparative methods |
| `POST /api/logs/algorithm-lab` | Compare selected peer, clustering, and hourly time-series detectors |
| `GET /api/logs/algorithm-lab` | Read per-method fit status and ranked findings |
| `DELETE /api/logs/results` | Clear normalized in-memory events and all Graylog/model results |

## Start the complete demo stack

```bash
cp .env.example .env
# Change GRAFANA_ADMIN_PASSWORD in .env before exposing Grafana.
docker compose up --build
```

- Standalone detection UI: <http://localhost:8000>
- Grafana's provisioned **Nginx per-host anomaly detection** dashboard: <http://localhost:3000> (initial username/password: `admin` / `change-me-local-only` unless changed in `.env`)
- Demo Prometheus: <http://localhost:9090>

This Docker stack includes its own **empty demo Prometheus**, not your real Grafana/Prometheus. The ready-made Grafana board uses metrics exported by the detector. For your actual server, use the connection steps below; do not copy a production token into Git or a screenshot.

## Connect your Prometheus (next integration step)

1. In Prometheus **Graph**, test both of these against your time range. The screenshot suggests the VTS metric and `host`/`code` labels below, but verify the label names and type using `/api/v1/metadata`, `/api/v1/label/__name__/values`, and a raw `nginx_vts_server_requests_total` query first.

   ```promql
   sum by (host) (rate(nginx_vts_server_requests_total{host=~".+",instance=~".*"}[5m]))
   sum by (host) (rate(nginx_vts_server_requests_total{host=~".+",instance=~".*",code="5xx"}[5m]))
   ```

   Each result should have **one series per host per timestamp**, with the same host labels in both queries. `nginx_vts_server_requests_total` must be a monotonically increasing counter labelled by virtual host and status code; if your exporter instead exports a pre-aggregated metric, adapt `metric` and selectors. Avoid summing unrelated instances unless that is intended.

2. Make the Prometheus URL reachable **from the detector process**. If the detector runs on your laptop, `http://localhost:9090` is valid there. In Compose, `localhost` means the detector container itself: use a resolvable service/network name, for example `http://prometheus:9090` or a private HTTPS endpoint. Ensure firewall/DNS/network rules allow access.

3. Choose Prometheus as the source, and set the URL/labels to match your installation. For Docker Compose, put settings in the untracked `.env` file (copy `.env.example` first):

   ```dotenv
   ANOMALY_SOURCE=prometheus
   ANOMALY_PROMETHEUS__URL=https://prometheus.example.internal
   ANOMALY_PROMETHEUS__HOST_LABEL=host
   ANOMALY_PROMETHEUS__HOST_REGEX=.+
   ANOMALY_PROMETHEUS__INSTANCE_REGEX=.+
   ANOMALY_PROMETHEUS__METRIC=nginx_vts_server_requests_total
   ANOMALY_PROMETHEUS__ERROR_SELECTOR=code="5xx"
   ANOMALY_PROMETHEUS__TOKEN=
   ```

   For local Python runs, export the same `ANOMALY_*` environment variables before starting uvicorn. Alternatively edit `config/settings.yaml` (the YAML file is versioned; do not put secrets in it). A bearer token can be injected with `ANOMALY_PROMETHEUS__TOKEN` or `PROMETHEUS_TOKEN`; mount a trusted CA PEM and set `ANOMALY_PROMETHEUS__CA_BUNDLE` for private HTTPS. TLS verification is on by default. Use a dedicated, **read-only** Prometheus credential and least privilege. Never disable TLS verification as a production workaround.

4. Restart the detector, open `/healthz`, then check `/api/hosts` and `/api/series`. Confirm host names, nonzero request rates, credible error ratios, and `synthetic_data: false`. Inspect the `requests` and `errors` PromQL expressions in Prometheus before trusting anomalies.

5. Point your existing Grafana instance at the detector's `/metrics` endpoint by adding a scrape job (use a reachable private address, not `localhost` inside an unrelated container):

   ```yaml
   - job_name: nginx-anomaly-detector
     scrape_interval: 30s
     static_configs:
       - targets: ["detector-host-or-service:8000"]
   ```

   Then import `grafana/dashboards/anomaly.json` (Grafana **Dashboards → New → Import**) and select your Prometheus data source, or provision the datasource/dashboard files in this repo. The provided bundle provisions a local Grafana + local Prometheus for a self-contained demo. Grafana records new detector samples at its scrape interval; its time series are **not retroactively populated** from all historical classifier results.

## Graylog access and transaction log analysis

The dashboard also accepts a **sanitized Graylog export** from the local file picker. This is a batch/shadow-analysis workflow, not a live Graylog poller. It accepts a JSON object/array, Graylog-style `messages`/`results` array, newline-delimited JSON (`.jsonl`/`.ndjson`), or CSV. Uploads are capped at 20 MiB / 100,000 rows. Raw Graylog messages are parsed in process memory and discarded; only allow-listed normalized events with HMAC identifiers are retained in process memory for the interactive Isolation Forest step. Amounts and normalized fields are not written to disk. Aggregated alerts/model results and normalized rows remain in memory until restart or `DELETE /api/logs/results`.

Recognized access-log fields include `nginx_timestamp`/`timestamp`, `host`, `request_method`, `request`, `remote_addr`, `response_status`, `request_time`, `upstream_status`, `upstream_response_time`, `body_bytes_sent`/`bytes_sent`, and `connection_requests`. Query strings are removed from paths and obvious long numeric/UUID IDs are normalized. Recognized transaction JSON in `message` includes `ts`, `msg`, `op-code`, `mobile-number`, `host-id`, `unique-tran-id`, `amount`, `pay-channel`, `service-code`, `account-id`, and `status-code`.

Current explainable finding types include host request-volume spikes, client request bursts, broad distinct-path 4xx probing, authorization failures, suspicious HTTP methods, normalized source-service surges and replica concentration, user-agent-family surges, unusual HTTP versions, HTTP/upstream 5xx surges, per-backend failures/latency, request/upstream latency, unusually large responses, extreme connection reuse, per-account/mobile/client transaction velocity, operation-volume spikes, unusual transaction amounts, elevated non-success response-code patterns, and repeated pseudonymous transaction/correlation IDs. Treat these as **review signals**, not confirmed attacks, DDoS attribution, or fraud decisions. In particular, validate what `status-code` means in your application before treating non-zero codes as failures. Application events may be duplicated across request/response streams; confirm export semantics before interpreting volumes.

Initial heuristic gates (deliberately conservative starting values):

- **Access:** host-volume bucket ≥30 requests and ≥5 robust-z / ≥4× bucket median (short imports use a 1,000-request floor); per-client burst ≥60 requests/5m and ≥5 robust-z (short imports use 200); route probing ≥20 requests, ≥15 distinct normalized paths, and ≥50% 4xx in 10m; 401/403 burst ≥10 and ≥60% of that client's known statuses; HTTP method `TRACE`/`CONNECT`/`TRACK`/`DEBUG` flags immediately, other unusual methods at ≥5; HTTP/upstream 5xx ratio ≥20% with ≥20 known statuses; latency p95 ≥2s, ≥5 robust-z and ≥3× host-bucket median (short history fallback ≥5s); oversized response ≥5 MiB and ≥6 robust-z; connection reuse finding requires ≥30 same-client requests/5m and `connection_requests` ≥100; source-service surge uses ≥30 records and ≥5 robust-z / ≥4× median (short imports ≥500); one-pod concentration requires ≥90% of ≥100 service events and at least two pseudonymous pods; user-agent-family surge requires ≥20 and ≥5 robust-z / ≥5× family median (short imports ≥100); protocol anomaly requires ≥5 HTTP/0.9, HTTP/0.0, or malformed versions and ≥50% of that host bucket; per-backend 5xx requires ≥10 known upstream statuses and ≥20% failures.
- **Transactions:** per-account/mobile/client velocity ≥10 requests/5m and ≥5 robust-z / ≥5× that entity's observed bucket median (short-history fallback ≥30); operation-volume spike ≥20 requests/5m and ≥5 robust-z / ≥4× cohort median (short-history fallback ≥100); amount outlier ≥5 robust-z within at least 20 comparable request events for the same operation/host/service/channel; response-code finding ≥10 response records with ≥50% non-success codes; repeated transaction/backend IDs at ≥3 occurrences and correlation IDs at ≥5.
- `robust-z` is a median/MAD deviation computed from the **uploaded batch**, not a calibrated probability. The fallback thresholds are not substitutes for a representative baseline. Several rules use absolute floors to avoid treating a handful of events as an attack.

### Isolation Forest feature selection and ranked users

The dashboard's feature-group dropdown trains two separate peer-population Isolation Forests: one for HMAC-pseudonymous access clients and one for transaction accounts (falling back to a pseudonymous mobile only when no account ID exists). Feature groups include access volume, route/status diversity, latency, response size, connection reuse, client fingerprints; and transaction velocity, log-scaled amount behavior, result-code rate, operation/service/channel mix, and request/response-ID patterns. Numeric features are engineered per pseudonymous user; raw IDs are **grouping keys only**, never model features. Choose the cutoff percentile (default 95th) and minimum cohort size (default 20), then sort the resulting profiles by peer-outlier score. The UI shows the pseudonymous subject, rank, event count, selected feature values, and largest robust feature deviations.

This is a population outlier ranker, **not a model trained separately for one user** and not a fraud probability. A model is not fitted for a domain with fewer than the chosen minimum number of distinct subjects or with no varying selected features. Transaction amount values are log-scaled before training and omitted from returned feature details. Inspect the support data and tune the selected features/cutoff before treating a ranked subject as suspicious.

### Algorithm comparison lab

The dashboard's **Algorithm lab** tab runs selectable peer-profile comparisons (robust median/MAD distance, Isolation Forest, LOF, DBSCAN, and Gaussian mixtures) separately for access-client and transaction-account populations. It also supports hourly per-account holdout analysis using a moving-average baseline, EWMA, CUSUM, ARIMA(1,1,1), daily SARIMA/SARIMAX, and robust STL decomposition. The amount target is not assumed to be an outflow unless the export semantics confirm direction. SARIMAX uses known hour-of-day sine/cosine terms as exogenous regressors (the seasonal pattern is represented by those terms rather than a seasonal ARIMA component). Forecast methods need at least 10 eligible account histories and sufficiently long per-account histories; ineligible methods appear with an explicit insufficient-history/profile status. SARIMA/SARIMAX need 72 hourly buckets, STL 48, and ARIMA 24. The final 3–24 hours are held out for forecast residual scoring. Eligible time series are limited to the 25 most active accounts per method to bound fitting time.

Select profile features, comparison methods, a transaction-count or log-transaction-amount target, and a flag percentile. Findings include the pseudonymous account/client, method, within-method percentile, event count, and feature deviations or holdout forecast evidence. Percentiles are **not directly comparable between methods**. The hourly series fills unobserved buckets with zero and therefore assumes the export fully covers its time interval; partial exports can create false inactivity/outliers. Compare results as review signals, not ground-truth model accuracy.

Random Forest, XGBoost, and CatBoost are shown as label-dependent methods and are not fit by this unlabeled export workflow. They need verified outcome labels, leakage-safe time-based validation, and precision/recall review. HDBSCAN is listed as unavailable; DBSCAN is the installed clustering baseline. The current workflow does not claim supervised accuracy or calibrated fraud probabilities.

### Protect financial and customer data

- Do **not** upload unredacted production logs to the hosted demo preview. Run this service locally/in your trusted network for real exports.
- Exclude cookies, authorization/CSRF tokens, headers that carry credentials, request/response bodies, mobile numbers, account identifiers, national IDs, and transaction secrets. Keep only the approved fields required for analysis. Normalize routes and strip query-string values.
- The analyzer returns only HMAC pseudonyms for client IPs, source-instance/service identifiers, account/mobile/transaction/request IDs, and backend addresses; it never returns the original transaction amount in findings. With `ANOMALY_PRIVACY_HMAC_KEY` unset, the server creates an ephemeral process key: pseudonyms can link events within that process but change after a restart. To retain pseudonym consistency across imports/restarts, generate a strong key locally and configure it in an untracked `.env`; never commit or send it. Stable HMAC pseudonyms are still sensitive and should be access-controlled.
- Log timestamps without a UTC offset use the configured `timezone` (default in this repository: `Asia/Tehran`). Prefer timestamps that include an explicit offset.
- The import endpoint has no authentication. Keep it on a private host behind your trusted access controls. It is not suitable for public exposure.

After reviewing the export schema and labels, a later step can replace manual export/import with an authenticated, read-only Graylog polling connector. The screenshot alone does not establish Graylog API version, query permissions, stream names, duplicate behavior, or the meaning of transaction result codes, so this build does not guess at those.

## What the model does / doesn't do

- **Seasonal comparator first:** per-host, robust median and MAD-scaled deviations from the same time of day over prior days. It makes direct, interpretable checks for unusual 5xx rate and 5xx ratio.
- **Isolation Forest as a second opinion:** a separate model for each host fits log request rate, log 5xx rate, 5xx ratio and their short-term changes. It can corroborate odd multivariate behavior, but **cannot alert alone**. This reduces the false positives that an uncalibrated global forest or a percent-change-from-near-zero rule can cause.
- **Guardrails:** minimum history, request volume, error count and ratio delta; sustained-sample confirmation; no alert on an absent data sample. New or low-history hosts report `warming_up`. Do not interpret missing metrics as healthy zeros.
- The initial build uses no neural network. Deep learning (for example an LSTM) is a poor first choice for this small, unlabeled, operational dataset: it adds tuning/serving cost and is difficult to explain. Re-evaluate after collecting labelled incidents and measuring precision/recall per host.
- The screenshot's yesterday-change idea compares a short recent window with the equivalent window a day earlier; this implementation instead uses the full prior seasonal distribution at the same time of day and a minimum absolute error floor to avoid unstable percent division when the denominator is zero.
- A score is a ranking aid, **not** a calibrated probability. Tune confirmation thresholds against your incident history and alert on sustained alert state, not every point. `traffic_z`/Isolation Forest evidence can guide review.

Defaults live in `config/settings.yaml`. Detector needs 5 days of history and 500 training points by default. History is fetched at 5-minute granularity, the latest 6h at 1-minute granularity. Reduce `history_days`/`evaluation_hours` for testing; configure exporter retention, host cardinality, query limits, and time-zone/weekly traffic shape before production use. The first hourly/run-level historical analysis recalculates from Prometheus each refresh; size this for your number of hosts. Keep the Prometheus API reachable only to authorized services.

## Validation

```bash
pytest -q
ruff check anomaly tests
```

## Limitations and security

This is a starting project, **not a production-ready alert guarantee**. The API has no built-in user authentication or CSRF protection; `/api/refresh` is manually callable. Keep it private behind an authenticated TLS reverse proxy or internal network. Do not expose the detector, Prometheus, or a default-password Grafana to the internet. The bundled Grafana password is for localhost demos only. Protect Prometheus and Grafana credentials, review logs and cardinality, set Docker resource/retention limits, and assess incident false positives before connecting paging/automated remediation.
