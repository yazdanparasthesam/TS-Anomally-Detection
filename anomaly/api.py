"""FastAPI endpoints and a self-contained, no-third-party-CDN dashboard."""

from __future__ import annotations

import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse

from anomaly.algorithm_lab import CATALOG, DEFAULT_ALGORITHMS, run_comparison
from anomaly.config import load_settings
from anomaly.graylog import GraylogInputError, normalize_records, parse_export
from anomaly.log_detector import analyze_normalized_events
from anomaly.metrics import create_registry, encode
from anomaly.service import AnomalyService
from anomaly.user_ranker import (
    ACCESS_FEATURES,
    ALL_FEATURES,
    rank_users,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
settings = load_settings()
service = AnomalyService(settings)
registry, gauges = create_registry()
STATIC = Path(__file__).parent / "static"
MAX_LOG_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_LOG_ROWS = 100_000
# Never persist uploaded raw log rows. Results contain only whitelisted fields and
# HMAC pseudonyms. Configure a secret locally for cross-restart pseudonym stability.
_PRIVACY_KEY = settings.privacy_hmac_key.encode("utf-8") if settings.privacy_hmac_key else secrets.token_bytes(32)
_LOG_RESULTS: dict = {
    "events_received": 0, "events_analyzed": 0, "unsupported_events": 0,
    "access_events": 0, "transaction_events": 0, "alert_count": 0,
    "critical_alerts": 0, "warning_alerts": 0, "alerts": [], "timeline": [],
    "pseudonymization": "HMAC-SHA256; ephemeral process key (set ANOMALY_PRIVACY_HMAC_KEY for stability)",
    "message": "No Graylog export analyzed yet.", "imported_at": None,
}
# These normalized records contain only allow-listed features and HMAC IDs, never raw messages.
_LOG_EVENTS: list[dict] = []
_IF_RESULTS: dict = {"training_status": "no_data", "ranked_users": [], "models": {}, "flagged_profiles": 0}
_ALGORITHM_RESULTS: dict = {"training_status": "no_data", "models": [], "ranked_findings": [], "flagged_profiles": 0}


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(service.run(), name="anomaly-refresh")
    yield
    service.stop()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


app = FastAPI(title="Nginx Host Anomaly Detection", description="Explainable per-vhost anomaly scores from nginx VTS and Prometheus.", version="0.1.0", lifespan=lifespan)


def _update_gauges() -> None:
    for gauge in gauges.values():
        gauge.clear()
    if service.results.empty:
        return
    latest = service.results.sort_values("timestamp").groupby("host").tail(1)
    for row in latest.to_dict("records"):
        host = str(row["host"])
        gauges["requests"].labels(host).set(float(row["requests"]))
        gauges["errors"].labels(host).set(float(row["errors"]))
        gauges["ratio"].labels(host).set(float(row["error_ratio"]))
        gauges["flagged"].labels(host).set(1 if row["anomaly"] else 0)
        gauges["score"].labels(host).set(float(row["anomaly_score"]))


@app.get("/", include_in_schema=False)
async def dashboard():
    return FileResponse(
        STATIC / "index.html",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
    )


@app.get("/healthz", tags=["system"])
async def healthz():
    state = service.status()
    status_code = 503 if state["status"] != "ok" else 200
    return JSONResponse(state, status_code=status_code)


@app.get("/readyz", tags=["system"])
async def readyz():
    if service.results.empty:
        raise HTTPException(503, detail=service.status())
    return service.status()


@app.get("/api/summary", tags=["results"])
async def summary():
    return service.summary()


@app.get("/api/hosts", tags=["results"])
async def hosts():
    return sorted(service.results["host"].dropna().unique().tolist()) if not service.results.empty else []


@app.get("/api/anomalies", tags=["results"])
async def anomalies(host: str | None = None, limit: Annotated[int, Query(ge=1, le=2000)] = 200,
                    lookback_hours: Annotated[int, Query(ge=1, le=336)] = 24):
    return service.anomalies(host=host, limit=limit, lookback_hours=lookback_hours)


@app.get("/api/series", tags=["results"])
async def series(host: str | None = None, hours: Annotated[int, Query(ge=1, le=336)] = 24):
    return service.series(host=host, hours=hours)


@app.post("/api/refresh", tags=["system"])
async def refresh(request: Request):
    # Refresh performs network I/O; never allow arbitrary remote Prometheus URLs from requests.
    await service.refresh()
    return service.status()


@app.get("/api/logs/isolation-forest/features", tags=["Graylog logs"])
async def isolation_feature_options():
    return {
        "groups": [
            {"id": name, "domain": "access_clients" if name in ACCESS_FEATURES else "transaction_accounts",
             "features": feature_names}
            for name, feature_names in ALL_FEATURES.items()
        ],
        "minimum_profiles": 20,
        "percentiles": [0.90, 0.95, 0.99],
        "note": "Models train separately on access-client and transaction-account peer profiles.",
    }


@app.get("/api/logs/isolation-forest", tags=["Graylog logs"])
async def isolation_results():
    return _IF_RESULTS


@app.post("/api/logs/isolation-forest", tags=["Graylog logs"])
async def train_isolation_forest(request: Request):
    """Train per-domain peer models on the most recent in-memory sanitized import."""
    global _IF_RESULTS
    if not _LOG_EVENTS:
        raise HTTPException(409, detail="Import a Graylog export before training Isolation Forest")
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("Request must be a JSON object")
        selected = payload.get("features", [])
        if not isinstance(selected, list) or not selected or not all(isinstance(item, str) for item in selected):
            raise ValueError("Choose one or more feature groups")
        percentile = float(payload.get("percentile", 0.95))
        min_profiles = int(payload.get("min_profiles", 20))
        result = await asyncio.to_thread(
            rank_users, _LOG_EVENTS, selected_groups=selected,
            percentile=percentile, min_profiles=min_profiles, seed=settings.random_seed,
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    except Exception as exc:
        logging.getLogger(__name__).exception("Isolation Forest profile ranking failed")
        raise HTTPException(400, detail="Could not train on these imported features") from exc
    result["trained_at"] = datetime.now(UTC).isoformat()
    _IF_RESULTS = result
    return result


@app.get("/api/logs/algorithm-lab/catalog", tags=["Graylog logs"])
async def algorithm_catalog():
    return {"algorithms": CATALOG, "defaults": DEFAULT_ALGORITHMS,
            "note": "Unsupervised results are within-model rankings. Supervised classifiers require verified labels."}


@app.get("/api/logs/algorithm-lab", tags=["Graylog logs"])
async def algorithm_results():
    return _ALGORITHM_RESULTS


@app.post("/api/logs/algorithm-lab", tags=["Graylog logs"])
async def train_algorithm_lab(request: Request):
    """Compare selected peer-profile and hourly transaction time-series detectors."""
    global _ALGORITHM_RESULTS
    if not _LOG_EVENTS:
        raise HTTPException(409, detail="Import a Graylog export before running the algorithm lab")
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("Request must be a JSON object")
        algorithms = payload.get("algorithms", [])
        features = payload.get("features", [])
        if not isinstance(algorithms, list) or not all(isinstance(value, str) for value in algorithms):
            raise ValueError("Choose one or more algorithms")
        if not isinstance(features, list) or not all(isinstance(value, str) for value in features):
            raise ValueError("Choose one or more feature groups")
        percentile = float(payload.get("percentile", 0.95))
        min_profiles = int(payload.get("min_profiles", 20))
        target = str(payload.get("target", "transaction_count"))
        result = await asyncio.to_thread(
            run_comparison, _LOG_EVENTS, algorithms=algorithms, selected_groups=features,
            percentile=percentile, min_profiles=min_profiles, target=target, seed=settings.random_seed,
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    except Exception as exc:
        logging.getLogger(__name__).exception("Algorithm comparison failed")
        raise HTTPException(400, detail="Could not run the selected models on this import") from exc
    result["trained_at"] = datetime.now(UTC).isoformat()
    _ALGORITHM_RESULTS = result
    return result


@app.get("/api/logs/results", tags=["Graylog logs"])
async def graylog_results():
    """Summary and aggregated findings from the most recently uploaded export."""
    return _LOG_RESULTS


@app.post("/api/logs/analyze", tags=["Graylog logs"])
async def analyze_graylog(request: Request):
    """Analyze a sanitized Graylog JSON/JSONL/CSV export in memory; raw rows are discarded."""
    global _LOG_RESULTS, _LOG_EVENTS, _IF_RESULTS, _ALGORITHM_RESULTS
    body = await request.body()
    if len(body) > MAX_LOG_UPLOAD_BYTES:
        raise HTTPException(413, detail="Export is too large (maximum 20 MiB per upload)")
    try:
        text = body.decode("utf-8-sig")
        records = parse_export(text, request.headers.get("content-type", ""))
        if len(records) > MAX_LOG_ROWS:
            raise HTTPException(413, detail="Export has too many rows (maximum 100,000 per upload)")
        normalized, unsupported = await asyncio.to_thread(
            normalize_records, records, hmac_key=_PRIVACY_KEY, local_timezone=settings.timezone
        )
        result = await asyncio.to_thread(
            analyze_normalized_events, normalized, events_received=len(records), unsupported=unsupported
        )
    except UnicodeDecodeError as exc:
        raise HTTPException(400, detail="Export must be UTF-8 encoded") from exc
    except GraylogInputError as exc:
        raise HTTPException(400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        # Do not include exception text: parsers can echo untrusted/raw input.
        logging.getLogger(__name__).exception("Graylog export analysis failed")
        raise HTTPException(400, detail="Could not analyze this export; check its format and field mapping") from exc
    result["imported_at"] = datetime.now(UTC).isoformat()
    if settings.privacy_hmac_key:
        result["pseudonymization"] = "HMAC-SHA256 with locally configured key; raw identifiers are not returned"
    else:
        result["pseudonymization"] = "HMAC-SHA256 with ephemeral process key; set ANOMALY_PRIVACY_HMAC_KEY for stable IDs"
    _LOG_RESULTS = result
    _LOG_EVENTS = normalized
    _IF_RESULTS = {"training_status": "not_trained", "ranked_users": [], "models": {}, "flagged_profiles": 0,
                   "message": "Select feature groups and train Isolation Forest to rank pseudonymous users."}
    _ALGORITHM_RESULTS = {"training_status": "not_trained", "models": [], "ranked_findings": [], "flagged_profiles": 0}
    logging.getLogger(__name__).info(
        "Analyzed sanitized Graylog export: %d access, %d transaction, %d unsupported rows, %d findings",
        result["access_events"], result["transaction_events"], result["unsupported_events"], result["alert_count"],
    )
    return result


@app.delete("/api/logs/results", tags=["Graylog logs"])
async def clear_graylog_results():
    """Clear the last aggregated import results from process memory."""
    global _LOG_RESULTS, _LOG_EVENTS, _IF_RESULTS, _ALGORITHM_RESULTS
    _LOG_EVENTS = []
    _IF_RESULTS = {"training_status": "no_data", "ranked_users": [], "models": {}, "flagged_profiles": 0}
    _ALGORITHM_RESULTS = {"training_status": "no_data", "models": [], "ranked_findings": [], "flagged_profiles": 0}
    _LOG_RESULTS = {
        "events_received": 0, "events_analyzed": 0, "unsupported_events": 0,
        "access_events": 0, "transaction_events": 0, "alert_count": 0,
        "critical_alerts": 0, "warning_alerts": 0, "alerts": [], "timeline": [],
        "pseudonymization": "HMAC-SHA256", "message": "Graylog results cleared.", "imported_at": None,
    }
    return {"cleared": True}


@app.get("/metrics", include_in_schema=False)
async def metrics():
    _update_gauges()
    payload, content_type = encode(registry)
    return Response(payload, media_type=content_type)
