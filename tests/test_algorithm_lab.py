from datetime import UTC, datetime, timedelta

from anomaly.algorithm_lab import CATALOG, run_comparison


def _transaction(account, minute, amount=1000):
    timestamp = datetime(2026, 10, 20, tzinfo=UTC) + timedelta(minutes=minute)
    return {
        "timestamp": timestamp.isoformat(),
        "kind": "transaction", "event_type": "request", "host": "gateway",
        "op_code": "700", "host_id": "1", "app_host_id": "2", "service_code": "0",
        "pay_channel": "BANK_CARD", "status": None, "amount": amount,
        "account": f"account:{account}", "mobile": f"mobile:{account}", "client": "unknown",
        "transaction_id": f"transaction:{account}:{minute}", "backend_transaction_id": "unknown",
        "app_host_request_id": "unknown", "caller_request_id": "unknown", "host_request_id": "unknown",
    }


def test_profile_algorithms_compare_same_population_without_exposing_raw_ids():
    events = [_transaction(f"peer-{i}", i, 100_000_000 if i == 29 else 1_000) for i in range(30)]
    result = run_comparison(
        events,
        algorithms=["robust_peer", "isolation_forest", "local_outlier_factor", "dbscan", "gaussian_mixture"],
        selected_groups=["amount_behavior"], min_profiles=20, seed=4,
    )
    trained = [model for model in result["models"] if model["status"] == "trained"]
    assert result["training_status"] == "trained"
    assert len(trained) == 5
    assert all(model["domain"] == "transaction_accounts" for model in trained)
    assert "100000000" not in str(result)
    assert all("account:" in row["subject"] for row in result["ranked_findings"])


def test_hourly_baselines_rank_a_synthetic_burst_and_report_forecast_details():
    events = []
    for account in range(10):
        for hour in range(72):
            count = 15 if account == 9 and hour >= 66 else 2
            events.extend(_transaction(str(account), hour * 60 + offset) for offset in range(count))
    result = run_comparison(
        events, algorithms=["moving_average", "ewma", "cusum"],
        selected_groups=["transaction_velocity"], percentile=.9, min_profiles=20,
    )
    assert result["training_status"] == "trained"
    assert all(model["status"] == "trained" for model in result["models"])
    assert result["ranked_findings"]
    assert result["ranked_findings"][0]["subject"] == "account:9"
    assert result["ranked_findings"][0]["expected"] < result["ranked_findings"][0]["observed"]


def test_arima_family_and_stl_train_only_when_hourly_history_is_sufficient():
    events = []
    for account in range(10):
        for hour in range(96):
            count = 20 if account == 9 and hour >= 85 else 2 + (hour % 24 == 12)
            events.extend(_transaction(f"seasonal-{account}", hour * 60 + offset) for offset in range(count))
    result = run_comparison(
        events, algorithms=["arima", "sarima", "sarimax", "stl"],
        selected_groups=["transaction_velocity"], percentile=.9,
    )
    by_name = {model["algorithm"]: model for model in result["models"]}
    assert all(by_name[name]["status"] == "trained" for name in ("arima", "sarima", "sarimax", "stl"))
    assert by_name["sarima"]["min_hourly_buckets"] == 72


def test_supervised_algorithms_are_reported_as_needing_labels():
    catalog = {item["id"]: item for item in CATALOG}
    result = run_comparison(
        [_transaction("one", 1)], algorithms=["random_forest", "xgboost", "catboost"],
        selected_groups=["amount_behavior"],
    )
    assert catalog["random_forest"]["kind"] == "supervised"
    assert {model["status"] for model in result["models"]} == {"requires_labels"}
    assert result["training_status"] == "insufficient_data"
