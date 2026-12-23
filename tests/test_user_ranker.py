import json

from anomaly.user_ranker import rank_users


def _tx(index, amount):
    return {
        "timestamp": f"2026-11-01T11:{index // 60:02d}:{index % 60:02d}+00:00",
        "kind": "transaction", "event_type": "request", "host": "gateway",
        "op_code": "700", "host_id": "1", "app_host_id": "2", "service_code": "0",
        "pay_channel": "BANK_CARD", "status": None, "amount": amount,
        "account": f"account:pseudo-{index}", "mobile": f"mobile:pseudo-{index}",
        "client": "unknown", "transaction_id": f"transaction:id-{index}",
        "backend_transaction_id": "unknown", "app_host_request_id": "unknown",
        "caller_request_id": "unknown", "host_request_id": "unknown",
    }


def test_isolation_forest_ranks_population_outlier_and_returns_only_pseudonyms():
    events = [_tx(i, 1_000) for i in range(29)] + [_tx(29, 100_000_000)]
    result = rank_users(events, selected_groups=["amount_behavior"], percentile=.9, min_profiles=20, seed=5)
    model = result["models"]["transaction_accounts"]
    assert result["training_status"] == "trained"
    assert model["status"] == "trained"
    assert len(model["profiles"]) == 30
    assert model["profiles"][0]["subject"] == "account:pseudo-29"
    assert model["profiles"][0]["is_anomaly"] is True
    assert "100000000" not in json.dumps(result)
    assert "transaction_accounts" in result["models"]
    assert result["models"]["access_clients"]["status"] == "not_selected"


def test_selected_access_features_build_separate_client_peer_model():
    events = []
    for i in range(30):
        count = 100 if i == 29 else 2
        for j in range(count):
            events.append({
                "timestamp": f"2026-11-01T11:00:{j % 60:02d}+00:00", "kind": "access",
                "host": "shop.example.net", "client": f"client:pseudo-{i}",
                "method": "GET", "path": "/catalog", "status": 200,
                "request_time": .1, "upstream_time": .05, "bytes_sent": 100,
                "connection_requests": 1, "user_agent": "chrome", "http_version": "HTTP/1.1",
                "upstream": "upstream:backend", "source_service": "api-gateway",
            })
    result = rank_users(events, selected_groups=["access_volume"], percentile=.9, min_profiles=20, seed=4)
    model = result["models"]["access_clients"]
    assert model["status"] == "trained"
    assert model["profiles"][0]["subject"] == "client:pseudo-29"
    assert model["profiles"][0]["is_anomaly"] is True
    assert result["models"]["transaction_accounts"]["status"] == "not_selected"


def test_insufficient_population_is_reported_without_false_training_claim():
    result = rank_users([_tx(i, 1000) for i in range(4)],
                        selected_groups=["amount_behavior"], min_profiles=20)
    model = result["models"]["transaction_accounts"]
    assert result["training_status"] == "insufficient_data"
    assert model["status"] == "insufficient_profiles"
    assert model["profile_count"] == 4
    assert model["profiles"] == []
