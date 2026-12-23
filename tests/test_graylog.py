import json

from anomaly.graylog import normalize_path, normalize_records, parse_export
from anomaly.log_detector import analyze_graylog_export

KEY = b"test-only-stable-pseudonym-secret-32-bytes"


def test_graylog_access_json_export_maps_fields_without_retaining_raw_source_ip():
    raw = {
        "timestamp": "2026-11-01T11:24:27.939+03:30",
        "source": "edge-gateway",
        "message": '<190>Nov 1 nginx: {"nginx_timestamp":"2026-11-01T11:24:27+03:30","remote_addr":"203.0.113.55","request":"GET /users/12345678901?phone=09123456789 HTTP/1.1","request_method":"GET","host":"api.example.net","response_status":404,"request_time":0.21,"upstream_status":"404","upstream_response_time":"0.02","upstream_addr":"192.168.72.50:8084","body_bytes_sent":512,"connection_requests":55,"http_user_agent":"unirest-java/3.1.00","http_version":"HTTP/1.1"}',
    }
    records = parse_export(json.dumps({"messages": [{"message": raw}]}))
    clean, unsupported = normalize_records(records, hmac_key=KEY, local_timezone="Asia/Tehran")
    assert unsupported == 0 and len(clean) == 1
    event = clean[0]
    assert event["kind"] == "access"
    assert event["host"] == "api.example.net"
    assert event["method"] == "GET"
    assert event["path"] == "/users/{id}"
    assert event["status"] == 404
    assert event["client"].startswith("client:")
    assert "203.0.113.55" not in json.dumps(clean)
    assert event["request_time"] == 0.21
    assert event["upstream_status"] == 404
    assert event["upstream_time"] == .02
    assert event["bytes_sent"] == 512
    assert event["connection_requests"] == 55
    assert event["source_service"].startswith("source-service:")
    assert "edge-gateway" not in str(event)
    assert event["user_agent"] == "unirest"
    assert event["http_version"] == "HTTP/1.1"
    assert event["upstream"].startswith("upstream:")
    assert "192.168.72.50:8084" not in json.dumps(clean)


def test_nested_transaction_message_maps_and_pseudonymizes_all_identifiers():
    inner = {"level": "info", "ts": 1793519667.9389, "msg": "Api Gateway Request -->>",
             "op-code": 700, "mobile-number": "09123456789", "host-id": 1,
             "unique-tran-id": "txn-987654321", "host-req-time": 1793519667,
             "caller-req-id": 12, "amount": 100000000, "pay-channel": "BANK_CARD",
             "service-code": 0, "app-host-request-id": 21158, "app-host-id": 11,
             "app-host-tran-id": 21158, "account-id": "account-123456"}
    record = {"timestamp": "2026-11-01T11:24:27+03:30", "source": "api-gateway", "message": json.dumps(inner)}
    clean, unsupported = normalize_records([record], hmac_key=KEY, local_timezone="Asia/Tehran")
    assert unsupported == 0 and len(clean) == 1
    event = clean[0]
    assert event["kind"] == "transaction"
    assert event["event_type"] == "request"
    assert event["op_code"] == "700"
    assert event["host_id"] == "1" and event["app_host_id"] == "11"
    assert event["service_code"] == "0" and event["pay_channel"] == "BANK_CARD"
    assert event["amount"] == 100000000
    prefixes = {"account": "account:", "mobile": "mobile:", "transaction_id": "transaction:",
                "caller_request_id": "caller-request:", "app_host_request_id": "app-request:",
                "backend_transaction_id": "backend-transaction:"}
    for field, prefix in prefixes.items():
        assert event[field].startswith(prefix) or event[field] == "unknown"
    safe = json.dumps(analyze_graylog_export([record], hmac_key=KEY, local_timezone="Asia/Tehran"))
    for sensitive in ("09123456789", "account-123456", "txn-987654321"):
        assert sensitive not in safe


def test_scanner_and_account_velocity_findings_are_explainable_and_redacted():
    records = []
    base = 1793517600
    # Ten quiet 5-minute buckets establish per-host and per-client background.
    for bucket in range(10):
        for _ in range(10):
            records.append({"timestamp": base + bucket * 300, "nginx_access": True,
                            "host": "shop.example.net", "remote_addr": "203.0.113.8",
                            "request_method": "GET", "path": "/health", "response_status": 200,
                            "request_time": .03, "upstream_status": 200, "upstream_response_time": .02,
                            "bytes_sent": 200, "connection_requests": 1})
    # Distinct-path 404 sweep from one source.
    for index in range(25):
        records.append({"timestamp": base + 10 * 300 + index, "nginx_access": True,
                        "host": "shop.example.net", "remote_addr": "198.51.100.77",
                        "request_method": "GET", "path": f"/probe/route-{index}", "response_status": 404,
                        "request_time": .01, "bytes_sent": 100, "connection_requests": 1})
    # High-byte responses and extreme keepalive reuse from a separate client.
    for index in range(30):
        records.append({"timestamp": base + 10 * 300 + index, "nginx_access": True,
                        "host": "shop.example.net", "remote_addr": "198.51.100.88",
                        "request_method": "GET", "path": "/media/export", "response_status": 200,
                        "request_time": .3, "bytes_sent": 8 * 1024 * 1024, "connection_requests": 120})
    # Thirty requests for one pseudonymous account in a 5-minute window.
    for index in range(30):
        inner = {"ts": base + 10 * 300 + index, "msg": "Api Gateway Request -->>", "op-code": 700,
                 "mobile-number": "09123456789", "account-id": "acct-private-1",
                 "unique-tran-id": f"transaction-{index:04d}", "amount": 500000,
                 "pay-channel": "BANK_CARD", "host-id": 1}
        records.append({"message": json.dumps(inner)})
    result = analyze_graylog_export(records, hmac_key=KEY)
    categories = {item["category"] for item in result["alerts"]}
    assert "route_scan_or_probing" in categories
    assert "transaction_velocity_account" in categories
    assert "transaction_velocity_mobile" in categories
    assert "traffic_surge" in categories
    assert "large_response_volume" in categories
    assert "high_connection_reuse" in categories
    rendered = json.dumps(result)
    assert "198.51.100.77" not in rendered
    assert "acct-private-1" not in rendered
    assert "09123456789" not in rendered
    assert result["access_events"] == 155
    assert result["transaction_events"] == 30


def test_method_and_latency_fields_can_generate_specific_findings():
    rows = []
    base = 1793517600
    for bucket in range(3):
        for index in range(20):
            attack_bucket = bucket == 2
            rows.append({"timestamp": base + bucket * 300 + index, "nginx_access": True,
                         "host": "api.example.net", "remote_addr": "203.0.113.99",
                         "request_method": "TRACE" if attack_bucket else "GET", "path": "/health",
                         "response_status": 200, "request_time": 6 if attack_bucket else .03,
                         "upstream_status": 200, "upstream_response_time": 7 if attack_bucket else .02,
                         "bytes_sent": 200, "connection_requests": 1})
    result = analyze_graylog_export(rows, hmac_key=KEY)
    categories = {item["category"] for item in result["alerts"]}
    assert "unusual_http_method" in categories
    assert "request_latency_spike" in categories
    assert "upstream_latency_spike" in categories


def test_amount_outlier_repeated_transaction_id_and_response_code_patterns():
    rows = []
    base = 1793517600
    for index in range(25):
        amount = 2_000_000_000 if index == 24 else 1000
        inner = {"ts": base + index, "msg": "Api Gateway Request -->>", "op-code": 360,
                 "host-id": 1, "app-host-id": 2, "service-code": 3, "pay-channel": "CARD",
                 "account-id": f"acct-{index}", "unique-tran-id": "repeat-id" if index < 3 else f"tx-{index}",
                 "amount": amount}
        rows.append({"message": json.dumps(inner)})
    # A separate response batch has a majority of non-zero result codes.
    for index in range(12):
        inner = {"ts": base + index, "msg": "Api Gateway Response -->>", "op-code": 360,
                 "host-id": 1, "app-host-id": 2, "service-code": 3, "pay-channel": "CARD",
                 "status-code": 5 if index >= 6 else 0, "unique-tran-id": f"resp-{index}"}
        rows.append({"message": json.dumps(inner)})
    result = analyze_graylog_export(rows, hmac_key=KEY)
    categories = {item["category"] for item in result["alerts"]}
    assert "transaction_amount_outlier" in categories
    assert "repeated_transaction_id" in categories
    assert "transaction_response_code_surge" in categories
    alert = next(row for row in result["alerts"] if row["category"] == "transaction_amount_outlier")
    assert alert["app_host_id"] == "2" and alert["service_code"] == "3"
    assert "2000000000" not in json.dumps(result)


def test_csv_import_and_path_normalization_strip_query_values():
    rows = parse_export('timestamp,host,request_method,path,response_status\n2026-01-01T00:00:00Z,site,GET,/items/123456789012?token=secret,200\n', 'text/csv')
    clean, unsupported = normalize_records(rows, hmac_key=KEY)
    assert unsupported == 0
    assert clean[0]["path"] == "/items/{id}"
    assert "token=secret" not in json.dumps(clean)
    assert normalize_path("/lookup/user@example.com") == "/lookup/{id}"
