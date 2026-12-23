import json

from anomaly.log_detector import analyze_graylog_export

KEY = b"test-only-stable-pseudonym-secret-32-bytes"


def test_source_ua_http_version_and_backend_address_add_contextual_findings():
    rows = []
    start = 1793517600
    # Ordinary service-level traffic across two 5-minute baseline buckets.
    pods = ["api-gateway-5dc5fc64f7-4rzxx", "api-gateway-5dc5fc64f7-8p6mz"]
    for bucket in range(2):
        for i in range(10):
            rows.append({"timestamp": start + bucket * 300 + i, "source": pods[bucket],
                         "nginx_access": True, "host": "payments.example.net",
                         "request_method": "POST", "path": "/api/transfer", "response_status": 200,
                         "remote_addr": f"203.0.113.{i + 1}", "http_user_agent": "Mozilla/5.0 Chrome/130",
                         "http_version": "HTTP/1.1", "upstream_addr": "192.168.72.50:8084",
                         "upstream_status": 200, "request_time": .05, "upstream_response_time": .04,
                         "body_bytes_sent": 300, "connection_requests": 2})
    # Sudden service and programmatic-client surge; a backend starts returning 503s.
    for i in range(100):
        rows.append({"timestamp": start + 600 + i, "source": "api-gateway-5dc5fc64f7-3ab6x",
                     "nginx_access": True, "host": "payments.example.net",
                     "request_method": "POST", "path": "/api/transfer", "response_status": 502 if i < 20 else 200,
                     "remote_addr": f"198.51.100.{i % 40 + 1}", "http_user_agent": "unirest-java/3.1.00",
                     "http_version": "HTTP/1.1", "upstream_addr": "192.168.72.50:8084",
                     "upstream_status": 503 if i < 20 else 200, "request_time": .8,
                     "upstream_response_time": .7, "body_bytes_sent": 300, "connection_requests": 2})
    # A separate malformed/obsolete protocol cohort.
    for i in range(8):
        rows.append({"timestamp": start + 600 + i, "source": "edge-proxy", "nginx_access": True,
                     "host": "legacy.example.net", "request_method": "GET", "path": "/",
                     "response_status": 400, "remote_addr": "198.51.100.200",
                     "http_user_agent": "curl/8.0", "http_version": "HTTP/0.9"})
    result = analyze_graylog_export(rows, hmac_key=KEY)
    categories = {alert["category"] for alert in result["alerts"]}
    assert "source_service_traffic_surge" in categories
    assert "user_agent_family_surge" in categories
    assert "upstream_backend_failure" in categories
    assert "unusual_http_version" in categories
    rendered = json.dumps(result)
    assert "192.168.72.50:8084" not in rendered
    assert "api-gateway-5dc5fc64f7-3ab6x" not in rendered
    assert any(a.get("user_agent") == "unirest" for a in result["alerts"])
