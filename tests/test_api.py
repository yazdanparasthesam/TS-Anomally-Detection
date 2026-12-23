import json

from fastapi.testclient import TestClient

from anomaly.api import app
from anomaly.config import DetectorConfig, Settings
from anomaly.service import AnomalyService


def test_api_demo_endpoints(monkeypatch):
    config = Settings(source='demo', history_days=3, evaluation_hours=1, step_seconds=300,
                      refresh_seconds=3600, detector=DetectorConfig(min_training_samples=30, min_history_days=1,
                      min_error_count=1, min_request_rps=.01))
    service = AnomalyService(config)
    monkeypatch.setattr('anomaly.api.service', service)
    with TestClient(app) as client:
        dashboard_response = client.get('/')
        dashboard = dashboard_response.text
        assert dashboard_response.headers['cache-control'].startswith('no-store')
        assert 'Isolation Forest' in dashboard
        assert 'id="if-feature-options"' in dashboard
        assert 'id="if-view" class="dashboard-view active"' in dashboard
        assert 'data-view="logs-view"' in dashboard
        assert client.get('/healthz').status_code == 503
        assert client.post('/api/refresh').status_code == 200
        assert client.get('/healthz').status_code == 200
        summary = client.get('/api/summary').json()
        assert summary['source'] == 'demo'
        assert summary['synthetic_data'] is True
        assert len(summary['hosts']) == 8
        assert client.get('/api/hosts').json()
        assert client.get('/api/series?hours=2').json()
        assert client.get('/metrics').status_code == 200
        assert 'nginx_anomaly_latest_requests_per_second' in client.get('/metrics').text
        assert client.get('/api/anomalies?limit=0').status_code == 422
        export = {
            "messages": [
                {"timestamp": "2026-11-01T11:24:27+03:30", "message": json.dumps({
                    "nginx_timestamp": "2026-11-01T11:24:27+03:30", "remote_addr": "203.0.113.9",
                    "request": "GET /users/09123456789?token=secret HTTP/1.1", "request_method": "GET",
                    "host": "api.example.net", "response_status": 404, "request_time": 0.1,
                    "body_bytes_sent": 123, "connection_requests": 1,
                })},
                {"timestamp": "2026-11-01T11:24:28+03:30", "message": json.dumps({
                    "ts": 1793519668, "msg": "Api Gateway Request -->>", "op-code": 700,
                    "mobile-number": "09123456789", "account-id": "account-private",
                    "amount": 1000, "pay-channel": "BANK_CARD",
                })},
            ]
        }
        response = client.post('/api/logs/analyze', content=json.dumps(export), headers={'content-type': 'application/json'})
        assert response.status_code == 200
        analyzed = response.json()
        assert analyzed['access_events'] == 1 and analyzed['transaction_events'] == 1
        assert analyzed['pseudonymization'].startswith('HMAC-SHA256')
        assert 'account-private' not in response.text and '09123456789' not in response.text
        feature_groups = client.get('/api/logs/isolation-forest/features').json()['groups']
        assert any(group['id'] == 'amount_behavior' for group in feature_groups)
        ranked = client.post('/api/logs/isolation-forest', json={'features': ['amount_behavior']})
        assert ranked.status_code == 200
        assert ranked.json()['training_status'] == 'insufficient_data'
        assert ranked.json()['models']['transaction_accounts']['profile_count'] == 1
        assert client.get('/api/logs/isolation-forest').json()['training_status'] == 'insufficient_data'
        catalog = client.get('/api/logs/algorithm-lab/catalog').json()
        catalog_ids = {item['id'] for item in catalog['algorithms']}
        assert {'arima', 'sarima', 'sarimax', 'stl', 'dbscan', 'gaussian_mixture', 'catboost'} <= catalog_ids
        lab = client.post('/api/logs/algorithm-lab', json={
            'algorithms': ['random_forest'], 'features': ['amount_behavior']
        })
        assert lab.status_code == 200
        assert lab.json()['models'][0]['status'] == 'requires_labels'
        assert client.delete('/api/logs/results').json() == {'cleared': True}
        assert client.get('/api/logs/isolation-forest').json()['training_status'] == 'no_data'
        assert client.get('/api/logs/algorithm-lab').json()['training_status'] == 'no_data'
