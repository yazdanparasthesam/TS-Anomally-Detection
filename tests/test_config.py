import yaml

from anomaly.config import load_settings


def test_environment_overrides_yaml_and_token_is_not_required_in_yaml(tmp_path, monkeypatch):
    path = tmp_path / 'settings.yaml'
    path.write_text(yaml.safe_dump({'source': 'demo', 'prometheus': {'url': 'http://yaml:9090'}}))
    monkeypatch.setenv('ANOMALY_CONFIG', str(path))
    monkeypatch.setenv('ANOMALY_SOURCE', 'prometheus')
    monkeypatch.setenv('ANOMALY_PROMETHEUS__URL', 'https://prom.example')
    monkeypatch.setenv('PROMETHEUS_TOKEN', 'test-secret')
    settings = load_settings()
    assert settings.source == 'prometheus'
    assert settings.prometheus.url == 'https://prom.example'
    assert settings.prometheus.token == 'test-secret'


def test_demo_config_is_default(monkeypatch):
    monkeypatch.delenv('ANOMALY_SOURCE', raising=False)
    monkeypatch.delenv('PROMETHEUS_TOKEN', raising=False)
    settings = load_settings()
    assert settings.source == 'demo'
    assert settings.detector.min_training_samples > 0
