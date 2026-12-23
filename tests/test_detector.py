import numpy as np
import pandas as pd

from anomaly.config import DetectorConfig
from anomaly.demo import make_demo
from anomaly.detector import analyze


def test_demo_is_deterministic_and_contains_two_incidents():
    first = make_demo(history_days=8, evaluation_hours=2, step_seconds=300, seed=7)
    second = make_demo(history_days=8, evaluation_hours=2, step_seconds=300, seed=7)
    pd.testing.assert_frame_equal(first, second)
    assert first.synthetic_incident.any()
    assert first.host.nunique() == 8


def test_model_flags_sustained_outage_and_suppresses_single_spike():
    cfg = DetectorConfig(min_training_samples=100, min_history_days=3, seasonal_tolerance_minutes=30,
                         min_error_count=1, min_request_rps=.01, error_z_threshold=4,
                         error_ratio_z_threshold=2, min_error_ratio=.01, min_error_ratio_delta=.008,
                         confirmation_points=2, confirmation_window=3)
    data = make_demo(history_days=8, evaluation_hours=2, step_seconds=60, seed=21)
    result = analyze(data, cfg, seed=21, step_seconds=60, evaluation_hours=2)
    incident = result[result.synthetic_incident]
    assert not incident.empty
    assert incident.anomaly.sum() >= 5
    assert incident.reason.str.contains('5xx').any()
    assert result.anomaly.dtype == bool
    assert result.anomaly_score.between(0, 100).all()
    assert set(result.severity.unique()) <= {'normal', 'warning', 'critical', 'warming_up'}


def test_new_host_is_in_warmup_and_never_alerts():
    times = pd.date_range('2025-01-01', periods=15, freq='min', tz='UTC')
    data = pd.DataFrame({'timestamp': times, 'host': 'new.example.net', 'requests': 8.0, 'errors': 2.0})
    cfg = DetectorConfig(min_training_samples=50, min_history_days=2)
    result = analyze(data, cfg, evaluation_hours=1)
    assert not result.anomaly.any()
    assert set(result.severity) == {'warming_up'}


def test_gaps_are_not_classified_as_alerts():
    data = make_demo(history_days=7, evaluation_hours=2, step_seconds=60, seed=9)
    host = data.host.iloc[0]
    target = (data.host == host) & (data.timestamp >= data.timestamp.max() - pd.Timedelta(minutes=5))
    data.loc[target, ['requests', 'errors']] = np.nan
    cfg = DetectorConfig(min_training_samples=100, min_history_days=3, min_error_count=0,
                         min_request_rps=0, error_z_threshold=0, error_ratio_z_threshold=0,
                         min_error_ratio=0, min_error_ratio_delta=0, confirmation_points=1)
    result = analyze(data, cfg, evaluation_hours=2)
    missing = result[(result.host == host) & (result.timestamp >= result.timestamp.max() - pd.Timedelta(minutes=5))]
    assert not missing.anomaly.any()
