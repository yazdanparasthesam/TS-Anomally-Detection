from datetime import UTC, datetime, timedelta

import httpx
import pytest

from anomaly.config import PrometheusConfig
from anomaly.prometheus import PrometheusError, PrometheusReader


def test_query_builds_per_host_total_and_5xx_expressions():
    reader = PrometheusReader(PrometheusConfig())
    queries = reader.query()
    assert 'sum by (host)' in queries['requests']
    assert 'rate(nginx_vts_server_requests_total' in queries['requests']
    assert 'code="5xx"' not in queries['requests']
    assert 'code="5xx"' in queries['errors']
    assert 'host=~".+"' in queries['errors']


def test_rejects_malicious_or_invalid_query_fragments():
    with pytest.raises(ValueError, match='valid Prometheus label'):
        PrometheusReader(PrometheusConfig(host_label='host} or up'))
    with pytest.raises(ValueError, match='duration'):
        PrometheusReader(PrometheusConfig(rate_window='5m] or vector(1)'))
    with pytest.raises(ValueError, match='without braces'):
        PrometheusReader(PrometheusConfig(total_selector='foo="bar"}')).query()


@pytest.mark.asyncio
async def test_fetch_merges_hosts_and_error_series():
    async def handler(request: httpx.Request):
        query = request.url.params['query']
        is_error = 'code="5xx"' in query
        data = [{'metric': {'host': 'shop.example.net'}, 'values': [[1700000000, '0.5' if is_error else '10'], [1700000060, '1' if is_error else '20']]},
                {'metric': {'host': 'api.example.net'}, 'values': [[1700000000, '0.25' if is_error else '5']]}]
        return httpx.Response(200, json={'status': 'success', 'data': {'resultType': 'matrix', 'result': data}})
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    reader = PrometheusReader(PrometheusConfig(), client=client)
    start = datetime.fromtimestamp(1700000000, UTC)
    frame = await reader.fetch(start, start + timedelta(seconds=60), 60)
    assert len(frame) == 4
    shop = frame[frame.host == 'shop.example.net']
    assert shop.iloc[0].requests == 10
    assert shop.iloc[0].errors == .5
    assert shop.iloc[0].error_ratio == .05
    assert frame[(frame.host == 'api.example.net')].iloc[1][['requests', 'errors', 'error_ratio']].isna().all()
    await client.aclose()


@pytest.mark.asyncio
async def test_prometheus_api_errors_are_actionable():
    async def handler(request: httpx.Request):
        return httpx.Response(200, json={'status': 'error', 'error': 'bad selector'})
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    reader = PrometheusReader(PrometheusConfig(), client=client)
    start = datetime.now(UTC) - timedelta(minutes=2)
    with pytest.raises(PrometheusError, match='bad selector'):
        await reader.fetch(start, start + timedelta(minutes=1), 60)
    await client.aclose()
