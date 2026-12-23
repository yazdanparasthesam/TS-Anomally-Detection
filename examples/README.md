# Synthetic Graylog dashboard fixture

`graylog_dashboard_demo.json` is generated, synthetic test data only. It contains no production logs, real account identifiers, phone numbers, or client IPs.

## Format and contents

The file uses a Graylog-style JSON object with a `messages` array. Every item has the same outer `timestamp`, `source`, and JSON-string `message` structure as the supplied examples, with Nginx access fields and transaction request/response fields such as `remote_addr`, `upstream_addr`, `account-id`, `mobile-number`, `unique-tran-id`, `amount`, `op-code`, `pay-channel`, and `status-code`.

It includes 30 synthetic transaction accounts and 30 clients across 96 hourly buckets (four days). Demo account/client 30 has injected high transaction velocity and amounts, some failed transaction responses, and a short 404 route-probing burst. Its amount field is deliberately high for testing; the file does **not** encode transaction direction, so treat that target as an amount anomaly rather than confirmed outbound flow.

## Try it in the dashboard

1. Open **Import logs & findings** and upload `graylog_dashboard_demo.json`.
2. In **Isolation Forest**, keep the default peer minimum of 20 and train using the transaction amount/velocity groups; access-client groups can be trained separately.
3. In **Algorithm lab**, the default comparison methods are preselected. Run the comparison to see peer-model and hourly-baseline results. You can also select ARIMA/SARIMA/SARIMAX/STL; this fixture spans 96 hours for their history checks.

The injected event is a known demo signal, not ground truth for model accuracy. Scores are rankings and the confirmed-label classifiers remain unavailable in the unlabeled fixture.
