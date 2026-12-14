# Kafka & Redpanda Partition Lag, DLQ & Schema Evolution Mini (MIT · `LS-209` Companion)

Zero-dependency 8-rule Kafka/Redpanda durability, partition lag skew, DLQ poison-pill & Schema Registry compatibility audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B kafka_redpanda_lag_dlq_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B kafka_redpanda_lag_dlq_mini.py --check-lag 100,120,115 5000
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_kafka_redpanda_lag_dlq_mini.py
```

Need all **22 rules (`KFKD001`–`KFKD022`)**, `--simulate-lag`, `--verify-schema`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-209` (`$19`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
