# KafkaSecurity Mini (`Product51`) — Free Zero-Dependency Apache Kafka & Strimzi Scanner

**Single-File Pure Python 3.11+ MIT Scanner for Kafka Plaintext Listeners, Missing ACLs, Authorizers & Durability Misconfigurations.**

- **Price**: `$0+` Pay What You Want (MIT Open Source)
- **Zero Dependencies**: 100% Python 3.11+ standard library, runs fully offline in air-gapped environments.
- **8 Core Rules (`KFKM001`–`KFKM008`)**: Detects `PLAINTEXT://` listeners, `allow.everyone.if.no.acl.found=true`, missing `authorizer.class.name` / Strimzi authorization, plaintext inter-broker replication, missing SASL_SSL/mTLS, `auto.create.topics.enable=true`, `unclean.leader.election.enable=true`, and weak `min.insync.replicas` / `default.replication.factor`.

## Quick Start

```bash
python3 kafka_security_mini.py sample_vulnerable_server.properties
python3 kafka_security_mini.py sample_hardened_strimzi.yaml --format json
python3 kafka_security_mini.py --list-rules
```

## Run Unit Tests (54 Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Upgrade Paths (Laabe Studio)
- **LS-106 ApacheKafkaEventStreamingGuard Pro (`$89`)**: Full **30 rules (`KFK001`–`KFK030`)**, AWS MSK Terraform, Redpanda YAML, Strimzi `KafkaUser`/`KafkaTopic`, retention/quota/JMX/cipher checks, custom `--policy`, Executive HTML & native **SARIF 2.1.0**.
- **LS-100 100th Centennial 800-SKU Enterprise 200-Seat DevSecOps Crown Suite (`$699`)**: 200 perpetual enterprise seats (`$3.50/seat`) across our full DevSecOps portfolio at https://laabe-studio.pages.dev/.
