# OpenPII-Vault

> **Privacy-first tokenization toolkit** for applications that need reversible tokenization, subject-level salts, opt-out support, and operational key rotation.

[![CI](https://github.com/logicoflife/openpii-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/logicoflife/openpii-vault/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/pypi/pyversions/openpii-vault.svg)](https://pypi.org/project/openpii-vault/)
[![PyPI](https://img.shields.io/pypi/v/openpii-vault.svg)](https://pypi.org/project/openpii-vault/)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24864389.svg)](https://doi.org/10.5281/zenodo.24864389)

**Author:** Shobha Sethuraman ([shobha.sethuraman@gmail.com](mailto:shobha.sethuraman@gmail.com))

---

## 💡 Why OpenPII-Vault?

**OpenPII-Vault** helps data teams handle *Personally Identifiable Information (PII)* responsibly — without slowing down analytics or product velocity.

Instead of keeping sensitive data in its raw form until the end of its lifecycle, OpenPII-Vault lets you **de-identify at the source**, ensuring:

* 🔒 **Privacy by design** — PII is tokenized or vaulted immediately upon collection.
* ⚡ **Analytics-ready** — Deterministic tokenization preserves joins, counts, and correlations.
* 🧠 **LLM-safe data sharing** — large datasets can be used for AI/ML without privacy risk.
* 🧩 **Vaulted reversibility** — selectively re-identify authorized data for operations or compliance.
* 🛠️ **Plug-and-play integration** — works with AWS Glue, PySpark, and Iceberg tables.
* 🦶 **Lightweight** — pure Python, deployable in ETL or streaming contexts.

> Design-pattern alignment with the **Salt Vault** architecture (see *Legal Notice* below).

---

## Technical report and citation

[OpenPII-Vault: Ingestion-Time Tokenization and Per-Subject Key Revocation for Analytical Data Lakes](https://doi.org/10.5281/zenodo.24864389)

The October 2025 [openpii-vault v0.1.0](https://pypi.org/project/openpii-vault/0.1.0/) release provides tokenization for JSON data pipelines. The technical report describes a related one-way Salt Vault architecture for analytical data lakes. It uses versioned per-subject HMAC keys to derive domain-separated tokens at ingestion. Once recoverable copies of a subject’s keys are destroyed, fresh derivation from that subject’s identity is infeasible under the report’s threat model. Historical rows remain joinable within the same domain and key epoch.

[SSRN submission](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7788201) (submitted, pending review)

```bibtex
@techreport{sethuraman2026openpiivault,
  author      = {Sethuraman, Shobha},
  title       = {{OpenPII-Vault}: Ingestion-Time Tokenization and Per-Subject Key Revocation for Analytical Data Lakes},
  institution = {Zenodo},
  year        = {2026},
  doi         = {10.5281/zenodo.24864389},
  url         = {https://doi.org/10.5281/zenodo.24864389}
}
```

---

## 🚀 Quickstart

Install:

```bash
pip install openpii-vault
```

Tokenize a JSON record:

```python
from openpii_vault.tokenize_cdc_df import tokenize_json_str

json_record = {
    "subject_id": "user123",
    "email": "alice@example.com",
    "phones": ["+1-555-111-2222"],
    "address": {"street": "123 Main St", "city": "Denver"},
}

pii_paths = {
    "email": "$.email",
    "phone": "$.phones[*]",
    "address": "$.address.street",
}

tokenized, vault_rows = tokenize_json_str(
    json_str=json_record,
    pii_paths=pii_paths,
    subject_id="user123",
    product_id="checkout",
)

print(tokenized)
print(vault_rows)
```

---

## 🧹 AWS Glue / Iceberg Integration

Example AWS Glue job:

```python
from pyspark.sql import SparkSession
from openpii_vault.spark_udf import tokenize_pii_udf

spark = SparkSession.builder.appName("tokenize-cdc").getOrCreate()

raw_df = spark.read.json("s3://my-landing-zone/dynamodb/checkout_events/")

pii_config = {
    "email": "$.contact.email",
    "phone": "$.contact.phones[*]",
    "name": "$.user.name",
}

tokenized_df = raw_df.withColumn("data", tokenize_pii_udf("data", pii_config))

(
    tokenized_df.writeTo("glue_catalog.raw_persistent.checkout_events")
    .option("partitioning", "date, subject_id")
    .tableProperty("format", "iceberg")
    .append()
)
```

---

## 🛠️ Architecture

```
[ Ingestion (CDC from DynamoDB) ]
           ↓
 [ Tokenization + Vaulting (Glue Job) ]
           ↓
 [ Iceberg (PII-free) Zone ]
           ↓
 [ Analytics & AI Use Cases ]
           ↓
 [ Optional Vault (for reversible lookups) ]
```

---

## 📜 Configuration Example

```yaml
# config.yaml
domain: email
algorithm: aes-gcm
key_alias: kv/prod/primary
subject_salt_strategy: per_subject
storage:
  driver: postgres
  dsn: ${DATABASE_URL}
kms:
  driver: aws-kms
  key_arn: arn:aws:kms:us-east-1:123456789012:key/abcd-...
policy:
  revoke_behavior: raise   # raise|return_none|mask
  pii_logging: forbid
```

---

## 🔧 CLI Usage

```bash
opv init --domain email
opv tokenize --domain email --subject cust_123 --in values.csv --out tokens.csv
opv detokenize --domain email --subject cust_123 --in tokens.csv --out values.csv
opv revoke --subject cust_123
opv rotate --target-alias kv/prod/primary-2026q1
```

---

## 🔒 Security & Compliance Notes

* AES-GCM with per-subject salts; pluggable ciphers via `TokenizationConfig`
* No PII in logs; structured audit with subject redaction
* Revocation list checked on de-tokenize path (configurable)
* Bring-your-own KMS/HSM; default AWS KMS integration available

> See `docs/security.md` for threat model and hardening guide.

---

## 🕊️ Legal Notice (Patent Pending)

Certain **architectural methods** related to subject-level salts, streaming revocation, and key-rotation-with-token-translation are the subject of **U.S. Patent Application No. 63/897,903**, titled *“Salt Vault-Based System and Method for Managing Reversible Tokenization with Customer Opt-Out Support”* (**patent pending**).

The **open-source implementation** in this repository is licensed under the **Apache 2.0 License** (see `LICENSE`). Use of this code remains governed solely by the open-source license.

---

## 👥 Contributing

Contributions are welcome! Please review:

* `CONTRIBUTING.md` for PR guidelines
* `SECURITY.md` for responsible disclosure

If you’re integrating OpenPII-Vault into your data pipelines, we’d love to hear your feedback or see a PR!

---

## 📝 License

Apache License 2.0 © Shobha Sethuraman
