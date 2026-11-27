"""
security/ — security controls derived from the course labs
«Технологии защиты программного обеспечения» (ЛР 1–5).

Each module maps to a part of the security architecture documented in
docs/security/:

    input_validation   Г1   — checks on samples entering the system (type, size, hash)
    report_sanitizer   Г4   — CAPE reports are untrusted data produced by malware
    model_integrity    Г5   — signed SHA-256 manifest for checkpoints, safe torch.load
    access_control     ЛР 3 — deny-by-default RBAC + ABAC matrix (policy as code)
    keystore           ЛР 4 — key hierarchy, rotation, audit-HMAC key
    encrypted_storage  ЛР 4 — AVENC envelope encryption of models and datasets
    gost_suite         ЛР 4 — Kuznyechik / Streebog crypto-agility suite
    tls                ЛР 4 — TLS 1.3-only contexts and mTLS
    passwords          ЛР 4 — Argon2id password hashing
    audit              ЛР 2 → ЛР 5 — hash-chained audit log, signed anchors, rotation
    audit_events       ЛР 5 — catalogue of security events (category, severity, РСБ)
    audit_monitor      ЛР 5 — correlation rules, alerts and auditor reports
    audit_forward      ЛР 5 — RFC 5424 forwarding to a central collector

The modules depend only on the standard library (plus `cryptography`,
`gostcrypto` and `torch` for safe loading), so they can be imported by
tests and CI jobs without the full ML stack where possible.
"""
