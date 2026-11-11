"""
security/ — security controls derived from the course labs (ЛР 1–3).

Each module maps to a part of the security architecture documented in
docs/security/:

    input_validation   Г1  — checks on samples entering the system (type, size, hash)
    report_sanitizer   Г4  — CAPE reports are untrusted data produced by malware
    model_integrity    Г5  — signed SHA-256 manifest for checkpoints, safe torch.load
    audit              ЛР 2 — append-only, hash-chained audit log (fail closed)
    access_control     ЛР 3 — deny-by-default RBAC + ABAC matrix (policy as code)

The modules depend only on the standard library (plus `cryptography` for
Ed25519 signatures and `torch` for safe loading), so they can be imported by
tests and CI jobs without the full ML stack where possible.
"""
