# ЛР 4 — Криптографическая защита системы обнаружения Anti-VM

Report: «Лабораторная работа № 4. Криптографическая защита в программных системах» (DOCX, delivered separately).

These modules form the `security/` package of the Anti-VM pipeline.
`audit.py` and `model_integrity.py` come unchanged from ЛР 2/3 and are used by the new modules and tests.
The rest of the ЛР 2/3 package (`access_control.py`, `input_validation.py`, `report_sanitizer.py`) and the
`pipeline.py` / `core/cape_client.py` changes that call it are not in this repository yet, so
`python -m security.audit verify` (which imports `security.access_control`) needs them to be added first.
Nothing in the existing pipeline is changed by this branch.

| Module | Purpose |
|---|---|
| `security/keystore.py` | Key hierarchy: passphrase → Argon2id → HKDF → SEK/SMK → KEK, audit-HMAC key; states active/retired/destroyed; rotation; HMAC over the whole store |
| `security/encrypted_storage.py` | AVENC container: envelope encryption (fresh DEK per object), STREAM chunks of 64 KiB, AES-256-GCM / ChaCha20-Poly1305 / GOST; two key slots → O(1) rotation; fail-closed decryption; encrypted + signed model loading |
| `security/gost_suite.py` | Kuznyechik-CTR + OMAC, Streebog-256, HMAC/KDF from Р 50.1.113-2016 (crypto agility, pure Python, not an СКЗИ) |
| `security/tls.py` | TLS 1.3-only contexts, pinned internal CA, mTLS; `TLS13Adapter` for `requests` (CapeClient) |
| `security/passwords.py` | Argon2id password hashing (RFC 9106 second recommended option), PHC format, rehash check |

## Quick start

```bash
pip install -r requirements.txt pytest
export ANTIVM_KEYSTORE_PASSPHRASE='a long passphrase from the secrets manager'
python -m security.keystore init keys/keystore.json
python -m security.encrypted_storage encrypt checkpoints/best_model.pt checkpoints/best_model.pt.avenc --type model
python -m security.keystore rotate keys/keystore.json --purpose kek
python -m security.encrypted_storage rewrap checkpoints/*.avenc
```

Pipeline side:

```python
from security.keystore import KeyStore
from security.encrypted_storage import load_encrypted_verified_checkpoint
from security.audit import AuditLogger

ks = KeyStore.open("keys/keystore.json")                       # passphrase from env
audit = AuditLogger(key=ks.audit_hmac_key())                   # instead of the raw env string
ckpt, info = load_encrypted_verified_checkpoint("checkpoints/best_model.pt.avenc", ks,
                                                verify_key_path="keys/model_signing.pub")
```

## Tests and measurements

```bash
python -m pytest -v                  # 74 tests: KAT, tampering, rotation, mTLS, passwords
python bench/attack_demo.py          # attack scenarios → bench/results/attacks.json
python bench/crypto_bench.py         # performance → bench/results/bench.json
```
