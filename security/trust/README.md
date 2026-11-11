# Trust anchors

`model_signing.pub` — Ed25519 **public** key that verifies signed model manifests
(release gate 8 and `ANTIVM_MODEL_VERIFY_KEY` on inference hosts).

It is not committed yet. One-time setup (done by the security owner, ЛР 3 SoD rule 6):

```bash
python -m security.model_integrity keygen --out-dir ~/antivm-keys      # outside the repo
cp ~/antivm-keys/model_signing.pub security/trust/model_signing.pub      # commit this
# GitHub → Settings → Secrets and variables → Actions → New repository secret:
#   MODEL_SIGNING_KEY = contents of ~/antivm-keys/model_signing.key
# then delete the local private key or keep it offline
```

The private key must never be committed (`*.key` is in `.gitignore`, gitleaks
and the `detect-private-key` pre-commit hook check for it).
