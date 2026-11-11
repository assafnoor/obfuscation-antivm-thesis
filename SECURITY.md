# Security policy

This repository contains defensive malware-analysis research code. The
security architecture, threat model and secure development process are
documented in [`docs/security/`](docs/security/README.md).

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use
GitHub's private vulnerability reporting (Security → Report a vulnerability)
and include:

* the affected file / function and commit,
* a minimal reproducer (for parser bugs: the input file, zipped and password-protected),
* the impact you expect (e.g. crash of the pipeline, sandbox escape, model tampering).

Reports are acknowledged within 7 days. Fixes follow the ЛР 3 process: a
regression test and, where relevant, a new rule in `.semgrep/` or a new fuzz
seed are added together with the fix.

## Handling malware samples

* Samples are live malware. Run collection and analysis only inside an
  isolated analysis VM / network.
* `data/Collect_Malware_Samples.py` keeps samples in MalwareBazaar's encrypted
  ZIP format by default; `--extract` writes `<sha256>.bin` files only.
* Never commit samples, CAPE reports, datasets, checkpoints, keys or logs —
  `.gitignore`, the pre-commit hooks and CI gate 1 enforce this.

## Supported versions

Only the latest commit on `main` receives fixes.
