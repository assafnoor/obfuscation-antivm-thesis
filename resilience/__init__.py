"""
resilience/ — implementation of the fault-tolerance plan (ЛР 6, «Реализация плана
отказоустойчивости»), measures ОДТ.1–ОДТ.5 of FSTEC order No. 21.

The ЛР 2 plan defined one principle — fail closed — and a table of failures with
their safe states. ЛР 6 keeps that principle for anything that touches integrity
(audit log, model signature) and adds the missing half: the system has to *keep
working* through failures that do not threaten integrity, and come back quickly
after the ones that stop it.

    atomic           crash-consistent writes (tmp → fsync → rename → fsync dir), locks
    retry            bounded retries with exponential backoff and full jitter,
                     idempotency-aware classification of errors, Retry-After
    circuit_breaker  closed → open → half-open, state shared between CLI processes
    cape_failover    several CAPE nodes (primary / standby), per-node breaker,
                     parallel polling, resubmission, partial results → degraded verdict
    jobs             write-ahead journal of CAPE tasks: a crashed run resumes polling
                     instead of submitting the sample again
    model_registry   versioned checkpoints, atomic activation, automatic rollback to
                     the newest *verified* version, revocation and a minimum version
    training_state   resumable training (model, optimiser, scheduler, RNG) with a hash
    backup           encrypted (X25519 → AVENC) and signed backups, mirror copy,
                     GFS retention, deep verification and timed restore (RTO / RPO)
    health           health checks of all components: ok / degraded / down

Integrity is never traded for availability: every fallback path loads only data
that passed the same checks as the primary path (signature, hash, sanitizer).
"""
