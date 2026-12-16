# Changelog

## 0.1.0
- First public release: goal, checks and permissions; round-by-round loop until every check passes.
- Five security rules built into every step: untrusted content is data, secrets stay out of prompts and logs, least privilege, minimal data to other models, a record anyone can check.
- `runlog.py`: hash-chained run log, Ed25519 seal and verify (standard library only, tested against RFC 8032 vectors), secret masking, and signed deletion receipts.
- Commands: `/loop-goal`, `/loop-status`, `/loop-verify`, `/loop-forget`.
