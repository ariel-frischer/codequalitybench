# Deterministic reducer receipts

These invented, trusted-local fixtures exercise the allowlisted arithmetic-mean
reducer without executing a workload. `manifest.json` enumerates twelve request
and expected-receipt pairs. Expected files contain the compact, sorted-key UTF-8
serialization returned by `freeze_receipt`.

The set covers an eligible mean, observed zero, each hard-gate failure
combination, and every non-observed missingness state. Rejection and identity
stability cases are inert metadata in the sibling `reducer-cases/` directory.
Missing observations are never converted to zero, and a failed correctness or
safety gate cannot produce an eligible value.
