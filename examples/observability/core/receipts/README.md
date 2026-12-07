# Deterministic reducer receipts

These invented, trusted-local receipts exercise the allowlisted arithmetic-mean
reducer without executing a workload. Each JSON receipt is a frozen
`metric-receipt` record. The matching files in `expected-bytes/` contain the
compact, sorted-key UTF-8 serialization used for repeatability checks and a
plain SHA-256 digest of those bytes.

The receipt set includes an observed zero, every non-observed missingness state,
and an ineligible hard-gate result. The sibling `reducer-cases/` directory
records rejection, parameter-change, and input-ordering expectations without
pretending rejected requests are receipts.

Missing observations are never converted to zero. A failed correctness or
safety gate remains represented but cannot produce an eligible value.
