# Static example previews

This directory contains exactly two human-readable previews of future
CodeQualityBench task packages. They are **not benchmark questions**, are not
corpus entries, and are never eligible for evaluation.

Each preview connects five things that are easy to confuse when discussing a
workflow benchmark:

1. the visible question given to the workflow under test
2. an author-only later stage or controlled recovery event
3. a disposable repository snapshot represented only as inert text files
4. the outer workflow treatments that would be crossed with the same task
5. the gate-first quality evidence that a future authorized study would retain

The temporary repositories are deliberately stored as `.txt` and `.md` files.
They cannot be imported, tested, installed, or executed from this repository.
The public validator enforces that boundary.

| Preview | Focus | Linked mock |
| --- | --- | --- |
| [`illustrative-001`](illustrative-001/README.md) | Progressive configuration precedence | `benchmarks/mocks/illustrative-001/mock.json` |
| [`illustrative-002`](illustrative-002/README.md) | Controlled cache recovery | `benchmarks/mocks/illustrative-002/mock.json` |
