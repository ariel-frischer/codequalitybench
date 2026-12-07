# Example 1: progressive configuration precedence

> **NON-EXECUTABLE FORMAT PREVIEW**

This package expands
[`benchmarks/mocks/illustrative-001/mock.json`](../../benchmarks/mocks/illustrative-001/mock.json)
into something a benchmark author can inspect. It is still invented,
non-benchmark, and evaluation-ineligible.

## What the workflow would receive

- one immutable disposable repository snapshot
- [`question-visible.md`](question-visible.md)
- the fixed tool, permission, model, and budget controls from an experiment
  manifest
- no knowledge of [`author-only-next-stage.md`](author-only-next-stage.md)

## What persists across stages

A future runner would create one fresh repository for each treatment outcome of
a task lifecycle and replicate. Stage 1 and Stage 2 would use the same workspace
so design choices and technical debt carry forward. Another treatment arm or
replicate receives an independent copy of the same pinned snapshot.

The runner would preserve patches, commits, logs, plans, reviews, repair
receipts, deterministic verifier results, token or cost records, and human
steering. The disposable repository itself would be destroyed after artifact
collection. None of that lifecycle is implemented here.

## Inspect the preview

- [`temporary-repository/tree.txt`](temporary-repository/tree.txt): proposed
  starting tree
- [`question-visible.md`](question-visible.md): Stage 1 prompt
- [`author-only-next-stage.md`](author-only-next-stage.md): sealed Stage 2
  maintainer change
- [`workflow-crossing.md`](workflow-crossing.md): three treatments over the same
  task
- [`quality-evidence.md`](quality-evidence.md): gates and diagnostic evidence
