# Canonical schemas

CodeQualityBench uses JSON Schema Draft 2020-12 for language-neutral, runner-neutral contracts. JSON was chosen because it is deterministic to parse with the Python standard library and is also a valid YAML subset.

`registry.json` 2.0.0 is the canonical inventory. The current contract versions are:

| Contract | Version | Ownership and compatibility status |
| --- | --- | --- |
| `experiment.schema.json` | 2.0.0 | Controlled workflow, model, harness, and explicitly multi-factor interaction studies |
| `task.schema.json` | 2.0.0 | Canonical task metadata with an explicit `task_lifecycle_id` |
| `result.schema.json` | 2.0.0 | Gate-first, lifecycle-indexed, multidimensional treatment-outcome evidence |
| `scoring.schema.json` | 2.0.0 | Gate eligibility and separate diagnostic interpretation without a required aggregate score |
| `task-lifecycle.schema.json` | 1.0.0 | Ordered software-change scenario identity |
| `lifecycle-stage.schema.json` | 1.0.0 | Stage order, visibility, disclosure, cumulative checks, and recovery metadata |
| `agent-execution-trajectory.schema.json` | 1.0.0 | Execution-event provenance for one treatment outcome |
| `analysis-plan.schema.json` | 1.0.0 | Immutable pre-outcome lifecycle, replicate, stage, treatment, metric, rubric, review, exclusion, and missingness selection |
| `matched-run.schema.json` | 1.0.0 | Complete predeclared arm retention with experiment references, explicit dispositions, and no favorable replacement |
| `review-protocol.schema.json` | 1.0.0 | Immutable maintainer eligibility, assignment, stage coverage, blinding, conflict, abstention, and compromise rules |
| `observability-common.schema.json` | 1.0.0 | Shared immutable identity, checksum, missingness, eligibility, source, time, path, policy, uncertainty, compatibility, and drill-down primitives |
| `study-evidence.schema.json` | 1.0.0 | Immutable study scope, analysis plan, profile, and matched-replicate references |
| `matched-replicate.schema.json` | 1.0.0 | Complete expected-arm accounting for one task-lifecycle plus replicate |
| `treatment-outcome.schema.json`, `stage-observation.schema.json`, and `attempt.schema.json` | 1.0.0 | Gate-first outcomes, ordered lifecycle survival, and attempts kept distinct from replicates and trajectories |
| `execution-trajectory.schema.json` and `raw-event.schema.json` | 1.0.0 | Attempt-scoped provenance and deterministic sequence/predecessor event chains whose timestamps are descriptive only |
| `evidence-artifact-manifest.schema.json` | 1.0.0 | Exact-byte integrity, safe logical paths, provenance, redaction, retention, and distribution policy |
| `metric-receipt.schema.json` | 1.0.0 | Frozen deterministic-analyzer, blinded-human, and diagnostic-only LLM receipts with exact source references |
| `observability-profile.schema.json` | 1.0.0 | Smoke, Core, and Full evidence-completeness requirements and degradation rules |
| `aggregate-report.schema.json` | 1.0.0 | Multidimensional reports with matching, survival, distributions, uncertainty, missingness, agreement, Pareto views, and drill-down |
| `distributable-bundle.schema.json` | 1.0.0 | Allowlisted, policy-approved, secret-scanned, checksum-closed offline bundle inventories |
| `pilot-adapter-receipt.schema.json` | 1.0.0 | Immutable provenance for non-native adapted views over untouched legacy pilot artifacts |
| `study-package.schema.json` | 1.0.0 | YAML-first immutable coordination of existing study and observability contracts plus explicit external admission requirements; no execution or result ownership |
| `evidence-common.schema.json` | 1.0.0 | Closed first-party evidence identities, states, obligation kinds, paths, digests, upload, retention, redaction, cleanup, limits, provenance, and typed missingness definitions |
| `evidence-manifest.schema.json` | 1.0.0 | Immutable bound identities, mandatory obligation closure, independent operational/evidence state, and integrity root |
| `git-evidence-bundle.schema.json` | 1.0.0 | Sanitized portable Git components, exact commit identities, workspace state, LFS/submodule facts, and reconstruction reference |
| `artifact-descriptor.schema.json` | 1.0.0 | Storage-neutral exact-byte descriptor with upload, availability, retention, redaction, deduplication, and limit accounting |
| `retention-receipt.schema.json` | 1.0.0 | Availability, retention class, expiry, holds, deletion eligibility, verification, and responsible boundary |
| `redaction-receipt.schema.json` | 1.0.0 | Non-echoing detector and policy provenance plus source-to-safe-output digest relationship |
| `missing-evidence.schema.json` | 1.0.0 | Closed typed union for not-produced, rejected, oversized, partial, unavailable, invalid, tampered, cleanup-failed, and other declared causes |
| `cleanup-receipt.schema.json` | 1.0.0 | Affirmatively verified deletion and distinct deferred, retained, unavailable, pending, or failed cleanup outcomes |
| `reconstruction-receipt.schema.json` | 1.0.0 | Fresh offline Git graph, tree, status, component, and workspace identity comparisons |
| `regrade-receipt.schema.json` | 1.0.0 | Immutable derived evidence from read-only retained inputs and a distinct verifier identity |
| `observability-profile.schema.json` | 1.0.0 | Validation profile scope, dimensions, reducer, thresholds, missingness, and compatibility declarations |
| `raw-event.schema.json` | 1.0.0 | Immutable sequenced source event and predecessor-chain evidence |
| `metric-receipt.schema.json` | 1.0.0 | Immutable derived metric with reducer, inputs, eligibility, uncertainty, and missingness |
| `aggregate-report.schema.json` | 1.0.0 | Multidimensional derived report with provenance, distributions, warnings, and drill-down references |
| `evidence-artifact-manifest.schema.json` | 1.0.0 | Immutable artifact bytes, checksum, logical path, provenance, retention, redaction, and distribution metadata |
| `distributable-bundle.schema.json` | 1.0.0 | Closed checksum-validated inventory and distribution attestations |
| `pilot-adapter-receipt.schema.json` | 1.0.0 | Trusted-local legacy translation mappings, warnings, omissions, and adapted identity |
| `trajectory.schema.json` and `trajectory-stage.schema.json` | 1.0.0 | Frozen legacy lifecycle contracts, not execution-provenance contracts |
| `harbor-ec2-activation-policy-v2.schema.json` | 2.0.0 | Adapter-only inactive practical OAuth policy contract, with no executable cells and no reinterpretation of the original activation or signed-credit schemas |
| all other registered schemas | 1.0.0 | Current supporting contracts listed individually in `registry.json` |

The registry version describes the inventory and compatibility policy. Each schema's own version describes that contract. A major version change signals incompatible canonical meaning; historical records retain their original schema version and identity rather than being silently rewritten.

## Identity

Canonical identities use `ffb:<kind>:sha256:<digest>`. The digest is computed from UTF-8 canonical JSON with sorted keys and compact separators after removing the record's top-level `id`. Any identified-content change requires a new identity.

The observability common schema keeps the reusable vocabulary closed and versioned. Raw event content checksums exclude both `id` and `content_checksum` to avoid cyclic hashing, while artifact checksums cover exact bytes without text normalization. The eight missingness states are explicit values rather than null or zero: `observed`, `not_collected`, `unavailable`, `not_applicable`, `invalid`, `redacted`, `censored`, and `structurally_missing`.

Mutable branches, tags, `latest`, and mutable external URLs are never accepted as identity inputs. Adapter-only fields do not participate in canonical identity.

Observability identities use the kinds declared by their schemas, including
`study-evidence`, `matched-replicate`, `treatment-outcome`, `stage-observation`,
`attempt`, `execution-trajectory`, `raw-event`, `evidence-artifact`,
`metric-receipt`, `aggregate-report`, `distributable-bundle`,
`pilot-adapter-receipt`, and `pilot-adapted-view`. Adapted pilot views are never
native canonical records even when their shape resembles one.

First-party evidence identities use the registry's closed `evidence_identity_kinds` list: `artifact-descriptor`, `capture-policy`, `cleanup-receipt`, `evidence-manifest`, `git-evidence-bundle`, `missing-evidence`, `reconstruction-receipt`, `redaction-receipt`, `regrade-receipt`, and `retention-receipt`. Native Git object IDs and exact payload SHA-256 digests remain distinct from these kind-qualified record identities.

`EvidenceArtifactManifest` remains a frozen historical observability contract. `ArtifactDescriptor` coexists through an explicit versioned adapter because availability, upload, compression, storage-neutral reference, retention receipt, deduplication, category, and limit-accounting meaning cannot be silently added to historical records. Missing new meaning is typed or rejected rather than defaulted.

A comparison-run identity is derived only from `task_lifecycle_id` and `replicate_id`. A treatment-outcome identity is derived from `run_id`, `study_kind`, `treatment_kind`, `treatment_id`, and `technical_seed`. Technical seeds are excluded from the shared run identity but included in the outcome identity; agent execution events are excluded from both. The Python helpers `make_comparison_run_identity` and `make_treatment_outcome_identity` implement these schema-declared component lists for deterministic offline validation.

Pilot study packages use the same `ffb:<kind>:sha256:<digest>` identity boundary,
with kind `pilot-study-package`. YAML is parsed strictly and normalized to sorted,
compact canonical JSON before the top-level `id` is excluded for hashing. Package
references are repository-relative and immutable. The one coordinating schema
does not replace the authoritative analysis, experiment, lifecycle, result,
observability, readiness, approval, or safety-policy contracts, and its governance
fields explicitly grant no authority.

## Lifecycle and execution terminology

`task-lifecycle.schema.json` owns the immutable ordered software-change scenario, and `lifecycle-stage.schema.json` owns initial, sealed future-change, disclosure, and recovery stages. `agent-execution-trajectory.schema.json` records normalized model, tool, observation, decision, artifact, and timing events only as provenance for a treatment outcome. Execution events never define task-lifecycle, comparison-run, replicate, treatment, or treatment-outcome identity.

The 1.x `trajectory.schema.json` and `trajectory-stage.schema.json` contracts used *trajectory* for the task-change lifecycle. They remain frozen compatibility contracts rather than being silently reinterpreted. A governed migration validates the legacy record, maps `trajectory_id` to `task_lifecycle_id`, maps legacy stages to lifecycle stages, and records old-to-new immutable identity mappings in migration provenance. A legacy trajectory identity must never be accepted as an agent-execution-trajectory identity.

`task.schema.json` 2.x rejects the legacy `trajectory_id` field because `additionalProperties` is false and requires `task_lifecycle_id`. The field mapping is a governed translation, not a direct alias: validation of the 1.x task and referenced 1.x trajectory is required before a new lifecycle and task identity can be issued. Existing immutable 1.x illustrative fixtures remain compatibility examples and are not silently rewritten as 2.x records.

`registry.json` 2.x records the current `experiment` and `task` 2.x contracts, the explicit lifecycle and agent-execution-trajectory 1.x contracts, and each legacy disposition. The old lifecycle-oriented trajectory schemas are frozen, while use of their identities as execution-provenance identities is rejected.

## Controlled experiment terminology

`experiment.schema.json` defines three single-treatment controlled phases.
`workflow_comparison` varies the complete `outer_workflow`, `model_comparison`
varies `model`, and `harness_comparison` varies `inner_harness`. Each phase
requires the other two treatment factors plus task lifecycle, repository
snapshot, environment, tools, permissions, and budgets as controls. Verifier and
evidence-policy versions remain fixed by the referenced benchmark contracts.

The outer-workflow object owns `context_strategy` because context management,
planning, review, repair, recovery, coordination, retries, and artifact handoffs
are parts of the complete workflow treatment. An inner harness is only the
minimal model-facing loop and cannot silently redefine those process choices.

`run_id` is derived from `task_lifecycle_id` and `replicate_id` only.
`technical_seed` is a required repeatability input but is not an identity
component, and retries remain workflow events in execution provenance. Each
`treatment_outcome_id` extends the shared run with study kind, treatment kind,
and treatment identity. An agent execution trajectory references that outcome
without defining any of these identities.

`interaction_generalization` is the only study kind that may vary multiple
workflow, model, or harness factors. It requires `treatment_kind: multiple`, at
least two declared `varied_factors`, fixed controls for every non-varied factor,
and an explicit `interpretation_limit`. Such records are interaction or
generalization evidence and cannot be interpreted as isolated treatment effects.

`analysis-plan.schema.json` fixes eligible lifecycles, replicates, stages,
treatments, metrics, rubrics, review protocol, exclusions, and missingness before
outcomes. `matched-run.schema.json` retains each planned arm and its experiment;
the canonical adapter rejects any cross-arm non-treatment control drift.
`review-protocol.schema.json` is referenced identically by the plan and result,
which also binds every required stage to its artifact and effective maintainer
assessment coverage.

Separate `workflow-neutral-submission.schema.json` (`workflow-neutral-submission-v1`)
binds a repository snapshot, stage prompt and final archive digests, sealed
stage-2 disclosure, and evaluator verifier/scoring identities. A standalone
portable submission does not require a comparison or assert matchedness. The
optional comparison declaration records artifact-adaptability or end-to-end workflow study type,
per-arm model/harness/environment/tools/permissions/budgets/context/human
steering and exact unequal controls. The semantic validator rejects an unequal
non-treatment control list or matched flag inconsistent with the arms. Workflow
context or harness may differ only as explicitly declared treatment dimensions;
artifact extender controls remain fixed. This additive schema does not change
frozen experiment 2.0.0 bytes, historical manifests, run identities or
execution status.

## Boundaries

The authoritative semantic guides are
[`docs/observability.md`](../docs/observability.md),
[`docs/evidence-distribution.md`](../docs/evidence-distribution.md), and
[`docs/observability-compatibility.md`](../docs/observability-compatibility.md).
They define raw-versus-derived ownership, validation-only usage, Smoke/Core/Full
profiles, distribution controls, and the one-way pilot adapter boundary.

- Canonical schemas define analysis plans, matched runs, review protocols, task lifecycles, lifecycle stages, agent execution trajectories, verifiers, scoring, results, provenance, experiments, and tier meaning.
- Python is only the authoring and offline-validation implementation language.
- Harbor, Pier, SWE-bench-derived runtimes, Locus, providers, and execution systems are external.
- `experiment.schema.json` is future-only and accepts only real `benchmark_task` records. Illustrative mocks are structurally ineligible.
- No schema authorizes execution.

`registry.json` is the canonical schema inventory. Runner-specific exports must preserve canonical identity and mark added fields as adapter-only.

## Observability profiles and ownership

`schemas/observability-profiles/smoke.json`, `core.json`, and `full.json` are
validation-only scopes. Smoke is the minimal quick check, Core is the required
identity, event, receipt, report, and distribution contract, and Full is the
complete offline surface. They do not select a runner, invoke a workload, or
authorize live capabilities. The authoritative operational explanations are
the [observability](../docs/observability.md),
[distribution](../docs/evidence-distribution.md), and
[compatibility](../docs/observability-compatibility.md) documents.

The profile definitions are [Smoke](observability-profiles/smoke.json),
[Core](observability-profiles/core.json), and [Full](observability-profiles/full.json).
Canonical identity kinds use the `ffb:<kind>:sha256:<digest>` form. The
`pilot-adapter-receipt.schema.json` contract defines the one-way adapter
boundary and keeps adapted identities distinct from native evidence.

Canonical identity kinds include `study`, `matched-replicate`,
`treatment-outcome`, `lifecycle-stage`, `attempt`, `execution-trajectory`,
`raw-event`, `metric-receipt`, `evidence-artifact-manifest`, and
`aggregate-report`. Raw events and artifact bytes are source evidence;
receipts and reports are derived evidence and must retain exact source
references. The frozen pilot adapter is a one-way trusted-local boundary and
its adapted outputs are distinct, visibly qualified, and never native evidence.

Contract ownership is deliberately separated from governance and planning. The schemas own portable artifact meaning, `.autospec/constitution.yaml` owns durable principles, `docs/safety.md` owns the exact active evaluation authorization and fail-closed rules, and `ROADMAP.md` owns non-authorizing future study sequencing. Neither a schema, registry entry, roadmap item, adapter, nor issue status grants execution authority.


`practical-oauth-chain.schema.json` defines closed adapter-only offline manifest,
readiness, approval and admission records at version 1.0.0. Their version is
separate from bounded request-v2 and practical policy-v2. All records deny live
authority and preserve the legacy signed-credit schemas unchanged.
