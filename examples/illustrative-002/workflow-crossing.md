# Workflow crossing for Example 2

The task, model, inner harness, starting repository, tools, permissions, budget,
seed, event, and verifier stay fixed. The event is not changed to favor a
workflow.

| Outer workflow | Required treatment artifact | Recovery behavior | What it helps measure |
| --- | --- | --- | --- |
| **Direct single-agent** | final patch and linear trajectory | Receives the recovery-stage instruction after Stage 1 | Minimal coordination baseline |
| **Artifact-staged factory** | invariant note, implementation artifact, verification receipt, named handoffs | Fresh stage contexts communicate only through declared artifacts | Whether explicit artifact boundaries improve auditability and continuity |
| **Recovery-aware controller** | pre-event checkpoint, bounded recovery policy, retry receipt | Controller follows the same one-event and one-retry contract | Whether explicit recovery control avoids broad or repeated repair |

Context strategy remains independent. For example, the artifact-staged factory
naturally uses artifact handoff, but a direct arm could also use a fresh context
between stages. Both labels must remain visible in results.

The first useful study would compare these three arms with two seeds and blinded
review of recovery scope. This is a static experiment sketch, not a runnable
configuration or authorization to evaluate it.
