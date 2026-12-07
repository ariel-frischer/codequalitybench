# Harbor-shaped adapter boundary

This adapter translates future eligible canonical FactoryFlowBench metadata into a Harbor-shaped static package description. It does not import Harbor, Pier, a container runtime, or any execution system.

The adapter preserves canonical task identity, repository snapshot, stage identity and visibility, verifier meaning, and result dimensions. Target format, adapter version, and package layout are adapter-only fields and never alter canonical identity.

Illustrative mocks are rejected and cannot be exported.
