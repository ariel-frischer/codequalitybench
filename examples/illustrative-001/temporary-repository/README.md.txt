# Layered Config preview

This invented package demonstrates a small configuration lookup API. The real
FactoryFlowBench repository stores this as text so it cannot be imported or
executed.

Public API sketch:

    from layered_config import Resolver, MissingSetting

    resolver = Resolver({"region": "us-east"})
    resolver.resolve("region")
