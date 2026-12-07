"""Runner-neutral, offline first-party evidence contracts and validators.

Submodules in this package define immutable records, deterministic validation,
and trusted-local packaging primitives. The package boundary must not perform
Git subprocesses, filesystem capture, credential lookup, network access,
storage operations, runner execution, model or agent invocation, or container
startup at import time. Capture and reconstruction are library-internal
capabilities and are not public CLI commands.
"""

__all__: tuple[str, ...] = ()
