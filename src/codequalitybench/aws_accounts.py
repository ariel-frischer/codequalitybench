"""The operator's AWS account numbers, read from a file kept outside Git.

The file is JSON with ``target_account_id`` and ``management_account_id``, each
a 12-digit string. It is named by ``FACTORYFLOWBENCH_AWS_ACCOUNTS_FILE`` or
defaults to ``~/.config/factoryflowbench/aws-accounts.json``. Without it both
constants are placeholders no AWS account can equal, so every account check in
the EC2 paths refuses.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

ENVIRONMENT_VARIABLE = "FACTORYFLOWBENCH_AWS_ACCOUNTS_FILE"
DEFAULT_PATH = Path.home() / ".config" / "factoryflowbench" / "aws-accounts.json"
UNCONFIGURED_TARGET = "target-account-not-configured"
UNCONFIGURED_MANAGEMENT = "management-account-not-configured"
_ACCOUNT_RE = re.compile(r"[0-9]{12}")


def load(path: Path) -> tuple[str, str]:
    """Return the target and management account numbers stored at ``path``."""
    if not path.is_file():
        return UNCONFIGURED_TARGET, UNCONFIGURED_MANAGEMENT
    value = json.loads(path.read_text(encoding="utf-8"))
    fields = value if isinstance(value, dict) else {}
    target = fields.get("target_account_id")
    management = fields.get("management_account_id")
    for account in (target, management):
        if not isinstance(account, str) or not _ACCOUNT_RE.fullmatch(account):
            raise ValueError(f"{path}: each account number must be 12 digits")
    if target == management:
        raise ValueError(f"{path}: the target and management accounts must differ")
    return str(target), str(management)


TARGET_ACCOUNT_ID, MANAGEMENT_ACCOUNT_ID = load(
    Path(os.environ.get(ENVIRONMENT_VARIABLE) or DEFAULT_PATH)
)
CONFIGURED = TARGET_ACCOUNT_ID != UNCONFIGURED_TARGET
