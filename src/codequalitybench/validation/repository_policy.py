from __future__ import annotations

import configparser
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from codequalitybench import aws_accounts
from codequalitybench.validation.diagnostics import Diagnostic

# These are repository-local preparation artifacts.  The list is deliberately
# explicit so adding a provider integration or an executable community file
# cannot be mistaken for inert release preparation.
ALLOWED_STATIC_FILES = frozenset(
    {
        "CONTRIBUTING.md",
        "SECURITY.md",
        "SUPPORT.md",
        ".github/pull_request_template.md",
        ".github/ISSUE_TEMPLATE/bug-report.yml",
        ".github/ISSUE_TEMPLATE/documentation-issue.yml",
        ".github/ISSUE_TEMPLATE/task-proposal.yml",
        ".github/ISSUE_TEMPLATE/run-evidence-submission.yml",
        ".github/ISSUE_TEMPLATE/feature-proposal.yml",
    }
)
VALIDATION_WORKFLOW = ".github/workflows/validate.yml"

_FORBIDDEN_CAPABILITY_RE = re.compile(
    r"(?:benchmark|evaluation|evaluate|run-agent|coding[ _-]+agent|"
    r"model(?:[ _-]+(?:api|invocation))?|provider(?:[ _-]+api)?|"
    r"credential|secret|oauth|access[ _-]?token|api[ _-]?key|"
    r"untrusted|submit|publish|deploy|release|production|privileged|"
    r"container|services?|docker|prin[ _-]?013|(?:curl|wget)\b|git[ \t]+push)",
    re.IGNORECASE,
)
_IMMUTABLE_ACTION_RE = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})$")
_SAFE_ACTIONS = frozenset(
    {
        "actions/checkout",
        "actions/setup-python",
        "astral-sh/setup-uv",
    }
)
_NETWORK_DENIED_PREFIX = r"unshare --user --map-root-user --net -- "
_SAFE_RUN_RE = re.compile(
    rf"^(?:{_NETWORK_DENIED_PREFIX})?(?:"
    r"uv sync --frozen(?: --offline)?(?: --no-group pilot)?(?: --no-default-groups)?"
    r"(?: --all-groups| --group [A-Za-z0-9_.-]+)*|"
    r"uv run (?:(?:--frozen )?(?:--offline )?(?:--no-group pilot )?"
    r"(?:--no-default-groups )?(?:--group [A-Za-z0-9_.-]+ )?)*(?:"
    r"pytest(?: [A-Za-z0-9_./-]+)*|"
    r"ruff (?:check|format --check)(?: [A-Za-z0-9_./-]+)*|"
    r"mypy [A-Za-z0-9_./-]+(?: [A-Za-z0-9_./-]+)*|"
    r"codequalitybench validate(?: [A-Za-z0-9_./-]+)*)|"
    r"uv build|chlog check|make (?:check|test|lint|validate|build)"
    r")$"
)
_ALLOWED_WORKFLOW_KEYS = frozenset({"name", "on", "permissions", "jobs"})
_ALLOWED_JOB_KEYS = frozenset(
    {"name", "runs-on", "permissions", "steps", "timeout-minutes", "needs", "env"}
)
_ALLOWED_STEP_KEYS = frozenset({"name", "run", "uses", "with"})
_SENSITIVE_NAME_RE = re.compile(
    r"(?:private[-_]?key|issuer[-_]?(?:config|trust|pin)|approval[-_]?(?:request|receipt)|"
    r"credential|access[-_]?token|auth[-_]?cookie)(?:\.|$)",
    re.IGNORECASE,
)
_SENSITIVE_CONTENT_RE = re.compile(
    r"-----BEGIN (?:OPENSSH |EC |RSA )?PRIVATE KEY-----|"
    r"authorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]+",
    re.IGNORECASE,
)
_ACTIVATION_FIXTURE_SECRET_RE = re.compile(
    r"-----BEGIN (?:OPENSSH |EC |RSA )?PRIVATE KEY-----|"
    r"authorization\s*:\s*bearer|"
    r"AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)|"
    r"(?:access|refresh)[_-]?token|auth[_-]?cookie",
    re.IGNORECASE,
)
_REAL_ACTIVATION_ACCOUNT_IDS = (
    frozenset({aws_accounts.TARGET_ACCOUNT_ID, aws_accounts.MANAGEMENT_ACCOUNT_ID})
    if aws_accounts.CONFIGURED
    else frozenset()
)
EXISTING_PRIVATE_TASKS = frozenset(
    {"simple-001-diagnostic-bag", "simple-002-canonical-header-map"}
)
PROMOTED_PRIVATE_TASKS = frozenset(
    {
        "medium-001-deterministic-dag-scheduler",
        "medium-002-idempotent-event-projection",
    }
)
# The constitution currently accepts exactly the two named simple fixtures.
# Medium promotion records remain immutable historical/prospective material and
# must not be selected as accepted tasks until a separately reviewed amendment.
EXPECTED_PRIVATE_TASKS = EXISTING_PRIVATE_TASKS

# These are reviewed duplicate locations only. Each entry names the exact
# draft path, validated predecessor task, immutable archive digest, and byte
# size. Draft manifests cannot extend this set or authorize another source.
_REVIEWED_DRAFT_SOURCE_COPIES: dict[str, tuple[str, str, int]] = {
    "benchmarks/repository-task-drafts/boltons-queue-lifecycle-v2/visible/upstream.tar.gz": (
        "repo-simple-001-boltons-queue-compaction",
        "sha256:f76efdefb1cd681b2e995d4f435196c279306d9bd4bf78d2f09c39eb9828882b",
        265_434,
    ),
    "benchmarks/repository-task-drafts/boltons-queue-lifecycle-v3/visible/upstream.tar.gz": (
        "repo-simple-001-boltons-queue-compaction",
        "sha256:f76efdefb1cd681b2e995d4f435196c279306d9bd4bf78d2f09c39eb9828882b",
        265_434,
    ),
    "benchmarks/repository-task-drafts/boltons-queue-lifecycle-v4/visible/upstream.tar.gz": (
        "repo-simple-001-boltons-queue-compaction",
        "sha256:f76efdefb1cd681b2e995d4f435196c279306d9bd4bf78d2f09c39eb9828882b",
        265_434,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v2/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v3/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v4/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v5/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v6/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v7/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/tinydb-transaction-lifecycle-v8/visible/upstream.tar.gz": (
        "repo-hard-001-tinydb-transactions",
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
}
_REVIEWED_DRAFT_ARCHIVES: dict[str, tuple[str, int]] = {
    "benchmarks/repository-task-drafts/rich-conditional-formatting-lifecycle-v2/visible/upstream.tar.gz": (
        "sha256:b5e80bc998a2adac4311620a9a65fb66b6ea2610d37a238adbc649dcb741d489",
        15_065_250,
    ),
    "benchmarks/repository-task-drafts/click-command-aliases-lifecycle-v2/visible/upstream.tar.gz": (
        "sha256:04b8b1ab6ee5312036be45b73e8a206560f1c8c65348aa2812c233707fdf2d93",
        399_975,
    ),
    "benchmarks/repository-task-drafts/tinydb-report-pages-lifecycle-v2/visible/upstream.tar.gz": (
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/websockets-header-overlay-lifecycle-v1/visible/upstream.tar.gz": (
        "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a",
        529_580,
    ),
    "benchmarks/repository-task-drafts/h11-strict-trailer-lifecycle-v2/visible/upstream.tar.gz": (
        "sha256:a6348be54f62a3d19912d8bd393606cf854d36ea79519056137ca4320fca9239",
        107_826,
    ),
    "benchmarks/repository-task-drafts/rich-conditional-formatting-lifecycle-v1/visible/upstream.tar.gz": (
        "sha256:b5e80bc998a2adac4311620a9a65fb66b6ea2610d37a238adbc649dcb741d489",
        15_065_250,
    ),
    "benchmarks/repository-task-drafts/click-command-aliases-lifecycle-v1/visible/upstream.tar.gz": (
        "sha256:04b8b1ab6ee5312036be45b73e8a206560f1c8c65348aa2812c233707fdf2d93",
        399_975,
    ),
    "benchmarks/repository-task-drafts/tinydb-report-pages-lifecycle-v1/visible/upstream.tar.gz": (
        "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
        151_380,
    ),
    "benchmarks/repository-task-drafts/marshmallow-aliases-lifecycle-v2/visible/upstream.tar.gz": (
        "sha256:21707b5295bdc029610690095ba6fbc8aebb2b8fc2a3c2abba849c5356f61780",
        97_458,
    ),
    "benchmarks/repository-task-drafts/marshmallow-aliases-lifecycle-v2/visible/simplejson.tar.gz": (
        "sha256:214a17300966da42c4a0a902c210370a5cf361dd29c517669e741fbc75e0c61b",
        21_748,
    ),
    "benchmarks/repository-task-drafts/marshmallow-aliases-lifecycle-v1/visible/upstream.tar.gz": (
        "sha256:21707b5295bdc029610690095ba6fbc8aebb2b8fc2a3c2abba849c5356f61780",
        97_458,
    ),
    "benchmarks/repository-task-drafts/marshmallow-aliases-lifecycle-v1/visible/simplejson.tar.gz": (
        "sha256:214a17300966da42c4a0a902c210370a5cf361dd29c517669e741fbc75e0c61b",
        21_748,
    ),
    # Boltons v5 is the pinned upstream commit minus the agent-config paths under
    # `.omp/`, removed so the task carries no agent instruction file. Registration
    # preserves exact bytes only.
    "benchmarks/repository-task-drafts/boltons-queue-lifecycle-v5/visible/upstream.tar.gz": (
        "sha256:5dc6929a0956cb06f0502961750c0690596f2db5a3ba2f1736e1d896980b9ab2",
        262_808,
    ),
    # Babel retains three byte-identical source copies for one experimental,
    # ungraded, non-corpus draft. Registration preserves exact bytes only and
    # grants no execution, grading, or accepted-corpus authority.
    "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1/initial/upstream.tar.gz": (
        "sha256:be9e9543c50fdfb52017a4b3ea9f086f73d93e79cbcbaf1f254d6efa833020d2",
        341_699,
    ),
    "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1/upstream.tar.gz": (
        "sha256:be9e9543c50fdfb52017a4b3ea9f086f73d93e79cbcbaf1f254d6efa833020d2",
        341_699,
    ),
    "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1/visible/upstream.tar.gz": (
        "sha256:be9e9543c50fdfb52017a4b3ea9f086f73d93e79cbcbaf1f254d6efa833020d2",
        341_699,
    ),
    "benchmarks/repository-task-drafts/websockets-byte-budget-lifecycle-v2/visible/upstream.tar.gz": (
        "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a",
        529_580,
    ),
    "benchmarks/repository-task-drafts/websockets-byte-budget-lifecycle-v3/visible/upstream.tar.gz": (
        "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a",
        529_580,
    ),
    "benchmarks/repository-task-drafts/websockets-byte-budget-lifecycle-v4/visible/upstream.tar.gz": (
        "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a",
        529_580,
    ),
    "benchmarks/repository-task-drafts/websockets-byte-budget-lifecycle-v5/visible/upstream.tar.gz": (
        "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a",
        529_580,
    ),
    "benchmarks/repository-task-drafts/build-json-file-lifecycle-v1/initial/upstream.tar.gz": (
        "sha256:84068518ef7b1998bbe5864aa52245966815c400c5848385852ad6af3ead2255",
        120_697,
    ),
    "benchmarks/repository-task-drafts/h11-strict-trailer-lifecycle-v1/upstream.tar.gz": (
        "sha256:a6348be54f62a3d19912d8bd393606cf854d36ea79519056137ca4320fca9239",
        107_826,
    ),
    "benchmarks/repository-task-drafts/networkx-key-reservation-lifecycle-v1/upstream.tar.gz": (
        "sha256:43842656a3a6097cbf5d749fecfcd8c01038f5f9e922ed53fafbc0f0cdb0f793",
        2_739_345,
    ),
    "benchmarks/repository-task-drafts/networkx-key-reservation-lifecycle-v2/upstream.tar.gz": (
        "sha256:622ecc980ee94967cd645bece55df63875071577b0fb57a4e3ff4b8702a26c9a",
        2_658_845,
    ),
    "benchmarks/repository-task-drafts/networkx-key-reservation-lifecycle-v2-source-admitted/upstream.tar.gz": (
        "sha256:622ecc980ee94967cd645bece55df63875071577b0fb57a4e3ff4b8702a26c9a",
        2_658_845,
    ),
    "benchmarks/repository-task-drafts/towncrier-collision-lifecycle-v1/upstream.tar.gz": (
        "sha256:b5465987b0872f2f850e2e82caef3a448e4ce222fefd021b414d6f488a9d7b0a",
        83_935,
    ),
}
_REQUIRED_REVIEWED_DRAFT_ARCHIVES = frozenset(
    {
        "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1/initial/upstream.tar.gz",
        "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1/upstream.tar.gz",
        "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1/visible/upstream.tar.gz",
    }
)


def validate_accepted_task_registry(
    accepted_task_slugs: set[str] | frozenset[str],
    promotion_diagnostics: Mapping[str, list[Diagnostic]],
) -> list[Diagnostic]:
    """Require exactly the constitutionally accepted two-fixture registry."""

    diagnostics: list[Diagnostic] = []
    accepted = set(accepted_task_slugs)
    if accepted != EXPECTED_PRIVATE_TASKS:
        missing = sorted(EXPECTED_PRIVATE_TASKS - accepted)
        extra = sorted(accepted - EXPECTED_PRIVATE_TASKS)
        diagnostics.append(
            _diagnostic(
                "FFB-ACCEPTED-TASK-REGISTRY",
                "benchmarks/tasks",
                f"accepted registry must contain exactly the two constitutional "
                f"private tasks; "
                f"missing={missing}, extra={extra}",
            )
        )
    for candidate in sorted(PROMOTED_PRIVATE_TASKS):
        candidate_diagnostics = promotion_diagnostics.get(candidate)
        if candidate in accepted:
            diagnostics.append(
                _diagnostic(
                    "FFB-ACCEPTED-TASK-REGISTRY",
                    candidate,
                    "medium promotion is prospective and constitutionally ineligible; "
                    "a reviewed amendment is required",
                )
            )
        elif candidate_diagnostics:
            diagnostics.append(
                _diagnostic(
                    "FFB-ACCEPTED-TASK-REGISTRY",
                    candidate,
                    f"{candidate} remains preserved non-current material: "
                    + "; ".join(item.message for item in candidate_diagnostics),
                )
            )
    unknown_promotions = sorted(set(promotion_diagnostics) - PROMOTED_PRIVATE_TASKS)
    if unknown_promotions:
        diagnostics.append(
            _diagnostic(
                "FFB-ACCEPTED-TASK-REGISTRY",
                "benchmarks/tasks",
                f"unapproved candidate promotions are forbidden: {unknown_promotions}",
            )
        )
    return diagnostics


def _validate_promoted_task_registry(root: Path) -> list[Diagnostic]:
    """Activate four-task enforcement only when promotion material is present."""

    task_root = root / "benchmarks" / "tasks"
    discovered = (
        {
            path.name
            for path in task_root.iterdir()
            if path.is_dir() and not path.name.startswith(".")
        }
        if task_root.is_dir()
        else set()
    )
    accepted = discovered & EXISTING_PRIVATE_TASKS
    if not discovered & PROMOTED_PRIVATE_TASKS:
        return []

    diagnostics: list[Diagnostic] = []
    # Promotion packages are preserved evidence, not current accepted-task
    # selectors. Their presence must not broaden the constitutional registry.
    return [*diagnostics, *validate_accepted_task_registry(accepted, {})]


_FORBIDDEN_PAYLOAD_SUFFIXES = (
    ".bundle",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".zip",
    ".gz",
    ".zst",
    ".bin",
    ".exe",
    ".dll",
    ".so",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".mp3",
    ".mp4",
    ".mov",
    ".pdf",
)
_GENERATED_EVIDENCE_NAME_RE = re.compile(
    r"(?:^|[-_.])(?:trajectory|verifier[-_]?output|workspace[-_]?archive|"
    r"canonical[-_]?diff|format[-_]?patch|git[-_]?bundle)(?:[-_.]|$)",
    re.IGNORECASE,
)
_MAX_TRACKED_METADATA_BYTES = 1_000_000
_MAX_INVENTED_FIXTURE_BYTES = 4_096


def _git_config_path(root: Path) -> Path | None:
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git / "config"
    if not dot_git.is_file():
        return None
    line = dot_git.read_text().strip()
    if not line.startswith("gitdir: "):
        return None
    git_dir = (root / line.removeprefix("gitdir: ")).resolve()
    common_dir_file = git_dir / "commondir"
    if common_dir_file.is_file():
        git_dir = (git_dir / common_dir_file.read_text().strip()).resolve()
    return git_dir / "config"


def _diagnostic(code: str, path: str, message: str) -> Diagnostic:
    return Diagnostic(code, path, message)


def _relative_path(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _remote_host(url: str) -> str | None:
    value = url.strip()
    if not value:
        return None
    if "@" in value and ":" in value.split("@", 1)[1]:
        return value.split("@", 1)[1].split(":", 1)[0].lower()
    parsed = urlparse(value)
    if parsed.hostname:
        return parsed.hostname.lower()
    return None


def _validate_remote_state(root: Path) -> list[Diagnostic]:
    config_path = _git_config_path(root)
    if config_path is None or not config_path.is_file():
        return [
            _diagnostic(
                "FFB-POLICY-REMOTE",
                ".git/config",
                "Git configuration could not be inspected",
            )
        ]

    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read(config_path)
    except configparser.Error as exc:
        return [_diagnostic("FFB-POLICY-REMOTE", ".git/config", str(exc))]

    remotes = [
        section
        for section in parser.sections()
        if section.startswith('remote "') and section.endswith('"')
    ]
    diagnostics: list[Diagnostic] = []
    if len(remotes) != 1 or remotes != ['remote "origin"']:
        diagnostics.append(
            _diagnostic(
                "FFB-POLICY-REMOTE",
                ".git/config",
                "exactly one configured remote named origin is required",
            )
        )

    remote_urls: dict[str, list[str]] = {section: [] for section in remotes}
    current_section: str | None = None
    for raw_line in config_path.read_text().splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current_section = stripped[1:-1]
            continue
        if current_section not in remote_urls or not stripped or stripped[0] in "#;":
            continue
        option = re.match(r"(?i)^(?:url|pushurl)\s*(?:=|\s)\s*(.+?)\s*$", stripped)
        if option:
            remote_urls[current_section].append(option.group(1))

    for section in remotes:
        urls = remote_urls[section]
        if not urls or any(_remote_host(url) != "gitlab.com" for url in urls):
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-REMOTE",
                    ".git/config",
                    f"{section} must use only a GitLab host for fetch and push URLs",
                )
            )
    return diagnostics


def _load_yaml_mapping(text: str) -> tuple[Mapping[str, Any] | None, str | None]:
    """Parse a workflow without making YAML a runtime package dependency."""

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return None, "workflow parser is unavailable"
    try:
        value = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return None, f"workflow YAML is invalid: {exc}"
    if not isinstance(value, Mapping):
        return None, "workflow must be a mapping"
    normalized: dict[str, Any] = {}
    for key, item in value.items():
        # YAML 1.1 parsers decode the GitHub `on` key as boolean True.
        normalized["on" if key is True else str(key)] = item
    return normalized, None


def _workflow_capability_diagnostic(path: str, message: str) -> Diagnostic:
    return _diagnostic("FFB-POLICY-CAPABILITY", path, message)


def _validate_permissions(
    permissions: object, relative: str, scope: str
) -> list[Diagnostic]:
    if not isinstance(permissions, Mapping):
        return [
            _workflow_capability_diagnostic(
                relative, f"{scope} permissions must be an explicit mapping"
            )
        ]
    diagnostics: list[Diagnostic] = []
    for key, value in permissions.items():
        if key != "contents" or value not in {"read", "none"}:
            diagnostics.append(
                _workflow_capability_diagnostic(
                    relative,
                    f"{scope} permissions must grant contents: read or none only",
                )
            )
    return diagnostics


def _validate_workflow(path: Path, text: str) -> list[Diagnostic]:
    del path
    relative = VALIDATION_WORKFLOW
    diagnostics: list[Diagnostic] = []

    capability_text = text.replace("--no-group pilot", "")
    match = _FORBIDDEN_CAPABILITY_RE.search(capability_text)
    if match:
        return [
            _workflow_capability_diagnostic(
                relative,
                f"workflow contains prohibited capability: {match.group(0)}",
            )
        ]

    workflow, parse_error = _load_yaml_mapping(text)
    if workflow is None:
        return [
            _workflow_capability_diagnostic(
                relative, parse_error or "workflow could not be parsed"
            )
        ]

    unknown_workflow_keys = sorted(set(workflow) - _ALLOWED_WORKFLOW_KEYS)
    if unknown_workflow_keys:
        diagnostics.append(
            _workflow_capability_diagnostic(
                relative,
                "unknown workflow keys are not permitted: "
                + ", ".join(unknown_workflow_keys),
            )
        )

    permissions = workflow.get("permissions")
    if permissions is None:
        diagnostics.append(
            _workflow_capability_diagnostic(
                relative,
                "workflow permissions must be an explicit least-privilege mapping",
            )
        )
    else:
        diagnostics.extend(_validate_permissions(permissions, relative, "workflow"))

    jobs = workflow.get("jobs")
    if not isinstance(jobs, Mapping) or not jobs:
        diagnostics.append(
            _workflow_capability_diagnostic(
                relative, "workflow must declare at least one validation job"
            )
        )
        return diagnostics

    for job_name, raw_job in jobs.items():
        if not isinstance(raw_job, Mapping):
            diagnostics.append(
                _workflow_capability_diagnostic(
                    relative, f"job {job_name!r} must be a mapping"
                )
            )
            continue
        unknown_job_keys = sorted(set(raw_job) - _ALLOWED_JOB_KEYS)
        if unknown_job_keys:
            diagnostics.append(
                _workflow_capability_diagnostic(
                    relative,
                    f"job {job_name!r} has unknown keys: "
                    + ", ".join(unknown_job_keys),
                )
            )
        runs_on = raw_job.get("runs-on")
        if not isinstance(runs_on, str) or not runs_on.strip():
            diagnostics.append(
                _workflow_capability_diagnostic(
                    relative, f"job {job_name!r} must declare an explicit runner"
                )
            )
        elif "self-hosted" in runs_on.lower():
            diagnostics.append(
                _workflow_capability_diagnostic(
                    relative, "self-hosted runners are not permitted"
                )
            )
        job_permissions = raw_job.get("permissions")
        if job_permissions is not None:
            diagnostics.extend(
                _validate_permissions(job_permissions, relative, f"job {job_name!r}")
            )
        steps = raw_job.get("steps")
        if not isinstance(steps, list) or not steps:
            diagnostics.append(
                _workflow_capability_diagnostic(
                    relative, f"job {job_name!r} must declare validation steps"
                )
            )
            continue
        for step_index, raw_step in enumerate(steps, start=1):
            if not isinstance(raw_step, Mapping):
                diagnostics.append(
                    _workflow_capability_diagnostic(
                        relative, f"step {step_index} in {job_name!r} must be a mapping"
                    )
                )
                continue
            unknown_step_keys = sorted(set(raw_step) - _ALLOWED_STEP_KEYS)
            if unknown_step_keys:
                diagnostics.append(
                    _workflow_capability_diagnostic(
                        relative,
                        f"step {step_index} has unknown keys: "
                        + ", ".join(unknown_step_keys),
                    )
                )
            if ("run" in raw_step) == ("uses" in raw_step):
                diagnostics.append(
                    _workflow_capability_diagnostic(
                        relative,
                        f"step {step_index} must declare exactly one of run or uses",
                    )
                )
            if "run" in raw_step:
                command = raw_step["run"]
                if not isinstance(command, str) or not _SAFE_RUN_RE.fullmatch(
                    command.strip()
                ):
                    diagnostics.append(
                        _workflow_capability_diagnostic(
                            relative,
                            f"step {step_index} has an unapproved validation command",
                        )
                    )
            if "uses" in raw_step:
                action = raw_step["uses"]
                if not isinstance(action, str):
                    diagnostics.append(
                        _workflow_capability_diagnostic(
                            relative, f"step {step_index} action identity is ambiguous"
                        )
                    )
                else:
                    action_match = _IMMUTABLE_ACTION_RE.fullmatch(action)
                    if (
                        action_match is None
                        or action_match.group(1) not in _SAFE_ACTIONS
                    ):
                        diagnostics.append(
                            _workflow_capability_diagnostic(
                                relative,
                                f"step {step_index} must use an approved action pinned by SHA",
                            )
                        )
            if "with" in raw_step and not isinstance(raw_step["with"], Mapping):
                diagnostics.append(
                    _workflow_capability_diagnostic(
                        relative, f"step {step_index} action inputs must be a mapping"
                    )
                )
    return diagnostics


def _validate_metadata_files(root: Path) -> list[Diagnostic]:
    github_root = root / ".github"
    if github_root.is_symlink():
        return [
            _diagnostic(
                "FFB-POLICY-FILE",
                ".github",
                "the metadata directory must not be a symlink",
            )
        ]
    if not github_root.exists():
        return []
    diagnostics: list[Diagnostic] = []
    for path in sorted(github_root.rglob("*")):
        if path.is_symlink():
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-FILE",
                    _relative_path(root, path),
                    "repository metadata paths must not be symlinks",
                )
            )
            continue
        if not path.is_file():
            continue
        relative = _relative_path(root, path)
        if relative not in ALLOWED_STATIC_FILES | {VALIDATION_WORKFLOW}:
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-FILE",
                    relative,
                    "repository metadata path is not in the reviewed allowlist",
                )
            )
            continue
        if path.stat().st_mode & 0o111:
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-CAPABILITY",
                    relative,
                    "repository metadata must not be executable",
                )
            )
        if relative == VALIDATION_WORKFLOW:
            try:
                text = path.read_text()
            except OSError as exc:
                diagnostics.append(_diagnostic("FFB-POLICY-FILE", relative, str(exc)))
            else:
                diagnostics.extend(_validate_workflow(path, text))
    for relative in sorted(ALLOWED_STATIC_FILES):
        path = root / relative
        if path.exists() and not path.is_file():
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-FILE",
                    relative,
                    "reviewed metadata must be a regular file",
                )
            )
    return diagnostics


def _validate_root_static_files(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    for name in ("CONTRIBUTING.md", "SECURITY.md", "SUPPORT.md"):
        path = root / name
        if path.exists() and not path.is_file():
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-FILE", name, "community metadata must be a regular file"
                )
            )
    for path in root.iterdir():
        if not path.is_file() or path.name.startswith("."):
            continue
        if path.name in {"CONTRIBUTING.md", "SECURITY.md", "SUPPORT.md"}:
            if path.is_symlink() or path.stat().st_mode & 0o111:
                diagnostics.append(
                    _diagnostic(
                        "FFB-POLICY-CAPABILITY",
                        path.name,
                        "community metadata must be inert and non-executable",
                    )
                )
            continue
        if path.name in {"CONTRIBUTING.txt", "SECURITY.txt", "SUPPORT.txt"}:
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-FILE",
                    path.name,
                    "community metadata must use an explicitly reviewed path",
                )
            )
    return diagnostics


def _validate_sensitive_material(root: Path) -> list[Diagnostic]:
    """Reject operator material without exposing matched secret text."""

    diagnostics: list[Diagnostic] = []
    ignored_root_directories = {
        ".beads",
        ".git",
        ".local",
        ".worktrees",
        ".venv",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".uv-cache",
        "archive",
        "tests",
    }
    paths: list[Path] = []
    for directory, directories, filenames in root.walk():
        directories.sort()
        if directory == root:
            directories[:] = [
                name for name in directories if name not in ignored_root_directories
            ]
        paths.extend(directory / name for name in sorted(filenames))

    for path in paths:
        if not path.is_file() or path.is_symlink():
            continue
        relative = _relative_path(root, path)
        if _SENSITIVE_NAME_RE.search(path.name):
            diagnostics.append(
                _diagnostic(
                    "FFB-POLICY-SENSITIVE",
                    relative,
                    "operator approval or credential material must remain outside Git",
                )
            )
            continue
        try:
            if path.stat().st_size <= 1_000_000:
                text = path.read_text(errors="ignore")
                if _SENSITIVE_CONTENT_RE.search(text):
                    diagnostics.append(
                        _diagnostic(
                            "FFB-POLICY-SENSITIVE",
                            relative,
                            "production-capable secret material is forbidden",
                        )
                    )
        except OSError as exc:
            diagnostics.append(_diagnostic("FFB-POLICY-SENSITIVE", relative, str(exc)))
    return diagnostics


def _validate_activation_fixture_safety(root: Path) -> list[Diagnostic]:
    """Scan the otherwise excluded activation fixtures for secrets and real accounts."""

    fixture_root = root / "tests/fixtures/harbor_ec2_activation"
    if not fixture_root.is_dir():
        return []
    diagnostics: list[Diagnostic] = []
    for path in sorted(fixture_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = _relative_path(root, path)
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            diagnostics.append(
                _diagnostic("FFB-ACTIVATION-FIXTURE-SAFETY", relative, str(exc))
            )
            continue
        if _ACTIVATION_FIXTURE_SECRET_RE.search(text) or any(
            account in text for account in _REAL_ACTIVATION_ACCOUNT_IDS
        ):
            diagnostics.append(
                _diagnostic(
                    "FFB-ACTIVATION-FIXTURE-SAFETY",
                    relative,
                    "activation fixtures must remain synthetic and secret-free",
                )
            )
    return diagnostics


def _is_bounded_invented_fixture(relative: str, size: int) -> bool:
    return (
        relative.startswith(
            (
                "tests/fixtures/evidence/valid/",
                "tests/fixtures/evidence/invalid/",
            )
        )
        and size <= _MAX_INVENTED_FIXTURE_BYTES
    )


def _validate_evidence_payloads(root: Path) -> list[Diagnostic]:
    """Reject payload bytes that belong behind ArtifactDescriptor metadata."""

    diagnostics: list[Diagnostic] = []
    from codequalitybench.repository_tasks import (
        MAX_ARCHIVE_BYTES,
        REPOSITORY_TASK_IDS,
        _real_path,
        digest,
        load_task,
    )

    allowed_repository_assets: set[str] = set()
    validated_archives: dict[str, str] = {}
    repository_tasks = root / "benchmarks/repository-tasks"
    babel_draft_package = root / (
        "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1"
    )
    require_babel_archives = babel_draft_package.is_dir()
    if repository_tasks.exists():
        actual_ids = {path.name for path in repository_tasks.iterdir() if path.is_dir()}
        if actual_ids != REPOSITORY_TASK_IDS:
            diagnostics.append(
                _diagnostic(
                    "FFB-REPOSITORY-TASK",
                    "benchmarks/repository-tasks",
                    "repository task inventory must contain exactly the registered experimental tasks",
                )
            )
        for task_id in sorted(REPOSITORY_TASK_IDS):
            try:
                task, _ = load_task(root, task_id)
            except (OSError, ValueError, TypeError, KeyError) as error:
                diagnostics.append(
                    _diagnostic(
                        "FFB-REPOSITORY-TASK",
                        f"benchmarks/repository-tasks/{task_id}",
                        str(error),
                    )
                )
            else:
                validated_archives[task_id] = task["file_digests"]["upstream.tar.gz"]
                allowed_repository_assets.update(
                    f"benchmarks/repository-tasks/{task_id}/{name}"
                    for name in task["file_digests"]
                )
    for relative, (expected_digest, expected_size) in _REVIEWED_DRAFT_ARCHIVES.items():
        path = root / relative
        if not path.exists() and not path.is_symlink():
            if require_babel_archives and relative in _REQUIRED_REVIEWED_DRAFT_ARCHIVES:
                diagnostics.append(
                    _diagnostic(
                        "FFB-REPOSITORY-DRAFT-SOURCE",
                        relative,
                        "registered Babel draft archive is missing",
                    )
                )
            continue
        try:
            _real_path(path)
            if not path.is_file():
                raise ValueError("draft archive must be a bounded regular archive")
            size = path.stat().st_size
            if size > MAX_ARCHIVE_BYTES or size != expected_size:
                raise ValueError("draft archive must match exact registered size")
            if digest(path.read_bytes()) != expected_digest:
                raise ValueError("draft archive must match exact registered digest")
        except (OSError, ValueError) as error:
            diagnostics.append(
                _diagnostic("FFB-REPOSITORY-DRAFT-SOURCE", relative, str(error))
            )
        else:
            allowed_repository_assets.add(relative)
    for relative, (
        predecessor,
        expected_digest,
        expected_size,
    ) in _REVIEWED_DRAFT_SOURCE_COPIES.items():
        path = root / relative
        if not path.exists() and not path.is_symlink():
            continue
        try:
            _real_path(path)
            if not path.is_file():
                raise ValueError("draft source copy must be a bounded regular archive")
            size = path.stat().st_size
            if size > MAX_ARCHIVE_BYTES:
                raise ValueError("draft source copy must be a bounded regular archive")
            if size != expected_size:
                raise ValueError(
                    "draft source copy must match exact registered archive size"
                )
            if validated_archives.get(predecessor) != expected_digest:
                raise ValueError(
                    "draft source copy predecessor must be a validated exact match"
                )
            if digest(path.read_bytes()) != expected_digest:
                raise ValueError(
                    "draft source copy must match exact registered archive"
                )
        except (OSError, ValueError) as error:
            diagnostics.append(
                _diagnostic("FFB-REPOSITORY-DRAFT-SOURCE", relative, str(error))
            )
        else:
            allowed_repository_assets.add(relative)
    ignored_root_directories = {
        ".beads",
        ".git",
        ".local",
        ".worktrees",
        ".venv",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".uv-cache",
        "dist",
        "build",
    }
    paths: list[Path] = []
    for directory, directories, filenames in root.walk():
        directories.sort()
        ignored_directories = (
            ignored_root_directories
            if directory == root
            else ignored_root_directories - {".git", ".local"}
        )
        directories[:] = [
            name
            for name in directories
            if name not in ignored_directories and name != "node_modules"
        ]
        if directory == root / "pilot" and "runs" in directories:
            directories.remove("runs")
        if directory.parent == repository_tasks and ".scratch" in directories:
            directories.remove(".scratch")
        for name in tuple(sorted(directories)):
            path = directory / name
            relative = _relative_path(root, path)
            if name == ".git":
                diagnostics.append(
                    _diagnostic(
                        "FFB-POLICY-EVIDENCE-PAYLOAD",
                        relative,
                        "raw nested Git metadata must never be retained",
                    )
                )
                directories.remove(name)
        paths.extend(directory / name for name in sorted(filenames))

    for path in paths:
        if not path.is_file() or path.is_symlink():
            continue
        relative = _relative_path(root, path)
        try:
            size = path.stat().st_size
        except OSError as exc:
            diagnostics.append(
                _diagnostic("FFB-POLICY-EVIDENCE-PAYLOAD", relative, str(exc))
            )
            continue
        if _is_bounded_invented_fixture(relative, size):
            continue
        if relative in allowed_repository_assets:
            continue
        if relative.startswith(
            ("docs/assets/", "tests/fixtures/", "examples/observability/", "schemas/")
        ):
            continue

        lower_name = path.name.lower()
        path_parts = {part.lower() for part in path.parts}
        reason: str | None = None
        if size > _MAX_TRACKED_METADATA_BYTES:
            reason = "oversized payload must remain externally content-addressed"
        elif (
            "coverage" in path_parts
            or "htmlcov" in path_parts
            or lower_name == ".coverage"
        ):
            reason = "coverage payload must remain outside repository history"
        elif lower_name.endswith(_FORBIDDEN_PAYLOAD_SUFFIXES):
            reason = "binary, media, bundle, or archive payload requires an external descriptor"
        elif relative.startswith(("artifacts/", "evidence/", "pilot/runs/")) and (
            _GENERATED_EVIDENCE_NAME_RE.search(lower_name)
        ):
            reason = "generated trajectory, verifier, Git, patch, diff, or archive evidence is external"
        if reason is not None:
            diagnostics.append(
                _diagnostic("FFB-POLICY-EVIDENCE-PAYLOAD", relative, reason)
            )
    return diagnostics


def validate_repository_policy(root: Path) -> list[Diagnostic]:
    """Validate hosting boundaries and inert release-preparation metadata.

    This function is intentionally read-only.  It never invokes workflow
    commands, Git, a package manager, a provider, a network client, or a
    benchmark runtime.
    """

    return [
        *_validate_promoted_task_registry(root),
        *_validate_metadata_files(root),
        *_validate_root_static_files(root),
        *_validate_sensitive_material(root),
        *_validate_activation_fixture_safety(root),
        *_validate_evidence_payloads(root),
        *_validate_remote_state(root),
    ]
