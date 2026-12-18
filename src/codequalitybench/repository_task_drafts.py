"""Offline validation for the experimental PJEL repository-task drafts.

Draft packages are adapter-owned inputs, not accepted-corpus records. This module
validates their immutable source and visible initial-stage contract without importing
or executing upstream, evaluator, reference, negative, or sealed code.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import stat
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from types import MappingProxyType
from typing import Any, TypeGuard, cast

from codequalitybench.repository_tasks import (
    MAX_ARCHIVE_BYTES,
    MAX_FILES,
    digest,
    inspect_archive,
)

BUILD_TASK_ID = "factoryflowbench-pjel-build-json-file-initial-v1"
BUILD_DRAFT_ID = "build-json-file-lifecycle-v1"
BUILD_ARCHIVE_BYTES = 120697
BUILD_MANIFEST_DIGEST = (
    "sha256:5aee053ad3c8520f94fcc5df7475be8366db71656a34697a54bbed0a8942f8f3"
)
BUILD_TEST_TOOLCHAIN_PACKAGE = "pyproject-hooks"
BUILD_TEST_TOOLCHAIN_VERSION = "1.2.0"
BUILD_TEST_TOOLCHAIN_BINDING_ID = (
    "sha256:a921c336b7a19c2d58c1b29488ea15c2400a6907f3d16ace249636d5acf42028"
)
_BUILD_TEST_TOOLCHAIN_STAGE_SCOPE = "branch-local-contained-authoring-evidence-harness"
TINYDB_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v2"
TINYDB_DRAFT_ID = "tinydb-transaction-lifecycle-v2"
TINYDB_MANIFEST_DIGEST = (
    "sha256:ea0d0d8381aad27769b301d8d2d1f5c92e9d2bb95623dfa8c6c19f45a12a4c7b"
)
TINYDB_ARCHIVE_DIGEST = (
    "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262"
)
TINYDB_LICENSE_DIGEST = (
    "sha256:b0e2a2d39271e3d96b717d7be8235ac413d74797bf7f742f0801cfaad6c8c912"
)
TINYDB_SOURCE_INVENTORY_DIGEST = (
    "sha256:8bea3080bf18bf8cc0d6db354e89871cef0c0650a9848135364d8b9053418fbe"
)
TINYDB_TASK_IDENTITY = (
    "ffb:task:sha256:9523deaf33d407a5e49920c263716d921acd1b42dd610fad4658b5336637151a"
)
TINYDB_LIFECYCLE_ID = "ffb:task-lifecycle:sha256:38f7d6ff3728d310fda24bc220eac47c7251c7fafa84e4ed69f17fda63c16377"
TINYDB_PROVENANCE_ID = "ffb:corpus-provenance:sha256:ce094c9cd7f0164ae35116d56076b015f4ea615b22cc11fbdd11bb91aef3ee7f"
TINYDB_SNAPSHOT_ID = "ffb:repository-snapshot:sha256:178672326aafc81628a973b3e279f6e59420defca02e774698aad57f58f47b68"
TINYDB_INITIAL_STAGE_ID = "ffb:lifecycle-stage:sha256:fb387b6bfcb4f26d7f3c024a570e890abe2cf452eec59638923823c68aca6724"
TINYDB_FUTURE_STAGE_ID = "ffb:lifecycle-stage:sha256:2e99fac3e8c1201241f3424adfcc11a6e6cd5a2cfe9c4565daed726c1102e898"
TINYDB_VISIBLE_VERIFIER_ID = "ffb:verifier:sha256:5d5848df8c239e82f0e5b2b1748750d13ce06fc2b00b55943abf6ed1f45835ca"
TINYDB_SEALED_VERIFIER_ID = "ffb:verifier:sha256:a6098f7e872c376e0a940f30ad9a6f4aee66d2635331a263238c65bc3ecae52d"
_H11_ELIGIBILITY_EVIDENCE_PATH = "metadata/eligibility-selection.json"
_H11_ELIGIBILITY_EVIDENCE_DIGEST = (
    "sha256:5ebe6c6404f93e6505d1c81cb25502114cfddfbcec9c921e41e128e2da26184c"
)
_H11_RETAINED_REPORT = "2026-09-11_core-benchmark-expansion/research-hard-001.md"
_H11_RETAINED_REPORT_DIGEST = (
    "077aadf8a984b802e7ca09de09c6966655e0f7fd059f8421571e433165a8103c"
)


NETWORKX_SOURCE_ADMITTED_TASK_ID = (
    "networkx-key-reservation-lifecycle-v2-source-admitted"
)
BABEL_TASK_ID = "repo-hard-002-babel-reconciliation-lifecycle-v1"
BABEL_DRAFT_ID = "babel-reconciliation-lifecycle-v1"
BABEL_ARCHIVE_PREFIX = "babel-bf8af98ee146f8a2e7598acd5f4b54b13bdc7e42"
BABEL_ADAPTER_STAGE_ID = "ffb:lifecycle-stage:sha256:eb14714479e0b064be9c9cb036a7e92ccbb5338c6c29bcb4a06677be65020bae"
BABEL_CANONICAL_STAGE_ID = "ffb:lifecycle-stage:sha256:d32932b3aea0b5aa813f6c20d6716c147cb5d4f16db4ba6a6fc1b7ec78a96efd"
_BABEL_IDENTITY: Mapping[str, str] = MappingProxyType(
    {
        "draft_metadata_digest": (
            "sha256:7723a02f4f8846f7db9c0ff0c1d6224b0c11f49b16c32688c4fa43b80a46f923"
        ),
        "source_archive_digest": (
            "sha256:be9e9543c50fdfb52017a4b3ea9f086f73d93e79cbcbaf1f254d6efa833020d2"
        ),
        "source_inventory_digest": (
            "sha256:ba6ab923bedc5a76af604dd78cfbdd574ec9483bd5160221e8ed9e2d26b70c6b"
        ),
        "task_prompt_digest": (
            "sha256:b63b34218b21de31a10b066c21bf56d569c7bde917fc76b9baf16c48ffade776"
        ),
        "license_digest": (
            "sha256:86bad5758c7859ba06251f8f12eee885eca31369923dfb2b87a7c13c3634d870"
        ),
    }
)
_BABEL_CATALOG_DECLARATION: Mapping[str, Any] = MappingProxyType(
    {
        "task_id": BABEL_TASK_ID,
        "id": BABEL_TASK_ID,
        "draft_id": BABEL_DRAFT_ID,
        "name": "Babel base-aware peer catalog reconciliation",
        "difficulty": "hard",
        "benchmark_kind": "repository-draft",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "difficulty_basis": "design-uncalibrated",
        "core_ready": False,
        "accepted_corpus": False,
        "corpus_accepted": False,
        "evaluation_eligible": False,
        "benchmark_run": False,
        "hard_evidence": False,
        "future_stage_authored": True,
        "status": "experimental-draft",
        "lifecycle_complete": False,
        "future_stage_status": "authored-but-sealed",
        "package_dir": BABEL_DRAFT_ID,
        "manifest_path": "manifest.json",
        "metadata_path": "metadata/task.json",
        "prompt_path": "initial/TASK.md",
        "archive_path": "initial/upstream.tar.gz",
        "license_path": "initial/LICENSE.upstream",
        "archive_prefix": BABEL_ARCHIVE_PREFIX,
        "upstream_repository": "python-babel/babel",
        "upstream_commit": "bf8af98ee146f8a2e7598acd5f4b54b13bdc7e42",
        "upstream_license": "BSD-3-Clause",
        "upstream_license_path": "LICENSE",
        "stars": 1464,
        "stars_observed_at": "2026-09-11",
        "archive_digest": _BABEL_IDENTITY["source_archive_digest"],
        "archive_bytes": 341699,
        "license_digest": _BABEL_IDENTITY["license_digest"],
        "source_file_count": 202,
        "source_bytes": 1_232_230,
        "source_inventory_digest": _BABEL_IDENTITY["source_inventory_digest"],
        "relevant_source": [
            "babel/messages/catalog.py",
            "sha256:10680941e6177d5a4ca4b785d0c7ceb3de53c21b7cdcb8017f2806c170691c46",
        ],
        "manifest_digest": (
            "sha256:7baa136e338543c140c638e9ed62e0d32d050c28f66d23f98f5c62577d0348c6"
        ),
        "metadata_digest": _BABEL_IDENTITY["draft_metadata_digest"],
        "canonical_stage_id": BABEL_CANONICAL_STAGE_ID,
        "adapter_stage_id": BABEL_ADAPTER_STAGE_ID,
        "binding_path": "runtime/initial-binding.json",
        "binding_digest": (
            "sha256:f5d4a0a1aafe628ef792e12bfb7e3f965eca0563836f93ab8c09f80df936bef0"
        ),
        "initial_agent_visible_inputs": [
            "initial/TASK.md",
            "initial/LICENSE.upstream",
            "initial/upstream.tar.gz",
        ],
        "regression_tests": [
            "/app/tests/messages/test_catalog.py",
            "/app/tests/messages/test_pofile.py",
            "/app/tests/messages/test_pofile_read.py",
            "/app/tests/messages/test_pofile_write.py",
        ],
        "source_kind": "raw-upstream",
    }
)


_NETWORKX_PARENT_TASK_ID = "networkx-key-reservation-lifecycle-v2"
_NETWORKX_ARCHIVE_PREFIX = "networkx-7530809bfa1ea7ed6fdf918a4d1431488953cb1f"
_NETWORKX_IDENTITY: Mapping[str, str] = MappingProxyType(
    {
        "draft_metadata_digest": (
            "sha256:8887c2167f71ca624dc4a0f57972530b5bb2fa0ebaa3cd07e7ddad2d789b7ef6"
        ),
        "source_archive_digest": (
            "sha256:622ecc980ee94967cd645bece55df63875071577b0fb57a4e3ff4b8702a26c9a"
        ),
        "source_inventory_digest": (
            "sha256:b2ae0293ff9aafda49f1e6acee1eeaf6ac00b435adde75fc479ff49a93537775"
        ),
        "task_prompt_digest": (
            "sha256:854adcf4e4d2521104a77854927dd0f186ccf5f6809d74047feafc2d4761597e"
        ),
        "license_digest": (
            "sha256:3cf7c3a179d817b23b8b8568211769fefdf93797d207d984b8b2fa24d0220b33"
        ),
    }
)
_NETWORKX_ARTIFACT_DIGESTS: Mapping[str, str] = MappingProxyType(
    {
        "AUTHORING.md": "sha256:5eda2b59ab5f212d15219bc92f80f953a24354cba0b103aaa88a474cd7c69e3c",
        "LICENSE.upstream": _NETWORKX_IDENTITY["license_digest"],
        "README.md": "sha256:8e631af90baca560939bd5810e610b202d05e4567ea9c829a50a6ad7c064504b",
        "initial/TASK.md": _NETWORKX_IDENTITY["task_prompt_digest"],
        "initial/reference/alternative.patch": "sha256:cc41eb59d1138baa70232df7828c1bbea0a626f9f45a043a8e260d3251d15737",
        "initial/reference/solution.patch": "sha256:35cbd8562b438c488e18d49d5490f65d91bd2195f5e110eba27c7c97174fcca2",
        "initial/verifier/test_task.py": "sha256:1268245a7424d0c7a44ea136fbdc640fbf8a97e910f463f10dd8d522bf08b633",
        "metadata/contract-map.md": "sha256:7415556d32e91d2a2c80bab039fe2d19f0878f0e736cb8dab0fd7f709b641ec1",
        "metadata/lifecycle.json": "sha256:3f5a1f36dd5dbbc0ad169ae605e06f31c352eda44021e0f5866f4557570b930a",
        "metadata/provenance.json": "sha256:207d730bf5557ebedc3e5322cd3b82e0af759fb9a343947702de8f69af76cceb",
        "metadata/rubric.md": "sha256:99b263c36f6bef798753ba9d57168bb1677fa58af7aad08bbc1d81db8c23c906",
        "metadata/source-disposition.json": "sha256:d4b3d7680fe315d14905cd1bcf6438a204fde75496e62009171bff8ea011026e",
        "negative/identity-no-op.patch": "sha256:f9861870b5ddfdfd4fdfe9e3dd48ab0065ac18fd2fd72cc08d5f5db702eb259e",
        "negative/no-error-preflight.patch": "sha256:f2029677da0478a5cdedce6ea0b34ff2578087ebfdee6d41ae40bd46e9f9867b",
        "negative/numeric-normalization.patch": "sha256:817d82095b7ac7ee1e053c4526ab2c95d9ac03c9e84f1c4e4edd289ca77fc4e3",
        "negative/opportunistic-allocation.patch": "sha256:11bd1016bdc8ab97d570071034a763653d9029e41331336ae4d4fea07d57f862",
        "upstream.tar.gz": _NETWORKX_IDENTITY["source_archive_digest"],
    }
)
_NETWORKX_CONTENT_IDENTITIES: Mapping[str, Mapping[str, str]] = MappingProxyType(
    {
        "alternative": MappingProxyType(
            {
                "id": "ffb:reference-alternative:sha256:cc41eb59d1138baa70232df7828c1bbea0a626f9f45a043a8e260d3251d15737",
                "path": "initial/reference/alternative.patch",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS[
                    "initial/reference/alternative.patch"
                ],
            }
        ),
        "authoring": MappingProxyType(
            {
                "id": "ffb:authoring:sha256:5eda2b59ab5f212d15219bc92f80f953a24354cba0b103aaa88a474cd7c69e3c",
                "path": "AUTHORING.md",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["AUTHORING.md"],
            }
        ),
        "contract_map": MappingProxyType(
            {
                "id": "ffb:contract-map:sha256:7415556d32e91d2a2c80bab039fe2d19f0878f0e736cb8dab0fd7f709b641ec1",
                "path": "metadata/contract-map.md",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["metadata/contract-map.md"],
            }
        ),
        "gold": MappingProxyType(
            {
                "id": "ffb:reference-gold:sha256:35cbd8562b438c488e18d49d5490f65d91bd2195f5e110eba27c7c97174fcca2",
                "path": "initial/reference/solution.patch",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS[
                    "initial/reference/solution.patch"
                ],
            }
        ),
        "identity_mutant": MappingProxyType(
            {
                "id": "ffb:negative-identity-no-op:sha256:f9861870b5ddfdfd4fdfe9e3dd48ab0065ac18fd2fd72cc08d5f5db702eb259e",
                "path": "negative/identity-no-op.patch",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["negative/identity-no-op.patch"],
            }
        ),
        "lifecycle": MappingProxyType(
            {
                "id": "ffb:lifecycle:sha256:3f5a1f36dd5dbbc0ad169ae605e06f31c352eda44021e0f5866f4557570b930a",
                "path": "metadata/lifecycle.json",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["metadata/lifecycle.json"],
            }
        ),
        "provenance": MappingProxyType(
            {
                "id": "ffb:provenance:sha256:207d730bf5557ebedc3e5322cd3b82e0af759fb9a343947702de8f69af76cceb",
                "path": "metadata/provenance.json",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["metadata/provenance.json"],
            }
        ),
        "readme": MappingProxyType(
            {
                "id": "ffb:readme:sha256:8e631af90baca560939bd5810e610b202d05e4567ea9c829a50a6ad7c064504b",
                "path": "README.md",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["README.md"],
            }
        ),
        "rubric": MappingProxyType(
            {
                "id": "ffb:rubric:sha256:99b263c36f6bef798753ba9d57168bb1677fa58af7aad08bbc1d81db8c23c906",
                "path": "metadata/rubric.md",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["metadata/rubric.md"],
            }
        ),
        "source_disposition": MappingProxyType(
            {
                "id": "ffb:source-disposition:sha256:d4b3d7680fe315d14905cd1bcf6438a204fde75496e62009171bff8ea011026e",
                "path": "metadata/source-disposition.json",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS[
                    "metadata/source-disposition.json"
                ],
            }
        ),
        "task": MappingProxyType(
            {
                "id": "ffb:task:sha256:854adcf4e4d2521104a77854927dd0f186ccf5f6809d74047feafc2d4761597e",
                "path": "initial/TASK.md",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["initial/TASK.md"],
            }
        ),
        "verifier": MappingProxyType(
            {
                "id": "ffb:verifier:sha256:1268245a7424d0c7a44ea136fbdc640fbf8a97e910f463f10dd8d522bf08b633",
                "path": "initial/verifier/test_task.py",
                "sha256": _NETWORKX_ARTIFACT_DIGESTS["initial/verifier/test_task.py"],
            }
        ),
    }
)
_NETWORKX_SOURCE = MappingProxyType(
    {
        "archive": "upstream.tar.gz",
        "archive_bytes": 2_658_845,
        "archive_directory_count": 86,
        "archive_logical_member_count": 1_051,
        "archive_nonregular_member_count": 0,
        "archive_physical_header_count": 1_052,
        "archive_prefix": _NETWORKX_ARCHIVE_PREFIX,
        "archive_regular_file_count": 965,
        "archive_sha256": _NETWORKX_IDENTITY["source_archive_digest"],
        "archive_url": "https://codeload.github.com/networkx/networkx/tar.gz/7530809bfa1ea7ed6fdf918a4d1431488953cb1f",
        "commit": "7530809bfa1ea7ed6fdf918a4d1431488953cb1f",
        "commit_url": "https://github.com/networkx/networkx/commit/7530809bfa1ea7ed6fdf918a4d1431488953cb1f",
        "expanded_archive_bytes": 10_813_440,
        "expanded_regular_bytes": 10_021_017,
        "license": "BSD-3-Clause",
        "license_bytes": 1_763,
        "license_path": "LICENSE.upstream",
        "license_sha256": _NETWORKX_IDENTITY["license_digest"],
        "license_source_path": "LICENSE.txt",
        "metadata_url": "https://api.github.com/repos/networkx/networkx",
        "nonregular_members": (),
        "regular_file_count": 965,
        "release": "networkx-3.6.1",
        "repository": "networkx/networkx",
        "selected_members": {
            "networkx/relabel.py": {
                "bytes": 10_300,
                "sha256": "sha256:d07a6d0103814e82a12d9cf1b1c77a150a7354234c9589a21e31ee97af5cb7ca",
            },
            "networkx/tests/test_relabel.py": {
                "bytes": 14_554,
                "sha256": "sha256:daab9add9e399bd997901418983f36875efea4ae9f60724ba67b67e882e3f5c8",
            },
        },
        "source_kind": "raw-upstream",
        "stars": 17_255,
        "stars_observed_at": "2026-09-12",
        # Recorded in frozen draft metadata under the package's former name.
        "strict_inspector": "factoryflowbench.repository_tasks.inspect_archive",
    }
)
_NETWORKX_LINEAGE = MappingProxyType(
    {
        "parent_draft_id": _NETWORKX_PARENT_TASK_ID,
        "parent_source": {
            "archive_sha256": _NETWORKX_IDENTITY["source_archive_digest"],
            "commit": "7530809bfa1ea7ed6fdf918a4d1431488953cb1f",
            "repository": "networkx/networkx",
        },
        "source_bytes_changed": False,
        "source_admission_change": "Admit the unchanged v2 archive directly as raw upstream.",
        "unchanged_files": (
            "LICENSE.upstream",
            "initial/TASK.md",
            "initial/reference/alternative.patch",
            "initial/reference/solution.patch",
            "initial/verifier/test_task.py",
            "negative/identity-no-op.patch",
            "negative/no-error-preflight.patch",
            "negative/numeric-normalization.patch",
            "negative/opportunistic-allocation.patch",
            "upstream.tar.gz",
        ),
    }
)


def _freeze(value: object) -> object:
    if isinstance(value, Mapping):
        return tuple(sorted((str(key), _freeze(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


_NETWORKX_CATALOG_DECLARATION: Mapping[str, Any] = MappingProxyType(
    {
        "task_id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
        "id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
        "draft_id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
        "name": "NetworkX key-reservation lifecycle",
        "difficulty": "upper-medium",
        "benchmark_kind": "repository-draft",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "difficulty_basis": "design-uncalibrated",
        "core_ready": False,
        "accepted_corpus": False,
        "corpus_accepted": False,
        "evaluation_eligible": False,
        "benchmark_run": False,
        "hard_evidence": False,
        "future_stage_authored": False,
        "status": "experimental-draft",
        "lifecycle_complete": False,
        "future_stage_status": "incomplete-not-invented",
        "package_dir": NETWORKX_SOURCE_ADMITTED_TASK_ID,
        "manifest_path": "metadata/draft.json",
        "metadata_path": "metadata/draft.json",
        "provenance_path": "metadata/provenance.json",
        "lifecycle_path": "metadata/lifecycle.json",
        "source_disposition_path": "metadata/source-disposition.json",
        "prompt_path": "initial/TASK.md",
        "archive_path": "upstream.tar.gz",
        "license_path": "LICENSE.upstream",
        "archive_prefix": _NETWORKX_ARCHIVE_PREFIX,
        "upstream_repository": "networkx/networkx",
        "upstream_commit": "7530809bfa1ea7ed6fdf918a4d1431488953cb1f",
        "upstream_license": "BSD-3-Clause",
        "upstream_license_path": "LICENSE.txt",
        "stars": 17_255,
        "stars_observed_at": "2026-09-12",
        "archive_digest": _NETWORKX_IDENTITY["source_archive_digest"],
        "archive_bytes": 2_658_845,
        "license_digest": _NETWORKX_IDENTITY["license_digest"],
        "source_file_count": 965,
        "source_bytes": 10_021_017,
        "source_inventory_digest": _NETWORKX_IDENTITY["source_inventory_digest"],
        "relevant_source": [
            "networkx/relabel.py",
            "sha256:d07a6d0103814e82a12d9cf1b1c77a150a7354234c9589a21e31ee97af5cb7ca",
        ],
        "manifest_digest": _NETWORKX_IDENTITY["draft_metadata_digest"],
        "artifact_digests": _NETWORKX_ARTIFACT_DIGESTS,
        "content_identities": _NETWORKX_CONTENT_IDENTITIES,
        "source_kind": "raw-upstream",
        "source_admission": "source-admitted",
        "source_guard": "passed-regular-files-only",
        "parent_draft_id": _NETWORKX_PARENT_TASK_ID,
        "source": _NETWORKX_SOURCE,
        "lineage": _NETWORKX_LINEAGE,
        "future_stage": {
            "status": "incomplete-not-invented",
            "sealed": False,
            "visible_input": None,
            "evaluator": None,
            "references": (),
        },
    }
)

DRAFT_TASKS: tuple[dict[str, Any], ...] = (
    {
        "task_id": BUILD_TASK_ID,
        "id": BUILD_TASK_ID,
        "draft_id": BUILD_DRAFT_ID,
        "name": "pypa-build-file-backed-json-configuration",
        "difficulty": "simple",
        "benchmark_kind": "repository-draft",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "difficulty_basis": "design-uncalibrated",
        "core_ready": False,
        "corpus_accepted": False,
        "status": "experimental-draft",
        "lifecycle_complete": False,
        "package_dir": "build-json-file-lifecycle-v1",
        "manifest_path": "manifest.json",
        "metadata_path": "initial/task.json",
        "prompt_path": "initial/TASK.md",
        "archive_path": "initial/upstream.tar.gz",
        "license_path": "initial/LICENSE.upstream",
        "archive_prefix": "build-bf92040d3cc6113666b73a7093d3992b16d4bbd7",
        "upstream_repository": "pypa/build",
        "upstream_commit": "bf92040d3cc6113666b73a7093d3992b16d4bbd7",
        "upstream_license": "MIT",
        "upstream_license_path": "LICENSE",
        "stars": 855,
        "stars_observed_at": "2026-09-11",
        "archive_digest": "sha256:84068518ef7b1998bbe5864aa52245966815c400c5848385852ad6af3ead2255",
        "archive_bytes": BUILD_ARCHIVE_BYTES,
        "license_digest": "sha256:aaf9a29ca5907971ccf07de025375db34539a8d5eeebce20b46099805722106f",
        "source_file_count": 102,
        "source_bytes": 448916,
        "source_inventory_digest": "sha256:0150f708784feece6c6b5906ae3c0258383a1b2b08ef0a842ba42f61710e010a",
        "relevant_source": [
            "src/build/__main__.py",
            "sha256:be689e8ffd3349c10b184f23d67c0c668af212b25cc222f465bb3eaa5c972d7a",
        ],
        "manifest_digest": BUILD_MANIFEST_DIGEST,
    },
    {
        "task_id": "towncrier-collision-lifecycle-v1",
        "id": "towncrier-collision-lifecycle-v1",
        "draft_id": "towncrier-collision-lifecycle-v1",
        "name": "Towncrier complete collision diagnostics lifecycle",
        "difficulty": "simple",
        "benchmark_kind": "repository-draft",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "difficulty_basis": "design-uncalibrated",
        "core_ready": False,
        "corpus_accepted": False,
        "status": "experimental-draft",
        "lifecycle_complete": False,
        "package_dir": "towncrier-collision-lifecycle-v1",
        "manifest_path": "task.json",
        "metadata_path": "task.json",
        "prompt_path": "initial/TASK.md",
        "archive_path": "upstream.tar.gz",
        "license_path": "LICENSE.upstream",
        "archive_prefix": "towncrier-b8d90be2b1dc3c982b0de95cf02db994ce595c06",
        "upstream_repository": "twisted/towncrier",
        "upstream_commit": "b8d90be2b1dc3c982b0de95cf02db994ce595c06",
        "upstream_license": "MIT",
        "upstream_license_path": "LICENSE",
        "stars": 921,
        "stars_observed_at": "2026-09-11",
        "archive_digest": "sha256:b5465987b0872f2f850e2e82caef3a448e4ce222fefd021b414d6f488a9d7b0a",
        "license_digest": "sha256:6abd88421f3494877da46e1fe4eb56e37762838f8bb61375216dd699b1c0751c",
        "source_file_count": 71,
        "source_bytes": 365876,
        "source_inventory_digest": "sha256:75f07ef458220a595713531c622085d55cdf17c575b8964299068f1aab339d74",
        "relevant_source": None,
        "manifest_digest": "sha256:7ef946eebfaa622bc75f2c79c753cb4c8e3b527eda20c132f567bfbd7dfbb79c",
    },
    {
        "task_id": "h11-strict-trailer-lifecycle-v1",
        "id": "h11-strict-trailer-lifecycle-v1",
        "draft_id": "h11-strict-trailer-lifecycle-v1",
        "name": "h11 strict trailer validation",
        "difficulty": "medium",
        "benchmark_kind": "repository-draft",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "difficulty_basis": "design-uncalibrated",
        "core_ready": False,
        "corpus_accepted": False,
        "status": "experimental-draft",
        "lifecycle_complete": False,
        "package_dir": "h11-strict-trailer-lifecycle-v1",
        "manifest_path": None,
        "metadata_path": "metadata/provenance.json",
        "lifecycle_path": "metadata/lifecycle.json",
        "eligibility_evidence_path": _H11_ELIGIBILITY_EVIDENCE_PATH,
        "eligibility_evidence_digest": _H11_ELIGIBILITY_EVIDENCE_DIGEST,
        "prompt_path": "initial/TASK.md",
        "archive_path": "upstream.tar.gz",
        "license_path": "LICENSE.upstream",
        "archive_prefix": "h11-62c5068c971579d61fa1b55373390e12f25fd856",
        "upstream_repository": "python-hyper/h11",
        "upstream_commit": "62c5068c971579d61fa1b55373390e12f25fd856",
        "upstream_license": "MIT",
        "upstream_license_path": "LICENSE.txt",
        # These values come from the dated, verified selection record in
        # research-hard-001.md, not from the incomplete source-freeze note.
        "stars": 566,
        "stars_observed_at": "2026-09-11",
        "archive_bytes": 107826,
        "archive_digest": "sha256:a6348be54f62a3d19912d8bd393606cf854d36ea79519056137ca4320fca9239",
        "license_digest": "sha256:37db5bb85926db28a427a25867f10b1232003aea1be69ccb851138adb8e6f361",
        "source_file_count": 69,
        "source_bytes": 356562,
        "source_inventory_digest": "sha256:9cce8a9848d24912a1f824a5ac7ba75515a97d72b98ba29d97032daab39bf0ab",
        "relevant_source": [
            "h11/_connection.py",
            "sha256:93d61155fea4a19a9bb6d056dfac5259a26959d6706bec50554f401c4a3d0ee2",
        ],
        "artifact_digests": {
            "LICENSE.upstream": "sha256:37db5bb85926db28a427a25867f10b1232003aea1be69ccb851138adb8e6f361",
            "README.md": "sha256:8d90cb3997da653cdff4f8aa9c1dd540bec23be2d39c8b7cf1f255606a3f8948",
            "initial/TASK.md": "sha256:83b2998c5161eaa9424210a2a1cbb5c506c95ebcba79ab37cf0873d6a9952c66",
            "initial/reference/alternative.patch": "sha256:0f43a61da800d81119d83dea79c4368a21079f2c747e8f83306c7f29617d28fc",
            "initial/reference/solution.patch": "sha256:4faef201290105ee7e9f923afc9defaa459d469e78179b169bdf8cb70cd5eb2b",
            "initial/verifier/test_task.py": "sha256:970ff93ab175a807f75d6fde8b76220ccfdd4d4fa80905771b33628a66afac9e",
            "metadata/contract-map.md": "sha256:a4adf0a30d8a2238dffbef43a86cfcea5febcd2be287339860509200bc55eced",
            "metadata/eligibility-selection.json": _H11_ELIGIBILITY_EVIDENCE_DIGEST,
            "metadata/lifecycle.json": "sha256:31d55c44cff56265fd14369f86fddb8275a395d00bceaac6c2c9e2e69e21b625",
            "metadata/provenance.json": "sha256:9f9165ef6a55e864d9366b378f2789600f2dd8424f655ac09e2b670ef06eb491",
            "metadata/rubric.md": "sha256:80b61ab34bd7d5fc1dacf6aaa29588f4179f1534c9a4a573289990cf61ee30a5",
            "negative/first-declaration-only.patch": "sha256:ecfc185927ff189808ce6217c5d515e3e444c3513b2400ef6d00c891a4b066d0",
            "negative/no-forbidden.patch": "sha256:f6b6f2e8141bd5069d7d4fbceb32d80bf1773e3049065d65ed625fc257919720",
            "negative/no-op.patch": "sha256:6a91509c4c4a54d920487260d1a5ca3a8b291dbb469e7d7683dc5638f7b8a9d9",
            "negative/version-gated.patch": "sha256:8208ac14334e4f4f9e3c027a88d038e0f02cd5fc613edacf9078f04fb514a160",
            "sealed/TASK.md": "sha256:9a591039819ec69cd7fc3a242ab11d469fb271f5dcb43823240b4effb802d836",
            "sealed/reference/alternative-from-initial.patch": "sha256:79a412d0cc48aa5a7ea76071c73fb5d8eacaca6009d88316bbb8cff75f3b487b",
            "sealed/reference/alternative.patch": "sha256:7ae1a42aa7d54cb1fca2f945d6db6c722388fbffc02fa8262b125b804ac9d86e",
            "sealed/reference/solution-from-initial.patch": "sha256:244deedbda960cecc16643e4e2e674ea70a280ac5931057360fdc4cb7bcf856f",
            "sealed/reference/solution.patch": "sha256:a83fb81e58637313a123ebb3faabb94e9a9c5cd669ede850c21417a8b8165c47",
            "sealed/verifier/test_task.py": "sha256:497a633a394c27ff9803366ec37a0e8b1f2163acdfb4d05c4bb40254faebb234",
            "upstream.tar.gz": "sha256:a6348be54f62a3d19912d8bd393606cf854d36ea79519056137ca4320fca9239",
        },
    },
    cast(dict[str, Any], _thaw(_NETWORKX_CATALOG_DECLARATION)),
    cast(dict[str, Any], _thaw(_BABEL_CATALOG_DECLARATION)),
    {
        "task_id": TINYDB_TASK_ID,
        "id": TINYDB_TASK_ID,
        "draft_id": TINYDB_DRAFT_ID,
        "name": "TinyDB transaction lifecycle v2",
        "difficulty": "hard",
        "benchmark_kind": "repository-draft",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "difficulty_basis": "design-uncalibrated",
        "core_ready": False,
        "corpus_accepted": False,
        "status": "experimental-draft",
        "lifecycle_complete": False,
        "package_dir": TINYDB_DRAFT_ID,
        "manifest_path": "draft.json",
        "metadata_path": "metadata/task.json",
        "prompt_path": "visible/TASK.md",
        "archive_path": "visible/upstream.tar.gz",
        "license_path": "visible/LICENSE.upstream",
        "archive_prefix": "tinydb-4aa53111d72c9cbaafcdc039211caf49f4face6f",
        "upstream_repository": "msiemens/tinydb",
        "upstream_commit": "4aa53111d72c9cbaafcdc039211caf49f4face6f",
        "upstream_license": "MIT",
        "upstream_license_path": "LICENSE",
        "stars": 7563,
        "stars_observed_at": "2026-09-11",
        "archive_digest": TINYDB_ARCHIVE_DIGEST,
        "archive_bytes": 151380,
        "license_digest": TINYDB_LICENSE_DIGEST,
        "source_file_count": 65,
        "source_bytes": 516342,
        "source_inventory_digest": TINYDB_SOURCE_INVENTORY_DIGEST,
        "relevant_source": [
            "tinydb/database.py",
            "sha256:497883be9162f2aaf6e385f6d96f4ea2429fd49350ac4ea78d62dfb808d5de92",
        ],
        "manifest_digest": TINYDB_MANIFEST_DIGEST,
    },
)
DRAFT_TASK_IDS = frozenset(item["task_id"] for item in DRAFT_TASKS)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_VISIBLE_BUILD = (
    "initial/TASK.md",
    "initial/task.json",
    "initial/LICENSE.upstream",
    "initial/upstream.tar.gz",
)
_VISIBLE_TOWNCRIER = (
    "initial/TASK.md",
    "LICENSE.upstream",
    "upstream.tar.gz",
)
_BUILD_SEALED = (
    "alternative/**",
    "evaluator/**",
    "future/**",
    "gold/**",
    "negative/**",
    "manifest.json",
    "requirement-check-map.json",
)
_VISIBLE_H11 = (
    "upstream.tar.gz",
    "LICENSE.upstream",
    "initial/TASK.md",
)
_VISIBLE_TINYDB = (
    "visible/TASK.md",
    "visible/LICENSE.upstream",
    "visible/upstream.tar.gz",
)
_TINYDB_SEALED = (
    "sealed/FUTURE_TASK.md",
    "evaluator/future/test_task.py",
    "evaluator/stages/future.patch",
    "metadata/verifier-sealed.json",
    "sealed/reference/solution.patch",
    "sealed/reference/alternative.patch",
    "sealed/reference/solution-from-initial.patch",
    "sealed/reference/alternative-from-initial.patch",
)
_H11_EVALUATOR_ONLY = (
    "initial/verifier/test_task.py",
    "initial/reference/solution.patch",
    "initial/reference/alternative.patch",
    "sealed/TASK.md",
    "sealed/verifier/test_task.py",
    "sealed/reference/solution.patch",
    "sealed/reference/alternative.patch",
    "sealed/reference/solution-from-initial.patch",
    "sealed/reference/alternative-from-initial.patch",
    "negative/",
)


@dataclass(frozen=True, slots=True)
class RepositoryTaskDraft:
    """Validated initial-stage draft and pristine source bytes."""

    catalog: dict[str, Any]
    metadata: dict[str, Any]
    package_root: Path
    prompt: bytes
    archive: bytes
    license: bytes
    source_files: dict[str, bytes]
    metadata_digest: str
    prompt_digest: str
    archive_digest: str
    license_digest: str

    @property
    def task_id(self) -> str:
        return str(self.catalog["task_id"])

    @property
    def draft_id(self) -> str:
        return str(self.catalog["draft_id"])

    @property
    def source_commit(self) -> str:
        return str(self.catalog["upstream_commit"])

    @property
    def source_inventory_digest(self) -> str:
        return str(self.catalog["source_inventory_digest"])

    @property
    def core_ready(self) -> bool:
        return self.catalog["core_ready"] is True

    @property
    def corpus_accepted(self) -> bool:
        return self.catalog["corpus_accepted"] is True

    @property
    def test_toolchain_binding_id(self) -> str:
        return str(self.metadata["test_toolchain"]["binding_id"])


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate repository draft metadata field")
        result[key] = value
    return result


def _relative(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError("invalid repository draft path")
    parts = value.split("/")
    if any(part in {"", ".", "..", ".git"} for part in parts):
        raise ValueError("unsafe repository draft path")
    return value


def _regular_files(root: Path, *, excluded: str) -> set[str]:
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise ValueError("repository draft package path is not exact")
    files: set[str] = set()
    count = 0
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        _relative(relative)
        if path.is_symlink():
            raise ValueError("repository draft asset symlink denied")
        if not path.is_file() or relative == excluded:
            continue
        count += 1
        if count > MAX_FILES:
            raise ValueError("repository draft artifact bound exceeded")
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("repository draft artifact bound exceeded")
        files.add(relative)
    return files


def _file_digests(
    root: Path, metadata: dict[str, Any], *, excluded: str
) -> dict[str, bytes]:
    claimed = metadata.get("file_digests")
    if not isinstance(claimed, dict) or not claimed:
        raise ValueError("repository draft artifact digests are missing")
    actual = _regular_files(root, excluded=excluded)
    if actual != set(claimed):
        raise ValueError("repository draft artifact inventory mismatch")
    assets: dict[str, bytes] = {}
    for name, expected in claimed.items():
        _relative(name)
        if not isinstance(expected, str) or _DIGEST.fullmatch(expected) is None:
            raise ValueError("repository draft artifact digest is invalid")
        path = root / name
        raw = path.read_bytes()
        if digest(raw) != expected:
            raise ValueError(f"repository draft artifact digest mismatch: {name}")
        assets[name] = raw
    return assets


def _source_inventory_digest(source_files: dict[str, bytes]) -> str:
    inventory = {
        name: {"bytes": len(content), "digest": digest(content)}
        for name, content in sorted(source_files.items())
    }
    return digest((json.dumps(inventory, indent=2, sort_keys=True) + "\n").encode())


def networkx_runtime_identity(task_id: str) -> Mapping[str, str]:
    """Return the trusted five-component identity for the admitted successor."""
    if task_id != NETWORKX_SOURCE_ADMITTED_TASK_ID:
        raise ValueError("unsupported NetworkX runtime identity")
    return _NETWORKX_IDENTITY


def babel_runtime_identity(task_id: str) -> Mapping[str, str]:
    """Return the trusted five-component identity for Babel's initial draft."""
    if task_id != BABEL_TASK_ID:
        raise ValueError("unsupported Babel runtime identity")
    return _BABEL_IDENTITY


def _validate_babel_catalog(catalog: Mapping[str, Any]) -> None:
    if _freeze(catalog) != _freeze(_BABEL_CATALOG_DECLARATION):
        raise ValueError("Babel draft catalog identity mismatch")


def _catalog(task_id: str) -> dict[str, Any]:
    try:
        catalog = deepcopy(
            next(item for item in DRAFT_TASKS if item["task_id"] == task_id)
        )
    except StopIteration:
        raise ValueError("unknown repository task draft") from None
    return catalog


def _validate_networkx_catalog(catalog: Mapping[str, Any]) -> None:
    if _freeze(catalog) != _freeze(_NETWORKX_CATALOG_DECLARATION):
        raise ValueError("NetworkX successor catalog identity mismatch")


def _networkx_package_root(repository: Path, catalog: Mapping[str, Any]) -> Path:
    base = repository.absolute()
    for ancestor in (base, *base.parents):
        try:
            info = os.lstat(ancestor)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise ValueError("NetworkX repository path is unavailable") from error
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("NetworkX repository path contains a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("NetworkX repository path is not a directory")
    root = base / "benchmarks/repository-task-drafts" / str(catalog["package_dir"])
    try:
        info = os.lstat(root)
    except (FileNotFoundError, OSError) as error:
        raise ValueError("NetworkX successor package is unavailable") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("NetworkX successor package root is not a real directory")
    if root.resolve() != root:
        raise ValueError("NetworkX successor package path is not exact")
    for ancestor in root.parents:
        try:
            info = os.lstat(ancestor)
        except FileNotFoundError:
            raise ValueError(
                "NetworkX successor package ancestor is unavailable"
            ) from None
        except OSError as error:
            raise ValueError(
                "NetworkX successor package ancestor is unavailable"
            ) from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("NetworkX successor package ancestor is unsafe")
    return root


def _read_networkx_regular(path: Path, *, label: str) -> bytes:
    fd: int | None = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(
                f"NetworkX successor asset is not a private regular file: {label}"
            )
        if info.st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("NetworkX successor asset bound exceeded")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(MAX_ARCHIVE_BYTES + 1)
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise ValueError("NetworkX successor asset bound exceeded")
        return raw
    except ValueError:
        raise
    except OSError as error:
        raise ValueError(f"NetworkX successor asset is unavailable: {label}") from error
    finally:
        if fd is not None:
            os.close(fd)


def _networkx_strict_files(root: Path) -> set[str]:
    files: set[str] = set()

    def visit(directory: Path) -> None:
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as error:
            raise ValueError(
                "NetworkX successor package cannot be enumerated"
            ) from error
        for entry in entries:
            relative = Path(entry.path).relative_to(root).as_posix()
            _relative(relative)
            try:
                info = os.lstat(entry.path)
            except OSError as error:
                raise ValueError(
                    "NetworkX successor package entry is unavailable"
                ) from error
            mode = info.st_mode
            if stat.S_ISLNK(mode):
                raise ValueError("NetworkX successor package symlink denied")
            if stat.S_ISDIR(mode):
                visit(Path(entry.path))
                continue
            if not stat.S_ISREG(mode):
                raise ValueError("NetworkX successor package special file denied")
            if info.st_nlink != 1:
                raise ValueError("NetworkX successor package hardlink denied")
            if info.st_size > MAX_ARCHIVE_BYTES:
                raise ValueError("NetworkX successor package artifact bound exceeded")
            files.add(relative)
            if len(files) > MAX_FILES:
                raise ValueError("NetworkX successor package artifact bound exceeded")

    visit(root)
    return files


def _networkx_exact_values(
    value: Mapping[str, Any], expected: Mapping[str, Any], *, boundary: str
) -> None:
    for key, expected_value in expected.items():
        actual = value.get(key)
        if type(actual) is not type(expected_value) or actual != expected_value:
            raise ValueError(f"NetworkX {boundary} identity mismatch")


def _networkx_artifact_roles(metadata: Mapping[str, Any]) -> None:
    expected_artifacts = {
        "alternative": "initial/reference/alternative.patch",
        "authoring": "AUTHORING.md",
        "contract_map": "metadata/contract-map.md",
        "gold": "initial/reference/solution.patch",
        "lifecycle": "metadata/lifecycle.json",
        "negative_controls": [
            "negative/no-error-preflight.patch",
            "negative/numeric-normalization.patch",
            "negative/opportunistic-allocation.patch",
            "negative/identity-no-op.patch",
        ],
        "provenance": "metadata/provenance.json",
        "readme": "README.md",
        "rubric": "metadata/rubric.md",
        "source_disposition": "metadata/source-disposition.json",
        "task": "initial/TASK.md",
        "verifier": "initial/verifier/test_task.py",
    }
    if metadata.get("artifacts") != expected_artifacts:
        raise ValueError("NetworkX successor artifact roles mismatch")
    artifact_digests = metadata.get("artifact_sha256")
    if not isinstance(artifact_digests, dict):
        raise TypeError("NetworkX successor artifact digest map is missing")
    if artifact_digests != dict(_NETWORKX_ARTIFACT_DIGESTS):
        raise ValueError("NetworkX successor artifact digest closure mismatch")
    identities = metadata.get("content_identities")
    if not isinstance(identities, Mapping) or _freeze(identities) != _freeze(
        _NETWORKX_CONTENT_IDENTITIES
    ):
        raise ValueError("NetworkX successor content identity closure mismatch")


def _networkx_manifest_metadata(
    metadata: Mapping[str, Any], catalog: Mapping[str, Any]
) -> None:
    _networkx_exact_values(
        metadata,
        {
            "draft_id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
            "parent_draft_id": _NETWORKX_PARENT_TASK_ID,
            "status": "experimental-draft",
            "difficulty": "upper-medium",
            "difficulty_basis": "design-uncalibrated",
            "evaluation_eligible": False,
            "hard_evidence": False,
            "source_admission": "source-admitted",
            "source_guard": "passed-regular-files-only",
            "source_kind": "raw-upstream",
            "experimental": True,
            "graded": False,
            "core_ready": False,
            "accepted_corpus": False,
            "corpus_accepted": False,
            "benchmark_run": False,
            "lifecycle_complete": False,
        },
        boundary="manifest",
    )
    if metadata.get("future_stage") != {
        "status": "incomplete-not-invented",
        "sealed": False,
        "visible_input": None,
        "evaluator": None,
        "references": [],
    }:
        raise ValueError("NetworkX successor future-stage identity mismatch")
    if metadata.get("lineage") != _thaw(_NETWORKX_LINEAGE):
        raise ValueError("NetworkX successor lineage identity mismatch")
    if metadata.get("source") != _thaw(_NETWORKX_SOURCE):
        raise ValueError("NetworkX successor source identity mismatch")
    if metadata.get("source_inventory") != {
        "regular_file_count": 965,
        "expanded_regular_bytes": 10_021_017,
        "nonregular_members": [],
        "logical_member_count": 1_051,
        "physical_header_count": 1_052,
        "directory_count": 86,
        "nonregular_member_count": 0,
        "expanded_archive_bytes": 10_813_440,
    }:
        raise ValueError("NetworkX successor source inventory declaration mismatch")
    if metadata.get("regression_tests") != ["networkx/tests/test_relabel.py"]:
        raise ValueError("NetworkX successor regression identity mismatch")
    if (
        metadata.get("provenance") != "metadata/provenance.json"
        or metadata.get("lifecycle") != "metadata/lifecycle.json"
    ):
        raise ValueError("NetworkX successor metadata path identity mismatch")
    authoring = metadata.get("authoring")
    if not isinstance(authoring, Mapping):
        raise TypeError("NetworkX successor authoring state is missing")
    if authoring.get("static_source_selection") is not True:
        raise ValueError("NetworkX successor source selection is not static")
    for field in (
        "source_executed_before_selection",
        "model_execution",
        "provider_execution",
        "network_access",
        "credentials_available",
        "future_stage_authored",
    ):
        if authoring.get(field) is not False:
            raise ValueError("NetworkX successor authoring state mismatch")
    if catalog["manifest_digest"] != _NETWORKX_IDENTITY["draft_metadata_digest"]:
        raise ValueError("NetworkX successor manifest binding mismatch")
    _networkx_artifact_roles(metadata)


def _networkx_related_metadata(
    assets: Mapping[str, bytes], catalog: Mapping[str, Any]
) -> None:
    try:
        provenance = json.loads(
            assets["metadata/provenance.json"], object_pairs_hook=_unique
        )
        lifecycle = json.loads(
            assets["metadata/lifecycle.json"], object_pairs_hook=_unique
        )
        disposition = json.loads(
            assets["metadata/source-disposition.json"], object_pairs_hook=_unique
        )
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise ValueError("NetworkX successor related metadata is malformed") from error
    if not all(isinstance(item, dict) for item in (provenance, lifecycle, disposition)):
        raise ValueError("NetworkX successor related metadata is not an object")
    _networkx_exact_values(
        provenance,
        {
            "draft_id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
            "parent_draft_id": _NETWORKX_PARENT_TASK_ID,
            "status": "experimental-draft-source-admitted",
            "difficulty": "upper-medium",
            "difficulty_basis": "design-uncalibrated",
            "repository": "networkx/networkx",
            "release": "networkx-3.6.1",
            "commit": "7530809bfa1ea7ed6fdf918a4d1431488953cb1f",
            "stars": 17_255,
            "stars_observed_at": "2026-09-12",
            "archive_digest": _NETWORKX_IDENTITY["source_archive_digest"],
            "archive_bytes": 2_658_845,
            "archive_prefix": _NETWORKX_ARCHIVE_PREFIX,
            "license": "BSD-3-Clause",
            "license_digest": _NETWORKX_IDENTITY["license_digest"],
            "license_path": "LICENSE.txt",
            "archive_url": _NETWORKX_SOURCE["archive_url"],
            "metadata_url": _NETWORKX_SOURCE["metadata_url"],
            "source_kind": "raw-upstream",
            "source_admission": "source-admitted",
            "source_guard": "passed-regular-files-only",
        },
        boundary="provenance",
    )
    if provenance.get("source_inventory") != {
        "regular_file_count": 965,
        "expanded_regular_bytes": 10_021_017,
        "nonregular_members": [],
        "strict_inspector": "factoryflowbench.repository_tasks.inspect_archive",
        "logical_member_count": 1_051,
        "physical_header_count": 1_052,
        "directory_count": 86,
        "nonregular_member_count": 0,
        "expanded_archive_bytes": 10_813_440,
    }:
        raise ValueError("NetworkX successor provenance inventory mismatch")
    if provenance.get("selected_members") != _thaw(
        _NETWORKX_SOURCE["selected_members"]
    ):
        raise ValueError("NetworkX successor selected-source identity mismatch")
    if (
        provenance.get("reference_patches")
        != {
            "gold": "initial/reference/solution.patch",
            "alternative": "initial/reference/alternative.patch",
        }
        or provenance.get("negative_controls")
        != [
            "negative/no-error-preflight.patch",
            "negative/numeric-normalization.patch",
            "negative/opportunistic-allocation.patch",
            "negative/identity-no-op.patch",
        ]
        or provenance.get("regression_tests") != ["networkx/tests/test_relabel.py"]
    ):
        raise ValueError("NetworkX successor provenance artifact roles mismatch")
    authoring = provenance.get("authoring")
    if not isinstance(authoring, Mapping):
        raise TypeError("NetworkX successor provenance authoring state is missing")
    for field, expected in {
        "static_source_selection": True,
        "source_executed_before_selection": False,
        "contained_checks_executed": True,
        "model_execution": False,
        "provider_execution": False,
        "network_access": False,
        "credentials_available": False,
        "corpus_accepted": False,
        "future_stage_authored": False,
    }.items():
        if (
            type(authoring.get(field)) is not type(expected)
            or authoring.get(field) != expected
        ):
            raise ValueError("NetworkX successor provenance authoring state mismatch")
    _networkx_exact_values(
        lifecycle,
        {
            "lifecycle_id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
            "parent_lifecycle_id": _NETWORKX_PARENT_TASK_ID,
            "status": "experimental-draft",
            "difficulty": "upper-medium",
            "difficulty_basis": "design-uncalibrated",
            "benchmark_run": False,
            "accepted_corpus": False,
            "hard_evidence": False,
            "source_admission": "source-admitted",
            "source_guard": "passed-regular-files-only",
            "source_kind": "raw-upstream",
        },
        boundary="lifecycle",
    )
    if lifecycle.get("stages") != [
        {
            "id": "initial",
            "order": 1,
            "visible_input": "initial/TASK.md",
            "evaluator": "initial/verifier/test_task.py",
            "references": [
                "initial/reference/solution.patch",
                "initial/reference/alternative.patch",
            ],
            "negative_controls": [
                "negative/no-error-preflight.patch",
                "negative/numeric-normalization.patch",
                "negative/opportunistic-allocation.patch",
                "negative/identity-no-op.patch",
            ],
            "sealed_from_initial_solver": True,
            "cumulative": False,
        }
    ]:
        raise ValueError("NetworkX successor lifecycle stage identity mismatch")
    if lifecycle.get("future_stage") != {
        "status": "incomplete-not-invented",
        "sealed": False,
        "visible_input": None,
        "evaluator": None,
        "references": [],
        "reason": "No future contract was authored; the source-admission successor retains the initial boundary only.",
    }:
        raise ValueError("NetworkX successor future lifecycle identity mismatch")
    if lifecycle.get("agent_visible_inputs") != [
        "upstream.tar.gz",
        "LICENSE.upstream",
        "initial/TASK.md",
    ] or lifecycle.get("evaluator_only") != [
        "initial/verifier/test_task.py",
        "initial/reference/solution.patch",
        "initial/reference/alternative.patch",
        "negative/",
    ]:
        raise ValueError("NetworkX successor lifecycle visibility mismatch")
    _networkx_exact_values(
        disposition,
        {
            "draft_id": NETWORKX_SOURCE_ADMITTED_TASK_ID,
            "parent_draft_id": _NETWORKX_PARENT_TASK_ID,
            "source_disposition": "source-admitted",
            "guard_result": "passed-regular-files-only",
            "source_kind": "raw-upstream",
        },
        boundary="source disposition",
    )
    if disposition.get("nonregular_entries") != [] or disposition.get(
        "guard_constraints"
    ) != {
        "all_members_regular_or_directory": True,
        "regular_file_count": 965,
        "expanded_regular_bytes": 10_021_017,
        "target_normalization_performed": False,
        "member_omitted": False,
        "archive_extracted_during_selection": False,
        "archive_executed_during_selection": False,
        "logical_member_count": 1_051,
        "physical_header_count": 1_052,
        "directory_count": 86,
        "nonregular_member_count": 0,
        "expanded_archive_bytes": 10_813_440,
        "nonregular_members": [],
    }:
        raise ValueError("NetworkX successor source guard identity mismatch")
    if disposition.get("admission") != {
        "kind": "raw-upstream",
        "complete": True,
        "transformed": False,
        "raw_archive_sha256": _NETWORKX_IDENTITY["source_archive_digest"],
        "derived_snapshot_sha256": None,
        "transform_receipt": None,
    }:
        raise ValueError("NetworkX successor admission identity mismatch")
    if catalog["source_admission"] != "source-admitted":
        raise ValueError("NetworkX successor source admission is not active")


def _load_networkx_source_admitted(
    repository: Path, catalog: dict[str, Any]
) -> RepositoryTaskDraft:
    """Load the exact successor using a strict, byte-only package boundary."""
    _validate_networkx_catalog(catalog)
    root = _networkx_package_root(repository, catalog)
    manifest_relative = str(catalog["manifest_path"])
    manifest_path = root / manifest_relative
    metadata_raw = _read_networkx_regular(manifest_path, label=manifest_relative)
    if digest(metadata_raw) != _NETWORKX_IDENTITY["draft_metadata_digest"]:
        raise ValueError("NetworkX successor manifest digest mismatch")
    try:
        metadata = json.loads(metadata_raw, object_pairs_hook=_unique)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("NetworkX successor manifest is malformed") from error
    if not isinstance(metadata, dict):
        raise TypeError("NetworkX successor manifest must be an object")
    _networkx_manifest_metadata(metadata, catalog)

    actual_files = _networkx_strict_files(root)
    expected_files = set(_NETWORKX_ARTIFACT_DIGESTS) | {manifest_relative}
    if actual_files != expected_files:
        raise ValueError("NetworkX successor package inventory mismatch")
    assets: dict[str, bytes] = {}
    for relative, expected_digest in _NETWORKX_ARTIFACT_DIGESTS.items():
        raw = _read_networkx_regular(root / relative, label=relative)
        if digest(raw) != expected_digest:
            raise ValueError(f"NetworkX successor artifact digest mismatch: {relative}")
        assets[relative] = raw
    _networkx_related_metadata(assets, catalog)

    prompt = assets["initial/TASK.md"]
    archive = assets["upstream.tar.gz"]
    license_bytes = assets["LICENSE.upstream"]
    source_files = inspect_archive(archive, _NETWORKX_ARCHIVE_PREFIX)
    if (
        len(source_files) != 965
        or sum(len(content) for content in source_files.values()) != 10_021_017
        or _source_inventory_digest(source_files)
        != _NETWORKX_IDENTITY["source_inventory_digest"]
    ):
        raise ValueError("NetworkX successor source inventory mismatch")
    if source_files.get("LICENSE.txt") != license_bytes:
        raise ValueError("NetworkX successor license does not match source")
    selected_members = cast(
        Mapping[str, Mapping[str, Any]], _thaw(_NETWORKX_SOURCE["selected_members"])
    )
    for relative, expected in selected_members.items():
        content = source_files.get(relative)
        if not isinstance(content, bytes) or len(content) != expected["bytes"]:
            raise ValueError("NetworkX successor selected source size mismatch")
        if digest(content) != expected["sha256"]:
            raise ValueError("NetworkX successor selected source digest mismatch")
    metadata = {
        **metadata,
        "stage": catalog["stage"],
        "experimental": catalog["experimental"],
        "graded": catalog["graded"],
        "difficulty_basis": catalog["difficulty_basis"],
        "core_ready": catalog["core_ready"],
        "corpus_accepted": catalog["corpus_accepted"],
        "lifecycle_complete": catalog["lifecycle_complete"],
    }
    return RepositoryTaskDraft(
        catalog=catalog,
        metadata=metadata,
        package_root=root,
        prompt=prompt,
        archive=archive,
        license=license_bytes,
        source_files=source_files,
        metadata_digest=digest(metadata_raw),
        prompt_digest=digest(prompt),
        archive_digest=digest(archive),
        license_digest=digest(license_bytes),
    )


def _babel_package_root(repository: Path, catalog: Mapping[str, Any]) -> Path:
    base = repository.absolute()
    if base.resolve() != base:
        raise ValueError("Babel repository path is not exact")
    for ancestor in (base, *base.parents):
        try:
            info = os.lstat(ancestor)
        except (FileNotFoundError, OSError) as error:
            raise ValueError("Babel repository path is unavailable") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Babel repository path is unsafe")
    root = base / "benchmarks/repository-task-drafts" / str(catalog["package_dir"])
    try:
        info = os.lstat(root)
    except OSError as error:
        raise ValueError("Babel draft package is unavailable") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Babel draft package root is not a real directory")
    if root.resolve() != root:
        raise ValueError("Babel draft package path is not exact")
    for ancestor in root.parents:
        try:
            info = os.lstat(ancestor)
        except OSError as error:
            raise ValueError("Babel draft package ancestor is unavailable") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Babel draft package ancestor is unsafe")
    return root


def _read_babel_regular(path: Path, *, label: str) -> bytes:
    fd: int | None = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(
                f"Babel draft asset is not a private regular file: {label}"
            )
        if info.st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("Babel draft asset bound exceeded")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(MAX_ARCHIVE_BYTES + 1)
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise ValueError("Babel draft asset bound exceeded")
        return raw
    except ValueError:
        raise
    except OSError as error:
        raise ValueError(f"Babel draft asset is unavailable: {label}") from error
    finally:
        if fd is not None:
            os.close(fd)


def _babel_strict_files(root: Path) -> set[str]:
    files: set[str] = set()

    def visit(directory: Path) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            raise ValueError("Babel draft package cannot be enumerated") from error
        for entry in entries:
            relative = Path(entry.path).relative_to(root).as_posix()
            _relative(relative)
            try:
                info = os.lstat(entry.path)
            except OSError as error:
                raise ValueError("Babel draft package entry is unavailable") from error
            mode = info.st_mode
            if stat.S_ISLNK(mode):
                raise ValueError("Babel draft package symlink denied")
            if stat.S_ISDIR(mode):
                visit(Path(entry.path))
                continue
            if not stat.S_ISREG(mode) or info.st_nlink != 1:
                raise ValueError("Babel draft package special file denied")
            if info.st_size > MAX_ARCHIVE_BYTES:
                raise ValueError("Babel draft package artifact bound exceeded")
            if relative != "manifest.json":
                files.add(relative)
            if len(files) > MAX_FILES:
                raise ValueError("Babel draft package artifact bound exceeded")

    visit(root)
    return files


def _validate_babel_manifest(manifest: Mapping[str, Any]) -> None:
    source = manifest.get("source")
    if (
        manifest.get("schema_version") != "repository-task-draft-manifest-v2"
        or manifest.get("id")
        != "ffb:task-draft:sha256:40a9888de06dbead4c299c0706510646a5da9a6e841b13aca2f12d537fa5b56a"
        or manifest.get("task_id") != BABEL_TASK_ID
        or manifest.get("draft_id") != BABEL_DRAFT_ID
        or manifest.get("lifecycle_id")
        != "ffb:task-lifecycle:sha256:53e384c77c29e962573d5043606851ad671116b64ae51a02e784ce80b9e373c9"
        or manifest.get("provenance_id")
        != "ffb:corpus-provenance:sha256:3279ad14c13b317502c61c67659e8d7d895160fa380e43e34ba719f291069675"
        or manifest.get("snapshot_id")
        != "ffb:repository-snapshot:sha256:7e9ed1f1b3b9622bee9688b68fdab8efa608b63a22f56904237d95fa50c60217"
        or manifest.get("status") != "experimental-draft"
        or manifest.get("core_ready") is not False
        or manifest.get("corpus_accepted") is not False
        or source
        != {
            "archive": "initial/upstream.tar.gz",
            "archive_digest": _BABEL_IDENTITY["source_archive_digest"],
            "commit": _BABEL_CATALOG_DECLARATION["upstream_commit"],
            "license": "initial/LICENSE.upstream",
            "license_digest": _BABEL_IDENTITY["license_digest"],
            "repository": "python-babel/babel",
        }
        or tuple(manifest.get("initial_agent_visible_inputs", ()))
        != tuple(_BABEL_CATALOG_DECLARATION["initial_agent_visible_inputs"])
    ):
        raise ValueError("Babel draft manifest identity mismatch")


def _validate_babel_metadata(metadata: Mapping[str, Any]) -> None:
    expected = {
        "schema_version": "repository-task-v2",
        "id": "ffb:task:sha256:a8895b1d334887ea9bd83d36037341269faf92f23d5ba4ff88f8802cec2fc4a5",
        "task_id": BABEL_TASK_ID,
        "draft_id": BABEL_DRAFT_ID,
        "stage_id": BABEL_ADAPTER_STAGE_ID,
        "status": "experimental-draft",
        "difficulty": "hard",
        "difficulty_basis": "design-uncalibrated",
        "lifecycle_id": "ffb:task-lifecycle:sha256:53e384c77c29e962573d5043606851ad671116b64ae51a02e784ce80b9e373c9",
        "provenance_id": "ffb:corpus-provenance:sha256:3279ad14c13b317502c61c67659e8d7d895160fa380e43e34ba719f291069675",
        "snapshot_id": "ffb:repository-snapshot:sha256:7e9ed1f1b3b9622bee9688b68fdab8efa608b63a22f56904237d95fa50c60217",
        "contract": "initial/TASK.md",
        "contract_digest": _BABEL_IDENTITY["task_prompt_digest"],
    }
    if any(metadata.get(key) != value for key, value in expected.items()):
        raise ValueError("Babel draft metadata identity mismatch")
    if metadata.get("regression_tests") != list(
        _BABEL_CATALOG_DECLARATION["regression_tests"]
    ) or metadata.get("reference_paths") != [
        "initial/reference/solution.patch",
        "initial/reference/alternative.patch",
    ]:
        raise ValueError("Babel draft metadata contract mismatch")
    if metadata.get("reference_digests") != {
        "solution": "sha256:007aae6de417ef1d606518fc81ef0bbe8475c6dd770830def2ce310ef46154b0",
        "alternative": "sha256:7dd801c7501d1e98dfebfc5d0e82cd5bc55413585ae32a7c48d4591d25e3b0cf",
    }:
        raise ValueError("Babel draft metadata reference identity mismatch")
    verifier_ids = metadata.get("verifier_ids")
    if verifier_ids != [
        "ffb:verifier:sha256:c43b01d8f299cfe9e6ad47a736acb8a059f1898c57a13b8d57e685693f1b4080",
        "ffb:verifier:sha256:034e9b5b92dac4f15977de3a58c411dc43c16d0d3947cd71eb8304d69bcfbe90",
    ]:
        raise ValueError("Babel draft metadata verifier identity mismatch")

    upstream = metadata.get("upstream")
    if not isinstance(upstream, Mapping):
        raise TypeError("Babel draft metadata upstream identity mismatch")
    upstream_expected = {
        "archive_bytes": 341699,
        "archive_digest": _BABEL_IDENTITY["source_archive_digest"],
        "archive_prefix": BABEL_ARCHIVE_PREFIX,
        "commit": "bf8af98ee146f8a2e7598acd5f4b54b13bdc7e42",
        "repository": "python-babel/babel",
        "source_bytes": 1_232_230,
        "source_files": 202,
        "source_inventory_digest": _BABEL_IDENTITY["source_inventory_digest"],
    }
    if any(upstream.get(key) != value for key, value in upstream_expected.items()):
        raise ValueError("Babel draft metadata upstream identity mismatch")
    root_license = upstream.get("root_license")
    if not isinstance(root_license, Mapping) or root_license != {
        "digest": _BABEL_IDENTITY["license_digest"],
        "path": "LICENSE",
        "spdx": "BSD-3-Clause",
    }:
        raise ValueError("Babel draft metadata license identity mismatch")
    generated = upstream.get("generated_data")
    if not isinstance(generated, Mapping) or any(
        generated.get(key) != value
        for key, value in {
            "archive_dat_files": 0,
            "authoring_retained_dat_bytes": 32_142_939,
            "authoring_retained_dat_files": 1123,
            "authoring_retained_inventory_digest": "sha256:3f67dbe5c8fd3097d5ade2e9fd0a0cd0f1fc402a5713765a8df0b25e4fb37c23",
            "package_included": False,
        }.items()
    ):
        raise ValueError("Babel draft metadata generated-data identity mismatch")

    provisioning = metadata.get("evaluator_provisioning")
    if not isinstance(provisioning, Mapping) or any(
        provisioning.get(key) != value
        for key, value in {
            "agent_visible_inputs": False,
            "contract": "evaluator/initial/cldr-provisioning.json",
            "contract_digest": "sha256:280b83f10e6ce08b9d78ab2895166d3379e8bea439e2d3a531be5f92225fcd31",
            "generated_bytes": 32_142_939,
            "generated_data_embedded": False,
            "generated_files": 1123,
            "inventory_digest": "sha256:3f67dbe5c8fd3097d5ade2e9fd0a0cd0f1fc402a5713765a8df0b25e4fb37c23",
            "inventory_serialization": "json-object-v1:sorted-keys,indent-2,ensure-ascii,utf-8,final-newline",
            "solver_input": False,
        }.items()
    ):
        raise ValueError("Babel draft metadata evaluator identity mismatch")


def _load_babel_initial(
    repository: Path, catalog: dict[str, Any]
) -> RepositoryTaskDraft:
    """Load Babel's exact initial source projection without exposing sealed assets."""
    _validate_babel_catalog(catalog)
    root = _babel_package_root(repository, catalog)
    from codequalitybench.validation.babel_draft import validate_babel_draft

    diagnostics = validate_babel_draft(root)
    if diagnostics:
        message = diagnostics[0].message
        if "digest" in message:
            raise ValueError(
                f"Babel draft artifact digest validation failed: {message}"
            )
        raise ValueError(f"Babel draft validation failed: {message}")
    manifest_raw = _read_babel_regular(root / "manifest.json", label="manifest.json")
    if digest(manifest_raw) != catalog["manifest_digest"]:
        raise ValueError("Babel draft manifest digest mismatch")
    manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
    if not isinstance(manifest, dict):
        raise TypeError("Babel draft manifest must be an object")
    _validate_babel_manifest(manifest)
    claimed = manifest.get("file_digests")
    if not isinstance(claimed, dict) or _babel_strict_files(root) != set(claimed):
        raise ValueError("Babel draft artifact inventory mismatch")
    assets: dict[str, bytes] = {}
    for relative, expected in claimed.items():
        if not isinstance(expected, str) or _DIGEST.fullmatch(expected) is None:
            raise ValueError("Babel draft artifact digest is invalid")
        raw = _read_babel_regular(root / relative, label=relative)
        if digest(raw) != expected:
            raise ValueError(f"Babel draft artifact digest mismatch: {relative}")
        assets[relative] = raw
    metadata_raw = assets[catalog["metadata_path"]]
    if digest(metadata_raw) != catalog["metadata_digest"]:
        raise ValueError("Babel draft metadata digest mismatch")
    metadata = json.loads(metadata_raw, object_pairs_hook=_unique)
    if not isinstance(metadata, dict):
        raise TypeError("Babel draft metadata must be an object")
    _validate_babel_metadata(metadata)
    binding = json.loads(assets[catalog["binding_path"]], object_pairs_hook=_unique)
    if not isinstance(binding, dict):
        raise TypeError("Babel draft runtime binding must be an object")
    canonical = binding.get("canonical")
    adapter = binding.get("adapter")
    if not isinstance(canonical, Mapping) or not isinstance(adapter, Mapping):
        raise TypeError("Babel draft runtime binding sections must be objects")
    if (
        binding.get("schema_version") != "babel-initial-runtime-binding-v1"
        or binding.get("task_id") != BABEL_TASK_ID
        or binding.get("stage") != "initial"
        or binding.get("lifecycle_complete") is not False
        or binding.get("control_plane_only") is not True
        or binding.get("solver_visible") is not False
        or canonical.get("stage_id") != BABEL_CANONICAL_STAGE_ID
        or adapter.get("stage_id") != BABEL_ADAPTER_STAGE_ID
        or binding.get("solver_inputs") != catalog["initial_agent_visible_inputs"]
    ):
        raise ValueError("Babel draft runtime binding identity mismatch")
    prompt = assets[catalog["prompt_path"]]
    archive = assets[catalog["archive_path"]]
    license_bytes = assets[catalog["license_path"]]
    source_files = inspect_archive(archive, catalog["archive_prefix"])
    if (
        len(source_files) != catalog["source_file_count"]
        or sum(len(content) for content in source_files.values())
        != catalog["source_bytes"]
        or _source_inventory_digest(source_files) != catalog["source_inventory_digest"]
        or source_files.get(catalog["upstream_license_path"]) != license_bytes
    ):
        raise ValueError("Babel draft source inventory mismatch")
    if any(name.endswith(".dat") for name in source_files):
        raise ValueError("Babel draft source projection contains evaluator data")
    metadata = {
        **metadata,
        "stage": catalog["stage"],
        "experimental": catalog["experimental"],
        "graded": catalog["graded"],
        "core_ready": catalog["core_ready"],
        "corpus_accepted": catalog["corpus_accepted"],
        "lifecycle_complete": catalog["lifecycle_complete"],
    }
    return RepositoryTaskDraft(
        catalog=catalog,
        metadata=metadata,
        package_root=root,
        prompt=prompt,
        archive=archive,
        license=license_bytes,
        source_files=source_files,
        metadata_digest=digest(metadata_raw),
        prompt_digest=digest(prompt),
        archive_digest=digest(archive),
        license_digest=digest(license_bytes),
    )


def _validate_h11_source_metadata(
    metadata: dict[str, Any], catalog: dict[str, Any]
) -> None:
    """Validate the preserved H11 provenance without treating sealed data as input."""
    if (
        metadata.get("draft_id") != catalog["draft_id"]
        or metadata.get("status")
        != "experimental-draft-contained-validation-complete-closure-evidence-review-pending"
        or metadata.get("difficulty") != catalog["difficulty"]
        or metadata.get("difficulty_basis") != "design-uncalibrated"
        or metadata.get("repository") != catalog["upstream_repository"]
        or metadata.get("commit") != catalog["upstream_commit"]
        or metadata.get("model_execution") is not False
        or metadata.get("corpus_accepted") is not False
        or metadata.get("source_executed_before_authoring") is not False
        or metadata.get("authoring_validation_executed") is not True
    ):
        raise ValueError("H11 draft provenance identity or status mismatch")

    archive = metadata.get("archive")
    if (
        not isinstance(archive, dict)
        or archive.get("path") != catalog["archive_path"]
        or archive.get("sha256") != catalog["archive_digest"].removeprefix("sha256:")
        or archive.get("bytes") != catalog["archive_bytes"]
        or archive.get("prefix") != catalog["archive_prefix"]
    ):
        raise ValueError("H11 draft source archive identity mismatch")

    source_inventory = metadata.get("source_inventory")
    if (
        not isinstance(source_inventory, dict)
        or source_inventory.get("files") != catalog["source_file_count"]
        or source_inventory.get("bytes") != catalog["source_bytes"]
        or source_inventory.get("sha256")
        != catalog["source_inventory_digest"].removeprefix("sha256:")
    ):
        raise ValueError("H11 draft source inventory identity mismatch")

    license_metadata = metadata.get("license")
    if (
        not isinstance(license_metadata, dict)
        or license_metadata.get("spdx") != catalog["upstream_license"]
        or license_metadata.get("path") != catalog["license_path"]
        or license_metadata.get("sha256")
        != catalog["license_digest"].removeprefix("sha256:")
    ):
        raise ValueError("H11 draft license identity mismatch")

    # The copied source-freeze record intentionally has no star observation.
    # The catalog value is repaired from the dated verified selection record,
    # while this original note remains byte-bound and must not be rewritten.
    stars = metadata.get("stars")
    if (
        not isinstance(stars, dict)
        or stars.get("observed") is not None
        or stars.get("observed_at") is not None
        or not isinstance(stars.get("note"), str)
    ):
        raise ValueError("H11 draft source eligibility note mismatch")


def _validate_h11_eligibility_evidence(
    evidence: dict[str, Any], catalog: dict[str, Any]
) -> None:
    """Require the retained, dated selection observation without promoting H11."""
    expected = {
        "schema_version": "repository-task-selection-evidence-v1",
        "evidence_id": "python-hyper-h11-stars-2026-09-11",
        "task_id": catalog["task_id"],
        "repository": catalog["upstream_repository"],
        "commit": catalog["upstream_commit"],
        "stars": catalog["stars"],
        "stars_observed_at": catalog["stars_observed_at"],
        "source": {
            "kind": "retained-research-report",
            "report": _H11_RETAINED_REPORT,
            "report_sha256": _H11_RETAINED_REPORT_DIGEST,
            "section": "Repository provenance and eligibility evidence",
            "candidate": "Primary A: h11 strict HTTP trailer policy",
        },
        "observation": {
            "metadata_url": "https://api.github.com/repos/python-hyper/h11?callback=repo",
            "repository_url": "https://github.com/python-hyper/h11",
            "commit_url": (
                "https://github.com/python-hyper/h11/commit/"
                "62c5068c971579d61fa1b55373390e12f25fd856"
            ),
            "method": (
                "public GitHub repository metadata endpoint as recorded by the "
                "retained report"
            ),
        },
        "disposition": (
            "selection-observation-only; does not authorize execution or corpus "
            "promotion"
        ),
    }
    if (
        catalog.get("eligibility_evidence_path") != _H11_ELIGIBILITY_EVIDENCE_PATH
        or catalog.get("eligibility_evidence_digest")
        != _H11_ELIGIBILITY_EVIDENCE_DIGEST
        or catalog.get("stars") != 566
        or catalog.get("stars_observed_at") != "2026-09-11"
        or type(catalog.get("stars")) is not int
    ):
        raise ValueError("H11 eligibility evidence catalog binding mismatch")
    try:
        _relative(expected["source"]["report"])
        date.fromisoformat(expected["stars_observed_at"])
    except (TypeError, ValueError) as exc:
        raise ValueError("H11 eligibility evidence shape is invalid") from exc
    if evidence != expected:
        raise ValueError("H11 eligibility selection evidence identity mismatch")


def _validate_h11_lifecycle(lifecycle: dict[str, Any], catalog: dict[str, Any]) -> None:
    """Require the preserved two-stage lifecycle while admitting only initial."""
    if (
        lifecycle.get("lifecycle_id") != catalog["draft_id"]
        or lifecycle.get("status") != "experimental-draft"
        or lifecycle.get("difficulty") != catalog["difficulty"]
        or lifecycle.get("difficulty_basis") != "design-uncalibrated"
        or lifecycle.get("benchmark_run") is not False
        or lifecycle.get("accepted_corpus") is not False
        or tuple(lifecycle.get("agent_visible_inputs", ())) != _VISIBLE_H11
    ):
        raise ValueError("H11 draft lifecycle identity or visibility mismatch")

    stages = lifecycle.get("stages")
    if not isinstance(stages, list) or len(stages) != 2:
        raise ValueError("H11 draft lifecycle stages are malformed")
    initial, sealed = stages
    if (
        not isinstance(initial, dict)
        or initial.get("id") != "initial"
        or initial.get("order") != 1
        or initial.get("visible_input") != "initial/TASK.md"
        or initial.get("evaluator") != "initial/verifier/test_task.py"
        or initial.get("references")
        != [
            "initial/reference/solution.patch",
            "initial/reference/alternative.patch",
        ]
        or initial.get("sealed_from_initial_solver") is not True
        or initial.get("cumulative") is not False
        or not isinstance(sealed, dict)
        or sealed.get("id") != "sealed-allowlist"
        or sealed.get("order") != 2
        or sealed.get("visible_input") != "sealed/TASK.md"
        or sealed.get("evaluator") != "sealed/verifier/test_task.py"
        or sealed.get("sealed_from_initial_solver") is not True
        or sealed.get("cumulative") is not True
        or tuple(lifecycle.get("evaluator_only", ())) != _H11_EVALUATOR_ONLY
    ):
        raise ValueError("H11 draft lifecycle stage boundary mismatch")


def _binding_identity(binding: dict[str, Any]) -> str:
    body = dict(binding)
    body.pop("identity", None)
    return digest(
        json.dumps(
            body, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
    )


def _validate_build_test_toolchain(binding: object, *, source: str) -> None:
    if not isinstance(binding, dict):
        raise ValueError(  # noqa: TRY004
            f"build draft {source} toolchain binding is missing"
        )
    materialization = binding.get("materialization")
    if (
        binding.get("package") != BUILD_TEST_TOOLCHAIN_PACKAGE
        or binding.get("module") != "pyproject_hooks"
        or binding.get("version") != BUILD_TEST_TOOLCHAIN_VERSION
        or binding.get("identity") != BUILD_TEST_TOOLCHAIN_BINDING_ID
        or _binding_identity(binding) != BUILD_TEST_TOOLCHAIN_BINDING_ID
        or not isinstance(materialization, dict)
        or materialization.get("network") != "disabled"
    ):
        raise ValueError(f"build draft {source} toolchain binding mismatch")


def _validate_build_stage_toolchain(binding: object) -> None:
    if binding != {
        "allowlist_entry": "pyproject-hooks==1.2.0",
        "binding_id": BUILD_TEST_TOOLCHAIN_BINDING_ID,
        "scope": _BUILD_TEST_TOOLCHAIN_STAGE_SCOPE,
    }:
        raise ValueError("build draft stage toolchain binding mismatch")


def _validate_tinydb_manifest(
    manifest: dict[str, Any], catalog: dict[str, Any]
) -> None:
    expected_upstream = {
        "repository": catalog["upstream_repository"],
        "commit": catalog["upstream_commit"],
        "license": catalog["upstream_license"],
        "stars": catalog["stars"],
        "stars_observed_at": catalog["stars_observed_at"],
        "archive_digest": catalog["archive_digest"],
    }
    upstream = manifest.get("upstream")
    identity = manifest.get("identity")
    expected_identity = {
        "lifecycle_id": TINYDB_LIFECYCLE_ID,
        "provenance_id": TINYDB_PROVENANCE_ID,
        "snapshot_id": TINYDB_SNAPSHOT_ID,
        "stage_ids": [TINYDB_INITIAL_STAGE_ID, TINYDB_FUTURE_STAGE_ID],
        "task_id": TINYDB_TASK_IDENTITY,
        "verifier_ids": [TINYDB_VISIBLE_VERIFIER_ID, TINYDB_SEALED_VERIFIER_ID],
    }
    if (
        manifest.get("schema_version") != "repository-task-lifecycle-draft-v2"
        or manifest.get("task_id") != catalog["task_id"]
        or manifest.get("draft_id") != catalog["draft_id"]
        or manifest.get("status") != "experimental-draft"
        or manifest.get("core_ready") is not False
        or manifest.get("corpus_accepted") is not False
        or manifest.get("evaluation_eligible") is not False
        or tuple(manifest.get("initial_input_paths", ())) != _VISIBLE_TINYDB
        or tuple(manifest.get("sealed_paths", ())) != _TINYDB_SEALED
        or identity != expected_identity
        or not isinstance(upstream, dict)
        or any(upstream.get(key) != value for key, value in expected_upstream.items())
    ):
        raise ValueError("TinyDB draft manifest identity or visibility mismatch")


def _validate_tinydb_metadata(metadata: dict[str, Any]) -> None:
    expected = {
        "difficulty": "hard",
        "difficulty_basis": "design-uncalibrated",
        "evaluation_eligible": False,
        "future_contract": "sealed/FUTURE_TASK.md",
        "historical_predecessor": "repo-hard-001-tinydb-transactions",
        "id": TINYDB_TASK_IDENTITY,
        "implementation_language": "Python",
        "initial_contract": "visible/TASK.md",
        "kind": "benchmark_task",
        "non_executable": True,
        "provenance_id": TINYDB_PROVENANCE_ID,
        "schema_version": "2.0.0",
        "snapshot_id": TINYDB_SNAPSHOT_ID,
        "status": "experimental-draft",
        "task_id": TINYDB_TASK_ID,
        "task_lifecycle_id": TINYDB_LIFECYCLE_ID,
        "title": "TinyDB transaction lifecycle v2",
        "verifier_ids": [TINYDB_VISIBLE_VERIFIER_ID, TINYDB_SEALED_VERIFIER_ID],
    }
    if any(metadata.get(key) != value for key, value in expected.items()):
        raise ValueError("TinyDB draft task metadata identity mismatch")


def _validate_tinydb_identity_graph(package_root: Path) -> None:
    try:
        validator = importlib.import_module(
            "codequalitybench.validation.repository_drafts"
        )
        validate_repository_task_draft = validator.validate_repository_task_draft
    except (AttributeError, ImportError) as error:
        raise ValueError("TinyDB draft identity validator is unavailable") from error
    if validate_repository_task_draft(package_root):
        raise ValueError("TinyDB draft identity graph mismatch")


def _validate_source_metadata(
    metadata: dict[str, Any], catalog: dict[str, Any], *, build: bool
) -> None:
    if catalog["draft_id"] == TINYDB_DRAFT_ID:
        _validate_tinydb_metadata(metadata)
        return
    if catalog["draft_id"] == "h11-strict-trailer-lifecycle-v1":
        _validate_h11_source_metadata(metadata, catalog)
        return
    expected_upstream = {
        "repository": catalog["upstream_repository"],
        "commit": catalog["upstream_commit"],
        "license": catalog["upstream_license"],
        "license_path": catalog["upstream_license_path"],
        "stars": catalog["stars"],
        "stars_observed_at": catalog["stars_observed_at"],
    }
    upstream = metadata.get("upstream")
    if not isinstance(upstream, dict) or any(
        upstream.get(key) != value for key, value in expected_upstream.items()
    ):
        raise ValueError("repository draft upstream identity mismatch")
    if upstream.get("archive_digest") not in {None, catalog["archive_digest"]}:
        raise ValueError("repository draft archive identity mismatch")
    if upstream.get("source_inventory_digest") not in {
        None,
        catalog["source_inventory_digest"],
    }:
        raise ValueError("repository draft source inventory identity mismatch")
    if type(upstream.get("stars")) is not int or upstream["stars"] < 500:
        raise ValueError("repository draft requires at least 500 observed stars")
    date.fromisoformat(str(upstream["stars_observed_at"]))
    if build:
        _validate_build_stage_toolchain(metadata.get("test_toolchain"))
        if (
            metadata.get("schema_version") != "repository-task-draft-stage-v1"
            or metadata.get("task_id") != catalog["task_id"]
            or metadata.get("stage") != "initial"
            or metadata.get("status") != "experimental"
            or metadata.get("core_ready") is not False
            or metadata.get("corpus_accepted") is not False
            or metadata.get("python_path") != "src"
            or tuple(metadata.get("agent_visible_inputs", ())) != _VISIBLE_BUILD
            or tuple(metadata.get("sealed_paths", ())) != _BUILD_SEALED
        ):
            raise ValueError(
                "build draft initial-stage identity or visibility mismatch"
            )
        source_freeze = metadata.get("source_freeze")
        if not isinstance(source_freeze, dict):
            raise ValueError("build draft source freeze is missing")
        expected = {
            "archive_digest": catalog["archive_digest"],
            "archive_bytes": catalog["archive_bytes"],
            "source_file_count": catalog["source_file_count"],
            "source_bytes": catalog["source_bytes"],
            "source_inventory_digest": catalog["source_inventory_digest"],
            "license_digest": catalog["license_digest"],
        }
        if any(source_freeze.get(key) != value for key, value in expected.items()):
            raise ValueError("build draft source freeze mismatch")
    else:
        lifecycle = metadata.get("lifecycle")
        claims = metadata.get("validation")
        if (
            metadata.get("schema_version") != "repository-task-lifecycle-draft-v1"
            or metadata.get("task_id") != catalog["task_id"]
            or metadata.get("stage") != "initial"
            or metadata.get("status") != "draft"
            or not isinstance(lifecycle, dict)
            or lifecycle.get("initial_prompt") != "initial/TASK.md"
            or lifecycle.get("initial_verifier") != "initial/verifier/test_task.py"
            or lifecycle.get("initial_reference_paths")
            != [
                "initial/reference/solution.patch",
                "initial/reference/alternative.patch",
            ]
            or lifecycle.get("future_hidden_from_initial") is not True
            or lifecycle.get("sealed_future_reference_paths")
            != [
                "sealed/reference/solution.patch",
                "sealed/reference/alternative.patch",
                "sealed/reference/solution-from-initial.patch",
                "sealed/reference/alternative-from-initial.patch",
            ]
            or not isinstance(claims, dict)
            or claims.get("core_ready") is not False
            or claims.get("corpus_accepted") is not False
            or claims.get("difficulty_calibrated") is not False
        ):
            raise ValueError(
                "Towncrier draft initial-stage identity or visibility mismatch"
            )
        stages = lifecycle.get("stages")
        if stages is not None and (not isinstance(stages, list) or not stages):
            raise ValueError("Towncrier draft lifecycle stages are malformed")


def _validate_manifest(
    package_root: Path, manifest: dict[str, Any], catalog: dict[str, Any]
) -> None:
    if catalog["draft_id"] == BUILD_DRAFT_ID:
        _validate_build_test_toolchain(
            manifest.get("test_toolchain"), source="package manifest"
        )
        if (
            manifest.get("schema_version") != "repository-task-draft-manifest-v1"
            or manifest.get("benchmark_id") != "factoryflowbench-pjel"
            or manifest.get("draft_id") != catalog["draft_id"]
            or manifest.get("status") != "experimental-draft"
            or manifest.get("core_ready") is not False
            or manifest.get("corpus_accepted") is not False
        ):
            raise ValueError("build draft package manifest identity mismatch")
        stages = manifest.get("stages")
        initial = stages.get("initial") if isinstance(stages, dict) else None
        if (
            not isinstance(initial, dict)
            or initial.get("stage_id") != catalog["task_id"]
            or tuple(initial.get("agent_visible_inputs", ())) != _VISIBLE_BUILD
            or tuple(initial.get("sealed_from_agent", ())) != _BUILD_SEALED
        ):
            raise ValueError("build draft package visibility mismatch")
    elif catalog["draft_id"] == TINYDB_DRAFT_ID:
        _validate_tinydb_manifest(manifest, catalog)
    else:
        if package_root.joinpath("task.json").is_symlink():
            raise ValueError("Towncrier draft manifest symlink denied")


def load_draft_task(repository: Path, task_id: str) -> RepositoryTaskDraft:
    """Validate one exact initial draft and return only pristine source bytes."""
    catalog = _catalog(task_id)
    if task_id == BABEL_TASK_ID:
        return _load_babel_initial(repository, catalog)
    if task_id == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        return _load_networkx_source_admitted(repository, catalog)
    package_path = (
        repository / "benchmarks/repository-task-drafts" / catalog["package_dir"]
    )
    if package_path.is_symlink():
        raise ValueError("repository task draft package must not be a symlink")
    root = package_path.absolute()
    if root.resolve() != root:
        raise ValueError("repository task draft package path is not exact")
    h11 = catalog["draft_id"] == "h11-strict-trailer-lifecycle-v1"
    tinydb = catalog["draft_id"] == TINYDB_DRAFT_ID
    manifest_path = root / catalog["manifest_path"] if not h11 else None
    metadata_path = root / catalog["metadata_path"]
    lifecycle_path = root / catalog["lifecycle_path"] if h11 else None
    prompt_path = root / catalog["prompt_path"]
    archive_path = root / catalog["archive_path"]
    license_path = root / catalog["license_path"]
    eligibility_evidence_path = (
        root / catalog["eligibility_evidence_path"] if h11 else None
    )
    required_paths = [metadata_path, prompt_path, archive_path, license_path]
    if manifest_path is not None:
        required_paths.append(manifest_path)
    if lifecycle_path is not None:
        required_paths.append(lifecycle_path)
    if eligibility_evidence_path is not None:
        required_paths.append(eligibility_evidence_path)
    for path in required_paths:
        if path.is_symlink() or not path.is_file():
            relative = path.relative_to(root).as_posix()
            raise ValueError(f"repository task draft asset is unavailable: {relative}")
    if manifest_path is not None:
        manifest_raw = manifest_path.read_bytes()
        if digest(manifest_raw) != catalog["manifest_digest"]:
            raise ValueError("repository task draft package manifest digest mismatch")
        manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
        if not isinstance(manifest, dict):
            raise TypeError("repository task draft package manifest must be an object")
        _validate_manifest(root, manifest, catalog)
    else:
        manifest = None
    metadata_raw = metadata_path.read_bytes()
    metadata = json.loads(metadata_raw, object_pairs_hook=_unique)
    if not isinstance(metadata, dict):
        raise TypeError("repository task draft metadata must be an object")
    build = catalog["draft_id"] == BUILD_DRAFT_ID
    assets = (
        _file_digests(
            root,
            {"file_digests": catalog["artifact_digests"]},
            excluded="",
        )
        if h11
        else _file_digests(
            root,
            manifest if build or tinydb else metadata,
            excluded=catalog["manifest_path"],
        )
    )
    _validate_source_metadata(metadata, catalog, build=build)
    if tinydb:
        _validate_tinydb_identity_graph(root)
    if h11:
        eligibility_raw = assets[catalog["eligibility_evidence_path"]]
        eligibility_evidence = json.loads(eligibility_raw, object_pairs_hook=_unique)
        if not isinstance(eligibility_evidence, dict):
            raise TypeError("H11 eligibility evidence must be an object")
        _validate_h11_eligibility_evidence(eligibility_evidence, catalog)
        lifecycle_raw = assets[catalog["lifecycle_path"]]
        lifecycle = json.loads(lifecycle_raw, object_pairs_hook=_unique)
        if not isinstance(lifecycle, dict):
            raise TypeError("H11 draft lifecycle metadata must be an object")
        _validate_h11_lifecycle(lifecycle, catalog)
        # Keep the preserved provenance bytes immutable while exposing the
        # common initial-stage fields expected by the runtime adapter.
        metadata = {
            **metadata,
            "stage": catalog["stage"],
            "experimental": catalog["experimental"],
            "graded": catalog["graded"],
            "difficulty_basis": catalog["difficulty_basis"],
            "core_ready": catalog["core_ready"],
            "corpus_accepted": catalog["corpus_accepted"],
            "lifecycle_complete": catalog["lifecycle_complete"],
        }
    prompt = prompt_path.read_bytes()
    archive = archive_path.read_bytes()
    license_bytes = license_path.read_bytes()
    if (
        digest(archive) != catalog["archive_digest"]
        or digest(license_bytes) != catalog["license_digest"]
        or assets.get(catalog["prompt_path"]) != prompt
        or assets.get(catalog["archive_path"]) != archive
        or assets.get(catalog["license_path"]) != license_bytes
    ):
        raise ValueError(
            "repository task draft source, license, or prompt digest mismatch"
        )
    source_files = inspect_archive(archive, catalog["archive_prefix"])
    if (
        len(source_files) != catalog["source_file_count"]
        or sum(len(content) for content in source_files.values())
        != catalog["source_bytes"]
        or _source_inventory_digest(source_files) != catalog["source_inventory_digest"]
    ):
        raise ValueError("repository task draft source inventory mismatch")
    if source_files.get(catalog["upstream_license_path"]) != license_bytes:
        raise ValueError("repository task draft license does not match source")
    relevant_source = catalog["relevant_source"]
    if relevant_source is not None:
        path, expected = relevant_source
        if digest(source_files.get(path, b"")) != expected:
            raise ValueError("repository task draft relevant source digest mismatch")
    return RepositoryTaskDraft(
        catalog=catalog,
        metadata=metadata,
        package_root=root,
        prompt=prompt,
        archive=archive,
        license=license_bytes,
        source_files=source_files,
        metadata_digest=digest(metadata_raw),
        prompt_digest=digest(prompt),
        archive_digest=digest(archive),
        license_digest=digest(license_bytes),
    )


def draft_task_metadata(task_id: str) -> dict[str, Any]:
    """Return immutable catalog metadata for public discovery."""
    return _catalog(task_id)


def draft_digest(data: bytes) -> str:
    """Expose the same SHA-256 spelling used by runner result bindings."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


# Two-stage lifecycle drafts that are gradeable per stage offline. ``cqb run
# --stages all`` executes them: the sealed future prompt is disclosed only into
# a copy of the retained stage-1 workspace after stage-1 retention.
BOLTONS_LIFECYCLE_TASK_ID = "repo-simple-001-boltons-queue-lifecycle-v2"
BOLTONS_LIFECYCLE_DRAFT_ID = "boltons-queue-lifecycle-v2"
BOLTONS_LIFECYCLE_V3_TASK_ID = "repo-simple-001-boltons-queue-lifecycle-v3"
BOLTONS_LIFECYCLE_V3_DRAFT_ID = "boltons-queue-lifecycle-v3"
BOLTONS_LIFECYCLE_V4_TASK_ID = "repo-simple-001-boltons-queue-lifecycle-v4"
BOLTONS_LIFECYCLE_V4_DRAFT_ID = "boltons-queue-lifecycle-v4"
BOLTONS_LIFECYCLE_V5_TASK_ID = "repo-simple-001-boltons-queue-lifecycle-v5"
BOLTONS_LIFECYCLE_V5_DRAFT_ID = "boltons-queue-lifecycle-v5"
WEBSOCKETS_LIFECYCLE_TASK_ID = "repo-medium-002-websockets-byte-budget-lifecycle-v2"
WEBSOCKETS_LIFECYCLE_DRAFT_ID = "websockets-byte-budget-lifecycle-v2"
WEBSOCKETS_LIFECYCLE_V3_TASK_ID = "repo-medium-002-websockets-byte-budget-lifecycle-v3"
WEBSOCKETS_LIFECYCLE_V3_DRAFT_ID = "websockets-byte-budget-lifecycle-v3"
WEBSOCKETS_LIFECYCLE_V4_TASK_ID = "repo-medium-002-websockets-byte-budget-lifecycle-v4"
WEBSOCKETS_LIFECYCLE_V4_DRAFT_ID = "websockets-byte-budget-lifecycle-v4"
WEBSOCKETS_LIFECYCLE_V5_TASK_ID = "repo-medium-002-websockets-byte-budget-lifecycle-v5"
WEBSOCKETS_LIFECYCLE_V5_DRAFT_ID = "websockets-byte-budget-lifecycle-v5"
TINYDB_LIFECYCLE_V3_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v3"
TINYDB_LIFECYCLE_V3_DRAFT_ID = "tinydb-transaction-lifecycle-v3"
TINYDB_LIFECYCLE_V4_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v4"
TINYDB_LIFECYCLE_V4_DRAFT_ID = "tinydb-transaction-lifecycle-v4"
TINYDB_LIFECYCLE_V5_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v5"
TINYDB_LIFECYCLE_V5_DRAFT_ID = "tinydb-transaction-lifecycle-v5"
TINYDB_LIFECYCLE_V6_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v6"
TINYDB_LIFECYCLE_V6_DRAFT_ID = "tinydb-transaction-lifecycle-v6"
TINYDB_LIFECYCLE_V7_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v7"
TINYDB_LIFECYCLE_V7_DRAFT_ID = "tinydb-transaction-lifecycle-v7"
TINYDB_LIFECYCLE_V8_TASK_ID = "repo-hard-001-tinydb-transaction-lifecycle-v8"
TINYDB_LIFECYCLE_V8_DRAFT_ID = "tinydb-transaction-lifecycle-v8"
WEBSOCKETS_CORE_TASK_ID = "repo-medium-002-websockets-byte-budget-lifecycle-v1"
# A lifecycle draft is an ordered list of stages. The two historical stages keep
# their file names; every later stage is ``stage3``, ``stage4``, ... A registry
# entry declares extra stages with ``"stages": lifecycle_stage_names(n)``; an
# entry without ``stages`` has exactly the two historical stages.
LIFECYCLE_BASE_STAGES = ("initial", "future")
_EXTRA_STAGE = re.compile(r"stage([3-9]|[1-9][0-9]+)")


def is_lifecycle_stage_name(name: object) -> TypeGuard[str]:
    """Whether ``name`` is a syntactically valid lifecycle stage name."""
    return isinstance(name, str) and (
        name in LIFECYCLE_BASE_STAGES or _EXTRA_STAGE.fullmatch(name) is not None
    )


def lifecycle_stage_names(count: int) -> tuple[str, ...]:
    """The ordered stage names of a lifecycle with ``count`` (>= 2) stages."""
    if count < len(LIFECYCLE_BASE_STAGES):
        raise ValueError("a lifecycle draft has at least two stages")
    return LIFECYCLE_BASE_STAGES + tuple(
        f"stage{number}" for number in range(3, count + 1)
    )


def lifecycle_stage_sequence(stage: str) -> int:
    """The one-based position of a stage in every lifecycle that declares it."""
    if not is_lifecycle_stage_name(stage):
        raise ValueError(f"unknown lifecycle stage {stage!r}")
    if stage in LIFECYCLE_BASE_STAGES:
        return LIFECYCLE_BASE_STAGES.index(stage) + 1
    return int(stage.removeprefix("stage"))


def lifecycle_check_name(stage: str) -> str:
    """The grading check name that runs one stage's verifier.

    The two historical stages keep ``behavioral`` and ``future_behavioral``.
    """
    lifecycle_stage_sequence(stage)
    if stage == "initial":
        return "behavioral"
    return f"{stage}_behavioral"


@dataclass(frozen=True, slots=True)
class LifecycleStageFiles:
    """Package-relative files and record shape of one lifecycle stage."""

    stage_record: str
    verifier_record: str
    verifier_path: str
    stage_kinds: tuple[str, ...]
    visibility: str
    prompt_path: str
    patch_path: str


def lifecycle_stage_files(stage: str) -> LifecycleStageFiles:
    """Where one stage keeps its prompt, verifier, patch and identity records."""
    sequence = lifecycle_stage_sequence(stage)
    if stage == "initial":
        return LifecycleStageFiles(
            "metadata/stage-initial.json",
            "metadata/verifier-visible.json",
            "evaluator/initial/test_task.py",
            ("initial",),
            "visible",
            "visible/TASK.md",
            "evaluator/stages/initial.patch",
        )
    if stage == "future":
        return LifecycleStageFiles(
            "metadata/stage-future.json",
            "metadata/verifier-sealed.json",
            "evaluator/future/test_task.py",
            ("future_change", "future"),
            "sealed",
            "sealed/FUTURE_TASK.md",
            "evaluator/stages/future.patch",
        )
    return LifecycleStageFiles(
        f"metadata/stage-{stage}.json",
        f"metadata/verifier-{stage}.json",
        f"evaluator/{stage}/test_task.py",
        ("future_change",),
        "sealed",
        f"sealed/STAGE{sequence}_TASK.md",
        f"evaluator/stages/{stage}.patch",
    )


LIFECYCLE_DRAFTS: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        BOLTONS_LIFECYCLE_TASK_ID: MappingProxyType(
            {
                "draft_id": BOLTONS_LIFECYCLE_DRAFT_ID,
                "difficulty": "simple",
                "manifest_digest": "sha256:1f13a50fc315bd860874e5716d870f130003f2c550e0c45ad8f26f1eabc946d9",
                "predecessor_task_id": "repo-simple-001-boltons-queue-compaction",
                "source": "archive",
                # Doctests execute from candidate modules; only the upstream
                # tests directory is a pristine-restored regression oracle. The
                # driver's evaluator ini replaces upstream pyproject settings, so
                # upstream's doctest flags are restated here.
                "regression_tests": (
                    (
                        "--override-ini=doctest_optionflags=ALLOW_UNICODE ELLIPSIS"
                        " IGNORE_EXCEPTION_DETAIL NORMALIZE_WHITESPACE"
                    ),
                    "--doctest-modules",
                    "boltons",
                    "tests",
                ),
                "protected_roots": ("tests",),
            }
        ),
        # Reviewed successor of the graded v2 draft: same source, prompts,
        # references and negatives; the sealed verifier stops grading
        # backend-failure behavior the future prompt waives.
        BOLTONS_LIFECYCLE_V3_TASK_ID: MappingProxyType(
            {
                "draft_id": BOLTONS_LIFECYCLE_V3_DRAFT_ID,
                "difficulty": "simple",
                "manifest_digest": "sha256:62c646db67d230bbf6a762c01ec0e4e1b3a672bdc4adccf3754394a1ac2f1431",
                "predecessor_task_id": BOLTONS_LIFECYCLE_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    (
                        "--override-ini=doctest_optionflags=ALLOW_UNICODE ELLIPSIS"
                        " IGNORE_EXCEPTION_DETAIL NORMALIZE_WHITESPACE"
                    ),
                    "--doctest-modules",
                    "boltons",
                    "tests",
                ),
                "protected_roots": ("tests",),
            }
        ),
        BOLTONS_LIFECYCLE_V4_TASK_ID: MappingProxyType(
            {
                "draft_id": BOLTONS_LIFECYCLE_V4_DRAFT_ID,
                "difficulty": "simple",
                "manifest_digest": "sha256:5d47d7a418ed6e40aa7917f43d70530438a1f1978fecd64eb421cbfc07e1882f",
                "predecessor_task_id": BOLTONS_LIFECYCLE_V3_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    (
                        "--override-ini=doctest_optionflags=ALLOW_UNICODE ELLIPSIS"
                        " IGNORE_EXCEPTION_DETAIL NORMALIZE_WHITESPACE"
                    ),
                    "--doctest-modules",
                    "boltons",
                    "tests",
                ),
                "protected_roots": ("tests",),
            }
        ),
        BOLTONS_LIFECYCLE_V5_TASK_ID: MappingProxyType(
            {
                "draft_id": BOLTONS_LIFECYCLE_V5_DRAFT_ID,
                "difficulty": "simple",
                "manifest_digest": "sha256:f6a785562ef233b01cf87cb13e1fdba98a6c7c125431003c789fd02b3c86f4e7",
                "predecessor_task_id": BOLTONS_LIFECYCLE_V4_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    (
                        "--override-ini=doctest_optionflags=ALLOW_UNICODE ELLIPSIS"
                        " IGNORE_EXCEPTION_DETAIL NORMALIZE_WHITESPACE"
                    ),
                    "--doctest-modules",
                    "boltons",
                    "tests",
                ),
                "protected_roots": ("tests",),
            }
        ),
        WEBSOCKETS_LIFECYCLE_TASK_ID: MappingProxyType(
            {
                "draft_id": WEBSOCKETS_LIFECYCLE_DRAFT_ID,
                "difficulty": "medium",
                "manifest_digest": "sha256:76575279e86aa413193f364560b1082ce2e062dfac2affc66fba4e99b6ee0422",
                "predecessor_task_id": WEBSOCKETS_CORE_TASK_ID,
                # The raw archive contains symlinks; grading reuses the core
                # package's reviewed regular-file projection of the same snapshot.
                "source": "core-derived",
                "core_task_id": WEBSOCKETS_CORE_TASK_ID,
                "regression_tests": (
                    "tests/asyncio/test_messages.py",
                    "tests/sync/test_messages.py",
                    "tests/test_protocol.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        # Reviewed successor of the graded v2 draft: same source, references
        # and evaluators; only the agent-visible prompts are clarified.
        WEBSOCKETS_LIFECYCLE_V3_TASK_ID: MappingProxyType(
            {
                "draft_id": WEBSOCKETS_LIFECYCLE_V3_DRAFT_ID,
                "difficulty": "medium",
                "manifest_digest": "sha256:bab7211bc3da48b88c19cad9ab57fb78b075645302bca613d0a18ba33f90bc5f",
                "predecessor_task_id": WEBSOCKETS_LIFECYCLE_TASK_ID,
                "source": "core-derived",
                "core_task_id": WEBSOCKETS_CORE_TASK_ID,
                "regression_tests": (
                    "tests/asyncio/test_messages.py",
                    "tests/sync/test_messages.py",
                    "tests/test_protocol.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        WEBSOCKETS_LIFECYCLE_V4_TASK_ID: MappingProxyType(
            {
                "draft_id": WEBSOCKETS_LIFECYCLE_V4_DRAFT_ID,
                "difficulty": "medium",
                "manifest_digest": "sha256:966417edbc75f22b8bfdab76c981a6deb05ddf8bc14a8179efd78d4290ae8543",
                "predecessor_task_id": WEBSOCKETS_LIFECYCLE_V3_TASK_ID,
                "source": "core-derived",
                "core_task_id": WEBSOCKETS_CORE_TASK_ID,
                "regression_tests": (
                    "tests/asyncio/test_messages.py",
                    "tests/sync/test_messages.py",
                    "tests/test_protocol.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        WEBSOCKETS_LIFECYCLE_V5_TASK_ID: MappingProxyType(
            {
                "draft_id": WEBSOCKETS_LIFECYCLE_V5_DRAFT_ID,
                "difficulty": "medium",
                "manifest_digest": "sha256:8b4889826da43c61f1e657206fdaeb3eab66b4afef397cdd35898029fc31389a",
                "predecessor_task_id": WEBSOCKETS_LIFECYCLE_V4_TASK_ID,
                "source": "core-derived",
                "core_task_id": WEBSOCKETS_CORE_TASK_ID,
                "regression_tests": (
                    "tests/asyncio/test_messages.py",
                    "tests/sync/test_messages.py",
                    "tests/test_protocol.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        TINYDB_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": TINYDB_MANIFEST_DIGEST,
                "predecessor_task_id": "repo-hard-001-tinydb-transactions",
                "source": "draft",
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        # Reviewed successor of the graded v2 draft: same pinned archive,
        # stage-1-only initial references and one added sealed test.
        TINYDB_LIFECYCLE_V3_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_LIFECYCLE_V3_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": "sha256:d49737340ce247e6350a9e3ed0e5e358434be781ccdb832ccbebd31cd3425dd5",
                "predecessor_task_id": TINYDB_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        # Reviewed successor of the graded v3 draft: same archive, stage
        # patches and sealed prompt. The stage-1 prompt names db.tables()
        # read-your-writes and neither verifier counts a failed commit's writes.
        TINYDB_LIFECYCLE_V4_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_LIFECYCLE_V4_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": "sha256:aa442f217fff57794877197a1b0cd3ce6aa34656a11dd561a9f10c03725b435e",
                "predecessor_task_id": TINYDB_LIFECYCLE_V3_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        TINYDB_LIFECYCLE_V5_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_LIFECYCLE_V5_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": "sha256:692f41adce5d0aca7075ea962f267256dbc65620e99247d1aaa58240fc188343",
                "predecessor_task_id": TINYDB_LIFECYCLE_V4_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        TINYDB_LIFECYCLE_V6_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_LIFECYCLE_V6_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": "sha256:25800e3936c446af8ace71cbbfa8ee98e5aabd5efeb04bd4e3b3e4fb499bb105",
                "predecessor_task_id": TINYDB_LIFECYCLE_V5_TASK_ID,
                "source": "archive",
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        # Four cumulative stages: v5's two, then savepoints and commit callbacks.
        TINYDB_LIFECYCLE_V7_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_LIFECYCLE_V7_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": "sha256:a28e5618e8d0f25399beb6e535a05cbe647c22c9b1500c2b41241069ac1451bf",
                "predecessor_task_id": TINYDB_LIFECYCLE_V5_TASK_ID,
                "source": "archive",
                "stages": lifecycle_stage_names(4),
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        TINYDB_LIFECYCLE_V8_TASK_ID: MappingProxyType(
            {
                "draft_id": TINYDB_LIFECYCLE_V8_DRAFT_ID,
                "difficulty": "hard",
                "manifest_digest": "sha256:b19f4d4dfdda12de00578f72c4ef29c2f7051b8bda8c3e952a2f7ed8d659fa6e",
                "predecessor_task_id": TINYDB_LIFECYCLE_V7_TASK_ID,
                "source": "archive",
                "stages": lifecycle_stage_names(4),
                "regression_tests": (
                    "tests/test_middlewares.py",
                    "tests/test_operations.py",
                    "tests/test_queries.py",
                    "tests/test_storages.py",
                    "tests/test_tables.py",
                    "tests/test_tinydb.py",
                    "tests/test_utils.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
    }
)
LIFECYCLE_TASK_IDS = frozenset(LIFECYCLE_DRAFTS)
# Offline authoring must not add a task to CLI discovery or live dispatch.
MARSHMALLOW_TASK_ID = "repo-medium-001-marshmallow-aliases-lifecycle-v1"
MARSHMALLOW_V2_TASK_ID = "repo-medium-001-marshmallow-aliases-lifecycle-v2"
MARSHMALLOW_TASK_IDS = frozenset({MARSHMALLOW_TASK_ID, MARSHMALLOW_V2_TASK_ID})
TINYDB_PAGES_TASK_ID = "repo-medium-002-tinydb-report-pages-lifecycle-v1"
CLICK_ALIASES_TASK_ID = "repo-medium-003-click-command-aliases-lifecycle-v1"
RICH_FORMATTING_TASK_ID = "repo-medium-004-rich-conditional-formatting-lifecycle-v1"
_EARLY_PILOTS: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        RICH_FORMATTING_TASK_ID: MappingProxyType(
            {
                "draft_id": "rich-conditional-formatting-lifecycle-v1",
                "difficulty": "medium",
                "manifest_digest": "sha256:a92386f3164b44ba18e3809e8b7a5bd0674adde2383635bbfa5fa3a01be9b041",
                "predecessor_task_id": None,
                "source": "archive",
                "regression_tests": (
                    "tests/test_rule_in_table.py",
                    "tests/test_style.py",
                    "tests/test_styled.py",
                    "tests/test_table.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        CLICK_ALIASES_TASK_ID: MappingProxyType(
            {
                "draft_id": "click-command-aliases-lifecycle-v1",
                "difficulty": "medium",
                "manifest_digest": "sha256:c8515e3ac44bce45f939471aaf19d2e372e59b2d0235cb503aabb86cff228530",
                "predecessor_task_id": None,
                "source": "archive",
                "license_path": "LICENSE.txt",
                # Upstream marks nested groups in chains as an unconditional xfail.
                "regression_tests": (
                    "--deselect=tests/test_chain.py::test_group_chaining",
                    "tests/test_commands.py",
                    "tests/test_chain.py",
                    "tests/test_shell_completion.py",
                    "tests/test_context.py",
                    "tests/test_normalization.py",
                    "tests/test_command_decorators.py",
                ),
                "protected_roots": ("tests",),
            }
        ),
        TINYDB_PAGES_TASK_ID: MappingProxyType(
            {
                "draft_id": "tinydb-report-pages-lifecycle-v1",
                "difficulty": "medium",
                "manifest_digest": "sha256:138030f0eb895b44dc5d7e8cc15e7d60f99d3f7efb545028ead4a965513dcdc9",
                "predecessor_task_id": None,
                "source": "archive",
                "regression_tests": LIFECYCLE_DRAFTS[TINYDB_LIFECYCLE_V8_TASK_ID][
                    "regression_tests"
                ],
                "protected_roots": ("tests",),
            }
        ),
    }
    | {
        task_id: MappingProxyType(
            {
                "draft_id": task_id.removeprefix("repo-medium-001-"),
                "difficulty": "medium",
                "manifest_digest": manifest,
                "predecessor_task_id": predecessor,
                "source": "archive",
                # CQB supplies its own pytest.ini. Match the upstream runtime suite;
                # mypy_test_cases contains static type-checking examples only.
                "regression_tests": ("--ignore=tests/mypy_test_cases", "tests"),
                "protected_roots": (
                    "tests",
                    "simplejson",
                    "simplejson.py",
                    "src/simplejson",
                    "src/simplejson.py",
                ),
            }
        )
        for task_id, manifest, predecessor in (
            (
                MARSHMALLOW_TASK_ID,
                "sha256:34deb80dbf1c60b7f2556dfbac796ea226351e7ea2e4a035c3d0e5090d442894",
                None,
            ),
            (
                MARSHMALLOW_V2_TASK_ID,
                "sha256:fef372e2425ca93f57c8016d20ac8bb838fdda49017cd350291f28da5bcd6c92",
                MARSHMALLOW_TASK_ID,
            ),
        )
    }
)
STUDY06_TASKS = MappingProxyType(
    {
        "tinydb": "repo-medium-002-tinydb-report-pages-lifecycle-v2",
        "click": "repo-medium-003-click-command-aliases-lifecycle-v2",
        "rich": "repo-medium-004-rich-conditional-formatting-lifecycle-v2",
        "websockets": "repo-medium-005-websockets-header-overlay-lifecycle-v1",
        "h11": "repo-medium-006-h11-strict-trailer-lifecycle-v2",
    }
)


def _study06_entry(name: str, sha: str, source: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(
        {
            **source,
            "draft_id": STUDY06_TASKS[name].split("-", 3)[3],
            "difficulty": "medium",
            "manifest_digest": "sha256:" + sha,
            "predecessor_task_id": None,
            "stages": lifecycle_stage_names(3),
        }
    )


_PRE_AUDIT_LIFECYCLES: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        **_EARLY_PILOTS,
        STUDY06_TASKS["tinydb"]: _study06_entry(
            "tinydb",
            "776be9b1b0d268c510bff7ebecab35441d67326537dc878a9cb5746310138f9d",
            _EARLY_PILOTS[TINYDB_PAGES_TASK_ID],
        ),
        STUDY06_TASKS["click"]: _study06_entry(
            "click",
            "6eaec75fc5ba8baf254696a0c598070342eafd97710318044ce3cac5703d8b05",
            _EARLY_PILOTS[CLICK_ALIASES_TASK_ID],
        ),
        STUDY06_TASKS["rich"]: _study06_entry(
            "rich",
            "ae051d0ccc9eee70dc1ea926fd614ce8560140bd759af34d784c2f4e0a17983c",
            _EARLY_PILOTS[RICH_FORMATTING_TASK_ID],
        ),
        STUDY06_TASKS["websockets"]: _study06_entry(
            "websockets",
            "6ba7e0c65436f26783d158792734f7d1662788d32eb280ab4cea345e36a28310",
            {
                **LIFECYCLE_DRAFTS[WEBSOCKETS_LIFECYCLE_V5_TASK_ID],
                "regression_tests": (
                    "tests/test_datastructures.py",
                    "tests/test_headers.py",
                    "tests/test_http11.py",
                ),
            },
        ),
        "repo-medium-005-websockets-header-overlay-lifecycle-v2": MappingProxyType(
            {
                **LIFECYCLE_DRAFTS[WEBSOCKETS_LIFECYCLE_V5_TASK_ID],
                "draft_id": "websockets-header-overlay-lifecycle-v2",
                "difficulty": "medium",
                "manifest_digest": "sha256:c110ae960f3307bb83e0e367b1236ba968082fe06b84305459b3d9a45423324e",
                "predecessor_task_id": STUDY06_TASKS["websockets"],
                "stages": lifecycle_stage_names(3),
                "regression_tests": (
                    "tests/test_datastructures.py",
                    "tests/test_headers.py",
                    "tests/test_http11.py",
                ),
            }
        ),
        STUDY06_TASKS["h11"]: _study06_entry(
            "h11",
            "81cdbc56c4edf81b723403ff3f54ae09768481c196486eba45dd5815a0a6882d",
            {
                "source": "archive",
                "license_path": "LICENSE.txt",
                "protected_roots": ("h11/tests",),
                "regression_tests": ("h11/tests",),
            },
        ),
    }
)

# Public tasks whose Harbor build and agent run use the static no-network Docker
# environment (offline-build marker, no egress-control sidecar).
STATIC_NO_NETWORK_TASK_IDS = frozenset(
    {TINYDB_TASK_ID, BABEL_TASK_ID, *LIFECYCLE_TASK_IDS}
)


_AUDITED_MANIFESTS = {
    "tinydb": "ee39e6e1eaeeea028162080d38da5e8b71bb8764e5e07346d4dcedb11db88f77",
    "click": "59c8b27b2b08af1197b192da8645718a333d341ebeb841bb60e256691045efcc",
    "rich": "8bf01a7e9d40e24afdf6dae276959c3f35fe5f0efbaa325f1b46da0f9c3930aa",
    "websockets": "05b56affaf180095275ef5adb794df9412a0a877e474ee9e499a858e404fbb71",
    "h11": "962d61b7924fa74f85dc99200b21126e1d6b0bde758a79eb333dc9c39a0d09fb",
}


def _audited_lifecycles() -> dict[str, Mapping[str, Any]]:
    entries = {}
    for name, sha in _AUDITED_MANIFESTS.items():
        stem = STUDY06_TASKS[name].rsplit("-v", 1)[0]
        predecessor = f"{stem}-v2"
        entries[f"{stem}-v3"] = MappingProxyType(
            {
                **_PRE_AUDIT_LIFECYCLES[predecessor],
                "draft_id": stem.split("-", 3)[3] + "-v3",
                "manifest_digest": "sha256:" + sha,
                "predecessor_task_id": predecessor,
            }
        )
    return entries


AUTHORING_ONLY_LIFECYCLES: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {**_PRE_AUDIT_LIFECYCLES, **_audited_lifecycles()}
)


def lifecycle_stages(task_id: str) -> tuple[str, ...]:
    """The ordered stage names a registered lifecycle draft declares."""
    entry = LIFECYCLE_DRAFTS.get(task_id) or AUTHORING_ONLY_LIFECYCLES.get(task_id)
    if entry is None:
        raise ValueError("unknown lifecycle draft task")
    stages = tuple(entry.get("stages", LIFECYCLE_BASE_STAGES))
    if len(stages) < len(LIFECYCLE_BASE_STAGES) or stages != lifecycle_stage_names(
        len(stages)
    ):
        raise ValueError("lifecycle draft stage declaration is malformed")
    return stages


@dataclass(frozen=True, slots=True)
class LifecycleStage:
    """One digest-bound stage verifier of a lifecycle draft."""

    stage: str
    stage_id: str
    verifier_id: str
    verifier_path: str
    verifier: bytes


@dataclass(frozen=True, slots=True)
class LifecycleDraft:
    """Validated N-stage draft: pristine source plus per-stage verifiers."""

    task_id: str
    draft_id: str
    package_root: Path
    manifest: Mapping[str, Any]
    manifest_digest: str
    task_digest: str
    source_commit: str
    source_files: Mapping[str, bytes]
    stages: Mapping[str, LifecycleStage]
    regression_tests: tuple[str, ...]
    protected_roots: tuple[str, ...]
    initial_input_paths: tuple[str, ...]
    sealed_paths: tuple[str, ...]


def _lifecycle_regular_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("lifecycle draft package must not contain symlinks")
        relative = path.relative_to(root).as_posix()
        if path.is_file() and relative != "draft.json":
            files[relative] = path
    return files


def _lifecycle_record(root: Path, relative: str, kind: str) -> dict[str, Any]:
    from codequalitybench.identity import verify_identity

    value = json.loads((root / relative).read_bytes(), object_pairs_hook=_unique)
    if not isinstance(value, dict) or not verify_identity(value, expected_kind=kind):
        raise ValueError(f"lifecycle draft {kind} identity is not canonical")
    return value


def _lifecycle_source(
    repository: Path,
    task_id: str,
    entry: Mapping[str, Any],
    manifest: Mapping[str, Any],
) -> tuple[dict[str, bytes], str]:
    upstream = manifest.get("upstream")
    if not isinstance(upstream, dict):
        raise TypeError("lifecycle draft upstream identity is missing")
    if entry["source"] == "draft":
        draft = load_draft_task(repository, task_id)
        if draft.source_commit != upstream.get("commit"):
            raise ValueError("lifecycle draft source commit mismatch")
        return dict(draft.source_files), draft.source_commit
    if entry["source"] == "core-derived":
        from codequalitybench.repository_tasks import REPOSITORY_TASKS, load_task

        core_id = entry["core_task_id"]
        core = next(item for item in REPOSITORY_TASKS if item["id"] == core_id)
        identity = manifest.get("identity")
        if (
            core["upstream_commit"] != upstream.get("commit")
            or core["upstream_archive_digest"] != upstream.get("archive_digest")
            or core["derived_archive_digest"] != manifest.get("derived_archive_digest")
            or not isinstance(identity, dict)
            or core["derived_snapshot_id"] != identity.get("snapshot_id")
        ):
            raise ValueError("lifecycle draft derived source identity mismatch")
        task, files = load_task(repository, core_id)
        return files, str(task["upstream"]["commit"])
    package = repository / "benchmarks/repository-task-drafts" / entry["draft_id"]
    archive = (package / "visible/upstream.tar.gz").read_bytes()
    if digest(archive) != upstream.get("archive_digest"):
        raise ValueError("lifecycle draft archive digest mismatch")
    files = inspect_archive(archive, str(upstream.get("archive_prefix")))
    license_bytes = (package / "visible/LICENSE.upstream").read_bytes()
    if files.get(entry.get("license_path", "LICENSE")) != license_bytes:
        raise ValueError("lifecycle draft license does not match source")
    return files, str(upstream["commit"])


def load_lifecycle_draft(repository: Path, task_id: str) -> LifecycleDraft:
    """Validate one N-stage draft package and bind every stage verifier.

    Reads bytes only; no upstream, evaluator, reference or sealed code runs.
    """
    entry = LIFECYCLE_DRAFTS.get(task_id) or AUTHORING_ONLY_LIFECYCLES.get(task_id)
    if entry is None:
        raise ValueError("unknown lifecycle draft task")
    package = repository / "benchmarks/repository-task-drafts" / entry["draft_id"]
    if package.is_symlink() or not package.is_dir():
        raise ValueError("lifecycle draft package is unavailable")
    root = package.absolute()
    if root.resolve() != root:
        raise ValueError("lifecycle draft package path is not exact")
    manifest_path = root / "draft.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("lifecycle draft manifest is unavailable")
    manifest_raw = manifest_path.read_bytes()
    if digest(manifest_raw) != entry["manifest_digest"]:
        raise ValueError("lifecycle draft manifest digest mismatch")
    manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
    if (
        not isinstance(manifest, dict)
        or manifest.get("task_id") != task_id
        or manifest.get("draft_id") != entry["draft_id"]
        or manifest.get("status") != "experimental-draft"
        or manifest.get("core_ready") is not False
        or manifest.get("corpus_accepted") is not False
        or manifest.get("predecessor_task_id") != entry["predecessor_task_id"]
    ):
        raise ValueError("lifecycle draft manifest identity mismatch")
    declared = manifest.get("file_digests")
    actual = _lifecycle_regular_files(root)
    if not isinstance(declared, dict) or set(declared) != set(actual):
        raise ValueError("lifecycle draft file inventory mismatch")
    for relative, path in actual.items():
        if declared[relative] != digest(path.read_bytes()):
            raise ValueError(f"lifecycle draft file digest mismatch: {relative}")

    stage_names = lifecycle_stages(task_id)
    stage_files = {name: lifecycle_stage_files(name) for name in stage_names}
    initial_inputs = tuple(manifest.get("initial_input_paths", ()))
    sealed = tuple(manifest.get("sealed_paths", ()))
    if (
        not initial_inputs
        or any(not path.startswith("visible/") for path in initial_inputs)
        or set(initial_inputs) & set(sealed)
        or any(
            path not in sealed
            for name in stage_names[1:]
            for path in (
                stage_files[name].prompt_path,
                stage_files[name].verifier_path,
            )
        )
    ):
        raise ValueError("lifecycle draft stage visibility boundary mismatch")

    identity = manifest.get("identity")
    if not isinstance(identity, dict):
        raise TypeError("lifecycle draft identity is missing")
    stage_ids = identity.get("stage_ids")
    verifier_ids = identity.get("verifier_ids")
    lifecycle_record = _lifecycle_record(
        root, "metadata/lifecycle.json", "task-lifecycle"
    )
    if (
        not isinstance(stage_ids, list)
        or not isinstance(verifier_ids, list)
        or len(stage_ids) != len(stage_names)
        or len(verifier_ids) != len(stage_names)
        or lifecycle_record.get("stage_ids") != stage_ids
    ):
        raise ValueError("lifecycle draft stage count mismatch")
    # Evidence of the visible verifier must never cite sealed material.
    sealed_prefixes = ("sealed/", *(f"evaluator/{name}/" for name in stage_names[1:]))
    stages: dict[str, LifecycleStage] = {}
    for index, stage in enumerate(stage_names):
        files = stage_files[stage]
        record = _lifecycle_record(root, files.stage_record, "lifecycle-stage")
        verifier_record = _lifecycle_record(root, files.verifier_record, "verifier")
        if (
            record.get("stage_kind") not in files.stage_kinds
            or record.get("visibility") != files.visibility
            or record.get("sequence") != index + 1
            or record.get("cumulative") is not True
            or record.get("verifier_id") != verifier_record.get("id")
            or stage_ids[index] != record.get("id")
            or verifier_ids[index] != verifier_record.get("id")
        ):
            raise ValueError(f"lifecycle draft {stage} stage identity mismatch")
        if stage == "initial":
            for item in verifier_record.get("evidence", ()):
                cited = str(item).split("#", 1)[0]
                if cited in sealed or cited.startswith(sealed_prefixes):
                    raise ValueError("initial verifier cites sealed future material")
        stages[stage] = LifecycleStage(
            stage=stage,
            stage_id=str(record["id"]),
            verifier_id=str(verifier_record["id"]),
            verifier_path=files.verifier_path,
            verifier=(root / files.verifier_path).read_bytes(),
        )
    if len({item.verifier for item in stages.values()}) != len(stages):
        raise ValueError("lifecycle draft stage verifiers are not distinct")

    source_files, commit = _lifecycle_source(repository, task_id, entry, manifest)
    regression_tests = tuple(entry["regression_tests"])
    selectors = [item for item in regression_tests if not item.startswith("-")]
    if any(
        selector not in source_files
        and not any(name.startswith(selector + "/") for name in source_files)
        for selector in selectors
    ):
        raise ValueError("lifecycle draft regression selectors are unavailable")
    return LifecycleDraft(
        task_id=task_id,
        draft_id=str(entry["draft_id"]),
        package_root=root,
        manifest=MappingProxyType(manifest),
        manifest_digest=digest(manifest_raw),
        task_digest=digest((root / "metadata/task.json").read_bytes()),
        source_commit=commit,
        source_files=MappingProxyType(source_files),
        stages=MappingProxyType(stages),
        regression_tests=regression_tests,
        protected_roots=tuple(entry["protected_roots"]),
        initial_input_paths=initial_inputs,
        sealed_paths=sealed,
    )
