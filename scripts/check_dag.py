#!/usr/bin/env python3
"""Verify AGENTS.md Article III.3 strictly acyclic inter-project dependency boundaries.

Rules enforced via `cargo metadata --no-deps`:
1. `cordon`, `weir`, `telepane`, `workgraph`, `ferry`, `tallier`, and `agent-runtime` crates
   must have ZERO dependencies (normal, dev, or build) on any other sub-project.
2. Core `waybook` crates (`waybook-spec`, `waybook-runtime`, `waybook-eval`,
   `waybook-store`, `waybook-cli`) must have ZERO dependencies on `cordon`,
   `waybook-cordon`, `weir`, `telepane`, `workgraph`, `ferry`, or `tallier`.
3. Only the optional adapter crate `waybook-cordon` may bridge `waybook` and
   `cordon` (`cordon-core`).
4. The workspace internal crate dependency graph must be strictly acyclic.
"""

from __future__ import annotations

import collections
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

ISOLATED_PROJECTS = {"cordon", "weir", "telepane", "workgraph", "ferry", "tallier", "agent-runtime"}
WAYBOOK_ADAPTER_CRATES = {"waybook-cordon"}
WAYBOOK_ALLOWED_CORDON_DEPS = {"cordon-core"}


def project_of(manifest_path: str) -> str:
    rel = pathlib.Path(manifest_path).resolve().relative_to(ROOT)
    if len(rel.parts) >= 2 and rel.parts[0] == "projects":
        return rel.parts[1]
    return "root"


def main() -> int:
    proc = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    meta = json.loads(proc.stdout)
    packages = meta.get("packages", [])

    pkg_project: dict[str, str] = {}
    for pkg in packages:
        pkg_project[pkg["name"]] = project_of(pkg["manifest_path"])

    workspace_names = set(pkg_project.keys())
    violations: list[str] = []
    edges: dict[str, set[str]] = {name: set() for name in workspace_names}

    for pkg in packages:
        name = pkg["name"]
        src_proj = pkg_project[name]

        for dep in pkg.get("dependencies", []):
            dep_name = dep["name"]
            if dep_name not in workspace_names:
                continue
            dep_kind = dep.get("kind") or "normal"
            dst_proj = pkg_project[dep_name]

            if dep_kind == "normal":
                edges[name].add(dep_name)

            if src_proj in ISOLATED_PROJECTS:
                if dst_proj != src_proj:
                    violations.append(
                        f"{name} ({src_proj}) has forbidden {dep_kind} dependency "
                        f"on {dep_name} ({dst_proj})"
                    )
            elif src_proj == "waybook":
                if name in WAYBOOK_ADAPTER_CRATES:
                    if dst_proj == "cordon":
                        if dep_name not in WAYBOOK_ALLOWED_CORDON_DEPS:
                            violations.append(
                                f"{name} may only depend on {sorted(WAYBOOK_ALLOWED_CORDON_DEPS)} "
                                f"from cordon, found {dep_name} ({dep_kind})"
                            )
                    elif dst_proj != "waybook":
                        violations.append(
                            f"{name} ({src_proj}) has forbidden {dep_kind} dependency "
                            f"on {dep_name} ({dst_proj})"
                        )
                else:
                    if dst_proj != "waybook" or dep_name in WAYBOOK_ADAPTER_CRATES:
                        violations.append(
                            f"core waybook crate {name} has forbidden {dep_kind} dependency "
                            f"on {dep_name} ({dst_proj})"
                        )

    # Topological sort (Kahn's algorithm) to confirm strict acyclicity.
    in_degree: dict[str, int] = {name: 0 for name in workspace_names}
    reverse_adj: dict[str, list[str]] = collections.defaultdict(list)
    for src, dsts in edges.items():
        for dst in dsts:
            in_degree[src] += 1
            reverse_adj[dst].append(src)

    queue = collections.deque(sorted(n for n, deg in in_degree.items() if deg == 0))
    visited = 0
    while queue:
        node = queue.popleft()
        visited += 1
        for dependent in reverse_adj[node]:
            in_degree[dependent] -= 1
            if in_degree[dependent] == 0:
                queue.append(dependent)

    if visited != len(workspace_names):
        violations.append("workspace internal dependency graph contains a cycle")

    if violations:
        print("Workspace DAG boundary check FAILED:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"Workspace DAG boundary check passed ({len(workspace_names)} crates, strictly acyclic)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
