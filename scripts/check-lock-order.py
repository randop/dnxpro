#!/usr/bin/env python3
"""Static lock-order review for the dnxpro source tree.

Extracts a lock-acquisition graph from Rust sources: every call to
`.lock()`, `.read()` or `.write()` on a named receiver is a lock node, and
an edge A -> B means "B was acquired while A was held" (lexical brace
scope tracking distinguishes held guards from sequential, already
released ones). DFS cycle detection then reports any acquisition order
that could deadlock, and any same-thread re-acquisition of a
non-reentrant lock.

This is an approximate static pass (regex + brace scopes over
comment/string-stripped source), intended as a review gate alongside the
runtime tests in `tests/deadlock.rs`, not a proof. Engine-internal locks
(Coordinode) are not visible to it; the maintained invariant is that
engine calls made while holding a `src/storage` lock never call back
into dnxpro locks (true today: the engine has no callbacks into `Store`).

Usage:
    scripts/check-lock-order.py [--json] [--graph] [path ...]

Exits 1 when a cycle or self-reacquisition is found, 0 otherwise.
"""

import json
import re
import sys
from pathlib import Path

LOCK_RE = re.compile(
    r"([A-Za-z_][\w]*(?:\s*\.\s*[A-Za-z_][\w]*)*)\s*\.\s*(lock|read|write)\s*\(\s*\)"
)
FN_RE = re.compile(r"\bfn\s+([A-Za-z_][\w]*)")


def strip_comments_and_strings(text: str) -> str:
    """Blank out comments and string/char literals, preserving offsets."""
    out = list(text)
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif ch == "/" and nxt == "*":
            depth = 1
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and depth:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out[i] = out[i + 1] = " "
                    i += 2
                    continue
                if text[i] != "\n":
                    out[i] = " "
                i += 1
        elif ch == '"':
            out[i] = " "
            i += 1
            while i < n:
                if text[i] == "\\":
                    out[i] = " "
                    if i + 1 < n and text[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if text[i] == '"':
                    out[i] = " "
                    i += 1
                    break
                if text[i] != "\n":
                    out[i] = " "
                i += 1
        elif ch == "'":
            # Char literal or lifetime: blank a short 'x' / '\n' only when
            # it closes within 4 chars and is not a lifetime ('a followed
            # by an identifier character is left alone).
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
            else:
                j += 1
            if j < n and text[j] == "'" and (j == i + 2 or text[i + 1] == "\\"):
                for k in range(i, j + 1):
                    out[k] = " "
                i = j + 1
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def normalize_lock(receiver: str) -> str:
    parts = [p.strip() for p in receiver.split(".") if p.strip()]
    if parts and parts[0] in ("self", "context", "this"):
        parts = parts[1:]
    if not parts:
        return receiver.strip()
    # Keep the last two components: distinguishes `shared.dataset` from a
    # plain local `dataset`, while `self.inner` and `store.inner` agree.
    return ".".join(parts[-2:])


def analyze_file(path: Path):
    raw = path.read_text(encoding="utf-8", errors="replace")
    text = strip_comments_and_strings(raw)
    collapsed = re.sub(r"\s+", " ", text)

    lock_events = []  # (pos, name, fn_name)
    fn_at = [(m.start(), m.group(1)) for m in FN_RE.finditer(collapsed)]

    def fn_for(pos):
        current = "<module>"
        for start, name in fn_at:
            if start <= pos:
                current = name
            else:
                break
        return current

    for m in LOCK_RE.finditer(collapsed):
        lock_events.append((m.start(), normalize_lock(m.group(1)), fn_for(m.start())))

    edges = {}  # (src, dst) -> set of "file:fn"
    self_loops = []

    # Single sweep over braces, lock events and statement ends.
    scopes = [[]]  # persistent (let-bound) locks per brace scope
    temp_locks = set()  # temporary guards, live until ';'
    events = []
    for i, ch in enumerate(collapsed):
        if ch in "{};":
            events.append((i, ch, None))
    for pos, name, fn_name in lock_events:
        events.append((pos, "lock", (name, fn_name)))
    for m in re.finditer(r"(?<![\w.])(?:std::mem::|core::mem::)?drop\s*\(\s*(\w+)\s*\)\s*;", collapsed):
        events.append((m.start(), "drop", m.group(1)))
    events.sort(key=lambda e: e[0])

    def active_locks():
        active = set(temp_locks)
        for scope in scopes:
            active.update(lock for _, lock in scope)
        return active

    for pos, kind, payload in events:
        if kind == "{":
            scopes.append([])
        elif kind == "drop":
            for scope in reversed(scopes):
                if any(guard == payload for guard, _ in scope):
                    for i in range(len(scope) - 1, -1, -1):
                        if scope[i][0] == payload:
                            scope.pop(i)
                            break
                    break
        elif kind == "}":
            temp_locks.clear()
            if len(scopes) > 1:
                scopes.pop()
        elif kind == ";":
            temp_locks.clear()
        else:
            name, fn_name = payload
            held = active_locks()
            if name in held:
                self_loops.append((name, fn_name, str(path)))
            for other in held:
                if other != name:
                    edges.setdefault((other, name), set()).add(f"{path}:{fn_name}")
            # Classify: a let-bound guard lives to the end of its brace
            # scope; a bare temporary guard lives to the end of the
            # statement. A let binding whose chain immediately extracts a
            # clone/to_owned value is a temporary, not a held guard.
            boundary = max(
                collapsed.rfind(";", 0, pos),
                collapsed.rfind("{", 0, pos),
                collapsed.rfind("}", 0, pos),
            )
            segment = collapsed[boundary + 1:pos]
            chain = collapsed[pos:].split(";")[0]
            let_bound = re.search(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=", segment)
            binds_guard = bool(re.search(r"\.(?:expect|unwrap\w*)\([^()]*\)\s*$", chain))
            if let_bound and binds_guard:
                scopes[-1].append((let_bound.group(1), name))
            else:
                temp_locks.add(name)
    return edges, self_loops


def find_cycles(edges):
    graph = {}
    for src, dst in edges:
        graph.setdefault(src, set()).add(dst)
    cycles = []
    visited = set()
    stack = []

    def dfs(node):
        visited.add(node)
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt in stack:
                idx = stack.index(nxt)
                cycles.append(stack[idx:] + [nxt])
            elif nxt not in visited:
                dfs(nxt)
        stack.pop()

    for node in sorted(graph):
        if node not in visited:
            dfs(node)
    return cycles


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    flags = {a for a in argv[1:] if a.startswith("--")}
    roots = [Path(a) for a in args] or [Path(__file__).resolve().parents[1] / "src"]
    files = []
    for root in roots:
        if not root.exists():
            raise SystemExit(f"missing input: {root}")
        if root.is_file() and root.suffix == ".rs":
            files.append(root)
        else:
            files.extend(sorted(root.rglob("*.rs")))
    if not files:
        raise SystemExit("no Rust source files selected")
    all_edges = {}
    all_self = []
    for f in files:
        edges, self_loops = analyze_file(f)
        for key, where in edges.items():
            all_edges.setdefault(key, set()).update(where)
        all_self.extend(self_loops)

    cycles = find_cycles(all_edges)
    if "--json" in flags:
        print(json.dumps({
            "edges": [
                {"from": s, "to": d, "where": sorted(w)}
                for (s, d), w in sorted(all_edges.items())
            ],
            "self_loops": [
                {"lock": n, "fn": fn, "file": f} for n, fn, f in all_self
            ],
            "cycles": cycles,
        }, indent=2))
    else:
        if "--graph" in flags:
            for (src, dst), where in sorted(all_edges.items()):
                print(f"{src} -> {dst}   ({', '.join(sorted(where))})")
        for name, fn, f in all_self:
            print(f"SELF-REACQUIRE: {name} in {f}:{fn} (non-reentrant lock acquired twice)")
        for cycle in cycles:
            print("CYCLE: " + " -> ".join(cycle))
        if all_edges:
            print(f"forbidden nested acquisitions: {len(all_edges)}")
        elif not all_self:
            print(f"lock-order OK: {len(all_edges)} acquisition edges, no cycles "
                  f"({len(files)} files scanned)")
    return 1 if all_edges or all_self else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
