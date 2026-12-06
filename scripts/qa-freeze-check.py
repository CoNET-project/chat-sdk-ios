#!/usr/bin/env python3
"""Freeze-source gate for chat-sdk-ios (stdlib only, no network).

Reads a git commit (or a directory) and checks it against the identifier list in
scripts/qa-identifier-list.json.

  qa-freeze-check.py --rev <commit> [--config formal|qa] [--list <file>] [--out <json>]
  qa-freeze-check.py --root <dir>   [--config formal|qa] [--list <file>] [--out <json>]

Gate rule: the count of gated hits in the formal configuration must be 0, and the
defines proof must hold. Otherwise the verdict is FAIL and the exit code is 1.

Swift conditional blocks are evaluated for the chosen configuration. A condition
that cannot be evaluated is kept (both branches are scanned), so the gate fails closed.
Report-only paths (tests, QA project, documents) are counted but do not gate.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from subprocess import PIPE

HERE_REL = "scripts/qa-freeze-check.py"
LIST_REL = "scripts/qa-identifier-list.json"


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.run(["git"] + list(args), stdout=PIPE, stderr=PIPE, check=True).stdout.decode().strip()


def files_from_rev(rev):
    commit = git("rev-parse", "--verify", rev + "^{commit}")
    tree = git("rev-parse", commit + "^{tree}")
    ls = subprocess.run(["git", "ls-tree", "-r", "-z", "--full-tree", commit], stdout=PIPE, check=True).stdout
    entries = []
    for rec in ls.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        _mode, typ, sha = meta.decode().split()
        if typ != "blob":
            continue
        entries.append((path.decode("utf-8", "surrogateescape"), sha))
    batch_in = "".join(sha + "\n" for _p, sha in entries).encode()
    out = subprocess.run(["git", "cat-file", "--batch"], input=batch_in, stdout=PIPE, check=True).stdout
    files = {}
    pos = 0
    for path, sha in entries:
        nl = out.index(b"\n", pos)
        header = out[pos:nl].split()
        size = int(header[2])
        data = out[nl + 1:nl + 1 + size]
        pos = nl + 1 + size + 1
        files[path] = (sha, data)
    return commit, tree, files


def files_from_root(root):
    files = {}
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in (".git", ".build", ".swiftpm", "DerivedData")]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            with open(full, "rb") as h:
                data = h.read()
            sha = sha1_hex(b"blob %d\0" % len(data) + data)
            files[rel] = (sha, data)
    return None, None, files


def sha1_hex(data):
    return hashlib.sha1(data).hexdigest()


FUNC_RE = re.compile(r"\b[A-Za-z_]\w*\s*\([^()]*\)")
DIR_RE = re.compile(r"^\s*#\s*(if|elseif|else|endif)\b(.*)$")


def k_and(a, b):
    if a is False or b is False:
        return False
    if a is True and b is True:
        return True
    return None


def k_or(a, b):
    if a is True or b is True:
        return True
    if a is False and b is False:
        return False
    return None


def k_not(a):
    return None if a is None else (not a)


def eval_cond(expr, cfg):
    """Three-valued evaluation of a Swift #if condition. None means unknown."""
    calls = {}

    def repl(m):
        name = "F%d" % len(calls)
        calls[name] = re.sub(r"\s+", "", m.group(0))
        return name

    e = FUNC_RE.sub(repl, expr)
    toks = re.findall(r"&&|\|\||!|\(|\)|[A-Za-z_][A-Za-z0-9_]*|\S", e)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def p_or():
        v = p_and()
        while peek() == "||":
            take()
            v = k_or(v, p_and())
        return v

    def p_and():
        v = p_not()
        while peek() == "&&":
            take()
            v = k_and(v, p_not())
        return v

    def p_not():
        if peek() == "!":
            take()
            return k_not(p_not())
        return p_atom()

    def p_atom():
        t = peek()
        if t is None:
            return None
        if t == "(":
            take()
            v = p_or()
            if peek() == ")":
                take()
            return v
        take()
        if t in calls:
            return cfg["funcs"].get(calls[t])
        if t == "true":
            return True
        if t == "false":
            return False
        if re.match(r"[A-Za-z_]\w*$", t):
            return cfg["macros"].get(t)
        return None

    try:
        v = p_or()
        if pos[0] != len(toks):
            return None
        return v
    except Exception:
        return None


def preprocess_swift(lines, cfg):
    """Return one record per line: text, branch activity, and directive info."""
    out = []
    stack = []
    active = True
    for i, line in enumerate(lines, 1):
        m = DIR_RE.match(line)
        if not m:
            out.append({"no": i, "text": line, "active": active, "directive": None})
            continue
        kw = m.group(1)
        rest = m.group(2).strip()
        val = None
        if kw == "if":
            parent = active
            val = eval_cond(rest, cfg)
            cur = parent and val is not False
            stack.append({"parent": parent, "taken": val is True, "cur": cur})
            active = cur
        elif kw == "elseif":
            top = stack[-1]
            val = eval_cond(rest, cfg)
            cur = top["parent"] and (not top["taken"]) and val is not False
            if val is True:
                top["taken"] = True
            top["cur"] = cur
            active = cur
        elif kw == "else":
            top = stack[-1]
            cur = top["parent"] and (not top["taken"])
            top["cur"] = cur
            top["taken"] = True
            active = cur
        else:
            top = stack.pop() if stack else {"parent": True}
            active = top["parent"]
        out.append({"no": i, "text": line, "active": active, "directive": kw, "cond": rest,
                    "val": val, "branch_active": active})
    return out


def compile_patterns(lst):
    pats = []
    for p in lst["patterns"]:
        pats.append({
            "id": p["id"],
            "category": p["category"],
            "gate": bool(p["gate"]),
            "target": p.get("target", "line"),
            "paths": p.get("paths"),
            "rx": re.compile(p["regex"]),
            "desc": p.get("desc", ""),
        })
    return pats


def run(args):
    # 1. Load source and list
    if args.rev:
        commit, tree, files = files_from_rev(args.rev)
    else:
        commit, tree, files = files_from_root(args.root)
    if args.list:
        with open(args.list, "rb") as h:
            list_bytes = h.read()
        list_origin = "file:" + args.list
    else:
        if LIST_REL not in files:
            print("FAIL: identifier list %s not in the source" % LIST_REL)
            return 1
        list_bytes = files[LIST_REL][1]
        list_origin = LIST_REL
    lst = json.loads(list_bytes.decode("utf-8"))
    cfg = lst["formal_config"] if args.config == "formal" else lst["qa_config"]
    pats = compile_patterns(lst)
    gate_prefixes = lst["gate_prefixes"] + lst.get("gate_prefixes_extra", [])
    gate_files = set(lst["gate_files"])
    exempt = {e["path"]: e["reason"] for e in lst["exempt_files"]}
    exempt_pin = {e["path"]: e["sha256"] for e in lst["exempt_files"] if "sha256" in e}
    exempt_mismatch = []
    defines = lst["defines_proof"]
    forbidden_rx = re.compile(defines["forbidden_define_regex"])
    gate_rx = re.compile(defines["gate_regex"])

    # 2. Scan
    hits = []
    census = []
    by_file = {}
    exempt_report = []
    forbidden_outside = []
    gate_rx_count = 0
    files_scanned = 0
    scope_counts = {"gate": 0, "report": 0, "exempt": 0, "binary_skipped": 0}

    for path in sorted(files):
        sha, data = files[path]
        if path in exempt:
            scope_counts["exempt"] += 1
            got = sha256_hex(data)
            pinned = exempt_pin.get(path)
            if pinned and pinned != got:
                exempt_mismatch.append({"path": path, "pinned": pinned, "found": got})
            exempt_report.append({"path": path, "blob_sha": sha, "sha256": got, "pinned_sha256": pinned,
                                  "reason": exempt[path]})
            continue
        if b"\0" in data[:8000]:
            scope_counts["binary_skipped"] += 1
            continue
        is_gate = (path in gate_files) or any(path.startswith(p) for p in gate_prefixes)
        scope = "gate" if is_gate else "report"
        scope_counts[scope] += 1
        files_scanned += 1
        text = data.decode("utf-8", "replace")

        # defines proof
        if path == defines["allowed_define_file"]:
            gate_rx_count += len(gate_rx.findall(text))
        else:
            for m in forbidden_rx.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                forbidden_outside.append({"path": path, "line": line_no, "scope": scope,
                                          "token": m.group(0)[:80]})

        if path.endswith(".swift") or path == "Package.swift":
            records = preprocess_swift(text.split("\n"), cfg)
        else:
            records = [{"no": i, "text": l, "active": True, "directive": None}
                       for i, l in enumerate(text.split("\n"), 1)]
        # A file counts as formal only if it has active code: a file wholly inside an inactive branch is not in the formal build.
        file_formal = any(r["directive"] is None and r["active"] and r["text"].strip()
                          and not r["text"].lstrip().startswith(("import ", "//"))
                          for r in records)
        base = path.rsplit("/", 1)[-1]
        fstat = by_file.setdefault(path, {"scope": scope, "gate_formal": 0, "gate_tree": 0,
                                          "report_tree": 0, "advisory_formal": 0, "advisory_tree": 0,
                                          "by_cat": {}})
        for p in pats:
            if p["target"] == "basename":
                if p["rx"].search(base):
                    hits.append({"path": path, "line": 0, "active": file_formal, "pattern": p["id"],
                                 "category": p["category"], "token": base, "gate": p["gate"], "scope": scope})
                    if p["gate"] and scope == "gate":
                        fstat["gate_tree"] += 1
                        if file_formal:
                            fstat["gate_formal"] += 1
                            fstat["by_cat"][p["category"]] = fstat["by_cat"].get(p["category"], 0) + 1

        for r in records:
            if r["directive"] is not None:
                if any(p["rx"].search(r["text"]) for p in pats if p["gate"]):
                    census.append({"path": path, "line": r["no"], "directive": r["directive"],
                                   "cond": r.get("cond", ""), "formal_value": r.get("val"),
                                   "branch_active": r["branch_active"]})
                continue
            for p in pats:
                if p["target"] != "line":
                    continue
                if p["paths"] and not any(path == x or path.startswith(x) for x in p["paths"]):
                    continue
                for m in p["rx"].finditer(r["text"]):
                    tok = m.group(0)
                    hits.append({"path": path, "line": r["no"], "active": r["active"], "pattern": p["id"],
                                 "category": p["category"], "token": tok, "gate": p["gate"], "scope": scope,
                                 "text": r["text"].strip()[:160]})
                    if p["gate"]:
                        if scope == "gate":
                            fstat["gate_tree"] += 1
                            if r["active"]:
                                fstat["gate_formal"] += 1
                                fstat["by_cat"][p["category"]] = fstat["by_cat"].get(p["category"], 0) + 1
                        else:
                            fstat["report_tree"] += 1
                    else:
                        if r["active"]:
                            fstat["advisory_formal"] += 1
                        fstat["advisory_tree"] += 1

    # 3. Summaries
    gate_formal = sum(1 for h in hits if h["gate"] and h["scope"] == "gate" and h["active"])
    gate_tree = sum(1 for h in hits if h["gate"] and h["scope"] == "gate")
    report_tree = sum(1 for h in hits if h["gate"] and h["scope"] == "report")
    adv_formal = sum(1 for h in hits if not h["gate"] and h["scope"] == "gate" and h["active"])
    adv_tree = sum(1 for h in hits if not h["gate"] and h["scope"] == "gate")
    by_cat = {}
    for h in hits:
        if h["gate"] and h["scope"] == "gate" and h.get("active", True):
            by_cat[h["category"]] = by_cat.get(h["category"], 0) + 1
    forbidden_gate = [f for f in forbidden_outside if f["scope"] == "gate"]
    # The only allowed definition is the environment gate in Package.swift (0 or 1 occurrences of the gate line).
    # Any other definition of a BEAMIO_* test or QA macro in the gated scope fails the proof.
    defines_ok = (len(forbidden_gate) == 0) and (gate_rx_count <= 1)
    verdict = "PASS" if (gate_formal == 0 and defines_ok and not exempt_mismatch) else "FAIL"

    report = {
        "checker_sha256": sha256_hex(open(os.path.abspath(__file__), "rb").read()),
        "list_origin": list_origin,
        "list_sha256": sha256_hex(list_bytes),
        "mode": "rev" if args.rev else "root",
        "input": args.rev or args.root,
        "commit": commit,
        "tree": tree,
        "config": args.config,
        "verdict": verdict,
        "counts": {
            "gate_formal_hits": gate_formal,
            "gate_tree_hits_including_inactive": gate_tree,
            "report_tree_hits_not_gated": report_tree,
            "advisory_formal_not_gated": adv_formal,
            "advisory_tree_not_gated": adv_tree,
            "files_scanned": files_scanned,
            "scope_counts": scope_counts,
        },
        "gate_formal_by_category": by_cat,
        "defines_proof": {
            "gate_regex_count_in_package_swift": gate_rx_count,
            "forbidden_outside_allowed_file": len(forbidden_outside),
            "forbidden_in_gate_scope": len(forbidden_gate),
            "forbidden_examples": forbidden_outside[:20],
            "ok": defines_ok,
        },
        "exempt_files": exempt_report,
        "exempt_sha_mismatch": exempt_mismatch,
        "by_file": {k: v for k, v in by_file.items() if (v["gate_tree"] or v["report_tree"] or v["advisory_tree"])},
        "census_directives_gated": census,
        "hits": hits,
    }
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as h:
            json.dump(report, h, ensure_ascii=False, indent=1)
    print("checker_sha256=%s" % report["checker_sha256"])
    print("list_sha256=%s (%s)" % (report["list_sha256"], list_origin))
    if commit:
        print("commit=%s tree=%s" % (commit, tree))
    print("config=%s" % args.config)
    print("gate_formal_hits=%d (must be 0)" % gate_formal)
    print("gate_tree_hits_including_inactive=%d" % gate_tree)
    print("report_tree_hits_not_gated=%d" % report_tree)
    print("advisory_formal_not_gated=%d advisory_tree_not_gated=%d" % (adv_formal, adv_tree))
    print("files_scanned=%d scope=%s" % (files_scanned, scope_counts))
    print("gate_formal_by_category=%s" % json.dumps(by_cat, ensure_ascii=False))
    print("defines_proof ok=%s gate_regex_in_package=%d forbidden_outside=%d" %
          (defines_ok, gate_rx_count, len(forbidden_outside)))
    print("gated_directives_in_census=%d" % len(census))
    print("VERDICT=%s" % verdict)
    return 0 if verdict == "PASS" else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--rev", help="git commit to check (read from the object database)")
    src.add_argument("--root", help="directory to check (working tree or extracted archive)")
    ap.add_argument("--config", choices=["formal", "qa"], default="formal")
    ap.add_argument("--list", help="use this identifier list file instead of the one in the source")
    ap.add_argument("--out", help="write the full JSON report here (keep outside the repository)")
    args = ap.parse_args()
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
