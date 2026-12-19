#!/usr/bin/env python3
"""Fail-closed frozen-source gate for chat-sdk-ios (Python standard library only).

Usage: qa-freeze-check.py --root DIRECTORY
All policy inputs are read only from scripts/ in the checked tree.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
import re
import subprocess
import sys

EXPECTED_PINS_SHA256 = 'a2f8f813e7aa25efdce7f0a98b601e481f855d189574fd18f0ad7182add97f59'  # Set only by scripts/gen-freeze-pins.py --mode repin.
POLICY_FILES = {
    "scripts/qa-identifier-list.json": "qa_identifier_list_sha256",
    "scripts/qa-freeze-baseline.json": "baseline_sha256",
    "scripts/public-api-allowlist.json": "public_api_allowlist_sha256",
    "scripts/opus-upstream-manifest.json": "opus_upstream_manifest_sha256",
}
OPUS_ROOT = "Sources/CVoiceOpus/opus/"
OPUS_MANIFEST = "scripts/opus-upstream-manifest.json"
APPROVAL_FIELDS = ("decision_id", "approver", "approved_at", "quote", "source_doc",
                   "source_doc_sha256", "proposal_ref", "proposal_sha256")
CUSTOM_HOOKS = (
    "VoiceEntryPool.Snapshot", "VoiceEntryPool.snapshot", "VoiceEntryPool.transportFails",
    "VoiceEntryPool.isCooling", "VoiceEntryPool.isFallbackRandom", "BeamioVoiceV4CallStage.isActive",
    "BeamioVoiceV4.resetUnsignedMediaControlPliGates", "BeamioVoiceV4.endUnsignedMediaControlCall",
    "BeamioGuardianNodeWatch.resetState", "BeamioGuardianNodeWatch.pollNow",
)
BUILTIN_CONDITION = re.compile(r"^(?:os|arch|canImport|swift|compiler)\([^()]*\)$")
COMMENT_PHRASES = (
    re.compile(r"\bused by (?:the )?(?:unit )?tests?(?: only)?\b", re.I),
    re.compile(r"\bfor (?:the )?(?:unit )?tests?(?: only)?\b", re.I),
    re.compile(r"\bfor testing\b", re.I),
    re.compile(r"\btests?[\s-]+only\b", re.I),
    re.compile(r"\btest[\s-]+(?:hooks?|seams?|helpers?|doubles?|convenience)\b", re.I),
    re.compile(r"\b(?:only )?(?:set|called|replaced|injected) (?:by|in) (?:the )?(?:unit )?tests?\b", re.I),
    re.compile(r"\b(?:unit )?tests? (?:replace|inject|override|set|shorten|reset|drive|move)\b", re.I),
    re.compile(r"\bnot called on the product path\b", re.I),
    re.compile(r"\bproduction(?: code)? never (?:calls|sets) (?:this|it)\b", re.I),
    re.compile(r"\bexists only in a test build\b", re.I),
    re.compile(r"\(\s*tests?\s*(?:/\s*diagnostics)?\s*\)", re.I),
    re.compile(r"\bdiagnostics\s*/\s*tests?\b", re.I),
    re.compile(r"\btests?\s*/\s*diagnostics\b", re.I),
    re.compile(r"\b(?:internal|public|kept|exposed|added)\s+(?:so\s+(?:that\s+)?(?:a\s+)?tests?|for\s+(?:the\s+)?tests?|read\s+for\s+tests?)\b", re.I),
    re.compile(r"\btest builds? may (?:set|change)\b", re.I),
)
NEGATIVE_COMMENT = re.compile(r"\b(?:no\s+(?:test\s+seam|test\s+hook)|without\s+test\s+hooks?)\b", re.I)
REFLECTION = re.compile(r"\b(?:Mirror\s*\(|Mirror\s*\.|value\s*\(\s*forKey\s*:|NSClassFromString\s*\(|class_copyIvarList\s*\(|ivar_get\w*\s*\()")
DECL = re.compile(r"^(?P<mods>(?:(?:public|open|internal|private|fileprivate|static|class|final|override|mutating|nonmutating|async|throws|rethrows|@\w+(?:\([^)]*\))?)\s+)*)?(?P<kind>func|var|let|init|subscript|struct|class|enum|actor|protocol|typealias)\b\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*|\([^)]*\))")
STRING_START = re.compile(r'(#+)?("""|")')
RAW_STRING_START = re.compile(r"#+\"")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.run(["git"] + list(args), check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def source_files(rev=None, root=None):
    if rev:
        commit = git("rev-parse", "--verify", rev + "^{commit}").decode().strip()
        tree = git("rev-parse", commit + "^{tree}").decode().strip()
        records = git("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0")
        entries = []
        for rec in records:
            if not rec:
                continue
            meta, path = rec.split(b"\t", 1)
            mode, typ, blob = meta.decode().split()
            if typ == "blob":
                entries.append((path.decode("utf-8", "surrogateescape"), blob))
        batch = git("cat-file", "--batch") if not entries else subprocess.run(
            ["git", "cat-file", "--batch"], input="".join(b + "\n" for _, b in entries).encode(),
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        files, pos = {}, 0
        for path, blob in entries:
            end = batch.index(b"\n", pos)
            size = int(batch[pos:end].split()[2])
            data = batch[end + 1:end + 1 + size]
            pos = end + 1 + size + 1
            files[path] = data
        return commit, tree, files
    files = {}
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", ".build", ".swiftpm", "DerivedData")]
        for name in names:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, "rb") as stream:
                files[rel] = stream.read()
    return None, None, files


def strip_swift(text):
    """Replace comments and strings with spaces while preserving newlines and offsets."""
    out = list(text)
    i, n, state, depth, raw_hashes = 0, len(text), "code", 0, 0
    while i < n:
        if state == "code":
            if text.startswith("//", i):
                state = "line"
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if text.startswith("/*", i):
                state, depth = "block", 1
                out[i] = out[i + 1] = " "
                i += 2
                continue
            m = STRING_START.match(text, i)
            if m:
                raw_hashes = len(m.group(1) or "")
                state = "string3" if m.group(0).endswith('"""') else "string"
                for j in range(i, i + len(m.group(0))):
                    if out[j] != "\n": out[j] = " "
                i += len(m.group(0))
                continue
            i += 1
        elif state == "line":
            if text[i] == "\n": state = "code"
            else: out[i] = " "
            i += 1
        elif state == "block":
            if text.startswith("/*", i):
                depth += 1
                out[i] = out[i + 1] = " "
                i += 2
            elif text.startswith("*/", i):
                depth -= 1
                out[i] = out[i + 1] = " "
                i += 2
                if depth == 0: state = "code"
            else:
                if out[i] != "\n": out[i] = " "
                i += 1
        else:
            terminator = ('"""' if state == "string3" else '"') + ("#" * raw_hashes)
            if text.startswith(terminator, i):
                for j in range(i, i + len(terminator)):
                    if out[j] != "\n": out[j] = " "
                i += len(terminator)
                state = "code"
            elif text[i] == "\\":
                out[i] = " "
                if i + 1 < n and out[i + 1] != "\n": out[i + 1] = " "
                i += 2
            else:
                if out[i] != "\n": out[i] = " "
                i += 1
    return "".join(out)


def comment_segments(text):
    segs, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("//", i):
            start = i + 2
            end = text.find("\n", start)
            if end < 0: end = n
            segs.append((text[start:end], start))
            i = end
        elif text.startswith("/*", i):
            start, i, depth = i + 2, i + 2, 1
            while i < n and depth:
                if text.startswith("/*", i): depth += 1; i += 2
                elif text.startswith("*/", i): depth -= 1; i += 2
                else: i += 1
            segs.append((text[start:max(start, i - 2)], start))
        elif text[i] == '"' or (text[i] == "#" and RAW_STRING_START.match(text, i)):
            # Skip strings so comment markers in literals are ignored.
            m = STRING_START.match(text, i)
            if m:
                hashes = len(m.group(1) or "")
                ender = ('"""' if m.group(0).endswith('"""') else '"') + "#" * hashes
                i += len(m.group(0))
                end = text.find(ender, i)
                i = n if end < 0 else end + len(ender)
            else: i += 1
        else: i += 1
    return segs


def norm(s):
    return re.sub(r"\s+", " ", s).strip().lower()


def split_condition(expr):
    # Strip only balanced calls from the five explicitly allowed builtin forms.
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*\s*\([^()]*\)|&&|\|\||!|\(|\)|\S+", expr)
    if not tokens:
        return False
    return all(t in ("&&", "||", "!", "(", ")") or BUILTIN_CONDITION.fullmatch(t.replace(" ", "")) for t in tokens)


def parse_swift_decls(files):
    decls, all_text, active_tests, excluded_tests = [], {}, [], []
    package_text = files.get("Package.swift", b"").decode("utf-8", "replace")
    exclude_matches = list(re.finditer(r"\bexclude\s*:", package_text))
    exclude_at = exclude_matches[-1].start() if exclude_matches else -1
    exclude_end = package_text.find("]", exclude_at) if exclude_at >= 0 else -1
    exclude_text = package_text[exclude_at:exclude_end if exclude_end >= 0 else len(package_text)]
    excluded = set(re.findall(r'"([^"/]+\.swift)"', exclude_text))
    for path, raw in files.items():
        if not path.endswith(".swift") or not (path.startswith("Sources/ConetChatSDK/") or path.startswith("Tests/")):
            continue
        text = raw.decode("utf-8", "replace")
        code = strip_swift(text)
        all_text[path] = (text, code)
        if path.startswith("Tests/"):
            (excluded_tests if os.path.basename(path) in excluded else active_tests).append(code)
        if not path.startswith("Sources/"): continue
        lines = code.splitlines()
        owner_stack = []
        public_extensions = []
        depth = 0
        for lineno, line in enumerate(lines, 1):
            opens = line.count("{")
            closes = line.count("}")
            stripped = line.strip()
            ext_match = re.match(r"(public|open|internal|private|fileprivate)?\s*extension\b", stripped)
            m = DECL.match(stripped)
            if m:
                mods = set(re.findall(r"\b(public|open|internal|private|fileprivate|static|class)\b", m.group("mods") or ""))
                kind, name = m.group("kind"), m.group("name")
                if kind in ("init", "subscript"): name = kind
                owner = ".".join(x[0] for x in owner_stack if x[1] in ("struct", "class", "enum", "actor", "protocol", "extension"))
                if not owner: owner = ""
                inherited_access = public_extensions[-1][1] if public_extensions else "internal"
                if "public" in mods or "open" in mods or inherited_access in ("public", "open"):
                    access = "public"
                elif "private" in mods or "fileprivate" in mods or inherited_access in ("private", "fileprivate"):
                    access = "private"
                else:
                    access = "internal"
                sig = re.sub(r"\s+", "", stripped)
                if kind == "func":
                    labels = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*:", stripped)
                    sig_hint = name + "(" + ",".join((x or "_") for x in labels) + ")"
                else: sig_hint = name
                decls.append({"path": path, "owner": owner, "symbol": name, "kind": kind,
                              "access": access, "static": "static" in mods or "class" in mods,
                              "line": lineno, "sig": sig_hint, "source_line": stripped})
            if ext_match and opens > closes:
                public_extensions.append((depth + opens - closes, ext_match.group(1) or "internal"))
            # Track nominal and extension owners by declaration line.
            owner_decl = re.match(r"(?:public\s+|open\s+|internal\s+|private\s+|final\s+|indirect\s+)*(struct|class|enum|actor|protocol|extension)\s+([A-Za-z_][A-Za-z0-9_.]*)", stripped)
            if owner_decl and opens > closes:
                type_access = "public" if re.match(r"(?:public|open)\s+", stripped) else "internal"
                owner_stack.append((owner_decl.group(2), owner_decl.group(1), depth + opens - closes, type_access))
            if owner_stack and owner_stack[-1][1] == "enum" and depth == owner_stack[-1][2]:
                case_match = re.match(r"case\s+(.+)$", stripped)
                if case_match:
                    case_names = re.findall(r"(?:^|,)\s*([A-Za-z_][A-Za-z0-9_]*)", case_match.group(1))
                    owner = ".".join(x[0] for x in owner_stack)
                    for case_name in case_names:
                        decls.append({"path": path, "owner": owner, "symbol": case_name, "kind": "case",
                                      "access": owner_stack[-1][3], "static": False, "line": lineno,
                                      "sig": case_name, "source_line": stripped})
            depth += opens - closes
            while owner_stack and owner_stack[-1][2] > depth:
                owner_stack.pop()
            public_extensions[:] = [(d, v) for d, v in public_extensions if d <= depth]
    return decls, all_text, "\n".join(active_tests), "\n".join(excluded_tests)


def scan(files):
    policy = json.loads(files.get("scripts/qa-identifier-list.json", b"{}").decode("utf-8"))
    old_patterns = [(p["category"], re.compile(p["regex"])) for p in policy.get("legacy_patterns", []) if p["category"] != "F"]
    file_pattern = re.compile(next((p["regex"] for p in policy.get("legacy_patterns", []) if p["category"] == "F"), r"(?!)"))
    build_rules = policy.get("build_mode_patterns", {})
    env_rule = re.compile(build_rules.get("B1_package_environment", r"(?!)"))
    second_chain_rule = re.compile(build_rules.get("B2_second_build_chain", r"(?!)"))
    forbidden_define_rule = re.compile(build_rules.get("forbidden_define", r"(?!)"))
    current_round_hooks = set(policy.get("excluded_current_round_hooks", []))
    # Third-party libopus C sources (r10, Peter 2026-12-16 07:52 order): exempt from the QA identifier scan only when the
    # file sha256 equals the upstream manifest entry. Anything else under OPUS_ROOT is still scanned and reported as a block.
    _opus = json.loads(files.get(OPUS_MANIFEST, b"{}").decode("utf-8"))
    opus_manifest = _opus.get("files", {})
    opus_owned = _opus.get("repo_owned_files", {})
    findings = {"rule_a_comments": [], "rule_b_internal_symbols": [], "rule_b_var_seams": [],
                "rule_c_custom_conditionals": [], "rule_r_test_reflection": [], "legacy": [],
                "public_symbols": [], "c_argon_files": [], "active_test_ref_tokens": 0,
                "excluded_test_ref_tokens": 0, "build_mode": [], "excluded_current_round_hook_occurrences": [],
                "opus_blocks": [], "opus_exempt_files": 0}
    decls, code_by_path, test_code, excluded_test_code = parse_swift_decls(files)
    source_code = "\n".join(code for path, (_txt, code) in code_by_path.items() if path.startswith("Sources/"))
    source_counts = Counter(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", source_code))
    test_counts = Counter(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", test_code))
    excluded_counts = Counter(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", excluded_test_code))
    findings["active_test_ref_tokens"] = sum(test_counts.values())
    findings["excluded_test_ref_tokens"] = sum(excluded_counts.values())
    declaration_counts = Counter(d["symbol"] for d in decls)
    assignment = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+=|-=|\*=|/=|=(?!=))")
    source_write_counts, test_write_counts = Counter(), Counter()
    for path, (_text, code) in code_by_path.items():
        counts = source_write_counts if path.startswith("Sources/") else test_write_counts
        if not (path.startswith("Sources/") or path.startswith("Tests/")): continue
        for line in code.splitlines():
            # A property's declaration initializer is not a write seam.
            if re.match(r"\s*(?:(?:public|open|internal|private|fileprivate|static|class|final|lazy|weak|unowned)\s+)*var\s+[A-Za-z_]", line):
                continue
            counts.update(m.group(1) for m in assignment.finditer(line))
    for path, raw in sorted(files.items()):
        if path.startswith("Sources/CArgon2/"):
            findings["c_argon_files"].append({"path": path, "sha256": sha(raw)})
        if path.startswith("Sources/ConetChatSDK/") and path.endswith(".swift"):
            text = raw.decode("utf-8", "replace")
            for comment, offset in comment_segments(text):
                cleaned = re.sub(r"(?m)^\s*\*\s?", "", comment)
                if NEGATIVE_COMMENT.search(cleaned): continue
                for phrase in COMMENT_PHRASES:
                    m = phrase.search(cleaned)
                    if m:
                        prefix = strip_swift(text[:offset + m.start()])
                        line_end = text.find("\n", offset + len(comment))
                        rest = strip_swift(text[offset + len(comment):])
                        owner_match = re.search(r"\b(?:func|var|let|class|struct|enum|actor|protocol)\s+([A-Za-z_][A-Za-z0-9_]*)", rest)
                        owner = owner_match.group(1) if owner_match else ""
                        n = norm(cleaned)
                        findings["rule_a_comments"].append({"path": path, "owner": owner,
                            "matched_phrase": m.group(0).lower(), "norm_text_sha256": sha(n.encode()),
                            "norm_excerpt": n[:120]})
                        break
        text = raw.decode("utf-8", "replace")
        gate = path.startswith("Sources/") or path == "Package.swift" or path.startswith("scripts/")
        if path.startswith("Sources/") or path == "Package.swift":
            opus_exempt = False
            if path.startswith(OPUS_ROOT):
                rel = path[len(OPUS_ROOT):]
                if rel in opus_manifest:
                    if opus_manifest[rel] == sha(raw):
                        opus_exempt = True
                        findings["opus_exempt_files"] += 1
                    else:
                        findings["opus_blocks"].append({"path": path, "reason": "hash_mismatch"})
                elif rel in opus_owned:
                    # Repo-owned file (not upstream): never exempt, scanned normally; blocks only on hash mismatch.
                    if opus_owned[rel] != sha(raw):
                        findings["opus_blocks"].append({"path": path, "reason": "owned_hash_mismatch"})
                else:
                    findings["opus_blocks"].append({"path": path, "reason": "not_in_manifest"})
            for category, rx in ([] if opus_exempt else old_patterns):
                for m in rx.finditer(text):
                    findings["legacy"].append({"key": category + ":" + path + ":" + norm(m.group(0)),
                                               "category": category, "path": path, "token": m.group(0)})
            if path.startswith("Sources/") and os.path.basename(path) and file_pattern.search(os.path.basename(path)):
                findings["legacy"].append({"key": "F:" + path, "category": "F", "path": path,
                                           "token": os.path.basename(path)})
            if path == "Package.swift":
                findings["build_mode"].extend({"category": "B1", "path": path, "token": m.group(0)} for m in env_rule.finditer(text))
            if path == "Package.swift" or (path.startswith("scripts/") and path != "scripts/qa-identifier-list.json"):
                findings["build_mode"].extend({"category": "B2", "path": path, "token": m.group(0)} for m in second_chain_rule.finditer(text))
            if path != "scripts/qa-identifier-list.json" and forbidden_define_rule.search(text):
                findings["build_mode"].append({"category": "defines_proof", "path": path, "token": "forbidden definition"})
        if path.startswith("Sources/ConetChatSDK/") and path.endswith(".swift"):
            for lineno, line in enumerate(text.splitlines(), 1):
                m = re.match(r"\s*#\s*(if|elseif)\s+(.+?)\s*$", line)
                if m and not split_condition(m.group(2)):
                    code = strip_swift(text)
                    after = "\n".join(code.splitlines()[lineno:])
                    owner_match = re.search(r"\b(?:func|var|let|class|struct|enum|actor|protocol)\s+([A-Za-z_][A-Za-z0-9_]*)", after)
                    owner = owner_match.group(1) if owner_match else ""
                    block_line = next((x.strip() for x in code.splitlines()[lineno:] if x.strip() and not x.strip().startswith("#")), "")
                    findings["rule_c_custom_conditionals"].append({"path": path, "owner": owner,
                        "directive": "#" + m.group(1) + " " + re.sub(r"\s+", " ", m.group(2).strip()),
                        "enclosing_symbol": owner, "block_norm_sha256": sha(norm(block_line).encode())})
    # Cross-reference rules. Count identifiers after removing their declaration line.
    for d in decls:
        declaration_key = (d["owner"] + "." + d["symbol"]) if d["owner"] else d["symbol"]
        if declaration_key in current_round_hooks:
            findings["excluded_current_round_hook_occurrences"].append({"path": d["path"], "symbol": declaration_key})
        if d["access"] in ("public", "open"):
            findings["public_symbols"].append({"symbol_key": d["owner"] + "." + d["sig"],
                                               "path": d["path"], "kind": d["kind"]})
            continue
        if d["access"] != "internal": continue
        name = d["symbol"]
        src_count = source_counts[name] - declaration_counts[name]
        src_writes = source_write_counts[name]
        test_count = test_counts[name]
        test_writes = test_write_counts[name]
        key = {"path": d["path"], "owner": d["owner"], "symbol": name, "kind": d["kind"], "signature_hint": d["sig"]}
        if src_count == 0 and test_count > 0:
            findings["rule_b_internal_symbols"].append(key)
        if d["kind"] == "var" and d["static"] and src_writes == 0 and test_writes > 0:
            findings["rule_b_var_seams"].append(dict(key, kind="internal_static_var"))
    for path, (text, code) in code_by_path.items():
        if path.startswith("Tests/"):
            for m in REFLECTION.finditer(code):
                findings["rule_r_test_reflection"].append({"path": path, "api": m.group(0).split("(")[0].strip(),
                                                              "target_member": "private"})
    for key in ("rule_a_comments", "rule_b_internal_symbols", "rule_b_var_seams", "rule_c_custom_conditionals", "rule_r_test_reflection"):
        findings[key].sort(key=lambda x: json.dumps(x, sort_keys=True))
    return findings


def identity(item, category):
    if category == "rule_a_comments":
        return (item["path"], item.get("owner", ""), item["norm_text_sha256"])
    if category in ("rule_b_internal_symbols", "rule_b_var_seams"):
        return (item["path"], item["owner"], item["symbol"], item["kind"], item.get("signature_hint", ""))
    if category == "rule_c_custom_conditionals":
        return (item["path"], item.get("owner", ""), item["directive"], item.get("enclosing_symbol", ""), item["block_norm_sha256"])
    if category == "rule_r_test_reflection":
        return (item["path"], item.get("target_member", ""), item.get("api", ""))
    return tuple(item)


def check(files, input_name):
    findings = scan(files)
    errors, retired = [], {}
    policy_blobs = {}
    for rel in list(POLICY_FILES) + ["scripts/qa-freeze-baseline.json", "scripts/public-api-allowlist.json", "scripts/qa-freeze-pins.json"]:
        if rel in files: policy_blobs[rel] = files[rel]
    pins_data = None
    if "scripts/qa-freeze-pins.json" not in files:
        errors.append({"category": "PIN_MISMATCH", "detail": "missing scripts/qa-freeze-pins.json"})
    else:
        pins_data = json.loads(files["scripts/qa-freeze-pins.json"].decode())
        actual_pin_sha = sha(files["scripts/qa-freeze-pins.json"])
        if not EXPECTED_PINS_SHA256 or actual_pin_sha != EXPECTED_PINS_SHA256:
            errors.append({"category": "PIN_MISMATCH", "detail": "pins sha256 does not match checker anchor"})
        for rel, field in POLICY_FILES.items():
            if rel not in files or sha(files[rel]) != pins_data.get(field):
                errors.append({"category": "PIN_MISMATCH", "detail": rel + " sha256 mismatch or missing"})
    baseline = json.loads(files.get("scripts/qa-freeze-baseline.json", b"{}").decode())
    allowlist = json.loads(files.get("scripts/public-api-allowlist.json", b"{}").decode())
    excluded_hooks = set(json.loads(files.get("scripts/qa-identifier-list.json", b"{}").decode()).get("excluded_current_round_hooks", []))
    if pins_data is not None:
        if pins_data.get("baseline_counts") != {key: len(baseline.get(key, [])) for key in
                ("rule_a_comments", "rule_b_internal_symbols", "rule_b_var_seams", "rule_c_custom_conditionals",
                 "rule_r_test_reflection", "legacy", "c_argon_files")}:
            errors.append({"category": "PIN_MISMATCH", "detail": "baseline section counts do not match pins"})
        if pins_data.get("public_api_allowlist_count") != len(allowlist.get("entries", [])):
            errors.append({"category": "PIN_MISMATCH", "detail": "public API entry count does not match pins"})
    if baseline.get("schema_version") != 1 or baseline.get("repo") != "chat-sdk-ios":
        errors.append({"category": "PIN_MISMATCH", "detail": "baseline schema/repo mismatch"})
    if allowlist.get("schema_version") != 1 or allowlist.get("repo") != "chat-sdk-ios":
        errors.append({"category": "PIN_MISMATCH", "detail": "public API schema/repo mismatch"})
    for name in ("rule_b_internal_symbols", "rule_b_var_seams"):
        for item in baseline.get(name, []):
            symbol = item.get("owner", "") + "." + item.get("symbol", "")
            if symbol in excluded_hooks:
                errors.append({"category": "CURRENT_ROUND_HOOK_IN_BASELINE", "detail": symbol})
    for item in allowlist.get("entries", []):
        if item.get("symbol_key") in excluded_hooks:
            errors.append({"category": "CURRENT_ROUND_HOOK_IN_BASELINE", "detail": item["symbol_key"]})
    for item in findings["excluded_current_round_hook_occurrences"]:
        errors.append({"category": "CURRENT_ROUND_HOOK_IN_SOURCE", "detail": item["path"] + ":" + item["symbol"]})
    if pins_data is not None:
        if pins_data.get("baseline_counts") != {key: len(baseline.get(key, [])) for key in
                ("rule_a_comments", "rule_b_internal_symbols", "rule_b_var_seams", "rule_c_custom_conditionals",
                 "rule_r_test_reflection", "legacy", "c_argon_files")}:
            errors.append({"category": "PIN_MISMATCH", "detail": "baseline section counts do not match pins"})
        if pins_data.get("public_api_allowlist_count") != len(allowlist.get("entries", [])):
            errors.append({"category": "PIN_MISMATCH", "detail": "public API entry count does not match pins"})
    if baseline.get("schema_version") != 1 or baseline.get("repo") != "chat-sdk-ios":
        errors.append({"category": "PIN_MISMATCH", "detail": "baseline schema/repo mismatch"})
    if allowlist.get("schema_version") != 1 or allowlist.get("repo") != "chat-sdk-ios":
        errors.append({"category": "PIN_MISMATCH", "detail": "public API schema/repo mismatch"})
    baseline_keys = {}
    for name in ("rule_a_comments", "rule_b_internal_symbols", "rule_b_var_seams", "rule_c_custom_conditionals", "rule_r_test_reflection"):
        baseline_keys[name] = {identity(x, name) for x in baseline.get(name, [])}
        actual = {identity(x, name) for x in findings[name]}
        # Custom Swift build conditions are never grandfathered. In particular,
        # an origin/main DEBUG branch must stay blocking until removed.
        new = actual if name == "rule_c_custom_conditionals" else actual - baseline_keys[name]
        if new:
            errors.extend({"category": name, "detail": repr(x)} for x in sorted(new))
        retired[name] = [repr(x) for x in sorted(baseline_keys[name] - actual)]
    for hit in findings["legacy"]:
        # Legacy M/Q/T/F identifiers are baseline-bound under their stable key.
        allowed = {x.get("key") for x in baseline.get("legacy", [])}
        if hit["key"] not in allowed: errors.append({"category": "legacy_" + hit["category"], "detail": hit["path"] + ":" + hit["token"]})
    for hit in findings["opus_blocks"]:
        errors.append({"category": "OPUS_" + hit["reason"].upper(), "detail": hit["path"]})
    for hit in findings["build_mode"]:
        errors.append({"category": hit["category"], "detail": hit["path"] + ":" + hit["token"]})
    c_files = {x["path"]: x["sha256"] for x in baseline.get("c_argon_files", [])}
    current_c = {x["path"]: x["sha256"] for x in findings["c_argon_files"]}
    if c_files and c_files != current_c:
        errors.append({"category": "CARGON2_TREE_CHANGED", "detail": "CArgon2 path/hash inventory differs from frozen baseline"})
    entries = allowlist.get("entries", [])
    allowed_symbols, provenance_errors = set(), []
    for entry in entries:
        key = entry.get("symbol_key")
        if entry.get("status") not in ("origin_main_legacy", "approved_addition") or not key:
            provenance_errors.append(str(key)); continue
        if entry.get("status") == "approved_addition":
            approval = entry.get("approval", {})
            if set(approval) != set(APPROVAL_FIELDS) or any(not str(approval.get(k, "")).strip() for k in APPROVAL_FIELDS) or approval.get("approver") != "project-owner":
                provenance_errors.append(str(key))
        allowed_symbols.add(key)
    for item in findings["public_symbols"]:
        if item["symbol_key"] not in allowed_symbols:
            errors.append({"category": "U2_unlisted_public_api", "detail": item["symbol_key"]})
    for key in provenance_errors:
        errors.append({"category": "MISSING_APPROVAL_PROVENANCE", "detail": key})
    verdict = "PASS" if not errors else "FAIL"
    report = {"input": input_name, "checker_sha256": sha(open(__file__, "rb").read()), "verdict": verdict,
              "counts": {k: (len(v) if isinstance(v, list) else v) for k, v in findings.items()},
              "new_or_unlisted": errors, "baseline_retired": retired, "findings": findings}
    errors_by_category = Counter(error["category"] for error in errors)
    print("checker_sha256=" + report["checker_sha256"])
    print("pins_ok=" + str(not any(e["category"] == "PIN_MISMATCH" for e in errors)).lower())
    for category, count in report["counts"].items(): print(category + "=" + str(count))
    print("blocking_by_category=" + json.dumps(errors_by_category, sort_keys=True))
    for error in errors[:30]: print(error["category"] + ": " + error["detail"])
    if len(errors) > 30: print("additional_findings=" + str(len(errors) - 30))
    print("VERDICT=" + verdict)
    return 0 if verdict == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="working tree or extracted archive to inspect")
    args = parser.parse_args()
    _commit, _tree, files = source_files(root=args.root)
    return check(files, args.root)


if __name__ == "__main__":
    sys.exit(main())
