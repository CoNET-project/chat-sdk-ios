#!/usr/bin/env python3
"""Official deterministic writer for freeze baselines and integrity pins."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKER = os.path.join(ROOT, "scripts", "qa-freeze-check.py")
POLICY = "scripts/qa-identifier-list.json"
BASELINE = "scripts/qa-freeze-baseline.json"
ALLOWLIST = "scripts/public-api-allowlist.json"
PINS = "scripts/qa-freeze-pins.json"
OPUS_MANIFEST = "scripts/opus-upstream-manifest.json"
CATEGORIES = ("rule_a_comments", "rule_b_internal_symbols", "rule_b_var_seams",
              "rule_c_custom_conditionals", "rule_r_test_reflection", "legacy", "c_argon_files")


def h(data): return hashlib.sha256(data).hexdigest()


def load_checker():
    spec = importlib.util.spec_from_file_location("freeze_checker", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stable_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def write_official(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = stable_bytes(value)
    temp = path + ".tmp"
    with open(temp, "wb") as stream: stream.write(data)
    os.replace(temp, path)
    print("wrote=" + path + " sha256=" + h(data))


def load_snapshot(checker, rev=None, root=None):
    _commit, _tree, files = checker.source_files(rev, root)
    return files


def keys_for(checker, findings):
    return {name: {checker.identity(item, name) for item in findings[name]}
            for name in CATEGORIES[:5]}


def assert_no_hooks(findings):
    present = []
    for item in findings["rule_b_internal_symbols"] + findings["rule_b_var_seams"]:
        candidate = item["owner"] + "." + item["symbol"]
        if candidate in checker_module.CUSTOM_HOOKS: present.append(candidate)
    for item in findings["public_symbols"]:
        if item["symbol_key"] in checker_module.CUSTOM_HOOKS: present.append(item["symbol_key"])
    if present:
        raise SystemExit("CURRENT_ROUND_HOOK_PRESENT: " + ", ".join(sorted(set(present))))


def artifact_paths(outdir):
    return {rel: os.path.join(outdir, rel) for rel in (POLICY, BASELINE, ALLOWLIST, OPUS_MANIFEST, PINS)}


def mode_init_baseline(args, checker):
    if not args.origin_main_rev:
        raise SystemExit("init-baseline requires --origin-main-rev")
    origin_files = load_snapshot(checker, rev=args.origin_main_rev)
    head_files = load_snapshot(checker, root=args.root) if args.root else load_snapshot(checker, rev="HEAD")
    policy_data = head_files.get(POLICY)
    if policy_data is None: raise SystemExit("missing checked-tree " + POLICY)
    # Apply one identical, version-pinned policy to both source snapshots.
    origin_scan_files = dict(origin_files)
    origin_scan_files[POLICY] = policy_data
    origin = checker.scan(origin_scan_files)
    head = checker.scan(head_files)
    okeys, hkeys = keys_for(checker, origin), keys_for(checker, head)
    additions = {}
    for cat in okeys:
        # Swift custom build conditions are absolute blockers, including
        # conditions already present on origin/main.
        extra = hkeys[cat] if cat == "rule_c_custom_conditionals" else hkeys[cat] - okeys[cat]
        if extra: additions[cat] = [repr(x) for x in sorted(extra)]
    baseline = {"schema_version": 1, "repo": "chat-sdk-ios", "generated_from_commit": args.origin_main_rev,
                "generated_by": "scripts/gen-freeze-pins.py", "policy": "monotonic_non_increasing",
                "rule_a_comments": origin["rule_a_comments"],
                "rule_b_internal_symbols": origin["rule_b_internal_symbols"],
                "rule_b_var_seams": origin["rule_b_var_seams"],
                "rule_c_custom_conditionals": origin["rule_c_custom_conditionals"],
                "rule_r_test_reflection": origin["rule_r_test_reflection"],
                "legacy": origin["legacy"], "c_argon_files": origin["c_argon_files"],
                "excluded_current_round_hooks": list(checker.CUSTOM_HOOKS)}
    os.makedirs(args.output_dir, exist_ok=True)
    paths = artifact_paths(args.output_dir)
    # The dryrun is a PM review artifact, not a checked-in production baseline.
    write_official(paths[POLICY], json.loads(policy_data.decode("utf-8")))
    write_official(paths[BASELINE], baseline)
    # The source snapshot is recorded as legacy; this generator does not create approval records.
    allowlist = {"schema_version": 1, "repo": "chat-sdk-ios", "origin_main_baseline_commit": args.origin_main_rev,
                 "generated_by": "scripts/gen-freeze-pins.py", "entries": [
                     dict(item, status="origin_main_legacy", candidate_for_future_narrowing=True,
                          approval={"decision_id": "origin/main", "baseline_commit": args.origin_main_rev})
                     for item in origin["public_symbols"]]}
    write_official(paths[ALLOWLIST], allowlist)
    if additions:
        print("truncation_assertion=REJECTED origin_main=" + args.origin_main_rev)
        print("new_head_entries=" + json.dumps(additions, ensure_ascii=False, sort_keys=True))
        raise SystemExit(1)
    assert_no_hooks(head)
    print("truncation_assertion=PASS origin_main=" + args.origin_main_rev)
    for cat in CATEGORIES: print(cat + "_count=" + str(len(baseline[cat])))


def mode_repin(args, checker):
    paths = artifact_paths(args.output_dir or ROOT)
    checker_path = args.checker_path
    if args.output_dir and not checker_path:
        raise SystemExit("dryrun repin requires --checker-path")
    if not checker_path:
        checker_path = CHECKER
    for rel, path in paths.items():
        if rel == PINS: continue
        if not os.path.isfile(path): raise SystemExit("repin missing official input " + path)
    policy_data = open(paths[POLICY], "rb").read()
    baseline_data = open(paths[BASELINE], "rb").read()
    allow_data = open(paths[ALLOWLIST], "rb").read()
    opus_data = open(paths[OPUS_MANIFEST], "rb").read()
    baseline = json.loads(baseline_data.decode("utf-8"))
    allowlist = json.loads(allow_data.decode("utf-8"))
    pins = {"schema_version": 1, "repo": "chat-sdk-ios", "generated_by": "scripts/gen-freeze-pins.py",
            "qa_identifier_list_sha256": h(policy_data), "baseline_sha256": h(baseline_data),
            "baseline_counts": {key: len(baseline.get(key, [])) for key in CATEGORIES},
            "public_api_allowlist_sha256": h(allow_data), "public_api_allowlist_count": len(allowlist.get("entries", [])),
            "opus_upstream_manifest_sha256": h(opus_data)}
    write_official(paths[PINS], pins)
    if checker_path:
        path = checker_path
        text = open(path, "r", encoding="utf-8").read()
        anchor = re.compile(r"^EXPECTED_PINS_SHA256 = (?:None|'[0-9a-f]{64}')  # Set only by scripts/gen-freeze-pins\.py --mode repin\.$", re.M)
        found = list(anchor.finditer(text))
        if len(found) != 1: raise SystemExit("EXPECTED_PINS_SHA256 must have exactly one official anchor line")
        new_line = "EXPECTED_PINS_SHA256 = '" + h(open(paths[PINS], "rb").read()) + "'  # Set only by scripts/gen-freeze-pins.py --mode repin."
        text = anchor.sub(new_line, text)
        temp = path + ".tmp"
        with open(temp, "w", encoding="utf-8", newline="\n") as stream: stream.write(text)
        os.replace(temp, path)
        print("repinned_checker=" + path + " pins_sha256=" + h(open(paths[PINS], "rb").read()))


def main():
    global checker_module
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=("init-baseline", "repin"))
    parser.add_argument("--origin-main-rev")
    parser.add_argument("--root", help="tree used as the HEAD input for init-baseline")
    parser.add_argument("--output-dir", help="write official dryrun artifacts outside the product tree")
    parser.add_argument("--checker-path", help="checker copy whose pin anchor is officially refreshed")
    args = parser.parse_args()
    checker_module = load_checker()
    if args.mode == "init-baseline":
        if not args.output_dir: raise SystemExit("init-baseline requires task-local --output-dir")
        mode_init_baseline(args, checker_module)
    else:
        mode_repin(args, checker_module)
    return 0


if __name__ == "__main__": sys.exit(main())
