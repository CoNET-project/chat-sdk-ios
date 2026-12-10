#!/usr/bin/env python3
"""Extract compiler-authored public symbols from a built ConetChatSDK module."""
import argparse
import json
import os
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--swiftmodule-dir", required=True)
    parser.add_argument("--sdk", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--dependency-module-dir", action="append", default=[])
    parser.add_argument("--clang-module-map", action="append", default=[])
    parser.add_argument("--module-cache-dir")
    parser.add_argument("--target", default="arm64-apple-ios15.0-simulator")
    parser.add_argument("--module-name", default="ConetChatSDK")
    args = parser.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    command = ["xcrun", "swift", "symbolgraph-extract", "-module-name", args.module_name,
               "-minimum-access-level", "public", "-skip-synthesized-members", "-sdk", args.sdk,
               "-target", args.target, "-I", args.swiftmodule_dir, "-output-dir", args.output_dir]
    for dependency_dir in args.dependency_module_dir:
        command.extend(["-I", dependency_dir])
    for module_map in args.clang_module_map:
        command.extend(["-Xcc", "-fmodule-map-file=" + module_map])
    if args.module_cache_dir:
        command.extend(["-module-cache-path", args.module_cache_dir])
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        sys.stderr.write(result.stderr)
        return result.returncode
    graph_path = os.path.join(args.output_dir, args.module_name + ".symbols.json")
    with open(graph_path, "r", encoding="utf-8") as stream:
        graph = json.load(stream)
    symbols = []
    for symbol in graph.get("symbols", []):
        path = symbol.get("pathComponents", [])
        fragments = symbol.get("declarationFragments", [])
        declaration = "".join(x.get("spelling", "") for x in fragments)
        symbols.append({"symbol_key": ".".join(path), "usr": symbol.get("identifier", {}).get("precise", ""),
                        "kind": symbol.get("kind", {}).get("identifier", ""),
                        "declaration": declaration})
    symbols.sort(key=lambda x: (x["symbol_key"], x["usr"]))
    report = {"schema_version": 1, "module_name": args.module_name,
              "extracted_by": "xcrun swift symbolgraph-extract", "symbolgraph_path": graph_path,
              "count": len(symbols), "symbols": symbols}
    output_path = os.path.join(args.output_dir, "public-api-symbols.json")
    with open(output_path, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")
    print("symbolgraph=" + graph_path)
    print("public_api_symbols=" + str(len(symbols)))
    print("evidence=" + output_path)
    return 0


if __name__ == "__main__": sys.exit(main())
