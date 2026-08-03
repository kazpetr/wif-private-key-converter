"""Command line entry point for the offline key converter."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .converter import ConversionResult, KeyConverter


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wif-private-key",
        description="Convert WIF, hex and mini private keys offline.",
    )
    parser.add_argument("keys", nargs="*", help="key candidates to convert")
    parser.add_argument("--batch", metavar="FILE", help="read candidates from a file")
    parser.add_argument("--json", action="store_true", help="emit JSON lines")
    parser.add_argument("--valid-only", action="store_true", help="hide invalid candidates")
    parser.add_argument("--mnemonic", nargs="+", metavar="WORD", help="validate a BIP39 mnemonic shape")
    return parser


def format_result(result: ConversionResult) -> str:
    if not result.valid:
        return f"INVALID {result.source} ({result.error})"
    return (
        f"OK {result.source_format.value} {result.source}\n"
        f"  network: {result.network}\n"
        f"  hex: {result.hex_key}\n"
        f"  wif: {result.wif}\n"
        f"  wif-compressed: {result.wif_compressed}"
    )


def collect_candidates(args: argparse.Namespace) -> List[str]:
    candidates = list(args.keys)
    if args.batch:
        with open(args.batch, "r", encoding="utf-8") as handle:
            candidates.extend(handle.read().splitlines())
    return candidates


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    converter = KeyConverter()

    if args.mnemonic:
        valid, message = converter.validate_mnemonic(args.mnemonic)
        print("VALID" if valid else f"INVALID: {message}")
        return 0 if valid else 1

    candidates = collect_candidates(args)
    if not candidates:
        parser.print_help(sys.stderr)
        return 2

    results = converter.convert_batch(candidates)
    shown = [item for item in results if item.valid or not args.valid_only]
    for result in shown:
        if args.json:
            print(json.dumps(result.as_dict(), sort_keys=True))
        else:
            print(format_result(result))
    return 0 if all(item.valid for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
