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
