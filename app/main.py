"""Command line entry point for the offline key converter."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .converter import ConversionResult, KeyConverter


