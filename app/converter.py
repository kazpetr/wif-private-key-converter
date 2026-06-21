"""Offline private key format detection and conversion.

Supported inputs are Wallet Import Format (WIF), raw hexadecimal keys and
mini private keys. All hashing uses the standard library only.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
