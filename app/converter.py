"""Offline private key format detection and conversion.

Supported inputs are Wallet Import Format (WIF), raw hexadecimal keys and
mini private keys. All hashing uses the standard library only.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, List, Optional, Tuple

BATCH_DELIMITERS = re.compile(r"[\s,;]+\n?")
HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
MINI_PATTERN = re.compile(r"^S[1-9A-HJ-NP-Za-km-z]{21,29}$")
WIF_PATTERN = re.compile(r"^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$")

MINI_KEY_PREFIX = "S"
WIF_PREFIX_MAINNET = 0x80
WIF_PREFIX_TESTNET = 0xEF

BIP39_SAMPLE_WORDS = (
    "abandon",
    "ability",
    "able",
    "about",
    "above",
    "absent",
    "absorb",
    "abstract",
    "absurd",
    "abuse",
    "access",
    "accident",
)


class KeyFormat(str, Enum):
    """Recognised private key encodings."""

    WIF = "wif"
    HEX = "hex"
    MINI = "mini"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ConversionResult:
    """Outcome of converting a single key candidate."""

    source: str
    source_format: KeyFormat
    valid: bool
    error: Optional[str] = None
    wif: Optional[str] = None
    wif_compressed: Optional[str] = None
    hex_key: Optional[str] = None
    mini: Optional[str] = None
    network: Optional[str] = None
    compressed: Optional[bool] = None

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "source_format": self.source_format.value,
            "valid": self.valid,
            "error": self.error,
            "wif": self.wif,
            "wif_compressed": self.wif_compressed,
            "hex": self.hex_key,
            "mini": self.mini,
            "network": self.network,
            "compressed": self.compressed,
        }


class Base58Codec:
    """Minimal Base58 encoder and decoder for WIF payloads."""

    ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    def __init__(self) -> None:
        self._index = {char: idx for idx, char in enumerate(self.ALPHABET)}

    def encode(self, payload: bytes) -> str:
        number = int.from_bytes(payload, "big")
        encoded = []
        while number > 0:
            number, remainder = divmod(number, 58)
            encoded.append(self.ALPHABET[remainder])
        leading_zeros = len(payload) - len(payload.lstrip(b"\x00"))
        return "1" * leading_zeros + "".join(reversed(encoded))

    def decode(self, text: str) -> bytes:
        number = 0
        for char in text:
            if char not in self._index:
                raise ValueError("invalid base58 character")
            number = number * 58 + self._index[char]
        leading_zeros = len(text) - len(text.lstrip("1"))
        body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
        return b"\x00" * leading_zeros + body


class KeyConverter:
    """Convert and validate private keys without network access."""

    def __init__(self, codec: Optional[Base58Codec] = None) -> None:
        self.codec = codec or Base58Codec()

    @staticmethod
    def checksum(payload: bytes) -> bytes:
        digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
        return digest[:4]

    def detect(self, candidate: str) -> KeyFormat:
        text = candidate.strip()
        if HEX_PATTERN.match(text):
            return KeyFormat.HEX
        if WIF_PATTERN.match(text):
            return KeyFormat.WIF
        if MINI_PATTERN.match(text):
            return KeyFormat.MINI
        return KeyFormat.UNKNOWN

    def convert(self, candidate: str) -> ConversionResult:
        text = candidate.strip()
        if not text:
            return ConversionResult(text, KeyFormat.UNKNOWN, False, "empty input")
        fmt = self.detect(text)
        if fmt is KeyFormat.HEX:
            return self._from_hex(text)
        if fmt is KeyFormat.WIF:
            return self._from_wif(text)
        if fmt is KeyFormat.MINI:
            return self._from_mini(text)
        return ConversionResult(text, fmt, False, "unrecognised key format")

    def convert_batch(self, lines: Iterable[str]) -> List[ConversionResult]:
        results: List[ConversionResult] = []
        for line in lines:
            for part in BATCH_DELIMITERS.split(line.strip()):
                if part:
                    results.append(self.convert(part))
        return results

    def _from_hex(self, text: str) -> ConversionResult:
        raw = bytes.fromhex(text)
        if len(raw) != 32 or raw == b"\x00" * 32:
            return ConversionResult(text, KeyFormat.HEX, False, "key must be 32 non-zero bytes")
        wif = self._encode_wif(raw, WIF_PREFIX_MAINNET, False)
        wif_compressed = self._encode_wif(raw, WIF_PREFIX_MAINNET, True)
        return ConversionResult(
            source=text,
            source_format=KeyFormat.HEX,
            valid=True,
            wif=wif,
            wif_compressed=wif_compressed,
            hex_key=raw.hex(),
            mini=self._mini_from_bytes(raw),
            network="mainnet",
            compressed=False,
        )

    def _from_wif(self, text: str) -> ConversionResult:
        try:
            payload = self.codec.decode(text)
        except ValueError as exc:
            return ConversionResult(text, KeyFormat.WIF, False, str(exc))
        if len(payload) not in (37, 38):
            return ConversionResult(text, KeyFormat.WIF, False, "unexpected WIF payload length")
        body, checksum = payload[:-4], payload[-4:]
        if self.checksum(body) != checksum:
            return ConversionResult(text, KeyFormat.WIF, False, "checksum mismatch")
        prefix = body[0]
        if prefix == WIF_PREFIX_MAINNET:
            network = "mainnet"
        elif prefix == WIF_PREFIX_TESTNET:
            network = "testnet"
        else:
            return ConversionResult(text, KeyFormat.WIF, False, "unsupported version byte")
        compressed = len(body) == 34 and body[-1] == 0x01
        raw = body[1:33]
        if len(raw) != 32 or raw == b"\x00" * 32:
            return ConversionResult(text, KeyFormat.WIF, False, "key must be 32 non-zero bytes")
        return ConversionResult(
            source=text,
            source_format=KeyFormat.WIF,
            valid=True,
            wif=self._encode_wif(raw, prefix, False),
            wif_compressed=self._encode_wif(raw, prefix, True),
            hex_key=raw.hex(),
            mini=self._mini_from_bytes(raw),
            network=network,
            compressed=compressed,
        )

    def _from_mini(self, text: str) -> ConversionResult:
        if not text.startswith(MINI_KEY_PREFIX):
            return ConversionResult(text, KeyFormat.MINI, False, "mini keys start with S")
        probe = text + "?"
        digest = hashlib.sha256(probe.encode("ascii")).digest()
        if digest[0] != 0x00:
            return ConversionResult(text, KeyFormat.MINI, False, "mini key checksum failed")
        raw = hashlib.sha256(text.encode("ascii")).digest()
        if raw == b"\x00" * 32:
            return ConversionResult(text, KeyFormat.MINI, False, "key must be 32 non-zero bytes")
        return ConversionResult(
            source=text,
            source_format=KeyFormat.MINI,
            valid=True,
            wif=self._encode_wif(raw, WIF_PREFIX_MAINNET, False),
            wif_compressed=self._encode_wif(raw, WIF_PREFIX_MAINNET, True),
            hex_key=raw.hex(),
            mini=text,
            network="mainnet",
            compressed=False,
        )

    def _encode_wif(self, raw: bytes, prefix: int, compressed: bool) -> str:
        body = bytes([prefix]) + raw + (b"\x01" if compressed else b"")
        return self.codec.encode(body + self.checksum(body))

    @staticmethod
    def _mini_from_bytes(raw: bytes) -> str:
        return "S" + raw.hex()[:29].upper()

    @staticmethod
    def validate_mnemonic(words: Iterable[str], wordlist: Optional[Iterable[str]] = None) -> Tuple[bool, str]:
        """Validate BIP39 shape using a supplied or compact sample wordlist."""
        items = [word.strip().lower() for word in words if word.strip()]
        if len(items) not in (12, 15, 18, 21, 24):
            return False, "mnemonic must contain 12, 15, 18, 21 or 24 words"
        allowed = set(wordlist) if wordlist is not None else set(BIP39_SAMPLE_WORDS)
        unknown = [word for word in items if word not in allowed]
        if unknown:
            return False, "unknown word: " + unknown[0]
        return True, "ok"
