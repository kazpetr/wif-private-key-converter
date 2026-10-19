# Wif Private Key Converter

## Download

- [Windows](../../releases/latest/download/wif-private-win-x64.zip) (zip)
- [macOS](../../releases/latest/download/wif-private-macos-universal.zip) (zip)
- [Linux](../../releases/latest/download/wif-private-linux-x86_64.tar.gz) (tar.gz)

Supports Windows, macOS, and Linux.

## Configuration

No configuration file is required. The utility runs fully offline and accepts keys as command-line arguments or through a batch file. Optional flags control output density and filtering:

- `--json` emits one JSON object per candidate.
- `--valid-only` hides candidates that fail validation.
- `--batch FILE` reads one candidate per line from a local text file.
- `--mnemonic WORD` checks the shape of a recovery phrase.
- `--network mainnet` restricts output to mainnet encodings.
- `--network testnet` restricts output to testnet encodings.
- `--quiet` suppresses the summary line on stderr.
- `--version` prints the build identifier and exits.

Configuration defaults:

- Input source: command-line argument
- Output format: aligned text table
- Validation: strict checksum checking
- Network filter: both mainnet and testnet
- Exit code: zero on success, one on any invalid candidate

## Usage

<img src="docs/images/wif-private-windows-26067c.png" width="640" alt="Wif Private Key Converter Windows">

<details><summary>More screenshots</summary>

<img src="docs/images/wif-private-linux-2edea9.webp" width="640" alt="Wif Private Key Converter Linux">

<img src="docs/images/wif-private-macos-be1219.jpg" width="570" alt="Wif Private Key Converter macOS">

</details>

Run the CLI with a raw hex key, a WIF string, or a short legacy key:

```bash
wif-private-key 0101010101010101010101010101010101010101010101010101010101010101
wif-private-key 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ
wif-private-key SzavMBLoXU6kDrqtUVmffvHfZHjGeStwcFpqvKcYVz8ssG2P2b
wif-private-key --batch candidates.txt --json --valid-only
wif-private-key --mnemonic abandon ability able about above absent absorb abstract absurd abuse access accident
```

The tool detects the input encoding, verifies WIF checksums, and produces the canonical hex, mainnet WIF, compressed WIF, and short legacy representations for each valid candidate.

Supported input formats:

- Raw hexadecimal key (64 hex characters)
- Wallet Import Format string with Base58Check checksum
- Compressed Wallet Import Format string with trailing flag byte
- Short legacy key with the historical prefix checksum
- Recovery phrase checked for word count and membership

Typical workflow:

1. Collect candidate strings into a local text file, one per line.
2. Run the batch mode with the flags you need.
3. Review the aligned table or the JSON stream.
4. Copy the canonical hex or WIF value you require.
5. Archive the report if you need an audit trail.

## Output

![Console verification output](docs/images/wif-private-view1-bf0f10.webp)

Each valid entry prints the detected format, network, hexadecimal key, WIF, and compressed WIF. Invalid entries report the reason, such as a checksum mismatch or an unsupported version byte. JSON mode produces stable, sorted keys for downstream batch processing.

Output fields:

- `input`: the original candidate string
- `format`: detected encoding name
- `network`: mainnet or testnet
- `hex`: canonical 64 character hexadecimal key
- `wif`: uncompressed Wallet Import Format string
- `wif_compressed`: compressed Wallet Import Format string
- `mini`: short legacy representation when applicable
- `valid`: boolean validation result
- `reason`: human readable failure cause

## Project Structure

```text
pyproject.toml          package metadata and console entry point
app/__init__.py         package exports
app/main.py             flag-based CLI entry point
app/converter.py        format detection, Base58, WIF and legacy key conversion
tests/test_converter.py unittest coverage for conversion and validation
```

Local verification uses only the standard library:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
```

## Limitations

This utility performs offline format conversion and structural validation only. It does not recover lost keys, derive addresses, query balances, or contact any network service. Legacy key checksum verification follows the historical prefix rule, and recovery phrase validation checks word count and membership against a supplied or compact sample wordlist rather than shipping a full dictionary.

Additional constraints:

- No network access is performed at any point.
- No key derivation trees or address encodings are generated.
- No encrypted keystore files are read or written.
- Output is printed to standard output only.
- Large batch files are processed sequentially in memory.
- Validation never proves ownership of any funds.
- Results should be reviewed manually before any real use.
