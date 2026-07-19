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
