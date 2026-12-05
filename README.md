![ai-model-fingerprint banner](assets/banner.svg)

# ai-model-fingerprint

[![CI](https://github.com/gravion-ux/ai-model-fingerprint/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/ai-model-fingerprint/actions/workflows/ci.yml) [![CodeQL](https://github.com/gravion-ux/ai-model-fingerprint/actions/workflows/codeql.yml/badge.svg)](https://github.com/gravion-ux/ai-model-fingerprint/actions/workflows/codeql.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)


Defensive checker for AI model files: detects the container format
(GGUF, safetensors, zip-based), computes SHA-256 fingerprints, lists URLs
embedded in the file header region, and verifies model files against a
hash manifest so tampered or swapped weights are caught before loading.

Applied coursework, used here defensively: know exactly which model bytes you
are about to run. It never executes model code.

## Install

```bash
pip install -e .
```

Requires Python 3.11+.

## Usage

```bash
ai-model-fingerprint model.gguf
ai-model-fingerprint --verify manifest.json
```

## Tests

```bash
pytest
```

## License

MIT

## How it works

For each model file the checker sniffs the container format (GGUF,
safetensors, or zip-based), computes a SHA-256 fingerprint, lists URLs
embedded in the header region, and can verify a file against a JSON hash
manifest. A mismatch means the bytes on disk are not the bytes the
manifest recorded, so tampered or swapped weights are caught before any
loader runs.

## Scope and limitations

- Header-region inspection only: URLs or metadata buried deeper in a
  file are out of scope.
- A manifest is only as trustworthy as its source; verify manifests
  through a channel you trust.
- The tool never executes model code and never loads weights.

## Development

```bash
pip install -e .
pytest
```

CI and CodeQL run on every push and pull request. See
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[SECURITY.md](SECURITY.md) for the security policy.
