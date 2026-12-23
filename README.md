# custom-sast

Python AST static security linter with alias resolution and noqa support.

## Architecture

Parses Python source files without executing them, tracks module and symbol import aliases, flags eval/exec calls (R001), shell=True subprocess invocations (R002), and hardcoded string secrets (R003), and honors token-verified # noqa comments.

## Usage & Verification

```bash
python cli.py /path/to/code --json
pytest -q tests/test_sast.py
```
