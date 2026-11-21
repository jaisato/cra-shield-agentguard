"""Module entrypoint for `python -m cra_evidence_cli`."""

from cra_evidence_cli.infrastructure.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
