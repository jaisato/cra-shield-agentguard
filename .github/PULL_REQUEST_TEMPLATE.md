## Summary

<!-- Describe what phase/feature this PR implements and why. -->

## Architecture & DDD / Hexagonal Compliance

- [ ] Domain layer has zero external framework, HTTP, ORM, or SDK imports.
- [ ] Business invariants live in Entities / Value Objects / Domain Services.
- [ ] Ports are explicitly declared and bound to Infrastructure Adapters in the Composition Root.
- [ ] Microservice runs cleanly in native Docker (WSL2 Ubuntu Linux compatible).

## Security & Compliance Alignment

- [ ] OWASP LLM/Agentic 2026 or CRA/NIS2 control verified.
- [ ] No real secrets, PII, or unpinned risky defaults introduced.

## Verification & Coverage Gate (>= 95%)

- [ ] Unit / integration tests pass locally.
- [ ] Coverage verified **>= 95%** (attach exact coverage output below).
- [ ] Linters and type checks pass without warnings.

```text
Paste exact test & coverage output here
```
