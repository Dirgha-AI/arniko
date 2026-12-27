# 0037. Agentic rules ship as an opt-in pack

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `rules/agentic/`, `src/scanners/ruleSources.ts`, `docs/rules.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

AI agent and MCP server code has weaknesses the web packs do not name.
A tool handler can pass a tool argument to a shell or fetch a caller-chosen URL.
It can return the process environment or a whole file.
A config can hardcode a credential, a model response can reach `eval`, and a
tool description can carry an instruction aimed at the model.

Adding those rules to `DEFAULT_RULE_SOURCES` would change the rule set a default
install applies and move the digests pinned by the published suite results. The
`arniko-extra` pack already set the precedent: bundled, offline, opt-in.

## Decision

`rules/agentic/` holds two clean-room packs, `arniko-agentic-python` and
`arniko-agentic-javascript`, registered as one rule source `arniko-agentic` and
left out of `DEFAULT_RULE_SOURCES`. Each pack declares `# fixture-name: class`
and its own fixtures directory, so `arniko rules test rules/agentic` tests every
rule against its vulnerable, safe and negative files. Every rule carries a CWE,
an OWASP mapping, a class and a written limitation.

## Consequences

- An operator names `ARNIKO_RULES_SOURCES=arniko-agentic` to run the rules.
- The default install and the pinned suite digests do not change.
- The rule matrix lists both packs and the seven classes.
- Two packs rather than one, because the verdict refuses two rules that share a
  fixture directory and the Python and JavaScript rules test different files.

## What would reverse this

A default-install re-measurement that includes the agentic pack, or a rule
format that lets one fixture directory hold per-language files without a
collision.
