# Fix-suggestion fixtures

Synthetic offline fixtures written for the fix-suggestion tests. They are not
upstream advisory records and carry no upstream provenance claim.

- `tree/` declares direct runtime dependencies, a ranged dependency whose fix is
  outside the declared range, a runtime advisory with no fixed version, and two
  development-only dependencies (one without a fix, one with a fix).
- `osv/npm/` is an advisory directory in OSV shape covering fixed versions,
  multiple ranges, no-fix ranges and development-only packages.
