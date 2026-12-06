# Limits

Arniko states what it proved. This page states what it does not do, so a reader
does not infer an absence from silence. The long-form page,
[`website/docs/project/limits.md`](../website/docs/project/limits.md), names the
file that decides each limit.

## Platform support

| Platform | Status |
|---|---|
| Linux | Supported. CI runs on `ubuntu-24.04`, and release artifacts are built and verified there. |
| macOS | Best-effort. CI does not cover it, and no release artifact is verified on it. |
| Windows | Not a native target. Run the suite and scanners in WSL2 or a Linux container. Several fixtures and scanner binaries are POSIX. |

A Windows suite failure is environmental until a Linux run reproduces it. The
supported Windows path is the one CI runs: a Linux container or WSL2.

## What is not built

| Capability | Status |
|---|---|
| Single sign-on | Not built. A credential is a bearer API key resolved to a user, an organisation and a role. There is no SAML, OIDC or SCIM. |
| High availability | Not built. One API process serves scans. There is no leader election, shared queue or replica coordination. |
| Hosted tier | Not built. Nothing is served at a public address. The licence gate for hosted use has no service to govern. |
| Published package | Not published. Packaging scripts build and verify the formula, deb, rpm, container and action locally. |
| Independent benchmark | Not built. Arniko wraps existing engines. The corpus labels are ours, so a figure is not comparable with an outside suite. |
| Compliance certification | Not obtained. Control mappings are review material. SOC 2, ISO 27001 and an independent penetration test are planned work. |
| Proof for every CWE | Partial. Templates cover CWE-89, CWE-78, CWE-22 and CWE-95. Every other CWE returns `inconclusive` with the reason. |

## Analysis limits

- **Reachability covers fourteen languages**, with JSX partial. TypeScript,
  JavaScript, Python, Java, Kotlin, Scala, Go, Ruby, PHP, C, C++, C#, Swift and
  Rust. `src/graph/languages.ts` lists them.
- **`unreachable` means the graph found no route.** It is not a claim that no
  route exists. An unresolved call counts as no route. See
  [`src/graph/README.md`](../src/graph/README.md).
- **C and C++ reachability stops at lifetime defects.** A use-after-free or a
  double-free has no sink kind, so the finding stays `present`.
- **The proof layer needs Docker.** A check runs in a container with no network.
  A result produced without isolation cannot mean `exploitable`.
- **A scanner runs only if its binary is on `PATH`.** One that is missing is
  `skipped` with the install command named. In-process scanners still run.

## Reading a result

- A run reports findings in an analysed subset and names the subset.
- A scan that analysed nothing is not a scan that found nothing.
- `unknown` stays `unknown`; it never folds into `unreachable`.
- No result is described as free of findings.
