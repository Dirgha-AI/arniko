# The public tier of the threat-intelligence pool

`arniko pool` publishes and reads `arniko.pool/1` records. A record holds one
vulnerability, in one scope, in one of the contract's six states. It carries a
re-runnable proof, and a seal that reaches a signed bundle root.

It is the public half of the design in `plans/THREAT-POOL.md`. That half is
redistributable content only, signed, forkable, and small enough to sign in full.
Licensed feeds — EPSS, EUVD, abuse.ch — stay in the tenant tier. They resolve under
the tenant's own key, because free to read is not free to redistribute.

```
arniko pool sample  --out <dir>
arniko pool publish --from <dir|file> --out <dir> [--issuer <id>] [--sequence <n>]
arniko pool verify  --dir <bundle> [--key <hex>]
arniko pool query   --dir <bundle> [--cve <id>] [--purl <p>] [--state <s>] [--verify [--key <hex>]]
arniko pool cost    [--records <n>]
```

## What makes a record a record

A claim plus the material that lets a second party re-derive it. Nothing is
published that cannot be re-run. The `publish` command refuses a record with no
proof, with a proof that never ran, and with a run whose verdict was not `proven`.
It also refuses a licence that does not permit redistribution, and a state that
claims silence it cannot support.

The refusals are collected and printed with their field paths. A batch that refuses
one record still publishes the rest.

The schema is `schema/pool-1.schema.json`, `additionalProperties: false` at every
level. A document that fails is refused and never repaired. A document a consumer
cannot parse is worse than a loud failure.

## The five invariants

JSON Schema carries what it can; the rest are enforced in `src/pool/validate.ts` and
the verifier. Each ships with a test that fails when the check is removed
(`tests/pool/schema.test.ts`).

1. A state other than `present` is a property of a vulnerability *in a scope*, so it
   cannot be asserted for the universe.
2. An item claiming `verified` carries a seal whose path reaches a signed bundle
   root.
3. An `unattested` item may say only `present`, and only about a repository scope
   named by commit digest. Without both halves, an anonymous submitter could assert
   a path it never walked.
4. Silence — `not_applicable` or `unreachable` — requires a **product** scope that
   names its vendor. A purl or a commit names nothing to bind an issuer to, so a
   silence about one is refused. It also requires `stateSupport.kind: vendor_vex`
   and a `csaf_document` whose issuer is that vendor or a named part of it. "Red
   Hat Product Security" speaks for "Red Hat"; "Totally Legit Hosting Co (Red Hat)"
   does not. The grade must be `vendor_signed`. This is enforced at ingest. The
   second half the design calls for is not built, and this doc should not be read
   as claiming it is. That half is a resolver that resolves the issuer's key
   against the vendor's published product tree and refuses the record again at
   read.
5. A withdrawn item carries its retraction reference.

A structured schema does not make a false silence unrepresentable. It makes one
shape unrepresentable and puts the enforcement point somewhere a test can reach.

## The seal

One ed25519 signature per bundle, not per record. The leaves are the item digests.
The header is signed over the Merkle root, and each item carries its inclusion path.

A per-record signature would mean one online key signing every admitted record.
That is a custody and revocation problem rather than a throughput one. Retracting an
issuer becomes a sweep over headers instead of a rewrite of records.

The leaf is the `sha256:` of the item's canonical bytes **with `provenance.seal`
removed**, because a leaf that contains its own path is its own preimage. Leaf and
node hashes are domain-separated so a leaf cannot be replayed as an internal node.

A signature is sound arithmetic against *any* key, so verification asks for the key
you already trust: `--key <hex>` or `ARNIKO_POOL_KEY`. Without one, `verify` exits 1
and says the signature is self-consistent and unattributed, and `query --verify`
projects every silence down to `present`. An unpinned root proves the bundle
agrees with itself and not who wrote it. `arniko pool publish` prints the key it
signed with so it can be pinned.

A bundle is immutable. `publish` refuses a directory that already holds one, because
a second header beside the first one's item files leaves records the header does not
name.

`arniko pool verify` walks every path, checks the header signature, and refuses a
file the header does not name. Two failures stay apart: a bad signature means the
bundle is not trustworthy at all; a bad path means one item was altered, and the
rest may still be sound.

## Reading: silence never leaks downward

A query answers with the state established for the scope asked about. A consumer
that has not verified seals never receives `not_applicable` or `unreachable`. Those
states are projected down to `present`, with the stored state in `withheld`.

The only direction of error that causes harm is telling someone they are not
affected. An item whose seal does not reach the root is projected the same way, even
when verification was asked for. Dropping it would answer "nothing known".

Results are bounded at 256 items and 2 MB. Selectors are closed and typed, so the
strongest thing an injected string can do is fail a pattern. A selector is an item
id, a CVE or GHSA id, a purl prefix, or one of the six states.

The HTTP surface lives in `src/pool/serve.ts`, mounted at `/v1/live` when
`ARNIKO_POOL_DIR` is set. It has three routes and no write path: `/bundle` with an
ETag, `/findings`, and `/items/<id>` at an immutable URL. URLs inside an item are
inert text; the pool never dereferences one.

## Cost

Two numbers, four orders of magnitude apart, and they are reported separately
because of it:

| | Per record |
|---|---|
| compute, **measured** on the publishing host | ≈ €0.0000002 |
| review by a person, **assumed** at twelve loaded minutes | €9.23 |

`publish` records the CPU the run actually spent and the wall time beside it in the
signed bundle header; `arniko pool cost` measures the same work over a record set.
The review figure is carried as a labelled assumption in its own field. Adding them
would produce a number nobody could act on, and the design's economic argument is
exactly that the platform is about 1% of the cost.

## What this change does not build

Stated so nobody reads the sections above as more than they are:

- **Admission by re-execution.** The pool records that a proof ran and requires the
  verdict; it does not run the proof itself in a sandbox at admission. Nothing here
  moves a finding to `exploitable` — only `src/verify/` does, and only from an
  executed check.
- **Issuer key custody.** The bundle signature is the pool's. Binding a submitter's
  key to a product tree, which would let a vendor's silence through, is not built,
  and the refusal in invariant 4 is what happens instead.
- **The leads table.** T0 submissions are refused rather than stored: this build
  publishes, it does not accept anonymous leads.
- **TAXII 2.1 and TAXII bundles.** The bundle format is documented here and in the
  header; the TAXII/STIX projection is future work.
