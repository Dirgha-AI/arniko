# Hosting the threat-intelligence pool

Status: hosting design, no implementation. Written 2026-11-24 against
[plans/THREAT-POOL.md](THREAT-POOL.md) §4 and
[plans/THREAT-POOL-FUNDING.md](THREAT-POOL-FUNDING.md) §2, which are in this
repository alongside this document. Every provider figure below was read from the
provider's own page on **2026-11-24**; the URL for each is in §13. Where a term is
ambiguous or I could not read it, §12 says so instead of guessing.

The pool has two tiers and the storage design has to enforce the split, not
merely describe it:

- **Public tier** — only what we may redistribute: CC0 and CC-BY sources, plus
  our own signed statements, digests and pointers. World-readable, no account,
  no key.
- **Tenant tier** — licensed feeds resolved under the customer's own key. The
  pool carries the *resolver*, never the licensed bytes.

---

## 1. The verdict in one paragraph

Adopt the shape that was proposed to be tested, with three corrections. Signed
immutable bundles in Cloudflare R2 are the canonical read path, because R2
charges no egress at any volume and a consumer needs no account to fetch a
bundle. A Hugging Face dataset repository mirrors the public tier for
discoverability. AWS Open Data Sponsorship is the long-term funded home for a
**derived copy**, not the master, because AWS publishes no exit process — no
notice period, no data-export term, no egress allowance on leaving — and exiting
a sponsored account could bill egress nobody budgeted. Zenodo mints one DOI per
release; the read-only query API on Workers with D1 is a convenience that is
explicitly *not* part of the contract. The corrections: the master never lives
only on a sponsored account; the API is documented as non-contractual so a D1
outage cannot be mistaken for a corpus outage; and the index is built from the
signed bundle rather than kept as separate truth, because at 1 TB the index costs
about as much as the bytes.

All three corrections reduce to one rule, and the rule is the point of this
document rather than a preference: **the master lives where the exit is cheap.**
A provider's entry terms are the marketing; its exit terms are the risk. R2 costs
money above 10 GB and stores the master anyway, because moving off it is a copy
to another S3-compatible origin and nothing else. AWS is free at any size and
holds only a copy, because leaving it is the one move with an unbounded bill.
Apply the rule to ourselves as strictly as to the customer: the day Cloudflare
changes a free-tier limit, our exit has to be as cheap as the one we ask a
consumer to make — §10.1 is that runbook line.

---

## 2. The architecture

### 2.1 The read path, in prose

A producer submits an item and its evidence to the ingest queue. The ingest
worker validates it against `arniko.pool/1`, checks the item's source against the
sources register, and — this is the gate that matters — refuses anything whose
source is not marked `redistribute: yes`. Accepted items are folded into the next
delta. A builder then assembles a bundle: a directory of canonical JSON items,
sharded index files, a `manifest.json` carrying per-object BLAKE3 digests, the
retraction list, the release sequence number and the source register digest. The
manifest is signed with the release key and the detached signature is published
next to it. The bundle is written to the `pool-public` R2 bucket under
`v1/bundles/<date>.<seq>/`, where the sequence number is monotonic and an
existing path is never rewritten: a published bundle is a historical fact, and
its objects are content-addressed by the digests in the manifest.

A consumer resolves `https://pool.arniko.dev/v1/manifest.json`, verifies the
signature against a pinned public key, compares the sequence number to what it
already holds, and fetches only the deltas it is missing, verifying each object
against the digest in the manifest. Nothing about that path needs an account, a
token, or our service to be up: an object in R2 with a custom domain is a static
read. That is the property the whole design rests on — a corpus that cannot be
taken down by a bug in our API.

The custom domain matters and is not cosmetic. R2's own docs say the managed
`r2.dev` subdomain "is not intended for production usage and has a variable rate
limit applied to it", throttling once you exceed "hundreds of requests/second" and
throttling throughput too; only a custom domain gets Cloudflare cache in front of
the bucket, and only a custom domain can be cached with Smart Tiered Cache. So:
custom domain, `Cache-Control` set per object class, and the bucket is never
exposed through `r2.dev` in any published URL.

### 2.2 The tenant path, in prose

A tenant calls the resolver with a request, not a bundle download. The resolver
holds only the tenant's configuration — which feeds they are licensed for, and a
reference to a key in the tenant's own KMS, never the key itself. It fetches from
the source under that key, gets a cross-root answer (KEV from CISA, a
`not_affected` from a vendor's CSAF, an EPSS score), and returns it with the
evidence digests. Two storage rules follow:

1. Licensed bytes are never written to the public bucket. The write path asserts
   `redistribute == yes` for every object it is about to place there, and a CI
   check re-derives that from the generated bundle instead of trusting the
   builder.
2. Licensed bytes are not written to the tenant bucket either, by default. Only
   `tenant/<org-hash>/config.json` lives there. A per-tenant response cache can be
   enabled, but only where that source's licence permits storing the data, which
   is a per-source flag in the register, not a per-tenant setting. This is the
   same split that keeps the pool out of the redistribution business and it is
   why the tenant tier is never a file that exists at rest.

### 2.3 Three object classes in one bucket

| Class | Path | Cache-Control | Why |
|---|---|---|---|
| Manifest | `v1/manifest.json`, `v1/manifest.json.sig` | `max-age=60, must-revalidate` | Must be fresh for the 15-minute retraction target |
| Delta | `v1/bundles/<date>.<seq>/delta-*.json.zst` | `max-age=31536000, immutable` | Immutable once written; the retraction is new data |
| Snapshot / index | `v1/bundles/<date>.<seq>/full-*.zst`, `v1/index/<shard>.parquet` | `max-age=31536000, immutable` | Large, content-addressed, never rewritten |

Retraction is the reason this works without cache invalidation. A withdrawn item
is not deleted from an old bundle — an old bundle is a historical fact — it is
published as a retraction record in the next manifest, which consumers read
because its `max-age` is 60 seconds. The window in which a bad item is live is
one polling interval, not one cache lifetime, and no CDN purge is involved.

**The 15-minute target is a property of the manifest, not of every consumer.** A
consumer that polls on the manifest's TTL sees a retraction within a minute of
publication. The reference consumer in §8.1 polls hourly, so for that one the
worst case is 60 minutes, and a consumer who pins an old bundle keeps the
retracted item until it next polls. The design cannot shorten that without
pushing a notification channel, which is a different service. Say 15 minutes for
the manifest and an hour for the modelled consumer, and do not claim the first as
the second.

### 2.4 Where each provider sits

- **R2** — canonical origin. Everything the public can read lives here first.
- **Hugging Face** — a mirror of the public tier, git-versioned, discoverable,
  with streaming access for anyone doing analysis rather than installation.
- **AWS Open Data** — a derived, institutional copy for the Registry listing once
  the corpus clears their bar; never the only copy of anything.
- **Zenodo** — one immutable record per release, for citation. Not a read path.
- **Workers + D1/KV** — the query API, a cache and convenience layer over the
  bundles.

---

## 3. Cloudflare, verified

Read 2026-11-24 from `developers.cloudflare.com/r2/pricing/`,
`/r2/platform/limits/`, `/r2/buckets/public-buckets/`, `/workers/platform/limits/`,
`/workers/platform/pricing/`, `/d1/platform/pricing/`, `/d1/platform/limits/`,
`/kv/platform/pricing/`, `/kv/platform/limits/`.

**R2 pricing.** Standard storage is **$0.015/GB-month**; Class A (mutating:
`PutObject`, `CopyObject`, `ListObjects`, multipart) **$4.50/million**; Class B
(reading: `GetObject`, `HeadObject`) **$0.36/million**. The page states directly:
"There are no charges for egress bandwidth for any storage class" and "For the
Infrequent Access storage class, data retrieval fees apply." Standard storage has
no minimum storage duration; Infrequent Access has 30 days and a $0.01/GB
retrieval fee. Data retrieval is billed as free for Standard. The egress row's
footnote, which the extracted page text drops but the published page carries,
settles the question fully: "Egressing directly from R2, including via the Workers
API, S3 API, and r2.dev domains does not incur data transfer (egress) charges and
is free. If you connect other metered services to an R2 bucket, you may be charged
by those services." There is no fair-use qualifier on R2 egress.

**R2 free tier.** **10 GB-month storage**, **1 million Class A**, **10 million
Class B** per month, egress free. The free tier "only applies to Standard
storage, and does not apply to Infrequent Access storage." Two clauses that
matter more than they look: billing rounds **up to the next unit** ("if you have
used 1.1 GB-month, you will be billed for 2 GB-month"), and `DeleteObject`,
`DeleteBucket` and `AbortMultipartUpload` are free operations, so pruning history
costs nothing.

**R2 limits.** Storage and object count per bucket unlimited; object size up to
5 TiB; 100,000 buckets by default; 100 custom domains per bucket; key length
1,024 bytes. The managed `r2.dev` endpoint is rate-limited and not for
production; custom domain required for caching, WAF rules and per-URL analytics.

**Workers.** Free plan: **100,000 requests/day**, **10 ms CPU** per request,
128 MB memory, 50 subrequests, 100 Workers, 5 cron triggers, 20,000 static asset
files. Paid: **$5/month minimum**, **10 million requests included** then
**+$0.30/million**, **30 million CPU-milliseconds included** then **+$0.02/million
CPU-ms**, CPU ceiling 5 minutes. There is no charge for egress or bandwidth on
Workers.

**D1.** Free plan: **5 million rows read/day**, **100,000 rows written/day**,
**5 GB storage total across the account**, **10 databases**, **500 MB maximum per
database**, 50 queries per Worker invocation. Paid: 25 billion rows read/month
included then $0.001/million; 50 million rows written/month included then
$1.00/million; **first 5 GB storage included then $0.75/GB-month**; 10 GB maximum
per database (explicitly not increasable); 1 TB per account; 1,000 queries per
invocation. The per-database 10 GB ceiling is the constraint that shapes the
index design: at 1 TB of corpus there is no single database that can hold the
index, so it shards across at least three.

**KV.** Free plan: **100,000 reads/day**, **1,000 writes/day**, **1 GB stored**,
1,000 namespaces. Paid: 10 million reads/month then $0.50/million; 1 million
writes/month then $5.00/million; **1 GB included then $0.50/GB-month**; value size
25 MiB. KV is the wrong shape for the index — 1 GB is the whole free allowance
and a corpus index is tens of gigabytes — but it is the right shape for the
manifest pointer and a hot-item cache.

**Project Galileo.** Free cyber security protection for "an organization working
in human rights, civil society, journalism, or democracy". Eligibility is not
self-service: "we offer services through Project Galileo to any proposed
recipient if brought to us by or approved by any one of our trusted partners."
What it provides is attack protection for web properties — DDoS, WAF, CDN — **not
storage or Workers quota**. It would not pay for this design's bill; it would
protect a public front-end if the pool ever had one worth attacking. Applying
through a civil-society partner is plausible once the pool has a non-profit home,
and worthless before that.

**Project Alexandria** (Cloudflare's open-source credits programme). Recurring
annual credits that include "increased requests to Cloudflare Workers and Pages"
and "increased R2 storage for builds and artifacts". Eligibility, in their words:
"maintain an open source project with a recognized OSS license; and operate solely
on a non-profit basis and align with the Project's mission." That second clause is
the gate: Arniko as a company fails it today, and the pool as a stichting or a
company limited by guarantee would pass. This is the single most valuable
Cloudflare programme for the pool and it is blocked on the same entity question
that ARNI-53's funding list records as gating 54 of its 105 rows (that count is
inherited from the sibling report, not rechecked here; §12.13).

**Cloudflare for Startups.** Up to $350k in credits across three tiers; the entry
tier is **$10k** for bootstrapped or self-funded companies "under $1M raised", and
credits cover Workers, D1 and KV and R2 subject to a per-tier cap. Read the caps
carefully: the page states "R2 Object Storage: Covered up to a $2,500 cap for
Tier 3, $5,000 for Tier 2, and $10,000 for Tier 1", and Tier 3 is the $10k entry
tier — so the entry tier covers $2,500 of R2, not $10,000. This is
available to Arniko the company today and it is not available to a non-profit
pool. Use it for the company, not as the pool's hosting strategy; a credit
expires and a free tier does not.

**Is R2 free?** At the pool's starting size, yes, exactly: 5 GB is inside the
10 GB-month allowance, 841,000 Class B reads are inside 10 million, 800 writes
are inside 1 million, and egress is free at any volume, so the bill is $0.00.
That stops being true the moment the corpus passes about 10 GB. It stays *cheap*:
at 1 TB, storage is $14.85/month and egress is still $0.00. The important
distinction for planning is that no Cloudflare charge scales with the number of
consumers — only with bytes stored and operations issued.

---

## 4. AWS Open Data Sponsorship, verified

Read 2026-11-24 from `aws.amazon.com/opendata/open-data-sponsorship-program/` and
`aws.amazon.com/opendata/faqs/`.

**What it covers.** "The program covers Amazon S3 storage costs for the specific
dataset approved under the program, as well as distribution costs such as egress
and cross-region data fees." It does **not** cover compute: "Other AWS services,
such as compute or analytics, are not covered and should be run in separate AWS
accounts." Your own account must be exclusive to the dataset: "The sponsored
account must be used exclusively for storing and distributing the approved Open
Data dataset", and it joins AWS's billing organisation, which you may not leave
without incurring charges ("If you leave, you will incur AWS billing charges from
leaving our billing organization").

**Eligibility as published.** Four criteria, all qualitative: *accessibility*
("well-documented, openly licensed, and in non-proprietary formats"), *cloud
readiness* ("cloud-optimized for use with AWS-native services"), *community
engagement* ("tutorials, blog posts, or usage examples") and *demand*
("demonstrated interest"). Plus a hard licence rule: "Datasets must be
accessible to all users, usable for any purpose, and available at no cost. We
recommend CC BY 4.0 licenses. Licenses that limit commercial use (e.g., CC BY-NC)
or restrict modification (e.g. CC BY-ND) are not permitted."

That licence rule settles the tier question for AWS absolutely: **only the public
tier can ever be sponsored.** Anything resolved under a customer's key carries a
licence that restricts use or access by definition, and the FAQ names both
exclusions (NC licences, gated access) explicitly. There is no version of this
programme that hosts the tenant tier.

**What "cloud-optimised" means in their terms.** They do not publish a test. The
sponsorship page describes it as a collaboration to "develop cloud-native
formats, tools, and techniques that make your data easier and cheaper to use",
and the FAQ gives the operative instruction: "We recommend uploading individual
files rather than archives. This improves accessibility and allows users to
download only what they need without downloading large tarballs or ZIP files."
So in practice: uncompressed or independently decompressible individual objects,
readable in ranges, with a documented schema — not a tarball. A publisher who
ships everything as `pool-full.tar.zst` should expect to be asked to change it.
The exact bar is unstated; §12.2 records that.

**What a small dataset has to look like.** AWS publishes **no minimum size** and
no numeric threshold anywhere on the page or in the FAQ; the filters are the four
qualitative criteria. The honest reading — this is my inference, not their text —
is that a 5 GB corpus is judged on *demand* and *engagement*, because it cannot
possibly be judged on scale, so the application is won with a documentation
package: a Registry YAML, a data dictionary, a tutorial notebook "based on our
provided template" that "includes a community challenge", and evidence of use.
Decisions are "generally within a two-week period", rolling. Renewal re-reviews
usage metrics.

The practical conclusion: AWS should not be in the first-release path. It costs
nothing to apply and about two weeks to learn, and nothing in the pool design
depends on it. Apply once there are real consumers to point at.

---

## 5. Hugging Face, verified

Read 2026-11-24 from `huggingface.co/docs/hub/storage-limits`,
`/docs/hub/storage-backends`, `/docs/hub/repositories-licenses`,
`huggingface.co/terms-of-service`, and the Hub's Spaces grants reference.

**What a public dataset repository can hold.** "There is no per-repo size limit
for models and datasets, but uploads count against your account's total storage
quota." Structural limits, published as recommendations with two hard ones: files
per repo recommended **<100k**; entries per folder hard-capped at **10k**; file
size recommended **<200 GB** with a stated hard limit: "no single file will exceed
500GB. I.e. 500GB is the hard limit for a single file size." Files are served via
CloudFront, and their docs note that very large files are not cached well by it —
a real reason to shard.

**Storage ceiling.** Public storage on a free account is **"best-effort"** — no
number is published, and the page says they "ask users and organizations to make
sure any uploaded large model or dataset is as useful to the community as
possible (as represented by numbers of likes or downloads)". PRO includes "Up to
10TB" of public storage; Team is 12 TB base plus 1 TB per seat; Enterprise 200 TB
base. Private storage is 100 GB on free. Add-on pricing is $12/TB/month up to
20 TB. There is also a published grant path: "In some cases, additional storage
grants are available for high-impact open-source work where a paid plan genuinely
cannot cover the need. Contact us with evidence of community impact (likes,
downloads, citations)."

So: **do not plan against a number.** For a 5 GB mirror, a free account is fine.
For 100 GB in a public dataset repo, best-effort is still probably fine but is
unenforceable as a commitment, and there is no SLA anywhere in this section.

**Versioning and deduplication.** The Hub has moved from file-level Git LFS to
Xet, which "enables chunk-level deduplication, smaller uploads, and faster
downloads than Git LFS" and deduplicates "at the level of bytes": "When a file
backed by Xet storage is updated, only the modified data is uploaded." That
changes the mirror's cost model completely — a daily full snapshot that differs
by a few thousand lines uploads only the changed chunks, so the mirror can keep
14 retained snapshots without 14× the upload traffic. It does not change the
accounting: each version still counts against the storage quota as stored bytes.

**Redistributing third-party licences.** The Hub lets you declare any of a long
list of licence identifiers in the card metadata, including `cc0-1.0`,
`cc-by-4.0`, `etalab-2.0`, `odc-*` and the CDLA family; there is no licence
enforcement, only declaration. The ToS puts the obligation on the uploader: "You
are solely responsible for the Content you post… You represent and warrant that
you have ownership, control, and responsibility for the Content." Hugging Face
does not indemnify and does not adjudicate. So the mirror inherits exactly the
same obligation the pool already carries, and the sources register — not the
dataset card — is the system of record for what may be mirrored. The dataset card
must carry per-source provenance, and the licence field must be the most
restrictive source in the repository or the whole repository must be split, which
is a reason to mirror **only the public tier** and to keep CC0 and CC-BY sources
in separate repositories.

**Hardware and community grant programmes.** The published grant for compute is
the **Community GPU grant for Spaces** — free dedicated GPU hardware for public
demos where a paid plan cannot cover it, applied for via a Community Tab
discussion on the Space, with the note that "open and publicly-facing applications
by researchers, tinkerers, and institutions are typically approved". That is
hardware for an inference demo, not storage and not CI. It is not useful for this
pool's hosting and would be useful for a public verifier demo where an analyst
points a model at a bundle. Separate, and worth one line: the storage grant in the
previous paragraph is the one that matters for the mirror.

---

## 6. Zenodo, verified

Read 2026-11-24 from `about.zenodo.org/policies/`, `help.zenodo.org/docs/deposit/about-records/`
and `/manage-versions/`.

**DOI minting.** "Zenodo will automatically register a Digital Object Identifier
(DOI) for a record once you publish it… Zenodo register DOIs with DataCite." No
DOI on a draft; publishing mints one. Versions get their own DOI: "Technically,
this is a completely new record with separate metadata, files and persistent
identifier… linked to all previous and future versions." So a release has a
version DOI and the concept DOI that always resolves to the latest — cite the
version DOI in a paper, the concept DOI in a README.

**Size limits.** "Total files size limit per record is 50GB. Higher quotas can be
requested and granted on a case-by-case basis." 50 GB is a policy limit, not a
hard technical wall, and the criteria for a higher quota are not published.

**Permanence.** This is the part to read carefully, because it is stronger and
weaker than people assume. Strong: files are immutable after publication —
"Files and the persistent identifier CANNOT be modified"; metadata can be. Stored
at CERN "primarily Geneva, with replicas in Budapest", on a distributed
filesystem "backed up to tape on a nightly basis", with MD5 fixity checked
regularly. Retention is "for the lifetime of the repository… the lifetime of the
host laboratory CERN, which currently has an experimental programme defined for
the next 20 years at least." Weak: "Zenodo makes no promises of usability and
understandability of deposited objects over time" — bit-level preservation only.
And closure is handled by best efforts: "In case of closure of the repository,
best efforts will be made to integrate all content into suitable alternative
institutional and/or subject based repositories."

So Zenodo is a citation mechanism with a 20-year-plus horizon and no functional
preservation guarantee. It is not a backup and it is not a read path. The design
consequence: each release deposits **one compressed bundle plus its manifest and
signature**, not the item set, and 50 GB per record means that at 1 TB the release
must be split across ≥20 records with one manifest record binding them — or a
higher quota requested, with no published assurance it will be granted.

---

## 7. The comparables, one line each

- **Software Heritage** — free, permanent archive of *source code*, identified by
  an SWHID, which their docs describe as "an intrinsic identifier designed for
  software… [that] complements extrinsic identifiers like DOIs". The right place
  for the bundle builder's source and the schema, not for the corpus. Read
  2026-11-24, `softwareheritage.org` and `docs.softwareheritage.org`.
- **Internet Archive** — free hosting for public collections with item-level
  identifiers and an upload API, but no published SLA and no terms for
  high-volume serving that I could read today; worth one line as a
  long-tail cold copy, not as the origin.
- **Storacha / Filecoin** — S3-compatible at "**$5.99 per TB per month**", no API
  or retrieval fees, egress "$0 subject to reasonable use", 1 TB free for 30 days,
  and content-addressed storage as a native property. Cheap per TB but *more
  expensive than R2 at every size the pool will occupy*, since R2's egress is
  unconditionally free and its storage is $15/TB. Note the naming: the pricing
  page at `storacha.network/pricing` is served under the heading "Fil One", which
  I record rather than resolve.
- **GitHub releases** — the limits are generous (up to 1,000 assets per release,
  each under 2 GiB, and "no limit on the total size of a release, nor bandwidth
  usage") but it is the wrong shape for a corpus: assets are release-scoped, not
  content-addressed; there is no per-object conditional GET for deltas; a
  re-upload produces a new asset rather than a new version of a stable URL;
  release assets carry no `Cache-Control` control; and the Acceptable Use
  Policies have an "Excessive Bandwidth Use" clause that a corpus mirror is
  exactly the kind of traffic to trip. Fine for the bundle builder binary,
  unsuitable for the bundles.

---

## 8. Cost

### 8.1 The load model

Fixed for the table: **1,000 consumers**, each polling the manifest hourly
(720,000 Class B/month), fetching 4 deltas a day at 5 MB (120,000 reads, 600 GB),
and re-fetching one full snapshot a month at 700 MB (1,000 reads, 700 GB). Total
**841,000 Class B operations** and **≈1,300 GB of egress per month**. Writes are
~800 objects/month (24 deltas a day, 30 fulls, 30 manifests, index shards).
Query API traffic is ~72,000 requests/month, served by Workers.

Index size is derived from the corpus at 8% of live bytes, with history at 2.3×
live, both consistent with `THREAT-POOL.md` §4.2's 5 GB starting corpus.

### 8.2 Monthly, at three sizes

| Line | 5 GB | 100 GB | 1 TB |
|---|---|---|---|
| Corpus live (8% of which is index) | 1.5 GB | 30 GB | 300 GB |
| Stored including retained history | 5 GB | 100 GB | 1,000 GB |
| R2 storage ($0.015/GB-mo, first 10 GB free) | **$0.00** | **$1.35** | **$14.85** |
| R2 Class A (800/month, 1M free) | $0.00 | $0.00 | $0.00 |
| R2 Class B (841,000/month, 10M free) | $0.00 | $0.00 | $0.00 |
| R2 egress (1,300 GB/month, free) | **$0.00** | **$0.00** | **$0.00** |
| Workers Paid subscription | $5.00 | $5.00 | $5.00 |
| Workers requests (72k of 10M included) | $0.00 | $0.00 | $0.00 |
| D1 index storage (5 GB included, $0.75/GB-mo) | $0.00 | $0.00 | **$14.43** |
| D1 rows read (2M of 25B included) | $0.00 | $0.00 | $0.00 |
| Hugging Face mirror (public, best-effort) | $0.00 | $0.00 | $0.00 |
| Zenodo deposit (≤50 GB/record) | $0.00 | $0.00 | $0.00 |
| AWS sponsored copy (if accepted) | $0.00 | $0.00 | $0.00 |
| **Hosting total** | **$5.00** | **$6.35** | **$34.28** |
| Same, on the Workers Free plan | **$0.00**¹ | n/a | n/a |

¹ At 5 GB the whole thing is $0.00 on the free plan: 100,000 requests/day and a
120 MB index inside a 500 MB database. It is not a production plan — one busy
hour of API traffic exhausts the daily allowance — but it is a real zero for a
reference deployment and for the first bundle.

**The line that matters is the one that is not in the table.** The same 1,300 GB
of egress, to the same 1,000 consumers, at S3 Standard's $0.09/GB would be
**$117.00/month** — and at 10,000 consumers, $1,170/month. R2's free egress is the
entire reason this corpus can be public.

**Two things the table says that are easy to miss.** First, at 1 TB the index
costs about as much as the bytes ($14.43 vs $14.85); the corpus is nearly free
to store and the *lookup* is what grows. Second, AWS sponsorship would remove
$14.85/month of R2 storage and nothing else, so at 1 TB it saves 43% of the bill
but its real value is that it caps the downside of unbounded bandwidth and
storage growth — not that it makes an expensive thing free.

**Busy-month sensitivity.** At 10,000 consumers polling every 15 minutes,
Class B rises to 28.8M/month, of which 18.8M is billable: **$6.77/month**. The
same traffic through the query API instead of the bundle path puts Workers at
$11.77/month: $5.00 subscription, 18.8M requests at $0.30/M ($5.64), and CPU of
3 ms/request = 86.4M ms against the 30M included ($1.13). So even a 10× consumer
base keeps hosting under $50/month. Hosting is not the cost of this pool at any
plausible size.

### 8.3 What is free, what is merely cheap

| Provider | Free | Cheap | Not free |
|---|---|---|---|
| R2 | 10 GB-month, 1M Class A, 10M Class B, all egress | $0.015/GB-mo, $0.36/M reads | Infrequent Access retrieval, >100k buckets |
| Workers | 100k req/day, 10 ms CPU | $5/mo, $0.30/M req, $0.02/M CPU-ms | — |
| D1 | 5M rows read/day, 5 GB storage, 10 databases | $0.75/GB-mo, $1.00/M writes | — |
| KV | 100k reads/day, 1k writes/day, 1 GB | $0.50/GB-mo, $5.00/M writes | — |
| Hugging Face | public storage, best-effort, no published cap | $12/TB/mo add-on | private beyond 100 GB |
| Zenodo | up to 50 GB/record, DOI included | higher quota on request | — |
| AWS Open Data | storage + egress, if accepted | — | compute, any other service, NC/ND licences |

"The free tier" is a real zero on R2 for storage, reads and egress at starting
size. Everywhere else "free" is an allowance that a moderately successful corpus
exceeds, and the amounts are small enough that the honest planning number is
"tens of dollars a month, forever".

---

## 9. The write path, and what it costs to moderate

### 9.1 Per contribution

A contribution arrives as an item plus evidence. Automated gates: schema
validation, signature verification, source licence check against the register,
duplicate and conflict check, scope match. Roughly 80% pass and are queued for
the next delta with no human involvement. The other 20% need a person for about
ten minutes: is the evidence real, is the scope right, is the state supported by
what is attached. At 100 contributions a week that is **3.3 hours/week**.

### 9.2 Per release

There are three release classes and only two of them need a human.

- **Hourly delta** — automated. Signed, published, no review. Cost: seconds of
  CPU and one Class A write.
- **Daily full snapshot** — automated, conditional on every gate passing on the
  delta set. If any gate fails the snapshot is held and the delta keeps flowing,
  which is the correct failure direction: an incomplete full bundle is worse than
  a delayed one.
- **Weekly review** — a human reads a sample of the week's accepted items (say
  50 of several thousand), signs off the sampling result, and checks the
  retraction list is empty or explained. **1 hour/week.**

**Retractions are the expensive part** and the only part that cannot be
automated: one a month at four hours including the incident write-up is
**1 hour/week**. A retraction is also the one release that must be published out
of band, immediately, because it changes an answer a consumer may already have
acted on.

### 9.3 Per source

Each new source is about two days of licence reading to decide its tier and its
redistribution flag, and roughly ten new sources a year is **1.7 days/month**.
This is why the sources register is a first-class artifact and not a comment in
the ingest code: it is the document a lawyer reads.

**Total, counted line by line:** 14.4 + 4.3 + 4 + 13.6 ≈ **36 hours a month**,
which is 0.23 of a 160-hour month. At a loaded $120k–160k that is
**$2,300–$3,100/month, or $28k–37k a year** — against $5–35 a month of hosting.
`THREAT-POOL.md` §4.3 carries the same work at $4,000–5,500/month (0.33 FTE); the
difference is on-call and incident headroom that a line-by-line count does not
include, and the larger figure is the one to budget. Either way the ratio holds:
the platform is ~1% of the cost and people are ~99%.

---

## 10. Failure modes and portability

Each provider is listed with what breaks, how it would be noticed, and what the
portability plan is. The design constraint that makes all of this survivable:
**bundles are content-addressed and the manifest is the only index.** Any origin
that can serve bytes at a path can serve the pool; moving is a base-URL change
plus a re-upload, not a regeneration.

### 10.1 The day a free-tier limit changes

This is the one failure nobody gets to rehearse, so it gets a runbook line rather
than a table cell. The rule from §1 applies to us: our exit has to be as cheap as
the one we ask of a consumer.

**What we hold, and where.** The read path is `https://pool.arniko.dev` on an R2
bucket behind a custom domain we control. The domain is the point — it is not
`r2.dev` and it is not a Cloudflare-generated hostname, so re-pointing it at
another origin is a DNS and rewrite change, not a migration of identity. Behind
it: the full corpus with 90 days of deltas on R2 (the master); the public tier as
full snapshots on Hugging Face (a mirror); one Zenodo record per release
(immutable, for citation); and, once accepted, the AWS sponsored copy (derived).

**How we notice.** Two independent signals. The monthly price-page diff (§11 step
15) catches a published change. A synthetic consumer fetches
`/v1/manifest.json` and the newest delta from every origin once a day and alarms
on a non-200, a signature failure or a digest mismatch; that catches an
enforcement change weeks before anyone announces one. Neither is proof against a
silent quota reduction, and neither is expensive.

**What the consumer sees.** A signed `origins.json` at `https://pool.arniko.dev/v1/origins.json`
listing origins in preference order, each with its own base URL and public key
fingerprint. Clients iterate the list on failure. The manifest format does not
change; a consumer that has only ever read one origin keeps working, and one that
honours the list survives our origin disappearing. The list itself must be
re-published from a second location we control, or it is a single point of
failure pretending to be a failover.

**The migration, timed.** Copying is linear in bytes and bounded by the slowest
link: at 1 TB, 100 Mbit/s is about 24 hours, 1 Gbit/s about 2.4 hours, and a
same-region object-to-object copy is far quicker than either. Nothing is
regenerated, because objects are content-addressed and the digests already exist
in the manifest — the copy is verified by re-running the existing verifier against
the new origin, which is the same acceptance test a release passes (§11 step 10).
The work is: copy, verify, publish `origins.json` with the new origin first, watch
the synthetic consumer go green, then retire the old origin after one release
cycle. Two days of a person's attention, of which almost all is waiting.

**What we cannot do cheaply.** If the limit that changes is *egress* rather than
storage, the copy is free from R2 and the new origin may not be — so the fallback
order matters. Backblaze B2 publishes free egress up to 3× stored and Storacha is
$5.99/TB with no API or retrieval fees (both as quoted on Storacha's own
comparison table, §13 #23 — B2's page is not verified here), and either can sit
behind the same domain. That is the
plan: not a promise that hosting stays free, but a promise that a free-tier change
costs a weekend and a DNS record rather than the corpus.

| Provider | What breaks if terms change | Detection | Portability plan |
|---|---|---|---|
| **R2 storage free tier** (10 GB → smaller) | Storage line grows by cents; nothing functional | Price-page diff | Nothing to do; the bill is already modelled |
| **R2 egress becomes charged** — the one that would hurt | The design's central assumption. 1,300 GB/month → $117/month at S3 rates | Price-page diff, monthly cost report | Bundles are immutable and content-addressed: `origin` in the consumer config becomes a list, so a second origin (Backblaze B2, Storacha) can be added and the old one retired. Migration is a copy, and a copy over an unmetered path (Cloudflare→R2 is free; R2→R2 free) |
| **R2 operation pricing** | Reads cost $0.36/M beyond 10M; at 10× consumers that's $6.77 | Usage metrics | The ETag on the manifest already collapses most polls; deltas are per-consumer only when changed |
| **Workers free/paid terms** | Query API degrades; bundles unaffected | Error rate | API is non-contractual. Clients fall back to the bundle path, which needs no Worker |
| **D1 10 GB/database or 5 GB included storage** | Index cannot grow in place | Storage metrics | Index is rebuilt from bundles, so it can move to Parquet-on-R2 read by a Worker, or to any SQLite-compatible host, without losing anything |
| **Hugging Face storage policy or ToS** | Mirror stops being free or stops being allowed | Quota errors, docs diff | HF is a mirror, never canonical. Delete it and the pool is unchanged; re-point the README |
| **AWS sponsorship ends or renewal is refused** | Egress out of AWS would be billed to us — the reason AWS is not the master | Renewal email, usage metrics | Because the master is R2, the AWS copy is derivable. On notice: build a final bundle set, push to R2 and Zenodo, close the sponsored account. Budget a one-off egress: 1 TB out of S3 is ~$90, so the exit cost is bounded and known |
| **Zenodo policy or repository closure** | DOIs keep resolving per their succession plan, "best efforts" only | Policy page diff | Two independent cold copies: a checksummed local archive, and the R2 retained history. Do not treat Zenodo as the backup |
| **Project Galileo / Alexandria eligibility** | Credits do not arrive, or are withdrawn | Application outcome | Both are upside, never in the baseline. The baseline is $0–35/month of list price |
| **A source changes licence** | Redistribution becomes unlawful; must unpublish | Sources register review, licence watch | Retraction record plus object deletion from the public bucket and the HF mirror; the sources register digest in the manifest is what makes the affected bundles enumerable |

**The one structural risk.** Every cheap option here is cheap because a provider
is choosing to lose money on storage and bandwidth. The plan assumes that choice
can be withdrawn, and the mitigations above are ordered so that the *last* thing
to break is the ability to hand a consumer a bundle they can verify offline. That
property does not depend on any provider.

---

## 11. Runbook: publish the first bundle

One page, in order. Items marked **[today]** work now; **[builder]** depend on the
bundle builder, which does not exist yet (`THREAT-POOL.md` is a design proposal).

1. **Create the Cloudflare account and enable R2.** Their own getting-started
   page is explicit: "You need a Cloudflare account with an R2 subscription… Complete
   the checkout flow to add an R2 subscription to your account." The free
   allowance is a billing construct, so the checkout happens even at $0.
2. **Create two buckets:** `arniko-pool-public` and `arniko-pool-tenant`. Neither
   is public yet.
3. **Attach a custom domain** (`pool.<domain>`) to `arniko-pool-public` only. Do
   **not** enable the `r2.dev` subdomain in anything published; it is rate-limited
   and documented as non-production.
4. **Create a scoped API token** with object read/write on
   `arniko-pool-public` only, and a second with no permissions on
   `arniko-pool-tenant` beyond the tenant prefix. Store both in the secret store,
   not in the repository.
5. **Set the bucket CORS policy** to allow `GET` and `HEAD` from any origin, and
   nothing else. A public corpus does not need a browser to do more than read.
6. **[builder] Build:** `arniko pool bundle --from <corpus> --out dist/`. Expected
   output: `manifest.json`, `manifest.json.sig`, `delta-*.json.zst`,
   `full-*.zst`, `index/*.parquet`, and a `verify.log` line per object with its
   BLAKE3 digest.
7. **[builder] Sign:** the release key signs the manifest digest with ed25519
   through `crates/dtrack-rs`. Today that is a Rust binary; the napi binding is
   not wired yet, so this step is `cargo run -p dtrack-rs -- sign-manifest`,
   and it will be `arniko pool sign` once the binding lands. Verify the signature
   with the public key before uploading — a published bundle that fails signature
   verification is worse than an unpublished one.
8. **Upload, in this order:** full snapshots and index shards first, deltas
   second, `manifest.json.sig` third, `manifest.json` last. The manifest is the
   publish — anything fetched between steps is consistent because the old manifest
   still points at the old objects. Upload with the S3 API against the documented
   endpoint:

   ```bash
   export R2="https://${ACCOUNT_ID}.r2.cloudflarestorage.com"
   aws s3api put-object --endpoint-url "$R2" \
     --bucket arniko-pool-public --key "v1/bundles/2026-11-24.1/full-0001.zst" \
     --body dist/full-0001.zst --content-type application/zstd \
     --cache-control "public, max-age=31536000, immutable"
   aws s3api put-object --endpoint-url "$R2" \
     --bucket arniko-pool-public --key "v1/manifest.json" \
     --body dist/manifest.json --content-type application/json \
     --cache-control "public, max-age=60, must-revalidate"
   ```

9. **Verify from outside:** `curl -sI https://pool.<domain>/v1/manifest.json`
   should return `200`, a `cf-cache-status` header, and your `Cache-Control`.
   `curl -sI https://pool.<domain>/v1/bundles/<...>/full-0001.zst` should return
   the immutable header, and a second request should show `cf-cache-status: HIT`.
   If the header is missing, the custom domain is not attached and you are on
   `r2.dev` or the raw bucket — stop and fix that.
10. **[builder] Prove the consumer path:** run the verifier against the published
    URL with the pinned public key and the sequence number from the previous
    release. This is the acceptance test for a release: a fresh consumer can
    verify it with nothing but the public key.
11. **Publish `v1/origins.json`** — signed, listing each origin's base URL and key
    fingerprint in preference order — and point the synthetic consumer at every
    origin. Do this on the first release, not after the first outage: the failover
    list is worthless if consumers have never seen one. Publish it from a second
    location you control as well, or it is a single point of failure wearing a
    failover costume (§10.1).
12. **Zenodo.** Create a deposit for this release, upload the full bundle, the
    manifest and the signature, and publish. Record the version DOI in
    `CHANGELOG.md` and the concept DOI in the README. Use the web UI: Zenodo's
    API paths have changed recently and I did not verify which endpoint is
    current (§12).
13. **Hugging Face.** `hf upload <org>/arniko-threat-pool-public dist ./` against a
    dataset repository, with a dataset card carrying per-source provenance and
    the most restrictive licence in the repository. Mirror full snapshots only —
    deltas belong on R2, and Xet's byte-level deduplication makes repeated
    snapshots cheap to upload but they still count as stored bytes. **[today]**,
    the CLI exists; the card and the repository do not.
14. **Record the release** in `CHANGELOG.md` with the sequence number, the
    manifest digest, the Zenodo version DOI and the R2 path.
15. **Monthly, put it in the calendar:** diff each provider's pricing page against
    the copy in `docs/hosting/pages/` and open an issue if a number moved. That
    check is the entire defence against a quiet free-tier change, and it takes
    ten minutes.

---

## 12. What I could not verify, and where the terms are unclear

1. **AWS's definition of cloud-optimised.** The programme page and FAQ describe
   the goal and say not to upload archives, but publish no test. Whether a corpus
   of individually addressable JSON items with a Parquet index passes is an
   inference from their guidance, not a quoted criterion.
2. **AWS minimum dataset size.** Not published. The four criteria are the only
   published filters, and "demand" is the one a new corpus cannot yet satisfy.
3. **AWS exit terms.** Nothing published on notice period, data export or egress
   on leaving. The FAQ only says bills resume if you leave their billing
   organisation. The plan therefore treats a sponsored copy as disposable.
4. **Hugging Face free public quota.** "Best-effort" with no number. Any estimate
   of when a mirror becomes unwelcome is a guess.
5. **Zenodo's higher-quota criteria.** "Case-by-case" with no published standard;
   the 50 GB figure is policy, not enforcement.
6. **Zenodo API paths.** The legacy deposit API and the newer records API differ;
   I did not verify which is current, so step 11 says use the web UI.
7. **Project Galileo scope.** Eligibility is by organisation category and
   partner approval. Whether a data service — as opposed to a website under
   attack — qualifies was not stated, and it does not matter until there is a
   front-end.
8. **Project Alexandria's "solely on a non-profit basis".** Whether a
   non-profit-hosted pool run by someone who also sells a scanner qualifies is a
   judgement Cloudflare makes, not a rule I can read.
9. **Storacha branding.** `storacha.network/pricing` serves a page headed "Fil
   One". The prices are as quoted; which entity bills them is not resolved here.
10. **Internet Archive's bulk-serving terms.** I did not find and read terms
    covering high-volume programmatic access, so it stays a one-line mention
    rather than a recommendation.
11. **Hetzner and other non-provider figures** carried over from `THREAT-POOL.md`
    §4 were not re-checked today; only the Cloudflare, AWS, Hugging Face, Zenodo
    and comparable figures above were read on 2026-11-24.
12. **Two figures inherited from `THREAT-POOL.md` were not re-derived here.** The
    5 GB starting corpus and the 2.3× history multiplier come from its §4.2, and
    the 0.33 FTE moderation budget from §4.3. The documents themselves are now in
    `plans/` beside this one, so a reader can check them; what I did not do is
    independently re-measure the corpus split or recount the moderation hours
    from scratch. §9.3 disagrees with §4.3 by a rounding and says why.
13. **Notice of a free-tier change.** I found no published commitment from
    Cloudflare, Hugging Face or AWS to give notice before changing or withdrawing a
    free tier. The plan assumes none exists and treats detection as our job (§10.1),
    which is the honest posture but not a guarantee that a change arrives with any
    warning at all.
14. **The "54 of the 105 funding rows" figure** in §3 comes from ARNI-53's
    completion report, which lives with the reports in the captain drive rather
    than in this repository. It is carried as context for why the entity question
    matters, and it is not a load-bearing number in this plan.

---

## 13. Sources

All read 2026-11-24.

| # | URL | What it establishes |
|---|---|---|
| 1 | `https://developers.cloudflare.com/r2/pricing/` | R2 storage, Class A/B rates, free tier, no egress charges, and the egress footnote (read from the page's raw HTML, since the extracted text drops it) |
| 2 | `https://developers.cloudflare.com/r2/platform/limits/` | Object/bucket limits, `r2.dev` rate limiting |
| 3 | `https://developers.cloudflare.com/r2/buckets/public-buckets/` | Custom domain, caching, `r2.dev` non-production |
| 4 | `https://developers.cloudflare.com/r2/api/s3/api/` | S3 endpoint `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` |
| 5 | `https://developers.cloudflare.com/workers/platform/limits/` | 100k req/day free, 10 ms CPU, plan table |
| 6 | `https://developers.cloudflare.com/workers/platform/pricing/` | $5/mo, 10M req, 30M CPU-ms, overage rates |
| 7 | `https://developers.cloudflare.com/d1/platform/pricing/` | D1 rows, storage, included allowances |
| 8 | `https://developers.cloudflare.com/d1/platform/limits/` | 10 GB/database, 500 MB free, 1 TB/account |
| 9 | `https://developers.cloudflare.com/kv/platform/pricing/` | KV reads/writes/storage pricing |
| 10 | `https://developers.cloudflare.com/kv/platform/limits/` | KV free limits, 25 MiB value |
| 11 | `https://www.cloudflare.com/galileo/` | Galileo categories, partner approval |
| 12 | `https://www.cloudflare.com/lp/project-alexandria/` | OSS credits, non-profit requirement |
| 13 | `https://www.cloudflare.com/startups/` | $10k entry tier, <$1M raised, and R2's per-tier caps ($2,500 / $5,000 / $10,000) |
| 14 | `https://aws.amazon.com/opendata/open-data-sponsorship-program/` | Coverage, criteria, onboarding, ~2 week decisions |
| 15 | `https://aws.amazon.com/opendata/faqs/` | Storage+egress coverage, licence rules, no archives, no compute |
| 16 | `https://huggingface.co/docs/hub/storage-limits` | No per-repo limit, 500 GB file cap, 10k files/folder, plans, grants |
| 17 | `https://huggingface.co/docs/hub/storage-backends`, `/docs/hub/xet/overview` | Xet byte-level deduplication; the two Xet quotes are verbatim from the overview page |
| 18 | `https://huggingface.co/docs/hub/repositories-licenses` | Licence identifiers |
| 19 | `https://huggingface.co/terms-of-service` | Uploader responsibility for content rights |
| 20 | `https://about.zenodo.org/policies/` | 50 GB/record, retention, replicas, fixity, withdrawal |
| 21 | `https://help.zenodo.org/docs/deposit/about-records/` | DOI minting, immutability, version DOIs |
| 22 | `https://help.zenodo.org/docs/deposit/manage-versions/` | New version = new DOI, file import |
| 23 | `https://storacha.network/pricing` | $5.99/TB/month, free egress subject to reasonable use |
| 24 | `https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases` | 1,000 assets, 2 GiB each, no total limit |
| 25 | `https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies` | Excessive bandwidth use clause |
| 26 | `https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github` | 100 MiB block, <5 GB repository guidance |
| 27 | `https://www.softwareheritage.org/` | Software Heritage's scope |
| 28 | `https://developers.cloudflare.com/r2/get-started/` | R2 subscription required to create a bucket |
| 29 | `https://huggingface.co/docs/huggingface_hub/guides/upload` | `hf upload` usage form |
| 30 | `https://docs.softwareheritage.org/devel/swh-model/persistent-identifiers.html` | SWHID as an intrinsic persistent identifier |

---

## 14. What would change this decision

- **If the corpus is going to exceed 10 TB**, the index design has to change
  before the bytes do: D1 becomes the wrong store and the index moves to
  partitioned Parquet on R2 read by a Worker, or to an external columnar engine.
  This is the first thing that stops scaling and it is not visible in the bill
  until it is.
- **If a single consumer can pull the corpus daily**, egress at scale argues for
  pushing that consumer to the AWS sponsored copy and keeping R2 for the
  long tail. R2 stays free either way, but concentration is a risk to a single
  account, not a cost.
- **If the tenant tier ever needs stored licensed data** — a customer who wants
  the pool to cache their feed rather than resolve it live — that is a different
  legal position and a different architecture (per-tenant encryption, per-tenant
  deletion, residency). It is out of scope here and should stay out until a
  customer pays for it.
- **If the non-profit entity lands**, apply to Project Alexandria in the same
  week. It is the only programme found that credits exactly this shape of
  workload, and it is gated on nothing else.
