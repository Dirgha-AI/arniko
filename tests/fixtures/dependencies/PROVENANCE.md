# OSV advisory fixtures

Read from `api.osv.dev` on 2026-11-24T10:08:32.461Z. One file per advisory, verbatim as
returned by `GET /v1/vulns/<id>`; the ids were selected by querying
`POST /v1/query` for each package version below, so the set is exactly what a
database built from the upstream per-ecosystem `all.zip` would hold for those
packages.

Files are laid out per ecosystem, because each upstream archive holds only its
own records: `osv/<ecosystem>/<ID>.json`. A record that covers packages in more
than one ecosystem appears in each of those directories, which is what the
archive would contain.

Every source behind these records is redistributable with attribution: GitHub
Advisory Database (CC-BY 4.0), PyPA Advisory Database (CC-BY 4.0), Go
vulnerability database (CC-BY 4.0) and RustSec (CC0 1.0). None of the records
comes from a Chainguard/Wolfi feed, whose terms forbid redistribution.

`osv-fixtures.manifest.json` records the URL, the read instant and the SHA-256
of every file. `node scripts/refresh-osv-fixtures.mjs` reproduces this set.

| ecosystem | package | version | advisories |
|---|---|---|---|
| npm | lodash | 4.17.15 | GHSA-29mw-wpgm-hmr9, GHSA-35jh-r3h4-6jhm, GHSA-p6mc-m468-83gw, GHSA-r5fr-rjxr-66jc, GHSA-xxjr-mmjv-4gpg |
| npm | lodash | 4.17.21 | GHSA-r5fr-rjxr-66jc, GHSA-xxjr-mmjv-4gpg |
| npm | minimist | 1.2.0 | GHSA-vh95-rmgr-6w4m, GHSA-xvch-5gv4-984h |
| npm | minimist | 1.2.8 | — |
| PyPI | requests | 2.19.0 | GHSA-9hjg-9r4m-mvj7, GHSA-9wx4-h78v-vm56, GHSA-gc5v-m9x4-r6x2, GHSA-j8r2-6x86-q33q, GHSA-x84v-xcm2-53pg, PYSEC-2018-28, PYSEC-2023-74, PYSEC-2026-1872, PYSEC-2026-1873, PYSEC-2026-2275 |
| PyPI | requests | 2.32.5 | GHSA-gc5v-m9x4-r6x2, PYSEC-2026-2275 |
| PyPI | pyyaml | 5.1 | GHSA-3pqx-4fqf-j49f, GHSA-6757-jp84-gxfx, GHSA-8q59-q68h-6hv4, PYSEC-2020-176, PYSEC-2020-96, PYSEC-2021-142 |
| PyPI | pyyaml | 6.0.2 | — |
| Go | golang.org/x/text | v0.3.0 | GHSA-5rcv-m4m3-hfh7, GHSA-69ch-w2m2-3vjp, GHSA-ppp9-7jff-5vj2, GO-2020-0015, GO-2021-0113, GO-2022-1059, GO-2026-5970, GO-2026-6629 |
| Go | golang.org/x/text | v0.3.8 | GO-2026-5970, GO-2026-6629 |
| crates.io | smallvec | 1.6.0 | GHSA-43w2-9j62-hq99, RUSTSEC-2021-0003 |
| crates.io | smallvec | 1.13.2 | — |

Two records are synthetic fixtures rather than OSV downloads, and are not listed
in `osv-fixtures.manifest.json`: `Maven/GHSA-0000-0000-0001.json` carries a GIT
range that cannot be ordered (the unknown control) and
`npm/GHSA-0000-0000-0002.json` is a withdrawn advisory for zod 4.6.5 (the
withdrawn no-finding control).
