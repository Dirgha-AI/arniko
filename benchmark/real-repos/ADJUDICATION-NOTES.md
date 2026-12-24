# Adjudication decisions

| Alert ID | Location | Decision | Confidence | Verified CWE |
|---|---|---|---|---|
| `6fc801537d77253f` | `src/blib2to3/pgen2/grammar.py:124` | `true_positive` | medium | CWE-502 |
| `5b65175f8c74bd52` | `src/blib2to3/pgen2/grammar.py:129` | `true_positive` | medium | CWE-502 |
| `a12c2874a1499c73` | `src/jinja2/bccache.py:71` | `true_positive` | medium | CWE-502 |
| `8a272db2214bcc92` | `src/jinja2/bccache.py:77` | `true_positive` | medium | CWE-502 |

## `6fc801537d77253f` — Black `pickle.load`

The public `Grammar.load(filename)` method opens the caller-selected file and passes its stream directly to `pickle.load`; `_update` runs only after deserialization. CODEBOOK §2.2(1) resolves the disputed reachability question: **“Library implements or exposes the unsafe primitive/operation itself → label on the library's code,”** and **“the public API … is the reachability evidence.”** This is a direct deserializer, not §2.2(2)'s general-purpose builder whose misuse depends on an unseen embedding flow. The paired `dump()` routine does not prove that every file supplied to the public reader is trusted.

## `5b65175f8c74bd52` — Black `pickle.loads`

`Grammar.loads(pkl: bytes)` explicitly accepts a pickle byte string and immediately deserializes it with `pickle.loads`, with no preceding validation. The same CODEBOOK §2.2(1) rule is decisive: the library **“implements or exposes the unsafe primitive/operation itself,”** so its public API supplies reachability. No internal call site or external application flow is required under that rule; absence of an internal caller is not positive safety evidence. The grammar-specific purpose and subsequent `_update` call do not turn this into §2.2(2)'s caller-dependent builder case or mitigate unsafe deserialization.

## `a12c2874a1499c73` — Jinja `pickle.load`

`Bucket.bytecode_from_string(string)` passes caller-supplied bytes through `BytesIO` into `load_bytecode`, which calls `pickle.load`. The fixed magic value establishes format only, while checksum comparison happens **after** unpickling and cannot prevent its behavior. CODEBOOK §2.2(1) says that a library exposing the unsafe operation is labelled on its own code and that the public API is reachability evidence. Consequently, neither an identified external cache attacker nor a particular backend is necessary. Jinja's paired cache writer does not establish trust for every byte string accepted by the public reader.

## `8a272db2214bcc92` — Jinja `marshal.load`

The same public `bytecode_from_string` path reaches `marshal.load` and stores the result in `self.code`. Here the magic and checksum checks precede the cited sink, but they validate format and staleness rather than authenticate the writer; exception handling for malformed values likewise supplies no trust boundary. CODEBOOK §2.2(1), **“Library implements or exposes the unsafe primitive/operation itself → label on the library's code,”** makes the public API sufficient reachability evidence. The `write_bytecode` counterpart proves only that Jinja can produce the format, not that all supplied streams are safe, so the claimed CWE-502 weakness remains present.
