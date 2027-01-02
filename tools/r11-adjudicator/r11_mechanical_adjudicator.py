#!/usr/bin/env python3
"""R11 Phase 1 - deterministic mechanical adjudicator (CPU only, no model call).

Scope: the 221-class frozen registry (177 secrets, 29 C-family SAST, 8 IaC,
7 SCA) plus the two out-of-registry claim kinds found in the W2 fixtures
(github-actions-pinning, fnd_*).

Adjudication contract (per R11 proposal section 2.3):
  input : one packet row (claim_id, locator, pinned commit, class) + the
          pinned source blob (fetched, hash-pinned to the frame's commit).
  output: {decision: T | F | UNDECIDABLE, rule_id, class_id, compared}
  T = the check's required condition is violated / the claimed finding holds
      at the cited source location (vulnerability present).
  F = the required condition holds (no finding).
  UNDECIDABLE = the class criterion is not purely mechanical over the bytes
      the tier is allowed to look at; goes to the panel.

Rules implemented:
  secrets  - the shipped arniko-secrets.yml regex for the class's rule, applied
             to the cited line (then the +/-14 line window).
  SCA      - the shipped arniko-advisories.sqlite (OSV events) evaluated
             against the version the pinned manifest declares.
  GHA      - the cited workflow line's `uses: owner/action@<ref>`: a 40-hex
             ref is a commit pin (F), any other ref is mutable (T).
  IaC      - Dockerfile literal checks (last USER, HEALTHCHECK).
  SAST     - not mechanical (dataflow / semantic) -> UNDECIDABLE.

A case the mechanical tier cannot decide is NOT_POWERED, not a finding. Every
such row carries `status: NOT_POWERED` and a `route`: `prove` when the pinned
source was fetched and the claim is about code, `human_triage` when there is no
usable source or the claim is agentic telemetry. `--prove PATH` writes the
prove queue as JSONL; the rows also stay in the decisions file, so nothing is
dropped.

Usage:
  python3 r11_mechanical_adjudicator.py --out DIR [--prove PATH] \
      [--frame FILE] [--packet FILE ...] [--registry FILE] \
      [--secrets-pack FILE] [--advisory-db FILE] [--src-cache DIR]
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import urllib.parse

import yaml

import r11_credential_prefilter

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

# Inputs are frozen R11 artefacts and are not committed. R11_ROOT carries the
# local layout; every path below can also be overridden on the command line.
ROOT = os.path.expanduser(os.environ.get("R11_ROOT", "~/.capy/work/r11-mech-gate"))
BASE = os.path.join(ROOT, "base")
WORK = os.path.join(ROOT, "work")
OUT = "r11-out"
CACHE = os.path.join(WORK, "src_cache")
FRAME = os.path.join(BASE, "devcalib-frame/devcalib-repo-files.jsonl")
PACKETS = [os.path.join(BASE, f"uncapped-calibration/packets/packets-uncapped-{s}.jsonl") for s in ("DEV", "CALIB")]
REGISTRY = os.path.join(BASE, "class-registry/class-registry-frozen-v1.json")
SECRETS_YML = os.path.join(REPO_ROOT, "rules", "secrets", "arniko-secrets.yml")
# The product unpacks the bundled snapshot to ~/.arniko on first use.
ADVISORY_DB = os.environ.get("ARNIKO_ADVISORY_DB", os.path.expanduser("~/.arniko/bundled-advisories.sqlite"))

# Snapshot of the defaults: main() rebinds the globals for one run, and a second
# run in the same process must start from the same place as the first.
_DEFAULTS = {"frame": FRAME, "packets": list(PACKETS), "registry": REGISTRY,
             "secrets_pack": SECRETS_YML, "advisory_db": ADVISORY_DB, "src_cache": CACHE}

ECO_CLASS = {
    "npm": "sca.npm", "PyPI": "sca.pypi", "crates.io": "sca.crates", "Go": "sca.go",
    "Maven": "sca.maven", "Packagist": "sca.packagist", "RubyGems": "sca.rubygems",
}
ECO_DB = {
    "npm": "npm", "PyPI": "PyPI", "crates.io": "crates.io", "Go": "Go",
    "Maven": "Maven", "Packagist": "Packagist", "RubyGems": "RubyGems",
}


# ---------------------------------------------------------------- loaders
def load_registry():
    reg = json.load(open(REGISTRY))
    claim2class, class2fam = {}, {}
    for fam, classes in reg["families"].items():
        for c in classes:
            class2fam[c["class_id"]] = fam
            for x in c["claims"]:
                claim2class[x["claim_id"]] = c["class_id"]
    return reg, claim2class, class2fam


def load_secret_rules():
    doc = yaml.safe_load(open(SECRETS_YML))
    rules = {}
    for r in doc.get("rules", []):
        if isinstance(r, dict) and r.get("id"):
            rules[r["id"]] = r
    return rules


def load_frame():
    f = {}
    for l in open(FRAME):
        row = json.loads(l)
        f[row["project_group_id"]] = row
    return f


def cache_path(url):
    return os.path.join(CACHE, hashlib.sha1(url.encode()).hexdigest() + ".bin")


def fetch_source(frame, pkt):
    """Return (text, url) of the pinned file, or (None, url)."""
    g = frame.get(pkt["repo_group_id"])
    path = (pkt.get("locator") or {}).get("path")
    if not g or not path or "{" in path or "\n" in path:
        return None, None
    url = f"https://raw.githubusercontent.com/{g['full_name']}/{g['pinned_commit']}/{path}"
    cp = cache_path(url)
    if not os.path.exists(cp):
        return None, url
    try:
        return open(cp, "r", errors="replace").read(), url
    except Exception:
        return None, url


# ---------------------------------------------------------------- parsing
def split_evidence(pkt):
    ev = pkt.get("sanitized_evidence") or ""
    marker = "\n\nSource context at "
    if marker in ev:
        head, tail = ev.split(marker, 1)
    else:
        head, tail = ev, ""
    return head, tail


def decode(strings):
    return strings


def parse_window_meta(tail):
    m = re.search(r"\[(\d+)-(\d+) of (\d+)\]", tail)
    if not m:
        return None
    return {"first": int(m.group(1)), "last": int(m.group(2)), "total": int(m.group(3))}


# ---------------------------------------------------------------- version compare
def _vparts(v):
    v = v.strip().lower().lstrip("v")
    v = v.split("+")[0]
    main, _, pre = v.partition("-")
    parts = []
    for p in re.split(r"[.\-_]", main):
        m = re.match(r"^(\d+)", p)
        if m:
            parts.append(int(m.group(1)))
        elif p:
            parts.append(p)
    return parts, pre


def vcmp(a, b):
    """-1 if a<b, 0 equal, 1 if a>b. Best-effort across ecosystems."""
    pa, prea = _vparts(a)
    pb, preb = _vparts(b)
    for x, y in zip(pa, pb):
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return -1 if x < y else 1
        else:
            sx, sy = str(x), str(y)
            if sx != sy:
                return -1 if sx < sy else 1
    if len(pa) != len(pb):
        # shorter numeric prefix sorts lower, unless the extra part is zero
        extra = pa[len(pb):] if len(pa) > len(pb) else pb[len(pa):]
        longer = 1 if len(pa) > len(pb) else -1
        if all((isinstance(e, int) and e == 0) for e in extra):
            return 0
        return longer
    if prea == preb:
        return 0
    if prea == "":
        return 1
    if preb == "":
        return -1
    return -1 if prea < preb else 1


# ---------------------------------------------------------------- SCA
def sca_lookup(conn, advisory_id, eco, pkg):
    cur = conn.cursor()
    q = ("select a.id, a.aliases, b.ecosystem, b.name_norm, b.ranges, b.versions "
         "from advisory a join affected b on b.advisory_id = a.id "
         "where (a.id = ? or a.aliases like ?) and lower(b.name_norm) = lower(?) and b.ecosystem = ?")
    rows = cur.execute(q, (advisory_id, f'%"{advisory_id}"%', pkg, eco)).fetchall()
    return rows


def eval_ranges(version, ranges_json):
    """OSV events: returns T/F/None (None => cannot decide)."""
    try:
        ranges = json.loads(ranges_json) if ranges_json else []
    except Exception:
        return None
    if not ranges:
        return None
    for r in ranges:
        if r.get("type") == "GIT":
            continue
        events = r.get("events") or []
        intro = None
        fixed = None
        last_aff = None
        for e in events:
            if "introduced" in e:
                ic = e["introduced"]
                # new window starts at each introduced
                intro = ic
                fixed, last_aff = None, None
            elif "fixed" in e:
                fixed = e["fixed"]
                lo_ok = (intro in (None, "0")) or vcmp(version, intro) >= 0
                hi_ok = vcmp(version, fixed) < 0
                if lo_ok and hi_ok:
                    return "T"
                intro, fixed = None, None
            elif "last_affected" in e:
                last_aff = e["last_affected"]
                lo_ok = (intro in (None, "0")) or vcmp(version, intro) >= 0
                hi_ok = vcmp(version, last_aff) <= 0
                if lo_ok and hi_ok:
                    return "T"
                intro, last_aff = None, None
        if intro is not None and fixed is None and last_aff is None:
            lo_ok = (intro in (None, "0")) or vcmp(version, intro) >= 0
            if lo_ok:
                return "T"
    return "F"


def manifest_confirms(text, fname, pkg, ver):
    """Does the pinned manifest declare pkg at ver?"""
    base = fname.split("/")[-1]
    if base.endswith(".json"):
        try:
            doc = json.loads(text)
        except Exception:
            doc = None
        if doc is not None:
            found = set()

            def walk(node):
                if isinstance(node, dict):
                    for k, v in node.items():
                        if k in ("node_modules/" + pkg, pkg) or k.endswith("/" + pkg):
                            if isinstance(v, dict) and str(v.get("version", "")) == ver:
                                found.add(ver)
                        if isinstance(v, dict) and v.get("name") == pkg and str(v.get("version", "")) == ver:
                            found.add(ver)
                        walk(v)
                elif isinstance(node, list):
                    for x in node:
                        walk(x)

            walk(doc)
            if found:
                return True
    # generic text search: package name and version on a nearby line
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if pkg.lower() in l.lower() and ver in l:
            return True
    # lockfile/lock-block style: name on one line, version 1-3 lines below
    for i, l in enumerate(lines):
        if re.search(r'["\']?name["\']?\s*[:=]\s*["\']?' + re.escape(pkg) + r'["\']?', l, re.I):
            blk = "\n".join(lines[i:i + 4])
            if ver in blk:
                return True
    return False


def adjudicate_sca(conn, pkt, src, fname):
    hdr = split_evidence(pkt)[0].split("\n")[0]
    m = re.match(r"^.+?@([^:]+): .*?([\w.-]+) package (.+?)@(.+?) falls inside the affected range of (\S+)", hdr)
    if not m:
        return "UNDECIDABLE", "r11.sca.parse", "header not parseable"
    eco_str = m.group(2)
    pkg = m.group(3)
    ver = m.group(4)
    adv = m.group(5).rstrip(".,;")
    eco = ECO_DB.get(eco_str)
    if eco is None:
        return "UNDECIDABLE", "r11.sca.ecosystem", f"unknown ecosystem {eco_str}"
    if conn is None:
        return "UNDECIDABLE", "r11.sca.nodb", "advisory database not available"
    if src is None:
        return "UNDECIDABLE", "r11.sca.nosrc", "pinned source not available"
    if not manifest_confirms(src, fname, pkg, ver):
        return "UNDECIDABLE", "r11.sca.declare", f"{pkg}@{ver} not confirmed in {fname}"
    rows = sca_lookup(conn, adv, eco, pkg)
    if not rows:
        return "UNDECIDABLE", "r11.sca.nodb", f"advisory {adv} / {pkg} / {eco} not in the shipped DB"
    verdicts = []
    for r in rows:
        _id, _al, _eco, _name, ranges, versions = r
        v = eval_ranges(ver, ranges)
        if v is None:
            continue
        verdicts.append(v)
    if not verdicts:
        return "UNDECIDABLE", "r11.sca.norange", f"{adv} has no usable range"
    dec = "T" if "T" in verdicts else "F"
    return dec, "r11.sca.range", f"{pkg}@{ver} vs {adv} ({eco}) -> {dec}"


# ---------------------------------------------------------------- secrets
WORDING = {
    "T": "rule-matched in the cited source",
    "F": "rule does not hold at the cited source",
    "UNDECIDABLE": "not mechanically decidable; NOT_POWERED, routed to prove or human triage",
}


def _secret_t(m, rule_id, detail, line, path, window=""):
    """A regex match is only a candidate: the pre-filter runs before any T."""
    hit = r11_credential_prefilter.prefilter_credential(m.group(0), line, path, window)
    if hit:
        return hit["verdict"], hit["rule_id"], hit["reason"]
    digest = hashlib.sha256(m.group(0).encode()).hexdigest()[:12]
    return "T", rule_id, f"rule-matched in the cited source: {detail} (match sha256:{digest})"


def adjudicate_secret(rule, pkt, src):
    if rule is None:
        return "UNDECIDABLE", "r11.secret.norule", f"no shipped rule for {pkt['claim_id']}"
    if src is None:
        return "UNDECIDABLE", "r11.secret.nosrc", "pinned source not available"
    rx = rule.get("regex")
    if not rx:
        return "UNDECIDABLE", "r11.secret.noregex", "rule has no regex"
    try:
        cre = re.compile(rx)
    except re.error:
        return "UNDECIDABLE", "r11.secret.regexerr", "rule regex does not compile in Python"
    lines = src.splitlines()
    ln = (pkt.get("locator") or {}).get("line")
    path = (pkt.get("locator") or {}).get("path") or ""
    cited = lines[ln - 1] if ln and 1 <= ln <= len(lines) else ""
    if rule.get("multiline"):
        lo = max(1, (ln or 1) - 14)
        hi = min(len(lines), (ln or 1) + 14)
        win = "\n".join(lines[lo - 1:hi])
        m = cre.search(win)
        if m:
            return _secret_t(m, "r11.secret.regex.multiline", f"multiline rule regex matches the window around line {ln}", cited, path, win)
        m = cre.search(src)
        if m:
            return _secret_t(m, "r11.secret.regex.multiline.file", "multiline rule regex matches elsewhere in the file", cited, path, src)
        return "F", "r11.secret.nomatch.multiline", f"multiline rule regex does not match around line {ln}"
    if ln and 1 <= ln <= len(lines):
        m = cre.search(cited)
        if m:
            return _secret_t(m, "r11.secret.regex", f"cited line {ln} matches rule regex", cited, path)
        # search the +/-14 window
        lo, hi = max(1, ln - 14), min(len(lines), ln + 14)
        for j in range(lo, hi + 1):
            m = cre.search(lines[j - 1])
            if m:
                return _secret_t(m, "r11.secret.regex.window", f"rule regex matches line {j} in the +/-14 window", lines[j - 1], path)
        return "F", "r11.secret.nomatch", f"cited line {ln} and +/-14 window do not match the rule regex"
    # no line locator: scan the whole file
    for j, l in enumerate(lines, 1):
        m = cre.search(l)
        if m:
            return _secret_t(m, "r11.secret.regex.file", f"rule regex matches file line {j}", l, path, src)
    return "F", "r11.secret.nomatch.file", "rule regex does not match the file"


# ---------------------------------------------------------------- GHA pinning
def adjudicate_gha(pkt, src):
    if src is None:
        return "UNDECIDABLE", "r11.gha.nosrc", "pinned source not available"
    lines = src.splitlines()
    ln = (pkt.get("locator") or {}).get("line")
    if not ln or not (1 <= ln <= len(lines)):
        return "UNDECIDABLE", "r11.gha.noline", "no cited line in the pinned workflow"
    line = lines[ln - 1]
    m = re.search(r"uses:\s*['\"]?([^'\"\s#]+)", line)
    if not m:
        return "UNDECIDABLE", "r11.gha.nouse", "cited line has no uses: value"
    ref = m.group(1)
    if "@" not in ref:
        return "F", "r11.gha.local", "local/docker action reference (no remote tag to move)"
    if ref.startswith("./"):
        return "F", "r11.gha.local", "local action reference"
    tail = ref.split("@", 1)[1]
    if re.fullmatch(r"[0-9a-f]{40}", tail):
        return "F", "r11.gha.sha", f"uses {ref}: pinned to a 40-hex commit SHA"
    return "T", "r11.gha.tag", f"uses {ref}: mutable tag/branch, not a 40-hex commit SHA"


# ---------------------------------------------------------------- IaC (Dockerfile literal checks)
def docker_instructions(text):
    out, buf = [], ""
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        buf += raw
        line = buf.strip()
        buf = ""
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z]+)\s+(.*)$", line)
        if m:
            out.append((m.group(1).upper(), m.group(2).strip()))
    return out


def _k8s_pod_specs(doc):
    """Yield pod-spec dicts from one YAML document (top-level workload kinds)."""
    if not isinstance(doc, dict):
        return
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        yield spec
    elif kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController"):
        if isinstance(spec, dict):
            yield (spec.get("template") or {}).get("spec") or {}
    elif kind == "Job":
        if isinstance(spec, dict):
            yield (spec.get("template") or {}).get("spec") or {}
    elif kind == "CronJob":
        jt = (spec or {}).get("jobTemplate") or {}
        yield ((jt.get("spec") or {}).get("template") or {}).get("spec") or {}


def _yaml_docs(src):
    out = []
    try:
        for d in yaml.safe_load_all(src):
            out.append(d)
    except Exception:
        return None
    return out


def _container_list(spec):
    cs = []
    if isinstance(spec, dict):
        for k in ("containers", "initContainers", "ephemeralContainers"):
            v = spec.get(k)
            if isinstance(v, list):
                cs.extend([(k, c) for c in v if isinstance(c, dict)])
    return cs


def adjudicate_iac(pkt, src, fname):
    claim = pkt["claim_id"]
    if src is None:
        return "UNDECIDABLE", "r11.iac.nosrc", "pinned source not available"
    base = fname.split("/")[-1]
    is_docker = base.lower() == "dockerfile" or base.lower().startswith("dockerfile.") or base.lower().endswith(".dockerfile")
    if claim == "ARNIKO_DOCKER_LAST_USER_NOT_ROOT":
        if not is_docker:
            return "UNDECIDABLE", "r11.iac.dockerfile", "not a Dockerfile"
        ins = docker_instructions(src)
        users = [v for k, v in ins if k == "USER"]
        if not users:
            return "T", "r11.iac.docker.lastuser", "no USER instruction: container runs as root"
        lastv = users[-1].strip().split()[0]
        is_root = lastv in {"root", "0"} or lastv.startswith("root:") or lastv.startswith("0:")
        return ("T" if is_root else "F"), "r11.iac.docker.lastuser", f"last USER is {lastv}"
    if claim == "ARNIKO_DOCKER_HEALTHCHECK":
        if not is_docker:
            return "UNDECIDABLE", "r11.iac.dockerfile", "not a Dockerfile"
        ins = docker_instructions(src)
        has = any(k == "HEALTHCHECK" for k, _ in ins)
        return ("F" if has else "T"), "r11.iac.docker.healthcheck", f"HEALTHCHECK instruction present: {has}"
    if claim in ("ARNIKO_K8S_PRIVILEGE_ESCALATION", "ARNIKO_K8S_INIT_CONTAINER_PRIVILEGED",
                 "ARNIKO_K8S_DOCKER_SOCKET", "ARNIKO_K8S_NETWORK_POLICY_OPEN_IPBLOCK",
                 "ARNIKO_K8S_BINDING_CLUSTER_ADMIN"):
        docs = _yaml_docs(src)
        if docs is None:
            return "UNDECIDABLE", "r11.iac.yamlparse", "YAML does not parse"
        if claim == "ARNIKO_K8S_PRIVILEGE_ESCALATION":
            total, bad = 0, 0
            for d in docs:
                for ps in _k8s_pod_specs(d):
                    for _k, c in _container_list(ps):
                        total += 1
                        sc = c.get("securityContext") or {}
                        if sc.get("allowPrivilegeEscalation") is not False:
                            bad += 1
            if total == 0:
                return "UNDECIDABLE", "r11.iac.nocontainer", "no container found in the manifest"
            return ("T" if bad else "F"), "r11.iac.k8s.priv-esc", f"{bad}/{total} containers do not set allowPrivilegeEscalation:false"
        if claim == "ARNIKO_K8S_INIT_CONTAINER_PRIVILEGED":
            total, bad = 0, 0
            for d in docs:
                for ps in _k8s_pod_specs(d):
                    for k, c in _container_list(ps):
                        if k != "initContainers":
                            continue
                        total += 1
                        sc = c.get("securityContext") or {}
                        if sc.get("privileged") is True:
                            bad += 1
            if total == 0:
                return "UNDECIDABLE", "r11.iac.noinit", "no initContainer found in the manifest"
            return ("T" if bad else "F"), "r11.iac.k8s.init-privileged", f"{bad}/{total} initContainers are privileged"
        if claim == "ARNIKO_K8S_DOCKER_SOCKET":
            hits = 0
            for d in docs:
                if not isinstance(d, dict):
                    continue
                for ps in _k8s_pod_specs(d):
                    for v in (ps.get("volumes") or []):
                        if isinstance(v, dict):
                            hp = (v.get("hostPath") or {}).get("path") or ""
                            if "docker.sock" in str(hp):
                                hits += 1
            return ("T" if hits else "F"), "r11.iac.k8s.docker-socket", f"hostPath docker.sock volumes: {hits}"
        if claim == "ARNIKO_K8S_NETWORK_POLICY_OPEN_IPBLOCK":
            hits = 0
            for d in docs:
                if not isinstance(d, dict) or d.get("kind") != "NetworkPolicy":
                    continue
                spec = d.get("spec") or {}
                for direction, peerkey in (("ingress", "from"), ("egress", "to")):
                    for rule in (spec.get(direction) or []):
                        for peer in (rule.get(peerkey) or []):
                            cidr = str(((peer or {}).get("ipBlock") or {}).get("cidr") or "")
                            if cidr in ("0.0.0.0/0", "::/0"):
                                hits += 1
            return ("T" if hits else "F"), "r11.iac.k8s.open-ipblock", f"open ipBlock peers: {hits}"
        if claim == "ARNIKO_K8S_BINDING_CLUSTER_ADMIN":
            hits = 0
            for d in docs:
                if not isinstance(d, dict) or d.get("kind") not in ("ClusterRoleBinding", "RoleBinding"):
                    continue
                if ((d.get("roleRef") or {}).get("name") or "") == "cluster-admin":
                    hits += 1
            return ("T" if hits else "F"), "r11.iac.k8s.cluster-admin", f"bindings granting cluster-admin: {hits}"
    return "UNDECIDABLE", "r11.iac.notimpl", f"class check {claim} not implemented as a literal predicate"


# ---------------------------------------------------------------- dispatcher
def classify(pkt, claim2class, class2fam):
    c = pkt["claim_id"]
    if c in claim2class:
        return claim2class[c], class2fam[claim2class[c]]
    if c.startswith("arniko.secret."):
        return c[len("arniko."):], "secrets"
    if c.startswith(("CVE-", "RUSTSEC-", "GHSA-")):
        hdr = split_evidence(pkt)[0].split("\n")[0]
        m = re.search(r"([\w.-]+) package ", hdr)
        eco = m.group(1) if m else None
        return ECO_CLASS.get(eco, "sca.unknown"), "SCA"
    if c == "arniko.github-actions-pinning.yaml":
        return "UNREGISTERED:github-actions-pinning", "UNREGISTERED"
    if c.startswith("fnd_"):
        return "UNREGISTERED:agentic-telemetry", "UNREGISTERED"
    return "UNREGISTERED:" + c, "UNREGISTERED"


def _missing_inputs():
    """Named, existing-enough input check. A refusal says which file is absent."""
    problems = []
    for label, path in (("frame", FRAME), ("class registry", REGISTRY), ("secrets pack", SECRETS_YML)):
        if not os.path.exists(path):
            problems.append(f"{label}: {path}")
    for p in PACKETS:
        if not os.path.exists(p):
            problems.append(f"packet: {p}")
    return problems


def main(argv=None):
    global FRAME, PACKETS, REGISTRY, SECRETS_YML, ADVISORY_DB, CACHE
    ap = argparse.ArgumentParser(
        description="R11 mechanical adjudicator: decide what a rule can decide, mark the rest NOT_POWERED."
    )
    ap.add_argument("--out", default=OUT, help="output directory for the decisions and coverage table")
    ap.add_argument("--prove", metavar="PATH",
                    help="write the NOT_POWERED cases routed to executable proof as JSONL to PATH")
    ap.add_argument("--frame", default=_DEFAULTS["frame"], help="devcalib frame JSONL (repo group -> pinned commit)")
    ap.add_argument("--packet", action="append", dest="packets", metavar="FILE",
                    help="finding packet JSONL; repeat for several files (default: the DEV and CALIB packets)")
    ap.add_argument("--registry", default=_DEFAULTS["registry"], help="frozen class registry JSON")
    ap.add_argument("--secrets-pack", default=_DEFAULTS["secrets_pack"], help="shipped arniko-secrets.yml")
    ap.add_argument("--advisory-db", default=_DEFAULTS["advisory_db"],
                    help="unpacked arniko advisories SQLite; SCA is NOT_POWERED without it")
    ap.add_argument("--src-cache", default=_DEFAULTS["src_cache"], help="pinned source blobs, named by sha1 of their URL")
    args = ap.parse_args(argv)

    FRAME = args.frame
    PACKETS = args.packets or _DEFAULTS["packets"]
    REGISTRY = args.registry
    SECRETS_YML = args.secrets_pack
    ADVISORY_DB = args.advisory_db
    CACHE = args.src_cache

    problems = _missing_inputs()
    if problems:
        print("r11-adjudicator: missing input(s):", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)

    reg, claim2class, class2fam = load_registry()
    rules = load_secret_rules()
    frame = load_frame()
    # Read-only, and only when it exists: a missing advisory DB must not create
    # an empty one that then reports every SCA case as "not in the database".
    conn = sqlite3.connect(f"file:{ADVISORY_DB}?mode=ro", uri=True) if os.path.exists(ADVISORY_DB) else None

    rows = []
    for p in PACKETS:
        for l in open(p):
            rows.append(json.loads(l))

    out_rows = []
    for pkt in rows:
        class_id, family = classify(pkt, claim2class, class2fam)
        src, url = fetch_source(frame, pkt)
        fname = (pkt.get("locator") or {}).get("path") or ""
        c = pkt["claim_id"]
        if c.startswith("arniko.secret."):
            dec, rule_id, detail = adjudicate_secret(rules.get(c), pkt, src)
        elif c.startswith(("CVE-", "RUSTSEC-", "GHSA-")):
            dec, rule_id, detail = adjudicate_sca(conn, pkt, src, fname)
        elif c == "arniko.github-actions-pinning.yaml":
            dec, rule_id, detail = adjudicate_gha(pkt, src)
        elif c.startswith("ARNIKO_"):
            dec, rule_id, detail = adjudicate_iac(pkt, src, fname)
        elif c.startswith("fnd_"):
            dec, rule_id, detail = "UNDECIDABLE", "r11.nosource", "no source context in the packet (INSUFFICIENT_CONTEXT)"
        else:
            dec, rule_id, detail = "UNDECIDABLE", "r11.sast.semantic", "C-family SAST class needs dataflow/semantic reasoning"
        status = "DECIDED" if dec in ("T", "F") else "NOT_POWERED"
        # A NOT_POWERED case is not a finding. It goes where its evidence can go:
        # executable proof needs the pinned source and a claim about code; a
        # packet with no source context, or an agentic-telemetry claim, can only
        # be read by a person.
        route = None
        if status == "NOT_POWERED":
            route = "prove" if (src is not None and not c.startswith("fnd_")) else "human_triage"
        out_rows.append({
            "case_id": pkt["case_id"],
            "claim_id": c,
            "class_id": class_id,
            "family": family,
            "decision": dec,
            "status": status,
            "route": route,
            "rule_id": rule_id,
            "detail": detail,
            "source_url": url,
            "source_fetched": src is not None,
            "path": fname,
            "wording": WORDING[dec],
        })

    with open(os.path.join(args.out, "r11-adjudication-decisions.jsonl"), "w") as f:
        for r in out_rows:
            f.write(json.dumps(r) + "\n")

    triage = [r for r in out_rows if r["route"] == "human_triage"]
    if triage:
        with open(os.path.join(args.out, "r11-triage-queue.jsonl"), "w") as f:
            for r in triage:
                f.write(json.dumps(r) + "\n")
    if args.prove:
        with open(args.prove, "w") as f:
            for r in out_rows:
                if r["route"] == "prove":
                    f.write(json.dumps(r) + "\n")

    # ---- per-class coverage table over the whole 221-class registry + out-of-registry kinds
    per_class = {}
    def cap(fam, cid):
        if fam == "secrets":
            return "MECHANICAL:secret_rule_regex (arniko-secrets.yml)"
        if fam == "SCA":
            return "MECHANICAL:advisory_version_range (arniko-advisories.sqlite OSV events)"
        if fam == "IaC":
            return "MECHANICAL:iac_literal_check (subset implemented at Phase 1)"
        if fam == "C-family SAST":
            return "NOT_MECHANICAL:dataflow/semantic reasoning required"
        return "NOT_MECHANICAL"

    for fam, classes in reg["families"].items():
        for c in classes:
            cid = c["class_id"]
            per_class[cid] = {
                "family": fam,
                "mechanical_class_eligibility": cap(fam, cid),
                "fixture_cases": 0, "decided": 0, "T": 0, "F": 0, "UNDECIDABLE": 0,
            }
    for r in out_rows:
        cid = r["class_id"]
        if cid not in per_class:
            per_class[cid] = {
                "family": r["family"],
                "mechanical_class_eligibility": "NOT_MECHANICAL" if r["family"] == "C-family SAST" else
                    ("MECHANICAL:workflow ref pin check" if "github-actions" in cid else "NOT_MECHANICAL"),
                "fixture_cases": 0, "decided": 0, "T": 0, "F": 0, "UNDECIDABLE": 0,
            }
        d = per_class[cid]
        d["fixture_cases"] += 1
        d[r["decision"]] += 1
        if r["decision"] in ("T", "F"):
            d["decided"] += 1

    for d in per_class.values():
        d["not_powered"] = d["fixture_cases"] - d["decided"]
        if d["fixture_cases"] == 0:
            d["status"] = "UNMEASURED"
        elif d["decided"]:
            d["status"] = "POWERED"
        else:
            d["status"] = "NOT_POWERED"

    total = len(out_rows)
    decided = sum(1 for r in out_rows if r["decision"] in ("T", "F"))
    not_powered = total - decided
    routes = {"prove": 0, "human_triage": 0}
    for r in out_rows:
        if r["route"]:
            routes[r["route"]] += 1
    summary = {
        "schema": "arniko.r11-adjudicator-coverage/2",
        "utc": "2027-01-02",
        "fixture_packets": total,
        "decided": decided,
        "decided_share": round(decided / total, 4) if total else 0.0,
        "not_powered": not_powered,
        "not_powered_share": round(not_powered / total, 4) if total else 0.0,
        "not_powered_routes": routes,
        "T": sum(1 for r in out_rows if r["decision"] == "T"),
        "F": sum(1 for r in out_rows if r["decision"] == "F"),
        "by_family": {},
        "classes_in_registry": sum(1 for c in per_class if not c.startswith("UNREGISTERED")),
        "wording_rule": {
            "T": "rule-matched in the cited source",
            "never": "confirmed live credential",
            "NOT_POWERED": "not a finding; routed to prove or human triage",
            "note": "a mechanical secrets T passes the credential pre-filter; it is still rule-matched, not exposure-confirmed",
        },
    }
    fams = {}
    for r in out_rows:
        d = fams.setdefault(r["family"], {"n": 0, "decided": 0, "T": 0, "F": 0, "UNDECIDABLE": 0, "not_powered": 0})
        d["n"] += 1
        d[r["decision"]] += 1
        if r["decision"] in ("T", "F"):
            d["decided"] += 1
        else:
            d["not_powered"] += 1
    summary["by_family"] = fams
    with open(os.path.join(args.out, "r11-coverage-table.json"), "w") as f:
        json.dump({"summary": summary, "per_class": per_class}, f, indent=1, sort_keys=True)

    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
