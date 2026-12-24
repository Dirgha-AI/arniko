import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const REPO = fileURLToPath(new URL('../../..', import.meta.url));

const ROOT = join(REPO, 'benchmark/real-repos');
const summary = JSON.parse(readFileSync(`${ROOT}/scan-summary.json`, 'utf8'));
const precision = JSON.parse(readFileSync(`${ROOT}/precision.json`, 'utf8'));
const items = readFileSync(`${ROOT}/annotation-items.jsonl`, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const alerts = readFileSync(`${ROOT}/alerts.jsonl`, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const reasonCounts = {};
for (const a of alerts) {
  if (a.scanner === 'agentic-security') continue;
  const k = `${a.state}|${a.state_reason_kind ?? 'none'}`;
  reasonCounts[k] = (reasonCounts[k] || 0) + 1;
}

const pct = (v) => (v === null || v === undefined ? '—' : `${(v * 100).toFixed(1)}%`);
const ci = (w) => (w.p === null ? '—' : `${pct(w.p)} (${pct(w.lo)}–${pct(w.hi)})`);
const num = (n) => n.toLocaleString('en-US');

const t = summary.totals;
const repos = summary.repos;
const scanned = repos.filter((r) => r.scanWritten);
const failed = repos.filter((r) => !r.scanWritten);
const nonInfo = t.findings - (t.byScanner['agentic-security'] ?? 0);
const kloc = t.loc.nonBlank / 1000;
const perKloc = (n) => (n / kloc).toFixed(3);

const reviewerFiles = ['kimi', 'glm', 'deepseek'].map((r) => readFileSync(`${ROOT}/annotations-${r}.jsonl`, 'utf8').trim().split('\n').map((l) => JSON.parse(l)));
const adjudicationFile = readFileSync(`${ROOT}/annotations-adjudication.jsonl`, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const labelMap = new Map();
for (const recs of reviewerFiles) for (const rec of recs) {
  if (!labelMap.has(rec.alert_id)) labelMap.set(rec.alert_id, []);
  labelMap.get(rec.alert_id).push(rec.label);
}
const adjMap = new Map(adjudicationFile.map((r) => [r.alert_id, r.label]));
const finalLabel = (id) => {
  const labels = labelMap.get(id) ?? [];
  const counts = {};
  for (const l of labels) counts[l] = (counts[l] || 0) + 1;
  for (const [l, c] of Object.entries(counts)) if (c >= 2) return { label: l, source: 'majority' };
  if (adjMap.has(id)) return { label: adjMap.get(id), source: 'adjudication' };
  return { label: null, source: null };
};

const lines = [];
lines.push('# Real-repository precision study — the default install on 32 public repositories');
lines.push('');
lines.push(`Generated on ${precision.generatedAt.slice(0, 10)} by \`benchmark/real-repos/scripts/render-report.mjs\`.`);
lines.push('Sources: `scan-summary.json`, `alerts.jsonl`, `annotation-items.jsonl`, `annotations-*.jsonl` and `precision.json` under `benchmark/real-repos/`.');
lines.push('');
lines.push('## What was measured');
lines.push('');
lines.push(`- **Corpus:** ${repos.length} public open-source repositories in seven languages: Python, JavaScript/TypeScript, Java, Go, PHP, Ruby and C. All are under permissive licences (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause). Each is pinned at the commit in \`scan-summary.json\`. ${num(t.loc.files)} source files and ${num(t.loc.nonBlank)} non-blank source lines. Tracked files with a modelled source extension; vendored and generated directories excluded. Disjoint from the 19 training and 12 holdout repositories of the earlier rounds, and from OWASP Benchmark.`);
lines.push('- **Configuration:** the default install: `arniko scan --target <repo-dir> --format json`, with no `--tools` and no rule source named. The scanners requested were `opengrep` 2.2.0, `arniko-secrets` 2.2.0, `arniko-iac`, `indirect-injection` and `agentic-security`. `opengrep` ran the first-party packs `arniko-core`, `arniko-python-web` 1.1.0 and `arniko-java-web` 1.0.0; the last only on targets with a `.java` file. `trufflehog` and `trivy` were not installed on the scan host and are reported as `skipped` (`binary_missing`) in every scan. Engine 0.2.2, code graph on.');
lines.push('- **Command:** `arniko scan --target <repo-dir> --format json -o <repo>.json`, one scan per repository. The exact commit, exit code and duration are in `scan-summary.json`.');
lines.push('- **Date:** 2026-12-24, 21:03–21:04 UTC. **Host:** an InstaBox sandbox (8 vCPU / 16 GB).');
lines.push('');
lines.push('## Alert volume');
lines.push('');
lines.push('| Metric | Value |');
lines.push('| --- | --- |');
lines.push(`| Repositories | ${repos.length} (${scanned.length} produced a contract document) |`);
lines.push(`| Source files / non-blank lines | ${num(t.loc.files)} / ${num(t.loc.nonBlank)} |`);
lines.push(`| Findings, all scanners | ${t.findings} |`);
lines.push(`| Findings excluding \`agentic-security\` informational notices | ${nonInfo} |`);
lines.push(`| Alerts per 1,000 non-blank lines (all / excluding notices) | ${perKloc(t.findings)} / ${perKloc(nonInfo)} |`);
lines.push(`| SAST (\`opengrep\`) alerts | ${t.byScanner['opengrep'] ?? 0} (${perKloc(t.byScanner['opengrep'] ?? 0)} per KLOC) |`);
lines.push(`| Secrets (\`arniko-secrets\`) alerts | ${t.byScanner['arniko-secrets'] ?? 0} |`);
lines.push(`| IaC (\`arniko-iac\`) alerts | ${t.byScanner['arniko-iac'] ?? 0} |`);
lines.push(`| \`agentic-security\` informational notices | ${t.byScanner['agentic-security'] ?? 0} (one per scanned repository) |`);
lines.push('');
lines.push('### By scanner');
lines.push('');
lines.push('| Scanner | Findings | Share |');
lines.push('| --- | ---: | ---: |');
for (const [k, v] of Object.entries(t.byScanner).sort((a, b) => b[1] - a[1])) lines.push(`| \`${k}\` | ${v} | ${pct(v / t.findings)} |`);
lines.push('');
lines.push('### By severity');
lines.push('');
lines.push('| Severity | Findings |');
lines.push('| --- | ---: |');
for (const sev of ['critical', 'high', 'medium', 'low', 'info']) lines.push(`| ${sev} | ${t.bySeverity[sev] ?? 0} |`);
lines.push('');
lines.push('### By rule (top 20)');
lines.push('');
lines.push('| Scanner | Rule | Findings |');
lines.push('| --- | --- | ---: |');
for (const [k, v] of Object.entries(t.byRule).sort((a, b) => b[1] - a[1]).slice(0, 20)) {
  const [scanner, rule] = k.split('|');
  lines.push(`| \`${scanner}\` | \`${rule}\` | ${v} |`);
}
lines.push('');
lines.push('### By repository');
lines.push('');
lines.push('| Repository | Commit | Licence | Non-blank lines | Findings | SAST | Secrets | IaC | Notices | Exit |');
lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
const licences = {
  flask: 'BSD-3-Clause', requests: 'Apache-2.0', jinja: 'BSD-3-Clause', httpx: 'BSD-3-Clause',
  express: 'MIT', axios: 'MIT', fastify: 'MIT', gson: 'Apache-2.0', 'commons-lang': 'Apache-2.0',
  gin: 'MIT', cobra: 'Apache-2.0', 'symfony-console': 'MIT', guzzle: 'MIT', sinatra: 'MIT',
  cjson: 'MIT', libyaml: 'MIT', click: 'BSD-3-Clause', black: 'MIT', bottle: 'MIT', moment: 'MIT',
  'node-fetch': 'MIT', koa: 'MIT', 'commons-io': 'Apache-2.0', 'httpcomponents-client': 'Apache-2.0',
  chi: 'MIT', echo: 'MIT', 'php-parser': 'BSD-3-Clause', composer: 'MIT', libexpat: 'MIT',
  sds: 'BSD-2-Clause', resque: 'MIT', 'redis-rb': 'MIT',
};
for (const r of repos) {
  const b = r.byScanner ?? {};
  lines.push(`| ${r.name} | \`${r.commit.slice(0, 10)}\` | ${licences[r.name] ?? '—'} | ${num(r.loc.nonBlank)} | ${r.findings ?? '—'} | ${b.opengrep ?? 0} | ${b['arniko-secrets'] ?? 0} | ${b['arniko-iac'] ?? 0} | ${b['agentic-security'] ?? 0} | ${r.scanExitCode} |`);
}
lines.push('');
lines.push(`Two repositories (${failed.map((r) => `\`${r.name}\``).join(', ')}) produced no contract document. Opengrep returned a \`PartialParsing\` error whose message exceeded the schema's 2,048-character scanner-reason limit. The scan failed its own \`arniko.findings/2\` validation and wrote no JSON. Recorded as defect D-041 in [defects.md](defects.md). Their lines are in the denominator; their alerts are missing.`);
lines.push('');
lines.push('## Reachability split');
lines.push('');
const states = ['reachable', 'unreachable', 'present', 'unknown', 'exploitable', 'not_applicable'];
const allState = t.byState;
const nonInfoState = {};
for (const r of scanned) {
  for (const [k, v] of Object.entries(r.byScannerState ?? {})) {
    const [scanner, state] = k.split('|');
    if (scanner === 'agentic-security') continue;
    nonInfoState[state] = (nonInfoState[state] || 0) + v;
  }
}
const ogState = {};
for (const r of scanned) {
  for (const [k, v] of Object.entries(r.byScannerState ?? {})) {
    const [scanner, state] = k.split('|');
    if (scanner !== 'opengrep') continue;
    ogState[state] = (ogState[state] || 0) + v;
  }
}
lines.push('| State | All findings | Excluding notices | `opengrep` SAST |');
lines.push('| --- | ---: | ---: | ---: |');
for (const s of states) lines.push(`| \`${s}\` | ${allState[s] ?? 0} | ${nonInfoState[s] ?? 0} | ${ogState[s] ?? 0} |`);
lines.push('');
lines.push(`\`reachable\` and \`unreachable\` are answered for ${(nonInfoState.reachable ?? 0) + (nonInfoState.unreachable ?? 0)} of ${nonInfo} non-informational alerts (${pct(((nonInfoState.reachable ?? 0) + (nonInfoState.unreachable ?? 0)) / nonInfo)}). ${nonInfoState.unknown ?? 0} (${pct((nonInfoState.unknown ?? 0) / nonInfo)}) are \`unknown\` and ${nonInfoState.present ?? 0} (${pct((nonInfoState.present ?? 0) / nonInfo)}) are \`present\`. The \`unknown\` reason is the graph's. ${reasonCounts['unknown|not_indexed'] ?? 0} are files the graph did not index. ${reasonCounts['unknown|no_entry_point'] ?? 0} are repositories where no entry point the graph models was found. ${reasonCounts['unknown|unresolved_calls'] ?? 0} are sinks it could not decide because unresolved call sites in reachable code lead into them. Of the ${nonInfoState.present ?? 0} \`present\`, ${reasonCounts['present|not_modelled'] ?? 0} carry a \`not_modelled\` note. The graph has no sink kind for the weakness at that line.`);
lines.push('');
lines.push('## Precision on the labelled sample');
lines.push('');
lines.push(`- **Sample:** all ${items.length} non-informational alerts (a census, not a subsample; no sampling error). The ${t.byScanner['agentic-security'] ?? 0} \`agentic-security\` notices are excluded. They carry no code location and say only that no agent telemetry was supplied.`);
lines.push('- **Reviewers:** Kimi K3.1 Pro (River, reviewer A), GLM-5.3-Flash (Capy subagent, reviewer B) and DeepSeek V4.1 Flash 1214 (Capy subagent, reviewer C). DeepSeek is recorded with the `auditor` role because `arniko.annotation/1` has two reviewer slots. Blind and independent; `CODEBOOK.md` v1.1 plus `ADDENDUM.md` v1.0 for secrets and IaC alerts.');
lines.push('- **Adjudication:** the four alerts on which no two reviewers agreed went to a fresh Kimi K3.1 Pro thread. It had the role `adjudicator` and the round `adjudication`, and saw the three labels and the codebook.');
lines.push('- **Unit:** one `arniko.annotation/1` record per alert. Precision is TP / (TP + FP) with abstains excluded; intervals are Wilson 95%.');
lines.push('');
lines.push('### Per reviewer');
lines.push('');
lines.push('| Reviewer | TP | FP | Abstain | Abstain rate | Precision (Wilson 95% CI) |');
lines.push('| --- | ---: | ---: | ---: | ---: | --- |');
for (const [r, v] of Object.entries(precision.reviewers)) {
  const c = v.counts;
  lines.push(`| ${r} | ${c.tp} | ${c.fp} | ${c.abstain} | ${pct(c.abstain / c.total)} | ${ci(c.precision)} |`);
}
lines.push('');
lines.push('### Consensus (majority of three)');
lines.push('');
const cc = precision.consensus.counts;
lines.push('| TP | FP | Abstain | Unresolved | Precision (Wilson 95% CI) | Unanimous |');
lines.push('| ---: | ---: | ---: | ---: | --- | ---: |');
lines.push(`| ${cc.tp} | ${cc.fp} | ${cc.abstain} | ${precision.consensus.unresolved} | ${ci(cc.precision)} | ${precision.consensus.unanimous}/${items.length} |`);
lines.push('');
lines.push('### Final (consensus + adjudication)');
lines.push('');
const ac = precision.adjudicated.counts;
lines.push('| TP | FP | Abstain | Unresolved | Precision (Wilson 95% CI) |');
lines.push('| ---: | ---: | ---: | ---: | --- |');
lines.push(`| ${ac.tp} | ${ac.fp} | ${ac.abstain} | ${precision.adjudicated.unresolved} | ${ci(ac.precision)} |`);
lines.push('');
lines.push('The adjudicator labelled all four unresolved alerts `true_positive` (CWE-502, medium confidence). Black `Grammar.load`/`Grammar.loads` and jinja `Bucket.load_bytecode`/`Bucket.bytecode_from_string` are public library APIs. They pass caller-supplied data to `pickle.load`/`marshal.load`, which CODEBOOK §2.2(1) treats as the reachability evidence. Two of the four carry the graph state `unreachable`. The graph does not model a public library method as an entry point.');
lines.push('');
lines.push('### By scanner (final)');
lines.push('');
lines.push('| Scanner | TP | FP | Abstain | Precision (Wilson 95% CI) |');
lines.push('| --- | ---: | ---: | ---: | --- |');
for (const [k, v] of Object.entries(precision.adjudicated.byScanner)) lines.push(`| \`${k}\` | ${v.tp} | ${v.fp} | ${v.abstain} | ${ci(v.precision)} |`);
lines.push('');
lines.push('### By reachability state (final)');
lines.push('');
lines.push('| State | TP | FP | Abstain | Precision (Wilson 95% CI) |');
lines.push('| --- | ---: | ---: | ---: | --- |');
for (const [k, v] of Object.entries(precision.adjudicated.byState)) lines.push(`| \`${k}\` | ${v.tp} | ${v.fp} | ${v.abstain} | ${ci(v.precision)} |`);
lines.push('');
lines.push(`Final TPs by state: ${Object.entries(precision.adjudicated.tpByState).map(([k, v]) => `\`${k}\` ${v}`).join(', ') || '—'}. Final FPs by state: ${Object.entries(precision.adjudicated.fpByState).map(([k, v]) => `\`${k}\` ${v}`).join(', ') || '—'}.`);
lines.push('');
lines.push('### Agreement');
lines.push('');
lines.push('| Pair | 3-class raw agreement | 3-class Cohen\'s κ | Binary raw agreement | Binary Cohen\'s κ | n (binary) |');
lines.push('| --- | ---: | ---: | ---: | ---: | ---: |');
for (const [k, v] of Object.entries(precision.pairwise)) {
  lines.push(`| ${k} | ${pct(v.threeClass.po)} | ${v.threeClass.kappa.toFixed(3)} | ${pct(v.binary.po)} | ${v.binary.kappa.toFixed(3)} | ${v.binary.n} |`);
}
lines.push('');
lines.push(`Disagreements: ${precision.disagreements.length} of ${items.length} items were not unanimous. ${precision.consensus.majority} had a 2–1 majority and ${precision.consensus.unresolved} went to adjudication. The full list is in \`precision.json\` (\`disagreements\`).`);
lines.push('');
lines.push('### Per-rule precision (final, rules with at least 3 alerts)');
lines.push('');
const ruleConsensus = {};
for (const item of items) {
  const k = `${item.scanner}|${item.rule_id}`;
  (ruleConsensus[k] ??= { tp: 0, fp: 0, abstain: 0, unresolved: 0, total: 0 });
  ruleConsensus[k].total += 1;
  const { label } = finalLabel(item.alert_id);
  if (label === 'true_positive') ruleConsensus[k].tp += 1;
  else if (label === 'false_positive') ruleConsensus[k].fp += 1;
  else if (label === 'abstain') ruleConsensus[k].abstain += 1;
  else ruleConsensus[k].unresolved += 1;
}
lines.push('| Scanner | Rule | Total | TP | FP | Abstain | Unresolved | Precision |');
lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |');
for (const [k, v] of Object.entries(ruleConsensus).filter(([, v]) => v.total >= 3).sort((a, b) => b[1].total - a[1].total)) {
  const [scanner, rule] = k.split('|');
  const denom = v.tp + v.fp;
  lines.push(`| \`${scanner}\` | \`${rule}\` | ${v.total} | ${v.tp} | ${v.fp} | ${v.abstain} | ${v.unresolved} | ${denom ? pct(v.tp / denom) : '—'} |`);
}
lines.push('');
lines.push('## What the study found');
lines.push('');
lines.push(`- **The default install is quiet on current, well-maintained permissive repositories.** ${t.findings} findings over ${num(t.loc.nonBlank)} non-blank lines is ${perKloc(t.findings)} alerts per 1,000 lines. Excluding the informational notices it is ${perKloc(nonInfo)}. SAST accounts for ${t.byScanner['opengrep'] ?? 0} alerts (${perKloc(t.byScanner['opengrep'] ?? 0)} per KLOC).`);
lines.push(`- **Reachability is mostly unanswered on real repositories.** Of ${nonInfo} non-informational alerts, ${nonInfoState.reachable ?? 0} are \`reachable\`, ${nonInfoState.unreachable ?? 0} \`unreachable\`, ${nonInfoState.present ?? 0} \`present\` and ${nonInfoState.unknown ?? 0} \`unknown\`. The graph's reachable/unreachable answer is available for ${pct(((nonInfoState.reachable ?? 0) + (nonInfoState.unreachable ?? 0)) / nonInfo)} of alerts. The rest carry a reason instead of a guess.`);
lines.push(`- **Precision on the labelled sample:** final ${ci(ac.precision)}. That is ${ac.tp} TP, ${ac.fp} FP and ${ac.abstain} abstain over ${items.length} labelled alerts, with ${precision.adjudicated.unresolved} unresolved. Majority-of-three before adjudication: ${ci(cc.precision)}. That is ${cc.tp} TP, ${cc.fp} FP, ${cc.abstain} abstain and ${precision.consensus.unresolved} unresolved. Per reviewer: ${Object.entries(precision.reviewers).map(([r, v]) => `${r} ${ci(v.counts.precision)}`).join('; ')}.`);
lines.push(`- **Secrets alerts were all false positives in this corpus** (${precision.adjudicated.byScanner['arniko-secrets']?.fp ?? 0} FP). They are test fixtures, example URLs, placeholder tokens and redacted test keys.`);
lines.push(`- **IaC alerts split ${precision.adjudicated.byScanner['arniko-iac']?.tp ?? 0} TP / ${precision.adjudicated.byScanner['arniko-iac']?.fp ?? 0} FP.** The four TPs are black's shipping \`Dockerfile\` (no \`USER\`, no \`HEALTHCHECK\`, \`apt\` install, \`latest\` base tag). The eight FPs are two Dockerfiles the majority judged test scaffolds. One is guzzle's root \`Dockerfile\` ("Simple project for testing Guzzle scripts"). The other is symfony-console's \`Tests/shell-completion/Dockerfile\` ("Image used to run the shell completion tests locally"). Reviewer A dissented on all eight.`);
lines.push(`- **The graph's \`unreachable\` is not a safe label on library code.** Two of the four adjudicated TPs (jinja \`bccache.py\`) carry state \`unreachable\`. The graph does not treat a public library method as an entry point. A public API that unpickles caller-supplied data is answered \`unreachable\` rather than \`reachable\`.`);
lines.push(`- **Defect D-041:** two C repositories failed contract validation. Opengrep's \`PartialParsing\` reason exceeded the schema's 2,048-character limit, so the scan exited 1 and wrote no document. Recorded in [defects.md](defects.md).`);
lines.push('- **`agentic-security` emits one informational notice per repository** ("Insufficient Agent Telemetry Data") with no code location. It is counted in the raw finding total and excluded from the labelled sample.');
lines.push('');
lines.push('## Limitations');
lines.push('');
lines.push('- Labels are model-generated, not human labels. Three independent models labelled, and a fresh Kimi K3.1 Pro thread adjudicated.');
lines.push(`- ${repos.length} repositories and ${t.findings} findings: a small sample; Wilson 95% intervals are reported.`);
lines.push('- The scan host had no `trivy` or `trufflehog`. SCA/container and trufflehog secrets were skipped and are reported in each scan\'s coverage.');
lines.push('- Two of 32 repositories produced no document (D-041). Their lines are in the denominator and their alerts are missing.');
lines.push('- The corpus is permissive, modern, well-maintained repositories. It is not a random sample of all open source and likely under-represents legacy code.');
lines.push('- The dossier redacts credential values (`<REDACTED_...>`); secrets labels are judged from path and context.');
lines.push('');
lines.push('## Reproduce');
lines.push('');
lines.push('```sh');
lines.push('# 1. clone each repository at the commit in scan-summary.json, then scan with the default install');
lines.push('arniko scan --target <repo-dir> --format json -o <repo>.json');
lines.push('');
lines.push('# 2. expand each reviewer\'s judgments into arniko.annotation/1 records');
lines.push('node benchmark/real-repos/scripts/expand-annotations.mjs --items benchmark/real-repos/annotation-items.jsonl \\');
lines.push('  --judgments judgments-kimi.jsonl --reviewer-id kimi-k3.1-pro --reviewer-role reviewer_a \\');
lines.push('  --out benchmark/real-repos/annotations-kimi.jsonl');
lines.push('');
lines.push('# 3. precision, agreement, consensus and adjudication');
lines.push('node benchmark/real-repos/scripts/compute-precision.mjs --items benchmark/real-repos/annotation-items.jsonl \\');
lines.push('  --kimi benchmark/real-repos/annotations-kimi.jsonl \\');
lines.push('  --glm benchmark/real-repos/annotations-glm.jsonl \\');
lines.push('  --deepseek benchmark/real-repos/annotations-deepseek.jsonl \\');
lines.push('  --adjudication benchmark/real-repos/annotations-adjudication.jsonl \\');
lines.push('  --out benchmark/real-repos/precision.json');
lines.push('');
lines.push('# 4. render this page');
lines.push('node benchmark/real-repos/scripts/render-report.mjs');
lines.push('```');
lines.push('');
writeFileSync(join(REPO, 'docs/benchmark-real-repos.md'), lines.join('\n'));
console.log('wrote docs/benchmark-real-repos.md', lines.length, 'lines');
