import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
const itemsPath = args.items;
const judgmentsPath = args.judgments;
const reviewerId = args['reviewer-id'];
const reviewerRole = args['reviewer-role'];
const outPath = args.out;
const reviewRound = args.round ?? 'primary';
const labelSource = args['label-source'] ?? 'scanner_fp_review';
if (!itemsPath || !judgmentsPath || !reviewerId || !reviewerRole || !outPath) {
  console.error('usage: node expand-annotations.mjs --items <jsonl> --judgments <jsonl> --reviewer-id <id> --reviewer-role <role> --out <jsonl> [--round primary|adjudication] [--label-source scanner_fp_review|adjudication]');
  process.exit(2);
}

const items = readFileSync(itemsPath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
const byId = new Map(items.map((i) => [i.alert_id, i]));
const judgments = [];
const errors = [];
const rawLines = readFileSync(judgmentsPath, 'utf8').split(/\r?\n/);
rawLines.forEach((line, idx) => {
  if (!line.trim()) return;
  try { judgments.push(JSON.parse(line)); } catch (e) { errors.push(`line ${idx + 1}: invalid JSON: ${e.message}`); }
});

const LABELS = new Set(['true_positive', 'false_positive', 'abstain']);
const CONF = new Set(['high', 'medium', 'low']);
const ROLES = new Set(['source', 'sink', 'root_cause', 'validation', 'sanitization', 'reachability', 'test_only', 'constant', 'decoy_patch', 'context']);
const NEXT = new Set(['none', 'human_review', 'needs_context']);

const seen = new Set();
const records = [];
for (const j of judgments) {
  const aid = j.alert_id;
  const item = byId.get(aid);
  if (!item) { errors.push(`unexpected alert_id ${aid}`); continue; }
  if (seen.has(aid)) { errors.push(`duplicate alert_id ${aid}`); continue; }
  seen.add(aid);
  if (!LABELS.has(j.label)) errors.push(`${aid}: bad label ${j.label}`);
  if (!CONF.has(j.label_confidence)) errors.push(`${aid}: bad label_confidence ${j.label_confidence}`);
  if (j.verified_cwe !== null && j.verified_cwe !== undefined && !/^CWE-[0-9]+$/.test(j.verified_cwe)) errors.push(`${aid}: bad verified_cwe ${j.verified_cwe}`);
  const evidence = Array.isArray(j.evidence) ? j.evidence : [];
  if (!Array.isArray(j.evidence)) errors.push(`${aid}: evidence is not an array`);
  const missing = Array.isArray(j.missing_evidence) ? j.missing_evidence : [];
  if (!Array.isArray(j.missing_evidence)) errors.push(`${aid}: missing_evidence is not an array`);
  const next = j.next_action && typeof j.next_action === 'object' ? j.next_action : { kind: 'none' };
  if (!NEXT.has(next.kind)) errors.push(`${aid}: bad next_action.kind ${next.kind}`);
  if (typeof j.notes !== 'string' || j.notes.length > 2000) errors.push(`${aid}: notes missing or > 2000 chars`);
  if (j.label === 'abstain') {
    if (missing.length < 1) errors.push(`${aid}: abstain needs missing_evidence`);
    if (!['human_review', 'needs_context'].includes(next.kind)) errors.push(`${aid}: abstain needs next_action human_review|needs_context`);
  } else if (LABELS.has(j.label)) {
    if (evidence.length < 1) errors.push(`${aid}: ${j.label} needs evidence`);
    if (missing.length > 0) errors.push(`${aid}: ${j.label} must have empty missing_evidence`);
  }
  let coversAlert = false;
  const evOut = [];
  for (const [k, ev] of evidence.entries()) {
    if (!ev || typeof ev !== 'object') { errors.push(`${aid}: evidence[${k}] not an object`); continue; }
    if (ev.path !== item.file_path) errors.push(`${aid}: evidence[${k}] path ${ev.path} != ${item.file_path}`);
    const s = ev.start_line, e = ev.end_line;
    if (!Number.isInteger(s) || !Number.isInteger(e) || s < 1 || e < s) errors.push(`${aid}: evidence[${k}] bad range ${s}-${e}`);
    if (s < item.context_start_line || e > item.context_end_line) errors.push(`${aid}: evidence[${k}] range ${s}-${e} outside context ${item.context_start_line}-${item.context_end_line}`);
    if (e > item.file_lines) errors.push(`${aid}: evidence[${k}] end ${e} > file lines ${item.file_lines}`);
    if (s <= item.line && item.line <= e) coversAlert = true;
    if (!ROLES.has(ev.role)) errors.push(`${aid}: evidence[${k}] bad role ${ev.role}`);
    if (typeof ev.note !== 'string' || ev.note.length < 1 || ev.note.length > 500) errors.push(`${aid}: evidence[${k}] note missing or > 500 chars`);
    evOut.push({ path: ev.path, start_line: s, end_line: e, role: ev.role, note: ev.note, snapshot_sha256: item.snapshot_sha256 });
  }
  if (evidence.length > 0 && !coversAlert) errors.push(`${aid}: no evidence item covers the alert line ${item.line}`);
  if (missing.length > 10) errors.push(`${aid}: missing_evidence > 10 items`);
  for (const m of missing) if (typeof m !== 'string' || m.length < 1 || m.length > 300) errors.push(`${aid}: bad missing_evidence entry`);
  if (next.reason !== undefined && (typeof next.reason !== 'string' || next.reason.length > 300)) errors.push(`${aid}: next_action.reason > 300 chars`);
  const packDigest = 'sha256:' + createHash('sha256').update(item.rule_definition ?? item.rule_id).digest('hex');
  records.push({
    schema_version: 'arniko.annotation/1',
    annotation_id: `${reviewerId}-${aid}`,
    alert_id: aid,
    review_round: reviewRound,
    reviewer_id: reviewerId,
    reviewer_role: reviewerRole,
    labeled_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    repo_url: item.repo_url,
    commit_sha: item.commit_sha,
    snapshot_sha256: item.snapshot_sha256,
    file_path: item.file_path,
    line: item.line,
    column: null,
    claimed_cwe: item.claimed_cwe,
    verified_cwe: j.verified_cwe ?? null,
    scanner_evidence: {
      scanner_name: item.scanner,
      scanner_version: '0.2.2',
      rule_id: item.rule_id,
      rule_pack_digest: packDigest,
      message: item.message,
      severity: item.severity,
      raw_alert_sha256: item.raw_alert_sha256,
    },
    label: j.label,
    label_source: labelSource,
    label_confidence: j.label_confidence,
    evidence: evOut,
    diff_evidence: null,
    missing_evidence: missing,
    next_action: next.reason !== undefined ? { kind: next.kind, reason: next.reason } : { kind: next.kind },
    notes: j.notes,
    supersedes: null,
  });
}
if (!args.partial) for (const item of items) if (!seen.has(item.alert_id)) errors.push(`missing alert_id ${item.alert_id}`);

if (errors.length > 0) {
  console.error(`VALIDATION FAILED (${errors.length} errors)`);
  for (const e of errors.slice(0, 60)) console.error('  ' + e);
  process.exit(1);
}
writeFileSync(outPath, records.map((r) => JSON.stringify(r)).join('\n') + '\n');
const counts = {};
for (const r of records) counts[r.label] = (counts[r.label] || 0) + 1;
const byScanner = {};
for (const r of records) {
  const item = byId.get(r.alert_id);
  const k = `${item.scanner}|${r.label}`;
  byScanner[k] = (byScanner[k] || 0) + 1;
}
console.log(JSON.stringify({ reviewer: reviewerId, role: reviewerRole, records: records.length, counts, abstainRate: (counts.abstain || 0) / records.length, byScanner }, null, 2));
