import { readFileSync, writeFileSync } from 'node:fs';

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
const items = readFileSync(args.items, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const byId = new Map(items.map((i) => [i.alert_id, i]));
const reviewers = (args.reviewers ?? 'kimi,glm,deepseek').split(',');
const ann = {};
for (const r of reviewers) {
  const path = args[`${r}`];
  ann[r] = readFileSync(path, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
}

function wilson(k, n, z = 1.959963984540054) {
  if (n === 0) return { p: null, lo: null, hi: null, n: 0, k: 0 };
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return { p, lo: Math.max(0, center - half), hi: Math.min(1, center + half), n, k };
}

function precisionOf(records) {
  const tp = records.filter((r) => r.label === 'true_positive').length;
  const fp = records.filter((r) => r.label === 'false_positive').length;
  const ab = records.filter((r) => r.label === 'abstain').length;
  return { tp, fp, abstain: ab, total: records.length, precision: wilson(tp, tp + fp) };
}

function kappa(pairs) {
  // pairs: [[a,b],...] categorical
  const cats = [...new Set(pairs.flat())];
  const n = pairs.length;
  if (n === 0) return { n: 0, po: null, pe: null, kappa: null };
  const counts = {};
  for (const c of cats) counts[c] = { a: 0, b: 0 };
  let agree = 0;
  for (const [a, b] of pairs) {
    counts[a].a += 1; counts[b].b += 1;
    if (a === b) agree += 1;
  }
  const po = agree / n;
  let pe = 0;
  for (const c of cats) pe += (counts[c].a / n) * (counts[c].b / n);
  return { n, po, pe, kappa: pe === 1 ? 1 : (po - pe) / (1 - pe) };
}

const result = { generatedAt: new Date().toISOString(), items: items.length, reviewers: {}, pairwise: {}, consensus: {}, disagreements: [] };
for (const r of reviewers) {
  const recs = ann[r];
  const byScanner = {};
  for (const rec of recs) {
    const item = byId.get(rec.alert_id);
    const k = item.scanner;
    (byScanner[k] ??= []).push(rec);
  }
  const byState = {};
  for (const rec of recs) {
    const item = byId.get(rec.alert_id);
    (byState[item.state] ??= []).push(rec);
  }
  result.reviewers[r] = {
    counts: precisionOf(recs),
    byScanner: Object.fromEntries(Object.entries(byScanner).map(([k, v]) => [k, precisionOf(v)])),
    byState: Object.fromEntries(Object.entries(byState).map(([k, v]) => [k, precisionOf(v)])),
  };
}

const labelOf = {};
for (const r of reviewers) {
  labelOf[r] = new Map(ann[r].map((x) => [x.alert_id, x]));
}
for (let i = 0; i < reviewers.length; i++) {
  for (let j = i + 1; j < reviewers.length; j++) {
    const a = reviewers[i], b = reviewers[j];
    const pairs3 = [], pairsBin = [];
    for (const item of items) {
      const la = labelOf[a].get(item.alert_id)?.label;
      const lb = labelOf[b].get(item.alert_id)?.label;
      if (!la || !lb) continue;
      pairs3.push([la, lb]);
      if (la !== 'abstain' && lb !== 'abstain') pairsBin.push([la, lb]);
    }
    result.pairwise[`${a}-${b}`] = { threeClass: kappa(pairs3), binary: kappa(pairsBin) };
  }
}

const consensus = [];
for (const item of items) {
  const labels = reviewers.map((r) => labelOf[r].get(item.alert_id)?.label ?? 'missing');
  const counts = {};
  for (const l of labels) counts[l] = (counts[l] || 0) + 1;
  let label = null;
  for (const [l, c] of Object.entries(counts)) if (c >= 2) label = l;
  const unanimous = new Set(labels).size === 1;
  consensus.push({ alert_id: item.alert_id, scanner: item.scanner, rule_id: item.rule_id, state: item.state, repo: item.repo, labels, label, unanimous });
  if (!unanimous) result.disagreements.push({ alert_id: item.alert_id, repo: item.repo, file: item.file_path, line: item.line, scanner: item.scanner, rule_id: item.rule_id, state: item.state, labels: Object.fromEntries(reviewers.map((r, k) => [r, labels[k]])), majority: label });
}
const consRecs = consensus.filter((c) => c.label).map((c) => ({ alert_id: c.alert_id, label: c.label }));
result.consensus = {
  counts: precisionOf(consRecs),
  unanimous: consensus.filter((c) => c.unanimous).length,
  majority: consensus.filter((c) => !c.unanimous && c.label).length,
  unresolved: consensus.filter((c) => !c.label).length,
  byScanner: Object.fromEntries(
    Object.entries(consRecs.reduce((acc, c) => {
      const k = byId.get(c.alert_id).scanner;
      (acc[k] ??= []).push(c);
      return acc;
    }, {})).map(([k, v]) => [k, precisionOf(v)]),
  ),
  byState: Object.fromEntries(
    Object.entries(consRecs.reduce((acc, c) => {
      const k = byId.get(c.alert_id).state;
      (acc[k] ??= []).push(c);
      return acc;
    }, {})).map(([k, v]) => [k, precisionOf(v)]),
  ),
  tpByState: consensus.filter((c) => c.label === 'true_positive').reduce((acc, c) => { acc[c.state] = (acc[c.state] || 0) + 1; return acc; }, {}),
  fpByState: consensus.filter((c) => c.label === 'false_positive').reduce((acc, c) => { acc[c.state] = (acc[c.state] || 0) + 1; return acc; }, {}),
};
if (args.adjudication) {
  const adj = readFileSync(args.adjudication, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const adjById = new Map(adj.map((r) => [r.alert_id, r]));
  const final = consensus.map((c) => {
    let label = c.label;
    let resolvedBy = c.label ? (c.unanimous ? 'unanimous' : 'majority') : null;
    if (!label && adjById.has(c.alert_id)) {
      label = adjById.get(c.alert_id).label;
      resolvedBy = 'adjudication';
    }
    return { ...c, finalLabel: label, resolvedBy };
  });
  const finalRecs = final.filter((c) => c.finalLabel).map((c) => ({ alert_id: c.alert_id, label: c.finalLabel }));
  const groupBy = (key) =>
    Object.fromEntries(
      Object.entries(finalRecs.reduce((acc, c) => {
        const k = key(c.alert_id);
        (acc[k] ??= []).push(c);
        return acc;
      }, {})).map(([k, v]) => [k, precisionOf(v)]),
    );
  result.adjudication = {
    reviewer: adj[0]?.reviewer_id ?? null,
    records: adj.length,
    counts: precisionOf(adj),
    items: final.filter((c) => c.resolvedBy === 'adjudication').map((c) => ({ alert_id: c.alert_id, label: c.finalLabel })),
  };
  result.adjudicated = {
    counts: precisionOf(finalRecs),
    unresolved: final.filter((c) => !c.finalLabel).length,
    byScanner: groupBy((id) => byId.get(id).scanner),
    byState: groupBy((id) => byId.get(id).state),
    tpByState: final.filter((c) => c.finalLabel === 'true_positive').reduce((acc, c) => { acc[c.state] = (acc[c.state] || 0) + 1; return acc; }, {}),
    fpByState: final.filter((c) => c.finalLabel === 'false_positive').reduce((acc, c) => { acc[c.state] = (acc[c.state] || 0) + 1; return acc; }, {}),
  };
}
writeFileSync(args.out, JSON.stringify(result, null, 2));
console.log(JSON.stringify({
  items: result.items,
  reviewers: Object.fromEntries(reviewers.map((r) => [r, { counts: result.reviewers[r].counts, byScanner: Object.fromEntries(Object.entries(result.reviewers[r].byScanner).map(([k, v]) => [k, { tp: v.tp, fp: v.fp, ab: v.abstain, p: v.precision.p, lo: v.precision.lo, hi: v.precision.hi }])) }])),
  pairwise: result.pairwise,
  consensus: { counts: result.consensus.counts, unanimous: result.consensus.unanimous, majority: result.consensus.majority, unresolved: result.consensus.unresolved, tpByState: result.consensus.tpByState, fpByState: result.consensus.fpByState },
  adjudication: result.adjudication ? { reviewer: result.adjudication.reviewer, records: result.adjudication.records, counts: result.adjudication.counts } : null,
  adjudicated: result.adjudicated ? { counts: result.adjudicated.counts, unresolved: result.adjudicated.unresolved, tpByState: result.adjudicated.tpByState, fpByState: result.adjudicated.fpByState } : null,
  disagreements: result.disagreements.length,
}, null, 2));
