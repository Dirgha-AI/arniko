#!/usr/bin/env node
/**
 * What the code graph can answer about a real repository.
 *
 * Every other number in this repository about the graph comes from a fixture
 * this project wrote, which measures the extractor against cases the extractor
 * was designed for. This one indexes whatever tree it is pointed at and counts
 * what happened: how many files were read, how many call sites bound, and the
 * state every sink received. A resolution rate on real code is the only honest
 * answer to "does this read C", and the sink states say what a finding there
 * would be told.
 *
 *   pnpm build
 *   node scripts/graph-census.mjs <path> [--json] [--gaps] [--top <n>]
 *
 * `--gaps` re-parses every modelled file and names the construct that stopped
 * each one. A parse-failure count without a cause is a number nobody can act
 * on.
 *
 * The index is written outside the tree, so a corpus checkout stays clean. A
 * file the walk saw and nothing parsed is counted under its reason rather than
 * dropped: `seen` is the denominator and `indexed` is what was actually read.
 *
 * Nothing here decides whether a repository is well analysed. It reports what
 * the analysis did, and the counts of unbound calls and undecided states are
 * printed beside the bound ones so neither can be read alone.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";

const DIST = new URL("../dist/graph/", import.meta.url);

const args = process.argv.slice(2);
const target = args.find((arg) => !arg.startsWith("--"));
const asJson = args.includes("--json");
const wantGaps = args.includes("--gaps");
const topFlag = args.indexOf("--top");
const top = topFlag === -1 ? 10 : Number(args[topFlag + 1] ?? 10);

if (!target) {
	console.error(
		"usage: node scripts/graph-census.mjs <path> [--json] [--gaps] [--top <n>]",
	);
	process.exit(2);
}
if (!fs.existsSync(new URL("indexer.js", DIST))) {
	console.error("graph-census: dist/graph is missing. Run `pnpm build` first.");
	process.exit(2);
}
const root = path.resolve(target);
if (!fs.existsSync(root)) {
	console.error(`graph-census: ${root} does not exist`);
	process.exit(2);
}

const { buildIndex } = await import(new URL("indexer.js", DIST).href);
const { GraphStore } = await import(new URL("store.js", DIST).href);
const { Tracer } = await import(new URL("trace.js", DIST).href);

const workdir = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-census-"));
const dbPath = path.join(workdir, "graph.db");

const started = Date.now();
const index = await buildIndex({ root, dbPath, full: true });
const store = new GraphStore(dbPath);
let graph;
try {
	graph = store.loadGraph(root);
} finally {
	store.close();
}
const tracer = new Tracer(graph);

/**
 * Which kind of undecided a `not_analysed` answer is.
 *
 * The reason string names the enclosing function first, which tells a reader
 * where to look but not what to fix. These are the causes the tracer
 * distinguishes, and the difference matters: a tree with no entry point at all
 * needs a different answer from a tree whose entry points do not reach the
 * code, and that one differs again from a line outside any function.
 */
const CAUSES = [
	["parse error in the same file", /and the file carries a parse error/],
	["no entry point in the tree", /no entry point was found/],
	[
		"no entry point reaches the code",
		/which no resolved? ?entry point reaches/,
	],
	["line outside any function", /not inside any indexed function/],
	["file not indexed", /file was not indexed/],
	["entry point reaches, no value path", /no value path/],
];

/** Every sink, traced at its own line with its own weakness. */
const states = new Map();
const sinkKinds = new Map();
const undecided = new Map();
const undecidedCause = new Map();
const failedFiles = index.census.notAnalysed.find(
	(group) => group.reason === "parse_failure",
)?.files;
const inFailedFiles = new Set(failedFiles ?? []);
let sinksInParseFailures = 0;
for (const sink of graph.sinks) {
	sinkKinds.set(sink.kind, (sinkKinds.get(sink.kind) ?? 0) + 1);
	if (inFailedFiles.has(sink.file)) sinksInParseFailures += 1;
	const trace = tracer.trace({
		file: sink.file,
		line: sink.line,
		cwe: sink.cwe,
	});
	states.set(trace.state, (states.get(trace.state) ?? 0) + 1);
	if (trace.state === "not_analysed") {
		const where =
			/^unknown: the \w+ sink is in (\S+?),/.exec(trace.reason)?.[1] ??
			/^unknown: (.*?)(?:,|$)/.exec(trace.reason)?.[1] ??
			trace.reason;
		undecided.set(where, (undecided.get(where) ?? 0) + 1);
		const cause =
			CAUSES.find(([, pattern]) => pattern.test(trace.reason))?.[0] ?? "other";
		undecidedCause.set(cause, (undecidedCause.get(cause) ?? 0) + 1);
	}
}

/**
 * Why a file did not parse, in the words of the construct that stopped it.
 *
 * The grammar is handed raw source with no preprocessor, so the classes are
 * the positions the preprocessor is normally used in: a macro in a declarator,
 * a directive inside an expression or a macro body, a macro standing where a
 * statement goes. The buckets are a reading of the first error line, not a
 * claim about the whole file; `example` is there so the reading can be checked.
 */
const GAP_CLASSES = [
	[
		"macro in a declarator",
		/^[A-Za-z_][\w\s*]*\s+[A-Za-z_]\w*\s+[A-Za-z_]\w*\s*[(*;,[]/,
	],
	["macro in a parameter list", /\bUNUSED\)|\w+\s+[A-Z_]{3,}\)\s*(\{|$)/],
	["macro where a statement goes", /^[a-z_]\w*\s*\(.*\)\s*(\{|$)/],
	["directive the grammar cannot resume from", /^\s*#/],
];

function gapClass(line) {
	const text = line.trim();
	for (const [name, pattern] of GAP_CLASSES) {
		if (pattern.test(text)) return name;
	}
	return "other";
}

/** The first error, smallest-span first, since recovery spans whole functions. */
function firstError(tree) {
	const found = [];
	const visit = (node) => {
		if (node.type === "ERROR" || node.isMissing) {
			found.push(node);
			return;
		}
		for (const child of node.children) visit(child);
	};
	visit(tree.rootNode);
	found.sort((a, b) => a.endIndex - a.startIndex - (b.endIndex - b.startIndex));
	return found[0];
}

async function gapCensus() {
	const { walkRepository } = await import(new URL("indexer.js", DIST).href);
	const { getParser } = await import(new URL("languages.js", DIST).href);
	const walk = walkRepository(root);
	const classes = new Map();
	for (const file of walk.modelled) {
		const source = fs.readFileSync(file.abs, "utf8");
		const tree = (await getParser(file.lang)).parse(source);
		if (!tree.rootNode.hasError) continue;
		const node = firstError(tree);
		const row = node ? node.startPosition.row : 0;
		const text = node ? (source.split("\n")[row] ?? "").trim() : "";
		const name = gapClass(text);
		classes.set(name, [
			...(classes.get(name) ?? []),
			`${file.path}:${row + 1} ${text.slice(0, 80)}`,
		]);
	}
	return Object.fromEntries(
		[...classes.entries()]
			.sort((a, b) => b[1].length - a[1].length)
			.map(([name, items]) => [name, { count: items.length, files: items }]),
	);
}

const entriesByKind = new Map();
const entriesByShape = new Map();
for (const entry of graph.entries) {
	entriesByKind.set(entry.kind, (entriesByKind.get(entry.kind) ?? 0) + 1);
	const shape = entry.detail
		.replace(/[`(].*$/, "")
		.trim()
		.split(/\s+/)
		.slice(0, 2)
		.join(" ");
	entriesByShape.set(shape, (entriesByShape.get(shape) ?? 0) + 1);
}

const census = index.census;
const byReason = Object.fromEntries(
	census.notAnalysed.map((group) => [group.reason, group.count]),
);
const result = {
	target: root,
	indexMs: Date.now() - started,
	files: {
		seen: census.seen,
		indexed: census.indexed,
		notAnalysed: byReason,
	},
	byLang: index.stats.byLang,
	functions: index.stats.functions,
	classes: index.stats.classes,
	calls: {
		total: index.stats.calls,
		repoInternal: index.stats.internalCalls,
		boundInternal: index.stats.resolvedInternal,
		boundBy: {
			resolved: index.stats.resolvedCalls,
			inferred: index.stats.inferredCalls ?? 0,
			forced: index.stats.forcedCalls ?? 0,
		},
		unresolvedInternal: (graph.unresolved ?? []).length,
	},
	entries: {
		total: graph.entries.length,
		byKind: Object.fromEntries(entriesByKind),
		byShape: Object.fromEntries(
			[...entriesByShape.entries()].sort((a, b) => b[1] - a[1]),
		),
		sample: graph.entries
			.slice(0, top)
			.map((entry) => `${entry.file}:${entry.line} ${entry.detail}`),
	},
	sinks: {
		total: graph.sinks.length,
		inPartiallyParsedFiles: sinksInParseFailures,
		byKind: Object.fromEntries(
			[...sinkKinds.entries()].sort((a, b) => b[1] - a[1]),
		),
		states: Object.fromEntries(
			[...states.entries()].sort((a, b) => b[1] - a[1]),
		),
		undecidedReasons: Object.fromEntries(
			[...undecided.entries()].sort((a, b) => b[1] - a[1]).slice(0, top),
		),
		undecidedCauses: Object.fromEntries(
			[...undecidedCause.entries()].sort((a, b) => b[1] - a[1]),
		),
	},
};
if (wantGaps) result.parseGaps = await gapCensus();

fs.rmSync(workdir, { recursive: true, force: true });

if (asJson) {
	console.log(JSON.stringify(result, null, 2));
	process.exit(0);
}

const share = (count, of) =>
	of === 0 ? "0%" : `${((count / of) * 100).toFixed(1)}%`;
const bound = result.calls.boundInternal;
const internal = result.calls.repoInternal;
const sinkTotal = result.sinks.total;

console.log(`# ${path.basename(root)}`);
console.log(`indexed in ${(result.indexMs / 1000).toFixed(1)}s`);
console.log("");
console.log(`files seen ${result.files.seen}, indexed ${result.files.indexed}`);
for (const [reason, count] of Object.entries(result.files.notAnalysed)) {
	console.log(`  ${reason}: ${count}`);
}
console.log(`languages ${JSON.stringify(result.byLang)}`);
console.log(`functions ${result.functions}, classes ${result.classes}`);
console.log("");
console.log(`call sites ${result.calls.total}`);
console.log(`repo-internal call sites ${internal}`);
console.log(`bound ${bound} of ${internal} (${share(bound, internal)})`);
console.log(
	`  resolved ${result.calls.boundBy.resolved}, inferred ${result.calls.boundBy.inferred}, forced ${result.calls.boundBy.forced}`,
);
console.log(`unresolved internal sites ${result.calls.unresolvedInternal}`);
if (result.parseGaps) {
	console.log("");
	console.log("why files did not parse:");
	for (const [name, group] of Object.entries(result.parseGaps)) {
		console.log(`  ${String(group.count).padStart(5)}  ${name}`);
		for (const example of group.files.slice(0, 3)) {
			console.log(`         ${example}`);
		}
	}
}
console.log("");
console.log(
	`entry points ${result.entries.total} ${JSON.stringify(result.entries.byKind)}`,
);
for (const [shape, count] of Object.entries(result.entries.byShape).slice(
	0,
	top,
)) {
	console.log(`  ${count}  ${shape}`);
}
console.log("");
console.log(`sinks ${sinkTotal} ${JSON.stringify(result.sinks.byKind)}`);
console.log(
	`  in files that carried a parse error: ${result.sinks.inPartiallyParsedFiles}`,
);
for (const [state, count] of Object.entries(result.sinks.states)) {
	console.log(
		`  ${state.padEnd(13)} ${String(count).padStart(5)}  ${share(count, sinkTotal)}`,
	);
}
if (Object.keys(result.sinks.undecidedCauses).length > 0) {
	console.log("  undecided because:");
	for (const [cause, count] of Object.entries(result.sinks.undecidedCauses)) {
		console.log(
			`    ${String(count).padStart(5)}  ${share(count, sinkTotal).padStart(6)}  ${cause}`,
		);
	}
	console.log("  most often in:");
	for (const [where, count] of Object.entries(result.sinks.undecidedReasons)) {
		console.log(`    ${String(count).padStart(5)}  ${where}`);
	}
}
