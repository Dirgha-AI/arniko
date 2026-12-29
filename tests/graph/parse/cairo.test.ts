/**
 * Regression coverage for the bounded Cairo 1 reader. It must emit structural
 * records and explicit diagnostics without implying grammar or taint parity.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { buildIndex, PARSER_VERSION } from "../../../src/graph/indexer.js";
import { getParser, langOf } from "../../../src/graph/languages.js";
import { parseCairoFile } from "../../../src/graph/parse/cairo.js";
import { createSinkMatcher } from "../../../src/graph/sinks.js";
import { isProcessSource, isSourceCall } from "../../../src/graph/sources.js";
import { Tracer } from "../../../src/graph/trace.js";
import { GraphStore } from "../../../src/graph/store.js";

const CORPUS = path.join(__dirname, "../fixtures/lang-corpus/cairo");
const read = (file: string) => fs.readFileSync(path.join(CORPUS, file), "utf8");
const extract = (file: string) => parseCairoFile(file, read(file));

describe("the bounded Cairo 1 extractor", () => {
	it("registers canonical identity and records calls, arguments, returns and declarations", () => {
		const parsed = extract("establishing.cairo");
		expect(langOf("contract.CAIRO")).toBe("cairo");
		expect(PARSER_VERSION).toBeGreaterThan(25);
		expect(parsed.parseError).toBeUndefined();
		expect(parsed.lang).toBe("cairo");
		expect(parsed.imports).toEqual([
			{
				source: "demo::math",
				names: [{ imported: "math", local: "math" }],
				line: 1,
			},
		]);
		expect(parsed.functions.map((f) => f.qname)).toEqual([
			"__module",
			"normalize",
			"dispatch",
		]);
		expect(parsed.functions.find((f) => f.name === "normalize")).toMatchObject({
			startLine: 5,
			endLine: 8,
			params: [{ name: "value", index: 0, line: 5 }],
		});
		const call = parsed.calls.find((c) => c.calleeText === "double");
		expect(call?.args[0]?.refs).toEqual([
			"establishing.cairo:normalize:5::value",
		]);
		expect(call?.root).toBe("double");
		expect(
			call?.id.startsWith("establishing.cairo:normalize:5:6:double:"),
		).toBe(true);
		expect(parsed.calls.find((c) => c.calleeText === "normalize")?.line).toBe(
			12,
		);
		expect(parsed.returns[0]?.value.refs).toEqual([
			"establishing.cairo:normalize:5::doubled",
		]);
		expect(
			parsed.assigns.find((a) => a.target === "doubled")?.value.calls,
		).toEqual([call?.id]);
	});

	it("records module/struct/trait/impl identities, attributes, mutation and aliases", () => {
		const parsed = extract("mutating.cairo");
		expect(parsed.classes.map((c) => [c.name, c.startLine, c.endLine])).toEqual(
			[
				["Counter", 3, 5],
				["CounterOps", 7, 9],
				["CounterImpl", 11, 16],
			],
		);
		expect(
			parsed.functions.find(
				(f) => f.name === "read" && f.qname === "CounterImpl.read",
			),
		).toMatchObject({
			kind: "method",
			className: "CounterImpl",
			params: [{ name: "self", index: 0, line: 12 }],
		});
		expect(
			parsed.assigns.find((a) => a.target === "current")?.value.refs,
		).toEqual(["mutating.cairo:CounterImpl.read:12::self.value"]);
		expect(parsed.classes.find((c) => c.name === "CounterImpl")?.bases).toEqual(
			["CounterOps"],
		);
		const generic = extract("generic.cairo");
		expect(generic.functions.find((f) => f.name === "select")).toMatchObject({
			qname: "outer.select",
			exported: true,
			decorators: ["#[executable]"],
		});
		expect(generic.imports[0]?.names).toContainEqual({
			imported: "normalize",
			local: "canonical",
		});
		expect(
			generic.assigns.find((a) => a.target === "output" && a.line === 8)?.value
				.refs,
		).toEqual(["generic.cairo:outer.select:5::input"]);
		expect(
			generic.calls.find((c) => c.calleeText === "outer::index")?.root,
		).toBe("outer");
	});

	it("keeps parenthesized macro arguments out of calls and keeps later declarations", () => {
		const parsed = extract("unsupported.cairo");
		expect(parsed.parseError).toBeUndefined();
		expect(parsed.calls.map((c) => c.calleeText)).toEqual([
			"drop_call",
			"resume_after_macros",
		]);
		const macros = parseCairoFile(
			"macro.cairo",
			'fn first() { assert!(left == right, "x); lost()"); }\nfn second() { known(); }\nlet OUTSIDE: felt252 = 1;\n',
		);
		expect(macros.functions.map((f) => f.qname)).toEqual([
			"__module",
			"first",
			"second",
		]);
		expect(macros.calls.map((c) => c.calleeText)).toEqual(["known"]);
		expect(
			parseCairoFile(
				"empty.cairo",
				"const ONLY: felt252 = 1;\n",
			).functions.filter((f) => f.kind !== "module"),
		).toEqual([]);
	});

	it("skips brace and bracket macro arguments and resumes ordinary calls", () => {
		const delimiters = parseCairoFile(
			"delimiters.cairo",
			[
				"fn first(input: felt252) -> felt252 {",
				"Implicit::result!{ inside_implicit(input) }; after_implicit();",
				"let hidden = Implicit::result!{ inside_initializer(input) }; after_initializer();",
				"Implicit::result![inside_subscript(input)]; after_subscript();",
				"Implicit::result!!{ inside_optional(input) }; after_optional();",
				"generic::<felt252>!{ inside_generic(input) }; after_generic();",
				"return Implicit::result!{ inside_return(input) };",
				"}",
				"fn second() { known(); }",
				"",
			].join("\n"),
		);
		expect(delimiters.parseError).toBeUndefined();
		expect(delimiters.calls.map((call) => call.calleeText)).toEqual([
			"after_implicit",
			"after_initializer",
			"after_subscript",
			"after_optional",
			"after_generic",
			"known",
		]);
		expect(delimiters.assigns.map((assign) => assign.value)).toEqual([
			{ refs: [], calls: [] },
		]);
		expect(delimiters.returns.at(-1)?.value).toEqual({ refs: [], calls: [] });
		expect(delimiters.functions.map((fn) => fn.qname)).toEqual([
			"__module",
			"first",
			"second",
		]);
	});

	it("diagnoses unclosed generic macro prefixes, without discovering their bodies", async () => {
		const malformedSource = [
			"fn first(input: felt252) -> felt252 {",
			"generic::<felt252!{ hidden(input) }; > stray();",
			"}",
			"fn second() { resumed(); }",
			"",
		].join("\n");
		const malformed = parseCairoFile("malformed.cairo", malformedSource);
		expect(malformed.parseError).toContain("L2");
		expect(malformed.parseError).toContain("generic macro");
		expect(malformed.calls.map((call) => call.calleeText)).toEqual(["resumed"]);

		const balanced = parseCairoFile(
			"balanced.cairo",
			'fn run() { generic::<Box<Array<(felt252, u32)>>>!![hidden(input)]; after(); }',
		);
		expect(balanced.parseError).toBeUndefined();
		expect(balanced.calls.map((call) => call.calleeText)).toEqual(["after"]);

		const noDelimiterSource = [
			"fn hidden(input: felt252) {}",
			"fn first(input: felt252) { generic::<felt252 hidden(input); }",
			"fn second() { resumed(); }",
			"",
		].join("\n");
		const noDelimiter = parseCairoFile("without-delimiter.cairo", noDelimiterSource);
		expect(noDelimiter.parseError).toContain("generic macro");
		expect(noDelimiter.calls.map((call) => call.calleeText)).toEqual(["resumed"]);

		const multilineSource = [
			"fn hidden(input: felt252) {}",
			"fn first(input: felt252) {",
			"generic::<felt252",
			"{ hidden(input); }",
			"same_line();",
			"}",
			"fn second() { resumed(); }",
			"",
		].join("\n");
		const multiline = parseCairoFile("multiline.cairo", multilineSource);
		expect(multiline.parseError).toContain("generic macro");
		expect(multiline.calls.map((call) => call.calleeText)).toEqual(["resumed"]);

		const unclosedBodySource = [
			"fn hidden(input: felt252) {}",
			"fn first(input: felt252) { generic::<felt252!{",
			"hidden(input);",
			"fn second() { resumed(); }",
			"",
		].join("\n");
		const unclosedBody = parseCairoFile("unclosed-body.cairo", unclosedBodySource);
		expect(unclosedBody.parseError).toBeDefined();
		expect(unclosedBody.calls.map((call) => call.calleeText)).not.toContain("hidden");

		const root = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-cairo-generic-"));
		try {
			fs.writeFileSync(path.join(root, "malformed.cairo"), malformedSource);
			fs.writeFileSync(path.join(root, "without-delimiter.cairo"), noDelimiterSource);
			fs.writeFileSync(path.join(root, "multiline.cairo"), multilineSource);
			fs.writeFileSync(path.join(root, "unclosed-body.cairo"), unclosedBodySource);
			const result = await buildIndex({ root, dbPath: path.join(root, "index.sqlite") });
			expect(result.census.indexed).toBe(0);
			expect(result.census.notAnalysed).toMatchObject([
				{
					files: [
						"malformed.cairo",
						"multiline.cairo",
						"unclosed-body.cairo",
						"without-delimiter.cairo",
					],
					reason: "parse_failure",
				},
			]);
			const store = new GraphStore(path.join(root, "index.sqlite"));
			try {
				for (const file of ["without-delimiter.cairo", "multiline.cairo"])
					expect(
						store
							.loadParsed()
							.get(file)
							?.calls.map((call) => call.calleeText),
					).toEqual(["resumed"]);
				expect(
					store
						.loadParsed()
						.get("unclosed-body.cairo")
						?.calls.map((call) => call.calleeText),
				).not.toContain("hidden");
				expect(store.loadGraph(root).callEdges).toEqual([]);
			} finally {
				store.close();
			}
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("owns the source spans of all four conformance fixtures", () => {
		let functions = 0;
		for (const file of [
			"establishing.cairo",
			"mutating.cairo",
			"generic.cairo",
			"unsupported.cairo",
		]) {
			const parsed = extract(file),
				lines = read(file).split("\n");
			expect(parsed.parseError).toBeUndefined();
			for (const fn of parsed.functions.filter((f) => f.kind !== "module")) {
				functions++;
				expect(lines[fn.startLine - 1], file).toContain(`fn ${fn.name}`);
				expect(fn.endLine).toBeGreaterThanOrEqual(fn.startLine);
			}
			for (const cls of parsed.classes) {
				expect(lines[cls.startLine - 1], file).toContain(cls.name);
				expect(lines[cls.endLine - 1], file).toContain("}");
			}
		}
		expect(functions).toBe(6);
	});

	it("indexes parsed zero-function files, local calls and explicitly open callees", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-cairo-"));
		try {
			fs.writeFileSync(
				path.join(root, "program.cairo"),
				"fn used(value: felt252) -> felt252 { value }\nfn invoke(input: felt252) -> felt252 { used(input) + used(input) }\nfn open(input: felt252, callback: felt252) { callback(input) }\n",
			);
			fs.writeFileSync(
				path.join(root, "empty.cairo"),
				"const ONLY: felt252 = 1;\n",
			);
			for (const file of ["a.cairo", "b.cairo"])
				fs.writeFileSync(
					path.join(root, file),
					"fn duplicate() -> felt252 { 1 }",
				);
			fs.writeFileSync(
				path.join(root, "choose.cairo"),
				"fn choose() -> felt252 { duplicate() }",
			);
			const dbPath = path.join(root, "index.sqlite");
			const index = await buildIndex({ root, dbPath, uniqueNames: false });
			expect(index.census.notAnalysed).toEqual([]);
			expect(index.stats).toMatchObject({ files: 5, entries: 0 });
			const store = new GraphStore(dbPath),
				graph = store.loadGraph(root);
			expect(graph.callEdges.map((e) => [e.caller, e.callee])).toEqual([
				["program.cairo:invoke:2", "program.cairo:used:1"],
				["program.cairo:invoke:2", "program.cairo:used:1"],
			]);
			expect(new Set(graph.calls.map((c) => c.id)).size).toBe(
				graph.calls.length,
			);
			expect(
				graph.unresolved?.some((u) => u.call.calleeText === "callback"),
			).toBe(true);
			expect(
				graph.unresolved?.some(
					(u) => u.call.calleeText === "duplicate" && u.candidates.length === 0,
				),
			).toBe(true);
			// Cairo records local references and call sites, not value semantics.
			// Exercise the persisted graph rather than fabricating empty edge arrays.
			expect(graph.valueEdges).toEqual([]);
			expect(graph.edgesBySrc.size).toBe(0);
			expect(graph.stats.valueEdges).toBe(0);
			expect(graph.callEdgeByCaller.get("program.cairo:invoke:2")).toHaveLength(
				2,
			);
			const trace = new Tracer(graph).trace({ file: "program.cairo", line: 2 });
			expect(trace).toMatchObject({ state: "not_analysed", evidence: "none" });
			expect(trace.reason).toContain(
				"Cairo entry points are deliberately not modelled",
			);
			const records = store.loadParsed();
			expect(records.get("empty.cairo")?.functions).toHaveLength(1);
			expect(records.get("program.cairo")?.calls[0]?.args[0]?.refs).toEqual([
				"program.cairo:invoke:2::input",
			]);
			store.close();
			const cached = await buildIndex({ root, dbPath, uniqueNames: false });
			const cachedStore = new GraphStore(dbPath);
			expect(cachedStore.loadParsed().get("empty.cairo")?.sha).toBe(
				records.get("empty.cairo")?.sha,
			);
			expect(cachedStore.loadParsed().get("program.cairo")?.functions).toEqual(
				records.get("program.cairo")?.functions,
			);
			cachedStore.close();
			fs.writeFileSync(path.join(root, "broken.cairo"), "fn broken( {");
			await buildIndex({ root, dbPath, uniqueNames: false }).then((result) =>
				expect(
					result.census.notAnalysed.find(
						(group) => group.reason === "parse_failure",
					)?.files,
				).toEqual(["broken.cairo"]),
			);
			expect(cached).toMatchObject({ reparsed: 0, reused: 5 });
			expect(cached.census).toMatchObject({ indexed: 5, notAnalysed: [] });
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("excludes value edges for canonical mixed-case Cairo extensions", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-cairo-ext-"));
		try {
			for (const file of ["lower.cairo", "UPPER.CAIRO"])
				fs.writeFileSync(
					path.join(root, file),
					"fn echo(value: felt252) -> felt252 { value }\n",
				);
			await buildIndex({ root, dbPath: path.join(root, "index.sqlite") });
			const store = new GraphStore(path.join(root, "index.sqlite"));
			const graph = store.loadGraph(root);
			expect(graph.valueEdges).toEqual([]);
			expect(graph.edgesBySrc.size).toBe(0);
			expect(graph.stats.valueEdges).toBe(0);
			store.close();
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("does not borrow source names for an uppercase Cairo file", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-cairo-seeds-"));
		try {
			const file = "UPPER.CAIRO";
			fs.writeFileSync(
				path.join(root, file),
				"fn execute(value: felt252) -> felt252 { value }\n",
			);
			await buildIndex({ root, dbPath: path.join(root, "index.sqlite") });
			const store = new GraphStore(path.join(root, "index.sqlite"));
			const graph = store.loadGraph(root),
				fn = graph.fns.get(`${file}:execute:1`);
			expect(fn).toBeDefined();
			if (fn) {
				// This synthetic tracer seam isolates name-based seed selection;
				// it is not entry or value-flow inference for actual Cairo source.
				graph.entries = [
					{
						fnId: fn.id,
						file,
						line: 1,
						kind: "cli",
						detail: "synthetic test entry",
						paramsTainted: false,
					},
				];
				graph.sinks = [
					{
						id: "sink:uppercase-cairo-seed-test",
						file,
						line: 1,
						fnId: fn.id,
						kind: "command_exec",
						cwe: "CWE-78",
						text: "probe(request.query)",
						dynamic: true,
					},
				];
				graph.valueEdges = [
					{
						src: `${fn.id}::request.query`,
						dst: graph.sinks[0]!.id,
						kind: "sink",
						file,
						line: 1,
						func: fn.id,
					},
				];
				const [edge] = graph.valueEdges;
				graph.edgesBySrc = new Map([[edge!.src, [edge!]]]);
				expect(
					new Tracer(graph).trace({ file, line: 1, cwe: "CWE-78" }).state,
				).toBe("reachable");
			}
			store.close();
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("reports malformed headers and unbalanced input, with no grammar loader or fallback", async () => {
		const header = parseCairoFile(
			"bad.cairo",
			"fn read(value felt252 { helper(value)\n}\n",
		);
		expect(header.parseError).toContain("L1");
		expect(header.functions.filter((f) => f.kind !== "module")).toEqual([]);
		for (const source of [
			"/* not closed",
			"fn read() { missing();",
			"fn read() { call((x); }",
			"fn f() { use(foo); }",
		])
			expect(parseCairoFile("bad.cairo", source).parseError).toBeDefined();
		await expect(getParser("cairo")).rejects.toThrow(
			"Cairo has no tree-sitter grammar; use parseCairoFile",
		);
		expect(langOf("unknown.cairo.txt")).toBeNull();
		const repeatSource = read("establishing.cairo");
		expect(parseCairoFile("x.cairo", repeatSource)).toEqual(
			parseCairoFile("x.cairo", repeatSource),
		);
	});

	it("binds only unique file-local names and rederives changed candidates", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-cairo-bind-"));
		const stores: GraphStore[] = [];
		const load = async () => {
			const dbPath = path.join(root, "index.sqlite");
			const result = await buildIndex({ root, dbPath });
			const store = new GraphStore(dbPath);
			stores.push(store);
			return { result, graph: store.loadGraph(root), store };
		};
		try {
			fs.writeFileSync(
				path.join(root, "calls.cairo"),
				"use other::imported;\nfn used() {}\nmod first { fn duplicate() {} }\nmod second { fn duplicate() {} }\nmod outer { fn nested() {} fn index() {} fn run() { nested(); } }\nfn invoke() { used(); outer::nested(); outer::index(); duplicate(); imported(); other::used(); }\n",
			);
			fs.writeFileSync(
				path.join(root, "other.cairo"),
				"fn used() {}\nfn imported() {}\n",
			);
			const first = await load();
			expect(
				first.graph.callEdges.map(
					(edge) => first.graph.fns.get(edge.callee)?.qname,
				),
			).toEqual(["outer.nested", "used", "outer.nested", "outer.index"]);
			expect(
				first.graph.unresolved?.map((site) => [
					site.call.calleeText,
					site.candidates.map((id) => first.graph.fns.get(id)?.qname),
				]),
			).toEqual([
				["duplicate", ["first.duplicate", "second.duplicate"]],
				["imported", []],
				["other::used", []],
			]);
			expect(first.result.reparsed).toBe(2);

			fs.writeFileSync(
				path.join(root, "incremental.cairo"),
				"fn run() { candidate(); }\n",
			);
			const unresolved = await load();
			expect(
				unresolved.graph.callEdges.map((edge) => edge.caller),
			).not.toContain("incremental.cairo:run:1");
			expect(
				unresolved.graph.unresolved?.find(
					(site) => site.call.file === "incremental.cairo",
				)?.candidates,
			).toEqual([]);
			fs.writeFileSync(
				path.join(root, "incremental.cairo"),
				"fn run() { candidate(); }\nfn candidate() {}\n",
			);
			const added = await load();
			expect(added.result.reparsed).toBe(1);
			expect(
				added.graph.callEdges.find(
					(edge) => edge.caller === "incremental.cairo:run:1",
				)?.callee,
			).toBe("incremental.cairo:candidate:2");
			expect(
				added.store
					.unresolvedCalls()
					.filter((site) => site.file === "incremental.cairo"),
			).toEqual([]);
			fs.writeFileSync(
				path.join(root, "incremental.cairo"),
				"fn run() { candidate(); }\nfn candidate() {}\nmod another { fn candidate() {} }\n",
			);
			const ambiguous = await load();
			expect(
				ambiguous.graph.callEdges.filter(
					(edge) => edge.caller === "incremental.cairo:run:1",
				),
			).toEqual([]);
			expect(
				ambiguous.store
					.unresolvedCalls()
					.find((site) => site.file === "incremental.cairo")?.candidates,
			).toEqual([
				"incremental.cairo:candidate:2",
				"incremental.cairo:another.candidate:3",
			]);
			expect(ambiguous.result.reparsed).toBe(1);
			fs.writeFileSync(
				path.join(root, "incremental.cairo"),
				"fn run() { candidate(); }\n",
			);
			const removed = await load();
			expect(removed.result).toMatchObject({
				reparsed: 1,
				reused: 2,
				changed: ["incremental.cairo"],
				dependents: [],
			});
			expect(
				removed.graph.callEdges.filter(
					(edge) => edge.caller === "incremental.cairo:run:1",
				),
			).toEqual([]);
			expect(
				removed.store
					.unresolvedCalls()
					.filter((site) => site.file === "incremental.cairo"),
			).toMatchObject([{ candidates: [] }]);
		} finally {
			for (const store of stores) store.close();
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("preserves binary operands and skips balanced macro argument trees", () => {
		const parsed = parseCairoFile(
			"binary.cairo",
			"fn helper() {}\nfn choose(left: felt252, right: felt252) -> felt252 {\nlet sum = left + right;\nassert!(helper());\nreturn left * right;\n}\n",
		);
		expect(parsed.parseError).toBeUndefined();
		expect(parsed.calls).toEqual([]);
		const refs = [
			"binary.cairo:choose:2::left",
			"binary.cairo:choose:2::right",
		];
		expect(
			parsed.assigns.find((entry) => entry.target === "sum")?.value.refs,
		).toEqual(refs);
		expect(parsed.returns[0]?.value.refs).toEqual(refs);
	});

	it("rejects malformed parameters, infers no entries and refreshes old derived records", async () => {
		for (const params of [
			": felt252",
			"value:",
			"value felt252",
			"value, other: felt252",
		])
			expect(
				parseCairoFile("bad.cairo", `fn broken(${params}) {}`).parseError,
				params,
			).toContain("malformed function parameters");
		const attributes = parseCairoFile(
			"pages/api/attributes.cairo",
			"#[external]\nfn exposed() {}\n#[executable]\nfn start() {}\npub fn default() {}\n",
		);
		expect(
			attributes.functions.filter((fn) => fn.kind !== "module"),
		).toMatchObject([
			{ exported: true, decorators: ["#[external]"] },
			{ exported: true, decorators: ["#[executable]"] },
			{ exported: true },
		]);
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "arniko-cairo-cache-"));
		const dbPath = path.join(root, "index.sqlite");
		try {
			fs.writeFileSync(
				path.join(root, "attributes.cairo"),
				read("generic.cairo"),
			);
			fs.writeFileSync(
				path.join(root, "changed.cairo"),
				"fn choose(left: felt252, right: felt252) { let sum = left + right; }\n",
			);
			await buildIndex({ root, dbPath });
			const old = new GraphStore(dbPath);
			const oldGraph = old.loadGraph(root);
			expect(oldGraph.entries).toEqual([]);
			expect(PARSER_VERSION).toBe(35);
			expect(old.getMeta("parser_version")).toBe("35");
			expect(old.getMeta("resolver_signature")).toBe("resolver-v26|unique|");
			const oldParsed = old.loadParsed();
			old.setMeta("parser_version", "34");
			old.setMeta("resolver_signature", "resolver-v25|unique|");
			old.close();
			const refreshed = await buildIndex({ root, dbPath });
			expect(refreshed).toMatchObject({
				incremental: false,
				reparsed: 2,
				reused: 0,
				changed: ["attributes.cairo", "changed.cairo"],
			});
			const current = new GraphStore(dbPath);
			const currentParsed = current.loadParsed();
			expect(
				currentParsed
					.get("changed.cairo")
					?.assigns.find((entry) => entry.target === "sum")?.value.refs,
			).toEqual([
				"changed.cairo:choose:1::left",
				"changed.cairo:choose:1::right",
			]);
			expect(currentParsed.get("attributes.cairo")?.sha).toBe(
				oldParsed.get("attributes.cairo")?.sha,
			);
			expect(current.loadGraph(root).entries).toEqual([]);
			expect(current.loadGraph(root).valueEdges).toEqual([]);
			expect(
				new Tracer(current.loadGraph(root)).trace({
					file: "changed.cairo",
					line: 1,
				}).reason,
			).toContain("Cairo entry points are deliberately not modelled");
			expect(current.getMeta("resolver_signature")).toBe(
				"resolver-v26|unique|",
			);
			current.setMeta("resolver_signature", "resolver-v25|unique|");
			current.close();

			const rebuilt = await buildIndex({ root, dbPath });
			expect(rebuilt).toMatchObject({
				incremental: true,
				reparsed: 0,
				reused: 2,
				changed: [],
				removed: [],
			});
			const cached = new GraphStore(dbPath);
			const cachedGraph = cached.loadGraph(root);
			expect(cached.loadParsed()).toEqual(currentParsed);
			expect(cachedGraph.callEdges).toEqual(oldGraph.callEdges);
			expect(cachedGraph.entries).toEqual(oldGraph.entries);
			expect(cachedGraph.valueEdges).toEqual([]);
			expect(cached.getMeta("resolver_signature")).toBe("resolver-v26|unique|");
			cached.close();
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("leaves argument/local/destructuring records explicit, with no effect, entry or nonlocal claim", () => {
		const parsed = parseCairoFile(
			"flow.cairo",
			"fn apply(input: felt252, callback: felt252) -> felt252 {\nlet (result, unused) = callback(missing(input));\nresult\n}",
		);
		expect(parsed.parseError).toBeUndefined();
		expect(
			parsed.calls.find((c) => c.calleeText === "missing")?.args[0]?.refs,
		).toEqual(["flow.cairo:apply:1::input"]);
		expect(parsed.returns.at(-1)?.value.refs).toEqual([
			"flow.cairo:apply:1::result",
		]);
		const shadow = parseCairoFile(
			"shadow.cairo",
			"fn run() {\nlet outer = helper();\nlet x = outer::index(value);\n}",
		);
		expect(shadow.assigns.find((a) => a.target === "x")?.value.refs).toEqual([
			"shadow.cairo:run:1::value",
		]);
		expect(
			createSinkMatcher({ lang: "cairo", imports: [] })(
				"process.exec",
				"process",
				"exec",
			),
		).toBeNull();
		expect(
			createSinkMatcher({ lang: "cairo", imports: [] })(
				"std::process::Command::new",
				"std",
				"new",
			),
		).toBeNull();
		expect(isSourceCall("cairo", "std::env::args")).toBe(false);
		expect(isProcessSource("cairo", "process.argv")).toBe(false);
	});
});
