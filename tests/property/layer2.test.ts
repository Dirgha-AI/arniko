/**
 * E14 Layer-2 property suite (Tear adoption — Arniko): pure properties over
 * the real arniko functions. No shadow models: every predicate calls the
 * production code and states the invariant the production docs promise.
 * Cases are generated with fast-check (>=100 per property, automatic
 * shrinking on failure).
 *
 * Functions under test (main 20ac1a0):
 *  1. Triage ordering: `classify` (src/scoring/sla.ts:71), `findingRisk`
 *     (src/scoring/risk.ts:104) and `rankFindings` (src/scoring/risk.ts:214),
 *     all exported via src/scoring/index.ts.
 *  2. SBOM hashes: `SBOMGenerator.generate` (src/compliance/sbom-generator.ts:150).
 *     `hashFromIntegrity` (:410) is internal, so it is tested through
 *     `generate` over synthetic lockfiles.
 *  3. Finding-state evidence: the `$defs/finding` `allOf` rules in
 *     schema/findings-2.schema.json:1047-1233, enforced by `contractIssues`
 *     (src/contract/validate.ts:84).
 *  4. Coverage completeness: the public scan-result assembly
 *     `buildContractDocument` (src/contract/normalise.ts:651; scanners at
 *     :536, coverage block at :589) and the coverage builder `scanCensus`
 *     (src/coverage/census.ts:296).
 *
 * Pinned counterexamples (documented, not silently fixed): see the
 * "known counterexamples" tests at the end of each describe block. In short:
 * cross-finding score->SLA monotonicity does not hold (by design: `classify`
 * takes no exploitability input), findings tied on every `rankFindings`
 * comparator key keep input order, a lockfile entry with no snapshot (or a
 * `link:` dependency) leaves a dangling root `dependsOn` ref, and duplicate
 * scanner reports are passed through as given.
 */

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import { SBOMGenerator } from "../../src/compliance/sbom-generator.js";
import { buildContractDocument } from "../../src/contract/normalise.js";
import {
	CITATION_KINDS,
	FINDING_STATES,
	type Citation,
	type CitationKind,
	type ContractDocument,
	type FailureKind,
	type FindingPath,
	type FindingState,
	type JudgementRule,
} from "../../src/contract/types.js";
import { contractIssues } from "../../src/contract/validate.js";
import { scanCensus } from "../../src/coverage/census.js";
import { documentForState } from "../contract/fixtures.js";
import {
	classify,
	findingRisk,
	rankFindings,
	SLA_ORDER,
	type RiskInput,
	type SlaClass,
} from "../../src/scoring/index.js";
import type { ScannerReport } from "../../src/types/index.js";

const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
const slaIndex = (sla: SlaClass): number => SLA_ORDER.indexOf(sla);

// ─── 1. Triage ordering monotonicity ────────────────────────────────────────

interface FactorSet {
	base: number;
	reachability: number;
	exposure: number;
	exploitability: number;
	assetValue: number;
}

type FactorName = keyof FactorSet;
const FACTOR_NAMES: FactorName[] = [
	"base",
	"reachability",
	"exposure",
	"exploitability",
	"assetValue",
];

const factorArb = (max: number) => fc.double({ min: 0.1, max, noNaN: true });
const factorSetArb = fc.record({
	base: factorArb(10),
	reachability: factorArb(1),
	exposure: factorArb(1),
	exploitability: factorArb(1),
	assetValue: factorArb(1),
});
const ALL_STATES: FindingState[] = [...FINDING_STATES];
/** States whose findings carry a score (everything but the excluded class). */
const SCORED_STATES: FindingState[] = ALL_STATES.filter(
	(s) => s !== "not_applicable",
);

function raise(factors: FactorSet, name: FactorName, delta: number): FactorSet {
	const cap = name === "base" ? 10 : 1;
	return { ...factors, [name]: Math.min(cap, factors[name] + delta) };
}

function riskInput(factors: FactorSet, state: FindingState): RiskInput {
	return {
		severity: "high",
		title: "property finding",
		metadata: { risk: { ...factors, state } },
	};
}

describe("P1 triage: classify is monotone in every factor it takes", () => {
	it("raising base, reachability, exposure or asset value never worsens the SLA class", async () => {
		await fc.assert(
			fc.property(
				fc.record({
					factors: fc.record({
						base: fc.double({ min: 0, max: 10, noNaN: true }),
						reachability: fc.double({ min: 0, max: 1, noNaN: true }),
						exposure: fc.double({ min: 0, max: 1, noNaN: true }),
						assetValue: fc.double({ min: 0, max: 1, noNaN: true }),
					}),
					state: fc.constantFrom(...ALL_STATES),
					factor: fc.constantFrom(
						"base",
						"reachability",
						"exposure",
						"assetValue",
					) as fc.Arbitrary<
						"base" | "reachability" | "exposure" | "assetValue"
					>,
					delta: fc.double({ min: 0, max: 3, noNaN: true }),
				}),
				({ factors, state, factor, delta }) => {
					const before = classify(
						factors.base,
						factors.reachability,
						factors.exposure,
						factors.assetValue,
						state,
					);
					const raised = raise(
						{ ...factors, exploitability: 0.5 },
						factor,
						delta,
					);
					const after = classify(
						raised.base,
						raised.reachability,
						raised.exposure,
						raised.assetValue,
						state,
					);
					expect(
						slaIndex(after),
						`${factor} raised by ${delta} must not worsen ${before}`,
					).toBeLessThanOrEqual(slaIndex(before));
				},
			),
			{ numRuns: 200 },
		);
	});

	it("not_applicable is excluded whatever the factors", async () => {
		await fc.assert(
			fc.property(
				fc.record({
					base: fc.double({ min: 0, max: 10, noNaN: true }),
					reachability: fc.double({ min: 0, max: 1, noNaN: true }),
					exposure: fc.double({ min: 0, max: 1, noNaN: true }),
					assetValue: fc.double({ min: 0, max: 1, noNaN: true }),
				}),
				(f) => {
					expect(
						classify(
							f.base,
							f.reachability,
							f.exposure,
							f.assetValue,
							"not_applicable",
						),
					).toBe("excluded");
				},
			),
			{ numRuns: 100 },
		);
	});
});

describe("P1 triage: findingRisk score and SLA are monotone in every factor", () => {
	it("raising any one of base/reachability/exposure/exploitability/asset value never lowers the score nor worsens the SLA class", async () => {
		await fc.assert(
			fc.property(
				fc.record({
					factors: factorSetArb,
					state: fc.constantFrom(...SCORED_STATES),
					factor: fc.constantFrom(...FACTOR_NAMES),
					delta: fc.double({ min: 0, max: 2, noNaN: true }),
				}),
				({ factors, state, factor, delta }) => {
					const before = findingRisk(riskInput(factors, state));
					const after = findingRisk(
						riskInput(raise(factors, factor, delta), state),
					);
					expect(
						after.score,
						`score after raising ${factor}`,
					).toBeGreaterThanOrEqual(before.score);
					expect(
						slaIndex(after.sla),
						`SLA after raising ${factor}`,
					).toBeLessThanOrEqual(slaIndex(before.sla));
				},
			),
			{ numRuns: 200 },
		);
	});

	it("raising severity (info..critical) at fixed context never lowers the score nor worsens the SLA class", async () => {
		const severityPair = fc
			.nat({ max: 4 })
			.chain((lo) =>
				fc.tuple(fc.constant(lo), fc.integer({ min: lo, max: 4 })),
			);
		await fc.assert(
			fc.property(
				fc.record({
					reachability: factorArb(1),
					exposure: factorArb(1),
					exploitability: factorArb(1),
					assetValue: factorArb(1),
					state: fc.constantFrom(...SCORED_STATES),
					pair: severityPair,
				}),
				({
					reachability,
					exposure,
					exploitability,
					assetValue,
					state,
					pair,
				}) => {
					const [lo, hi] = pair;
					const context = {
						reachability,
						exposure,
						exploitability,
						assetValue,
						state,
					};
					const before = findingRisk({
						severity: SEVERITIES[lo]!,
						metadata: { risk: context },
					});
					const after = findingRisk({
						severity: SEVERITIES[hi]!,
						metadata: { risk: context },
					});
					expect(after.score).toBeGreaterThanOrEqual(before.score);
					expect(slaIndex(after.sla)).toBeLessThanOrEqual(slaIndex(before.sla));
				},
			),
			{ numRuns: 200 },
		);
	});
});

interface RankedFinding extends RiskInput {
	title: string;
}

const rankedFindingArb = fc.record({
	severity: fc.constantFrom("critical", "high", "medium", "low", "info"),
	tool: fc.constantFrom("opengrep", "trivy", "bandit"),
	file: fc.constantFrom("src/a.ts", "src/b.ts", "src/c.ts"),
	line: fc.nat({ max: 50 }),
	factors: factorSetArb,
});

/** Findings with a unique title each, so the comparator tie-break chain is total over the set. */
const rankedListArb = fc
	.array(rankedFindingArb, { minLength: 0, maxLength: 8 })
	.map((list): RankedFinding[] =>
		list.map((f, i) => ({
			severity: f.severity,
			tool: f.tool,
			file: f.file,
			line: f.line,
			title: `finding-${i}`,
			metadata: { risk: { ...f.factors } },
		})),
	);

/** Deterministic shuffle (mulberry32) so the permutation is itself reproducible-generated. */
function shuffled<T>(list: readonly T[], seed: number): T[] {
	let a = seed >>> 0;
	const rand = () => {
		a = (a + 0x6d2b79f5) >>> 0;
		let t = a;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
	const out = [...list];
	for (let i = out.length - 1; i > 0; i--) {
		const j = Math.floor(rand() * (i + 1));
		[out[i], out[j]] = [out[j]!, out[i]!];
	}
	return out;
}

const titlesOf = (findings: readonly RankedFinding[]): string[] =>
	findings.map((f) => f.title);

describe("P1 triage: rankFindings ordering is deterministic and total on tie-broken sets", () => {
	it("same input twice gives the same order, and any permutation of the input gives the same order", async () => {
		await fc.assert(
			fc.property(
				fc.record({
					list: rankedListArb,
					seed: fc.nat({ max: 1_000_000_000 }),
				}),
				({ list, seed }) => {
					const once = titlesOf(rankFindings(list));
					const twice = titlesOf(rankFindings(structuredClone(list)));
					const permuted = titlesOf(rankFindings(shuffled(list, seed)));
					expect(twice).toEqual(once);
					expect(
						permuted,
						"input order must not change the ranking of a tie-broken set",
					).toEqual(once);
					expect([...once].sort()).toEqual(titlesOf(list).sort());
				},
			),
			{ numRuns: 200 },
		);
	});

	it("raising one factor of one finding never lowers that finding in the ranking", async () => {
		const raiseArb = rankedListArb.chain((list) =>
			fc.tuple(
				fc.constant(list),
				fc.nat({ max: Math.max(0, list.length - 1) }),
				fc.constantFrom(...FACTOR_NAMES),
				fc.double({ min: 0, max: 2, noNaN: true }),
			),
		);
		await fc.assert(
			fc.property(raiseArb, ([list, index, factor, delta]) => {
				fc.pre(list.length > 0);
				const target = list[index]!;
				const risk = target.metadata?.["risk"] as FactorSet;
				const raisedList = list.map((f, i) =>
					i === index
						? { ...f, metadata: { risk: raise(risk, factor, delta) } }
						: f,
				);
				const beforePos = titlesOf(rankFindings(list)).indexOf(target.title);
				const afterPos = titlesOf(rankFindings(raisedList)).indexOf(
					target.title,
				);
				expect(
					afterPos,
					`raising ${factor} of ${target.title}`,
				).toBeLessThanOrEqual(beforePos);
			}),
			{ numRuns: 200 },
		);
	});
});

describe("P1 triage: known counterexamples (pinned, not fixed)", () => {
	it("COUNTEREXAMPLE: across findings, a higher score can carry a worse SLA class", () => {
		// `classify` (src/scoring/sla.ts:71) takes base/reachability/exposure/
		// assetValue/state — no exploitability. So the literal cross-finding
		// reading of "SLA class monotone in score" is false: this pair has
		// score(A) > score(B) but SLA(A) worse than SLA(B). The invariant the
		// code does promise (sla.ts:4-12: the class derives from where the code
		// sits, not from the product) is the within-finding monotonicity above.
		const a = findingRisk(
			riskInput(
				{
					base: 9.5,
					reachability: 0.4,
					exposure: 0.4,
					exploitability: 1,
					assetValue: 1,
				},
				"present",
			),
		);
		const b = findingRisk(
			riskInput(
				{
					base: 2.5,
					reachability: 1,
					exposure: 1,
					exploitability: 0.1,
					assetValue: 1,
				},
				"present",
			),
		);
		expect(a).toMatchObject({ score: 1.52, sla: "P2" });
		expect(b).toMatchObject({ score: 0.25, sla: "P0" });
		expect(a.score).toBeGreaterThan(b.score);
		expect(slaIndex(a.sla)).toBeGreaterThan(slaIndex(b.sla));
	});

	it("COUNTEREXAMPLE: findings tied on every comparator key keep input order", () => {
		// rankFindings (src/scoring/risk.ts:214-231) breaks ties by score,
		// severity, tool, file, line, title — there is no ruleId tie-break, so
		// two findings identical on all of those (differing only by ruleId)
		// come back in input order (stable sort). The doc claim at risk.ts:210
		// ("the same finding set always comes back in the same order") therefore
		// holds only up to fully-tied findings.
		const base = (ruleId: string): RankedFinding => ({
			severity: "high",
			tool: "opengrep",
			file: "src/a.ts",
			line: 7,
			title: "same title",
			ruleId,
			metadata: {
				risk: {
					base: 5,
					reachability: 0.5,
					exposure: 0.5,
					exploitability: 0.5,
					assetValue: 0.5,
				},
			},
		});
		const forward = rankFindings([base("rule-a"), base("rule-b")]).map(
			(f) => f.ruleId,
		);
		const reversed = rankFindings([base("rule-b"), base("rule-a")]).map(
			(f) => f.ruleId,
		);
		expect(forward).toEqual(["rule-a", "rule-b"]);
		expect(reversed).toEqual(["rule-b", "rule-a"]);
	});
});

// ─── 2. SBOM hash-from-lockfile ─────────────────────────────────────────────

type IntegrityAlg = "sha1" | "sha256" | "sha384" | "sha512";
const DIGEST_BYTES: Record<IntegrityAlg, number> = {
	sha1: 20,
	sha256: 32,
	sha384: 48,
	sha512: 64,
};
const CYCLONEDX_ALG: Record<IntegrityAlg, string> = {
	sha1: "SHA-1",
	sha256: "SHA-256",
	sha384: "SHA-384",
	sha512: "SHA-512",
};

interface SbomSpec {
	name: string;
	version: string;
	alg: IntegrityAlg;
	digestB64: string;
	hasIntegrity: boolean;
}

const sbomSpecArb = fc
	.record({
		name: fc.constantFrom(
			"alpha",
			"beta",
			"gamma",
			"delta",
			"epsilon",
			"@scope/pkg-a",
			"@scope/pkg-b",
		),
		major: fc.nat({ max: 9 }),
		minor: fc.nat({ max: 9 }),
		patch: fc.nat({ max: 9 }),
		alg: fc.constantFrom(
			"sha1",
			"sha256",
			"sha384",
			"sha512",
		) as fc.Arbitrary<IntegrityAlg>,
		digest: fc.array(fc.nat({ max: 255 }), { minLength: 64, maxLength: 64 }),
		hasIntegrity: fc.boolean(),
	})
	.map((s): SbomSpec => {
		const bytes = Buffer.from(s.digest.slice(0, DIGEST_BYTES[s.alg]));
		return {
			name: s.name,
			version: `${s.major}.${s.minor}.${s.patch}`,
			alg: s.alg,
			digestB64: bytes.toString("base64"),
			hasIntegrity: s.hasIntegrity,
		};
	});

/** A small synthetic pnpm v9 lockfile: every package a direct dep, chained transitively, plus an orphan. */
function syntheticLockfile(
	packages: SbomSpec[],
	orphanIntegrity: string,
): string {
	const lines: string[] = [
		`lockfileVersion: '9.0'`,
		"",
		"importers:",
		"",
		"  .:",
		"    dependencies:",
	];
	for (const p of packages) {
		lines.push(
			`      ${p.name}:`,
			`        specifier: ${p.version}`,
			`        version: ${p.version}`,
		);
	}
	lines.push("", "packages:", "");
	for (const p of packages) {
		lines.push(
			`  ${p.name}@${p.version}:`,
			p.hasIntegrity
				? `    resolution: {integrity: ${p.alg}-${p.digestB64}}`
				: "    resolution: {tarball: https://example.invalid/pkg.tgz}",
			"",
		);
	}
	lines.push(
		"  orphan-pkg@9.9.9:",
		`    resolution: {integrity: sha512-${orphanIntegrity}}`,
		"",
	);
	lines.push("snapshots:", "");
	packages.forEach((p, i) => {
		const next = packages[i + 1];
		if (next) {
			lines.push(
				`  ${p.name}@${p.version}:`,
				"    dependencies:",
				`      ${next.name}: ${next.version}`,
				"",
			);
		} else {
			lines.push(`  ${p.name}@${p.version}: {}`, "");
		}
	});
	lines.push("  orphan-pkg@9.9.9: {}", "");
	return lines.join("\n");
}

async function sbomProject(lockfile: string): Promise<string> {
	const directory = await mkdtemp(join(tmpdir(), "arniko-property-sbom-"));
	await writeFile(
		join(directory, "package.json"),
		JSON.stringify({ name: "prop-root", version: "0.0.0" }),
	);
	await writeFile(join(directory, "pnpm-lock.yaml"), lockfile);
	return directory;
}

const pinnedTimestamp = new Date("2026-01-02T03:04:05.000Z");

describe("P2 SBOM: emitted hashes equal the lockfile hashes, unpinned are never guessed", () => {
	it("for generated lockfiles, every hash equals the lockfile integrity (decoded), no-integrity packages carry no hash, and nothing unreachable is emitted", async () => {
		const arb = fc.record({
			packages: fc.uniqueArray(sbomSpecArb, {
				minLength: 1,
				maxLength: 5,
				selector: (p) => p.name,
			}),
			orphanByte: fc.nat({ max: 255 }),
		});
		await fc.assert(
			fc.asyncProperty(arb, async ({ packages, orphanByte }) => {
				const orphanIntegrity = Buffer.alloc(64, orphanByte).toString("base64");
				const directory = await sbomProject(
					syntheticLockfile(packages, orphanIntegrity),
				);
				try {
					const { document, stats, warnings } =
						await new SBOMGenerator().generate({
							projectPath: directory,
							timestamp: pinnedTimestamp,
						});
					const byName = new Map(document.components.map((c) => [c.name, c]));

					// Exactly the reachable packages, at the lockfile version — never a guessed one.
					expect([...byName.keys()].sort()).toEqual(
						packages.map((p) => p.name).sort(),
					);
					expect(byName.has("orphan-pkg")).toBe(false);

					let expectedWithHashes = 0;
					for (const p of packages) {
						const component = byName.get(p.name)!;
						expect(component.version, `${p.name} version`).toBe(p.version);
						if (p.hasIntegrity) {
							expectedWithHashes++;
							expect(component.hashes, `${p.name} hashes`).toEqual([
								{
									alg: CYCLONEDX_ALG[p.alg],
									content: Buffer.from(p.digestB64, "base64").toString("hex"),
								},
							]);
						} else {
							expect(
								component.hashes,
								`${p.name} must carry no guessed hash`,
							).toBeUndefined();
						}
					}
					expect(stats.withHashes).toBe(expectedWithHashes);
					if (expectedWithHashes < packages.length) {
						expect(
							warnings.some((w) => /no integrity hash in the lockfile/.test(w)),
						).toBe(true);
					}

					// No dangling dependency refs in a well-formed lockfile's document.
					const refs = new Set(document.components.map((c) => c["bom-ref"]));
					const rootRef = document.metadata.component["bom-ref"];
					for (const node of document.dependencies) {
						expect(node.ref === rootRef || refs.has(node.ref)).toBe(true);
						for (const dep of node.dependsOn) {
							expect(
								refs.has(dep) || dep === rootRef,
								`dangling ref ${dep}`,
							).toBe(true);
						}
					}
				} finally {
					await rm(directory, { recursive: true, force: true });
				}
			}),
			{ numRuns: 100 },
		);
	});

	it("COUNTEREXAMPLE: an importer entry with no snapshot leaves a dangling root dependsOn ref", async () => {
		// walkSnapshots skips a seed with no snapshot (sbom-generator.ts:367) so
		// no component is emitted, but the root dependency list is built from
		// the importer entries regardless (:269). The no-dangling-refs promise
		// the existing alias-fixture test asserts holds for well-formed
		// lockfiles; a snapshot-less entry breaks it.
		const integrity = `sha512-${Buffer.alloc(64, 7).toString("base64")}`;
		const directory = await sbomProject(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      foo:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  foo@1.0.0:
    resolution: {integrity: ${integrity}}
snapshots:
  bar@2.0.0: {}
`);
		try {
			const { document } = await new SBOMGenerator().generate({
				projectPath: directory,
				timestamp: pinnedTimestamp,
			});
			expect(document.components).toEqual([]);
			expect(document.dependencies[0]?.dependsOn).toEqual([
				"pkg:npm/foo@1.0.0",
			]);
		} finally {
			await rm(directory, { recursive: true, force: true });
		}
	});

	it("COUNTEREXAMPLE: a link: dependency is not listed as a component but still appears in root dependsOn", async () => {
		const directory = await sbomProject(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      local:
        specifier: link:../local
        version: link:../local
packages: {}
snapshots:
  local@link:../local: {}
`);
		try {
			const { document } = await new SBOMGenerator().generate({
				projectPath: directory,
				timestamp: pinnedTimestamp,
			});
			expect(document.components).toEqual([]);
			expect(document.dependencies[0]?.dependsOn).toEqual([
				"pkg:npm/local@link:../local",
			]);
		} finally {
			await rm(directory, { recursive: true, force: true });
		}
	});
});

// ─── 3. Finding-state evidence invariant ────────────────────────────────────

/**
 * The schema's state-requirement rules, encoded exactly as written in
 * schema/findings-2.schema.json `$defs/finding.allOf` (:1047-1233) plus the
 * citation `ref` minimum (:271-275):
 *   exploitable    -> stateSupport.kind = executable_proof (ref non-empty)
 *   reachable      -> stateSupport.kind = graph_path AND path is a FindingPath
 *   present        -> stateSupport.kind = scanner_output | presence_without_location
 *   unreachable    -> stateSupport.kind = graph_analysis AND path is null
 *   not_applicable -> stateSupport.kind = exclusion_rule (ref non-empty)
 *   unknown        -> stateSupport.kind = unanalysed (ref non-empty)
 * Other states do not constrain `path` in the schema.
 */
function schemaAccepts(
	state: FindingState,
	kind: CitationKind,
	pathIsValidPath: boolean,
	ref: string,
): boolean {
	if (ref.length === 0) return false;
	switch (state) {
		case "exploitable":
			return kind === "executable_proof";
		case "reachable":
			return kind === "graph_path" && pathIsValidPath;
		case "present":
			return kind === "scanner_output" || kind === "presence_without_location";
		case "unreachable":
			return kind === "graph_analysis" && !pathIsValidPath;
		case "not_applicable":
			return kind === "exclusion_rule";
		case "unknown":
			return kind === "unanalysed";
		default:
			return false;
	}
}

describe("P3 state evidence: schema validation rejects any state claim lacking its required evidence", () => {
	let baseDocument: ContractDocument;
	let validPath: FindingPath;

	beforeAll(async () => {
		// A real, valid document built through the normaliser (one finding,
		// state `present`); mutations below keep every other field consistent
		// (verdict, state counts, judgement rule) so only the evidence rule
		// under test can accept or reject.
		baseDocument = await documentForState("present");
		validPath = {
			hops: [
				{
					qualifiedName: "handle_request",
					file: "src/api.ts",
					line: 10,
					inference: "static",
					bindingId: null,
				},
				{
					qualifiedName: "build_query",
					file: "src/db.ts",
					line: 12,
					inference: "static",
					bindingId: null,
				},
			],
			sinkConfirmed: true,
			inferredEdges: 0,
		};
		expect(contractIssues(baseDocument)).toEqual([]);
	});

	function mutated(
		state: FindingState,
		kind: CitationKind,
		pathMode: "null" | "valid",
		ref: string,
	): ContractDocument {
		const doc = structuredClone(baseDocument);
		// The finding type is a discriminated union on `state`; a mutation that
		// rewrites state+evidence together goes through a loose view of the clone.
		const finding = doc.findings[0] as unknown as {
			state: FindingState;
			stateSupport: Citation;
			path: FindingPath | null;
			judgement: { verdict: FindingState; rule: JudgementRule };
		};
		finding.state = state;
		finding.stateSupport = { kind, ref };
		finding.path = pathMode === "valid" ? structuredClone(validPath) : null;
		finding.judgement.verdict = state;
		if (state === "exploitable") finding.judgement.rule = "executable_proof";
		for (const s of FINDING_STATES) doc.states[s] = 0;
		doc.states[state] = 1;
		return doc;
	}

	it("accepts exactly the evidence combinations the schema allows, for every state", () => {
		const allowed: Array<[FindingState, CitationKind, "null" | "valid"]> = [
			["exploitable", "executable_proof", "null"],
			["exploitable", "executable_proof", "valid"],
			["reachable", "graph_path", "valid"],
			["present", "scanner_output", "null"],
			["present", "presence_without_location", "valid"],
			["unreachable", "graph_analysis", "null"],
			["not_applicable", "exclusion_rule", "null"],
			["unknown", "unanalysed", "null"],
		];
		for (const [state, kind, pathMode] of allowed) {
			expect(
				contractIssues(mutated(state, kind, pathMode, "ref-1")),
				`${state}/${kind}/${pathMode}`,
			).toEqual([]);
		}
	});

	it("rejects each missing-evidence shape: wrong proof kind, pathless reachable, pathed unreachable, empty ref", () => {
		const lacking: Array<
			[FindingState, CitationKind, "null" | "valid", string]
		> = [
			["exploitable", "graph_path", "valid", "ref-1"],
			["exploitable", "scanner_output", "null", "ref-1"],
			["reachable", "graph_path", "null", "ref-1"],
			["reachable", "executable_proof", "valid", "ref-1"],
			["present", "graph_path", "valid", "ref-1"],
			["unreachable", "graph_analysis", "valid", "ref-1"],
			["unreachable", "scanner_output", "null", "ref-1"],
			["not_applicable", "scanner_output", "null", "ref-1"],
			["unknown", "exclusion_rule", "null", "ref-1"],
			["exploitable", "executable_proof", "null", ""],
			["not_applicable", "exclusion_rule", "null", ""],
			["unknown", "unanalysed", "null", ""],
		];
		for (const [state, kind, pathMode, ref] of lacking) {
			expect(
				contractIssues(mutated(state, kind, pathMode, ref)).length,
				`${state}/${kind}/${pathMode}/ref=${JSON.stringify(ref)}`,
			).toBeGreaterThan(0);
		}
	});

	it("for arbitrary generated (state, citation kind, path, ref), acceptance matches the schema rules exactly", async () => {
		await fc.assert(
			fc.property(
				fc.record({
					state: fc.constantFrom(...ALL_STATES),
					kind: fc.constantFrom(...CITATION_KINDS),
					pathMode: fc.constantFrom("null", "valid") as fc.Arbitrary<
						"null" | "valid"
					>,
					ref: fc.oneof(
						fc.string({ minLength: 1, maxLength: 24 }),
						fc.constant(""),
					),
				}),
				({ state, kind, pathMode, ref }) => {
					const accepted =
						contractIssues(mutated(state, kind, pathMode, ref)).length === 0;
					expect(
						accepted,
						`${state}/${kind}/${pathMode}/ref=${JSON.stringify(ref)}`,
					).toBe(schemaAccepts(state, kind, pathMode === "valid", ref));
				},
			),
			{ numRuns: 200 },
		);
	});
});

// ─── 4. Coverage completeness ───────────────────────────────────────────────

interface ScannerSpec {
	tool: string;
	status: ScannerReport["status"];
	failureKind: FailureKind;
	useFailureKind: boolean;
	durationMs: number;
}

const scannerSpecArb = fc.record({
	tool: fc.constantFrom(
		"opengrep",
		"trivy",
		"bandit",
		"semgrep",
		"betterleaks",
		"checkov",
		"arniko-secrets",
		"grype",
	),
	status: fc.constantFrom("completed", "skipped", "failed") as fc.Arbitrary<
		ScannerReport["status"]
	>,
	failureKind: fc.constantFrom(
		"timeout",
		"exit_nonzero",
		"parse_error",
		"crash",
		"service_unavailable",
		"internal",
	) as fc.Arbitrary<FailureKind>,
	useFailureKind: fc.boolean(),
	durationMs: fc.nat({ max: 5000 }),
});

const scannerSetArb = fc.uniqueArray(scannerSpecArb, {
	minLength: 0,
	maxLength: 6,
	selector: (s) => s.tool,
});

function reportsFor(specs: ScannerSpec[]): ScannerReport[] {
	return specs.map((s) => {
		if (s.status === "completed")
			return {
				tool: s.tool,
				status: s.status,
				durationMs: s.durationMs,
				findings: 0,
			};
		if (s.status === "skipped") {
			return {
				tool: s.tool,
				status: s.status,
				durationMs: 0,
				findings: 0,
				reason: `${s.tool}: not found on PATH`,
			};
		}
		return {
			tool: s.tool,
			status: s.status,
			durationMs: s.durationMs,
			findings: 0,
			reason: `${s.tool} exited with status 2`,
			...(s.useFailureKind ? { failureKind: s.failureKind } : {}),
		};
	});
}

const countStatus = (
	specs: ScannerSpec[],
	status: ScannerReport["status"],
): number => specs.filter((s) => s.status === status).length;

describe("P4 coverage: every requested scanner is listed exactly once (ran, or failed/skipped with a reason)", () => {
	it("through the public assembly (buildContractDocument), the scanners list and coverage counts account for the whole requested set", async () => {
		await fc.assert(
			fc.property(scannerSetArb, (specs) => {
				const document = buildContractDocument({
					scanId: "property-scan",
					status: "completed",
					target: "/repo",
					findings: [],
					scanners: reportsFor(specs),
					engineVersion: "0.0.0",
					startedAt: new Date("2026-01-01T00:00:00.000Z"),
					completedAt: new Date("2026-01-01T00:00:01.000Z"),
					durationMs: 1000,
				});

				const ids = document.scanners.map((s) => s.id);
				expect([...ids].sort()).toEqual(specs.map((s) => s.tool).sort());
				expect(new Set(ids).size).toBe(ids.length);

				expect(document.coverage.requested).toBe(specs.length);
				expect(document.coverage.completed).toBe(
					countStatus(specs, "completed"),
				);
				expect(document.coverage.skipped).toBe(countStatus(specs, "skipped"));
				expect(document.coverage.failed).toBe(countStatus(specs, "failed"));
				expect(
					document.coverage.completed +
						document.coverage.skipped +
						document.coverage.failed,
				).toBe(document.coverage.requested);
				expect([...document.coverage.skippedScanners].sort()).toEqual(
					specs
						.filter((s) => s.status === "skipped")
						.map((s) => s.tool)
						.sort(),
				);
				expect([...document.coverage.failedScanners].sort()).toEqual(
					specs
						.filter((s) => s.status === "failed")
						.map((s) => s.tool)
						.sort(),
				);

				for (const entry of document.scanners) {
					if (entry.status === "completed") {
						expect(entry.skipReason).toBeNull();
						expect(entry.failureKind).toBeNull();
					} else {
						expect(entry.reason?.length).toBeGreaterThan(0);
						if (entry.status === "skipped")
							expect(entry.skipReason).not.toBeNull();
						if (entry.status === "failed")
							expect(entry.failureKind).not.toBeNull();
					}
				}
				expect(contractIssues(document)).toEqual([]);
			}),
			{ numRuns: 200 },
		);
	});

	it("through the coverage builder (scanCensus), requested = completed + skipped + failed and every non-completed scanner is named once with a detail", async () => {
		await fc.assert(
			fc.property(scannerSetArb, (specs) => {
				const census = scanCensus({
					scanId: "property-scan",
					status: "completed",
					targetType: "repository",
					targetId: "/repo",
					scanners: reportsFor(specs),
					findings: [],
					analysis: undefined,
				});

				expect(census.scanners.requested).toBe(specs.length);
				expect(census.scanners.completed).toBe(countStatus(specs, "completed"));
				expect(census.scanners.skipped).toBe(countStatus(specs, "skipped"));
				expect(census.scanners.failed).toBe(countStatus(specs, "failed"));
				expect(
					census.scanners.completed +
						census.scanners.skipped +
						census.scanners.failed,
				).toBe(census.scanners.requested);

				const incomplete = specs.filter((s) => s.status !== "completed");
				const incompleteIds = census.scanners.incomplete.map((s) => s.id);
				expect([...incompleteIds].sort()).toEqual(
					incomplete.map((s) => s.tool).sort(),
				);
				expect(new Set(incompleteIds).size).toBe(incompleteIds.length);
				for (const entry of census.scanners.incomplete) {
					expect(entry.detail.length).toBeGreaterThan(0);
					expect(entry.detail).toContain(entry.status);
				}

				const accounted = [
					...specs.filter((s) => s.status === "completed").map((s) => s.tool),
					...incompleteIds,
				].sort();
				expect(accounted).toEqual(specs.map((s) => s.tool).sort());
			}),
			{ numRuns: 200 },
		);
	});

	it("COUNTEREXAMPLE (input contract): duplicate scanner reports are passed through as given, not deduped", () => {
		// "Exactly once" is a property of a requested *set*; the builders take a
		// report list (one report per scanner, as the orchestrator emits) and do
		// not dedupe it. Two reports for one tool therefore list it twice.
		const document = buildContractDocument({
			scanId: "dup-scan",
			status: "completed",
			target: "/repo",
			findings: [],
			scanners: [
				{ tool: "trivy", status: "completed", durationMs: 1, findings: 0 },
				{
					tool: "trivy",
					status: "failed",
					durationMs: 1,
					findings: 0,
					reason: "trivy exited with status 2",
				},
			],
			engineVersion: "0.0.0",
		});
		expect(document.scanners.map((s) => `${s.id}:${s.status}`)).toEqual([
			"trivy:completed",
			"trivy:failed",
		]);
		expect(document.coverage.requested).toBe(2);

		const census = scanCensus({
			scanId: "dup-scan",
			status: "completed",
			targetType: "repository",
			targetId: "/repo",
			scanners: [
				{ tool: "trivy", status: "completed", durationMs: 1, findings: 0 },
				{
					tool: "trivy",
					status: "failed",
					durationMs: 1,
					findings: 0,
					reason: "trivy exited with status 2",
				},
			],
			findings: [],
			analysis: undefined,
		});
		expect(census.scanners).toMatchObject({
			requested: 2,
			completed: 1,
			failed: 1,
		});
	});
});
