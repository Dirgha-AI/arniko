import { describe, expect, it, vi } from "vitest";
import type {
	ContractFinding,
	RuleProvenance,
} from "../../src/contract/types.js";
import {
	type FindingRuleEntry,
	type FindingRuleExclusionReason,
	type FindingRuleFilter,
	filterFindingRules,
} from "../../src/triage/ruleFilter.js";

type TestFinding = ContractFinding & { policy?: { matched: string[] } };

interface EntryOptions {
	canonicalSource?: string;
	sources?: readonly string[];
	supplementalRulesets?: readonly string[];
	policyRuleset?: string;
}

function source(id: string): RuleProvenance {
	return {
		id,
		origin: "first-party",
		licence: "Apache-2.0",
		redistributable: true,
		commercialUse: true,
		ref: `rules/${id}.yml`,
	};
}

/** A complete native finding, not a rule-shaped mock with invented fields. */
function entry(
	id: string,
	rule: string | null,
	options: EntryOptions = {},
): FindingRuleEntry<TestFinding> {
	const finding: TestFinding = {
		id,
		scanner: "test",
		rule,
		severity: "high",
		title: id,
		message: `${id} evidence`,
		location: null,
		path: null,
		excerpt: null,
		remediation: null,
		cwe: null,
		owasp: null,
		category: null,
		ruleSource:
			options.canonicalSource === undefined
				? null
				: source(options.canonicalSource),
		...(options.sources === undefined
			? {}
			: { ruleSources: options.sources.map(source) }),
		...(options.policyRuleset === undefined
			? {}
			: { policy: { matched: [options.policyRuleset] } }),
		judgement: {
			verdict: "present",
			confidence: "high",
			rule: "scanner_reported",
			evidence: [],
			model: { agreement: "none", verdict: null, dissent: [] },
			disagreement: null,
			judges: [],
		},
		state: "present",
		stateSupport: { kind: "scanner_output" as const, ref: `event-${id}` },
		suppression: null,
	};
	Object.freeze(finding);
	return {
		finding,
		...(options.supplementalRulesets === undefined
			? {}
			: { rulesets: options.supplementalRulesets }),
	};
}

function ids<F extends ContractFinding>(
	entries: readonly FindingRuleEntry<F>[],
): string[] {
	return entries.map(({ finding }) => finding.id);
}

function reasons(
	input: FindingRuleEntry,
	filter: FindingRuleFilter,
): FindingRuleExclusionReason[] | undefined {
	return filterFindingRules([input], filter).excluded[0]?.reasons;
}

describe("filterFindingRules", () => {
	it("leaves a facet inactive only when its selection is omitted", () => {
		const entries = [
			entry("one", "rule.one"),
			entry("two", null),
			entry("three", "rule.three"),
		];
		const result = filterFindingRules(entries, {});
		expect(result.qualified).toEqual(entries);
		expect(result.qualified).not.toBe(entries);
		expect(result.excluded).toEqual([]);
		expect(result.qualified[0]?.finding).toBe(entries[0]?.finding);
	});

	it("ORs selected rules, compares exact ids and explains null, unknown and prefixed ids", () => {
		const entries = [
			entry("alpha", "rule.alpha"),
			entry("beta", "rule.beta"),
			entry("alpha-longer", "rule.alpha.extended"),
			entry("missing", null),
			entry("unknown", "rule.unknown"),
		];
		const result = filterFindingRules(entries, {
			rules: ["rule.alpha", "rule.beta"],
		});
		expect(ids(result.qualified)).toEqual(["alpha", "beta"]);
		expect(result.excluded).toMatchObject([
			{ entry: entries[2], reasons: ["rule_mismatch"] },
			{ entry: entries[3], reasons: ["rule_missing"] },
			{ entry: entries[4], reasons: ["rule_mismatch"] },
		]);
		expect(result.excluded[1]?.explanation).toContain(
			"rule id is null, empty or whitespace-only",
		);
		expect(result.excluded[1]?.explanation).toContain(
			"cannot match a selected rule id",
		);
		expect(
			ids(
				filterFindingRules(entries, { rules: ["rule.alpha.extended"] })
					.qualified,
			),
		).toEqual(["alpha-longer"]);
		expect(
			filterFindingRules([entries[0]!], { rules: ["rule.alpha.extended"] })
				.excluded[0]?.reasons,
		).toEqual(["rule_mismatch"]);
	});

	it("ORs selected rulesets across canonical, all-claimant and explicit supplemental names", () => {
		const entries = [
			entry("all-claimants", "rule.shared", {
				canonicalSource: "pack-a",
				sources: ["pack-a", "pack-b"],
			}),
			entry("canonical-only", "rule.canonical", {
				canonicalSource: "pack-a",
				sources: [],
			}),
			entry("supplemental", "rule.local", {
				supplementalRulesets: ["pack-local"],
			}),
			entry("wrong", "rule.wrong", { canonicalSource: "pack-other" }),
			entry("missing", "rule.missing"),
		];
		const result = filterFindingRules(entries, {
			rulesets: ["pack-b", "pack-local"],
		});
		expect(ids(result.qualified)).toEqual(["all-claimants", "supplemental"]);
		expect(result.excluded).toMatchObject([
			{ entry: entries[1], reasons: ["ruleset_mismatch"] },
			{ entry: entries[3], reasons: ["ruleset_mismatch"] },
			{ entry: entries[4], reasons: ["ruleset_missing"] },
		]);
		expect(
			ids(filterFindingRules(entries, { rulesets: ["pack-a"] }).qualified),
		).toEqual(["all-claimants", "canonical-only"]);
	});

	it("ANDs rule and ruleset facets while retaining OR within each facet", () => {
		const entries = [
			entry("r1-p1", "rule.one", { canonicalSource: "pack-one" }),
			entry("r2-p1", "rule.two", { canonicalSource: "pack-one" }),
			entry("r1-p2", "rule.one", { canonicalSource: "pack-two" }),
			entry("null-p1", null, { canonicalSource: "pack-one" }),
			entry("r2-missing", "rule.two"),
			entry("r3-p1", "rule.three", { canonicalSource: "pack-one" }),
			entry("r3-missing", "rule.three"),
		];
		const result = filterFindingRules(entries, {
			rules: ["rule.one", "rule.two"],
			rulesets: ["pack-one", "pack-unseen"],
		});
		expect(ids(result.qualified)).toEqual(["r1-p1", "r2-p1"]);
		expect(result.excluded.map(({ reasons }) => reasons)).toEqual([
			["ruleset_mismatch"],
			["rule_missing"],
			["ruleset_missing"],
			["rule_mismatch"],
			["rule_mismatch", "ruleset_missing"],
		]);
		expect(result.excluded[1]?.explanation).toContain(
			"rule id is null, empty or whitespace-only",
		);
		expect(result.excluded[2]?.explanation).toContain(
			"No native ruleset provenance",
		);
	});

	it("uses either facet independently without requiring the other value", () => {
		const noRuleset = entry("rule-only", "rule.only");
		expect(
			ids(filterFindingRules([noRuleset], { rules: ["rule.only"] }).qualified),
		).toEqual(["rule-only"]);
		const noRule = entry("ruleset-only", null, {
			canonicalSource: "pack-only",
		});
		expect(
			ids(filterFindingRules([noRule], { rulesets: ["pack-only"] }).qualified),
		).toEqual(["ruleset-only"]);
		expect(
			ids(filterFindingRules([noRule], { rulesets: ["pack-other"] }).qualified),
		).toEqual([]);
	});

	it("never invents rulesets from rule-id text or policy presence and never prefix-matches names", () => {
		const inferredPolicy = entry("policy-only", "pack-guard.sql", {
			policyRuleset: "pack-guard",
		});
		expect(
			filterFindingRules([inferredPolicy], { rulesets: ["pack-guard"] })
				.excluded,
		).toMatchObject([{ entry: inferredPolicy, reasons: ["ruleset_missing"] }]);
		const inferredPrefix = entry("rule-prefix-only", "pack-prefix.sql");
		expect(
			filterFindingRules([inferredPrefix], { rulesets: ["pack-prefix"] })
				.excluded[0]?.reasons,
		).toEqual(["ruleset_missing"]);
		const native = entry("native-prefix", "unrelated.rule", {
			canonicalSource: "pack-production",
		});
		expect(
			filterFindingRules([native], { rulesets: ["pack"] }).excluded[0]?.reasons,
		).toEqual(["ruleset_mismatch"]);
		expect(
			filterFindingRules([native], { rulesets: ["pack-production-extra"] })
				.excluded[0]?.reasons,
		).toEqual(["ruleset_mismatch"]);
	});

	it("rejects sparse and invalid selections for both facets before reading a finding", () => {
		const inaccessible = {
			get finding(): never {
				throw new Error("finding read before selection validation");
			},
		} as FindingRuleEntry;
		for (const facet of ["rules", "rulesets"] as const) {
			for (const selected of [new Array(1), [, "rule.id"], [42]]) {
				const filter = { [facet]: selected } as FindingRuleFilter;
				expect(() => filterFindingRules([inaccessible], filter)).toThrow(
					TypeError,
				);
			}
		}
	});

	it("explains empty and whitespace-only rule ids, even with native provenance", () => {
		for (const id of ["", " \t"]) {
			const candidate = entry("empty", id, { canonicalSource: "pack-one" });
			expect(reasons(candidate, { rules: ["rule.one"] })).toEqual([
				"rule_missing",
			]);
			expect(
				reasons(candidate, { rules: ["rule.one"], rulesets: ["pack-one"] }),
			).toEqual(["rule_missing"]);
		}
	});

	it("ignores invalid native provenance and supplemental names rather than guessing matches", () => {
		const original = entry("untrusted", "target-rule.finding").finding;
		const malformed = (
			finding: Record<string, unknown>,
			rulesets?: unknown,
		): FindingRuleEntry<TestFinding> => ({
			finding: { ...original, ...finding } as TestFinding,
			rulesets: rulesets as readonly string[] | null,
		});
		const invalid: FindingRuleEntry<TestFinding>[] = [
			malformed({ ruleSource: source("") }),
			malformed({ ruleSource: { ...source("other"), id: 17 } }),
			malformed({ ruleSources: [null, {}, { id: 17 }, { id: [] }] }),
			malformed({}, null),
			malformed({}, "target-rule"),
			malformed({}, ["", " \t", 17, {}, ["target-rule"]]),
		];
		for (const candidate of invalid) {
			expect(reasons(candidate, { rulesets: ["target-rule"] })).toEqual([
				"ruleset_missing",
			]);
		}
		for (const finding of [
			{ ruleSource: source(" \t") },
			{ ruleSources: [source(" ")] },
		]) {
			expect(
				reasons(malformed(finding), { rulesets: ["target-rule"] }),
			).toEqual(["ruleset_missing"]);
		}
		expect(
			reasons(malformed({}, [" "]), { rulesets: ["target-rule"] }),
		).toEqual(["ruleset_missing"]);
		expect(
			reasons(entry("padded", "rule.one", { canonicalSource: " pack " }), {
				rulesets: ["pack"],
			}),
		).toEqual(["ruleset_mismatch"]);
	});

	it("matches both facets exactly and with case sensitivity", () => {
		const candidate = entry("case", "rule.one", {
			canonicalSource: "pack-one",
			supplementalRulesets: ["Pack-Local"],
		});
		expect(
			ids(filterFindingRules([candidate], { rules: ["rule.one"] }).qualified),
		).toEqual(["case"]);
		expect(
			ids(
				filterFindingRules([candidate], { rulesets: ["pack-one"] }).qualified,
			),
		).toEqual(["case"]);
		for (const selected of ["Rule.One", "RULE.ONE"]) {
			expect(reasons(candidate, { rules: [selected] })).toEqual([
				"rule_mismatch",
			]);
		}
		for (const selected of ["Pack-One", "PACK-ONE"]) {
			expect(reasons(candidate, { rulesets: [selected] })).toEqual([
				"ruleset_mismatch",
			]);
		}
		expect(reasons(candidate, { rulesets: ["pack-local"] })).toEqual([
			"ruleset_mismatch",
		]);
	});

	it("rejects empty and unsupported selected options instead of choosing all or none", () => {
		expect(() => filterFindingRules([], { rules: [] })).toThrow(
			"rules must be a non-empty array when selected",
		);
		expect(() => filterFindingRules([], { rulesets: [] })).toThrow(
			"rulesets must be a non-empty array when selected",
		);
		const invalid: FindingRuleFilter[] = [
			{ rules: null },
			{ rulesets: null },
			{ rules: "rule.one" },
			{ rulesets: "pack-one" },
			{ rules: [42] },
			{ rulesets: [false] },
			{ rules: [""] },
			{ rulesets: [""] },
			{ rules: ["  "] },
			{ rulesets: [" pack-one"] },
			{ rules: ["rule.one "] },
		] as unknown as FindingRuleFilter[];
		for (const filter of invalid) {
			expect(() => filterFindingRules([], filter)).toThrow(TypeError);
		}
	});

	it("keeps valid but unmatched selections as explained exclusions, not a silent empty answer", () => {
		const entries = [
			entry("retained", "rule.actual", { canonicalSource: "pack-actual" }),
		];
		const result = filterFindingRules(entries, {
			rules: ["rule.unseen"],
			rulesets: ["pack-unseen"],
		});
		expect(result.qualified).toEqual([]);
		expect(result.excluded).toMatchObject([
			{ entry: entries[0], reasons: ["rule_mismatch", "ruleset_mismatch"] },
		]);
	});

	it("preserves entry, finding and evidence identities without mutation or a scan", () => {
		const retained = entry("retained", "rule.keep", {
			canonicalSource: "pack-keep",
		});
		const excluded = entry("excluded", "rule.drop", {
			canonicalSource: "pack-drop",
		});
		const scan = vi.fn(() => {
			throw new Error("a local rule filter must not scan");
		});
		const entries = [
			{ ...retained, scan },
			{ ...excluded, scan },
		];
		const snapshot = JSON.stringify(entries);
		const result = filterFindingRules(entries, {
			rules: ["rule.keep"],
			rulesets: ["pack-keep"],
		});
		expect(result.qualified[0]).toBe(entries[0]);
		expect(result.qualified[0]?.finding).toBe(retained.finding);
		expect(result.qualified[0]?.finding.stateSupport).toBe(
			retained.finding.stateSupport,
		);
		expect(result.qualified[0]?.finding.stateSupport.ref).toBe(
			"event-retained",
		);
		expect(result.qualified[0]?.finding.judgement.evidence).toBe(
			retained.finding.judgement.evidence,
		);
		expect(result.excluded[0]?.entry).toBe(entries[1]);
		expect(JSON.stringify(entries)).toBe(snapshot);
		expect(scan).not.toHaveBeenCalled();
	});
});
