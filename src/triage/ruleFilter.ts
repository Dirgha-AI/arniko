import type { ContractFinding } from "../contract/types.js";

/** A finding plus explicitly recorded local ruleset context. */
export interface FindingRuleEntry<F extends ContractFinding = ContractFinding> {
	finding: F;
	/** Supplemental names supplied by the caller; never inferred by the filter. */
	rulesets?: readonly string[] | null;
}

export interface FindingRuleFilter {
	/** Exact rule ids. Omission leaves this facet inactive. */
	rules?: readonly string[];
	/** Exact ruleset names. Omission leaves this facet inactive. */
	rulesets?: readonly string[];
}

export type FindingRuleExclusionReason =
	"rule_missing" | "rule_mismatch" | "ruleset_missing" | "ruleset_mismatch";

export interface FindingRuleExclusion<
	F extends ContractFinding = ContractFinding,
> {
	entry: FindingRuleEntry<F>;
	reasons: FindingRuleExclusionReason[];
	explanation: string;
}

export interface FindingRuleFilterResult<
	F extends ContractFinding = ContractFinding,
> {
	qualified: FindingRuleEntry<F>[];
	excluded: FindingRuleExclusion<F>[];
}

const EXPLANATIONS: Record<FindingRuleExclusionReason, string> = {
	rule_missing:
		"The native rule id is null, empty or whitespace-only; it cannot match a selected rule id.",
	rule_mismatch:
		"The native rule id does not exactly equal any selected rule id.",
	ruleset_missing:
		"No native ruleset provenance or explicit supplemental ruleset name is recorded.",
	ruleset_mismatch:
		"No recorded ruleset name exactly equals any selected ruleset name.",
};

function selectedOptions(
	selected: readonly string[] | undefined,
	facet: "rules" | "rulesets",
): ReadonlySet<string> | undefined {
	if (selected === undefined) return undefined;
	if (!Array.isArray(selected) || selected.length === 0) {
		throw new TypeError(`${facet} must be a non-empty array when selected`);
	}
	const valid = new Set<string>();
	// Iteration, unlike Array.prototype.some, visits sparse-array holes as undefined.
	for (const id of selected) {
		if (typeof id !== "string" || id.trim() === "" || id.trim() !== id) {
			throw new TypeError(
				`${facet} entries must be non-empty rule or ruleset ids without surrounding whitespace`,
			);
		}
		valid.add(id);
	}
	return valid;
}

function recordName(names: Set<string>, id: unknown): void {
	// Trim for presence only. Never turn a padded id into another exact name.
	if (typeof id === "string" && id.trim().length > 0) names.add(id);
}

function rulesetMatch(
	entry: FindingRuleEntry<ContractFinding>,
	selected: ReadonlySet<string>,
): { present: boolean; matches: boolean } {
	const names = new Set<string>();
	const { ruleSource, ruleSources } = entry.finding;
	recordName(names, ruleSource?.id);
	if (Array.isArray(ruleSources)) {
		for (const provenance of ruleSources) {
			recordName(names, provenance?.id);
		}
	}
	if (Array.isArray(entry.rulesets)) {
		for (const name of entry.rulesets) recordName(names, name);
	}
	for (const name of names) {
		if (selected.has(name)) return { present: true, matches: true };
	}
	return { present: names.size > 0, matches: false };
}

/** Pure, exact selection over existing findings; it never scans or infers provenance. */
export function filterFindingRules<F extends ContractFinding>(
	entries: readonly FindingRuleEntry<F>[],
	filter: FindingRuleFilter,
): FindingRuleFilterResult<F> {
	const rules = selectedOptions(filter.rules, "rules");
	const rulesets = selectedOptions(filter.rulesets, "rulesets");
	const qualified: FindingRuleEntry<F>[] = [];
	const excluded: FindingRuleExclusion<F>[] = [];
	for (const entry of entries) {
		const reasons: FindingRuleExclusionReason[] = [];
		if (rules !== undefined) {
			const id = entry.finding.rule;
			if (typeof id !== "string" || id.trim().length === 0)
				reasons.push("rule_missing");
			else if (!rules.has(id)) reasons.push("rule_mismatch");
		}
		if (rulesets !== undefined) {
			const ruleset = rulesetMatch(entry, rulesets);
			if (!ruleset.matches)
				reasons.push(ruleset.present ? "ruleset_mismatch" : "ruleset_missing");
		}
		if (reasons.length === 0) qualified.push(entry);
		else {
			excluded.push({
				entry,
				reasons,
				explanation: reasons.map((reason) => EXPLANATIONS[reason]).join(" "),
			});
		}
	}
	return { qualified, excluded };
}
