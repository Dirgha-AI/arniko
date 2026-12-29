import { describe, expect, it } from "vitest";
import { filterFindingRules as filterFromPackageRoot } from "../../src/index.js";
import type {
	FindingRuleEntry,
	FindingRuleExclusion,
	FindingRuleExclusionReason,
	FindingRuleFilter,
	FindingRuleFilterResult,
} from "../../src/index.js";
import { filterFindingRules as filterFromTriageRoot } from "../../src/triage/index.js";

describe("the public rule-filter API", () => {
	it("exports the runtime separately from all five public types", () => {
		expect(filterFromPackageRoot).toBe(filterFromTriageRoot);
		const selection: FindingRuleFilter = { rules: ["missing.rule"] };
		const result: FindingRuleFilterResult = filterFromPackageRoot(
			[],
			selection,
		);
		const entries: FindingRuleEntry[] = result.qualified;
		const excluded: FindingRuleExclusion[] = result.excluded;
		const reasons: FindingRuleExclusionReason[] = result.excluded.flatMap(
			(row) => row.reasons,
		);
		expect({ entries, excluded, reasons }).toEqual({
			entries: [],
			excluded: [],
			reasons: [],
		});
	});
});
