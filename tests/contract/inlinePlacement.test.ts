import { describe, expect, it } from "vitest";
import { inlinePlacementSuppressions } from "../../src/contract/inlinePlacement.js";
import { rawDocument } from "../output/fixtures.js";

const INLINE_FILE = "/srv/app/src/inline.ts";
const RULE = "javascript.lang.security.audit.hardcoded-password";
const RECORDED_AT = "2026-11-24T10:00:00.000Z";
const BASE_LINES = [
	"export function login() {",
	"  const user = process.env.USER;",
	"  return authenticate(user);",
	"}",
	"",
	"const password = 'test-only-password';",
];

function source(...edits: Array<[line: number, text: string]>): string {
	const lines = [...BASE_LINES];
	for (const [line, text] of edits) lines[line - 1] = text;
	return lines.join("\n");
}

async function evaluate(text: string, enabled = true) {
	const document = await rawDocument();
	const reads: string[] = [];
	const outcome = inlinePlacementSuppressions(document, {
		target: "/srv/app",
		read: (path) => {
			reads.push(path);
			if (path === INLINE_FILE) return text;
			return null;
		},
		recordedAt: RECORDED_AT,
		enabled,
	});
	return {
		document,
		outcome,
		reads,
		finding: document.findings.find(
			(entry) => entry.location?.file === "src/inline.ts",
		),
	};
}

function matchSource(text: string) {
	return evaluate(text).then(({ outcome, finding }) => {
		expect(outcome.matched.map((match) => match.finding.id)).toEqual([
			finding?.id,
		]);
		expect(outcome.refused).toEqual([]);
		return outcome;
	});
}

function refuseSource(text: string, reason: RegExp) {
	return evaluate(text).then(({ outcome, finding }) => {
		expect(outcome.matched).toEqual([]);
		expect(outcome.refused).toHaveLength(1);
		expect(outcome.refused[0]?.findingId).toBe(finding?.id);
		expect(outcome.refused[0]?.reason).toMatch(reason);
	});
}

describe("inline placement", () => {
	it("matches a bare same-line annotation and records inline exclusion evidence", async () => {
		const { outcome, finding } = await evaluate(
			source([
				6,
				"const password = 'x'; // nosemgrep -- reviewed test fixture",
			]),
		);
		expect(outcome.matched[0]?.finding).toBe(finding);
		expect(finding?.state).toBe("present");
		expect(outcome.matched[0]?.finding.suppression).toBeNull();
		expect(outcome.matched[0]?.suppression).toEqual({
			kind: "inline",
			source: "src/inline.ts:6",
			reason: "reviewed test fixture",
			acceptedBy: null,
			recordedAt: RECORDED_AT,
			expires: null,
		});
		expect(outcome.refused).toEqual([]);
		const originalFinding = structuredClone(finding);
		expect(outcome.matched[0]?.finding).toEqual(originalFinding);
		expect(finding?.state).toBe("present");
		expect(finding?.suppression).toBeNull();
	});

	it("leaves retained findings identical with unchanged identity, state and evidence", async () => {
		const document = await rawDocument();
		const before = structuredClone(document.findings);
		const outcome = inlinePlacementSuppressions(document, {
			target: "/srv/app",
			read: (path) =>
				path === INLINE_FILE
					? source([
							6,
							"const password = 'x'; // nosemgrep -- reviewed test fixture",
						])
					: null,
			recordedAt: RECORDED_AT,
			enabled: true,
		});
		const matchedId = outcome.matched[0]?.finding.id;
		expect(matchedId).toBeDefined();
		expect(outcome.refused).toEqual([]);
		expect(document.findings).toEqual(before);
		const matched = document.findings.find((entry) => entry.id === matchedId);
		expect(matched?.state).toBe("present");
		expect(matched?.suppression).toBeNull();
		const retained = document.findings.filter(
			(entry) => entry.id !== matchedId,
		);
		expect(retained).toHaveLength(before.length - 1);
		for (const entry of retained) {
			const original = before.find((candidate) => candidate.id === entry.id);
			expect(entry.state).toBe(original?.state);
			expect(entry.suppression).toBeNull();
			expect(entry).toEqual(original);
		}
	});

	it("matches a comment-only annotation on the immediately previous line", async () => {
		await matchSource(source([5, "// nosemgrep -- reviewed test fixture"]));
	});

	it.each([
		[
			"same line",
			[6, `const password = 'x'; // nosemgrep: ${RULE} -- reviewed`] as [
				number,
				string,
			],
		],
		[
			"previous line",
			[5, `# nosemgrep: namespace.other, ${RULE} -- reviewed`] as [
				number,
				string,
			],
		],
	])(
		"matches exact and comma-delimited rule IDs on the %s",
		async (_label, edit) => {
			await matchSource(source(edit));
		},
	);

	it.each(["//", "#", "--", ";"])(
		"accepts %s line comments",
		async (marker) => {
			await matchSource(source([5, `${marker} nosemgrep -- reviewed`]));
		},
	);

	it.each([
		"/* nosemgrep -- reviewed */",
		"{/* nosemgrep -- reviewed */}",
		"<!-- nosemgrep -- reviewed -->",
	])("accepts the comment-only block form %s", async (comment) => {
		await matchSource(source([5, comment]));
	});

	it("accepts a block annotation beside code", async () => {
		await matchSource(
			source([6, `/* nosemgrep: ${RULE} -- reviewed */ const password = 'x';`]),
		);
	});

	it("places a multiline block annotation on its own line", async () => {
		await matchSource(source([4, "/*"], [5, " * nosemgrep -- reviewed */"]));
	});

	it("does not move a block annotation to a later closing-delimiter line", async () => {
		const { outcome } = await evaluate(
			source([3, "/*"], [4, " * nosemgrep -- reviewed"], [5, " */"]),
		);
		expect(outcome).toEqual({ matched: [], refused: [] });
		await refuseSource(
			source([5, "// nosemgrep -- reviewed */"]),
			/malformed.*block-comment closing delimiter/,
		);
	});

	it("does not apply a trailing annotation to the following line", async () => {
		const { outcome } = await evaluate(
			source([5, "otherCall(); // nosemgrep -- reviewed"]),
		);
		expect(outcome).toEqual({ matched: [], refused: [] });
	});

	it("does not skip a blank line between an annotation and a finding", async () => {
		const { outcome } = await evaluate(source([4, "// nosemgrep -- reviewed"]));
		expect(outcome).toEqual({ matched: [], refused: [] });
	});

	it.each([
		"javascript.lang.security.audit.hardcoded-password.extra",
		RULE.toUpperCase(),
		"hardcoded-password",
	])("refuses the wrong or inexact rule ID %s", async (rule) => {
		await refuseSource(
			source([5, `// nosemgrep: ${rule} -- reviewed`]),
			/names .+, not .+; no exclusion/i,
		);
	});

	it.each([
		["missing list", "nosemgrep: -- reviewed"],
		["empty item", `nosemgrep: ${RULE},,namespace.other -- reviewed`],
		["whitespace in ID", `nosemgrep: ${RULE} extra -- reviewed`],
		["repeated ID", `nosemgrep: ${RULE},${RULE} -- reviewed`],
	])("refuses a malformed value: %s", async (_label, directive) => {
		await refuseSource(source([5, `// ${directive}`]), /malformed/i);
	});

	it.each([
		["bare", "nosemgrep"],
		["rule-specific", `nosemgrep: ${RULE}`],
		["empty reason", `nosemgrep: ${RULE} --   `],
	])("refuses a directive with no reason: %s", async (_label, directive) => {
		await refuseSource(source([5, `// ${directive}`]), /no reason after --/);
	});

	it("does not treat arbitrary suffix text as a reason", async () => {
		await refuseSource(source([5, "// nosemgrep reviewed"]), /malformed/i);
	});

	it.each([
		"// prose mentions nosemgrep -- reviewed",
		"// nosemgrepExtra -- reviewed",
		"/* prose mentions nosemgrep -- reviewed */",
		'const note = "// nosemgrep -- reviewed";',
		'const note = "nosemgrep -- reviewed";',
	])("does not accept prose, a longer word or a string: %s", async (text) => {
		const { outcome } = await evaluate(source([5, text]));
		expect(outcome).toEqual({ matched: [], refused: [] });
	});

	it.each([
		[
			`// nosemgrep: ${RULE} -- first nosemgrep: namespace.other -- second`,
			/ambiguous|malformed/i,
		],
		["/* nosemgrep -- first */ /* nosemgrep -- second */", /ambiguous/i],
	])("refuses colocated annotations: %s", async (text, reason) => {
		await refuseSource(source([5, text]), reason);
	});

	it("returns no outcomes and performs no reads when inline directives are disabled", async () => {
		const { outcome, reads } = await evaluate(
			source([5, "// nosemgrep: -- malformed"], [6, "// arniko:ignore"]),
			false,
		);
		expect(outcome).toEqual({ matched: [], refused: [] });
		expect(reads).toEqual([]);
	});

	it("preserves native reason refusals and uses one source snapshot", async () => {
		const { outcome, reads } = await evaluate(
			source([5, "// arniko:ignore-next-line"]),
		);
		expect(outcome.matched).toEqual([]);
		expect(outcome.refused[0]?.reason).toMatch(/no reason after --/);
		expect(reads.filter((path) => path === INLINE_FILE)).toHaveLength(1);
	});

	it("treats missing files as no match and preserves reader failures", async () => {
		const document = await rawDocument();
		const options = { target: "/srv/app", read: () => null };
		const nullRead = inlinePlacementSuppressions(document, options);
		const throwingRead = () =>
			inlinePlacementSuppressions(document, {
				target: "/srv/app",
				read: () => {
					throw new Error("permission denied");
				},
			});
		expect(nullRead).toEqual({ matched: [], refused: [] });
		expect(throwingRead).toThrow("permission denied");
	});
});
