import {
	type InlineOutcome,
	type InlineReadOptions,
	inlineSuppressions,
} from "./inline.js";
import type {
	ContractDocument,
	ContractFinding,
	FindingSuppression,
} from "./types.js";

export interface InlinePlacementOptions extends InlineReadOptions {
	enabled?: boolean;
}

interface Placement {
	line: number;
	applies: "self" | "next";
	ruleIds: string[] | null;
	reason: string | null;
	malformed: string | null;
}

interface PendingPlacement extends Omit<Placement, "applies"> {
	applies?: Placement["applies"];
}

interface BlockComment {
	close: "*/" | "-->";
	jsx: boolean;
}

const TOKEN = "nosemgrep";

/**
 * Parse only an annotation at the beginning of a comment. Word characters after
 * the token make it ordinary prose; malformed suffixes remain visible as a
 * refusal when the annotation is colocated with a finding.
 */
function annotationBody(content: string, block: boolean): string | null {
	const body = block
		? content.replace(/^\s*\*?\s*/, "")
		: content.replace(/^\s*/, "");
	if (!body.startsWith(TOKEN)) return null;
	const boundary = body[TOKEN.length];
	if (boundary !== undefined && /[A-Za-z0-9_]/.test(boundary)) return null;
	return body;
}

function parsePlacement(line: number, body: string): PendingPlacement {
	const duplicate = body
		.slice(TOKEN.length)
		.match(/\bnosemgrep(?=\s*(?::|--))/);
	const rest = body.slice(TOKEN.length);
	const separator = /(?:^|\s)--(?=\s|$)/.exec(rest);
	const fields = separator ? rest.slice(0, separator.index) : rest;
	const reason = separator
		? rest.slice(separator.index + separator[0].length).trim() || null
		: null;
	let ruleIds: string[] | null = null;
	let malformed: string | null = duplicate
		? "more than one annotation is present"
		: null;

	if (fields.startsWith(":")) {
		const list = fields.slice(1).trim();
		const parts = list.split(",").map((part) => part.trim());
		if (!list || parts.some((part) => !part || /\s/.test(part))) {
			malformed ??=
				"rule IDs must be non-empty, comma-delimited and contain no whitespace";
		} else if (new Set(parts).size !== parts.length) {
			malformed ??= "rule IDs must not repeat";
		} else {
			ruleIds = parts;
		}
	} else if (fields.trim()) {
		malformed ??= "unexpected text before the reason separator";
	}

	return { line, ruleIds, reason, malformed };
}

/**
 * A small source-text lexer, not a language or adapter parser. Quoted strings
 * are skipped and comment state is carried across lines. Braces immediately
 * surrounding a C-style JSX comment are treated as comment punctuation.
 */
function readPlacements(source: string): Placement[] {
	const placements: Placement[] = [];
	const lines = source.split("\n");
	let block: BlockComment | null = null;
	let quote: "'" | '"' | "`" | null = null;

	for (const [index, line] of lines.entries()) {
		const pending: PendingPlacement[] = [];
		const continuedString = quote !== null;
		let code = continuedString;
		let at = 0;

		while (at < line.length) {
			if (block) {
				const close = line.indexOf(block.close, at);
				const end = close < 0 ? line.length : close;
				const body = annotationBody(line.slice(at, end), true);
				if (body !== null) pending.push(parsePlacement(index + 1, body));
				if (close < 0) {
					at = line.length;
					continue;
				}
				at = end + block.close.length;
				if (block.jsx) {
					while (/\s/.test(line[at] ?? "")) at += 1;
					if (line[at] === "}") at += 1;
				}
				block = null;
				continue;
			}

			if (quote) {
				code = true;
				const character = line[at] ?? "";
				if (character === "\\") {
					at += 2;
					continue;
				}
				at += 1;
				if (character === quote) quote = null;
				continue;
			}

			const character = line[at] ?? "";
			if (character === '"' || character === "'" || character === "`") {
				code = true;
				quote = character;
				at += 1;
				continue;
			}
			if (/\s/.test(character)) {
				at += 1;
				continue;
			}

			let marker: string | null = null;
			let blockClose: BlockComment["close"] | null = null;
			if (line.startsWith("/*", at)) {
				marker = "/*";
				blockClose = "*/";
			} else if (line.startsWith("<!--", at)) {
				marker = "<!--";
				blockClose = "-->";
			} else if (line.startsWith("//", at) || line.startsWith("--", at)) {
				marker = line.slice(at, at + 2);
			} else if (character === "#" || (character === ";" && !code)) {
				marker = character;
			}

			const jsx =
				blockClose === "*/" &&
				at > 0 &&
				line[at - 1] === "{" &&
				/\s|\}|\{/.test(line[at - 2] ?? " ");
			if (marker) {
				if (blockClose) {
					block = { close: blockClose, jsx };
					at += marker.length;
				} else {
					const rest = line.slice(at + marker.length);
					const body = annotationBody(rest, false);
					if (body !== null) {
						const placement = parsePlacement(index + 1, body);
						if (/\*\/|-->/.test(body)) {
							placement.malformed =
								"a line comment has a block-comment closing delimiter";
						}
						pending.push(placement);
					}
					at = line.length;
				}
				continue;
			}

			// The opening brace of a JSX comment is not code for placement purposes.
			if (character === "{" && line.startsWith("/*", at + 1)) {
				at += 1;
				continue;
			}
			code = true;
			at += 1;
		}

		for (const placement of pending) {
			placements.push({ ...placement, applies: code ? "self" : "next" });
		}
	}
	return placements;
}

function sourceCandidates(file: string, target: string): string[] {
	return file.startsWith("/")
		? [file]
		: [`${target.replace(/\/$/, "")}/${file}`, file];
}

function addPlacedOutcome(
	finding: ContractFinding,
	candidates: Placement[],
	recordedAt: string,
	outcome: InlineOutcome,
): void {
	const location = finding.location;
	if (!location || candidates.length === 0) return;
	const source = `${location.file}:${candidates[0]?.line ?? location.line ?? 0}`;
	if (candidates.length > 1) {
		outcome.refused.push({
			source,
			findingId: finding.id,
			reason: `the finding has ${candidates.length} colocated annotations; the directive is ambiguous, so no exclusion is recorded`,
		});
		return;
	}
	const placement = candidates[0];
	if (!placement) return;
	if (placement.malformed) {
		outcome.refused.push({
			source,
			findingId: finding.id,
			reason: `the directive is malformed (${placement.malformed}), so the exclusion is not recorded`,
		});
		return;
	}
	if (placement.reason === null) {
		outcome.refused.push({
			source,
			findingId: finding.id,
			reason:
				"the directive carries no reason after --, so the exclusion is not recorded",
		});
		return;
	}
	if (
		placement.ruleIds &&
		(finding.rule === null || !placement.ruleIds.includes(finding.rule))
	) {
		outcome.refused.push({
			source,
			findingId: finding.id,
			reason: `the annotation names ${placement.ruleIds.join(", ")}, not ${finding.rule ?? "(no rule)"}; no exclusion is recorded`,
		});
		return;
	}
	const suppression: FindingSuppression = {
		kind: "inline",
		source,
		reason: placement.reason,
		acceptedBy: null,
		recordedAt,
		expires: null,
	};
	// `finding` is deliberately returned unchanged: this produces exclusion
	// evidence, not a new reachability or exploitability state.
	outcome.matched.push({ finding, suppression });
}

/**
 * Compose native and source-line annotations without changing the native
 * parser. The existing suppression policy remains responsible for applying the
 * returned exclusions and its ledger; callers can bypass this function for
 * --no-inline, or use `enabled: false` directly.
 */
export function inlinePlacementSuppressions(
	document: ContractDocument,
	options: InlinePlacementOptions,
): InlineOutcome {
	if (options.enabled === false) return { matched: [], refused: [] };
	const recordedAt =
		options.recordedAt ??
		document.scan.completedAt ??
		document.scan.startedAt ??
		new Date().toISOString();
	const snapshot = new Map<string, string | null>();
	const read = (path: string): string | null => {
		if (snapshot.has(path)) return snapshot.get(path) ?? null;
		const text = options.read(path);
		snapshot.set(path, text);
		return text;
	};
	const outcome = inlineSuppressions(document, {
		target: options.target,
		read,
		recordedAt,
	});
	const nativeOutcome = new Set([
		...outcome.matched.map((entry) => entry.finding.id),
		...outcome.refused.map((entry) => entry.findingId),
	]);
	const placementsByFile = new Map<string, Placement[] | null>();

	for (const finding of document.findings) {
		const location = finding.location;
		if (!location) continue;
		const targetLine = location.line;
		if (nativeOutcome.has(finding.id) || targetLine === null) continue;
		if (!placementsByFile.has(location.file)) {
			let placements: Placement[] | null = null;
			for (const candidate of sourceCandidates(location.file, options.target)) {
				const text = read(candidate);
				if (text !== null) {
					placements = readPlacements(text);
					break;
				}
			}
			placementsByFile.set(location.file, placements);
		}
		const placements = placementsByFile.get(location.file);
		if (!placements) continue;
		const candidates = [
			...placements.filter(
				(entry) => entry.line === targetLine && entry.applies === "self",
			),
			...placements.filter(
				(entry) => entry.line === targetLine - 1 && entry.applies === "next",
			),
		];
		addPlacedOutcome(finding, candidates, recordedAt, outcome);
	}
	return outcome;
}
