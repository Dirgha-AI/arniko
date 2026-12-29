/**
 * Evidence origin and source currency, assessed without a finding verdict.
 * Decision record: docs/decisions/0059-evidence-surfaces-are-explicit.md.
 */

import type { CiScanRequest } from "../ci/run.js";
import type {
	AnalysisCoverage,
	Coverage,
	GraphCoverage,
	ScanRecord,
} from "../contract/types.js";
import type { FileRecord } from "../graph/store.js";
import type { ExternalFindingIdentity } from "./types.js";

export type EvidenceSurface = "local" | "ci" | "connected";
export interface NativeSourceIdentity {
	target: ScanRecord["target"];
	revision: CiScanRequest["id"] | null;
	files: readonly Pick<FileRecord, "path" | "sha">[] | null;
}
export interface NativeEvidence {
	scan: Pick<ScanRecord, "id" | "status"> | null;
	identity: NativeSourceIdentity | null;
	source: NativeSourceIdentity | null;
	coverage: AnalysisCoverage | null;
}
export interface EvidenceBoundaryObservation {
	surface: EvidenceSurface;
	/** Native data may accompany an import; a connected check never reads it. */
	native: NativeEvidence | null;
	ci?: { externalUpload?: "absent" | "recorded" | "unknown" | null } | null;
	connected?: {
		provider: ExternalFindingIdentity["source"] | null;
		revision: CiScanRequest["id"] | null;
		account: {
			id: string;
			tenantId: ExternalFindingIdentity["tenantId"];
		} | null;
	} | null;
}
export type EvidenceBoundaryUnknownCode =
	| "surface_unknown"
	| "native_scan_identity_unknown"
	| "native_source_changed"
	| "local_coverage_unavailable"
	| "local_coverage_incomplete"
	| "connected_provider_unknown"
	| "connected_revision_unknown"
	| "connected_account_unknown";
export interface EvidenceBoundaryUnknown {
	code: EvidenceBoundaryUnknownCode;
	reason: string;
}
export interface EvidenceBoundaryAssessment {
	surface: EvidenceSurface | "unknown";
	/** Uses the contract's coverage vocabulary; this does not modify that contract. */
	complete: NonNullable<Coverage["complete"]>;
	localCoverage: GraphCoverage["status"] | "unknown" | "not_applicable";
	externalUpload: "absent" | "recorded" | "unknown" | "not_applicable";
	unknowns: readonly EvidenceBoundaryUnknown[];
}
function asRecord(value: unknown): Record<string, unknown> | null {
	return typeof value === "object" && value !== null && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}
function text(value: unknown): string | null {
	return typeof value === "string" && value.trim() ? value.trim() : null;
}
function count(value: unknown): number | null {
	return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
		? value
		: null;
}
function validScan(value: unknown): boolean {
	const scan = asRecord(value);
	return (
		scan !== null && text(scan["id"]) !== null && scan["status"] === "completed"
	);
}

/** The graph writes lowercase SHA-1 values; not every service uses that revision format. */
function validSource(value: unknown): value is NativeSourceIdentity {
	const source = asRecord(value);
	const target = asRecord(source?.["target"]);
	if (
		source === null ||
		target?.["kind"] !== "path" ||
		text(target["value"]) === null
	)
		return false;
	if (source["revision"] !== null && typeof source["revision"] !== "string")
		return false;
	if (
		typeof source["revision"] === "string" &&
		text(source["revision"]) === null
	)
		return false;
	const files = source["files"];
	if (files !== null && !Array.isArray(files)) return false;
	const paths = new Set<string>();
	for (const file of files ?? []) {
		const row = asRecord(file);
		const path = row?.["path"];
		const sha = row?.["sha"];
		if (
			typeof path !== "string" ||
			!text(path) ||
			typeof sha !== "string" ||
			!/^[a-f0-9]{40}$/.test(sha)
		)
			return false;
		if (paths.has(path)) return false;
		paths.add(path);
	}
	return text(source["revision"]) !== null || paths.size > 0;
}
function unchangedSource(
	identity: NativeSourceIdentity,
	source: NativeSourceIdentity,
): boolean {
	if (
		identity.target.kind !== source.target.kind ||
		text(identity.target.value) !== text(source.target.value)
	)
		return false;
	if (text(identity.target.digest) !== text(source.target.digest)) return false;
	if (text(identity.revision) !== text(source.revision)) return false;
	if ((identity.files === null) !== (source.files === null)) return false;
	if (identity.files === null || source.files === null) return true;
	const previous = new Map(identity.files.map((file) => [file.path, file.sha]));
	return (
		previous.size === source.files.length &&
		source.files.every((file) => previous.get(file.path) === file.sha)
	);
}
function graphStatus(value: unknown): GraphCoverage["status"] | null {
	return value === "ready" ||
		value === "failed" ||
		value === "off" ||
		value === "idle"
		? value
		: null;
}

/** Coverage belongs to the native scan; an upload can never supply this answer. */
function nativeCoverage(value: unknown): {
	status: GraphCoverage["status"] | "unknown";
	available: boolean;
	gaps: boolean;
} {
	const coverage = asRecord(value);
	const graph = asRecord(coverage?.["graph"]);
	const status = graphStatus(graph?.["status"]);
	const seen = count(coverage?.["seen"]);
	const indexed = count(coverage?.["indexed"]);
	const groups = coverage?.["notAnalysed"];
	let unanalysed = 0;
	let valid =
		status !== null &&
		seen !== null &&
		indexed !== null &&
		Array.isArray(groups);
	const paths = new Set<string>();
	for (const group of Array.isArray(groups) ? groups : []) {
		const row = asRecord(group);
		const files = row?.["files"];
		const amount = count(row?.["count"]);
		if (
			text(row?.["reason"]) === null ||
			amount === null ||
			!Array.isArray(files) ||
			amount < files.length
		)
			valid = false;
		if (!Array.isArray(files)) continue;
		for (const file of files) {
			if (typeof file !== "string" || !text(file) || paths.has(file))
				valid = false;
			paths.add(file);
		}
		unanalysed += amount ?? 0;
	}
	if (
		seen === null ||
		indexed === null ||
		!Number.isSafeInteger(indexed + unanalysed) ||
		seen !== indexed + unanalysed
	)
		valid = false;
	return {
		status: status ?? "unknown",
		available: valid && status === "ready",
		gaps: valid && unanalysed > 0,
	};
}
function validAccount(value: unknown): boolean {
	const account = asRecord(value);
	return (
		account !== null &&
		text(account["id"]) !== null &&
		text(account["tenantId"]) !== null
	);
}
function unknown(codes: EvidenceBoundaryUnknownCode): EvidenceBoundaryUnknown {
	const reasons: Record<EvidenceBoundaryUnknownCode, string> = {
		surface_unknown:
			"The evidence surface must be a plain object declaring local, ci, or connected.",
		native_scan_identity_unknown:
			"A completed native scan and two well-formed source identities are required.",
		native_source_changed:
			"The current source identity differs from the native analysis identity.",
		local_coverage_unavailable:
			"Native graph coverage is missing, inconsistent, or did not complete.",
		local_coverage_incomplete:
			"The native graph names files outside its analysed subset.",
		connected_provider_unknown:
			"Connected evidence needs its own named provider.",
		connected_revision_unknown:
			"Connected evidence needs its own named source revision.",
		connected_account_unknown:
			"Connected evidence needs a named account and tenant.",
	};
	return { code: codes, reason: reasons[codes] };
}
function result(
	observation: EvidenceBoundaryObservation,
	localCoverage: GraphCoverage["status"] | "unknown" | "not_applicable",
	unknowns: readonly EvidenceBoundaryUnknown[],
): EvidenceBoundaryAssessment {
	const uploads = observation.ci?.["externalUpload"];
	return {
		surface: observation.surface,
		complete: unknowns.length === 0,
		localCoverage,
		externalUpload:
			observation.surface === "ci"
				? uploads === "absent" || uploads === "recorded"
					? uploads
					: "unknown"
				: "not_applicable",
		unknowns,
	};
}
/** Invalid surfaces are unknown, never inferred native. No I/O or finding mutation. */
export function assessEvidenceBoundary(
	observation: EvidenceBoundaryObservation,
): EvidenceBoundaryAssessment {
	const surface = asRecord(observation)?.["surface"];
	if (surface !== "local" && surface !== "ci" && surface !== "connected") {
		return {
			surface: "unknown", complete: false, localCoverage: "unknown",
			externalUpload: "unknown", unknowns: [unknown("surface_unknown")],
		};
	}
	if (observation.surface === "connected") {
		const unknowns: EvidenceBoundaryUnknown[] = [];
		// A connected observation can never borrow the native scan on this input.
		if (text(observation.connected?.provider) === null)
			unknowns.push(unknown("connected_provider_unknown"));
		if (text(observation.connected?.revision) === null)
			unknowns.push(unknown("connected_revision_unknown"));
		if (!validAccount(observation.connected?.account))
			unknowns.push(unknown("connected_account_unknown"));
		return result(observation, "not_applicable", unknowns);
	}
	const unknowns: EvidenceBoundaryUnknown[] = [];
	const native = observation.native;
	if (
		!validScan(native?.scan) ||
		!validSource(native?.identity) ||
		!validSource(native?.source)
	) {
		unknowns.push(unknown("native_scan_identity_unknown"));
	} else if (!unchangedSource(native.identity, native.source)) {
		unknowns.push(unknown("native_source_changed"));
	}
	const coverage = nativeCoverage(native?.coverage);
	if (!coverage.available) unknowns.push(unknown("local_coverage_unavailable"));
	else if (coverage.gaps) unknowns.push(unknown("local_coverage_incomplete"));
	return result(observation, coverage.status, unknowns);
}
