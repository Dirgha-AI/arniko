import { describe, expect, it } from "vitest";
import type { AnalysisCoverage } from "../../src/contract/types.js";
import {
	assessEvidenceBoundary,
	type EvidenceBoundaryAssessment,
	type EvidenceBoundaryObservation,
	type EvidenceBoundaryUnknown,
	type EvidenceBoundaryUnknownCode,
	type EvidenceSurface,
	type NativeEvidence,
	type NativeSourceIdentity,
} from "../../src/index.js";

const SHA_A = "a".repeat(40);
const SHA_B = "b".repeat(40);
const identity = (files = [{ path: "src/a.ts", sha: SHA_A }]): NativeSourceIdentity => ({
	target: { kind: "path", value: "/repo" }, revision: "1".repeat(40), files,
});
const coverage = (change: Partial<AnalysisCoverage> = {}): AnalysisCoverage => ({
	seen: 1, indexed: 1, notAnalysed: [], graph: { status: "ready", reason: null }, ...change,
});
const native = (): NativeEvidence => ({
	scan: { id: "native-scan", status: "completed" },
	identity: identity(), source: identity(), coverage: coverage(),
});
const local = (change: Partial<NativeEvidence> = {}): EvidenceBoundaryObservation => ({
	surface: "local", native: { ...native(), ...change },
});
const unknowns = (result: EvidenceBoundaryAssessment): readonly EvidenceBoundaryUnknown[] => result.unknowns;
const codes = (result: EvidenceBoundaryAssessment): EvidenceBoundaryUnknownCode[] =>
	unknowns(result).map((item) => item.code);
function expectUnknown(observation: EvidenceBoundaryObservation, code: EvidenceBoundaryUnknownCode): void {
	const result = assessEvidenceBoundary(observation);
	expect(result.complete).toBe(false);
	expect(codes(result)).toContain(code);
	expect(result.unknowns.find((item) => item.code === code)?.reason).toMatch(/\S/);
	expect(result).not.toHaveProperty("provider");
	expect(result).not.toHaveProperty("account");
}

const connected = { provider: "provider-7", revision: "remote-revision-7", account: { id: "private-account", tenantId: "private-tenant" } };
describe("public evidence boundary", () => {
	it("exports its runtime and complete typed assessment from the package root", () => {
		const surface: EvidenceSurface = "local";
		const input: EvidenceBoundaryObservation = { surface, native: native() };
		const result: EvidenceBoundaryAssessment = assessEvidenceBoundary(input);
		expect(result).toEqual({ surface, complete: true, localCoverage: "ready", externalUpload: "not_applicable", unknowns: [] });
	});

	it.each([null, undefined, "local", [], {}, { surface: null }, { surface: ["local"] }, { surface: "Local" }, 42])(
		"rejects an unsupported surface value %j without native fallback", (value) => {
			const result = assessEvidenceBoundary(value as unknown as EvidenceBoundaryObservation);
			expect(result).toMatchObject({
				surface: "unknown", complete: false, localCoverage: "unknown", externalUpload: "unknown",
				unknowns: [{ code: "surface_unknown", reason: expect.stringMatching(/\S/) }],
			});
			expect(unknowns(result)).toHaveLength(1);
		},
	);

	it("rejects an unknown surface even if it carries valid native evidence", () => {
		expect(assessEvidenceBoundary({ surface: "storage", native: native() } as unknown as EvidenceBoundaryObservation))
			.toMatchObject({ surface: "unknown", complete: false, unknowns: [{ code: "surface_unknown" }] });
	});

	it("rejects a malformed native payload without falling back to another surface", () => {
		const result = assessEvidenceBoundary({ surface: "local", native: native } as unknown as EvidenceBoundaryObservation);
		expect(result).toMatchObject({
			surface: "local", complete: false, localCoverage: "unknown", externalUpload: "not_applicable",
			unknowns: [{ code: "native_scan_identity_unknown" }, { code: "local_coverage_unavailable" }],
		});
	});
});

describe("native identity and coverage", () => {
	it.each([
		["path", { ...identity(), target: { kind: "path" as const, value: "/elsewhere" } }],
		["digest", { ...identity(), target: { kind: "path" as const, value: "/repo", digest: "after" } }],
		["revision", { ...identity(), revision: "2".repeat(40) }],
		["file hash", identity([{ path: "src/a.ts", sha: SHA_B }])],
		["file added", identity([{ path: "src/a.ts", sha: SHA_A }, { path: "src/b.ts", sha: SHA_B }])],
		["file list absent", { ...identity(), files: null }],
	])("reports a changed source %s", (_label, source) => expectUnknown(local({ source }), "native_source_changed"));

	it.each<[string, Partial<NativeEvidence>]>([
		["scan status", { ...native(), scan: { id: "scan", status: "failed" as const } }],
		["scan identity", { ...native(), scan: null }],
		["source identity", { ...native(), identity: null, source: null }],
		["non-path target", { ...native(), identity: { ...identity(), target: { kind: "image" as const, value: "app", digest: SHA_A } } }],
		["malformed target", { ...native(), identity: { ...identity(), target: null as never } }],
		["blank target", { ...native(), identity: { ...identity(), target: { kind: "path" as const, value: null } } }],
		["blank revision", { ...native(), identity: { ...identity(), revision: " " } }],
		["wrong revision type", { ...native(), identity: { ...identity(), revision: 3 as never } }],
		["malformed file list", { ...native(), identity: { ...identity(), files: {} as never } }],
		["malformed file", { ...native(), identity: identity([{ path: "src/a.ts", sha: "" }]) }],
		["uppercase hash", { ...native(), identity: identity([{ path: "src/a.ts", sha: "A".repeat(40) }]) }],
		["unnamed file", { ...native(), identity: identity([{ path: "", sha: SHA_A }]) }],
		["duplicate file", { ...native(), identity: identity([{ path: "src/a.ts", sha: SHA_A }, { path: "src/a.ts", sha: SHA_B }]) }],
	])("reports an invalid %s", (_label, value) => expectUnknown(local(value as Partial<NativeEvidence>), "native_scan_identity_unknown"));

	it("supports content identity without a VCS identifier", () => {
		const source = { ...identity(), revision: null };
		expect(assessEvidenceBoundary(local({ identity: source, source }))).toMatchObject({ complete: true });
	});

	it("keeps intentional graph gaps distinct from unavailable coverage", () => {
		const analysis = coverage({ seen: 2, notAnalysed: [{ reason: "language_not_modelled", files: ["src/a.zig"], count: 1 }] });
		expect(assessEvidenceBoundary(local({ coverage: analysis }))).toMatchObject({
			complete: false, localCoverage: "ready", unknowns: [{ code: "local_coverage_incomplete" }],
		});
	});

	it.each([
		["missing", null],
		["invalid status", coverage({ graph: { status: "unknown" as never, reason: null } })],
		["failed", coverage({ graph: { status: "failed", reason: "parser failed" } })],
		["off", coverage({ graph: { status: "off", reason: null } })],
		["idle", coverage({ graph: { status: "idle", reason: null } })],
		["inconsistent totals", coverage({ seen: 3 })],
		["null group", coverage({ seen: 1, indexed: 0, notAnalysed: [null as never] })],
		["no group reason", coverage({ seen: 2, notAnalysed: [{ reason: null as never, files: ["src/a.ts"], count: 1 }] })],
		["negative count", coverage({ seen: 2, notAnalysed: [{ reason: "excluded", files: ["src/a.ts"], count: -1 }] })],
		["unnamed excluded file", coverage({ seen: 2, notAnalysed: [{ reason: "excluded", files: [""], count: 1 }] })],
	])("does not launder %s coverage", (_label, analysis) => expectUnknown(local({ coverage: analysis }), "local_coverage_unavailable"));

	it("does not infer CI connectivity or external-upload absence", () => {
		const result = assessEvidenceBoundary({ ...local(), surface: "ci" });
		expect(result).toEqual({ surface: "ci", complete: true, localCoverage: "ready", externalUpload: "unknown", unknowns: [] });
	});

	it("requires local CI coverage even when an upload is recorded", () => {
		expectUnknown({ ...local({ coverage: null }), surface: "ci", ci: { externalUpload: "recorded" } }, "local_coverage_unavailable");
		expect(assessEvidenceBoundary({ ...local(), surface: "ci", ci: { externalUpload: "absent" } })).toMatchObject({ externalUpload: "absent", complete: true });
	});
});

describe("supplied connected identity", () => {
	it("evaluates provider, revision and account without attesting a connection", () => {
		const result = assessEvidenceBoundary({ surface: "connected", native: null, connected });
		expect(result).toEqual({ surface: "connected", complete: true, localCoverage: "not_applicable", externalUpload: "not_applicable", unknowns: [] });
		expect(JSON.stringify(result)).not.toMatch(/private-account|private-tenant|provider-7|remote-revision-7/);
	});

	it("never fills missing connected evidence from native identity", () => {
		const result = assessEvidenceBoundary({ surface: "connected", native: native(), connected: null });
		expect(codes(result)).toEqual(["connected_provider_unknown", "connected_revision_unknown", "connected_account_unknown"]);
		expect(result).toMatchObject({ complete: false, localCoverage: "not_applicable", externalUpload: "not_applicable" });
		expect(JSON.stringify(result)).not.toMatch(/native-scan|private-account|private-tenant/);
	});

	it.each([
		["provider", { ...connected, provider: null }, "connected_provider_unknown"],
		["revision", { ...connected, revision: null }, "connected_revision_unknown"],
		["account", { ...connected, account: null }, "connected_account_unknown"],
		["tenant", { ...connected, account: { id: "id", tenantId: null } }, "connected_account_unknown"],
		["account identifier", { ...connected, account: { id: " ", tenantId: "tenant" } }, "connected_account_unknown"],
	])("names each missing connected %s", (_label, claim, code) => {
		const observation = { surface: "connected" as const, native: native(), connected: claim };
		expectUnknown(observation, code as EvidenceBoundaryUnknownCode);
		expect(JSON.stringify(assessEvidenceBoundary(observation))).not.toMatch(/provider-7|private-account|private-tenant/);
		expect(codes(assessEvidenceBoundary(observation))).toEqual([code]);
	});
});
