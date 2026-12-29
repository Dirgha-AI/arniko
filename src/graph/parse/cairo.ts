/** Bounded Cairo 1 source reader. No entry, effect or nonlocal-flow claim. */
import type {
	AssignRec,
	CallRec,
	ClassRec,
	FuncRec,
	ImportName,
	ParamRec,
	ParsedFile,
	RefSet,
} from "../types.js";

type Token = { text: string; line: number; start: number; end: number };
type Scope = { id: string; locals: Set<string> };
const CLOSE: Record<string, string> = { "(": ")", "[": "]", "{": "}" };
const CONTROL = new Set([
	"if",
	"match",
	"while",
	"for",
	"loop",
	"else",
	"unsafe",
]);
const SKIP = new Set([
	"let",
	"mut",
	"ref",
	"pub",
	"in",
	"return",
	"true",
	"false",
]);
const isName = (text: string | undefined): text is string =>
	!!text && /^[A-Za-z_][A-Za-z0-9_]*$/.test(text);

function lex(source: string) {
	const tokens: Token[] = [],
		errors: string[] = [],
		pairs = new Map<number, number>(),
		stack: number[] = [];
	const fail = (line: number, message: string) => {
		if (!errors.some((e) => e.startsWith(`L${line}:`)))
			errors.push(`L${line}: ${message}`);
	};
	let i = 0,
		line = 1;
	while (i < source.length) {
		if (/\s/.test(source[i] as string)) {
			if (source[i] === "\n") line++;
			i++;
			continue;
		}
		if (source.startsWith("//", i)) {
			const end = source.indexOf("\n", i + 2);
			i = end < 0 ? source.length : end;
			continue;
		}
		if (source.startsWith("/*", i)) {
			const at = line;
			let depth = 1;
			i += 2;
			while (i < source.length && depth) {
				if (source.startsWith("/*", i)) {
					depth++;
					i += 2;
					continue;
				}
				if (source.startsWith("*/", i)) {
					depth--;
					i += 2;
					continue;
				}
				if (source[i++] === "\n") line++;
			}
			if (depth) fail(at, "unterminated block comment");
			continue;
		}
		const start = i,
			at = line;
		const quote =
			source[i] === '"' || source[i] === "'" ? source[i] : undefined;
		if (quote) {
			for (i++; i < source.length && source[i] !== quote; ) {
				if (source[i] === "\n") line++;
				i += source[i] === "\\" ? 2 : 1;
			}
			if (i >= source.length) fail(at, "unterminated literal");
			else i++;
		} else if (isName(source[i])) {
			i++;
			while (i < source.length && /[A-Za-z0-9_]/.test(source[i] as string)) i++;
		} else {
			const compound = [
				"::",
				"->",
				"=>",
				"==",
				"!=",
				"<=",
				">=",
				"+=",
				"-=",
				"*=",
				"/=",
				"%=",
				"&&",
				"||",
				"..",
			].find((x) => source.startsWith(x, i));
			i += compound?.length ?? 1;
		}
		const id = tokens.length;
		tokens.push({ text: source.slice(start, i), line: at, start, end: i });
		if (CLOSE[source.slice(start, i)]) stack.push(id);
		else if (Object.values(CLOSE).includes(source.slice(start, i))) {
			const open = stack.pop();
			if (
				open === undefined ||
				CLOSE[tokens[open]?.text as string] !== source.slice(start, i)
			) {
				fail(at, `unmatched ${source.slice(start, i)}`);
				continue;
			}
			pairs.set(open, id);
		}
	}
	for (const open of stack)
		fail(tokens[open]?.line ?? line, `unclosed ${tokens[open]?.text ?? ""}`);
	return { tokens, errors, pairs };
}

export class CairoExtractor {
	private readonly tokens: Token[];
	private readonly errors: string[];
	private readonly pairs: Map<number, number>;
	private readonly scopes: Scope[] = [];
	private readonly callsAt = new Map<number, CallRec>();
	private readonly out: ParsedFile;
	constructor(
		private readonly rel: string,
		private readonly source: string,
	) {
		const lexed = lex(source);
		this.tokens = lexed.tokens;
		this.errors = lexed.errors;
		this.pairs = lexed.pairs;
		this.out = {
			path: rel,
			lang: "cairo",
			sha: "",
			lines: source.split("\n").length,
			imports: [],
			functions: [],
			classes: [],
			calls: [],
			assigns: [],
			returns: [],
			sinks: [],
			control: [],
			routes: [],
			sources: [],
			console: [],
			callbacks: [],
		};
	}
	parse(): ParsedFile {
		const id = `${this.rel}:__module:1`;
		this.out.functions.push({
			id,
			file: this.rel,
			qname: "__module",
			name: "__module",
			kind: "module",
			startLine: 1,
			endLine: this.tokens.at(-1)?.line ?? 1,
			params: [],
			exported: true,
			async: false,
			decorators: [],
		});
		this.scopes.push({ id, locals: new Set() });
		this.walk(0, this.tokens.length, "", "", false);
		if (this.errors.length)
			this.out.parseError = `partial Cairo extraction: ${this.errors.join("; ")}`;
		return this.out;
	}
	private token(i: number) {
		return this.tokens[i];
	}
	private text(a: number, b: number) {
		return this.source.slice(
			this.token(a)?.start ?? 0,
			this.token(b - 1)?.end ?? 0,
		);
	}
	private current() {
		return (this.scopes.at(-1) as Scope).id;
	}
	private match(i: number, expected: string) {
		return this.token(i)?.text === expected;
	}
	private skip(i: number) {
		return this.pairs.get(i) ?? i;
	}
	private separator(a: number, b: number, wanted: string): number {
		for (let i = a; i < b; i = this.skip(i) + 1)
			if (this.match(i, wanted)) return i;
		return -1;
	}
	private statement(a: number, b: number, braces = true) {
		for (let i = a; i < b; ) {
			const macroEnd = this.macroEnd(i, b);
			if (macroEnd !== undefined) {
				i = macroEnd + 1;
				continue;
			}
			if (this.match(i, ";") || (braces && this.match(i, "{"))) return i;
			i = this.skip(i) + 1;
		}
		return b;
	}
	private walk(
		a: number,
		b: number,
		prefix: string,
		owner: string,
		tail: boolean,
		depth = 0,
	) {
		if (depth > 128) {
			this.errors.push(`L${this.token(a)?.line}: unsupported nesting depth`);
			return;
		}
		let attributes: string[] = [],
			exported = false;
		for (let i = a; i < b; ) {
			const word = this.token(i)?.text;
			const macroEnd = this.macroEnd(i, b);
			if (macroEnd !== undefined) {
				i = macroEnd + 1;
				continue;
			}
			if (word === "#" && this.match(i + 1, "[")) {
				const close = this.pairs.get(i + 1);
				if (close !== undefined) {
					attributes.push(
						this.source.slice(
							(this.token(i) as Token).start,
							(this.token(close) as Token).end,
						),
					);
					i = close + 1;
					continue;
				}
			}
			if (word === "pub" || word === "override") {
				exported ||= word === "pub";
				i++;
				continue;
			}
			if (word === "fn") {
				i = this.function(i, prefix, owner, exported, attributes, b, depth);
				attributes = [];
				exported = false;
				continue;
			}
			if (
				word === "mod" ||
				word === "struct" ||
				word === "trait" ||
				word === "impl"
			) {
				i = this.container(i, prefix, b);
				attributes = [];
				exported = false;
				continue;
			}
			if (word === "use") {
				const end = this.statement(i + 1, b, false);
				this.recordUse(i + 1, end);
				i = end + 1;
				continue;
			}
			if (word === "let" || word === "const") {
				const end = this.statement(i + 1, b);
				this.bind(i + 1, end, word === "let", (this.token(i) as Token).line);
				i = end + 1;
				continue;
			}
			if (word === "return") {
				const end = this.statement(i + 1, b);
				this.expression(i + 1, end);
				this.out.returns.push({
					func: this.current(),
					value: this.collect(i + 1, end),
					line: (this.token(i) as Token).line,
				});
				i = end + 1;
				continue;
			}
			const end = this.statement(i, b),
				start = CONTROL.has(word as string) ? i + 1 : i,
				equal = this.separator(start, end, "=");
			if (equal >= 0 && !CONTROL.has(word as string)) {
				const target = this.reference(start, equal);
				this.expression(equal + 1, end);
				if (target)
					this.assign(target, equal + 1, end, (this.token(i) as Token).line);
			} else this.expression(start, end);
			if (this.match(end, "{")) {
				const close = Math.min(this.pairs.get(end) ?? end, b);
				this.walk(end + 1, close, prefix, owner, false, depth + 1);
				i = close + 1;
			} else {
				if (tail && end === b && start < end)
					this.out.returns.push({
						func: this.current(),
						value: this.collect(start, end),
						line: (this.token(start) as Token).line,
					});
				i = end + 1;
			}
		}
	}
	private container(
		start: number,
		prefix: string,
		limit: number,
		depth = 0,
	): number {
		const word = (this.token(start) as Token).text,
			name = this.token(start + 1)?.text ?? "";
		if (!isName(name)) {
			this.errors.push(`L${this.token(start)?.line}: missing ${word} name`);
			return start + 1;
		}
		const brace = this.statement(start + 2, limit);
		if (!this.match(brace, "{")) return brace + 1;
		const end = Math.min(this.pairs.get(brace) ?? limit, limit),
			qname = `${prefix}${name}`;
		if (word === "mod")
			this.walk(brace + 1, end, `${qname}.`, "", false, depth + 1);
		else {
			const cls: ClassRec = {
				file: this.rel,
				bases: [],
				name: qname,
				startLine: (this.token(start) as Token).line,
				endLine: this.token(end)?.line ?? 1,
			};
			if (word === "impl") {
				const of = this.separator(start + 2, brace, "of");
				cls.bases = [
					this.text(of < 0 ? start + 2 : of + 1, brace).replace(/\s+/g, ""),
				];
			}
			this.out.classes.push(cls);
			this.walk(brace + 1, end, prefix, name, false, depth + 1);
		}
		return end + 1;
	}
	private function(
		start: number,
		prefix: string,
		owner: string,
		exported: boolean,
		decorators: string[],
		limit: number,
		depth = 0,
	): number {
		const name = this.token(start + 1)?.text ?? "",
			at = (this.token(start) as Token).line;
		if (!isName(name)) {
			this.errors.push(`L${at}: missing function name`);
			return start + 1;
		}
		const headerEnd = this.statement(start + 2, limit);
		const open = this.separator(start + 2, headerEnd, "("),
			close = open < 0 ? undefined : this.pairs.get(open);
		if (open < 0 || close === undefined) {
			this.errors.push(`L${at}: malformed function parameters`);
			return headerEnd;
		}
		const params = this.parameters(open + 1, close);
		if (!params) {
			this.errors.push(`L${at}: malformed function parameters`);
			return limit;
		}
		const after = this.statement(close + 1, limit),
			body = this.match(after, "{"),
			closeBody = body ? this.pairs.get(after) : undefined,
			end = body
				? Math.min((closeBody ?? after) + 1, limit)
				: after + (this.match(after, ";") ? 1 : 0);
		const qname = `${prefix}${owner ? `${owner}.` : ""}${name}`;
		const fn: FuncRec = {
			id: `${this.rel}:${qname}:${at}`,
			file: this.rel,
			qname,
			name,
			kind:
				owner && params.some((p) => p.name === "self") ? "method" : "function",
			startLine: at,
			endLine: this.token(end - 1)?.line ?? at,
			params,
			exported:
				exported ||
				decorators.some((d) => /^#\[(?:external|executable|public)\b/.test(d)),
			async: false,
			decorators,
		};
		if (owner) fn.className = qname.slice(0, -(name.length + 1));
		if (params.some((p) => p.name === "self")) fn.receiver = "self";
		this.out.functions.push(fn);
		if (after === limit || (!body && !this.match(after, ";")))
			this.errors.push(`L${at}: function has no body or terminator`);
		if (body) {
			this.scopes.push({
				id: fn.id,
				locals: new Set(params.map((p) => p.name)),
			});
			this.walk(after + 1, end - 1, prefix, owner, true, depth + 1);
			this.scopes.pop();
		}
		return end;
	}
	private parameters(a: number, b: number): ParamRec[] | null {
		const result: ParamRec[] = [];
		for (let start = a; start < b; ) {
			let end = this.separator(start, b, ",");
			if (end < 0) end = b;
			const colon = this.separator(start, end, ":");
			if (colon < 0 || colon + 1 >= end) return null;
			// Accepted parameter declarators are deliberately narrow. A missing
			// name or type is malformed input, not a declaration with no parameter.
			const declarator = this.text(start, colon).trim();
			if (!/^(?:(?:ref|mut)\s+)?[A-Za-z_][A-Za-z0-9_]*$/.test(declarator))
				return null;
			const name = declarator.split(/\s+/).at(-1) as string;
			if (!SKIP.has(name) && name !== "_")
				result.push({
					name,
					index: result.length,
					line: (this.token(start) as Token).line,
				});
			start = end + 1;
		}
		return result;
	}
	private bind(a: number, b: number, declaration: boolean, line: number) {
		const equal = this.separator(a, b, "=");
		if (equal < 0) return;
		const colon = this.separator(a, equal, ":"),
			stop = colon < 0 ? equal : colon;
		const names = this.text(a, stop).match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? [];
		this.expression(equal + 1, b);
		for (const name of names)
			if (!SKIP.has(name) && name !== "_") {
				if (declaration) this.scopes.at(-1)?.locals.add(name);
				this.assign(name, equal + 1, b, line);
			}
	}
	private assign(target: string, a: number, b: number, line: number) {
		const rec: AssignRec = {
			func: this.current(),
			target,
			value: this.collect(a, b),
			line,
		};
		this.out.assigns.push(rec);
	}
	private reference(a: number, b: number): string | null {
		const name = this.text(a, b).replace(/^[@&*]+/, "");
		return /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|::[A-Za-z_][A-Za-z0-9_]*|\[[^\]]*\])*$/.test(
			name,
		)
			? name.replace(/\[[^\]]*\]/g, "[...]")
			: null;
	}
	private key(name: string) {
		const root = name.split(/[.[]|::/)[0] ?? name;
		if (name.includes("::") && !this.scopes.some((s) => s.locals.has(root)))
			return null;
		for (let i = this.scopes.length - 1; i >= 0; i--)
			if (this.scopes[i]?.locals.has(root))
				return `${this.scopes[i]?.id}::${name}`;
		return `${this.current()}::${name}`;
	}
	private callee(open: number) {
		const end = open - 1,
			name = this.token(end)?.text;
		if (
			!isName(name) ||
			this.match(open - 2, "!") ||
			CONTROL.has(name as string) ||
			name === "assert" ||
			name === "panic"
		)
			return null;
		let start = end;
		while (
			start >= 2 &&
			(this.match(start - 1, ".") || this.match(start - 1, "::")) &&
			isName(this.token(start - 2)?.text)
		)
			start -= 2;
		return { text: this.text(start, open).replace(/\s+/g, ""), start };
	}
	private call(open: number) {
		if (!this.match(open, "(")) return undefined;
		const previous = this.callsAt.get(open);
		if (previous) return previous;
		const found = this.callee(open),
			close = this.pairs.get(open);
		if (!found || close === undefined) return undefined;
		const caller = this.current(),
			parts = found.text.split(/::|\./),
			prop = parts.length > 1 ? (parts.at(-1) ?? null) : null;
		const rec: CallRec = {
			id: `${caller}:${this.token(found.start)?.line}:${found.text}:${this.token(found.start)?.start}`,
			caller,
			calleeText: found.text,
			root: parts[0] as string,
			prop,
			file: this.rel,
			line: (this.token(found.start) as Token).line,
			args: [],
		};
		this.out.calls.push(rec);
		this.callsAt.set(open, rec);
		for (let start = open + 1; start <= close; ) {
			let end = this.separator(start, close, ",");
			if (end < 0) end = close;
			this.expression(start, end);
			if (start < end) rec.args.push(this.collect(start, end));
			start = end + 1;
		}
		return rec;
	}
	private macroEnd(a: number, b: number): number | undefined {
		if (!isName(this.token(a)?.text)) return undefined;
		let cursor = a + 1;
		while (cursor + 1 < b && this.match(cursor, "::")) {
			if (isName(this.token(cursor + 1)?.text)) {
				cursor += 2;
				continue;
			}
			// Cairo's explicit generic suffix precedes the bang and is part of
			// the macro path, not a comparison expression to collect reads from.
			if (!this.match(cursor + 1, "<")) break;
			const typeEnd = this.macroTypeEnd(cursor + 1, b);
			if (typeEnd === undefined) {
				const line = this.token(a)?.line ?? 1;
				if (!this.errors.some((error) => error.startsWith(`L${line}:`)))
					this.errors.push(
						`L${line}: malformed unclosed generic macro prefix`,
					);
				// A missing `>` makes its statement or macro body unverifiable.
				// Resume only after a balanced or structural boundary; never emit its
				// contents as ordinary dispatch.
				return this.malformedMacroBodyEnd(cursor + 1, b);
			}
			cursor = typeEnd;
		}
		const open = this.match(cursor + 1, "!") ? cursor + 2 : cursor + 1;
		if (
			!this.match(cursor, "!") ||
			!CLOSE[this.token(open)?.text as string]
		)
			return undefined;
		return this.pairs.get(open);
	}
	private malformedMacroBodyEnd(a: number, b: number): number {
		for (let i = a; i < b; i = this.skip(i) + 1) {
			if (!this.match(i, "!")) continue;
			const open = this.match(i + 1, "!") ? i + 2 : i + 1;
			if (CLOSE[this.token(open)?.text as string]) {
				const end = this.pairs.get(open);
				// A paired body is opaque through its closing-line remainder.
				// Without that pair there is no trustworthy recovery boundary.
				if (end === undefined) return b - 1;
				return this.lineRemainderEnd(end, b);
			}
		}
		// A delimiter-less malformed prefix may continue through a following-line
		// statement or balanced construct. None of it is ordinary dispatch.
		return this.malformedStatementEnd(a, b);
	}
	private malformedStatementEnd(a: number, b: number): number {
		for (let i = a; i < b; i = this.skip(i) + 1)
			if (this.match(i, ";")) return this.lineRemainderEnd(i, b);
		// A missing statement terminator likewise leaves no safe local boundary.
		return b - 1;
	}
	private lineRemainderEnd(a: number, b: number): number {
		const line = this.token(a)?.line;
		let end = a;
		for (let i = a; i < b; i = this.skip(i) + 1) {
			if (this.token(i)?.line !== line) break;
			// A multiline balanced construct is consumed as one opaque unit.
			end = this.skip(i);
		}
		return end;
	}
	private macroTypeEnd(a: number, b: number): number | undefined {
		if (!this.match(a, "<")) return undefined;
		let depth = 0;
		for (let i = a; i < b; i = this.skip(i) + 1) {
			// A macro delimiter is not a type argument. Stopping here also
			// prevents a stray `>` after the body from closing the prefix.
			if (this.match(i, "!")) return undefined;
			if (this.match(i, "<")) depth++;
			if (this.match(i, ">") && --depth === 0) return i + 1;
		}
		return undefined;
	}
	private chainEnd(a: number, b: number): number {
		let end = a + 1;
		while (end < b) {
			if (
				end + 1 < b &&
				[".", "::"].includes(this.token(end)?.text ?? "") &&
				isName(this.token(end + 1)?.text)
			) {
				end += 2;
				continue;
			}
			if (this.match(end, "[") && this.pairs.has(end)) {
				end = (this.pairs.get(end) as number) + 1;
				continue;
			}
			break;
		}
		return end;
	}
	private expression(a: number, b: number) {
		for (let i = a; i < b; i++) {
			const macroEnd = this.macroEnd(i, b);
			if (macroEnd !== undefined) {
				i = macroEnd;
				continue;
			}
			if (this.call(i)) i = this.skip(i);
		}
	}
	private collect(a: number, b: number): RefSet {
		const refs = new Set<string>(),
			calls = new Set<string>();
		for (let i = a; i < b; i++) {
			const macroEnd = this.macroEnd(i, b);
			if (macroEnd !== undefined) {
				i = macroEnd;
				continue;
			}
			// Validate only the operand at this cursor, not the remainder of a
			// binary expression: `left + right` contains two independent reads.
			const end = this.match(i, "(") ? i : this.chainEnd(i, b),
				callee = this.match(end, "(") ? this.callee(end) : null,
				rec = callee ? this.call(end) : undefined;
			if (callee && rec) {
				calls.add(rec.id);
				for (const arg of rec.args) {
					for (const ref of arg.refs) refs.add(ref);
					for (const call of arg.calls) calls.add(call);
				}
				if (callee.text.includes(".") && !callee.text.includes("::")) {
					const value = this.reference(callee.start, end - 2);
					if (value) refs.add(value);
				}
				i = this.pairs.get(end) ?? end;
				continue;
			}
			if (
				!isName(this.token(i)?.text) ||
				SKIP.has(this.token(i)?.text as string)
			)
				continue;
			const value = this.reference(i, end);
			if (!value) continue;
			const key = this.key(value);
			if (key) refs.add(key);
			for (let bracket = i + 1; bracket < end; bracket++) {
				if (!this.match(bracket, "[")) continue;
				const close = this.pairs.get(bracket);
				if (close === undefined || close > end) continue;
				const inner = this.collect(bracket + 1, close);
				for (const ref of inner.refs) refs.add(ref);
				for (const call of inner.calls) calls.add(call);
				bracket = close;
			}
			i = end - 1;
		}
		return { refs: [...refs].sort(), calls: [...calls].sort() };
	}
	private recordUse(a: number, b: number) {
		if (this.match(a, "(")) {
			this.errors.push(
				`L${this.token(a)?.line}: parenthesized use path is unsupported`,
			);
			return;
		}
		if (a >= b) {
			this.errors.push(`L${this.token(a - 1)?.line}: use has no path`);
			return;
		}
		let brace = -1;
		for (let i = a; i < b; i++)
			if (this.match(i, "{")) {
				brace = i;
				break;
			}
		const source = this.text(a, brace < 0 ? b : brace)
			.replace(/\s+/g, "")
			.replace(/::$/, "");
		const names: ImportName[] = [];
		if (brace < 0) {
			const parts = this.text(a, b).replace(/\s+/g, "").split("::"),
				last = parts.at(-1) ?? "",
				as = parts.indexOf("as");
			if (as > 0 && isName(parts[as + 1])) {
				const imported = parts[as - 1],
					local = parts[as + 1];
				if (imported && local) names.push({ imported, local });
			} else if (isName(last)) names.push({ imported: last, local: last });
		} else
			for (const part of this.text(brace + 1, Math.max(brace + 1, b - 1)).split(
				",",
			)) {
				const [word, as, alias] = part.trim().split(/\s+/);
				if (!isName(word)) continue;
				if (as === "as" && isName(alias))
					names.push({ imported: word, local: alias });
				else names.push({ imported: word, local: word });
			}
		this.out.imports.push({
			source,
			names,
			line: (this.token(a - 1) as Token).line,
		});
	}
}
export function parseCairoFile(rel: string, source: string): ParsedFile {
	return new CairoExtractor(rel, source).parse();
}
