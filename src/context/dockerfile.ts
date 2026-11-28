/**
 * Dockerfiles to what the image states about itself.
 *
 * A Dockerfile cannot make a service internet-facing. `EXPOSE` is documentation:
 * it tells Docker which port the image listens on, and publishes nothing. What a
 * Dockerfile does establish is privilege and secrets: the user the container runs
 * as, build arguments and environment variables that carry credentials into the
 * image layers.
 *
 * Only the final build stage ships, so `USER`, `EXPOSE` and `ENV` are read from
 * the final stage. `ARG` is read from every stage, because a build argument is
 * visible in the build's history whether or not the final stage repeats it.
 */

import type { AnalysedFile, BuildFile, ContextRisk, SkippedFile } from './types.js';

const CREDENTIAL_KEY =
  /(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential)/i;

interface Instruction {
  keyword: string;
  args: string;
  line: number;
}

interface Stage {
  index: number;
  name: string | null;
  baseImage: string;
  line: number;
  user: { value: string; line: number } | null;
  exposedPorts: Array<{ port: string; line: number }>;
  args: Array<{ key: string; value: string; line: number }>;
  env: Array<{ key: string; value: string; line: number }>;
}

export interface DockerfileParseResult {
  buildFiles: BuildFile[];
  analysed: AnalysedFile[];
  skipped: SkippedFile[];
}

export function isDockerfile(path: string): boolean {
  const name = path.split('/').pop() ?? path;
  if (/^dockerfile$/i.test(name)) return true;
  if (/^Dockerfile\.[\w.-]+$/.test(name)) return true;
  return /\.dockerfile$/i.test(name);
}

export function parseDockerfiles(files: Array<{ manifest: string; text: string }>): DockerfileParseResult {
  const buildFiles: BuildFile[] = [];
  const analysed: AnalysedFile[] = [];
  const skipped: SkippedFile[] = [];

  for (const file of files) {
    const parsed = tokenize(file.text);
    if (parsed.length === 0) {
      skipped.push({ manifest: file.manifest, reason: 'the file holds no Dockerfile instruction' });
      continue;
    }
    const stages: Stage[] = [];
    const globalArgs: Array<{ key: string; value: string; line: number }> = [];

    for (const instruction of parsed) {
      if (instruction.keyword === 'FROM') {
        const parts = instruction.args.trim().split(/\s+/);
        const image = parts[0] ?? '';
        const asIndex = parts.findIndex((part) => part.toLowerCase() === 'as');
        // `FROM build AS runtime` starts from the image that stage produced, so
        // the USER, ENV and EXPOSE it set are part of the result. Only ARG is
        // not image configuration, so a derived stage does not inherit it here.
        const parent = stages.find((candidate) => candidate.name !== null && candidate.name === image);
        stages.push({
          index: stages.length,
          name: asIndex >= 0 ? (parts[asIndex + 1] ?? null) : null,
          baseImage: image,
          line: instruction.line,
          user: parent?.user ? { ...parent.user } : null,
          exposedPorts: parent ? parent.exposedPorts.map((port) => ({ ...port })) : [],
          args: [],
          env: parent ? parent.env.map((entry) => ({ ...entry })) : [],
        });
        continue;
      }

      const stage = stages[stages.length - 1];
      if (instruction.keyword === 'ARG') {
        for (const [key, value] of pairs(instruction.args)) {
          if (!key) continue;
          if (stage) stage.args.push({ key, value, line: instruction.line });
          else globalArgs.push({ key, value, line: instruction.line });
        }
        continue;
      }
      if (!stage) continue;

      if (instruction.keyword === 'USER') {
        stage.user = { value: instruction.args.trim(), line: instruction.line };
      } else if (instruction.keyword === 'EXPOSE') {
        for (const port of instruction.args.trim().split(/\s+/)) {
          const value = port.split('/')[0];
          if (value) stage.exposedPorts.push({ port: value, line: instruction.line });
        }
      } else if (instruction.keyword === 'ENV') {
        for (const [key, value] of pairs(instruction.args)) {
          if (!key) continue;
          stage.env.push({ key, value, line: instruction.line });
        }
      }
    }

    if (stages.length === 0) {
      skipped.push({ manifest: file.manifest, reason: 'no FROM instruction, so the file builds no image' });
      continue;
    }

    analysed.push({ manifest: file.manifest, kind: 'dockerfile' });
    const final = stages[stages.length - 1] as Stage;
    const risks: ContextRisk[] = [];

    if (final.user === null) {
      risks.push({
        kind: 'root-user',
        class: 'privilege',
        severity: 'medium',
        evidence: {
          manifest: file.manifest,
          line: final.line,
          field: 'USER',
          value: 'absent in the final stage',
          note: 'No USER instruction before the final stage ends, so the container runs as the base image’s user — root on most base images.',
          basis: 'inferred',
        },
      });
    } else if (isRoot(final.user.value)) {
      risks.push({
        kind: 'root-user',
        class: 'privilege',
        severity: 'medium',
        evidence: {
          manifest: file.manifest,
          line: final.user.line,
          field: 'USER',
          value: final.user.value,
          note: 'The final stage runs as root.',
          basis: 'direct',
        },
      });
    }

    for (const entry of [...globalArgs, ...stages.flatMap((stage) => stage.args)]) {
      if (!CREDENTIAL_KEY.test(entry.key)) continue;
      const interpolated = entry.value.startsWith('$');
      risks.push({
        kind: 'secret-in-build-arg',
        class: 'secret',
        severity: interpolated || entry.value === '' ? 'low' : 'medium',
        evidence: {
          manifest: file.manifest,
          line: entry.line,
          field: `ARG ${entry.key}`,
          value: entry.value === '' ? '<no default>' : `<redacted, ${entry.value.length} characters>`,
          note: interpolated
            ? 'A build argument is recorded in the image’s history and provenance, and any default written after the substitution is redacted here because it is a working credential.'
            : 'A build argument is recorded in the image’s history and provenance, where `docker history` and the build attestation show it to anyone who pulls the image.',
          basis: 'direct',
        },
      });
    }

    for (const entry of final.env) {
      if (!CREDENTIAL_KEY.test(entry.key) || entry.value.length === 0 || entry.value.startsWith('$')) continue;
      risks.push({
        kind: 'secret-in-image-env',
        class: 'secret',
        severity: 'medium',
        evidence: {
          manifest: file.manifest,
          line: entry.line,
          field: `ENV ${entry.key}`,
          value: `<redacted, ${entry.value.length} characters>`,
          note: 'The value is baked into an image layer, so it ships to every host that runs the image and is readable with `docker inspect`.',
          basis: 'direct',
        },
      });
    }

    buildFiles.push({
      manifest: file.manifest,
      baseImage: final.baseImage || null,
      exposedPorts: final.exposedPorts,
      user: final.user ? { ...final.user, root: isRoot(final.user.value) } : null,
      risks: dedupe(risks),
      serviceIds: [],
    });
  }

  return { buildFiles, analysed, skipped };
}

function isRoot(user: string): boolean {
  const [name] = user.split(':');
  return /^(root|0)$/i.test((name ?? '').trim());
}

/** Instructions with continuations joined and full-line comments dropped. */
function tokenize(text: string): Instruction[] {
  const lines = text.split(/\r?\n/);
  const out: Instruction[] = [];
  let buffer = '';
  let startLine = 0;

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index] ?? '';
    const trimmed = raw.trim();
    if (buffer === '' && (trimmed === '' || trimmed.startsWith('#'))) continue;
    const continued = trimmed.endsWith('\\');
    const part = continued ? trimmed.slice(0, -1) : trimmed;
    if (buffer === '') startLine = index + 1;
    buffer = buffer === '' ? part : `${buffer} ${part}`;
    if (continued) continue;

    const match = /^(\w+)\s+([\s\S]*)$/.exec(buffer.trim());
    if (match) out.push({ keyword: (match[1] as string).toUpperCase(), args: match[2] as string, line: startLine });
    buffer = '';
  }

  if (buffer.trim() !== '') {
    const match = /^(\w+)\s+([\s\S]*)$/.exec(buffer.trim());
    if (match) out.push({ keyword: (match[1] as string).toUpperCase(), args: match[2] as string, line: startLine });
  }
  return out;
}

/** `KEY=value` pairs, keeping values that contain spaces when they are quoted. */
function pairs(args: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  // `ARG NAME` with no default, and the legacy `ENV KEY VALUE` form.
  if (!args.includes('=')) {
    const [name, ...rest] = args.trim().split(/\s+/);
    return name ? [[name, rest.join(' ').trim()]] : [];
  }

  let index = 0;
  while (index < args.length) {
    const rest = args.slice(index);
    const key = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(rest);
    if (!key) {
      index += 1;
      continue;
    }
    const name = key[1] as string;
    let cursor = index + name.length + 1;
    let value = '';
    const quote = args[cursor];
    if (quote === '"' || quote === "'") {
      cursor += 1;
      while (cursor < args.length && args[cursor] !== quote) {
        if (args[cursor] === '\\' && cursor + 1 < args.length) cursor += 1;
        value += args[cursor];
        cursor += 1;
      }
      cursor += 1;
    } else {
      while (cursor < args.length && !/\s/.test(args[cursor] as string)) {
        value += args[cursor];
        cursor += 1;
      }
    }
    out.push([name, value]);
    index = cursor;
  }
  return out;
}

function dedupe(risks: ContextRisk[]): ContextRisk[] {
  const seen = new Set<string>();
  const out: ContextRisk[] = [];
  for (const risk of risks) {
    const key = `${risk.kind}:${risk.evidence.line}:${risk.evidence.field}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(risk);
  }
  return out.sort((left, right) => left.evidence.line - right.evidence.line);
}
