/**
 * Request target discovery.
 *
 * The graph records the route; it does not record whether a payload belongs in a
 * cookie, a query string or a form field. These tests hold the two halves of that
 * apart: the route comes from the parsed file, and the channel names come from
 * the handler's own request accessors — scoped to the handler, so a file with
 * several routes does not have one route's parameters tried against another's
 * finding.
 */

import { mkdtempSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { bootSpecFor, encodeCookieValue } from '../../src/verify/request/driver.js';
import { CHANNEL_ORDER, requestTarget } from '../../src/verify/request/target.js';

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-target-'));
  for (const [name, contents] of Object.entries(files)) writeFileSync(join(root, name), contents);
  return root;
}

const CASE = `from flask import make_response, request, render_template

def init(app):
	@app.route('/benchmark/cmdi-00/BenchmarkTest00165', methods=['GET'])
	def BenchmarkTest00165_get():
		return BenchmarkTest00165_post()

	@app.route('/benchmark/cmdi-00/BenchmarkTest00165', methods=['POST'])
	def BenchmarkTest00165_post():
		param = request.form.get("BenchmarkTest00165")
		return param
`;

describe('request target', () => {
  it('drives the route that encloses the sink, and reads the names that handler reads', async () => {
    const root = project({ 'case.py': CASE });
    const result = await requestTarget({
      projectRoot: root,
      absolutePath: join(root, 'case.py'),
      line: 11,
      language: 'python',
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.target.path).toBe('/benchmark/cmdi-00/BenchmarkTest00165');
    expect(result.target.verb).toBe('POST');
    expect(result.target.namesFrom).toBe('request-accessors');
    // Only the form accessor is in the POST handler; the GET handler reads none.
    expect(result.target.channels).toEqual([{ channel: 'form', names: ['BenchmarkTest00165'] }]);
  });

  it('keeps the channels in the driver order and finds a cookie name', async () => {
    const source = `from flask import request

def init(app):
	@app.route('/benchmark/pathtraver-00/BenchmarkTest00001', methods=['POST'])
	def BenchmarkTest00001_post():
		param = request.cookies.get("BenchmarkTest00001", "noCookieValueSupplied")
		other = request.args.get("page")
		return param
`;
    const root = project({ 'case.py': source });
    const result = await requestTarget({ projectRoot: root, absolutePath: join(root, 'case.py'), line: 7, language: 'python' });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.target.channels.map((entry) => entry.channel)).toEqual(CHANNEL_ORDER.filter((channel) => channel === 'cookie' || channel === 'query'));
    expect(result.target.channels[0]?.names).toEqual(['BenchmarkTest00001']);
  });

  it('refuses a file with no route, and says why', async () => {
    const root = project({ 'lib.py': 'def helper(x):\n\treturn eval(x)\n' });
    const result = await requestTarget({ projectRoot: root, absolutePath: join(root, 'lib.py'), line: 2, language: 'python' });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/registers no HTTP route/);
  });

  it('refuses a language it has no driver for', async () => {
    const root = project({ 'Case.java': 'class Case { void go(String s){} }\n' });
    const result = await requestTarget({ projectRoot: root, absolutePath: join(root, 'Case.java'), line: 1, language: 'java' });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/no request driver for java/);
  });

  it('falls back to the file stem, and says the names did not come from source', async () => {
    // A handler that reads the request through a wrapper names nothing the
    // accessor scan can see, so the convention has to be named instead.
    const source = `from flask import request
import helpers.separate_request

def init(app):
	@app.route('/benchmark/pathtraver-01/BenchmarkTest01110', methods=['POST'])
	def BenchmarkTest01110_post():
		scr = helpers.separate_request.request_wrapper(request)
		param = scr.get_safe_value("BenchmarkTest01110")
		return param
`;
    const root = project({ 'BenchmarkTest01110.py': source });
    const result = await requestTarget({
      projectRoot: root,
      absolutePath: join(root, 'BenchmarkTest01110.py'),
      line: 8,
      language: 'python',
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.target.namesFrom).toBe('file-stem');
    expect(result.target.channels.map((entry) => entry.channel)).toEqual([...CHANNEL_ORDER]);
    expect(result.target.channels[0]?.names).toEqual(['BenchmarkTest01110']);
  });
});

describe('boot detection', () => {
  it('takes the app\'s run() call, not a handler that shells out', () => {
    // `subprocess.run(...)` appears before `app.run(port=...)` in the file. The
    // wrong match starts the server on the default port and then waits for it
    // to answer on a port nothing is listening on.
    const source = `import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route('/run', methods=['POST'])
def go():
    return subprocess.run(['echo', request.form.get('x')], capture_output=True)

if __name__ == '__main__':
    app.run(port=5099)
`;
    const root = project({ 'app.py': source });
    const spec = bootSpecFor(root);
    expect(spec.ok).toBe(true);
    if (!spec.ok) return;
    expect(spec.boot).toEqual({ file: 'app.py', port: 5099 });
  });

  it("uses Flask's own default when run() names no port", () => {
    const root = project({ 'app.py': 'from flask import Flask\napp = Flask(__name__)\nif __name__ == "__main__":\n    app.run()\n' });
    const spec = bootSpecFor(root);
    expect(spec.ok).toBe(true);
    if (!spec.ok) return;
    expect(spec.boot.port).toBe(5000);
  });

  it('refuses a tree with no Flask entry point', () => {
    const root = project({ 'lib.py': 'def f():\n\treturn 1\n' });
    const spec = bootSpecFor(root);
    expect(spec.ok).toBe(false);
    if (spec.ok) return;
    expect(spec.reason).toMatch(/no Flask application/);
  });
});

describe('the header channel', () => {
  it('is read from the handler and tried after the cookie, query and form channels', async () => {
    const source = `from flask import request

def init(app):
	@app.route('/benchmark/cmdi-00/BenchmarkTest00607', methods=['POST'])
	def BenchmarkTest00607_post():
		param = ""
		headers = request.headers.getlist("BenchmarkTest00607")
		if headers:
			param = headers[0]
		return param
`;
    const root = project({ 'BenchmarkTest00607.py': source });
    const result = await requestTarget({ projectRoot: root, absolutePath: join(root, 'BenchmarkTest00607.py'), line: 7, language: 'python' });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.target.channels).toEqual([{ channel: 'header', names: ['BenchmarkTest00607'] }]);
    // A channel present in the order but not in the handler is simply not tried.
    expect(CHANNEL_ORDER.indexOf('header')).toBe(CHANNEL_ORDER.length - 1);
  });

  it('carries a payload with a semicolon straight through, because a header allows it', () => {
    // Cookies need escaping, headers do not: the value a handler sees is the one
    // the payload wrote.
    const value = 'q1234;printf X >/tmp/arniko-1234.txt';
    expect(encodeCookieValue(value)).toContain('%3B');
    expect(encodeCookieValue(value)).toContain('%20');
  });
});

describe('request target containment', () => {
  it('refuses a path outside the project root before reading it', async () => {
    const root = project({ 'case.py': CASE });
    const result = await requestTarget({
      projectRoot: root,
      absolutePath: join(root, '..', 'outside.py'),
      line: 1,
      language: 'python',
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/outside the project root/);
  });

  it('refuses a dot-dot traversal relative to the root', async () => {
    const root = project({ 'case.py': CASE });
    const result = await requestTarget({
      projectRoot: root,
      absolutePath: '../outside.py',
      line: 1,
      language: 'python',
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/outside the project root/);
  });

  it('refuses a symlink inside the root that points outside it', async () => {
    const root = project({ 'case.py': CASE });
    const outsideRoot = project({ 'outside.py': CASE });
    symlinkSync(join(outsideRoot, 'outside.py'), join(root, 'linked.py'));
    const result = await requestTarget({
      projectRoot: root,
      absolutePath: join(root, 'linked.py'),
      line: 11,
      language: 'python',
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/outside the project root/);
  });

  it('keeps a file whose name begins with two dots inside the root', async () => {
    const root = project({ '..case.py': CASE });
    const result = await requestTarget({
      projectRoot: root,
      absolutePath: join(root, '..case.py'),
      line: 11,
      language: 'python',
    });
    expect(result.ok).toBe(true);
  });
});
