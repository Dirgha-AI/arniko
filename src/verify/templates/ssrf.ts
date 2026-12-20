/**
 * CWE-918 — server-side request forgery.
 *
 * The harness owns the destination: it starts an HTTP listener on loopback,
 * hands the target a URL pointing at it, and the proof is that the listener
 * received the request. Nothing about the target's intent is inferred from
 * the source.
 *
 * Asymmetry, on purpose: a callback proves, and **no callback is
 * inconclusive**, never a refutation. A URL that was validated, rejected,
 * blocked by the sandbox, or fetched asynchronously after the call returned
 * all look identical from here, and none of them says the code is safe. So
 * the no-callback branch fails untagged, which the verifier reads as
 * `inconclusive`, and only the callback branch carries the proof tag.
 */

import type { ResolvedTarget } from '../types.js';
import {
  callArguments,
  controlTag,
  finishCheck,
  JEST_CONFIG,
  JS_CHECK_HELPER,
  proofTag,
  pyCall,
  PY_ASYNCIO_IMPORT,
  toCommonJs,
  VITEST_CONFIG,
  type TemplateResult,
} from './shared.js';

/**
 * What an outbound HTTP sink looks like. Client entry points only: a bare
 * `request` would also match Flask's inbound request object, and an inbound
 * accessor is the opposite of what this CWE is about.
 */
const HTTP_SINK = /\b(fetch|axios|got|needle|superagent|http\.get|https\.get|http\.request|https\.request|urlopen|requests\.(?:get|post|put|head|request)|session\.(?:get|post|put|head|request)|httpx|aiohttp)\b/i;

/** The one parameter the check may poison, or a refusal. See `xss.ts`. */
function taintedIndex(target: ResolvedTarget): number | null {
  return target.taintedParams.length === 1 ? (target.taintedParams[0] ?? null) : null;
}

export function ssrf(target: ResolvedTarget, runId: string): TemplateResult {
  if (!HTTP_SINK.test(target.sinkCall)) {
    return { unsupported: `the call at line ${target.line} does not look like an outbound HTTP request: ${target.sinkCall}` };
  }
  const index = taintedIndex(target);
  if (index === null) {
    return { unsupported: `the sink at line ${target.line} does not name exactly one tainted parameter (${target.taintedParams.join(', ') || 'none'}), so the URL has no place to go` };
  }
  const token = runId.slice(0, 8);
  const proof = proofTag('CWE-918', 'callback-received');
  const control = controlTag('CWE-918');
  const noCallback =
    'no callback arrived at the loopback listener: the URL was validated, rejected, blocked or fetched after the call returned, so neither a proof nor a refutation is available';

  if (target.framework === 'vitest' || target.framework === 'jest') {
    const body = `import { createServer, get } from 'node:http';
import * as target from '${target.moduleSpecifier}';
${JS_CHECK_HELPER}
const TOKEN = '${token}';

/** A loopback listener the target can reach, and the paths it received. */
const listen = async () => {
  const received = [];
  const server = createServer((request, response) => {
    received.push(request.url ?? '');
    response.end('arniko');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const port = address && typeof address === 'object' ? address.port : 0;
  // Never keep the check alive waiting for a keep-alive connection to drain.
  server.unref();
  return { received, server, port };
};

const stop = (server) => {
  server.closeAllConnections?.();
  server.close();
};

const selfRequest = (url) =>
  new Promise((resolve, reject) => {
    const call = get(url, (response) => {
      response.resume();
      response.on('end', resolve);
    });
    call.on('error', reject);
  });

describe('CWE-918 server-side request forgery', () => {
  it('control: a loopback listener answers a request the check makes itself', async () => {
    const { received, server, port } = await listen();
    let failure = '';
    try {
      await selfRequest(\`http://127.0.0.1:\${port}/control\`);
    } catch (error) {
      failure = String(error);
    } finally {
      stop(server);
    }
    check(failure === '', '${control}', \`the loopback listener did not answer: \${failure}\`);
    check(received.length === 1, '${control}', \`the loopback listener recorded \${received.length} request(s): \${received.join(', ')}\`);
  });

  it('proof: the target does not fetch a URL the harness controls', async () => {
    const { received, server, port } = await listen();
    try {
      await target.${target.symbol}(${callArguments(target.params, index, '`http://127.0.0.1:\${port}/arniko-\${TOKEN}`')});
    } catch {
      // Rejecting the URL is the safe outcome; only the callback counts.
    } finally {
      // Give a fetch the target did not await a moment to land, then stop.
      await new Promise((resolve) => setTimeout(resolve, 500));
      stop(server);
    }
    if (received.length === 0) throw new Error('${noCallback}');
    check(false, '${proof}', \`the target fetched the listener URL: \${received.join(', ')}\`);
  });
});
`;
    const files =
      target.framework === 'vitest'
        ? [
            { path: 'vitest.config.mjs', contents: VITEST_CONFIG({}) },
            { path: 'arniko-proof.test.ts', contents: `import { describe, expect, it } from 'vitest';\n${body}` },
          ]
        : [
            { path: 'jest.config.cjs', contents: JEST_CONFIG({}) },
            { path: 'arniko-proof.test.js', contents: toCommonJs(body) },
          ];
    return finishCheck(
      {
        framework: target.framework,
        files,
        proofAssertion: proof,
        controlAssertion: control,
        description: `calls ${target.symbol} with a loopback URL in '${target.params[index]}' and asserts the harness listener never received a request`,
      },
      2,
    );
  }

  const python = `${target.async ? PY_ASYNCIO_IMPORT : ''}import importlib
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = '${token}'

sys.path.insert(0, '/work/app')
target = importlib.import_module('${target.moduleSpecifier}')


def listen():
    """A loopback listener and the paths it received, in a background thread."""
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'arniko')

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, received, server.server_address[1]


def stop(server):
    server.shutdown()
    server.server_close()


def test_control_a_loopback_listener_answers_the_check():
    server, received, port = listen()
    try:
        urllib.request.urlopen(f'http://127.0.0.1:{port}/control', timeout=5).read()
    except Exception:
        pass
    finally:
        stop(server)
    assert received, '${control}'


def test_proof_the_target_does_not_fetch_a_url_the_harness_controls():
    server, received, port = listen()
    try:
        try:
            ${pyCall(target, "f'http://127.0.0.1:{port}/arniko-{TOKEN}'")}
        except Exception:
            pass
    finally:
        stop(server)
    if not received:
        raise AssertionError('${noCallback}')
    assert False, '${proof}: the target fetched the listener URL: ' + repr(received)
`;
  return finishCheck(
    {
      framework: 'pytest',
      files: [{ path: 'arniko_proof_test.py', contents: python }],
      proofAssertion: proof,
      controlAssertion: control,
      description: `calls ${target.symbol} with a loopback URL in '${target.params[index]}' and asserts the harness listener never received a request`,
    },
    2,
  );
}
