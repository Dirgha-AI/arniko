#!/usr/bin/env node
// A fake agent CLI for `tests/adapters`. It never touches the network.
//
// The scenario is chosen by ARNIKO_FAKE_AGENT_SCENARIO. Every invocation appends
// its argv to ARNIKO_FAKE_AGENT_CAPTURE, so a test can prove the prompt never
// became an argument. The stdin bytes are written to `<capture>.stdin`.

import { appendFileSync, writeFileSync } from 'node:fs';

const scenario = process.env.ARNIKO_FAKE_AGENT_SCENARIO ?? 'ok';
const capture = process.env.ARNIKO_FAKE_AGENT_CAPTURE ?? '';
const marker = process.env.ARNIKO_FAKE_AGENT_MARKER ?? '';
const echo = process.env.ARNIKO_FAKE_AGENT_ECHO === '1';
const args = process.argv.slice(2);

// The capture and marker files are a convenience for the host-sandbox tests.
// When the fake runs inside a real sandbox the host is read-only, so a write
// there fails; the run itself must still behave. The echo event is the
// sandbox-safe record of what the child received.
function record(run) {
  try {
    run();
  } catch {
    // A read-only sandbox is the expected case on a real host.
  }
}

record(() => {
  if (marker) appendFileSync(marker, `${process.argv.slice(2).join(' ')}\n`);
  if (capture) appendFileSync(capture, `${JSON.stringify({ args })}\n`);
});

function readStdin() {
  return new Promise((resolve) => {
    let text = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      text += chunk;
    });
    process.stdin.on('end', () => resolve(text));
  });
}

function event(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

if (args.includes('--version')) {
  if (scenario === 'no-version') {
    process.stderr.write('codex: cannot start (missing runtime)\n');
    process.exit(1);
  }
  process.stdout.write('codex-cli 9.9.9\n');
  process.exit(0);
}

if (scenario === 'hang') {
  setInterval(() => {}, 1_000);
} else {
  const prompt = await readStdin();
  record(() => {
    if (capture) writeFileSync(`${capture}.stdin`, prompt);
  });
  if (echo) event({ type: 'echo', args, stdin: prompt });

  switch (scenario) {
    case 'ok':
      event({ type: 'thread.started', thread_id: 'thread-1' });
      event({ type: 'turn.started' });
      process.stderr.write('progress: reading repository\n');
      event({ type: 'item.completed', item: { id: 'item-1', type: 'agent_message', text: 'Repo contains 2 risky areas.' } });
      event({ type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } });
      break;
    case 'two-messages':
      event({ type: 'item.completed', item: { type: 'agent_message', text: 'first answer' } });
      event({ type: 'item.completed', item: { type: 'agent_message', text: 'second answer' } });
      event({ type: 'turn.completed' });
      break;
    case 'turn-failed':
      event({ type: 'turn.started' });
      event({ type: 'turn.failed', error: { message: 'model refused the request' } });
      break;
    case 'error-event':
      event({ type: 'error', message: 'stream interrupted' });
      event({ type: 'turn.completed' });
      break;
    case 'no-terminal':
      event({ type: 'turn.started' });
      break;
    case 'garbage':
      process.stdout.write('not json\n');
      break;
    case 'silent':
      break;
    case 'nonzero':
      event({ type: 'turn.completed' });
      process.stderr.write('agent exited badly\n');
      process.exitCode = 3;
      break;
    case 'huge':
      process.stdout.write('x'.repeat(4_096));
      break;
    default:
      process.stderr.write(`unknown fake scenario: ${scenario}\n`);
      process.exitCode = 2;
  }
}
