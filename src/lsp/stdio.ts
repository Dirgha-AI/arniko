/**
 * LSP over stdin and stdout.
 *
 * stdout carries framed protocol messages and nothing else. `src/cli.ts` points
 * `process.stdout.write` at stderr before loading this module, as it does for
 * `arniko mcp`, so a banner or an adapter's `console.log` deeper in the import
 * graph cannot corrupt the channel.
 *
 * A frame that cannot be read is logged and the stream continues. Dropping the
 * frame silently would leave a client waiting for a response that never arrives,
 * which from the client's side looks exactly like a hung analysis; exiting on it
 * would take the editor's diagnostics down for the rest of the session.
 */

import { FrameError, FrameReader, frame, type RpcMessage } from './protocol.js';
import { createLanguageServer, type ServerDeps } from './server.js';

export interface StdioDeps extends ServerDeps {
  /** Sends one framed message on the real stdout handle. */
  write: (message: string) => void | Promise<void>;
  log: (message: string) => void;
}

/**
 * Serves until the client closes stdin, then waits for every in-flight request.
 *
 * The wait matters for the same reason it does in `src/mcp/server.ts`: the caller
 * exits the process immediately after this resolves, and a write still queued at
 * that moment reaches the client truncated.
 */
export async function runStdioServer(deps: StdioDeps): Promise<number> {
  const server = createLanguageServer(
    {
      write: (message) => deps.write(frame(message).toString('utf8')),
      log: deps.log,
    },
    deps,
  );
  const reader = new FrameReader();
  const inFlight = new Set<Promise<void>>();

  await new Promise<void>((resolve) => {
    const finish = (): void => resolve();
    process.stdin.on('data', (chunk: Buffer) => {
      let messages: RpcMessage[];
      try {
        messages = reader.push(chunk);
      } catch (error) {
        deps.log(error instanceof FrameError ? error.message : String(error));
        return;
      }
      for (const message of messages) {
        const task = server
          .handle(message)
          .catch((error: unknown) => deps.log(`request failed: ${error instanceof Error ? error.message : String(error)}`))
          .finally(() => inFlight.delete(task));
        inFlight.add(task);
        // `exit` ends the session, and the client that sends it does not always
        // close the pipe first. Waiting for stdin after it would leave the
        // process alive holding an editor's port open.
        if (message.method === 'exit') void task.then(finish);
      }
    });
    process.stdin.on('end', finish);
    process.stdin.on('close', finish);
    process.stdin.resume();
  });

  await Promise.allSettled([...inFlight]);
  server.close();
  return 0;
}
