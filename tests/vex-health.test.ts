/**
 * `/health` must describe the engine that actually loaded. The product is called hybrid, so the
 * label may only carry the Rust half when the napi addon dlopens in this process.
 */

import { beforeAll, expect, it } from 'vitest';
import type { Hono } from 'hono';
import { probeVexEngine } from '../src/vex/index.js';
import type { ApiEnv } from '../src/auth/types.js';

// The app is typed with the authenticated environment every /api/* handler
// runs in; /health itself is unauthenticated.
let app: Hono<ApiEnv>;

beforeAll(async () => {
  ({ app } = await import('../src/server.js'));
});

it('reports rust in the engine label only when the native addon loads', async () => {
  const response = await app.request('/health');
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    engine: string;
    engine_detail: { rust_vex: Record<string, unknown>; lokahi_wasm: boolean };
  };

  expect(body.engine).toContain('typescript');

  const status = probeVexEngine();
  if (!status.available) {
    expect(body.engine).not.toContain('rust');
    expect(body.engine_detail.rust_vex.available).toBe(false);
    expect(body.engine_detail.rust_vex.hint).toContain('pnpm build:native');
    return;
  }

  expect(body.engine).toContain(`rust-dtrack-rs@${status.engine.engine_version}`);
  expect(body.engine_detail.rust_vex.engine).toBe(status.path);
});
