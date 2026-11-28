import { unserialize } from 'php-serialize';

export function restore(req: { body: { state: string } }): unknown {
  return unserialize(req.body.state);
}
