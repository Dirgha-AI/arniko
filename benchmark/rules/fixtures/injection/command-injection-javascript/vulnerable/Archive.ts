import { exec } from 'node:child_process';

export function archive(req: { query: { name: string } }): void {
  exec("tar -czf /srv/out.tgz " + req.query.name);
}
