import { execFile } from 'node:child_process';

export function archive(req: { query: { name: string } }): void {
  execFile("tar", ["-czf", "/srv/out.tgz", req.query.name]);
}
