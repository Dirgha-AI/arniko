import { exec } from 'node:child_process';

export function ping(req, res) {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (error, stdout) => {
    res.type('text/plain').send(stdout);
  });
}
