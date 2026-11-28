/**
 * The request driver that runs inside the sandbox.
 *
 * A server is a process, and the sandbox takes one command per container, so the
 * lifecycle lives here rather than in the TypeScript: the driver starts the
 * application, waits for it to answer, drives every finding's payloads against
 * it, snapshots the filesystem around each attempt, and stops it. One container
 * per tree, not one per finding — OWASP Python is 1,230 modules behind one Flask
 * app, and paying a boot per finding would be minutes of wall clock for one
 * number.
 *
 * It reports observations, not verdicts. Whether an observation proves anything
 * is decided by `canary.ts`, in TypeScript, where it is versioned and tested;
 * the driver only answers "what did the application say, and what appeared on
 * disk while it said it".
 *
 * Kept as source rather than a `.py` asset so it travels with the compiled
 * package: nothing has to copy a file next to the build output.
 */

export const REQUEST_DRIVER_SOURCE = String.raw`import glob, http.client, json, os, subprocess, sys, threading, time, urllib.parse

plan = json.load(open(sys.argv[1]))
PORT = int(plan.get('port') or 5000)
APPDIR = os.getcwd()
SERVER_OUT = []
BODY_LIMIT = 20000

for planted in plan.get('plants') or []:
    target = os.path.join(APPDIR, planted['path'])
    parent = os.path.dirname(target)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(target, 'w', encoding='utf-8') as handle:
        handle.write(planted.get('contents') or '')

server = subprocess.Popen(
    [sys.executable, plan['boot']['file']],
    cwd=APPDIR,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    env={**os.environ, 'PYTHONUNBUFFERED': '1', 'FLASK_ENV': 'production'},
)

def pump():
    for line in server.stdout:
        SERVER_OUT.append(line.decode('utf-8', 'replace'))
threading.Thread(target=pump, daemon=True).start()

def request(attempt, timeout):
    conn = http.client.HTTPConnection('127.0.0.1', PORT, timeout=timeout)
    headers = {}
    body = None
    path = attempt['path']
    if attempt.get('query'):
        path = path + ('&' if '?' in path else '?') + urllib.parse.urlencode(attempt['query'])
    if attempt.get('form') is not None:
        body = urllib.parse.urlencode(attempt['form'])
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if attempt.get('cookie'):
        headers['Cookie'] = '; '.join('%s=%s' % (name, value) for name, value in attempt['cookie'].items())
    if attempt.get('header'):
        for name, value in attempt['header'].items():
            headers[name.upper()] = value
    try:
        conn.request(attempt.get('verb') or 'POST', path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.read().decode('utf-8', 'replace')
    finally:
        conn.close()

def snapshot():
    seen = set()
    for root in (APPDIR, '/tmp'):
        for path in glob.iglob(os.path.join(root, '**'), recursive=True):
            if '__pycache__' in path:
                continue
            if root == '/tmp' and path.startswith('/tmp/arniko-request-'):
                continue
            seen.add(path)
    return seen

def answering():
    try:
        status, _ = request({'verb': 'GET', 'path': '/'}, 2)
        return status, None
    except Exception as failure:
        return None, repr(failure)

started = time.time()
booted = False
last_error = None
deadline = time.time() + float(plan.get('bootTimeoutSeconds') or 90)
while time.time() < deadline:
    if server.poll() is not None:
        break
    status, last_error = answering()
    if status is not None and status < 500:
        booted = True
        break
    if status is not None:
        # The application is listening and answering with a server error on the
        # root path. That is a boot: individual cases can still be driven.
        booted = True
        break
    time.sleep(0.25)

results = []
if booted:
    before = snapshot()
    for finding in plan['findings']:
        entry = {'key': finding['key'], 'case': finding['case'], 'attempts': []}
        for attempt in finding['attempts']:
            record = {'id': attempt['id'], 'channel': attempt['channel'], 'name': attempt.get('name') or '', 'payload': attempt.get('payload') or ''}
            try:
                status, body = request(attempt, float(plan.get('requestTimeoutSeconds') or 10))
                after = snapshot()
                record.update({
                    'status': status,
                    'body': body[:BODY_LIMIT],
                    'created': sorted(after - before),
                })
                before = after
            except Exception as failure:
                record.update({'status': None, 'body': '', 'created': [], 'error': repr(failure)})
            entry['attempts'].append(record)
        results.append(entry)

output = {
    'booted': booted,
    'bootSeconds': round(time.time() - started, 3),
    'answered': answering()[0],
    'log': ''.join(SERVER_OUT)[-4000:],
    'error': last_error,
    'results': results,
}
with open(plan['out'], 'w', encoding='utf-8') as handle:
    json.dump(output, handle)

server.terminate()
try:
    server.wait(5)
except Exception:
    server.kill()
`;
