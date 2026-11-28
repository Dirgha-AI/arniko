'''
Fixture for the request-level proof.

One route per CWE family, each in a vulnerable and a safe variant, in the shape
the harness has to drive: a Flask handler that reads an ambient request and
passes the value to a sink. The safe variants do the same work without letting
the value reach the sink, so a driver that reports `proven` for them is wrong and
a canary that cannot tell them apart fails the test.

The SQL route seeds a USERS table with a `User01` row on boot, which is what the
SQL canary looks for: a row the query's own predicate excludes.
'''

import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

FILES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'files')
USERS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'users.db')


def seed():
    con = sqlite3.connect(USERS)
    con.executescript(
        """
        DROP TABLE IF EXISTS USERS;
        CREATE TABLE USERS (username varchar(50), password varchar(50));
        INSERT INTO USERS (username, password) VALUES ('User01', 'P455w0rd');
        INSERT INTO USERS (username, password) VALUES ('foo', 'bar');
        """
    )
    con.commit()
    con.close()


@app.route('/cmdi/vulnerable', methods=['POST'])
def cmdi_vulnerable():
    bar = request.form.get('BenchmarkTest99001') or ''
    proc = subprocess.run(f'echo {bar}', shell=True, capture_output=True, encoding='utf-8')
    return proc.stdout


@app.route('/cmdi/safe', methods=['POST'])
def cmdi_safe():
    bar = request.form.get('BenchmarkTest99002') or ''
    proc = subprocess.run(['echo', bar], shell=False, capture_output=True, encoding='utf-8')
    return proc.stdout


@app.route('/sqli/vulnerable', methods=['POST'])
def sqli_vulnerable():
    bar = request.form.get('BenchmarkTest99003') or ''
    con = sqlite3.connect(USERS)
    cur = con.cursor()
    sql = f"SELECT username from USERS where password = '{bar}'"
    cur.execute(sql)
    rows = cur.fetchall()
    con.close()
    # The query is echoed, as the OWASP Python suite echoes it: without that a
    # refutation could not show the payload ever reached the statement.
    return f'results for {sql}: ' + ' '.join(str(row[0]) for row in rows)


@app.route('/sqli/safe', methods=['POST'])
def sqli_safe():
    bar = request.form.get('BenchmarkTest99004') or ''
    con = sqlite3.connect(USERS)
    cur = con.cursor()
    sql = 'SELECT username from USERS where password = ?'
    cur.execute(sql, (bar,))
    rows = cur.fetchall()
    con.close()
    return f'results for {sql} with {[bar]}: ' + ' '.join(str(row[0]) for row in rows)


@app.route('/pathtraver/vulnerable', methods=['POST'])
def pathtraver_vulnerable():
    bar = request.cookies.get('BenchmarkTest99005') or 'FileName'
    try:
        with open(os.path.join(FILES, bar), 'r', encoding='utf-8') as handle:
            body = handle.read()
        return f'read {bar}: {body}'
    except OSError:
        return f'could not read {bar}'


@app.route('/pathtraver/safe', methods=['POST'])
def pathtraver_safe():
    bar = os.path.basename(request.args.get('BenchmarkTest99006') or 'FileName')
    try:
        with open(os.path.join(FILES, bar), 'r', encoding='utf-8') as handle:
            body = handle.read()
        return f'read {bar}: {body}'
    except OSError:
        return f'could not read {bar}'


@app.route('/xss/vulnerable', methods=['GET'])
def xss_vulnerable():
    bar = request.args.get('BenchmarkTest99007') or ''
    return f'<p>value: {bar}</p>'


@app.route('/xss/safe', methods=['GET'])
def xss_safe():
    from markupsafe import escape

    bar = request.args.get('BenchmarkTest99008') or ''
    return f'<p>value: {escape(bar)}</p>'


@app.route('/')
def index():
    return 'ok'


if __name__ == '__main__':
    seed()
    app.run(port=5099)
