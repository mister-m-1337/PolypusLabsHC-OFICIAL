"""Consented connection assessment; Python 3.10+, standard library only."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler
from contextlib import contextmanager
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import time

ROOT = Path(__file__).resolve().parent
HOST = os.environ.get('CI_BIND', '127.0.0.1')
PORT = int(os.environ.get('CI_PORT', '8765'))
ORIGIN = os.environ.get('CI_ORIGIN', f'http://127.0.0.1:{PORT}').rstrip('/')
DB = Path(os.environ.get('CI_DB', str(ROOT / 'data' / 'connections.sqlite3')))
TOKEN_FILE = DB.parent / 'admin.token'
ADMIN_TOKEN = os.environ.get('CI_ADMIN_TOKEN', '')
ENABLE_LOOKUP = os.environ.get('CI_ENABLE_IP_LOOKUP') == '1'
TRUSTED_PROXIES = [ipaddress.ip_network(x.strip()) for x in os.environ.get('CI_TRUSTED_PROXIES', '').split(',') if x.strip()]
RETENTION = 86400


@contextmanager
def db():
    DB.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute('''CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL,
        completed INTEGER, revoked INTEGER NOT NULL DEFAULT 0, evidence TEXT)''')
    os.chmod(DB, 0o600)
    con.execute('DELETE FROM sessions WHERE created < ?', (int(time.time()) - RETENTION,))
    con.commit()
    try:
        with con:
            yield con
    finally:
        con.close()


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat() if t is not None else None


def serialize(row):
    status = ('revoked' if row['revoked'] else 'completed' if row['completed'] is not None
              else 'expired' if row['expires'] <= time.time() else 'pending')
    return {'id': row['id'], 'status': status, 'created': utc(row['created']),
            'expires': utc(row['expires']), 'completed': utc(row['completed']),
            'evidence': json.loads(row['evidence']) if row['evidence'] else None}


def observed_ip(peer, forwarded):
    address = ipaddress.ip_address(peer)
    source = 'socket_peer'
    # Only a configured immediate proxy may supply X-Forwarded-For.
    if any(address in net for net in TRUSTED_PROXIES) and forwarded:
        chain = [ipaddress.ip_address(x.strip()) for x in forwarded.split(',')]
        if len(chain) > 16:
            raise ValueError('Proxy chain too long')
        for candidate in reversed(chain):
            if not any(address in net for net in TRUSTED_PROXIES):
                break
            address, source = candidate, 'trusted_proxy_x_forwarded_for'
    return str(address), source


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def lookup_ip(ip):
    """Only a public, server-observed IP; no caller-supplied target or URL."""
    if not ipaddress.ip_address(ip).is_global:
        return {'status': 'unavailable_non_public_ip', 'transmission_attempted': False}
    result = {'status': 'unavailable', 'source': 'ipwho.is', 'transmission_attempted': True}
    try:
        opener = build_opener(ProxyHandler({}), HTTPSHandler(), NoRedirect())
        with opener.open('https://ipwho.is/' + ip + '?fields=success,ip,country,region,city,latitude,longitude,connection', timeout=5) as response:
            raw = response.read(32769)
        if len(raw) > 32768:
            return result
        data = json.loads(raw)
        if data.get('success') is not True or ipaddress.ip_address(data.get('ip', '')) != ipaddress.ip_address(ip):
            return result
        connection = data.get('connection', {})
        if not isinstance(connection, dict):
            return result
        def text(value):
            return value[:256] if isinstance(value, str) else None
        def coordinate(value, bound):
            return value if type(value) in (int, float) and math.isfinite(value) and abs(value) <= bound else None
        result.update(status='available', retrieved_at=utc(time.time()),
                      asn=connection.get('asn') if type(connection.get('asn')) is int else None,
                      isp=text(connection.get('isp')), organization=text(connection.get('org')),
                      geolocation={'country': text(data.get('country')), 'region': text(data.get('region')),
                                   'city': text(data.get('city')), 'latitude': coordinate(data.get('latitude'), 90),
                                   'longitude': coordinate(data.get('longitude'), 180), 'approximate': True})
    except Exception:
        # Never expose upstream responses, stack traces, or secrets to participants.
        pass
    return result


def metadata_valid(value):
    return (isinstance(value, dict) and set(value) == {'user_agent', 'language', 'timezone', 'screen_width', 'screen_height'}
            and all(isinstance(value[k], str) and len(value[k]) <= limit for k, limit in [('user_agent', 2048), ('language', 128), ('timezone', 128)])
            and all(type(value[k]) is int and 0 <= value[k] <= 100000 for k in ['screen_width', 'screen_height']))


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *args):
        pass

    def send_data(self, status, data, mime='application/json; charset=utf-8'):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
        self.send_response(status)
        for key, value in {'Content-Type': mime, 'Content-Length': str(len(data)), 'Cache-Control': 'no-store',
                           'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                           'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
                           'Permissions-Policy': 'geolocation=(), camera=(), microphone=()', 'Connection': 'close'}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def valid_host(self):
        if self.headers.get('Host') != urlsplit(ORIGIN).netloc:
            self.send_data(403, {'error': 'Host inválido.'})
            return False
        return True

    def admin(self):
        if not ADMIN_TOKEN or not secrets.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + ADMIN_TOKEN):
            self.send_data(401, {'error': 'Autenticação do operador obrigatória.'})
            return False
        return True

    def do_GET(self):
        if not self.valid_host():
            return
        path = urlsplit(self.path).path
        assets = {'/': ('index.html', 'text/html; charset=utf-8'), '/app.js': ('app.js', 'application/javascript'), '/style.css': ('style.css', 'text/css')}
        if re.fullmatch(r'/test/[0-9a-f]{32}', path):
            assets[path] = assets['/']
        if path in assets:
            name, mime = assets[path]
            return self.send_data(200, (ROOT / name).read_bytes(), mime)
        if path == '/api/config':
            return self.send_data(200, {'lookup_enabled': ENABLE_LOOKUP, 'retention_hours': 24})
        if path == '/api/sessions':
            if not self.admin():
                return
            with db() as con:
                return self.send_data(200, [serialize(r) for r in con.execute('SELECT * FROM sessions ORDER BY created DESC LIMIT 1000')])
        match = re.fullmatch(r'/api/sessions/([0-9a-f]{32})', path)
        if match:
            with db() as con:
                row = con.execute('SELECT * FROM sessions WHERE id=?', (match[1],)).fetchone()
                if row:
                    # The unguessable link is a capability for this session only.
                    return self.send_data(200, serialize(row))
        return self.send_data(404, {'error': 'Não encontrado.'})

    def do_POST(self):
        if not self.valid_host():
            return
        if self.headers.get('Origin') != ORIGIN or self.headers.get('Content-Type') != 'application/json':
            return self.send_data(403, {'error': 'Origem ou tipo inválido.'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if self.headers.get('Transfer-Encoding') or not 0 < length <= 4096:
                raise ValueError()
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError()
        except (ValueError, UnicodeError, TimeoutError):
            return self.send_data(400, {'error': 'Entrada inválida.'})
        path = urlsplit(self.path).path
        now = int(time.time())
        if path == '/api/sessions':
            if not self.admin():
                return
            ttl = body.get('ttl')
            if set(body) != {'ttl'} or type(ttl) is not int or not 1 <= ttl <= 60:
                return self.send_data(400, {'error': 'Expiração inválida.'})
            with db() as con:
                if con.execute('SELECT count(*) FROM sessions').fetchone()[0] >= 1000:
                    return self.send_data(429, {'error': 'Limite diário de sessões atingido.'})
                sid = secrets.token_hex(16)
                con.execute('INSERT INTO sessions(id,created,expires) VALUES(?,?,?)', (sid, now, now + 60 * ttl))
                result = serialize(con.execute('SELECT * FROM sessions WHERE id=?', (sid,)).fetchone())
            return self.send_data(201, result)
        match = re.fullmatch(r'/api/sessions/([0-9a-f]{32})/(complete|revoke)', path)
        if not match:
            return self.send_data(404, {'error': 'Não encontrado.'})
        sid, action = match.groups()
        with db() as con:
            # Serialize completion/revocation before enrichment to prevent duplicate outbound calls.
            con.execute('BEGIN IMMEDIATE')
            row = con.execute('SELECT * FROM sessions WHERE id=?', (sid,)).fetchone()
            if not row:
                return self.send_data(404, {'error': 'Sessão inexistente.'})
            if action == 'revoke':
                if body != {}:
                    return self.send_data(400, {'error': 'Entrada inválida.'})
                con.execute('UPDATE sessions SET revoked=1,evidence=NULL WHERE id=?', (sid,))
            else:
                if (set(body) != {'consent', 'external_lookup_consent', 'browser_metadata'} or body.get('consent') is not True
                        or type(body.get('external_lookup_consent')) is not bool or not metadata_valid(body.get('browser_metadata'))):
                    return self.send_data(400, {'error': 'Consentimento ou metadados inválidos.'})
                if row['revoked'] or row['completed'] is not None or row['expires'] <= now:
                    return self.send_data(409, {'error': 'Sessão indisponível.'})
                if body['external_lookup_consent'] and not ENABLE_LOOKUP:
                    return self.send_data(400, {'error': 'Consulta externa desabilitada pelo operador.'})
                try:
                    ip, source = observed_ip(self.client_address[0], self.headers.get('X-Forwarded-For'))
                except ValueError:
                    return self.send_data(400, {'error': 'Endereço de proxy inválido.'})
                enrichment = lookup_ip(ip) if body['external_lookup_consent'] else {'status': 'not_requested', 'transmission_attempted': False}
                evidence = {'project': 'Polypus Labs Connection Intelligence', 'version': '0.2.1', 'synthetic': False,
                            'timestamp_utc': utc(now), 'consent': {'collection': True, 'external_lookup': body['external_lookup_consent'], 'notice_version': '0.2.1'},
                            'browser_metadata': body['browser_metadata'], 'browser_metadata_source': 'client_declared_unverified',
                            'network': {'ip': ip, 'source': source, 'is_global': ipaddress.ip_address(ip).is_global, 'enrichment': enrichment},
                            'limitations': ['IP não identifica pessoa ou dispositivo.', 'Geolocalização por IP é aproximada.', 'VPN, CGNAT e crawler não classificados nesta versão.']}
                con.execute('UPDATE sessions SET completed=?,evidence=? WHERE id=?', (now, json.dumps(evidence, allow_nan=False), sid))
            result = serialize(con.execute('SELECT * FROM sessions WHERE id=?', (sid,)).fetchone())
        return self.send_data(200, result)


def initialize():
    global ADMIN_TOKEN
    origin = urlsplit(ORIGIN)
    if origin.scheme not in ('http', 'https') or not origin.netloc or origin.path or origin.query or origin.fragment or origin.username:
        raise ValueError('CI_ORIGIN deve ser uma origem HTTP(S) sem caminho.')
    if origin.scheme != 'https' and origin.hostname not in ('127.0.0.1', 'localhost', '::1'):
        raise ValueError('Uso remoto exige CI_ORIGIN HTTPS e proxy TLS.')
    with db():
        pass
    if not ADMIN_TOKEN:
        if not TOKEN_FILE.exists():
            fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                stream.write(secrets.token_urlsafe(32))
        ADMIN_TOKEN = TOKEN_FILE.read_text().strip()
    if len(ADMIN_TOKEN) < 32:
        raise ValueError('Token administrativo deve ter pelo menos 32 caracteres.')


if __name__ == '__main__':
    initialize()
    print(f'Connection Intelligence: {ORIGIN}; token do operador no arquivo data/admin.token ou CI_ADMIN_TOKEN. Não compartilhe o token.')
    with ThreadingHTTPServer((HOST, PORT), Handler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
