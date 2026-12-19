"""Loopback-only viewer and command-line JSON export."""
import json
import sys
import os
import re
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
import webbrowser
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from engine import analyze, LIMIT

ROOT = Path(__file__).resolve().parent



class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def reputation(digest):
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        return 400, {'error': 'Invalid SHA-256.'}
    key = os.getenv('VT_API_KEY')
    if not key:
        return 503, {'error': 'Set VT_API_KEY and restart PhishLens to enable lookup.'}
    req = Request('https://www.virustotal.com/api/v3/files/' + digest,
                  headers={'x-apikey': key})
    try:
        with build_opener(NoRedirect()).open(req, timeout=8) as response:
            attrs = json.loads(response.read(4000000))['data']['attributes']
            stats = attrs['last_analysis_stats']
            return 200, {k: int(stats[k]) for k in ('malicious', 'suspicious', 'undetected')}
    except HTTPError as exc:
        message = {404: 'Unknown hash. No verdict available.', 429: 'Lookup quota reached.',
                   401: 'Check your API key.', 403: 'Lookup denied.'}
        return 502, {'error': message.get(exc.code, 'Provider error.')}
    except (OSError, ValueError, KeyError, TypeError):
        return 502, {'error': 'Reputation service unavailable.'}


class Viewer(BaseHTTPRequestHandler):
    timeout = 10

    @property
    def address(self):
        return '%s:%d' % self.server.server_address

    def log_message(self, *args):
        pass

    def send(self, status, obj, mime='application/json'):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy',
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get('Host') != self.address:
            return self.send(403, {})
        static = {'/': ('index.html', 'text/html; charset=utf-8'),
                  '/ui.js': ('ui.js', 'text/javascript'), '/ui.css': ('ui.css', 'text/css')}
        if self.path in static:
            path, mime = static[self.path]
            return self.send(200, (ROOT / path).read_bytes(), mime)
        if self.path in ('/invoice', '/meeting'):
            return self.send(200, analyze((ROOT / 'samples' / (self.path[1:]+'.eml')).read_bytes()))
        self.send(404, {})

    def do_POST(self):
        if (self.path not in ('/analyze', '/reputation') or self.headers.get('Host') != self.address
                or self.headers.get('Origin') != 'http://'+self.address
                or self.headers.get('Content-Type') != 'application/octet-stream'):
            return self.send(403, {})
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= LIMIT:
                return self.send(413, {'error': 'Choose a non-empty EML up to 2 MiB.'})
            if self.path == '/reputation':
                if length != 64:
                    return self.send(400, {'error': 'Invalid digest length.'})
                return self.send(*reputation(self.rfile.read(64).decode('ascii')))
            report = analyze(self.rfile.read(length))
        except Exception:
            return self.send(422, {'error': 'Unsupported message. Check headers, MIME structure and limits.'})
        self.send(200, report)


if __name__ == '__main__':
    if len(sys.argv) > 1:
        with open(sys.argv[1], 'rb') as source:
            print(json.dumps(analyze(source.read(LIMIT+1)), indent=2))
    else:
        for attempt in range(3):
            with ThreadingHTTPServer(('127.0.0.1', 0), Viewer) as server:
                url = 'http://%s:%d/' % server.server_address
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    for path in ('/', '/ui.css', '/ui.js', '/invoice'):
                        conn = HTTPConnection(*server.server_address, timeout=3)
                        try:
                            conn.request('GET', path)
                            response = conn.getresponse()
                            if response.status != 200 or not response.read():
                                raise OSError('Failed check for '+path)
                        finally:
                            conn.close()
                    print('Ready   '+url+'   |   Ctrl+C to stop', flush=True)
                    webbrowser.open(url)
                    while worker.is_alive():
                        worker.join(0.5)
                    break
                except OSError as error:
                    print('Startup check failed', url, error)
                except KeyboardInterrupt:
                    break
                finally:
                    server.shutdown()
        else:
            sys.exit('Local HTTP unavailable. Run app.py samples/invoice.eml for CLI analysis.')

