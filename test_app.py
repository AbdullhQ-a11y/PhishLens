import json
import threading
import unittest
from http.client import HTTPConnection
from app import Viewer, ThreadingHTTPServer, ROOT
from engine import analyze, LIMIT

invoice = (ROOT / 'samples/invoice.eml').read_bytes()
meeting = (ROOT / 'samples/meeting.eml').read_bytes()


class Analysis(unittest.TestCase):
    def test_invoice(self):
        report = analyze(invoice)
        self.assertEqual(report['score'], 80)
        self.assertEqual(report['ips'], ['192.0.2.44'])
        self.assertEqual(report['files'][0]['name'], 'notes.txt')

    def test_low(self):
        self.assertEqual(analyze(meeting)['priority'], 'Low')

    def test_missing_auth(self):
        report = analyze(b'From: a@example.org\n\nText')
        self.assertEqual(report['score'], 0)
        self.assertEqual(report['auth']['spf'], 'unknown')

    def test_duplicate_rule(self):
        self.assertEqual(analyze(meeting + b' http://192.0.2.1' * 3)['score'], 15)

    def test_invalid(self):
        for data in (b'', b'not mail', b'x'*(LIMIT+1)):
            with self.assertRaises(ValueError):
                analyze(data)

    def test_cap(self):
        self.assertEqual(analyze(invoice.replace(b'notes.txt', b'notes.js'))['score'], 100)

    def test_http(self):
        with ThreadingHTTPServer(('127.0.0.1', 0), Viewer) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                client = HTTPConnection(*server.server_address, timeout=4)
                ADDRESS = "%s:%d" % server.server_address
                headers = {'Host': ADDRESS, 'Content-Type': 'application/octet-stream'}
                client.request('POST', '/analyze', invoice, headers)
                self.assertEqual(client.getresponse().status, 403)
                headers['Origin'] = 'http://' + ADDRESS
                client.request('POST', '/analyze', invoice, headers)
                self.assertEqual(json.load(client.getresponse())['score'], 80)
                for path in ('/', '/ui.js', '/ui.css', '/meeting', '/invoice'):
                    client.request('GET', path, headers=headers)
                    self.assertEqual(client.getresponse().status, 200)
                client.close()
            finally:
                server.shutdown()

