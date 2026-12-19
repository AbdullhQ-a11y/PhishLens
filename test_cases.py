import json
import os
import unittest
from unittest.mock import patch
from app import reputation
from engine import analyze
from test_app import invoice, meeting


class Cases(unittest.TestCase):
    def test_conflicting_headers(self):
        case = analyze(b'Authentication-Results: other.example; spf=pass\n' + invoice)
        self.assertTrue(case['warnings'])
        self.assertEqual(case['auth']['dmarc'], 'unknown')

    def test_plaintext(self):
        case = analyze(b'From: admin@example.org\n\nPlain message')
        self.assertEqual(case['urls'], [])
        self.assertIn('gateway', case['actions'][0])

    def test_recommendations(self):
        self.assertIn('Hold', analyze(invoice)['actions'][0])
        self.assertNotIn('Hold', analyze(meeting)['actions'][0])

    def test_review_threshold(self):
        case = analyze(meeting.replace(b'dmarc=pass', b'dmarc=fail'))
        self.assertEqual(case['priority'], 'Review')

    @patch('app.build_opener')
    def test_no_key_or_bad_hash(self, opener):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(reputation('a'*64)[0], 503)
            self.assertEqual(reputation('../message')[0], 400)
        opener.assert_not_called()

    @patch.dict(os.environ, {'VT_API_KEY': 'test'})
    @patch('app.build_opener')
    def test_hash_only(self, opener):
        stats = dict(malicious=2, suspicious=1, undetected=34)
        response = opener.return_value.open.return_value.__enter__.return_value
        response.read.return_value = json.dumps({'data': {'attributes': {'last_analysis_stats': stats}}})
        self.assertEqual(reputation('a'*64), (200, stats))
        req = opener.return_value.open.call_args.args[0]
        self.assertIsNone(req.data)
        self.assertEqual(req.full_url, 'https://www.virustotal.com/api/v3/files/'+'a'*64)

class PublishedExamples(unittest.TestCase):
    def test_invoice_export_matches_fixture(self):
        from app import ROOT
        report = json.loads((ROOT / 'docs/invoice.json').read_bytes())
        self.assertTrue(report.pop('reviewedAt'))
        self.assertEqual(report, analyze(invoice))

    def test_imported_review(self):
        from app import ROOT
        case = analyze((ROOT / 'samples/review.eml').read_bytes())
        self.assertEqual((case['score'], case['priority']), (25, 'Review'))
