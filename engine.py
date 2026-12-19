"""Offline EML triage. Treat all message content as untrusted data."""
import hashlib
import ipaddress
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

LIMIT = 2 * 1024 * 1024
URL = re.compile(r'https?://[^\s<>"\']{1,2048}', re.I)
IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def host(url):
    try:
        return (urlsplit(url).hostname or '').rstrip('.').lower()
    except ValueError:
        return ''


class Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.label = []
        self.target = ''

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.target = (dict(attrs).get('href') or '').strip()
            self.label = []

    def handle_data(self, data):
        if self.target:
            self.label.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self.target:
            label = ''.join(self.label).strip()
            if URL.match(self.target):
                self.links.append((label, self.target))
            self.target = ''


def analyze(raw):
    if not 0 < len(raw) <= LIMIT:
        raise ValueError('Select a non-empty message up to 2 MiB.')
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not any(key in msg for key in ('From', 'Received', 'To', 'Message-ID')):
        raise ValueError('Missing email headers. Export the original message as EML.')
    findings = {}
    warnings = []
    files = []
    urls = {}
    ips = set()

    def flag(rule, points, evidence):
        findings.setdefault(rule, dict(rule=rule, points=points, evidence=evidence))

    headers = {k: str(msg.get(k, '')) for k in
               ('Subject', 'From', 'Reply-To', 'Return-Path', 'Date', 'Message-ID')}
    sender, reply = [parseaddr(headers[k])[1].lower().split('@')[-1]
                     for k in ('From', 'Reply-To')]
    if len(msg.get_all('From', [])) != 1:
        warnings.append('Missing or multiple From headers.')
    if sender and reply and sender != reply:
        flag('Reply address uses another domain', 15, f'{sender} → {reply}')
    results = msg.get_all('Authentication-Results', [])
    if len(results) > 1:
        warnings.append('Multiple Authentication-Results headers. Only the first was parsed.')
    auth = {}
    for method, points in [('spf', 10), ('dkim', 10), ('dmarc', 25)]:
        match = re.search(r'\b'+method+r'\s*=\s*([a-z]+)', str(results[0]) if results else '', re.I)
        value = match[1].lower() if match else 'unknown'
        auth[method] = value
        if value == 'fail':
            flag(method.upper()+' failure reported', points, str(results[0])[:300])

    def collect_ips(data):
        for candidate in IP.findall(data):
            try:
                ips.add(str(ipaddress.IPv4Address(candidate)))
            except ValueError:
                pass

    for hop in msg.get_all('Received', []):
        collect_ips(str(hop))
    for index, part in enumerate(msg.walk()):
        if index >= 150:
            raise ValueError('Too many MIME parts.')
        if part.is_multipart():
            if part.get_content_maintype() == 'message':
                raise ValueError('Nested messages require separate review.')
            continue
        name = part.get_filename()
        if name or part.is_attachment():
            data = part.get_payload(decode=True) or b''
            name = name or '(unnamed)'
            files.append(dict(name=name, size=len(data), mime=part.get_content_type(),
                              sha256=hashlib.sha256(data).hexdigest()))
            if name.lower().rstrip(' .').endswith(('.exe', '.js', '.vbs', '.scr', '.lnk', '.ps1', '.hta')):
                flag('Executable or script extension', 30, name)
            continue
        if part.get_content_type() not in ('text/plain', 'text/html'):
            warnings.append('Skipped '+part.get_content_type())
            continue
        body = part.get_content()
        collect_ips(body)
        parser = Anchors()
        if part.get_content_type() == 'text/html':
            parser.feed(body)
            parser.close()
        for label, target in parser.links:
            shown, real = host(label), host(target)
            if shown and real and shown != real:
                flag('Displayed link differs from destination', 30, f'{shown} → {real}')
        for target in URL.findall(body) + [t for _, t in parser.links]:
            target = target.rstrip('.,);')
            domain = host(target)
            if not domain:
                continue
            if len(urls) >= 250:
                raise ValueError('Too many URLs for interactive review.')
            urls[target] = domain
            try:
                ipaddress.ip_address(domain)
                flag('Numeric link destination', 15, domain)
            except ValueError:
                pass
            if 'xn--' in domain:
                flag('Internationalized domain needs review', 5, domain)
            if urlsplit(target).username is not None:
                flag('Link includes user information', 15, domain)
    if msg.defects:
        warnings.append('Malformed MIME structure. Findings may be incomplete.')
    score = min(100, sum(f['points'] for f in findings.values()))
    actions = []
    if score >= 60:
        actions.append('Hold the message for review. Confirm the request through a known contact.')
    if 'Displayed link differs from destination' in findings:
        actions.append('Compare the actual destination with approved domains. Check proxy logs for visits.')
    if 'Reply address uses another domain' in findings:
        actions.append('Check whether the sender uses an authorized external reply service.')
    if any(value != 'pass' for value in auth.values()):
        actions.append('Confirm authentication results against receiving gateway logs.')
    if files:
        actions.append('Compare attachment hashes with approved threat intelligence before opening files.')
    if not actions:
        actions.append('Confirm that the sender and request are expected. Review any unusual payment or login requests.')
    return dict(actions=actions, headers=headers, auth=auth, score=score,
                priority='High' if score >= 60 else 'Review' if score >= 25 else 'Low',
                findings=list(findings.values()), urls=list(urls), ips=sorted(ips),
                files=files, warnings=warnings, sha256=hashlib.sha256(raw).hexdigest())

