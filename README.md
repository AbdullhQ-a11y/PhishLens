# PhishLens 1.2

PhishLens turns a raw email into a short investigation report. Follow each score back to the header, link or attachment that triggered it. The Python analyzer runs locally with no third-party dependencies.

[Arabic guide](GUIDE-AR.md) · [Sample PDF](docs/invoice.pdf) · [Sample JSON](docs/invoice.json) · [Full PNG](docs/invoice.png)

## Why did the invoice score 80?

A message claiming to come from Finance displays an office.example link. Its actual destination is portal.example.invalid. Replies go to outside.example. A reported DKIM pass does not resolve either discrepancy.

| Finding | Points | Analyst follow-up |
| --- | ---: | --- |
| Link text and destination disagree | 30 | Check destination against approved domains and review proxy logs. |
| Reported DMARC failure | 25 | Check alignment in trusted gateway logs. |
| Reply domain differs | 15 | Confirm any external billing service through a known contact. |
| Reported SPF failure | 10 | Check the envelope sender and forwarding path. |

**Disposition** · Hold for review. The score prioritizes investigation and does not represent a probability of fraud.

<details open>
<summary>Real export from the synthetic invoice case in Microsoft Edge</summary>

![PhishLens dark report showing four findings, headers, and an attachment hash](docs/invoice.png)

</details>

## Run in two minutes

Use Python 3.11 or newer. Extract the entire archive first. Double-click Start.cmd on Windows or run the following from the project directory.

~~~sh
python3 app.py
~~~

On Windows use py -3 in place of python3. Keep the terminal open. The launcher checks a free loopback port and opens your browser. If needed, copy the URL after Ready. Opening index.html directly skips the analyzer. Stop with Ctrl+C.

## Reproduce the browser checks

| Action | Expected | Observed in Edge |
| --- | --- | --- |
| Select Invoice | High | 80/100 |
| Select Meeting | Low | 0/100 |
| Import samples/review.eml via Import .eml | Review | 25/100 |
| Export Invoice in dark mode | PNG and JSON | Both saved, JSON matched the analyzer |
| Print Invoice with Save as PDF | A4 report | One page |

The third case was imported as a separate file before inclusion here. These synthetic fixtures test behavior, not detection accuracy. JSON contains original URLs. Keep real cases private.

~~~sh
python3 app.py samples/review.eml
python3 -m unittest -v
~~~

## How it works

1. engine.py parses MIME bytes and extracts headers, HTTP(S) strings, IPv4 candidates and SHA-256 hashes of decoded attachments.
2. Each rule contributes once. Additional weights cover DKIM failure (10), script or executable extensions (30), numeric hosts (15), URL user information (15) and punycode (5).
3. The sum is capped at 100. Low spans 0–24, Review 25–59 and High 60–100. Recommendations reflect the evidence.
4. app.py serves the loopback interface. ui.js displays message fields as text and defangs visible indicator URLs. Save PNG captures the local report without the optional reputation section.

## Optional VirusTotal lookup

Set VT_API_KEY in the process environment before launching. Never commit the key. Check hash asks before sending a selected SHA-256 to the [VirusTotal file report API](https://docs.virustotal.com/reference/file-info). A hash can reveal possession of a file. Use only authorized samples. No email or attachment bytes are uploaded. Results do not affect scoring. Tests use mocked responses.

## Limits

The first Authentication-Results header is untrusted. No DNS checks or signature verification occur. URL extraction can include labels or miss obfuscated links. Legitimate services can use different reply domains. No archive inspection or automatic remediation. Limits include 2 MiB, 150 MIME parts and 250 URL entries. Use for local training only.
