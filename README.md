# Passive Web Scanner

An educational Python tool that reviews a page's HTTPS transport, HTTP security headers and cookie attributes. Each finding includes the observation and a practical next step, with terminal, JSON and standalone HTML output.

Built as a cybersecurity portfolio project by Yug Mistry, an Ohio State CSE student. The idea was inspired by project **#34: Passive web scanner** in [kurogai/100-redteam-projects](https://github.com/kurogai/100-redteam-projects). This implementation is original and was developed with AI assistance. Findings need manual interpretation.

## What it checks

| Area | Checks |
| --- | --- |
| Transport | HTTP vs HTTPS, certificate verification and negotiated TLS version |
| Redirects | Exact-host scope, redirect loops, hop limits and HTTPS downgrade blocking |
| Security headers | HSTS, `X-Content-Type-Options`, enforced CSP, framing controls and Referrer-Policy |
| Cookies | `Secure`, `HttpOnly`, explicit `SameSite`, `SameSite=None`/`Secure` pairing and cookie-prefix constraints |
| Reporting | Evidence, recommendations, response chain, check counts and completion status |

**Response-only** means the tool sends ordinary GET requests and analyzes response metadata. It is not a network-passive sniffer. It does not crawl, guess paths, submit forms, authenticate, execute JavaScript or send exploit payloads. Use it on sites you own or are authorized to assess.

## Quick start in VS Code on Windows

Requires **Python 3.10 or newer**. There are no runtime packages to install.

Open the repository folder in VS Code, then open **Terminal > New Terminal**. If you already cloned the repository while it was empty, first run:

```powershell
git pull origin main
py --version
py -m passive_web_scanner --help
```

If `py` is unavailable but `python` works, replace `py` with `python` in the commands below. On macOS/Linux, use `python3`.

### Try the local demonstration

In the first terminal, leave the demo server running:

```powershell
py demo_site.py
```

In a **second terminal** opened in the same repository folder:

```powershell
py -m passive_web_scanner http://127.0.0.1:8000/weak --json reports/weak.json --html reports/weak.html
py -m passive_web_scanner http://127.0.0.1:8000/hardened --json reports/hardened.json --html reports/hardened.html
```

Open `reports/weak.html` and `reports/hardened.html` in a browser to compare the findings. Stop the demonstration with **Ctrl+C** in the first terminal.

Generated samples are also included: [weaker response (JSON)](examples/weak.json), [stronger response (JSON)](examples/hardened.json), and [an HTML report](examples/weak.html). Download the HTML file or open its local copy to view the formatted report. The example fixture produces **8 REVIEW items** for `/weak` and **1 REVIEW item** for `/hardened`; that remaining item is intentional local HTTP.

The demo has weaker and stronger **header configurations**, not vulnerable exploit targets. Both run on local HTTP, so the transport review remains and HSTS is skipped. The synthetic cookies are for inspecting attributes, not a working login. Stronger headers do not make the whole application secure.

Other demo paths:

| Path | Behavior |
| --- | --- |
| `/redirect` | Redirects to `/hardened` and sets a separate intermediate cookie |
| `/api` | Returns JSON; HTML-specific checks are skipped |
| `/loop` | Demonstrates redirect-loop handling |
| `/outside` | Proposes a different-host redirect; the scanner stops before contacting that host |

## Scan a site you own

```powershell
py -m passive_web_scanner https://your-domain.example --html reports/site.html --json reports/site.json
```

The hostname in the starting URL defines the initial scope. If your site redirects to a different hostname, explicitly add that exact hostname:

```powershell
py -m passive_web_scanner https://your-domain.example --allow-host www.your-domain.example
```

The `.example` names above are placeholders; replace them with your authorized target. Additional hosts are opt-in, not a wildcard. Same-host port changes and HTTP-to-HTTPS redirects are permitted. HTTPS-to-HTTP redirects are stopped. Requests do not replay server-set cookies, send browser cookies or follow environment proxy settings.

### Options and exit codes

```text
--timeout SECONDS       Per-socket timeout, greater than 0 and at most 60; default 5
--max-redirects N       0-10 redirects; default 5
--allow-host HOST       Additional exact redirect hostname; repeat as needed
--ca-file PATH          Trust a private lab's PEM CA in addition to normal TLS checks
--json PATH             Save a JSON report
--html PATH             Save a self-contained HTML report
--fail-on-review        Exit 1 when a completed scan has REVIEW items
--version               Show version
```

Exit **0**: response inspection completed, even if manual-review items exist. Exit **1**: completed with review items and `--fail-on-review` was supplied. Exit **2**: invalid input, request/TLS error, blocked redirect, redirect limit or report-writing error. HTTP 4xx/5xx responses are inspected but clearly labeled as error pages.

The timeout applies to individual socket operations, not a guaranteed whole-scan deadline. A scan makes at most `max_redirects + 1` requests. Response bodies are not downloaded or analyzed.

## Interpreting a report

- **PASS:** the particular check matched its expected condition. This is not a security certification.
- **REVIEW:** investigate using application context. Missing a header or cookie attribute is not automatically an exploitable vulnerability.
- **INFO:** context such as an HTTP error response, initial HTTP hop or incomplete redirect chain.
- **SKIP:** the check is not applicable to the observed response.

Cookie values are omitted from findings and redacted from JSON. HTML output escapes remote-controlled text. Reports still contain URLs and configuration details, so generated `reports/` files are ignored by Git by default.

## Run the tests

```powershell
py -m unittest discover -s tests -v
```

Tests use loopback servers and synthetic responses; they do not contact public targets. The optional local TLS integration test creates a temporary certificate with an installed `openssl` executable. It verifies rejection of an untrusted certificate and acceptance after explicitly trusting the test CA. That one test is skipped if OpenSSL is unavailable. No private keys are included in this repository.

## Project layout

| File | Purpose |
| --- | --- |
| `passive_web_scanner/scanner.py` | URL validation, bounded requests, TLS and redirect scope |
| `passive_web_scanner/checks.py` | Header/cookie checks and recommendations |
| `passive_web_scanner/models.py` | Report data and privacy-aware serialization |
| `passive_web_scanner/reporting.py` | Terminal/JSON/HTML output |
| `passive_web_scanner/cli.py` | Command-line arguments and exit codes |
| `demo_site.py` | Local comparison pages |
| `tests/test_scanner.py` | Unit, loopback HTTP and optional TLS integration tests |
| `examples/` | Generated reports from synthetic local fixtures |

## Limits and next steps

This first version inspects one page and its permitted redirects. It does not assess a whole domain, authenticated pages, browser state, JavaScript cookies, HTML meta policies, TLS cipher suites or certificate revocation. CSP presence and basic framing recognition are checked; full CSP grammar, every source-expression combination and overall effectiveness are not validated. Browser defaults and application needs can change how findings should be interpreted. DNS resolution is not a total-timeout guarantee.

Possible next steps: richer policy parsing, configurable checks for different application types, comparisons between saved reports and more cross-platform tests. These are future ideas, not implemented features.

## References

- [Original project idea #34](https://github.com/kurogai/100-redteam-projects)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- [MDN: Content-Security-Policy frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors)
- [Python HTTP client documentation](https://docs.python.org/3/library/http.client.html)
