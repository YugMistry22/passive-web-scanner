"""Small, explainable checks. Missing controls are review items, not exploits."""

import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

from .models import Finding, Response


def directives(policy: str) -> dict[str, str]:
    result = {}
    for section in policy.split(";"):
        tokens = section.strip().split(None, 1)
        if tokens:
            result.setdefault(tokens[0].lower(), tokens[1] if len(tokens) > 1 else "")
    return result


def cookie_findings(response: Response) -> list[Finding]:
    findings = []
    for raw in response.values("Set-Cookie"):
        parsed = SimpleCookie()
        try:
            parsed.load(raw)
        except CookieError:
            pass
        if len(parsed) != 1:
            findings.append(Finding("Cookie parsing", "REVIEW", response.url,
                                    "A Set-Cookie header could not be interpreted reliably; value omitted.",
                                    "Review the cookie syntax manually in browser developer tools."))
            continue
        for name, cookie in parsed.items():
            # Evidence includes names/attributes only, never cookie values.
            secure = bool(cookie["secure"])
            httponly = bool(cookie["httponly"])
            samesite = cookie["samesite"].lower()
            for check, passed, evidence, recommendation in (
                ("Cookie Secure", secure, f"{name}: Secure={'present' if secure else 'missing'}.",
                 "Use Secure for cookies that must only travel over HTTPS."),
                ("Cookie HttpOnly", httponly, f"{name}: HttpOnly={'present' if httponly else 'missing'}.",
                 "Use HttpOnly for session/sensitive cookies. Some UI cookies intentionally require JavaScript."),
                ("Cookie SameSite", samesite in {"lax", "strict", "none"},
                 f"{name}: SameSite={samesite or 'not explicitly set'}.",
                 "Choose an explicit SameSite policy for the application's cross-site requirements."),
            ):
                findings.append(Finding(check, "PASS" if passed else "REVIEW", response.url,
                                        evidence, recommendation))
            if samesite == "none" and not secure:
                findings.append(Finding("SameSite=None requires Secure", "REVIEW", response.url,
                                        f"{name}: SameSite=None without Secure.",
                                        "Set Secure when using SameSite=None."))
            if name.startswith("__Host-") and (not secure or cookie["domain"] or cookie["path"] != "/"):
                findings.append(Finding("__Host- cookie constraints", "REVIEW", response.url,
                                        f"{name}: prefix requirements are not satisfied.",
                                        "Use Secure, Path=/ and no Domain attribute for __Host- cookies."))
            if name.startswith("__Secure-") and not secure:
                findings.append(Finding("__Secure- cookie constraints", "REVIEW", response.url,
                                        f"{name}: Secure is missing.", "Add Secure to __Secure- cookies."))
    return findings


def analyze(responses: list[Response], completed: bool = True) -> list[Finding]:
    if not responses:
        return []
    findings = []
    last = responses[-1]

    def add(check: str, status: str, evidence: str, recommendation: str) -> None:
        findings.append(Finding(check, status, last.url, evidence, recommendation))

    is_https = urlsplit(last.url).scheme == "https"
    add("Transport", "PASS" if is_https else "REVIEW",
        "Last inspected response used HTTPS with certificate verification."
        if is_https else "Last inspected response was received over unencrypted HTTP.",
        "Serve production pages over HTTPS; a local HTTP demonstration is expected to trigger this item.")
    if any(urlsplit(r.url).scheme == "http" for r in responses) and is_https:
        add("Initial HTTP hop", "INFO", "An HTTP response occurred before the HTTPS response.",
            "Use an HTTPS entry URL. This scan does not check HSTS preload membership.")
    if not completed:
        add("Incomplete redirect chain", "INFO", "Only responses collected before the stop are assessed.",
            "Resolve the reported request/scope issue before interpreting the final page's posture.")
    if last.status >= 400:
        add("HTTP response status", "INFO", f"The last response had HTTP status {last.status}.",
            "These observations describe an error response; the normal application page may differ.")

    hsts = last.value("Strict-Transport-Security")
    hsts_directives = [part.strip() for part in hsts.split(";")]
    ages = [part.split("=", 1)[1].strip() for part in hsts_directives
            if part.lower().startswith("max-age=")]
    valid_age = (len(ages) == 1 and bool(re.fullmatch(r"[0-9]+", ages[0]))
                 and bool(ages[0].lstrip("0")))
    add("HSTS", "SKIP" if not is_https else ("PASS" if valid_age else "REVIEW"),
        "HSTS is evaluated only on HTTPS responses." if not is_https else
        (f"Observed: {hsts}" if hsts else "No Strict-Transport-Security header was observed."),
        "On an HTTPS production site, configure a positive max-age after checking deployment needs.")

    nosniff = last.value("X-Content-Type-Options").strip().lower() == "nosniff"
    add("MIME sniffing control", "PASS" if nosniff else "REVIEW",
        "X-Content-Type-Options is nosniff." if nosniff else "A valid nosniff header was not observed.",
        "Send X-Content-Type-Options: nosniff together with accurate Content-Type headers.")

    html = last.value("Content-Type").split(";", 1)[0].strip().lower() in {
        "text/html", "application/xhtml+xml"}
    csp = last.value("Content-Security-Policy")
    csp_rules = directives(csp)
    report_only = bool(last.value("Content-Security-Policy-Report-Only"))
    add("Content Security Policy", "SKIP" if not html else ("PASS" if csp.strip() else "REVIEW"),
        "HTML-specific check skipped for this Content-Type." if not html else
        (f"Enforced header present: {csp}" if csp.strip() else
         "No enforced CSP header observed." + (" A report-only policy is present." if report_only else "")),
        "Create a policy suited to the application. Header presence does not validate policy strength; meta CSP is not inspected.")
    ancestors = csp_rules.get("frame-ancestors", "").strip()
    # An enforced frame-ancestors directive takes precedence over X-Frame-Options.
    framing = (bool(ancestors and "*" not in ancestors.split()) if "frame-ancestors" in csp_rules
               else last.value("X-Frame-Options").strip().upper() in {"DENY", "SAMEORIGIN"})
    add("Framing control", "SKIP" if not html else ("PASS" if framing else "REVIEW"),
        "HTML-specific check skipped for this Content-Type." if not html else
        ("A framing restriction was observed." if framing else "No recognized framing restriction was observed."),
        "Review CSP frame-ancestors or X-Frame-Options against legitimate embedding requirements.")
    referrer = [part.strip().lower() for part in last.value("Referrer-Policy").split(",")]
    recognized = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
                  "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}
    effective = next((p for p in reversed(referrer) if p in recognized), "")
    add("Referrer policy", "SKIP" if not html else
        ("PASS" if effective and effective != "unsafe-url" else "REVIEW"),
        "HTML-specific check skipped for this Content-Type." if not html else
        (f"Last recognized policy: {effective}." if effective else "No recognized explicit policy was observed; browser defaults may apply."),
        "Choose an appropriate explicit policy. Prefer stricter policies when URLs contain sensitive information.")
    cookie_count = sum(len(r.values("Set-Cookie")) for r in responses)
    for response in responses:
        findings.extend(cookie_findings(response))
    if not cookie_count:
        add("Cookies", "SKIP", "No Set-Cookie headers were observed in the collected responses.",
            "Cookies set by JavaScript or authenticated pages are outside this scan's scope.")
    return findings
