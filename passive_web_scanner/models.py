from dataclasses import asdict, dataclass, field


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    tls_version: str | None = None
    certificate_verified: bool = False

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]

    def value(self, name: str) -> str:
        return ", ".join(self.values(name))


@dataclass
class Finding:
    check: str
    status: str
    location: str
    evidence: str
    recommendation: str


@dataclass
class Report:
    requested_url: str
    started_at: str
    responses: list[Response] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    completed: bool = False

    @property
    def counts(self) -> dict[str, int]:
        return {status: sum(f.status == status for f in self.findings)
                for status in ("PASS", "REVIEW", "INFO", "SKIP")}

    def to_dict(self) -> dict:
        # Never export raw Set-Cookie values: they can contain session secrets.
        return {
            "schema_version": 1,
            "requested_url": self.requested_url,
            "started_at": self.started_at,
            "completed": self.completed,
            "error": self.error,
            "summary": self.counts,
            "responses": [
                {"url": r.url, "status": r.status,
                 "tls_version": r.tls_version,
                 "certificate_verified": r.certificate_verified,
                 "headers": [[k, "[redacted]"] if k.lower() == "set-cookie" else [k, v]
                             for k, v in r.headers
                             if k.lower() in {
                                 "content-type", "content-security-policy",
                                 "content-security-policy-report-only",
                                 "strict-transport-security", "x-content-type-options",
                                 "x-frame-options", "referrer-policy", "permissions-policy",
                                 "set-cookie", "location",
                             }]}
                for r in self.responses
            ],
            "findings": [asdict(f) for f in self.findings],
            "limitations": [
                "Only the requested page and permitted redirects are inspected.",
                "No browser execution, crawling, authentication or exploit testing.",
                "PASS means a specific check passed, not that the website is secure.",
                "REVIEW items require application context; they are not confirmed vulnerabilities.",
            ],
        }
