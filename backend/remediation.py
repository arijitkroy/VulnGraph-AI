"""Conditional defensive guidance for classifications supplied by the scanner."""

from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class Guide:
    topic: str
    cause: str
    impact: str
    change: str
    compatibility: str
    verify: str
    reference: str


GUIDES = {}


def register(ids, *args):
    guide = Guide(*args)
    for code in ids:
        GUIDES[f"CWE-{code}"] = guide


register(
    [89],
    "Database query binding",
    "Input may be mixed with SQL syntax.",
    "A query could access or change unintended records.",
    "Bind values through the database driver. For dynamic identifiers, map approved input names to fixed identifiers.",
    "Check the driver's placeholder syntax, null handling and transaction behavior.",
    "Inspect query construction and compare returned rows for ordinary values, quotes, and empty input.",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
)
register(
    [79, 80],
    "Browser output encoding",
    "Untrusted text may be interpreted as markup or executable content.",
    "The browser could process unintended active content.",
    "Render plain text with framework escaping or textContent. Validate URLs separately and sanitize intentional rich text.",
    "Escaping can change existing markup and double-encode already escaped values.",
    "Check each output context and confirm special characters render as intended.",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
)
register(
    [862, 863, 639, 285],
    "Resource authorization",
    "A resource operation may lack an appropriate permission decision.",
    "A user could access data outside their assigned scope.",
    "Check actor, action and resource ownership on the server before access. Deny requests without an explicit grant.",
    "Review legitimate service accounts, administrators and shared-resource workflows.",
    "Review the permission matrix across owner, non-owner, revoked and anonymous cases.",
    "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
)
register(
    [22, 23, 36],
    "File containment",
    "A path may resolve outside its intended directory.",
    "An operation could read or replace an unrelated file.",
    "Prefer mapping opaque IDs to approved files. If paths are required, enforce containment at open time and handle links safely.",
    "Account for platform separators, case rules and legitimate linked files.",
    "Confirm permitted nested files still work and outside paths and unsafe links are rejected.",
    "https://cwe.mitre.org/data/definitions/22.html",
)
register(
    [918],
    "Outbound requests",
    "A supplied destination may control a server-side request.",
    "Unintended services could receive requests or private data.",
    "Use an approved service registry, constrain outbound connectivity, and disable redirects unless each destination is separately authorized.",
    "Confirm necessary provider redirects, DNS behavior and proxy requirements.",
    "Review destination policy and validate it with local request doubles without contacting external systems.",
    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
)
register(
    [502],
    "Data decoding",
    "Untrusted input may select executable object types during decoding.",
    "Unexpected code or object initialization could run.",
    "Use a data-only format with a strict schema and no automatic type construction.",
    "Plan migration for existing records and clients before changing formats.",
    "Confirm valid records round-trip and unknown types and oversized inputs are rejected.",
    "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
)
register(
    [798, 259, 321],
    "Credential handling",
    "Credential material may be embedded in application artifacts.",
    "Unintended readers may acquire access.",
    "Coordinate revocation and rotation with the credential owner. Load replacement material through an approved secret store. Avoid reproducing the value in patches or reports.",
    "Plan rollout across consumers and account for credential refresh behavior.",
    "Review deployment configuration and redaction without attempting to authenticate with the reported value.",
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
)
register(
    [78, 88],
    "Process invocation",
    "Untrusted values may control command or argument interpretation.",
    "An unintended operation could run under the application identity.",
    "Prefer a dedicated library API. Otherwise use a fixed executable and validate each argument against the operation's permitted values without a shell.",
    "Review shell-dependent expansion, quoting and platform differences.",
    "Inspect argument boundaries with a local substitute and confirm only approved operations can be selected.",
    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
)


def plan(item):
    guides = []
    seen = set()
    for identifier in item.get("identifiers", []):
        guide = GUIDES.get(identifier)
        if guide and guide not in seen:
            seen.add(guide)
            guides.append(dict(asdict(guide), classification=identifier))
    return {
        "guides": guides,
        "status": "Unverified",
        "scanner_guidance": item["fix"],
        "next_step": (
            "Review the reported classification against the matching source before choosing a change."
            if guides
            else "Review the scanner rule, confirm the expected behavior with the component owner and document a regression check before changing code."
        ),
    }
