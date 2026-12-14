"""rbacforge - forge least-privilege Kubernetes RBAC from observed access logs.

Compares granted permissions (Role YAML simplified) against observed verbs in
access logs. Reports over-grants (never used) and missing grants (used but not
allowed), then emits a minimal Role. Zero dependencies, evidence-based counts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Access:
    source: str
    line: int
    subject: str
    verb: str
    resource: str
    namespace: str = "default"


LINE_RE = re.compile(
    r"^\s*(?:(?P<ts>\S+)\s+)?(?P<subject>\S+)\s+(?P<verb>get|list|watch|create|update|patch|delete|deletecollection|exec)\s+"
    r"(?P<resource>[a-z]+)(?:/[a-z0-9.-]+)?(?:\s+ns=(?P<ns>\S+))?", re.I
)


def parse_access(text: str, source: str = "access.log") -> list[Access]:
    out: list[Access] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = LINE_RE.match(line)
        if not m:
            continue
        out.append(Access(source=source, line=lineno, subject=m.group("subject"),
                          verb=m.group("verb").lower(), resource=m.group("resource").lower(),
                          namespace=m.group("ns") or "default"))
    return out


@dataclass(frozen=True)
class Grant:
    verb: str
    resource: str
    namespace: str = "default"


def parse_grants(text: str) -> set[Grant]:
    """Parse simplified role lines: '- verbs: get,list resources: pods ns: default'."""
    grants: set[Grant] = set()
    for line in text.splitlines():
        if not line.strip().startswith("-"):
            continue
        vm = re.search(r"verbs?\s*:\s*([a-z,]+)", line, re.I)
        rm = re.search(r"resources?\s*:\s*([a-z,]+)", line, re.I)
        nm = re.search(r"ns\s*:\s*(\S+)", line, re.I)
        if not (vm and rm):
            continue
        verbs = [v.strip().lower() for v in vm.group(1).split(",") if v.strip()]
        resources = [r.strip().lower() for r in rm.group(1).split(",") if r.strip()]
        ns = nm.group(1) if nm else "default"
        for v in verbs:
            for r in resources:
                grants.add(Grant(v, r, ns))
    return grants


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    detail: str
    count: int
    evidence: str


@dataclass
class Report:
    accesses: list[Access] = field(default_factory=list)
    granted: set[Grant] = field(default_factory=set)
    over_grants: list[Grant] = field(default_factory=list)
    missing_grants: list[Grant] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def reduction_pct(self) -> int:
        if not self.granted:
            return 0
        return round(100 * len(self.over_grants) / len(self.granted))

    def minimal_role(self) -> dict:
        by_ns: dict[str, dict[str, list[str]]] = {}
        for g in sorted(self.granted - set(self.over_grants), key=lambda x: (x.namespace, x.resource)):
            by_ns.setdefault(g.namespace, {}).setdefault(g.resource, []).append(g.verb)
        rules = []
        for ns, resmap in by_ns.items():
            rules.append({"namespace": ns, "resources": [
                {"resource": r, "verbs": sorted(set(vs))} for r, vs in sorted(resmap.items())
            ]})
        return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "rules": rules}

    def as_dict(self) -> dict:
        return {
            "accesses_parsed": len(self.accesses),
            "granted_count": len(self.granted),
            "over_grants": [{"verb": g.verb, "resource": g.resource, "namespace": g.namespace} for g in self.over_grants],
            "missing_grants": [{"verb": g.verb, "resource": g.resource, "namespace": g.namespace} for g in self.missing_grants],
            "reduction_pct": self.reduction_pct,
            "findings": [{"rule": f.rule, "severity": f.severity, "detail": f.detail,
                          "count": f.count, "evidence": f.evidence} for f in self.findings],
            "minimal_role": self.minimal_role(),
            "notes": self.notes,
        }


def forge(accesses: list[Access], grants: set[Grant]) -> Report:
    rep = Report(accesses=accesses, granted=set(grants))
    observed: dict[Grant, int] = {}
    for a in accesses:
        g = Grant(a.verb, a.resource, a.namespace)
        observed[g] = observed.get(g, 0) + 1
    used = set(observed)
    rep.over_grants = sorted(grants - used, key=lambda g: (g.namespace, g.resource, g.verb))
    rep.missing_grants = sorted(used - grants, key=lambda g: (g.namespace, g.resource, g.verb))
    if rep.over_grants:
        rep.findings.append(Finding("RF001", "high",
                                    f"{len(rep.over_grants)} granted verb/resource pairs never observed in logs",
                                    len(rep.over_grants), ", ".join(f"{g.verb}:{g.resource}" for g in rep.over_grants[:5])))
    if rep.missing_grants:
        rep.findings.append(Finding("RF002", "critical",
                                    f"{len(rep.missing_grants)} observed actions not covered by grants (or logs show denials)",
                                    len(rep.missing_grants), ", ".join(f"{g.verb}:{g.resource}" for g in rep.missing_grants[:5])))
    if not rep.findings:
        rep.notes.append("grants exactly match observed use for this window; longer windows reveal more")
    else:
        rep.notes.append("log window is finite: an unused grant may be needed for rare operations")
    return rep


def render_text(rep: Report) -> str:
    lines = ["rbacforge report",
             f"  accesses parsed : {len(rep.accesses)}",
             f"  granted pairs   : {len(rep.granted)}",
             f"  over-granted    : {len(rep.over_grants)} (reduction {rep.reduction_pct}%)",
             f"  missing grants  : {len(rep.missing_grants)}"]
    for f in rep.findings:
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.detail}")
        lines.append(f"             evidence: {f.evidence}")
    for n in rep.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)
