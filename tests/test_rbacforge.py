import json
import subprocess
import sys

from rbacforge import Grant, forge, parse_access, parse_grants, render_text


ROLE = "- verbs: get,list,watch,delete resources: pods,secrets ns: default\n"


def test_parse_access():
    a = parse_access("alice get pods ns=default\nbob delete deployments ns=prod\nbad\n")
    assert len(a) == 2
    assert a[0].verb == "get" and a[0].resource == "pods" and a[0].namespace == "default"
    assert a[1].namespace == "prod"


def test_parse_grants():
    g = parse_grants(ROLE)
    assert Grant("get", "pods", "default") in g
    assert Grant("delete", "secrets", "default") in g
    assert len(g) == 8  # 4 verbs x 2 resources


def test_over_grant_detected():
    a = parse_access("alice get pods ns=default\n")
    rep = forge(a, parse_grants(ROLE))
    assert any(x.rule == "RF001" for x in rep.findings)
    assert Grant("watch", "pods", "default") in rep.over_grants
    assert rep.reduction_pct == 88  # 7 of 8 unused


def test_missing_grant_detected():
    a = parse_access("alice exec pods ns=default\n")
    rep = forge(a, parse_grants(ROLE))
    assert any(x.rule == "RF002" for x in rep.findings)
    assert Grant("exec", "pods", "default") in rep.missing_grants


def test_exact_match_honest_note():
    a = parse_access("alice get pods ns=default\nalice list pods ns=default\n")
    g = {Grant("get", "pods"), Grant("list", "pods")}
    rep = forge(a, g)
    assert rep.over_grants == [] and rep.missing_grants == []
    assert "longer windows reveal more" in " ".join(rep.notes)


def test_minimal_role_structure():
    a = parse_access("alice get pods ns=default\nalice list pods ns=default\n")
    rep = forge(a, parse_grants(ROLE))
    role = rep.minimal_role()
    assert role["kind"] == "Role"
    assert role["rules"][0]["resources"]


def test_two_formats(tmp_path):
    a = parse_access("alice get pods ns=default\n")
    rep = forge(a, parse_grants(ROLE))
    data = rep.as_dict()
    text = render_text(rep)
    assert str(data["reduction_pct"]) in text
    for f in data["findings"]:
        assert f["rule"] in text


def test_cli_demo(tmp_path):
    out = tmp_path / "demo"
    base = [sys.executable, "-m", "rbacforge", "demo", "--dir", str(out)]
    j = subprocess.run(base + ["--format", "json", "--emit-role", str(tmp_path / "role.json")],
                       capture_output=True, text=True)
    assert j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["granted_count"] > 0
    saved = json.loads((tmp_path / "role.json").read_text(encoding="utf-8"))
    assert saved["kind"] == "Role"
