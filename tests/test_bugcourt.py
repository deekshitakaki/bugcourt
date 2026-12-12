from bugcourt.detective import investigate
from bugcourt.forensics import run_exploit
from bugcourt.llm import Exploit


def test_detective_finds_every_real_bug():
    found = {(c.route, c.charge) for c in investigate("victim_app/app.py")}
    assert ("GET /orders/{order_id}", "IDOR") in found
    assert ("GET /orders/{order_id}/invoice", "IDOR") in found
    assert ("GET /search", "SQLI") in found
    assert ("GET /admin/export", "MISSING_AUTH") in found


def test_detective_ignores_safe_v2_routes():
    routes = {c.route for c in investigate("victim_app/app.py")}
    assert not any(r.startswith("GET /v2/") for r in routes)


def test_forensics_proves_idor_but_not_on_safe_route():
    assert run_exploit(Exploit(method="GET", path="/orders/1", use_attacker_token=True))["looted"]
    assert not run_exploit(Exploit(method="GET", path="/v2/orders/1", use_attacker_token=True))["looted"]


def test_forensics_sqli_payload():
    bad = Exploit(method="GET", path="/search", query={"q": "' OR 1=1 --"}, use_attacker_token=True)
    good = Exploit(method="GET", path="/v2/search", query={"q": "' OR 1=1 --"}, use_attacker_token=True)
    assert run_exploit(bad)["looted"] and not run_exploit(good)["looted"]


def test_forensics_survives_exploit_that_crashes_the_app():
    broken = Exploit(method="GET", path="/search", query={"q": "' UNION SELECT 1 --"}, use_attacker_token=True)
    result = run_exploit(broken)
    assert result["status"] == 500 and not result["looted"]
