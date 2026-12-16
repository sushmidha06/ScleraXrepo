"""Tests for .env loading, API endpoints, GitHub PR honesty, and alerter placeholder guards."""

from unittest.mock import patch
from starlette.testclient import TestClient

from Ai.agents.alerter import EmailAlerter
from Ai.github_pr import create_github_pr
from Ai.remediation_engine import generate_remediation_patch
from honeypot.server import app


def test_email_alerter_rejects_template_placeholders(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_USERNAME", "your-soc-email@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "your-16-char-app-password")
    monkeypatch.setenv("ALERT_EMAIL_TO", "soc-team@example.com")
    monkeypatch.delenv("EMAIL_WEBHOOK_URL", raising=False)
    email = EmailAlerter()
    assert email.is_configured is False


def test_github_pr_does_not_fabricate_without_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    patch_info = generate_remediation_patch(
        {"session_id": "ses_test123", "service": "HTTP", "intent": "SQL Injection"},
        events=[{"direction": "inbound", "content": "' OR 1=1--"}],
        use_llm=False,
    )
    res = create_github_pr(patch_info, "ses_test123", github_token="")
    assert res["status"] == "needs_credentials"
    assert res["pr_number"] is None
    assert "GITHUB_TOKEN" in (res["error"] or "")


def test_api_health_and_intel_and_export_endpoints():
    client = TestClient(app)

    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_sessions = client.get("/api/v1/honeypot/sessions?limit=1000")
    assert r_sessions.status_code == 200
    assert "sessions" in r_sessions.json()

    with patch("honeypot.server._resolve_ip_geo", return_value={
        "country": "Netherlands",
        "country_code": "NL",
        "country_flag": "🇳🇱",
        "region": "North Holland",
        "city": "Amsterdam",
        "postal": "1012",
        "latitude": 52.37,
        "longitude": 4.89,
        "timezone": "Europe/Amsterdam",
        "asn": "AS16509",
        "as_org": "Example ISP",
        "isp": "Example ISP",
        "org": "Example Org",
        "threat_score": 92,
        "threat_type": "SQL Injection",
    }):
        r_sim = client.post("/api/v1/intel/simulate-attack", json={"attacker_ip": "185.220.101.5"})
        assert r_sim.status_code == 200
        sim_data = r_sim.json()
        assert sim_data["ok"] is True
        assert sim_data["actor"]["ip"] == "185.220.101.5"
        sid = sim_data["session"]["session_id"]

        r_ip = client.get("/api/v1/intel/ip/185.220.101.5")
        assert r_ip.status_code == 200
        assert r_ip.json()["geo"]["country"] == "Netherlands"
        assert r_ip.json()["session_count"] >= 1

        r_atk = client.get("/api/v1/intel/attackers")
        assert r_atk.status_code == 200
        assert any(a["ip"] == "185.220.101.5" and "geo" in a for a in r_atk.json()["attackers"])

        r_exp = client.get(f"/api/v1/honeypot/sessions/{sid}/export")
        assert r_exp.status_code == 200
        assert r_exp.json()["session"]["session_id"] == sid
        assert "events" in r_exp.json()
