import io
import os
import re
import pytest

import app as cr


@pytest.fixture()
def client(tmp_path):
    """Isolated Flask test client backed by a fresh temporary SQLite DB and uploads dir."""
    db_file = tmp_path / "test_cyberrange.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    (upload_dir / "evidence_readme.txt").write_text("safe evidence file", encoding="utf-8")

    cr.app.config.update(
        TESTING=True,
        DATABASE=str(db_file),
        UPLOAD_FOLDER=str(upload_dir),
        WTF_CSRF_ENABLED=True,
    )
    with cr.app.test_client() as test_client:
        yield test_client


def extract_csrf(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert match, "CSRF token input not found in rendered form"
    return match.group(1)


def login_as(client, identity: str, password: str):
    resp = client.get("/login")
    token = extract_csrf(resp.get_data(as_text=True))
    return client.post(
        "/login",
        data={"identity": identity, "password": password, "csrf_token": token},
        follow_redirects=False,
    )


# F-01: SQL Injection in /login and /search
def test_sqli_login_and_search_parameterized(client):
    resp = client.get("/login")
    token = extract_csrf(resp.get_data(as_text=True))
    # Special SQL characters must be handled as literal data, not syntax
    r_bad = client.post(
        "/login",
        data={"identity": "admin' --", "password": "wrong", "csrf_token": token},
        follow_redirects=True,
    )
    assert r_bad.status_code == 200
    assert "Invalid credentials." in r_bad.get_data(as_text=True)

    assert login_as(client, "maya", "MayaPass!2026").status_code == 302
    r_search = client.get("/search", query_string={"q": "test' OR '1'='1"})
    assert r_search.status_code == 200


# F-02: SSTI & XSS escaped in /search and /challenge
def test_xss_and_ssti_escaped_in_search_and_challenge(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302
    probe_expr = "{{1111*1111}}"
    probe_html = "<b>probe</b>"

    r_expr = client.get("/search", query_string={"q": probe_expr})
    body_expr = r_expr.get_data(as_text=True)
    assert r_expr.status_code == 200
    assert "1234321" not in body_expr
    assert "{{1111*1111}}" in body_expr

    r_html = client.get("/search", query_string={"q": probe_html})
    body_html = r_html.get_data(as_text=True)
    assert r_html.status_code == 200
    assert "&lt;b&gt;probe&lt;/b&gt;" in body_html
    assert "<b>probe</b>" not in body_html


# F-03: Role mass assignment blocked on /profile
def test_profile_cannot_escalate_role(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302
    assert client.get("/manage").status_code == 403

    r_prof = client.get("/profile")
    token = extract_csrf(r_prof.get_data(as_text=True))
    r_post = client.post(
        "/profile",
        data={"email": "maya@cyberrange.local", "role": "admin", "csrf_token": token},
        follow_redirects=False,
    )
    assert r_post.status_code == 302
    assert client.get("/api/me").get_json()["role"] == "player"
    assert client.get("/manage").status_code == 403


# F-04: Path traversal blocked in /challenge-file
def test_challenge_file_blocks_path_traversal(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302

    r_ok = client.get("/challenge-file/evidence_readme.txt")
    assert r_ok.status_code == 200
    assert b"safe evidence file" in r_ok.data

    for bad_path in ("../app.py", "../../etc/passwd", "..\\cyberrange.sqlite", "sub/file.txt"):
        r_bad = client.get(f"/challenge-file/{bad_path}")
        assert r_bad.status_code in (400, 404)


# F-05: Horizontal IDOR blocked on /api/team/<tid>/activity
def test_api_idor_blocked_for_other_teams(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302
    # maya is in Team 1; accessing Team 2 activity must be denied
    assert client.get("/api/team/2/activity").status_code == 403
    # Own team activity is allowed
    assert client.get("/api/team/1/activity").status_code == 200


# F-06: Duplicate flag submission awards points only once
def test_duplicate_flag_submission_awards_points_once(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302
    r_ch = client.get("/challenge/1")
    token = extract_csrf(r_ch.get_data(as_text=True))

    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}", "csrf_token": token})
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}", "csrf_token": token})

    with cr.app.app_context():
        row = cr.db().execute(
            "SELECT COUNT(*), SUM(points_awarded) FROM solves WHERE team_id = 1 AND challenge_id = 1"
        ).fetchone()
        assert row[0] == 1
        assert row[1] == 100


# F-07: Unpublished challenges hidden & leaderboard scoped to competition
def test_unpublished_challenges_and_leaderboard_scoped(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302

    # Unpublished challenge ID 3 must be hidden from players
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/3").status_code == 404
    comp_html = client.get("/competition/1").get_data(as_text=True)
    assert "Cookie Crumbs" in comp_html
    assert "Team Spirit" not in comp_html

    # Non-existent competition leaderboard must return 404
    assert client.get("/leaderboard/999").status_code == 404
    assert client.get("/leaderboard/1").status_code == 200


# F-08: Secure defaults & /logout clears entire session
def test_secure_config_and_logout_clears_session(client):
    assert cr.app.config["SECRET_KEY"] != "cyberrange-dev-secret-change-me"
    assert cr.app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert cr.app.config["SESSION_COOKIE_SAMESITE"] == "Lax"

    assert login_as(client, "admin", "AdminPass!2026").status_code == 302
    # GET /logout is not allowed (must be POST with CSRF)
    assert client.get("/logout").status_code == 405

    dash = client.get("/dashboard")
    token = extract_csrf(dash.get_data(as_text=True))
    r_out = client.post("/logout", data={"csrf_token": token})
    assert r_out.status_code == 302
    with client.session_transaction() as sess:
        assert dict(sess) == {}


# F-09: CSRF token enforced on state-changing POST routes
def test_csrf_token_required_on_post_routes(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302
    r_missing = client.post("/profile", data={"email": "new@cyberrange.local"})
    assert r_missing.status_code == 400
    r_bad = client.post("/profile", data={"email": "new@cyberrange.local", "csrf_token": "invalid-token"})
    assert r_bad.status_code == 400


# F-10: API omits sensitive fields & /manage/new restricts uploaded file types
def test_api_hides_sensitive_fields_and_upload_restricted(client):
    assert login_as(client, "maya", "MayaPass!2026").status_code == 302

    # Challenge API must never expose flag_hash
    ch_json = client.get("/api/challenge/1").get_json()
    assert "flag_hash" not in ch_json
    assert ch_json["title"] == "Cookie Crumbs"

    # Submit valid flag and verify team activity omits submitted_flag
    token = extract_csrf(client.get("/challenge/1").get_data(as_text=True))
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}", "csrf_token": token})
    act_json = client.get("/api/team/1/activity").get_json()
    assert len(act_json) == 1
    assert "submitted_flag" not in act_json[0]

    # Author upload must reject disallowed extension (.py) and accept safe extension (.txt)
    assert login_as(client, "sara", "SaraPass!2026").status_code == 302
    new_token = extract_csrf(client.get("/manage/new").get_data(as_text=True))

    r_bad_ext = client.post(
        "/manage/new",
        data={
            "csrf_token": new_token,
            "title": "Bad Upload",
            "category": "Misc",
            "description": "desc",
            "points": "100",
            "flag": "flag{test}",
            "hint": "hint",
            "file": (io.BytesIO(b"print('hi')"), "evil.py"),
        },
        content_type="multipart/form-data",
    )
    assert r_bad_ext.status_code == 400

    r_good_ext = client.post(
        "/manage/new",
        data={
            "csrf_token": new_token,
            "title": "Good Upload",
            "category": "Misc",
            "description": "desc",
            "points": "100",
            "flag": "flag{test}",
            "hint": "hint",
            "file": (io.BytesIO(b"hello evidence"), "notes.txt"),
        },
        content_type="multipart/form-data",
    )
    assert r_good_ext.status_code == 302
