import pytest
import app as cr


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_cyberrange.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    (upload_dir / "evidence_readme.txt").write_text("safe evidence file", encoding="utf-8")
    cr.app.config.update(TESTING=True, DATABASE=str(db_file), UPLOAD_FOLDER=str(upload_dir))
    with cr.app.test_client() as test_client:
        yield test_client


def test_sqli_login_and_search_parameterized(client):
    r_bad = client.post("/login", data={"identity": "admin' --", "password": "wrong"}, follow_redirects=True)
    assert r_bad.status_code == 200
    assert "Invalid credentials." in r_bad.get_data(as_text=True)

    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    r_search = client.get("/search", query_string={"q": "test' OR '1'='1"})
    assert r_search.status_code == 200


def test_xss_and_ssti_escaped_in_search_and_challenge(client):
    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    r_expr = client.get("/search", query_string={"q": "{{1111*1111}}"})
    body_expr = r_expr.get_data(as_text=True)
    assert r_expr.status_code == 200
    assert "1234321" not in body_expr
    assert "{{1111*1111}}" in body_expr

    r_html = client.get("/search", query_string={"q": "<b>probe</b>"})
    body_html = r_html.get_data(as_text=True)
    assert r_html.status_code == 200
    assert "&lt;b&gt;probe&lt;/b&gt;" in body_html
    assert "<b>probe</b>" not in body_html


def test_profile_cannot_escalate_role(client):
    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    assert client.get("/manage").status_code == 403
    client.post("/profile", data={"email": "maya@cyberrange.local", "role": "admin"})
    assert client.get("/api/me").get_json()["role"] == "player"
    assert client.get("/manage").status_code == 403


def test_api_idor_blocked_for_other_teams(client):
    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    assert client.get("/api/team/2/activity").status_code == 403
    assert client.get("/api/team/1/activity").status_code == 200


def test_unpublished_challenges_and_leaderboard_scoped(client):
    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/3").status_code == 404
    assert "Team Spirit" not in client.get("/competition/1").get_data(as_text=True)
    assert client.get("/leaderboard/999").status_code == 404
    assert client.get("/leaderboard/1").status_code == 200


def test_challenge_file_blocks_path_traversal(client):
    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    assert client.get("/challenge-file/evidence_readme.txt").status_code == 200
    for bad_path in ("../app.py", "../../etc/passwd", "..\\cyberrange.sqlite", "sub/file.txt"):
        assert client.get(f"/challenge-file/{bad_path}").status_code in (400, 404)


def test_api_hides_sensitive_fields_and_upload_restricted(client):
    import io
    assert client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code == 302
    ch_json = client.get("/api/challenge/1").get_json()
    assert "flag_hash" not in ch_json
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    act_json = client.get("/api/team/1/activity").get_json()
    assert len(act_json) == 1 and "submitted_flag" not in act_json[0]

    assert client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"}).status_code == 302
    r_bad = client.post(
        "/manage/new",
        data={"title": "Bad", "category": "Misc", "description": "d", "points": "100", "flag": "f", "hint": "h",
              "file": (io.BytesIO(b"print(1)"), "evil.py")},
        content_type="multipart/form-data",
    )
    assert r_bad.status_code == 400
