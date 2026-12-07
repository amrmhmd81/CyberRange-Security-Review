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
