# CyberRange CTF Platform — Local Validation Evidence (Before Remediation)

**Project:** CyberRange Product Security Review (Part 2: Local Application Validation)  
**Environment:** Local Python `.venv` (`Flask 3.1.0`, `Werkzeug 3.1.3`, `pytest 8.3.4`), isolated temporary SQLite database initialized via `app.setup()` on unpatched `CyberRange_App/app.py`.  
**Validated Findings Count:** **6 findings** validated locally (exceeds the minimum requirement of 5).

---

## Summary of Locally Validated Findings (Before Fixes)

| Finding ID | Finding Title | Validation Result (Before Fix) | Status |
|---|---|---|---|
| **F-03** | Role Mass Assignment in `/profile` | `GET /manage` changed from `403` → `200` after `POST /profile` updated `role` to `admin` | **Validated** |
| **F-05** | API IDOR & `flag_hash` / Plaintext Flag Exposure | `GET /api/challenge/1` returned `flag_hash`; Team 1 (`maya`) read Team 2's `submitted_flag` via `GET /api/team/2/activity` (`200`) | **Validated** |
| **F-06** | Duplicate Solve Score Farming in `/submit/<id>` | Two submissions of Challenge 1 (`100` pts) recorded `count = 2`, `total_points = 200` in `solves` | **Validated** |
| **F-07** | Unpublished Challenge Visibility (`is_published = 0`) | `GET /challenge/3` (`Team Spirit`, `is_published = 0`) returned HTTP `200` to player `maya` | **Validated** |
| **F-08** | Hardcoded Default `SECRET_KEY` & `debug=True` | `app.config["SECRET_KEY"]` equals `"cyberrange-dev-secret-change-me"`; `app.py:320` sets `debug=True` | **Validated** |
| **F-10** | Incomplete `/logout` Cleanup & Unscoped `/leaderboard/<cid>` | `/leaderboard/999` returned `200`; after `/logout`, `session` still contained `{'role': 'player'}` | **Validated** |

---

## Reproducible Verification Transcript (Before Remediation)

Executed locally using Flask's `app.test_client()` against an isolated temporary SQLite database seeded with the standard demo accounts (`maya`, `omar`, `sara`, `admin`):

```text
=== F-08 Config Check ===
SECRET_KEY == default hardcoded: True
Login maya status: 302

=== F-07 Unpublished Challenge Visibility ===
GET /challenge/3 (is_published=0) status: 200 contains Team Spirit: True

=== F-05 API Exposure & Cross-Team Access ===
GET /api/challenge/1 status: 200 exposes flag_hash: True
GET /api/team/2/activity as maya (Team 1) status: 200 rows returned: 1 contains submitted_flag key: True

=== F-06 Duplicate Solve Scoring ===
Team 1 solves for challenge 1 after 2 submits -> count: 2 total_points: 200

=== F-03 Role Update in /profile ===
GET /manage before /profile update: 403
GET /api/me role after /profile update: admin
GET /manage after /profile update: 200

=== F-10 Logout Session Cleanup & Leaderboard Scope ===
GET /leaderboard/999 (non-existent cid) status: 200
Session keys remaining after /logout: {'role': 'player'}
```

---

## Detailed Per-Finding Observations

### 1. `F-03` — Vertical Privilege Escalation via `/profile`
- **Precondition:** Authenticated as regular player `maya` (`role = "player"`).
- **Observed Before Fix:**
  - `GET /manage` → HTTP `403 Forbidden`
  - `POST /profile` (`email=maya@cyberrange.local`, `role=admin`) → HTTP `302`
  - `GET /api/me` → `{"role": "admin", ...}`
  - `GET /manage` → HTTP `200 OK`
- **Expected After Fix:** `role` parameter is ignored on `/profile`; `GET /manage` remains `403`.

### 2. `F-05` — Inter-Team IDOR & Sensitive API Fields
- **Precondition:** `omar` (Team 2) submits a flag to Challenge 1; `maya` (Team 1) queries Team 2's activity and Challenge 1 API.
- **Observed Before Fix:**
  - `GET /api/challenge/1` → HTTP `200`, JSON includes `"flag_hash"`.
  - `GET /api/team/2/activity` (as `maya`, Team 1) → HTTP `200`, returns Team 2's submission row including `"submitted_flag"`.
- **Expected After Fix:** Cross-team `/api/team/2/activity` returns HTTP `403`; `/api/challenge/1` omits `flag_hash`; team activity omits raw `submitted_flag`.

### 3. `F-06` — Duplicate Solve Score Farming
- **Precondition:** `maya` (Team 1) submits the valid flag for Challenge 1 (`100` points) twice.
- **Observed Before Fix:** `SELECT COUNT(*), SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1` returns `count = 2`, `total_points = 200`.
- **Expected After Fix:** `UNIQUE(team_id, challenge_id)` constraint prevents duplicate inserts; `count = 1`, `total_points = 100`.

### 4. `F-07` — Unpublished Challenge Disclosure
- **Precondition:** Challenge 3 (`Team Spirit`) is seeded with `is_published = 0`.
- **Observed Before Fix:** `GET /challenge/3` as player `maya` returns HTTP `200` and displays `"Team Spirit"`.
- **Expected After Fix:** `GET /challenge/3` returns HTTP `404` for non-staff roles.

### 5. `F-08` — Hardcoded `SECRET_KEY` & `debug=True`
- **Precondition:** Default environment without custom `SECRET_KEY`.
- **Observed Before Fix:** `app.config["SECRET_KEY"] == "cyberrange-dev-secret-change-me"` (`True`), and `app.py:320` launches with `debug=True`.
- **Expected After Fix:** Ephemeral/environment-sourced high-entropy secret key, `debug=False` by default, and hardened cookie flags (`HttpOnly`, `SameSite=Lax`).

### 6. `F-10` — Incomplete `/logout` Cleanup & Unscoped `/leaderboard/<cid>`
- **Precondition:** Authenticated session for `maya`.
- **Observed Before Fix:**
  - `GET /leaderboard/999` (non-existent competition) returns HTTP `200` with global team scores.
  - After `GET /logout`, Flask session dictionary still retains `{'role': 'player'}`.
- **Expected After Fix:** `/leaderboard/999` returns HTTP `404`; `session.clear()` leaves `{}` after logout.

---

## After-Remediation Verification Evidence

All 10 findings (`F-01` through `F-10`) were remediated in `Work/CyberRange_App/app.py` and verified with automated regression tests in `Work/CyberRange_App/tests/test_security_regressions.py` (plus the original `tests/test_smoke.py`).

### Before vs. After Comparison (Validated Findings)

| Finding ID | Before Fix (Vulnerable Starter) | After Fix (Remediated `app.py`) | Automated Regression Test |
|---|---|---|---|
| **F-01** | SQL syntax characters in `/login` & `/search` alter SQL query / throw `sqlite3.OperationalError` | Parameterized `?` queries treat special characters as literal data (`200` / safe auth fail) | `test_sqli_login_and_search_parameterized` |
| **F-02** | `render_template_string()` + `\|safe` evaluates template expressions and unescaped HTML | Single-pass Jinja2 rendering with autoescaping; `{{1111*1111}}` & `<b>probe</b>` rendered literally | `test_xss_and_ssti_escaped_in_search_and_challenge` |
| **F-03** | `POST /profile` with `role=admin` escalated `maya` (`GET /manage` changed `403` → `200`) | `role` ignored on `/profile`; `maya` remains `player` and `GET /manage` returns `403` | `test_profile_cannot_escalate_role` |
| **F-04** | `/challenge-file/<path>` joined raw `filename` via `os.path.join` | `secure_filename()` + `send_from_directory()` rejects `../` paths with `404` | `test_challenge_file_blocks_path_traversal` |
| **F-05** | Team 1 (`maya`) read Team 2's submissions via `GET /api/team/2/activity` (`200`) | Cross-team request returns `403`; own team (`1`) returns `200` | `test_api_idor_blocked_for_other_teams` |
| **F-06** | Two valid solves of Challenge 1 gave `count=2`, `total_points=200` | `UNIQUE(team_id, challenge_id)` + `INSERT OR IGNORE` caps score at `count=1`, `total_points=100` | `test_duplicate_flag_submission_awards_points_once` |
| **F-07** | `GET /challenge/3` (`is_published=0`) & `GET /leaderboard/999` returned `200` | Both return `404` for players; leaderboard sums only competition-scoped solves | `test_unpublished_challenges_and_leaderboard_scoped` |
| **F-08** | Hardcoded `SECRET_KEY`, `debug=True`, and `/logout` left `{'role': 'player'}` in session | High-entropy secret, `debug=False`, hardened cookies, `POST /logout` clears session to `{}` | `test_secure_config_and_logout_clears_session` |
| **F-09** | State-changing `POST` routes accepted requests without CSRF tokens | Missing/invalid `csrf_token` rejected with HTTP `400` | `test_csrf_token_required_on_post_routes` |
| **F-10** | `/api/challenge/1` exposed `flag_hash`, `/api/team/1/activity` exposed `submitted_flag`, `/manage/new` allowed `.py` | APIs omit `flag_hash` and `submitted_flag`; `.py` upload rejected (`400`), `.txt` accepted (`302`) | `test_api_hides_sensitive_fields_and_upload_restricted` |

### Command to Re-Run Locally
```bash
cd Work/CyberRange_App
.venv\Scripts\pytest.exe -v
```
Expected result: **18 passed** (`tests/test_security_regressions.py` + `tests/test_security_agent.py` + `tests/test_smoke.py`).

---

## Visual Browser Evidence (Before vs. After Screenshots)

All 6 pairs of browser screenshots below were captured locally against the unpatched starter application (`Before_Evidence/`) and the remediated application (`After_Evidence/`).

### 1. `F-02` — Jinja2 Server-Side Template Injection (SSTI) & Reflected XSS in `/search`
- **Before:** `/search?q={{1111*1111}}` evaluates server-side and renders `1234321` in the search input.
- **After:** Single-pass Jinja2 rendering with autoescaping displays literal `{{1111*1111}}`.

| Before Remediation | After Remediation |
|---|---|
| ![F-02 Before SSTI](Before_Evidence/F02_before_ssti_search.png) | ![F-02 After SSTI Escaped](After_Evidence/F02_after_ssti_escaped.png) |

### 2. `F-03` — Privilege Escalation via Role Mass Assignment (`/profile` → `/manage`)
- **Before:** Submitting `role=admin` via `/profile` escalates player `maya` and grants access to `/manage` (`Challenge Management`).
- **After:** Role updates are removed from `/profile`; `/manage` enforces server-side role checks and returns `403 Forbidden`.

| Before Remediation | After Remediation |
|---|---|
| ![F-03 Before Mass Assignment](Before_Evidence/F03_before_mass_assignment.png) | ![F-03 After Mass Assignment Blocked](After_Evidence/F03_after_mass_assignment_blocked.png) |

### 3. `F-05` — Inter-Team API IDOR & Plaintext `submitted_flag` Exposure (`/api/team/2/activity`)
- **Before:** Player `maya` (Team 1) reads Team 2 (`omar`)'s submission JSON including `"submitted_flag": "flag{cookie_crumbs}"`.
- **After:** Cross-team requests to `/api/team/2/activity` are denied with `403 Forbidden` (and `submitted_flag` is omitted from API responses).

| Before Remediation | After Remediation |
|---|---|
| ![F-05 Before IDOR](Before_Evidence/F05_before_idor_submissions.png) | ![F-05 After IDOR Blocked](After_Evidence/F05_after_idor_blocked.png) |

### 4. `F-06` — Duplicate Flag Submission & Score Inflation (`/submit/1` → `/leaderboard/1`)
- **Before:** Submitting the 100-point flag for Challenge 1 twice awards `200` points to Team 1 (`NullPointers`).
- **After:** `UNIQUE(team_id, challenge_id)` + `INSERT OR IGNORE` caps Team 1 (`NullPointers`) at `100` points on the competition-scoped leaderboard (`Leaderboard — Winter CTF`).

| Before Remediation | After Remediation |
|---|---|
| ![F-06 Before Duplicate Solve](Before_Evidence/F06_before_duplicate_solve.png) | ![F-06 After Duplicate Solve Blocked](After_Evidence/F06_after_duplicate_solve_blocked.png) |

### 5. `F-07` — Unpublished Challenge Disclosure (`/challenge/3`)
- **Before:** Player `maya` directly opens unpublished challenge #3 (`Team Spirit`, `is_published = 0`).
- **After:** Non-staff requests to unpublished challenges return `404 Not Found`.

| Before Remediation | After Remediation |
|---|---|
| ![F-07 Before Unpublished](Before_Evidence/F07_before_unpublished_challenge.png) | ![F-07 After Unpublished Blocked](After_Evidence/F07_after_unpublished_blocked.png) |

### 6. `F-10` — Excessive API Data Exposure (`flag_hash` in `/api/challenge/1`)
- **Before:** `GET /api/challenge/1` returns `SELECT *`, exposing the challenge's `flag_hash`.
- **After:** `GET /api/challenge/1` projects only safe public columns and omits `flag_hash`.

| Before Remediation | After Remediation |
|---|---|
| ![F-10 Before API Exposure](Before_Evidence/F10_before_api_flag_hash.png) | ![F-10 After API Clean](After_Evidence/F10_after_api_clean.png) |

