# CyberRange CTF Platform — Manual Code Review & Prioritization Report

**Project:** CyberRange Product Security Review (Part 2: Manual Code Review & Prioritization)  
**Reviewed Source File:** `CyberRange_Vulnerable_Starter_Project/app.py` (Lines 1–320)  
**Methodology:** Line-by-line manual source code audit (no automated scanner output submitted alone). Every finding is traced directly to its exact route, function, and line range in `app.py`.

---

## 1. Executive Summary & Prioritization Matrix

A manual audit of `app.py` identified **10 distinct security findings** (exceeding the minimum of 8) across authentication, authorization, input handling, file handling, business logic, API security, and deployment configuration.

Each finding is explicitly mapped against the course lectures (`Lect 1: Introduction & Defensive Programming`, `Lect 2: Common Software Vulnerabilities`, `Lect 3–4: Finding Bugs`, `Lect 5–6: Memory Corruption`, `Lect 8: Threat Modeling / SSDLC`):
- **4 Findings Directly Covered in Class:** `F-01` (SQLi), `F-04` (Path Traversal), `F-05` (Broken Access Control / IDOR), `F-08` (Hardcoded Secret, `debug=True`, & Incomplete Logout Session Invalidation).
- **6 Findings NOT Directly Covered in Class (exceeds the minimum of 4):** `F-02` (Jinja2 SSTI), `F-03` (Mass Assignment), `F-06` (Business Logic Duplicate Solve / Race Condition), `F-07` (Unpublished State-Bypass & Cross-Competition Scope Flaw), `F-09` (CSRF), and `F-10` (Excessive API Data Exposure & Unrestricted File Upload).

| Priority | Finding ID | Title | CWE | Curriculum Coverage | Severity | STRIDE | Attacker Role | Preconditions | Affected Assets |
|---|---|---|---|---|---|---|---|---|---|
| **1** | **F-01** | SQL Injection in Authentication and Search | CWE-89 | Covered (Lect 1, Lect 2 s.15/30/51) | **Critical** | Tampering / Info Disclosure / Spoofing | Unauthenticated (`E1`) / Player (`E2`) | Network access to `/login` or authenticated session for `/search` | `A1`, `A3`, `A5` |
| **2** | **F-02** | Server-Side Template Injection (SSTI) via `render_template_string` (plus XSS) | CWE-1336 / CWE-79 | **Not Directly Covered** (SSTI not taught; XSS in Lect 2 s.31/56) | **Critical** | Elevation of Privilege / Tampering | Authenticated Player (`E2`) or Author (`E3`) | Valid login to reach `/search`, `/dashboard`, or `/challenge/<id>` | `A4`, `A7`, `A8` |
| **3** | **F-03** | Vertical Privilege Escalation via Role Mass Assignment in `/profile` | CWE-915 | **Not Covered in Class** | **Critical** | Elevation of Privilege | Authenticated Player (`E2`) | Any registered player account | `A2`, `A3`, `A7` |
| **4** | **F-04** | Path Traversal in Challenge File Download (`/challenge-file`) | CWE-22 | Covered (Lect 1, Lect 2 s.25/55) | **Critical** | Info Disclosure | Authenticated Player (`E2`) | Any authenticated account | `A3`, `A4`, `A7` |
| **5** | **F-05** | Horizontal Broken Access Control (IDOR) on `/api/team/<tid>/activity` | CWE-639 | Covered (Lect 1 `view_grades`, Lect 2 s.33) | **High** | Information Disclosure / EoP | Authenticated Player (`E2`) | Valid login; another team has submitted flags | `A1`, `A6` |
| **6** | **F-06** | Business Logic Flaw: Duplicate Solve Score Farming & Race Condition | CWE-362 / CWE-840 | **Not Covered in Class** | **High** | Tampering | Authenticated Player (`E2`) in a Team | Valid flag for any single challenge and team membership | `A5` |
| **7** | **F-07** | Unpublished Challenge State-Bypass (`is_published=0`) & Unscoped `/leaderboard/<cid>` | CWE-840 / CWE-285 | **Not Covered in Class** | **High** | Information Disclosure / Tampering | Authenticated Player (`E2`) | Valid login; unpublished challenges or multiple competitions exist | `A2`, `A5` |
| **8** | **F-08** | Hardcoded `SECRET_KEY`, `debug=True`, & Incomplete Logout Session Cleanup | CWE-798 / CWE-489 / CWE-613 | Covered (Lect 1 s.33, Lect 2 s.32/34/35/54) | **High** | Spoofing / Info Disclosure / EoP | Unauthenticated (`E1`) / Player (`E2`) | Default config (`SECRET_KEY` unset, `debug=True`) or shared session | `A4`, `A7` |
| **9** | **F-09** | Missing Cross-Site Request Forgery (CSRF) Protection | CWE-352 | **Not Covered in Class** | **Medium** | Tampering / EoP | Unauthenticated (`E1`) targeting victim | Authenticated victim visits attacker-controlled page | `A3`, `A5`, `A7` |
| **10** | **F-10** | Excessive API Data Exposure (`flag_hash` / Plaintext Flags) & Unrestricted File Upload | CWE-200 / CWE-434 | **Not Covered in Class** | **High** | Information Disclosure / Tampering | Player (`E2`) / Author (`E3`) | Valid login for APIs; `author`/`admin` for `/manage/new` upload | `A1`, `A2`, `A7` |

---

## 2. Detailed Manual Code Review Findings

---

### Finding `F-01`: SQL Injection in `/login` and `/search`
- **Affected Route / Function:**
  - `POST /login` — `login()` (`app.py`, lines 136–147, specifically line 142)
  - `GET /search` — `search()` (`app.py`, lines 254–261, specifically line 258)
- **Vulnerable Code Pattern:**
  - Line 142: `sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)`
  - Line 258: `sql = f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"`
- **Expected vs. Actual Behavior:**
  - *Expected:* User input (`identity`, `q`) is bound strictly as data parameters using SQLite `?` placeholders so SQL syntax cannot be altered.
  - *Actual:* Raw user strings are interpolated directly into SQL statements before `db().execute(sql)`, allowing input characters such as quotes and SQL keywords to change query logic.
- **Verification Steps (Local Defensive Check):**
  1. Start the local app (`python app.py`) on `127.0.0.1:5000`.
  2. Observe that submitting a single quote in `/login` (`identity`) or `/search?q=` triggers a `sqlite3.OperationalError` syntax error (confirming untrusted input is parsed as SQL rather than literal text).
  3. After applying parameterized queries, verify the same special-character input returns a normal "Invalid credentials" or empty search result with HTTP 200 and zero SQL errors.
- **Impact:** Unauthorized database query manipulation, potential authentication logic bypass or cross-table data disclosure (`users`, `challenges`, `submissions`).
- **STRIDE Mapping:** **Tampering** (modifying query structure), **Information Disclosure** (reading arbitrary tables), **Spoofing** (impersonating accounts).
- **Severity Rationale:** **Critical** — `/login` is publicly accessible without authentication and directly guards identity verification.
- **Remediation:**
  - Use parameterized SQLite queries everywhere:
    - `db().execute("SELECT * FROM users WHERE username = ? OR email = ?", (identity, identity))`
    - `db().execute("SELECT id,title,category,points FROM challenges WHERE is_published = 1 AND (title LIKE ? OR category LIKE ?)", (f"%{q}%", f"%{q}%"))`
- **Before / After Evidence:**
  - *Before:* Unescaped quote in `q` or `identity` causes `sqlite3.OperationalError` (HTTP 500).
  - *After:* Parameterized query treats special characters as literal values (HTTP 200 / safe auth failure).
- **Regression Test:** `tests/test_security_regressions.py::test_sqli_login_and_search_parameterized`

---

### Finding `F-02`: Server-Side Template Injection (SSTI) & Cross-Site Scripting (XSS) via `page()` and `|safe`
- **Affected Route / Function:**
  - Helper `page(body, **kwargs)` (`app.py`, lines 28–29)
  - `GET /search` (`app.py`, line 260), `GET /dashboard` (`app.py`, lines 165–166), `GET /competition/<int:cid>` (`app.py`, line 177), `GET /challenge/<int:challenge_id>` (`app.py`, line 186), `GET /leaderboard/<int:cid>` (`app.py`, line 216), `GET /team/<int:team_id>` (`app.py`, line 224)
- **Vulnerable Code Pattern:**
  - `page()` calls `render_template_string(body, **kwargs)` on HTML strings built via string concatenation/f-strings containing untrusted user or database values (such as `q`, `announcements.body`, `challenges.title`, `teams.name`), and `/challenge` explicitly disables escaping via `{{c.description|safe}}`.
- **Expected vs. Actual Behavior:**
  - *Expected:* Templates are static files or constant strings; all dynamic user/database values are passed as Jinja context variables with autoescaping enabled.
  - *Actual:* Untrusted strings are treated as both raw HTML (enabling reflected/stored XSS) and Jinja2 template expressions (enabling server-side template evaluation).
- **Verification Steps (Local Defensive Check):**
  1. Log in as a demo player (`maya`) and navigate to `/search` with benign Jinja/HTML test characters (e.g., checking whether angle brackets are HTML-escaped in the response source and whether template expressions are rendered literally).
  2. After remediation, confirm HTML tags are encoded (`&lt;` / `&gt;`) and template braces render as literal text.
- **Impact:** Client-side script execution in victim browsers (stored/reflected XSS) and server-side template expression evaluation risking host compromise.
- **STRIDE Mapping:** **Elevation of Privilege** (server-side code execution via SSTI), **Tampering** (DOM manipulation via XSS).
- **Severity Rationale:** **Critical** — reachable by any authenticated player via `/search` and affects server execution context.
- **Remediation:**
  - Refactor all views to pass static template strings (or `.html` template files via `render_template()`) and pass all dynamic variables exclusively as template context parameters (`q=q`, `rows=rows`, `announcements=anns`).
  - Remove `|safe` from `c.description` and never interpolate untrusted data into the template source string itself.
- **Before / After Evidence:**
  - *Before:* Special HTML/template characters in `/search?q=` appear unescaped or evaluated in the HTML output.
  - *After:* All dynamic fields are strictly autoescaped by Jinja2 and rendered literally.
- **Regression Test:** `tests/test_security_regressions.py::test_xss_and_ssti_escaped_in_search_and_challenge`

---

### Finding `F-03`: Vertical Privilege Escalation via Role Mass Assignment in `/profile`
- **Affected Route / Function:** `GET/POST /profile` — `profile()` (`app.py`, lines 235–245)
- **Vulnerable Code Pattern:**
  - Lines 239–240:
    ```python
    role = request.form.get("role")
    if role: db().execute("UPDATE users SET role=? WHERE id=?", (role, session["user_id"]))
    ```
  - Line 245 renders an editable `<input name=role value="{{u.role}}">` form field.
- **Expected vs. Actual Behavior:**
  - *Expected:* Regular players can only update non-privileged profile attributes (e.g., `email`); `users.role` must be immutable from `/profile` and manageable only by administrators.
  - *Actual:* Any authenticated player can submit `role=admin` or `role=author` to `/profile`, updating their own `users.role` in SQLite and immediately passing `@role_required("admin", "author")` checks on `/manage`, `/manage/new`, and `/manage/announcement`.
- **Verification Steps (Local Defensive Check):**
  1. Log in as `maya` (`role=player`) and confirm `GET /manage` returns HTTP `403 Forbidden`.
  2. Submit `POST /profile` with `email=maya@cyberrange.local` and `role=admin`, then check `GET /api/me` and `GET /manage`.
  3. After remediation, verify submitting `role=admin` to `/profile` is ignored and `GET /manage` continues to return HTTP `403`.
- **Impact:** Complete vertical privilege escalation from standard player to competition administrator.
- **STRIDE Mapping:** **Elevation of Privilege**.
- **Severity Rationale:** **Critical** — trivial single-request elevation available to any newly registered account.
- **Remediation:**
  - Remove the `role` input field from `/profile` and remove the `UPDATE users SET role=?` statement from `profile()`.
  - Restrict role assignment exclusively to an admin-only endpoint with allowlisted role values (`player`, `author`, `admin`).
- **Before / After Evidence:**
  - *Before:* `maya` changes role via `/profile` and receives HTTP `200` on `/manage`.
  - *After:* `maya`'s role remains `player` in DB and `/manage` returns HTTP `403`.
- **Regression Test:** `tests/test_security_regressions.py::test_profile_cannot_escalate_role`

---

### Finding `F-04`: Path Traversal in `/challenge-file` & Unsanitized Upload Filename in `/manage/new`
- **Affected Route / Function:**
  - `GET /challenge-file/<path:filename>` — `challenge_file()` (`app.py`, lines 247–252)
  - `POST /manage/new` — `new_challenge()` (`app.py`, lines 270–283, specifically lines 275–277)
- **Vulnerable Code Pattern:**
  - Line 250: `path = os.path.join(app.config["UPLOAD_FOLDER"], filename)` followed by `send_file(path, as_attachment=True)` with `<path:filename>` converter allowing `/` and `..` segments.
  - Line 277: `f.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))` using raw `f.filename` without `secure_filename()`, extension validation, or size limits.
- **Expected vs. Actual Behavior:**
  - *Expected:* Downloads must strictly resolve inside `UPLOAD_FOLDER` (rejecting traversal sequences or absolute paths), and uploads must sanitize filenames, restrict allowed extensions, and enforce a maximum file size.
  - *Actual:* Relative traversal paths escape `instance/uploads/` to read files such as `instance/cyberrange.sqlite` or `app.py`; raw upload filenames allow overwriting arbitrary paths outside `UPLOAD_FOLDER`.
- **Verification Steps (Local Defensive Check):**
  1. As an authenticated user, inspect how `os.path.join(UPLOAD_FOLDER, filename)` resolves paths containing parent-directory segments (`..`) against `instance/uploads/`.
  2. After remediation with `send_from_directory()` and `secure_filename()`, verify traversal attempts return HTTP `400` or `404` and only legitimate files inside `UPLOAD_FOLDER` are served.
- **Impact:** Disclosure of application source code (`app.py`), SQLite database (`cyberrange.sqlite`), or host configuration files; arbitrary file overwrite on upload.
- **STRIDE Mapping:** **Information Disclosure** (arbitrary file read), **Tampering / Elevation of Privilege** (arbitrary file write).
- **Severity Rationale:** **Critical** — exposes the entire database and source code to any authenticated user.
- **Remediation:**
  - Replace `os.path.join` + `send_file` with Flask's `send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=True)` combined with `werkzeug.utils.secure_filename()` and verifying the filename is associated with a published challenge.
  - On upload, sanitize with `secure_filename()`, validate against an allowlist of safe extensions (e.g., `.txt`, `.zip`, `.pdf`, `.png`), prefix with a UUID, and configure `app.config["MAX_CONTENT_LENGTH"]`.
- **Before / After Evidence:**
  - *Before:* `os.path.join` resolves outside `instance/uploads/` and returns non-upload files.
  - *After:* Any path containing traversal characters or outside `UPLOAD_FOLDER` is rejected with HTTP `400`/`404`.
- **Regression Test:** `tests/test_security_regressions.py::test_challenge_file_blocks_path_traversal`

---

### Finding `F-05`: Inter-Team IDOR & Plaintext Flag / Flag-Hash Exposure in REST APIs
- **Affected Route / Function:**
  - `GET /api/team/<int:tid>/activity` — `api_team_activity()` (`app.py`, lines 310–316)
  - `GET /api/challenge/<int:cid>` — `api_challenge()` (`app.py`, lines 303–308)
- **Vulnerable Code Pattern:**
  - `api_team_activity(tid)` never verifies that `session["user_id"]` belongs to team `tid` (or is `admin`), and directly selects and returns `submissions.submitted_flag` (plaintext!) for all team submissions.
  - `api_challenge(cid)` runs `SELECT * FROM challenges WHERE id=?` and returns the entire row via `jsonify(dict(c))`, exposing `flag_hash` and unpublished challenges (`is_published=0`).
- **Expected vs. Actual Behavior:**
  - *Expected:* Team activity is accessible only to members of that team (or admins) and should never return raw submitted flags (or at minimum mask/omit them); challenge APIs must return only public fields (`id`, `title`, `category`, `description`, `points`, `hint`, `file_name`) for published challenges.
  - *Actual:* Any player can query another team's `tid` to view their plaintext correct flags and copy them; any player can fetch `flag_hash` for offline cracking.
- **Verification Steps (Local Defensive Check):**
  1. Log in as `maya` (Team 1 `NullPointers`) and request `GET /api/team/2/activity` (Team 2 `PacketPirates`) and `GET /api/challenge/1`.
  2. Observe HTTP `200` returning Team 2's submissions including `submitted_flag`, and `/api/challenge/1` returning `flag_hash`.
  3. After remediation, verify `GET /api/team/2/activity` returns HTTP `403` for `maya`, and `GET /api/challenge/1` omits `flag_hash`.
- **Impact:** Direct theft of solved flags from rival teams, undermining competition integrity; exposure of `flag_hash` enables offline brute-force attacks.
- **STRIDE Mapping:** **Information Disclosure**, **Elevation of Privilege** (horizontal access control bypass / IDOR).
- **Severity Rationale:** **High** — breaks core CTF confidentiality and horizontal tenant isolation between teams.
- **Remediation:**
  - In `api_team_activity(tid)`, verify `session["user_id"]` is a member of `tid` (or has role `admin`), else `abort(403)`; omit `submitted_flag` from API responses (or avoid storing plaintext correct flags).
  - In `api_challenge(cid)`, explicitly select only safe non-secret columns and enforce `is_published = 1` for non-staff users.
- **Before / After Evidence:**
  - *Before:* Player in Team 1 receives HTTP `200` with Team 2's `submitted_flag` and challenge `flag_hash`.
  - *After:* Cross-team request returns HTTP `403`; challenge API returns only safe public columns.
- **Regression Test:** `tests/test_security_regressions.py::test_api_idor_and_flag_hash_hidden`

---

### Finding `F-06`: Duplicate Solve Score Farming & Race Condition in `/submit/<int:challenge_id>`
- **Affected Route / Function:** `POST /submit/<int:challenge_id>` — `submit()` (`app.py`, lines 191–208) and `SCHEMA` `solves` table (`app.py`, lines 44–45)
- **Vulnerable Code Pattern:**
  - `solves` table has no `UNIQUE(team_id, challenge_id)` constraint.
  - Lines 202–205 insert into `solves` every time `correct` is `True` without checking if the team has already solved `challenge_id`.
- **Expected vs. Actual Behavior:**
  - *Expected:* A team can earn points for a given challenge **at most once**, even under repeated or concurrent flag submissions.
  - *Actual:* Submitting the same valid flag multiple times (sequentially or concurrently) inserts multiple rows into `solves`, multiplying the team's leaderboard score indefinitely.
- **Verification Steps (Local Defensive Check):**
  1. Log in as `maya` (Team 1) and submit the valid demo flag for Challenge 1 twice to `POST /submit/1`.
  2. Check `/leaderboard/1` and observe Team 1's score increases by `100` each time (`100` -> `200` -> `300`).
  3. After remediation, verify repeated submissions flash "Already solved" and keep the score capped at `100`.
- **Impact:** Complete corruption of competition scoring and leaderboard fairness.
- **STRIDE Mapping:** **Tampering** (business-logic integrity violation).
- **Severity Rationale:** **High** — directly breaks the primary business invariant of a CTF platform ("one solve, one score") and is trivially repeatable.
- **Remediation:**
  - Add `UNIQUE(team_id, challenge_id)` constraint to the `solves` table.
  - In `submit()`, use `INSERT OR IGNORE INTO solves(...)` (or check `cur.rowcount == 1` inside a transaction) and only flash "Points added" when a new solve row is actually inserted.
- **Before / After Evidence:**
  - *Before:* Two valid submissions of Challenge 1 yield `200` points on `/leaderboard/1`.
  - *After:* Database `UNIQUE` constraint ensures only one solve row exists (`100` points total).
- **Regression Test:** `tests/test_security_regressions.py::test_duplicate_flag_submission_awards_points_once`

---

### Finding `F-07`: Unpublished Challenge State-Bypass (`is_published=0`) & Unscoped `/leaderboard/<cid>`
- **Curriculum Coverage:** **Not Covered in Class** (`CWE-840` / `CWE-285`)
- **Affected Route / Function:**
  - `GET /competition/<int:cid>` (`app.py`, line 174)
  - `GET /challenge/<int:challenge_id>` (`app.py`, line 183)
  - `POST /submit/<int:challenge_id>` (`app.py`, line 194)
  - `GET /search` (`app.py`, line 258)
  - `GET /api/challenge/<int:cid>` (`app.py`, line 306)
  - `GET /leaderboard/<int:cid>` (`app.py`, lines 210–216)
- **Vulnerable Code Pattern:**
  - Challenges 3 ("Team Spirit") and 4 ("The Scorekeeper") are seeded with `is_published = 0` (`app.py`, lines 81–82), yet none of the player-facing queries filter `WHERE is_published = 1`.
  - Additionally, `leaderboard(cid)` accepts `<int:cid>` in the URL but never validates that the competition exists or filters `solves` by `challenges.competition_id = ?`, aggregating all solves globally.
- **Expected vs. Actual Behavior:**
  - *Expected:* Unpublished challenges (`is_published = 0`) are hidden from players (`404`), and `/leaderboard/<cid>` validates `cid` and sums only solves belonging to that competition.
  - *Actual:* Players view and submit flags to unpublished challenges (`200`), and `/leaderboard/999` returns `200` with global team scores.
- **Verification Steps (Local Defensive Check):**
  1. Log in as `maya` (`player`), request `GET /challenge/3` and `GET /leaderboard/999`, and observe HTTP `200` for both.
  2. After remediation, verify `/challenge/3`, `/submit/3`, `/api/challenge/3`, and `/leaderboard/999` return HTTP `404` for players.
- **Impact:** Premature disclosure of unreleased CTF challenges, unauthorized early scoring, and inaccurate cross-competition standings.
- **STRIDE Mapping:** **Information Disclosure**, **Tampering**.
- **Severity Rationale:** **High** — violates competition state invariants and fairness boundaries.
- **Remediation:**
  - Add `AND is_published = 1` to all player-facing challenge queries (and reject `/submit/<id>` with `404` if `is_published != 1` or competition `status != 'open'`).
  - In `leaderboard(cid)`, verify `competitions.id = cid` (`abort(404)` if absent) and `JOIN challenges ch ON ch.id = s.challenge_id AND ch.competition_id = ?`.
- **Before / After Evidence:**
  - *Before:* Player accesses `/challenge/3` (`is_published=0`) and `/leaderboard/999` with HTTP `200`.
  - *After:* Both return HTTP `404`; only `is_published=1` challenges appear and scores are scoped per competition.
- **Regression Test:** `tests/test_security_regressions.py::test_unpublished_challenges_and_leaderboard_scoped`

---

### Finding `F-08`: Hardcoded Default `SECRET_KEY`, Enabled Flask `debug=True`, & Incomplete Logout Session Cleanup
- **Curriculum Coverage:** Covered in Class (`Lect 1` s.33, `Lect 2` s.32/34/35/54 — `CWE-798`, `CWE-489`, `CWE-613`)
- **Affected Route / Function:** Application configuration, startup, and `GET /logout` (`app.py`, lines 7, 154–157, and 320)
- **Vulnerable Code Pattern:**
  - Line 7: `app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`
  - Line 156: `session.pop("user_id", None)` leaves `session["role"]` intact after logout.
  - Line 320: `app.run(host="127.0.0.1", port=5000, debug=True)`
- **Expected vs. Actual Behavior:**
  - *Expected:* `SECRET_KEY` is a high-entropy secret from environment/secret storage, `debug` defaults to `False`, session cookies enforce `HttpOnly` + `SameSite=Lax`, and `/logout` calls `session.clear()`.
  - *Actual:* Static default `SECRET_KEY` enables offline cookie forgery, `debug=True` exposes interactive Werkzeug tracebacks, and `/logout` leaves `session["role"]` in the cookie.
- **Verification Steps (Local Defensive Check):**
  1. Check `app.config["SECRET_KEY"] == "cyberrange-dev-secret-change-me"` (`True`) and inspect session keys remaining after `GET /logout` (`{'role': 'player'}`).
  2. After remediation, verify `app.debug` is `False`, `session` is `{}` after logout, and cookie flags are hardened.
- **Impact:** Session forgery, stale privilege state across account switches, and stack-trace/debugger exposure.
- **STRIDE Mapping:** **Spoofing**, **Information Disclosure**, **Elevation of Privilege**.
- **Severity Rationale:** **High** — undermines cryptographic session integrity and production hardening.
- **Remediation:**
  - Require `SECRET_KEY` from environment (fallback to ephemeral `secrets.token_hex(32)` only in local dev, never a hardcoded string), set `debug=False` by default, configure `SESSION_COOKIE_HTTPONLY = True` and `SESSION_COOKIE_SAMESITE = "Lax"`, and use `session.clear()` in `logout()`.
- **Before / After Evidence:**
  - *Before:* Hardcoded `SECRET_KEY`, `debug=True`, and `{'role': 'player'}` remaining after `/logout`.
  - *After:* High-entropy secret, `debug=False`, hardened cookie flags, and `{}` empty session after logout.
- **Regression Test:** `tests/test_security_regressions.py::test_secure_config_and_logout_clears_session`

---

### Finding `F-09`: Missing Cross-Site Request Forgery (CSRF) Protection
- **Affected Route / Function:** All state-changing `POST` endpoints: `/register`, `/login`, `/submit/<id>`, `/team/join`, `/profile`, `/manage/new`, `/manage/announcement`, plus state-changing `GET /logout` (`app.py`, lines 116–295)
- **Vulnerable Code Pattern:**
  - HTML forms emit no CSRF token, server endpoints perform no token validation, `SESSION_COOKIE_SAMESITE` is unset, and `/logout` accepts `GET`.
- **Expected vs. Actual Behavior:**
  - *Expected:* Every state-changing request validates a per-session anti-CSRF token and uses `POST` (including `/logout`), reinforced by `SameSite=Lax` cookies.
  - *Actual:* Cross-origin forms submitted by an authenticated user's browser are accepted without origin or token verification.
- **Verification Steps (Local Defensive Check):**
  1. Send a `POST` request to `/profile` or `/manage/announcement` with a valid session cookie and no CSRF token; observe HTTP `302` (accepted and processed).
  2. After remediation, verify `POST` requests without a valid CSRF token are rejected with HTTP `400`/`403`.
- **Impact:** An attacker can trick an authenticated admin/author or player into modifying their profile, joining teams, or publishing malicious challenges/announcements.
- **STRIDE Mapping:** **Tampering**, **Elevation of Privilege**.
- **Severity Rationale:** **Medium** — requires user interaction (visiting a third-party page while logged in), but affects privileged admin/author actions.
- **Remediation:**
  - Implement synchronizer-token CSRF validation (e.g., per-session `secrets.token_urlsafe(32)` verified in `@app.before_request` for all `POST`/`PUT`/`DELETE` requests, or `Flask-WTF` `CSRFProtect`), set `SESSION_COOKIE_SAMESITE = "Lax"`, and change `/logout` to `POST`.
- **Before / After Evidence:**
  - *Before:* `POST` requests without CSRF token succeed (`302`).
  - *After:* `POST` requests missing or presenting an invalid CSRF token return HTTP `400`/`403`.
- **Regression Test:** `tests/test_security_regressions.py::test_csrf_token_required_on_post_routes`

---

### Finding `F-10`: Excessive API Data Exposure (`flag_hash` & Plaintext Flags) & Unrestricted File Upload
- **Curriculum Coverage:** **Not Covered in Class** (`CWE-200` / OWASP API3 & `CWE-434`)
- **Affected Route / Function:**
  - `GET /api/challenge/<int:cid>` — `api_challenge()` (`app.py`, lines 303–308)
  - `POST /submit/<int:challenge_id>` & `GET /api/team/<int:tid>/activity` (`app.py`, lines 200–201, 313–315)
  - `POST /manage/new` — `new_challenge()` (`app.py`, lines 273–283)
- **Vulnerable Code Pattern:**
  - `api_challenge()` runs `SELECT * FROM challenges` and returns the full database row as JSON, leaking `flag_hash`.
  - `submit()` stores `submitted_flag` in plaintext even when correct, and `api_team_activity()` returns it directly in JSON.
  - `new_challenge()` saves uploaded files with no extension/MIME allowlist, no `MAX_CONTENT_LENGTH` size cap, and unsanitized `f.filename`.
- **Expected vs. Actual Behavior:**
  - *Expected:* API endpoints project only safe, non-sensitive public fields (never `flag_hash` or plaintext correct flags); file uploads enforce extension allowlists, UUID filenames via `secure_filename()`, and a strict size cap.
  - *Actual:* `GET /api/challenge/1` returns `flag_hash`; team activity returns plaintext `submitted_flag`; `/manage/new` accepts arbitrary file types and unbounded sizes.
- **Verification Steps (Local Defensive Check):**
  1. Log in as `maya`, request `GET /api/challenge/1`, and verify `"flag_hash"` is present in the JSON response.
  2. After remediation, verify `"flag_hash"` and `"submitted_flag"` are absent from API responses and disallowed file extensions (e.g., `.py`, `.exe`, `.html`) or oversized files are rejected on `/manage/new`.
- **Impact:** Offline flag hash cracking, plaintext flag disclosure, disk exhaustion, and dangerous file upload abuse.
- **STRIDE Mapping:** **Information Disclosure**, **Tampering**, **Denial of Service**.
- **Severity Rationale:** **High** — directly exposes secret CTF flag material via API schema over-exposure and leaves upload handling unrestricted.
- **Remediation:**
  - Explicitly project safe columns in `/api/challenge/<cid>` (`id, competition_id, title, category, description, points, hint, file_name`), omit `submitted_flag` from `/api/team/<tid>/activity` (and mask/avoid storing plaintext correct flags).
  - Configure `app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024`, sanitize filenames with `secure_filename()`, prefix with UUID, and enforce an allowlist (`{".txt", ".pdf", ".zip", ".png", ".jpg", ".pcap"}`).
- **Before / After Evidence:**
  - *Before:* `GET /api/challenge/1` returns `"flag_hash"`; `/manage/new` accepts any extension and size.
  - *After:* API omits `flag_hash` and `submitted_flag`; `/manage/new` rejects disallowed extensions with HTTP `400`.
- **Regression Test:** `tests/test_security_regressions.py::test_api_hides_sensitive_fields_and_upload_restricted`
