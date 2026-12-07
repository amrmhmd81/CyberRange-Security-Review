# CyberRange CTF Platform — Threat Model & Level 1 Data Flow Diagram

**Project:** CyberRange Product Security Review  
**Target Application:** CyberRange CTF Competition Platform (`app.py`, Flask 3.1.0, Werkzeug 3.1.3, SQLite3)  
**Assessment Phase:** Pre-Production Product Security Architecture Review (Part 1: Threat Modeling)

---

## 1. System Overview & Scope

### 1.1 Application Purpose & Architecture
CyberRange is a Capture The Flag (CTF) competition web application built as a monolithic Python Flask application (`app.py`). It uses:
- **Web Framework & Templating:** Flask `3.1.0` with Jinja2 (`render_template_string` via helper `page()`) and Werkzeug `3.1.3` (`generate_password_hash`, `check_password_hash`, development server with `debug=True`).
- **Session Management:** Flask client-side HMAC-signed cookie sessions using `app.config["SECRET_KEY"]`.
- **Database:** Embedded SQLite3 database (`instance/cyberrange.sqlite`) accessed directly through `sqlite3.connect` in `db()`.
- **File Storage:** Local filesystem directory (`instance/uploads/`) for challenge attachments uploaded via `/manage/new` and served via `/challenge-file/<path:filename>`.
- **User Roles:** `player` (default on registration), `author` (challenge creation and announcements), and `admin` (competition/challenge/announcement management).

### 1.2 In-Scope Components
- All HTTP HTML routes and JSON API endpoints defined in `app.py` (`/` through `/api/team/<int:tid>/activity`).
- Authentication (`register`, `login`, `logout`), session cookies, and authorization decorators (`login_required`, `role_required`).
- SQLite schema (`users`, `teams`, `members`, `competitions`, `challenges`, `submissions`, `solves`, `announcements`).
- File upload and download handling in `instance/uploads/`.
- Server runtime configuration (`SECRET_KEY`, `debug=True`).

### 1.3 Assumptions & Out-of-Scope Items
- **Deployment Assumption:** Currently runs on `127.0.0.1:5000` over plain HTTP in local development/review mode, evaluated against production-readiness requirements.
- **Out of Scope:** Underlying host OS kernel patching, physical datacenter security, external DNS/TLS certificate authority infrastructure, and third-party Python/pip package supply-chain build internals outside `requirements.txt`.

---

## 2. External Entities (Actors & Privilege Levels)

| Entity ID | Actor Name | Privilege Level | Description & Capabilities |
|---|---|---|---|
| **E1** | Unauthenticated Visitor / External Attacker | None (Anonymous) | Can reach `/`, `/login`, `/register`, static/error responses, and forge/replay cookies or trigger Werkzeug debug endpoints if exposed. |
| **E2** | Authenticated Player | `role = "player"` | Registers/logs in, views competitions/challenges/leaderboards, searches challenges, joins teams via `invite_code`, submits flags, edits profile, downloads challenge files, and queries `/api/*`. |
| **E3** | Challenge Author | `role = "author"` | Inherits all player capabilities plus `/manage`, `/manage/new` (creating challenges and uploading files), and `/manage/announcement`. |
| **E4** | Competition Administrator | `role = "admin"` | Highest application role; accesses all `/manage*` routes (shared `@role_required("admin", "author")`) and manages competition content/announcements. |

---

## 3. Assets Inventory

| Asset ID | Asset Name | Location in Code / Data Store | Security Properties (CIA) & Business Impact |
|---|---|---|---|
| **A1** | Challenge Flags & Flag Hashes | `challenges.flag_hash`, plaintext `submissions.submitted_flag` | **Confidentiality, Integrity:** Leakage allows players to claim solves without solving challenges; tampering breaks competition fairness. |
| **A2** | Unpublished Challenges & Hints | `challenges` (`is_published = 0`, `hint`, `file_name`) | **Confidentiality:** Premature disclosure leaks upcoming competition challenges before release. |
| **A3** | User Credentials, PII & Role Assignments | `users` (`password_hash`, `email`, `username`, `role`) | **Confidentiality, Integrity:** Compromise exposes user emails/hashes or allows unauthorized privilege escalation to `admin`/`author`. |
| **A4** | Session Signing Secret & Cookie Integrity | `app.config["SECRET_KEY"]`, browser `session` cookie | **Confidentiality, Integrity:** Knowing or forging `SECRET_KEY` lets any attacker mint arbitrary `user_id`/`role` session cookies. |
| **A5** | Competition Scoring & Leaderboard Integrity | `solves` (`points_awarded`), `teams`, `members` | **Integrity, Availability:** Duplicate solves, race conditions, or unauthorized edits corrupt leaderboard rankings. |
| **A6** | Team Invite Codes & Private Team Activity | `teams.invite_code`, `submissions` per `team_id` | **Confidentiality:** Unauthorized access leaks team invite codes or other teams' submitted flags via `/api/team/<tid>/activity`. |
| **A7** | Host Filesystem & Uploaded Challenge Artifacts | `instance/uploads/`, `instance/cyberrange.sqlite`, `app.py` | **Confidentiality, Integrity, Availability:** Path traversal, arbitrary file upload, or SSTI/Werkzeug debug RCE can read/overwrite server files or compromise the host. |
| **A8** | Victim Browser DOM & Authenticated Session Context | Rendered HTML returned by `page()` | **Integrity, Confidentiality:** Stored/reflected XSS allows attackers to hijack victim actions (e.g., CSRF/admin actions) inside the victim's browser. |

---

## 4. Entry Points (Attack Surface)

| Entry Point ID | Route(s) & HTTP Method(s) | Auth / Role Enforced | Untrusted Inputs & Parameters |
|---|---|---|---|
| **EP1** | `GET /`, `GET/POST /register`, `GET/POST /login`, `GET /logout` | Public (none) | Form fields: `username`, `email`, `password`, `identity` |
| **EP2** | `GET /dashboard`, `GET /competition/<int:cid>`, `GET /challenge/<int:challenge_id>`, `GET /leaderboard/<int:cid>`, `GET /search` | `@login_required` | Path params: `cid`, `challenge_id`; Query param: `q` |
| **EP3** | `POST /submit/<int:challenge_id>` | `@login_required` | Path param: `challenge_id`; Form field: `flag` |
| **EP4** | `GET /team/<int:team_id>`, `POST /team/join`, `GET/POST /profile` | `@login_required` | Path param: `team_id`; Form fields: `team_id`, `invite_code`, `email`, `role` |
| **EP5** | `GET /challenge-file/<path:filename>` | `@login_required` | Path param: `filename` (supports slashes via `<path:...>`) |
| **EP6** | `GET /manage`, `GET/POST /manage/new`, `POST /manage/announcement` | `@role_required("admin", "author")` | Form fields: `title`, `category`, `description`, `points`, `flag`, `hint`, `body`; Multipart file: `file` (`f.filename`) |
| **EP7** | `GET /api/me`, `GET /api/challenge/<int:cid>`, `GET /api/team/<int:tid>/activity` | `@login_required` | Path params: `cid`, `tid` |
| **EP8** | HTTP Request Cookies & Werkzeug Debug Console | Implicit (HTTP/Framework) | `Cookie: session=...`, Werkzeug debugger `/console` when `debug=True` |

---

## 5. Processes & Data Stores

### 5.1 Processes (`P1`–`P7`)

| Process ID | Process Name | Mapped Functions / Routes in `app.py` | Core Responsibilities |
|---|---|---|---|
| **P1** | Authentication & Session Manager | `register()`, `login()`, `logout()`, `login_required()`, `role_required()`, `index()` | Validates credentials, creates/clears Flask `session` cookies, enforces authentication and role checks. |
| **P2** | Competition, Challenge & Search Renderer | `dashboard()`, `competition()`, `challenge()`, `search()`, `page()` | Queries competitions/challenges/announcements and dynamically renders HTML via `render_template_string`. |
| **P3** | Flag Verification & Scoring Engine | `submit()`, `leaderboard()` | Verifies submitted flags against `flag_hash`, records `submissions` and `solves`, aggregates team scores. |
| **P4** | Team & User Profile Manager | `team_detail()`, `join_team()`, `profile()` | Displays team rosters, validates team `invite_code` membership joins, updates user `email` and `role`. |
| **P5** | Challenge File Service | `challenge_file()`, upload logic in `new_challenge()` | Saves uploaded challenge attachments to `instance/uploads/` and serves files via `send_file()`. |
| **P6** | Admin & Author Content Manager | `manage()`, `new_challenge()`, `announcement()` | Allows `admin`/`author` accounts to list challenges, create new challenges, and publish announcements. |
| **P7** | JSON REST API Service | `api_me()`, `api_challenge()`, `api_team_activity()` | Returns JSON representations of current user info, challenge rows, and team submission activity. |

### 5.2 Data Stores (`DS1`–`DS3`)

| Data Store ID | Name & Backing Technology | Contents |
|---|---|---|
| **DS1** | **CyberRange SQLite Database** (`instance/cyberrange.sqlite`) | Tables: `users`, `teams`, `members`, `competitions`, `challenges`, `submissions`, `solves`, `announcements`. |
| **DS2** | **Local File System Uploads** (`instance/uploads/`) | Challenge attachment files (e.g., `evidence_readme.txt` and author-uploaded files). |
| **DS3** | **Client Browser Session Cookie Store** (Flask Signed Cookie) | Serialized JSON payload containing `user_id` and `role`, signed with `SECRET_KEY`. |

---

## 6. Trust Boundaries

| Boundary ID | Boundary Name | Separated Sides | Security Assumption / Control Expected at Boundary |
|---|---|---|---|
| **TB1** | **Network / Browser-to-Server Boundary** | Untrusted External Clients (`E1`–`E4`, `DS3`) ↔ Flask Web Application (`P1`–`P7`) | All incoming HTTP parameters, headers, cookies, and file uploads must be treated as untrusted, authenticated, validated, CSRF-protected, and output-encoded. |
| **TB2** | **Authentication, Role & Team Authorization Boundary** | Unauthenticated (`E1`) vs. Player (`E2`) vs. Author/Admin (`E3`/`E4`), and Team A vs. Team B | Requests reaching `P2`–`P7` must verify valid identity (`user_id`), fresh role authorization (`admin`/`author`), publication state (`is_published`), and team/object ownership. |
| **TB3** | **Application-to-Persistence & Host OS Boundary** | Flask Application Processes (`P1`–`P7`) ↔ Persistence (`DS1` SQLite DB, `DS2` Local Filesystem) | SQL queries must be parameterized, file paths canonicalized within `UPLOAD_FOLDER`, uploaded files sanitized/restricted, and template rendering separated from user data. |

---

## 7. Data Flows Inventory (`DF1`–`DF18`)

| Flow ID | Source | Destination | Data Carried | Protocol / Mechanism | Trust Boundary Crossed |
|---|---|---|---|---|---|
| **DF1** | `E1` | `P1` | Registration/login credentials (`username`, `email`, `password`, `identity`) | HTTP POST | `TB1` |
| **DF2** | `P1` | `DS3` | Signed Flask `session` cookie (`user_id`, `role`) | HTTP `Set-Cookie` | `TB1` |
| **DF3** | `P1` | `DS1` | User lookup query & new user insert (`users` table) | In-process SQLite | `TB3` |
| **DF4** | `E2`/`E3`/`E4` | `P2` | Navigation requests & search query (`cid`, `challenge_id`, `q`) + `session` cookie | HTTP GET | `TB1`, `TB2` |
| **DF5** | `P2` | `DS1` | Queries for `competitions`, `challenges`, `announcements` | In-process SQLite | `TB3` |
| **DF6** | `P2` | `E2`/`E3`/`E4` | Rendered HTML pages (`dashboard`, `challenge`, `search` results) | HTTP Response | `TB1` |
| **DF7** | `E2` | `P3` | Flag submission (`challenge_id`, `flag`) + `session` cookie | HTTP POST | `TB1`, `TB2` |
| **DF8** | `P3` | `DS1` | Verify `flag_hash`, insert `submissions` & `solves`, query `leaderboard` | In-process SQLite | `TB3` |
| **DF9** | `E2`/`E3`/`E4` | `P4` | Team join (`team_id`, `invite_code`), team detail (`team_id`), profile update (`email`, `role`) | HTTP GET/POST | `TB1`, `TB2` |
| **DF10** | `P4` | `DS1` | Read/write `teams`, `members`, `users` (`email`, `role`) | In-process SQLite | `TB3` |
| **DF11** | `E2`/`E3`/`E4` | `P5` | Challenge file download request (`filename`) | HTTP GET | `TB1`, `TB2` |
| **DF12** | `P5` | `DS2` | Read file bytes from `instance/uploads/` (or host path on traversal) | Local File I/O | `TB3` |
| **DF13** | `P5` | `E2`/`E3`/`E4` | Binary/text file download stream (`send_file`) | HTTP Response | `TB1` |
| **DF14** | `E3`/`E4` | `P6` | New challenge fields (`title`, `description`, `flag`, `file`) & announcements | HTTP GET/POST | `TB1`, `TB2` |
| **DF15** | `P6` | `DS1` | Insert `challenges` (`flag_hash`, `file_name`) and `announcements` | In-process SQLite | `TB3` |
| **DF16** | `P6` | `DS2` | Save uploaded multipart file (`f.save(...)`) | Local File I/O | `TB3` |
| **DF17** | `E2`/`E3`/`E4` | `P7` | REST API requests (`/api/me`, `/api/challenge/<cid>`, `/api/team/<tid>/activity`) | HTTP GET | `TB1`, `TB2` |
| **DF18** | `P7` | `DS1` | Read `users`, `challenges` (all columns), `submissions` (with `submitted_flag`) | In-process SQLite | `TB3` |

---

## 8. Diagrams

### 8.1 Context Diagram (Level 0 DFD)

```mermaid
flowchart LR
    E1["E1: Unauthenticated Visitor / Attacker"]
    E2["E2: Authenticated Player"]
    E3["E3: Challenge Author"]
    E4["E4: Competition Admin"]
    SYS(("0: CyberRange CTF Web Platform"))

    E1 -->|"Login / Register / Public Requests"| SYS
    SYS -->|"Session Cookie / Login & Error Pages"| E1
    E2 -->|"Browse Challenges, Join Team, Submit Flags, API Calls"| SYS
    SYS -->|"HTML Pages, Files, Leaderboard, JSON APIs"| E2
    E3 -->|"Create Challenges, Upload Files, Post Announcements"| SYS
    SYS -->|"Management Views & Confirmation"| E3
    E4 -->|"Administer Challenges & Announcements"| SYS
    SYS -->|"Admin Views & Competition State"| E4
```

### 8.2 Level 1 Data Flow Diagram (DFD)

> Note: A high-resolution, print-ready SVG version of this Level 1 DFD is provided in [`dfd_level1.html`](dfd_level1.html).

```mermaid
flowchart LR
    subgraph EXT["External Entities (Untrusted Clients)"]
        E1["E1: Unauthenticated User"]
        E2["E2: Authenticated Player"]
        E3["E3: Challenge Author"]
        E4["E4: Admin"]
        DS3[("DS3: Browser Session Cookie")]
    end

    subgraph TB1["Trust Boundary TB1 & TB2: Flask Application Server & AuthZ Layer"]
        subgraph PUB["Public Auth Zone"]
            P1(("P1: Auth & Session Manager"))
        end
        subgraph PLY["Authenticated Player Zone (login_required)"]
            P2(("P2: Competition & Search Renderer"))
            P3(("P3: Flag & Scoring Engine"))
            P4(("P4: Team & Profile Manager"))
            P5(("P5: Challenge File Service"))
            P7(("P7: JSON REST API Service"))
        end
        subgraph ADM["Author / Admin Zone (role_required)"]
            P6(("P6: Admin & Content Manager"))
        end
    end

    subgraph TB3["Trust Boundary TB3: Persistence & Host OS"]
        DS1[("DS1: SQLite DB - cyberrange.sqlite")]
        DS2[("DS2: Local Uploads - instance/uploads")]
    end

    E1 -->|"DF1: Credentials"| P1
    P1 -->|"DF2: Session Cookie"| DS3
    P1 <-->|"DF3: Users R/W"| DS1

    E2 -->|"DF4: Browse / Search"| P2
    P2 <-->|"DF5: Comps/Challenges/Anns"| DS1
    P2 -->|"DF6: Rendered HTML"| E2

    E2 -->|"DF7: Flag Submit"| P3
    P3 <-->|"DF8: Submissions & Solves"| DS1

    E2 -->|"DF9: Join Team / Profile"| P4
    P4 <-->|"DF10: Teams/Members/Users"| DS1

    E2 -->|"DF11: File Request"| P5
    DS2 -->|"DF12: Read File"| P5
    P5 -->|"DF13: File Download"| E2

    E3 -->|"DF14: Create Challenge/Ann"| P6
    E4 -->|"DF14: Manage Content"| P6
    P6 -->|"DF15: Write Challenges/Anns"| DS1
    P6 -->|"DF16: Save Upload"| DS2

    E2 -->|"DF17: API GET Requests"| P7
    P7 <-->|"DF18: Query Users/Challenges/Submissions"| DS1
```

---

## 9. STRIDE Threat Analysis Matrix

| Threat ID | STRIDE Category | Affected Element / Flow | Trust Boundary | Affected Assets | Threat Scenario in CyberRange | High-Level Mitigation |
|---|---|---|---|---|---|---|
| **TM-01** | **Spoofing** | `P1` (`DF1`, `DF2`, `DS3`) | `TB1` | `A3`, `A4` | Hardcoded fallback `SECRET_KEY` (`"cyberrange-dev-secret-change-me"`) allows an attacker to forge valid Flask session cookies for any `user_id` or `role`. | Load cryptographically strong `SECRET_KEY` from secure environment secret; fail closed if unset in production. |
| **TM-02** | **Spoofing** | `P1` (`logout()`), `DS3` | `TB1`, `TB2` | `A3`, `A4` | `/logout` removes `user_id` but leaves `session["role"]` intact, creating stale session state; additionally, plain HTTP leaks cookies. | Clear entire session (`session.clear()`) on logout; enforce HTTPS with `SESSION_COOKIE_SECURE`, `HttpOnly`, and `SameSite=Lax`. |
| **TM-03** | **Tampering** | `P1` (`login()`), `P2` (`search()`), `DS1` | `TB1`, `TB3` | `A1`, `A2`, `A3`, `A5` | String formatting in SQL queries (`/login` `%` formatting, `/search` f-string) enables SQL Injection to bypass authentication or extract/tamper with DB data. | Replace all dynamic SQL strings with parameterized queries (`?` placeholders). |
| **TM-04** | **Tampering** | `P2` (`page()`, `search()`, `dashboard()`, `challenge()`), `DF6` | `TB1` | `A8`, `A3` | `page()` evaluates untrusted strings inside `render_template_string()`, and HTML templates use `|safe` or raw f-strings, enabling both **XSS** and **SSTI -> RCE**. | Separate Jinja templates from user data (`render_template` with autoescaping), remove `|safe`, and never concatenate user input into template strings. |
| **TM-05** | **Tampering** | `P3` (`submit()`, `DF7`, `DF8`), `DS1` | `TB2`, `TB3` | `A5` | `submit()` inserts into `solves` without checking prior team solves or enforcing `UNIQUE(team_id, challenge_id)`, allowing unlimited duplicate score farming and race conditions. | Enforce `UNIQUE(team_id, challenge_id)` in `solves` and check/insert inside an atomic DB transaction. |
| **TM-06** | **Tampering** | `P4`, `P3`, `P6` (State-changing `POST` routes) | `TB1` | `A3`, `A5`, `A7` | No CSRF tokens exist on `/profile`, `/submit/<id>`, `/team/join`, `/manage/new`, or `/manage/announcement`, enabling Cross-Site Request Forgery. | Enforce CSRF protection (`Flask-WTF` / `CSRFProtect`) and `SameSite=Lax` cookies. |
| **TM-07** | **Repudiation** | `P1`, `P3`, `P4`, `P6` (`DF3`, `DF8`, `DF10`, `DF15`) | `TB2`, `TB3` | `A3`, `A5`, `A7` | No audit logging exists for failed logins, role updates in `/profile`, team joins, challenge creation, or file downloads; actions cannot be attributed or traced. | Implement structured append-only security audit logs (actor ID, IP, timestamp, action, target) for auth, admin, and scoring events. |
| **TM-08** | **Information Disclosure** | `P7` (`api_team_activity()`, `api_challenge()`), `DF17`, `DF18` | `TB2`, `TB3` | `A1`, `A2`, `A6` | `/api/team/<tid>/activity` lacks team-membership authorization and exposes plaintext `submitted_flag` of any team; `/api/challenge/<cid>` exposes `flag_hash` and unpublished (`is_published=0`) challenges. | Enforce team membership checks, never return `submitted_flag` or `flag_hash` in APIs, and filter by `is_published = 1` for non-staff. |
| **TM-09** | **Information Disclosure** | `P2` (`competition()`, `challenge()`, `search()`), `DF5` | `TB2` | `A2` | Players can view and submit flags to unpublished challenges (`is_published = 0`) because queries omit `WHERE is_published = 1`. | Filter all player-facing queries and `/submit` checks to require `is_published = 1` unless caller is `admin`/`author`. |
| **TM-10** | **Information Disclosure** | `P5` (`challenge_file()`, `DF11`, `DF12`, `DF13`) | `TB1`, `TB3` | `A7`, `A3` | `/challenge-file/<path:filename>` joins untrusted `filename` with `os.path.join` without traversal protection, allowing arbitrary file read (e.g., `app.py` or `cyberrange.sqlite`). | Use `werkzeug.utils.safe_join` / `send_from_directory` with basename sanitization and strict allowlist checks. |
| **TM-11** | **Information Disclosure** | `EP8` (`app.run(debug=True)`) | `TB1` | `A4`, `A7` | Flask `debug=True` exposes stack traces, local variables, and the interactive Werkzeug debugger console on unhandled exceptions (e.g., triggered via SQLi). | Disable `debug=True` in non-local/production config and return generic error pages. |
| **TM-12** | **Denial of Service** | `P1`, `P4`, `P5`, `P6` (`DF1`, `DF9`, `DF14`, `DF16`) | `TB1`, `TB3` | `A7`, `A5` | No rate limiting on `/login`, `/register`, `/submit`, or `/team/join` (allowing brute force & DB lock contention on SQLite `timeout=10`), and no `MAX_CONTENT_LENGTH` limit on file uploads in `/manage/new`. | Add rate limiting (`Flask-Limiter`), set `MAX_CONTENT_LENGTH`, and cap query/upload sizes. |
| **TM-13** | **Elevation of Privilege** | `P4` (`profile()`, `DF9`, `DF10`) | `TB1`, `TB2` | `A3`, `A2`, `A7` | `/profile` accepts a client-supplied `role` parameter and directly executes `UPDATE users SET role=?`, enabling any player to self-promote to `admin` or `author`. | Remove `role` editing from `/profile` completely; restrict role changes to an explicit admin-only route with strict validation. |
| **TM-14** | **Elevation of Privilege** | `P6` (`new_challenge()`), `P5`, `DS2` | `TB1`, `TB3` | `A7` | `/manage/new` saves uploaded files using raw `f.filename` without `secure_filename()` or extension allowlisting, allowing arbitrary path overwrite on the server. | Sanitize filenames with `secure_filename()`, assign UUID storage names, and restrict allowed file types. |
| **TM-15** | **Elevation of Privilege** | `P2` (`page()`), `P1` (`debug=True`) | `TB1`, `TB3` | `A7`, `A4` | SSTI payloads in rendered fields (e.g., `search` `q`, `dashboard` `announcements`, `challenge.description`) execute arbitrary Python code on the server host. | Never render user-controlled data as Jinja template source; use parameterized templates and strict escaping. |
| **TM-16** | **Elevation of Privilege** | `P4` (`join_team()`), `P3` (`leaderboard()`) | `TB2` | `A5`, `A6` | Players can brute-force static team `invite_code` values, join multiple teams (`submit()` only picks `LIMIT 1`), and `/leaderboard/<cid>` ignores `cid`. | Enforce single-team membership constraints, rate-limit `join_team()`, and filter leaderboard aggregation by `competition_id`. |
