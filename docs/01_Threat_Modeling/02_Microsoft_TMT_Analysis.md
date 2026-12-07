# CyberRange CTF Platform — Microsoft Threat Modeling Tool (TMT) Analysis

**Project:** CyberRange Product Security Review  
**Tool:** Microsoft Threat Modeling Tool (TMT) — `SDL TM Knowledge Base (Core)` Template  
**Scope:** CyberRange Flask Web Application (`app.py`), SQLite Database (`instance/cyberrange.sqlite`), and Local Uploads (`instance/uploads/`)

---

## 1. Microsoft TMT Model Blueprint (Stencil & Property Specification)

Because Microsoft Threat Modeling Tool (`.tm7`) is an interactive Windows GUI tool (and is not pre-installed in this environment), this blueprint specifies the exact stencils, trust boundaries, data flows, and element properties required to draw and export `CyberRange.tm7` cleanly in ~5–10 minutes.

### 1.1 Template & Model Settings
- **TMT Template:** `SDL TM Knowledge Base (Core)` (Built-in default template in Microsoft Threat Modeling Tool 2016/2018+)
- **Model Name:** `CyberRange CTF Platform`
- **Owner / Team:** CyberRange Product Security Team

### 1.2 Stencil-to-Element Mapping Table

| DFD ID | CyberRange Component | Microsoft TMT Stencil Name | Key TMT Properties to Set |
|---|---|---|---|
| **E1–E4** | Unauthenticated User, Player, Author, Admin | **Browser** (under *Generic External Interactor* -> *Browser Client* or *Human User*) | `Authenticates itself = Yes` (for E2/E3/E4), `Communication Protocol = HTTP` |
| **P1** | Auth & Session Manager (`/login`, `/register`, `/logout`) | **Web Application** (under *Generic Process*) | `Out of Scope = No`, `Accepts Input from Browser = Yes`, `Sanitizes Input = No`, `Handles Sensitive Data = Yes` |
| **P2–P4, P7** | Competition/Search UI, Flag Engine, Team/Profile, JSON APIs | **Web Application** (or **Web Service** for `P7`) | `Authentication Required = Yes`, `Authorization Implemented = Partial/No`, `Sanitizes Output = No` |
| **P5** | Challenge File Service (`/challenge-file/<filename>`) | **Web Application** / **Managed Application** | `Accesses File System = Yes`, `Validates File Paths = No` |
| **P6** | Admin & Content Manager (`/manage*`) | **Web Application** | `Requires Admin/Author Role = Yes`, `Accepts File Upload = Yes` |
| **DS1** | CyberRange SQLite DB (`instance/cyberrange.sqlite`) | **SQL Database** (under *Generic Data Store*) | `Stores Credentials = Yes`, `Encrypted = No`, `Backup/Auditing = No` |
| **DS2** | Challenge Uploads (`instance/uploads/`) | **File System** (under *Generic Data Store*) | `Stores Sensitive Data = Yes`, `Access Control = OS Default` |
| **DS3** | Browser Session Cookie (`session`) | **Cookies / Local Storage** (or **Generic Data Store**) | `Signed = Yes (Weak Default Key)`, `Encrypted = No`, `HttpOnly/Secure = Missing` |

### 1.3 Trust Boundaries & Data Flows in TMT

| Boundary / Flow | TMT Stencil Name | Connection / Placement |
|---|---|---|
| **TB1 (Network / Browser-to-Server)** | **Internet Boundary** (Arc / Dashed Red) | Placed between External Entities (`Browser` clients E1–E4 & DS3) and Flask Web Processes (`P1`–`P7`). |
| **TB2 (AuthN & Role/Team AuthZ)** | **Generic Trust Border Boundary** | Separates `P1` (public) from `P2`–`P5`, `P7` (`@login_required`), and nests `P6` (`@role_required("admin", "author")`). |
| **TB3 (App-to-Persistence / Host OS)** | **Machine / Generic Trust Border Boundary** | Encloses `DS1` (`SQL Database`) and `DS2` (`File System`) accessed by `P1`–`P7`. |
| **Browser ↔ Web App Flows (`DF1, DF4, DF6, DF7, DF9, DF11, DF13, DF14, DF17`)** | **HTTP** | Connects Browser actors to Web Application processes across `TB1`. |
| **Web App ↔ SQLite / File System (`DF3, DF5, DF8, DF10, DF12, DF15, DF16, DF18`)** | **Generic Data Flow** (or **Binary/File I/O**) | Connects Web App processes to `DS1` and `DS2` across `TB3`. |

### 1.4 Submission Checklist for TMT Desktop Export
Once drawn in Microsoft TMT using the blueprint above, place these exported files in `Work/01_Threat_Modeling/`:
- [ ] `CyberRange.tm7` (saved TMT project file)
- [ ] `TMT_Report.htm` (generated via *Reports -> Create Full Report*)
- [ ] `TMT_Diagram.png` (screenshot/export of the TMT Design View canvas)

---

## 2. Review of TMT-Generated Threats — Accepted / Confirmed Applicable

When Microsoft TMT analyzes the diagram above, it automatically generates standard STRIDE threats across the `HTTP`, `Web Application`, `SQL Database`, and `File System` boundaries. The following generated threats are **Confirmed Applicable** to CyberRange:

| TMT Category | TMT Generated Threat Title | Affected TMT Flow / Element | TMT Triage State | Applicability & Affected CyberRange Code |
|---|---|---|---|---|
| **Spoofing** | Spoofing of Source Data / Session Hijacking over HTTP | `Browser` → `Web Application` (`HTTP`, `TB1`) | **Mitigate** | Confirmed. `app.py` runs over plain HTTP (`127.0.0.1:5000`), lacks `SESSION_COOKIE_SECURE` / `SameSite`, and signs cookies with a hardcoded fallback `SECRET_KEY`. |
| **Tampering** | SQL Injection through `Web Application` to `SQL Database` | `P1`/`P2` → `DS1` (`TB3`) | **Mitigate** | Confirmed. `/login` uses `%` string formatting (`app.py:142`) and `/search` uses an f-string (`app.py:258`) directly inside `db().execute(sql)`. |
| **Tampering** | Cross-Site Scripting (XSS) via Unsanitized Output | `Web Application` → `Browser` (`HTTP`, `TB1`) | **Mitigate** | Confirmed. `/dashboard` (`app.py:165-166`), `/search` (`app.py:260-261`), and `/challenge` (`app.py:186` with `|safe`) render user/DB fields without escaping. |
| **Tampering** | Cross-Site Request Forgery (CSRF) against State-Changing Routes | `Browser` → `Web Application` (`HTTP`, `TB1`) | **Mitigate** | Confirmed. All state-changing `POST` endpoints (`/profile`, `/submit/<id>`, `/team/join`, `/manage/new`, `/manage/announcement`) lack CSRF tokens. |
| **Tampering / Info Disclosure** | Canonicalization / Path Traversal on File System Access | `P5` / `P6` → `DS2` (`File System`, `TB3`) | **Mitigate** | Confirmed. `/challenge-file/<path:filename>` (`app.py:250`) uses `os.path.join(UPLOAD_FOLDER, filename)` without traversal checks; `/manage/new` (`app.py:277`) trusts raw `f.filename`. |
| **Repudiation** | Potential Data Repudiation / Insufficient Auditing | `Web Application` (`P1`–`P7`) | **Mitigate** | Confirmed. Zero security audit logging exists for logins, failed auth, role changes, submissions, or admin actions. |
| **Information Disclosure** | Weak Authentication / Credential Leakage & Brute Force | `Browser` → `P1` (`HTTP`, `TB1`) | **Mitigate** | Confirmed. No login rate limiting or account lockout; demo credentials printed on `/login` (`app.py:151`); plaintext flags stored in `submissions.submitted_flag`. |
| **Information Disclosure** | Improper Error Handling / Information Exposure | `Web Application` (`TB1`) | **Mitigate** | Confirmed. `app.run(..., debug=True)` (`app.py:320`) exposes interactive Werkzeug stack traces and debugger console on exceptions. |
| **Denial of Service** | Resource Exhaustion / Flooding via Unbounded Requests & Uploads | `Browser` → `Web Application` (`TB1`) | **Mitigate** | Confirmed. No `MAX_CONTENT_LENGTH` on `/manage/new` uploads, no rate limiting on `/submit` or `/login`, and SQLite concurrency (`timeout=10`) can lock under flood. |
| **Elevation of Privilege** | Missing or Broken Authorization Checks across Trust Boundary | `TB2` (`P4`, `P7`, `P2`) | **Mitigate** | Confirmed. `/api/team/<tid>/activity` lacks team membership checks, and unpublished challenges (`is_published=0`) are accessible to any logged-in user. |

---

## 3. Review of TMT-Generated Threats — Rejected / Irrelevant Threats (With Justification)

Microsoft TMT's generic `SDL TM Knowledge Base (Core)` generates several template-driven threats based on generic Web/DB/Client stencils that do **not** apply to CyberRange's actual technology stack and architecture. These are marked **Not Applicable** with documented technical justification:

| # | TMT-Generated Threat (Typical SDL Rule) | STRIDE Category | TMT Status | Technical Justification for Rejection (Grounded in `app.py` & `requirements.txt`) |
|---|---|---|---|---|
| **R-01** | **Buffer Overflow / Heap Corruption / Native Memory Vulnerability in Web Application Process** | Tampering / EoP / DoS | **Not Applicable** | CyberRange is implemented in **Python (Flask 3.1.0 / Werkzeug 3.1.3)**, a memory-safe interpreted runtime with automatic bounds checking and garbage collection—not native C/C++ memory management. |
| **R-02** | **Network Sniffing / Man-in-the-Middle on Connection Between Web Server and SQL Database** | Information Disclosure / Tampering | **Not Applicable** | CyberRange uses **embedded SQLite3** (`sqlite3.connect(app.config["DATABASE"])`, `app.py:51`) running **in-process** via local file I/O (`instance/cyberrange.sqlite`), not over a TCP/IP network connection to a remote database server. |
| **R-03** | **Spoofing of External Database Server / Rogue DB Endpoint** | Spoofing | **Not Applicable** | There is no external database host, DNS name, or remote DB socket to spoof; SQLite opens a local filesystem path under `app.root_path/instance/`. |
| **R-04** | **XML External Entity (XXE) Injection / SOAP Parameter Tampering** | Information Disclosure / DoS | **Not Applicable** | `app.py` only parses HTML `application/x-www-form-urlencoded` forms, `multipart/form-data` uploads, URL query/path parameters, and serializes JSON via `jsonify()`. No XML or SOAP parser is used anywhere in the codebase. |
| **R-05** | **Unsafe ActiveX / COM Object / Browser Plugin Execution in Client** | Elevation of Privilege | **Not Applicable** | CyberRange serves standard HTML/CSS (`LAYOUT` in `app.py:12-26`) to modern web browsers with zero ActiveX controls, Java applets, Flash, or native COM browser plugins. |
| **R-06** | **Windows Kerberos / NTLM Relay or Token Impersonation Across Tiers** | Spoofing / EoP | **Not Applicable** | Authentication relies strictly on custom application-level username/email + Werkzeug PBKDF2 password hashes in SQLite (`users` table) and Flask HMAC cookies (`session`), not Windows Integrated Authentication or Active Directory delegation. |
| **R-07** | **Distributed Cluster State Desynchronization / Multi-Node Cache Poisoning** | Tampering / DoS | **Not Applicable** | CyberRange is a single-process, single-node monolithic Flask application backed by a single local SQLite file with no distributed cache (Redis/Memcached) or multi-node replication. |
| **R-08** | **Cross-Domain Data Theft via Overly Permissive CORS Policy (`Access-Control-Allow-Origin: *`)** | Information Disclosure | **Not Applicable** | The application does not import `Flask-CORS` or emit `Access-Control-Allow-Origin` headers; modern browsers enforce the default Same-Origin Policy against cross-origin JSON reads. *(Note: state-changing CSRF is still accepted separately in Section 2).* |

---

## 4. Missing Threats Identified Beyond Microsoft TMT

Because Microsoft TMT reasons from generic DFD shapes and properties rather than reading Python/Flask code or CTF business rules, it **fails to detect** the following critical CyberRange-specific threats:

| Missing ID | Missing Threat Title | STRIDE Category | Affected Route / Function (`app.py`) | Why Microsoft TMT Misses It & Concrete CyberRange Risk |
|---|---|---|---|---|
| **MT-01** | **Score Farming via Duplicate Solves & Race Condition** | Tampering / EoP | `POST /submit/<challenge_id>` (`app.py:191-208`), `solves` table (`app.py:44-45`) | TMT sees a standard DB write, not CTF business invariants. `solves` has no `UNIQUE(team_id, challenge_id)` constraint and `submit()` never checks if the team already solved the challenge. One player can submit the same flag repeatedly (or concurrently) for infinite points. |
| **MT-02** | **Vertical Privilege Escalation via Mass Assignment in Profile** | Elevation of Privilege | `POST /profile` (`app.py:235-245`) | TMT models role boundaries at the DFD level, but cannot see that `profile()` reads `role = request.form.get("role")` and executes `UPDATE users SET role=? WHERE id=?`, letting any `player` self-promote to `admin` or `author`. |
| **MT-03** | **Server-Side Template Injection (SSTI) Leading to Remote Code Execution** | Tampering / EoP | `page()` (`app.py:28-29`), `/search` (`app.py:260`), `/dashboard` (`app.py:165-166`) | TMT detects generic XSS on `Web App -> Browser`, but cannot recognize Flask's double-call pattern `render_template_string(LAYOUT, body=render_template_string(body, **kwargs))` where attacker-controlled `q` or DB text is evaluated as Jinja2 template syntax (`{{7*7}}` / RCE). |
| **MT-04** | **Unpublished Challenge Disclosure & Early Flag Submission** | Information Disclosure / Tampering | `/competition/<cid>` (`app.py:174`), `/challenge/<id>` (`app.py:183`), `/submit/<id>`, `/api/challenge/<cid>` (`app.py:306`) | TMT has no awareness of the domain-specific `is_published` column. Even though `Team Spirit` and `The Scorekeeper` are seeded with `is_published = 0` (`app.py:81-82`), players can view and solve them immediately. |
| **MT-05** | **Inter-Team Flag Theft via IDOR & Sensitive Column Exposure in API** | Information Disclosure | `GET /api/team/<tid>/activity` (`app.py:310-316`), `GET /api/challenge/<cid>` (`app.py:303-308`) | TMT cannot inspect SQL `SELECT` projections or team-scoping logic. Any logged-in player can query another team's `tid` to read their plaintext `submitted_flag` values (stealing correct flags!) or query `/api/challenge/<cid>` to dump `flag_hash` via `SELECT *`. |
| **MT-06** | **Incomplete Session Invalidation on Logout** | Spoofing / EoP | `GET /logout` (`app.py:154-157`), `login()` (`app.py:145`) | TMT assumes a standard logout clears authentication state. In `app.py:156`, `logout()` only calls `session.pop("user_id", None)` while leaving `session["role"]` in the signed cookie. |
| **MT-07** | **Hardcoded Default `SECRET_KEY` + Werkzeug `debug=True` RCE Chain** | Spoofing / Info Disclosure / EoP | `app.config["SECRET_KEY"]` (`app.py:7`), `app.run(..., debug=True)` (`app.py:320`) | TMT treats configuration defaults as opaque. Anyone reading the source/default (`"cyberrange-dev-secret-change-me"`) can forge admin session cookies offline, and `debug=True` exposes the Werkzeug interactive debugger on unhandled exceptions (e.g., malformed SQLi). |
| **MT-08** | **Cross-Competition Leaderboard Leakage & Multi-Team Membership Abuse** | Tampering / Info Disclosure | `GET /leaderboard/<int:cid>` (`app.py:210-216`), `POST /team/join` (`app.py:226-233`) | `leaderboard(cid)` ignores `cid` completely and aggregates all `solves` globally; `join_team()` has no rate limit on static `invite_code` values (`NULL-2026`, `PACKET-2026`) and lets a user join multiple teams while `submit()` arbitrarily picks `LIMIT 1`. |
