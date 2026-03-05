# WebHunter AI — Autonomous Web Security Agent

## Project Architecture, Design & Implementation Guide

---

## 1. Vision & Philosophy

WebHunter is an autonomous AI agent designed for web application vulnerability discovery across bug bounty programs and CTF competitions. It combines LLM reasoning with specialized security tooling through MCP (Model Context Protocol) to replicate — and scale — the workflow of an expert penetration tester.

### Core Principles

- **Depth over breadth** — One deep, validated finding beats 100 surface-level scanner alerts
- **Explore then script** — Use the LLM to reason and discover, then generate deterministic scripts for repetitive execution
- **Verify everything** — Every finding must have a working PoC before reporting; no hallucinated bugs
- **Modular solvers** — Each vulnerability class has its own specialized solver with technique-specific knowledge
- **Passive first** — Exhaust passive recon (dorks, Shodan, GitHub) before touching the target

### Lessons From the Field

| System | Key Takeaway |
|--------|-------------|
| **AISLE** (15 OpenSSL CVEs) | Full-loop automation: scan → analyze → exploit → patch → verify |
| **Google Big Sleep** (20+ vulns, foiled active exploitation) | Variant analysis beats blind scanning; give the agent a starting point |
| **XBOW** (#1 HackerOne, 1400+ vulns) | Coordinator→Solver pattern; technique-specific prompts are essential |
| **CAI** (open-source framework) | Human-in-the-loop is a core design principle, not an afterthought |
| **Hexstrike-AI** (offensive MCP framework) | MCP as the bridge between LLM reasoning and 150+ security tools |
| **BountyBench** (Stanford) | Defense (patching) is easier for AI than offense (detection); blind vulns remain hardest |

---

## 2. High-Level Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        OPERATOR (Human)                         │
│  - Sets target scope & credentials                              │
│  - Reviews & approves findings before submission                │
│  - Provides strategic guidance when agent gets stuck             │
└──────────────────────────┬───────────────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────────┐
│                      COORDINATOR (Brain)                        │
│                                                                  │
│  LLM orchestrator that:                                         │
│  - Ingests target scope (URLs, program rules, credentials)       │
│  - Runs passive recon pipeline                                   │
│  - Classifies the application (tech stack, architecture)         │
│  - Plans attack strategy & prioritizes vuln classes              │
│  - Spawns specialized solvers                                    │
│  - Aggregates results & decides: escalate, pivot, or stop        │
│  - Generates final report with PoCs                              │
│                                                                  │
│  Model: Claude Sonnet/Opus or GPT-4o (needs strong reasoning)   │
└──────────┬───────────────┬──────────────────┬────────────────────┘
           │               │                  │
     ┌─────┘         ┌─────┘            ┌─────┘
     ▼               ▼                  ▼
┌─────────┐   ┌─────────────┐   ┌──────────────┐
│ Recon   │   │ Exploitation│   │  Validation  │
│ Solvers │   │   Solvers   │   │    Engine    │
└────┬────┘   └──────┬──────┘   └──────┬───────┘
     │               │                 │
     └───────────────┼─────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────────────────────────────┐
│                      MCP TOOL LAYER                             │
│                                                                  │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐        │
│  │ Recon    │  │ Web Sec  │  │ Browser  │  │ Custom   │        │
│  │ Tools    │  │ Tools    │  │ Engine   │  │ Scripts  │        │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘        │
│                                                                  │
│  FuzzForge Runtime + mcp-security-hub                           │
│  Each tool runs in isolated Docker container                     │
└──────────────────────────┬───────────────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────────┐
│                    EXECUTION SANDBOX                             │
│                                                                  │
│  - Docker containers per solver (network-isolated)               │
│  - Headless Chromium via CDP (for DOM-based testing)             │
│  - Python/Node runtime for custom script execution               │
│  - Request/response logging for evidence collection              │
└──────────────────────────────────────────────────────────────────┘
```

---

## 3. Phase Pipeline

The agent operates in three sequential phases. Each phase's output feeds into the next phase's context.

### Phase 1: Passive Recon (Zero Target Contact)

**Goal:** Build a comprehensive intelligence picture without touching the target.

```
┌─────────────────────────────────────────────────────┐
│                PASSIVE RECON PIPELINE                │
│                                                     │
│  ┌─────────────┐                                    │
│  │ Google Dorks │──→ Exposed files, cached pages,   │
│  │   Solver     │    paste site leaks, admin panels  │
│  └─────────────┘                                    │
│  ┌─────────────┐                                    │
│  │   GitHub     │──→ Leaked secrets, internal code,  │
│  │   Solver     │    API keys in commit history      │
│  └─────────────┘                                    │
│  ┌─────────────┐                                    │
│  │Shodan/Censys │──→ Infrastructure map, open ports, │
│  │   Solver     │    forgotten services, shadow IT   │
│  └─────────────┘                                    │
│  ┌─────────────┐                                    │
│  │  DNS/Cert    │──→ Subdomains, CDN detection,      │
│  │   Solver     │    certificate transparency logs   │
│  └─────────────┘                                    │
│  ┌─────────────┐                                    │
│  │  Wayback     │──→ Historical endpoints, removed   │
│  │   Solver     │    pages, old API versions         │
│  └─────────────┘                                    │
│                                                     │
│  OUTPUT: Target Intelligence Report                  │
│  - Asset inventory (subdomains, IPs, services)       │
│  - Tech stack fingerprint                            │
│  - Discovered secrets (for validation in Phase 3)    │
│  - Attack surface scoring                            │
└─────────────────────────────────────────────────────┘
```

#### Google Dorks Solver

The LLM generates target-specific dork queries based on the target name and discovered tech stack:

```
Dork Categories:

1. EXPOSED FILES
   site:{target} filetype:env
   site:{target} filetype:yml "password"
   site:{target} filetype:sql "INSERT INTO"
   site:{target} filetype:log "error"
   site:{target} intitle:"index of" ".git"
   site:{target} intitle:"index of" "backup"

2. ADMIN PANELS & LOGIN PAGES
   site:{target} inurl:admin
   site:{target} inurl:dashboard intitle:login
   site:{target} inurl:phpmyadmin
   site:{target} inurl:wp-admin
   site:{target} intitle:"Kibana" OR intitle:"Grafana"

3. ERROR PAGES LEAKING INFO
   site:{target} "Fatal error" "on line"
   site:{target} "mysql_connect" "Access denied"
   site:{target} intext:"sql syntax"
   site:{target} "stack trace" "at line"

4. LEAKED CREDENTIALS (off-target)
   "{target}" "password" site:pastebin.com
   "{target}" "api_key" site:github.com
   "{target}" "secret" site:trello.com
   "{target}" "aws_access_key" site:ideone.com

5. TECH-STACK SPECIFIC (generated dynamically)
   # If WordPress detected:
   site:{target} inurl:wp-content/debug.log
   site:{target} inurl:wp-json/wp/v2/users
   # If Laravel detected:
   site:{target} inurl:telescope
   site:{target} "APP_KEY" filetype:env
```

#### Shodan/Censys Solver

```
Query Strategy:

1. ORGANIZATION MAPPING
   org:"{org_name}"
   ssl.cert.subject.cn:"{target}"
   hostname:"{target}"

2. EXPOSED SERVICES (high-value targets)
   hostname:"{target}" port:9200          → Elasticsearch
   hostname:"{target}" port:27017         → MongoDB
   hostname:"{target}" port:6379          → Redis
   hostname:"{target}" port:5432          → PostgreSQL
   hostname:"{target}" port:11211         → Memcached
   hostname:"{target}" port:15672         → RabbitMQ Management
   hostname:"{target}" port:8080          → Tomcat/Jenkins
   hostname:"{target}" port:9090          → Prometheus
   hostname:"{target}" port:3000          → Grafana
   hostname:"{target}" "X-Jenkins"        → Jenkins
   hostname:"{target}" "Server: Apache/2.2" → Outdated Apache

3. FOLLOW-UP PROBES (agent-generated scripts)
   For each discovered service:
   - Check for default/no authentication
   - Check for known CVEs for that version
   - Check for sensitive data exposure
```

#### GitHub Solver

```
Search Strategy:

1. CODE SEARCH
   "{target}" password language:python
   "{target}" api_key language:javascript
   "{target}" secret_key filename:.env
   "{target}" "BEGIN RSA PRIVATE KEY"
   "{target}" "jdbc:" language:java

2. COMMIT HISTORY ANALYSIS
   Use trufflehog / gitleaks against:
   - Target's public organization repos
   - Employee personal repos (discovered via LinkedIn OSINT)
   - Forked repos that may contain internal code

3. GITHUB ACTIONS / CI LEAKS
   "{target}" filename:.github/workflows
   Check for secrets in workflow logs
   Check for hardcoded env vars in CI configs
```

### Phase 2: Active Recon (Light Target Contact)

**Goal:** Map the application's attack surface with authenticated crawling.

```
┌─────────────────────────────────────────────────────┐
│               ACTIVE RECON PIPELINE                 │
│                                                     │
│  STEP 1: Technology Fingerprinting                  │
│  ├── HTTP headers analysis (Server, X-Powered-By)   │
│  ├── Cookie names (JSESSIONID, PHPSESSID, etc.)     │
│  ├── Response patterns & error signatures            │
│  ├── JavaScript framework detection (React, Vue)     │
│  └── whatweb / wappalyzer via MCP                    │
│                                                     │
│  STEP 2: Endpoint Discovery                         │
│  ├── Crawl with 2 authenticated sessions (A & B)    │
│  ├── Spider all links & forms                        │
│  ├── Extract endpoints from JS files (LinkFinder)    │
│  ├── Fuzz for hidden paths (ffuf + wordlists)        │
│  ├── Check /robots.txt, /sitemap.xml                 │
│  ├── API schema discovery (/swagger.json, /graphql)  │
│  └── Wayback Machine URL extraction (gau, waymore)   │
│                                                     │
│  STEP 3: Sensitive File Probing                     │
│  ├── /.env, /.git/config, /config.yml               │
│  ├── /backup.sql, /dump.sql, /.svn/entries           │
│  ├── /actuator/env, /server-status, /server-info     │
│  ├── /graphql (introspection query)                  │
│  ├── /api/swagger.json, /api/docs                    │
│  └── Custom paths based on tech stack                │
│                                                     │
│  STEP 4: Parameter & Object ID Collection           │
│  ├── Collect all parameters from all endpoints       │
│  ├── Classify: ID-like, string, URL, file, numeric   │
│  ├── Map object references per user session           │
│  └── Build endpoint↔parameter↔context matrix          │
│                                                     │
│  OUTPUT: Attack Surface Map                          │
│  - Complete endpoint inventory                       │
│  - Parameter classification per endpoint             │
│  - Object ID mapping per user account                │
│  - JS-extracted hidden endpoints                     │
│  - Technology stack & version details                │
└─────────────────────────────────────────────────────┘
```

### Phase 3: Targeted Exploitation

**Goal:** Deep vulnerability testing based on Phase 1+2 intelligence.

The Coordinator assigns solvers based on what was discovered:

```
┌────────────────────────────────────────────────────────────┐
│              SOLVER ASSIGNMENT LOGIC                       │
│                                                            │
│  IF parameter reflects in HTML response:                   │
│    → Spawn XSS Solver (context-aware)                      │
│                                                            │
│  IF parameter is numeric/UUID and used as object ref:      │
│    → Spawn IDOR Solver (cross-account testing)             │
│                                                            │
│  IF parameter feeds into database query patterns:          │
│    → Spawn SQLi Solver (fingerprint → exploit)             │
│                                                            │
│  IF parameter is a URL or fetches remote content:          │
│    → Spawn SSRF Solver                                     │
│                                                            │
│  IF parameter is a filename/path:                          │
│    → Spawn Path Traversal / LFI Solver                     │
│                                                            │
│  IF template engine detected (Jinja2, Twig, FreeMarker):  │
│    → Spawn SSTI Solver                                     │
│                                                            │
│  IF file upload endpoint found:                            │
│    → Spawn Upload Solver (extension, MIME, path bypass)    │
│                                                            │
│  IF API with auth endpoints found:                         │
│    → Spawn Auth Bypass Solver (JWT, session, OAuth)        │
│                                                            │
│  IF secrets found in Phase 1:                              │
│    → Spawn Secret Validation Solver                        │
│                                                            │
│  IF exposed services found via Shodan:                     │
│    → Spawn Service Exploitation Solver                     │
│                                                            │
│  ALWAYS:                                                   │
│    → Spawn IDOR Solver on all ID-bearing endpoints         │
│    → Spawn Header Injection Solver (CRLF, Host header)     │
│    → Spawn CORS Misconfiguration Checker                   │
└────────────────────────────────────────────────────────────┘
```

---

## 4. Solver Deep Dives

### 4.1 IDOR Solver

**Prerequisite:** Two authenticated sessions (User A = victim, User B = attacker).

```
IDOR Testing Flow:

1. ENUMERATE OBJECT REFERENCES
   For each endpoint discovered in Phase 2:
   ├── Extract all ID-like parameters (path, query, body, headers)
   ├── Record User A's object IDs
   ├── Record User B's object IDs
   └── Note ID format: sequential int, UUID, encoded, slug

2. CROSS-ACCOUNT ACCESS TESTS
   For each endpoint with object references:
   ├── Request User A's objects WITH User B's session
   │   ├── Compare response to User A's legitimate response
   │   ├── If identical content → CONFIRMED IDOR
   │   ├── If different content → check if own data returned (safe)
   │   └── If error → properly protected
   ├── Try HTTP method switching (GET→PUT, GET→DELETE, etc.)
   ├── Try parameter pollution (?id=A_id&id=B_id)
   ├── Try ID format manipulation (leading zeros, .json suffix)
   └── Try API version switching (/v1/ → /v2/, /internal/)

3. PRIVILEGE ESCALATION TESTS
   ├── Access admin-only endpoints with regular user session
   ├── Modify role/permission fields in profile update requests
   ├── Test function-level access control (admin actions)
   └── Check GraphQL introspection for restricted queries

4. GENERATE CUSTOM TESTING SCRIPT
   When >5 endpoints need testing, the agent writes:
   - Automated cross-account request replayer
   - Response comparator (semantic, not just byte-level)
   - Report generator with evidence for each finding
```

### 4.2 XSS Solver

```
XSS Testing Flow:

1. REFLECTION DETECTION
   Send unique canary string to each parameter
   ├── Check where it appears in the response
   ├── Classify context:
   │   ├── HTML body text: <div>CANARY</div>
   │   ├── HTML attribute: <input value="CANARY">
   │   ├── JavaScript string: var x = "CANARY"
   │   ├── JavaScript template: `Hello ${CANARY}`
   │   ├── URL/href: <a href="CANARY">
   │   ├── CSS context: style="color: CANARY"
   │   └── No reflection → skip or test stored XSS
   └── Note: check ALL response locations, not just first

2. FILTER PROBING (per context)
   Systematic probing to map the filter:
   ├── Which tags are allowed? (<script>, <img>, <svg>, <body>...)
   ├── Which events are allowed? (onerror, onload, onfocus, onmouseover...)
   ├── Is filtering case-sensitive? (OnErRoR vs onerror)
   ├── Which special chars pass? (<, >, ", ', `, /, ()...)
   ├── Is there encoding (HTML entities, URL encoding)?
   └── Is there a WAF? (test known bypass patterns)

3. PAYLOAD CRAFTING (context-specific)
   HTML body:
   ├── <img src=x onerror=alert(1)>
   ├── <svg onload=alert(1)>
   ├── <details open ontoggle=alert(1)>
   └── WAF bypass variants (encoding, tag mutation)

   HTML attribute:
   ├── " onfocus=alert(1) autofocus="
   ├── " onmouseover=alert(1) "
   ├── "><script>alert(1)</script>
   └── ' onfocus=alert(1) autofocus='

   JavaScript string:
   ├── ";alert(1)//
   ├── '-alert(1)-'
   ├── \";alert(1)//
   └── </script><script>alert(1)</script>

   DOM-based (requires browser):
   ├── Monitor document.write, innerHTML, eval sinks
   ├── Trace sources: location.hash, location.search, postMessage
   ├── Craft payload in source → verify execution in sink
   └── Use CDP to monitor console.log for proof

4. VERIFICATION
   ├── If browser available: screenshot showing alert/DOM change
   ├── If headless: CDP console monitoring for JS execution
   └── Generate minimal PoC URL
```

### 4.3 SQLi Solver

```
SQLi Testing Flow:

1. FINGERPRINTING
   ├── Send: normal value     → baseline response (200, Xms)
   ├── Send: value'           → error? timing change?
   ├── Send: value''          → back to normal? (string context)
   ├── Send: value-0          → same as normal? (numeric context)
   ├── Send: value-1          → different? (numeric injectable)
   └── Determine: error-based, boolean-blind, time-blind, or UNION

2. DATABASE IDENTIFICATION
   ├── Error messages → MySQL, PostgreSQL, MSSQL, Oracle, SQLite
   ├── Version extraction:
   │   MySQL:    ' UNION SELECT @@version--
   │   Postgres: ' UNION SELECT version()--
   │   MSSQL:    ' UNION SELECT @@version--
   │   SQLite:   ' UNION SELECT sqlite_version()--
   └── Confirm with DB-specific syntax quirks

3. EXPLOITATION CHAIN
   a) Error-based (fastest):
      ├── Extract data directly from error messages
      └── Use EXTRACTVALUE, UPDATEXML (MySQL), CAST errors (Postgres)

   b) UNION-based:
      ├── Determine column count (ORDER BY / NULL injection)
      ├── Find displayable columns
      ├── Extract: database(), user(), table names, column names
      └── Dump target data

   c) Boolean-blind:
      ├── Confirm: AND 1=1 (true) vs AND 1=2 (false)
      ├── Agent WRITES extraction script (not token-by-token LLM)
      ├── Binary search for each character (SUBSTRING + ASCII)
      └── Extract table structure → target data

   d) Time-blind:
      ├── Confirm: AND SLEEP(3)-- (timing delta)
      ├── Agent writes time-based extraction script
      └── Same extraction flow but with timing oracle

4. WAF BYPASS TECHNIQUES (if detected)
   ├── Inline comments: /*!50000UNION*/ /*!50000SELECT*/
   ├── Case variation: uNiOn SeLeCt
   ├── Double URL encoding: %2527 for '
   ├── Whitespace alternatives: /**/,  %09, %0a
   ├── Chunked transfer encoding
   └── HTTP parameter pollution

5. CUSTOM FUZZER GENERATION
   For blind extraction, the agent generates a complete script:
   - Handles encoding, sessions, cookies
   - Implements binary search for efficiency
   - Includes error handling and retry logic
   - Outputs structured results
```

### 4.4 SSTI Solver

```
SSTI Testing Flow:

1. DETECTION
   ├── Send: ${7*7}       → 49? (Java EL, Freemarker)
   ├── Send: {{7*7}}      → 49? (Jinja2, Twig, Handlebars)
   ├── Send: #{7*7}       → 49? (Ruby ERB, Thymeleaf)
   ├── Send: <%= 7*7 %>   → 49? (ERB, EJS)
   └── Send: {7*7}        → 49? (Smarty, Velocity)

2. ENGINE IDENTIFICATION
   {{7*'7'}} → 7777777? (Jinja2) vs 49? (Twig)
   ${T(java.lang.Runtime)} → class info? (Spring EL)
   {{config}} → Flask config? (Jinja2/Flask)

3. ESCALATION TO RCE (engine-specific)
   Jinja2:
   ├── {{config.items()}}
   ├── {{''.__class__.__mro__[1].__subclasses__()}}
   ├── Find subprocess.Popen index
   └── {{''.__class__.__mro__[1].__subclasses__()[N]('id',shell=True,stdout=-1).communicate()}}

   Twig:
   ├── {{_self.env.registerUndefinedFilterCallback("exec")}}
   └── {{_self.env.getFilter("id")}}

   Freemarker:
   └── <#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}

4. AGENT WRITES ENUMERATOR
   If subclass list is needed, agent generates script to:
   - Fetch the full subclass list
   - Parse for dangerous classes (Popen, catch_warnings, etc.)
   - Test the correct index
   - Confirm RCE with harmless command (id, whoami)
```

### 4.5 SSRF Solver

```
SSRF Testing Flow:

1. IDENTIFY URL-ACCEPTING PARAMETERS
   ├── Parameters named: url, uri, link, redirect, callback, next
   ├── Parameters accepting URL-like values
   ├── Webhook configuration endpoints
   ├── Image/file fetch from URL features
   └── PDF generation from URL features

2. BASIC SSRF TEST
   ├── Point to collaborator/webhook.site (confirm outbound request)
   ├── Point to http://127.0.0.1 (check for internal access)
   ├── Point to http://169.254.169.254 (AWS metadata)
   └── Check response for internal content vs error

3. FILTER BYPASS (if blocked)
   ├── Alternative IP formats: 0x7f000001, 2130706433, 0177.0.0.1
   ├── DNS rebinding: use rebind.network or custom DNS
   ├── URL parser differentials: http://127.0.0.1@evil.com
   ├── Protocol smuggling: gopher://, file://, dict://
   ├── Redirect chains: external→internal redirect
   └── IPv6: http://[::1], http://[0:0:0:0:0:ffff:127.0.0.1]

4. ESCALATION
   ├── Cloud metadata: /latest/meta-data/iam/security-credentials/
   ├── Internal service enumeration (port scan via SSRF)
   ├── Internal API access
   └── Chain with other vulns (SSRF → SQLi on internal service)
```

### 4.6 Secret Validation Solver

```
Secret Validation Flow:

For each secret discovered in Phase 1 recon:

1. CLASSIFY THE SECRET TYPE
   ├── AWS Key:    AKIA[0-9A-Z]{16}
   ├── GitHub PAT: ghp_[a-zA-Z0-9]{36}
   ├── Slack Token: xox[boapr]-...
   ├── Private Key: -----BEGIN RSA PRIVATE KEY-----
   ├── JWT:         eyJ[a-zA-Z0-9_-]+\.eyJ...
   ├── Database URI: postgres://user:pass@host/db
   └── Generic API key: pattern-based detection

2. VALIDATE (non-destructive, read-only)
   AWS:     sts get-caller-identity
   GitHub:  GET /user with Authorization header
   Slack:   auth.test API call
   DB URI:  Connection test (SELECT 1)
   JWT:     Decode, check expiry, test against known endpoints

3. ASSESS IMPACT
   ├── What permissions does the key grant?
   ├── What data is accessible?
   ├── Is the key still active?
   └── Severity rating (critical if prod credentials)

4. EVIDENCE COLLECTION
   ├── Redacted proof of validation
   ├── Source where secret was found
   └── Timestamp of discovery
```

---

## 5. Perception Stack (How The Agent "Sees")

The agent perceives web applications through multiple layers, used in combination:

```
┌───────────────────────────────────────────────────────┐
│                 PERCEPTION STACK                      │
│                                                       │
│  Layer 1: HTTP (Primary for server-side bugs)         │
│  ├── Raw request/response capture                     │
│  ├── Status codes, headers, cookies                   │
│  ├── Response body analysis (content, length, timing)  │
│  ├── Redirect chains                                   │
│  └── Error message extraction                          │
│                                                       │
│  Layer 2: DOM / Accessibility Tree (Primary for       │
│           client-side bugs and IDOR endpoint mapping)  │
│  ├── Playwright accessibility tree snapshots           │
│  │   → Compact, semantic, token-efficient              │
│  │   → Stable refs across DOM changes                  │
│  │   → Enumerates all interactive elements             │
│  ├── HTML source parsing                               │
│  ├── Form and input field extraction                   │
│  └── Hidden field and parameter discovery              │
│                                                       │
│  Layer 3: JavaScript Runtime (CDP)                    │
│  ├── Console monitoring (detect JS errors, alerts)     │
│  ├── Network request interception                      │
│  ├── DOM mutation observation                          │
│  ├── Event listener enumeration (postMessage!)         │
│  ├── JavaScript source analysis                        │
│  └── Cookie/localStorage inspection                    │
│                                                       │
│  Layer 4: Vision (Secondary — confirmation & context)  │
│  ├── Screenshots for PoC evidence                      │
│  ├── Visual app classification (CMS, SPA, admin panel) │
│  ├── XSS/SSTI execution confirmation                   │
│  ├── CAPTCHA and WAF page detection                    │
│  └── Visual diff for blind vuln confirmation           │
│                                                       │
│  Layer 5: Source Analysis (when available)             │
│  ├── JavaScript file analysis (LinkFinder)             │
│  ├── Source map extraction (.js.map)                   │
│  ├── API schema parsing (OpenAPI, GraphQL)             │
│  └── Client-side route extraction (React Router etc.)  │
│                                                       │
│  USAGE PRIORITY:                                      │
│  Server-side bugs (SQLi, SSTI, SSRF) → Layer 1        │
│  Client-side bugs (XSS, DOM-based)   → Layer 2+3      │
│  IDOR / Auth bugs                    → Layer 1+2      │
│  Recon & context                     → Layer 4+5      │
│  Evidence & reporting                → Layer 4        │
└───────────────────────────────────────────────────────┘
```

### Hybrid Perception Strategy

```
DEFAULT: Use accessibility tree snapshots (Layer 2) for navigation
         and endpoint interaction — fast, deterministic, token-efficient.

FALLBACK TO VISION (Layer 4) when:
  - Page uses canvas/WebGL (no DOM representation)
  - Need to confirm visual execution of XSS
  - CAPTCHA or anti-bot detection encountered
  - Need to classify unknown application type
  - Generating PoC screenshots for reports

ALWAYS USE CDP (Layer 3) for:
  - DOM-based XSS detection (source→sink tracing)
  - postMessage vulnerability testing
  - Network request interception during exploitation
  - Console monitoring for JS execution proof
```

---

## 6. MCP Tool Ecosystem

### Required MCP Modules

```
RECON TOOLS
├── shodan-mcp              # Internet device/service search
├── google-search-mcp       # Dorking via search API (SerpAPI wrapper)
├── github-search-mcp       # Code & secret search across repos
├── subfinder-mcp           # Passive subdomain enumeration
├── httpx-mcp               # HTTP probing, tech detection, status codes
├── katana-mcp              # Smart crawling with JS rendering
├── waymore-mcp             # Wayback Machine URL extraction
└── dnsx-mcp                # DNS resolution & record enumeration

WEB SECURITY TOOLS
├── nuclei-mcp              # Template-based vulnerability scanning
├── ffuf-mcp                # Directory/parameter/vhost fuzzing
├── sqlmap-mcp              # SQL injection exploitation
├── dalfox-mcp              # XSS scanning and verification
├── ssrfmap-mcp             # SSRF exploitation
└── jwt-tool-mcp            # JWT analysis and attack

BROWSER AUTOMATION
├── playwright-mcp          # Headless browser via accessibility tree
├── browser-cdp-mcp         # Chrome DevTools Protocol direct access
└── agent-browser-mcp       # CLI browser automation for agents

SECRET SCANNING
├── trufflehog-mcp          # Git history secret scanning
├── gitleaks-mcp            # Repository secret detection
└── keyhacks-mcp            # API key validation

ANALYSIS
├── linkfinder-mcp          # JavaScript endpoint extraction
├── jsleak-mcp              # JS secret/URL extraction
└── wappalyzer-mcp          # Technology fingerprinting

CUSTOM EXECUTION
├── script-runner-mcp       # Execute agent-generated Python/Node scripts
└── http-client-mcp         # Raw HTTP request crafting with full control
```

### FuzzForge Integration

```
FuzzForge serves as the MODULE RUNTIME:

┌──────────────────────────────────────────┐
│  AI Agent (Claude/GPT)                   │
│  "Fuzz the /api/search endpoint for SQLi │
│   with special attention to the q param" │
└─────────────────┬────────────────────────┘
                  │ MCP Protocol (stdio)
                  ▼
┌──────────────────────────────────────────┐
│  FuzzForge MCP Server                    │
│  ├── list_modules     → discover tools   │
│  ├── execute_module   → run single task  │
│  └── start_continuous → long-running job │
└─────────────────┬────────────────────────┘
                  │
                  ▼
┌──────────────────────────────────────────┐
│  FuzzForge Runner (Docker/Podman)        │
│  ├── [sqlmap container]                  │
│  ├── [nuclei container]                  │
│  └── [custom-fuzzer container]           │
└──────────────────────────────────────────┘
```

---

## 7. Solver Execution Model

### The ReAct Loop

Every solver operates in this fundamental loop:

```
┌──────────────────────────────────────────────────────────────┐
│                    SOLVER EXECUTION LOOP                     │
│                                                              │
│  while not (confirmed OR exhausted OR timeout):              │
│                                                              │
│    1. OBSERVE                                                │
│       What do I know about this endpoint/parameter?          │
│       What did the last action reveal?                       │
│                                                              │
│    2. HYPOTHESIZE                                            │
│       Based on observations, what vulnerability pattern      │
│       could apply? What's the most likely context?           │
│                                                              │
│    3. DECIDE EXECUTION METHOD                                │
│       ├── Single probe → LLM tool call (http_request)        │
│       ├── Repeated probing → generate script, execute        │
│       ├── Complex tool needed → MCP module invocation        │
│       └── Browser needed → CDP interaction                   │
│                                                              │
│    4. ACT                                                    │
│       Execute the chosen action                              │
│                                                              │
│    5. ANALYZE                                                │
│       ├── Parse the response                                 │
│       ├── Compare to baseline                                │
│       ├── Check for vulnerability indicators                 │
│       └── Update internal state                              │
│                                                              │
│    6. DECIDE NEXT STEP                                       │
│       ├── Finding confirmed → generate PoC, report           │
│       ├── Promising lead → dig deeper (escalate)             │
│       ├── Dead end → pivot to next technique                 │
│       └── Resource limit → stop, report partial findings     │
│                                                              │
│  RESOURCE LIMITS (per solver):                               │
│  ├── Max 50 LLM calls                                        │
│  ├── Max 500 HTTP requests (via scripts)                     │
│  ├── Max 15 minutes wall clock time                          │
│  └── Early-stop: if no progress after 10 iterations, pivot  │
└──────────────────────────────────────────────────────────────┘
```

### Execution Methods

The agent chooses HOW to execute based on the task:

```
METHOD 1: LLM Tool Call (individual reasoning)
  Use when: each response requires LLM analysis
  Example: probing filter behavior, context discovery
  Cost: high (1 LLM call per request)
  Speed: slow

METHOD 2: Script Generation + Execution
  Use when: repetitive task with clear logic
  Example: blind SQLi extraction, IDOR testing across endpoints
  Cost: 1 LLM call to generate, then pure compute
  Speed: fast
  Process:
    LLM reasons about approach →
    LLM writes Python/Node script →
    Script executes in sandbox →
    Results returned to LLM for analysis

METHOD 3: MCP Module Invocation
  Use when: existing tool does the job better
  Example: sqlmap for SQLi, nuclei for known vulns
  Cost: minimal LLM, tool does the work
  Speed: varies by tool

METHOD 4: Browser Interaction (CDP)
  Use when: client-side behavior matters
  Example: DOM XSS, postMessage vulns, IDOR in SPAs
  Process:
    Navigate → snapshot accessibility tree →
    Interact via refs → monitor console/network →
    Screenshot for evidence
```

---

## 8. Technique-Specific Prompts

The quality of vulnerability discovery depends heavily on the system prompts given to each solver. These encode expert knowledge that the base LLM might not reliably apply.

### Example: XSS Solver System Prompt

```
You are an expert XSS researcher testing {endpoint} with parameter {param}.

CONTEXT: The parameter value is reflected in {context_type} context.
BASELINE: Normal response is {baseline_status} with {baseline_length} bytes.
FILTER INFO: {discovered_filter_behavior}

YOUR APPROACH:
1. You MUST determine the exact reflection context first
2. Probe filter behavior systematically — don't guess
3. Try the simplest payload for the context first
4. If filtered, probe WHAT is filtered (tags? events? chars?)
5. Build bypass based on specific filter gaps
6. For DOM XSS: trace sources to sinks, don't just inject

CRITICAL KNOWLEDGE:
- If in JS string context, try: ";alert(1)// or '-alert(1)-'
- If WAF blocks <script>, try: <img>, <svg>, <details>, <body>
- If event handlers stripped case-sensitive: try OnErRoR, ONERROR
- If angle brackets encoded: you're likely stuck in this context
- For DOM: check location.hash, document.referrer, window.name as sources
- For stored XSS: inject in one place, check all rendering contexts
- postMessage handlers with missing origin checks = often exploitable

OUTPUT: For each attempt, record:
- Payload sent
- Response behavior (reflected? filtered? encoded? executed?)
- Conclusion (what this tells you about the filter)
- Next action (what to try based on this result)
```

### Example: IDOR Solver System Prompt

```
You are an expert access control researcher. You have two sessions:
- User A (victim): session={session_a}, user_id={id_a}
- User B (attacker): session={session_b}, user_id={id_b}

TARGET ENDPOINTS: {endpoint_list_with_params}

YOUR APPROACH:
1. For EACH endpoint with object references:
   a. Make the legitimate request as User A (establish baseline)
   b. Replay the EXACT same request with User B's session
   c. CAREFULLY compare responses — don't just check status codes

2. COMPARISON LOGIC (critical):
   - Same 200 + same content → CONFIRMED IDOR
   - 200 but User B's own data → server ignores param (safe)
   - 200 but different/empty data → investigate further
   - 403/401 → properly protected
   - 404 → object not found (may still be vulnerable if ID valid)

3. ADVANCED TECHNIQUES to try if basic test fails:
   - HTTP method switching (GET→POST, GET→PUT, GET→DELETE)
   - Parameter pollution (?id=A&id=B)
   - ID format tricks (leading zeros, .json suffix, URL encoding)
   - API version bypass (/v1/→/v2/, /api/→/api/internal/)
   - GraphQL query with different user's ID
   - Wrap ID in array: {"id": ["victim_id"]}
   - Add ID to body when normally in path

4. ALWAYS CHECK:
   - Can User B MODIFY User A's data? (not just read)
   - Can User B DELETE User A's data?
   - Can regular user access admin endpoints?

CRITICAL: Generate a script for >5 endpoints. Don't burn tokens
on individual requests when batch testing is more efficient.
```

---

## 9. Validation Engine

Every finding MUST pass through validation before reporting.

```
┌──────────────────────────────────────────────────────────────┐
│                    VALIDATION PIPELINE                       │
│                                                              │
│  STEP 1: Exploit Verification                                │
│  ├── Re-execute the exploit from scratch                     │
│  ├── Confirm the vulnerability is reproducible               │
│  ├── Ensure it's not a false positive or test artifact       │
│  └── If fails on re-execution → DISCARD                     │
│                                                              │
│  STEP 2: Impact Assessment                                   │
│  ├── What data/functionality is exposed?                     │
│  ├── Can it be escalated? (XSS → account takeover?)          │
│  ├── What's the CVSS / severity rating?                      │
│  └── Is it in scope for the bug bounty program?              │
│                                                              │
│  STEP 3: PoC Generation                                      │
│  ├── Minimal reproduction steps                              │
│  ├── Working curl command or script                          │
│  ├── Screenshot evidence (via vision layer)                  │
│  └── Video recording if complex multi-step                   │
│                                                              │
│  STEP 4: Deduplication                                       │
│  ├── Check if same root cause as another finding             │
│  ├── Check if already reported (search HackerOne/Bugcrowd)   │
│  └── Merge related findings into single report               │
│                                                              │
│  STEP 5: Human Review Gate                                   │
│  └── Present finding + PoC to operator for approval          │
│                                                              │
│  ANTI-HALLUCINATION MEASURES:                                │
│  ├── Every claim must have HTTP evidence (req/resp pair)      │
│  ├── Aggressive early-stop: high token usage = likely wrong   │
│  ├── If agent can't build working PoC, finding is discarded  │
│  └── Never report based on "likely vulnerable" reasoning     │
└──────────────────────────────────────────────────────────────┘
```

---

## 10. Project Structure

```
webhunter/
├── README.md
├── docker-compose.yml              # Orchestrates all services
├── .env.example                    # Configuration template
│
├── coordinator/
│   ├── main.py                     # Entry point, target ingestion
│   ├── planner.py                  # Attack strategy generation
│   ├── dispatcher.py               # Solver spawning & management
│   ├── aggregator.py               # Result collection & correlation
│   └── prompts/
│       ├── coordinator_system.md   # Main coordinator system prompt
│       └── report_template.md      # Bug report generation template
│
├── solvers/
│   ├── base_solver.py              # Abstract solver with ReAct loop
│   ├── recon/
│   │   ├── google_dork_solver.py
│   │   ├── shodan_solver.py
│   │   ├── github_solver.py
│   │   ├── subdomain_solver.py
│   │   └── js_analysis_solver.py
│   ├── exploitation/
│   │   ├── xss_solver.py
│   │   ├── sqli_solver.py
│   │   ├── idor_solver.py
│   │   ├── ssti_solver.py
│   │   ├── ssrf_solver.py
│   │   ├── path_traversal_solver.py
│   │   ├── upload_solver.py
│   │   ├── auth_bypass_solver.py
│   │   └── secret_validation_solver.py
│   └── prompts/
│       ├── xss_system.md           # XSS-specific expert prompt
│       ├── sqli_system.md          # SQLi-specific expert prompt
│       ├── idor_system.md          # IDOR-specific expert prompt
│       ├── ssti_system.md
│       ├── ssrf_system.md
│       └── recon_system.md
│
├── perception/
│   ├── http_client.py              # Raw HTTP with full control
│   ├── browser_manager.py          # Playwright + CDP management
│   ├── accessibility_tree.py       # DOM snapshot parsing
│   ├── vision_analyzer.py          # Screenshot → LLM analysis
│   ├── js_analyzer.py              # JavaScript source analysis
│   └── response_analyzer.py        # HTTP response classification
│
├── mcp/
│   ├── client.py                   # MCP client implementation
│   ├── tool_registry.py            # Available tool discovery
│   └── fuzzforge_bridge.py         # FuzzForge integration
│
├── execution/
│   ├── sandbox.py                  # Docker container management
│   ├── script_runner.py            # Execute agent-generated code
│   └── resource_limiter.py         # Token/request/time budgets
│
├── validation/
│   ├── exploit_verifier.py         # Re-execute exploits
│   ├── impact_assessor.py          # CVSS scoring
│   ├── poc_generator.py            # PoC creation
│   ├── deduplicator.py             # Finding deduplication
│   └── evidence_collector.py       # Request/response logging
│
├── reporting/
│   ├── report_generator.py         # Bug bounty report formatting
│   ├── templates/
│   │   ├── hackerone.md
│   │   ├── bugcrowd.md
│   │   └── generic.md
│   └── screenshot_manager.py       # PoC screenshot management
│
├── knowledge/
│   ├── vuln_patterns/              # Known vulnerability patterns
│   │   ├── sqli_patterns.json
│   │   ├── xss_payloads.json
│   │   ├── ssti_polyglots.json
│   │   └── waf_bypasses.json
│   ├── dork_templates/             # Google dork templates
│   │   ├── general.json
│   │   ├── wordpress.json
│   │   ├── laravel.json
│   │   └── nodejs.json
│   └── wordlists/                  # Fuzzing wordlists
│       ├── common_paths.txt
│       ├── api_endpoints.txt
│       └── parameter_names.txt
│
├── config/
│   ├── mcp_servers.json            # MCP server configurations
│   ├── tool_configs/               # Per-tool default configs
│   └── resource_limits.json        # Budget configurations
│
└── tests/
    ├── ctf_challenges/             # Test against known CTFs
    ├── dvwa_tests/                 # Test against DVWA
    ├── juice_shop_tests/           # Test against Juice Shop
    └── benchmark/
        ├── portswigger_labs.py     # PortSwigger Academy benchmarks
        └── xbow_benchmark.py       # XBOW validation benchmarks
```

---

## 11. Configuration

### Target Configuration

```yaml
# target.yml
target:
  name: "Example Corp"
  scope:
    domains:
      - "*.example.com"
      - "api.example.com"
    exclude:
      - "blog.example.com"    # Out of scope
      - "*.staging.example.com"
    
  credentials:
    user_a:
      username: "testuser1@example.com"
      password: "TestPass123!"
      session_cookie: null     # Will be captured during auth
    user_b:
      username: "testuser2@example.com"
      password: "TestPass456!"
      session_cookie: null

  program:
    platform: "hackerone"      # hackerone, bugcrowd, custom
    program_handle: "example"
    bounty_table:
      critical: "$5000-$15000"
      high: "$2500-$5000"
      medium: "$500-$2500"
      low: "$100-$500"
    
  preferences:
    priority_vulns:            # Focus areas
      - idor
      - sqli
      - xss
      - ssrf
    skip_vulns:                # Don't test
      - dos
      - rate_limiting
    max_requests_per_second: 10
    respect_robots_txt: false
    stealth_mode: false        # Rate limiting and UA rotation
```

### Resource Limits

```yaml
# resource_limits.yml
global:
  max_llm_calls: 500
  max_http_requests: 10000
  max_wall_time_minutes: 120
  max_cost_usd: 50.00

per_solver:
  max_llm_calls: 50
  max_http_requests: 500
  max_wall_time_minutes: 15
  early_stop_after_no_progress: 10  # iterations

per_phase:
  passive_recon:
    max_time_minutes: 20
  active_recon:
    max_time_minutes: 30
  exploitation:
    max_time_minutes: 70
```

---

## 12. Development Roadmap

### Phase 1: Foundation (Weeks 1-3)
- [ ] MCP client implementation
- [ ] Base solver with ReAct loop
- [ ] HTTP perception layer
- [ ] Script execution sandbox
- [ ] Configuration system

### Phase 2: Recon Pipeline (Weeks 3-5)
- [ ] Google dorks solver
- [ ] Subdomain enumeration solver
- [ ] Shodan/Censys solver
- [ ] GitHub secret solver
- [ ] JS analysis solver
- [ ] Integration with nuclei for exposure scanning

### Phase 3: Core Exploitation Solvers (Weeks 5-9)
- [ ] XSS solver (reflected, stored, DOM-based)
- [ ] SQLi solver (error, union, blind, time-blind)
- [ ] IDOR solver (horizontal, vertical, function-level)
- [ ] SSTI solver (multi-engine)
- [ ] SSRF solver with filter bypasses
- [ ] Path traversal / LFI solver

### Phase 4: Browser Integration (Weeks 9-11)
- [ ] Playwright integration for DOM testing
- [ ] CDP-based event monitoring
- [ ] Accessibility tree perception
- [ ] Vision layer for confirmation/screenshots
- [ ] DOM-based XSS source→sink tracing

### Phase 5: Validation & Reporting (Weeks 11-13)
- [ ] Exploit re-verification engine
- [ ] PoC generation (curl commands + scripts)
- [ ] Screenshot-based evidence collection
- [ ] Bug bounty report templates
- [ ] Finding deduplication

### Phase 6: Benchmarking & Tuning (Weeks 13-16)
- [ ] Test against PortSwigger Web Security Academy
- [ ] Test against DVWA, Juice Shop, WebGoat
- [ ] Test against XBOW validation benchmarks
- [ ] Tune technique prompts based on results
- [ ] Measure false positive rates
- [ ] Optimize token consumption and costs

---

## 13. Key Design Decisions

### Why MCP over direct tool integration?
MCP provides a standardized discovery and invocation protocol. The agent can discover available tools at runtime, read their schemas, and invoke them without hardcoded integrations. New tools can be added by deploying a container — no agent code changes.

### Why Coordinator→Solver pattern?
Borrowed from XBOW. It enables parallel testing of multiple vuln classes simultaneously, isolation between solver contexts (one solver's state doesn't pollute another), and independent resource budgets per solver.

### Why script generation over token-by-token execution?
Blind SQLi extraction might need 5000 HTTP requests. At ~500 tokens per LLM call, that's 2.5M tokens ($7.50+ on Claude). Generating a script costs one LLM call (~2000 tokens, $0.006) and the script runs for free. The math is clear.

### Why accessibility tree over screenshots for DOM?
Screenshots consume ~1000 tokens per image, require vision model inference, and give imprecise element targeting. Accessibility tree snapshots are ~200 tokens, text-based (fast), and provide deterministic element references. Vision is reserved for confirmation only.

### Why human-in-the-loop?
Bug bounty platforms require human accountability. More importantly, the agent WILL hallucinate findings. The human gate prevents reputation damage from false reports. The goal is augmentation, not full autonomy — the agent does the grinding, the human does the judgment.

---

## 14. References & Inspiration

- [AISLE](https://aisle.com) — AI-native vulnerability management, 15 OpenSSL CVEs
- [Google Big Sleep](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html) — Project Zero × DeepMind, variant analysis approach
- [XBOW](https://xbow.com/blog/top-1-how-xbow-did-it) — #1 HackerOne, coordinator→solver architecture
- [CAI Framework](https://github.com/aliasrobotics/cai) — Open-source cybersecurity AI framework
- [FuzzForge](https://github.com/FuzzingLabs/fuzzforge_ai) — MCP-based security tool orchestration
- [mcp-security-hub](https://github.com/FuzzingLabs/mcp-security-hub) — 175+ security tools as MCP servers
- [BountyBench](https://ai.stanford.edu/blog/bountybench/) — Stanford benchmark for AI bug bounty agents
- [HexStrike-AI](https://github.com/0x4m4/hexstrike-ai) — Offensive MCP framework
- [Building Browser Agents](https://arxiv.org/html/2511.19477v1) — Hybrid vision + accessibility architecture
- [XBOW Benchmark](https://github.com/xbow-engineering/validation-benchmarks) — 104 web security challenges

---

*This document is a living architecture guide. Update it as the project evolves and new techniques emerge from the rapidly advancing AI security research landscape.*
