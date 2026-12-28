# STRIDE Threat Model: Auth, Resume Uploads, Tenant Isolation, Certificate Signing

Dec 29, 2026 · @Malaika Adnan

The two risks to fix first are cross-tenant data access and misuse of the certificate signing key. This model covers authentication, resume uploads, employer tenant isolation and Ed25519 certificate signing.

## Scope and assumptions

The design assumed here is a multi-tenant web app. Candidates upload resumes, employer organisations review them, and the platform issues signed certificates that anyone can verify.

- A single API backend, with a relational database that supports row-level security (such as PostgreSQL).
- Private object storage for files, and a background worker that scans and parses them.
- A separate signing service that uses a key held in a KMS or HSM.
- Out of scope: payments, physical security and the cloud provider’s own infrastructure.

| Asset | What it holds | Worst outcome |
| --- | --- | --- |
| A1 Credentials and sessions | Password hashes, refresh tokens, MFA secrets | Account takeover |
| A2 Resumes | Names, contacts, work history | Personal data breach |
| A3 Tenant records | Jobs, applications, recruiter notes | One employer reads another’s data |
| A4 Signing key | Ed25519 private key | Forged certificates that verify as genuine |
| A5 Certificate registry | Issued and revoked certificate IDs | Revoked certificates accepted |
| A6 Audit log | Who did what, and when | Actions cannot be proven or investigated |

## Data flow diagram and trust boundaries

```mermaid
flowchart TB
  subgraph PUB["Public zone (untrusted)"]
    V[Anonymous verifier]
    C[Candidate]
    E[Employer user]
    A[Platform admin]
  end
  subgraph AUTH["Authenticated zone"]
    API[API with edge protection and auth]
  end
  subgraph ADM["Admin zone"]
    CON[Admin console]
  end
  subgraph DATA["Tenant data zone"]
    DB[(Database, row-level security)]
    OBJ[(Object storage, quarantine and clean)]
  end
  subgraph SBX["Sandbox zone"]
    W[Scan worker, no egress]
  end
  subgraph KEY["Key custody zone"]
    S[Signing service]
    KMS[(KMS or HSM, Ed25519 key)]
  end
  LOG[(Append-only audit log)]
  V -->|B1| API
  C -->|B1| API
  E -->|B1| API
  A --> CON
  CON -->|B3| API
  API -->|B2| DB
  API -->|B2| OBJ
  W -->|B5| OBJ
  API -->|B4| S
  S --> KMS
  API --> LOG
```

| Crossing | Data flow | Check enforced at the crossing |
| --- | --- | --- |
| B1 Public to authenticated | Login, API calls, resume upload, certificate verification | TLS, rate limits, session validation, input limits |
| B2 Application to tenant data | Queries and file reads and writes | Tenant ID taken from the session, never from the request; row-level security |
| B3 Admin to application | Support and moderation actions | Separate admin identity, MFA, audited and time-limited access |
| B4 Application to key custody | Certificate issuance requests | Service identity; signer rebuilds the payload from the database record |
| B5 Untrusted files to clean storage | Scan worker reads quarantine and writes clean copies | Sandbox with no egress; only rewritten files are released |

The verification endpoint is public and read-only. It returns certificate status and the minimum fields needed, and it cannot reach the signing key.

## Severity method and matrix

Of 20 threats, 7 are P0, 10 are P1 and 3 are P2. Score is likelihood × impact, each rated 1 to 5 on the unmitigated design.

- **Likelihood:** 2 needs a second flaw or insider access; 3 needs a skilled attacker with an account; 4 can be automated by anyone.
- **Impact:** 3 harms some users or availability; 4 exposes an account’s data or breaks accountability; 5 crosses tenants, runs attacker code or forges certificates.
- **P0 (15 or more):** fix before release. **P1 (9 to 14):** fix in the next sprint. **P2 (8 or less):** backlog with an owner and review date.

| Likelihood ↓ / Impact → | 3 | 4 | 5 |
| --- | --- | --- | --- |
| 4 | P1: I5, D1 | P0: S1 | P0: I1 |
| 3 | P1: R1, D2 | P1: S2, I2 | P0: T1, T2, I3, I4, E1 |
| 2 | P2: D3 | P2: S4, R2 | P1: S3, T3, E2, E3 |

## Threat register

The highest score is cross-tenant object access (I1, 20). Crossings B1 to B5 refer to the diagram above.

### Spoofing

| ID | Attack scenario | Crossing | L×I | Priority |
| --- | --- | --- | --- | --- |
| S1 | Bots replay leaked passwords against `/login` and take over recruiter accounts | B1 | 4×4=16 | P0 |
| S2 | A refresh token stolen by malware or XSS is replayed from the attacker’s machine | B1 | 3×4=12 | P1 |
| S3 | A forged JWT (`alg:none`, swapped `kid`, wrong audience) impersonates another user | B1 | 2×5=10 | P1 |
| S4 | A forwarded or leaked employer invite link lets an outsider join a tenant | B1 | 2×4=8 | P2 |

### Tampering

| ID | Attack scenario | Crossing | L×I | Priority |
| --- | --- | --- | --- | --- |
| T1 | A polyglot resume (valid PDF and also HTML/JS) runs script in a recruiter’s session when previewed | B5 | 3×5=15 | P0 |
| T2 | A candidate edits the name, score or course in the issuance request, and the platform signs it | B4 | 3×5=15 | P0 |
| T3 | An altered certificate passes a verifier that trusts an embedded key or parses fields differently from the signer | B1 | 2×5=10 | P1 |

### Repudiation

| ID | Attack scenario | Crossing | L×I | Priority |
| --- | --- | --- | --- | --- |
| R1 | A recruiter bulk-exports resumes, then denies it because reads are not logged | B2 | 3×3=9 | P1 |
| R2 | A certificate is issued or revoked from a shared admin account, or its log entry is edited | B3 | 2×4=8 | P2 |

### Information disclosure

| ID | Attack scenario | Crossing | L×I | Priority |
| --- | --- | --- | --- | --- |
| I1 | IDOR: an employer changes the ID in `/applications/{id}` and reads another tenant’s candidate | B2 | 4×5=20 | P0 |
| I2 | A resume URL with a guessable key or long-lived signature is shared or leaked | B1 | 3×4=12 | P1 |
| I3 | The signing key leaks through a repository, environment variable, backup or log | B4 | 3×5=15 | P0 |
| I4 | A cache, search index or export job without a tenant key returns another employer’s data | B2 | 3×5=15 | P0 |
| I5 | Scripted requests walk the public verification endpoint and harvest candidate names | B1 | 4×3=12 | P1 |

### Denial of service

| ID | Attack scenario | Crossing | L×I | Priority |
| --- | --- | --- | --- | --- |
| D1 | A DOCX zip bomb or pathological PDF exhausts the scan workers | B5 | 4×3=12 | P1 |
| D2 | Login and reset floods burn password-hashing CPU or lock out real users | B1 | 3×3=9 | P1 |
| D3 | Repeated issue requests exhaust the KMS quota and stall certificates | B4 | 2×3=6 | P2 |

### Elevation of privilege

| ID | Attack scenario | Crossing | L×I | Priority |
| --- | --- | --- | --- | --- |
| E1 | Mass assignment: a profile update includes `role` or `tenant_id` and the API saves it | B1 | 3×5=15 | P0 |
| E2 | A malicious file exploits the parser, then uses the worker’s credentials to reach data | B5 | 2×5=10 | P1 |
| E3 | A compromised API uses the signer as an oracle to sign any payload it likes | B4 | 2×5=10 | P1 |

## Engineering controls and verification

Each threat has a control and a test that shows whether it works. Requirement IDs refer to [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0). Numeric limits are proposed starting values.

### P0 controls

| ID | Control | ASVS | Pass test |
| --- | --- | --- | --- |
| I1 | One authorisation layer scopes every query by session tenant; database row-level security backs it up; the app role cannot bypass it | V8.2.2, V8.4.1 | CI calls every object route as tenant B with tenant A’s IDs; all return 404 |
| S1 | Breached-password check; MFA required for employers and admins; 5 failures per account per 15 minutes, then backoff | V6.2.12, V6.3.1, V6.3.3 | Scripted stuffing is throttled; employer login without MFA fails |
| T1 | Allow only PDF and DOCX by extension and content; rewrite or render to a safe copy; serve as attachment with `nosniff` from a separate origin | V5.2.2, V5.4.3, V3.2.1 | Polyglot and EICAR test files are rejected or neutralised in CI |
| T2 | Client sends only a record ID; signer builds the payload from the stored, approved result | V8.3.1, V2.2.2, V15.3.3 | Extra or edited fields in the request never appear in the certificate |
| I3 | Non-exportable Ed25519 key in KMS or HSM; only the signer’s identity may sign; secret scanning; documented rotation by `kid` | V13.3.1, V13.3.3, V11.1.1 | Key export is denied; a planted test secret fails CI |
| I4 | Tenant ID is part of every cache key, search filter, job payload and storage path | V8.4.1, V14.2.2 | Two-tenant tests for search, export and cached pages show no overlap |
| E1 | Per-route allowlist of writable fields; role and tenant change only through audited admin actions | V15.3.3, V8.2.1, V8.2.3 | Sending `role` or `tenant_id` returns 400 and changes nothing |

### P1 controls

| ID | Control | ASVS | Pass test |
| --- | --- | --- | --- |
| S2 | Access tokens live 10 minutes; refresh tokens rotate and reuse revokes the family; `__Host-`, Secure, HttpOnly cookies | V7.4.1, V3.3.3, V3.3.4 | Replaying a used refresh token ends the session |
| S3 | Pin the algorithm and keys on the server; check issuer, audience, expiry and token type | V9.1.1, V9.1.2, V9.1.3, V9.2.3 | Forged, expired and wrong-audience tokens return 401 |
| T3 | One canonical serialisation; maintained Ed25519 library; verifier picks the public key by `kid` from a pinned list and checks revocation | V11.2.1, V11.6.1 | Any one-byte change, unknown `kid` or revoked ID fails |
| R1 | Log actor, tenant, object, action and UTC time for views, downloads, exports and decisions | V16.2.1, V16.2.2, V16.3.2 | An export produces a complete log entry without resume content |
| I2 | Downloads go through an authorised endpoint; any signed URL expires in 60 seconds; random object names | V8.2.2, V5.3.2 | Other users and expired links are refused |
| I5 | 128-bit random certificate IDs; rate limit; return status and minimum fields only | V11.5.1, V2.4.1, V14.2.6 | No sequential IDs; bulk requests receive 429 |
| D1 | Limits of 5 MB compressed, 25 MB unpacked and 30 seconds per file; isolated queue | V5.2.1, V5.2.3, V15.2.2 | A zip bomb is rejected and other uploads still process |
| D2 | Limits by IP, account and device; backoff instead of permanent lockout | V6.1.1, V6.3.1, V2.4.1 | Load test keeps legitimate login available |
| E2 | Parser runs unprivileged in a disposable sandbox with no egress and no database credentials; patch on a set deadline | V15.2.5, V13.2.2, V15.2.1 | From inside the sandbox, network and database access fail |
| E3 | Signer accepts only typed certificate requests from an authenticated service and re-reads eligibility itself | V13.2.1, V13.3.2 | Arbitrary bytes or an ineligible record are refused and alerted |

### P2 controls

| ID | Control | ASVS | Pass test |
| --- | --- | --- | --- |
| S4 | Single-use invite bound to the invited email, expiring in 48 hours | V6.4.1 | Reused, expired or wrong-email invites fail |
| R2 | Named admin accounts only; append-only logs shipped to a separate account | V16.4.2, V16.4.3 | The app and admin roles cannot edit or delete entries |
| D3 | Idempotency key per certificate; per-tenant quota; queued signing with alerts | V2.3.2, V2.4.1 | Duplicate requests create one signature |

## Priorities and residual risk

Build tenant scoping first, because I1 and I4 expose every employer’s data and are costly to retrofit.

1. Tenant isolation and field allowlists: I1, I4, E1.
2. Signing key custody and server-built certificates: I3, T2.
3. Safe file handling: T1.
4. Login protection and MFA: S1.

Some risk remains after these controls:

- **Compromised recruiter device:** a valid session can still read that tenant’s data. Export alerts and short sessions limit the damage.
- **Unknown parser flaws:** the sandbox contains an exploit but cannot prevent every one.
- **Key compromise:** certificates need re-issuing under a new key. Rehearse revocation and rotation, and keep a trusted record of issue dates.
- **Trade-off:** streaming downloads through the API costs bandwidth but checks authorisation on every request.

Review this model when a new upload type, role, integration or signing flow is added.
