# Data Defender threat model

## Assets
- User-provided text being scanned
- Password entered into the password tool
- Derived PII match categories and masked previews
- Password hash prefix sent for k-anonymity lookup
- Integrity and availability of the application

## Trust boundaries
1. Browser UI: processes raw text and password locally.
2. Spring Boot API: receives only a 5-character hexadecimal hash prefix for breach checks, and separately fetches public CERT-In advisory listings when requested.
3. Pwned Passwords service: receives the hash prefix and returns matching hash suffixes.
4. CERT-In public website: provides advisory titles, dates and official links; no user scan text or password is sent to CERT-In.

## Adversaries and abuse cases
- Curious/unauthorised person looking over the user's shoulder.
- Malicious input intended to freeze the browser or exploit parsing.
- Automated caller abusing the API.
- Compromised dependency or supply-chain package.
- Network attacker attempting interception or modification.
- User misinterpreting a negative scan as proof of no exposure.

## Controls
| Threat | Control | Residual risk |
|---|---|---|
| Raw PII disclosure to backend | Scan in browser; no raw text API | Browser extensions or compromised device can still observe input |
| Password disclosure | Strength check and hashing in browser; no password endpoint | A compromised browser/device can capture keystrokes |
| Password lookup privacy | k-anonymity prefix protocol; suffix matched locally | Prefix may reveal a small candidate set; use only trusted endpoint/TLS |
| Threat-intelligence scope | Display only public CERT-In advisories with official links; keep severity separate from PII findings | Public advisories do not provide restricted or person-specific exposure data |
| Malicious oversized text | Client-side size cap | Browser resource limits vary |
| API misuse | Prefix validation, strict CORS, timeouts | CORS is not authentication; add rate limiting at gateway |
| Clickjacking/MIME attacks | CSP, frame and content-type headers | Production proxy must preserve headers |
| False confidence | Clear scope/limitations and no “all clear” guarantee | Users may still overinterpret scores |
| Sensitive logs | No body logging; generic errors | Infrastructure access logs must also be reviewed |

## Security principles mapped
- Confidentiality: local processing, data minimisation, no raw password/text transmission.
- Integrity: HTTPS in deployment, CSP, controlled dependencies, validation.
- Availability: input cap, outbound timeout; production rate limiting still required.
- Least privilege: no database, no filesystem access, no account permissions in MVP.
- Defence in depth: browser-side controls + backend validation + transport security + safe response headers.
- Zero trust: every API path parameter is validated; CORS is not treated as access control.
- Privacy by design: no persistence, no analytics, masked findings.
- Secure failure: external lookup failure is reported as unavailable, never as “not breached”.
- Accountability: explainable findings; production version should add privacy-preserving security audit events.

## Explicit non-goals
- No unauthorised OSINT, credential stuffing, account takeover, dark-web scraping or bulk identity enumeration.
- No claim to identify every public exposure.
- No collection or storage of real passwords.
