# Data Defender — privacy-first hackathon MVP

Data Defender is a local-first personal data hygiene assessment prototype. It scans text that a user deliberately pastes into the browser for common PII patterns, checks password quality locally, and optionally checks whether a password hash appears in the Have I Been Pwned Pwned Passwords corpus using the k-anonymity range protocol.

## Important scope boundary
This MVP does **not** crawl the public internet, search private databases, or claim to discover every exposed account. The PII scanner only examines text the user deliberately supplies. The password breach check checks a password against the Pwned Passwords corpus; it does not establish whether an email address appears in a breach. Do not paste real sensitive records into a public hackathon deployment.

## Stack
- React + Vite frontend
- Java 21 + Spring Boot backend
- No database by design: raw text and passwords are not persisted
- Pwned Passwords range API is optional and receives only the first 5 hex characters of a SHA-1 password hash; the browser compares the returned suffix locally

## Run locally

### Backend
Requires Java 21 and Maven.

```bash
cd backend
mvn spring-boot:run
```
Backend: http://localhost:8080

### Frontend
Requires Node.js 20+.

```bash
cd frontend
npm install
npm run dev
```
Frontend: http://localhost:5173

## Security controls implemented
- PII scanning runs in the browser; raw text is not sent to the backend.
- Password strength evaluation and SHA-1 hashing run in the browser; raw passwords are not sent to the backend.
- Password breach lookup uses k-anonymity: only a 5-character hash prefix leaves the browser. The suffix comparison is local.
- Strict CORS allow-list for the local Vite origin.
- Backend validates hash prefixes and uses outbound request timeouts.
- Security response headers, including CSP, frame protection, MIME sniffing protection and referrer policy.
- Generic API error responses; no request-body logging.
- No analytics, third-party scripts, database, or persistent storage.

## Before a real deployment
1. Replace the development CORS origin with the exact production origin.
2. Serve only over HTTPS; configure HSTS at the TLS-terminating proxy.
3. Add authentication only if accounts or saved reports are genuinely needed; use MFA and server-side authorization.
4. If adding persistence, store only necessary derived results, encrypt sensitive fields, define retention/deletion, and enforce per-user access controls.
5. Add rate limiting, abuse monitoring, dependency scanning, SAST, DAST, backup/recovery and an incident-response runbook.
6. Conduct a privacy review and obtain explicit consent before sending identifiers to any external breach-intelligence provider.
7. Never claim that a clean result proves a person has no exposed data.

## Demo flow
1. Open the frontend and paste a synthetic paragraph containing an email, phone number and Aadhaar-like number.
2. Run the local privacy scan and show masked findings plus risk guidance.
3. Enter a test password. Strength is evaluated locally.
4. Click “Check known password breach”. The browser sends only a SHA-1 prefix to the backend; the backend fetches the matching range and the browser checks the suffix.
5. Explain the limits and show the threat model in `THREAT_MODEL.md`.
