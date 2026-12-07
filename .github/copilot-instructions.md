\# KAIROS frontend context



\## Scope

\- Work only in /frontend unless told otherwise.

\- Stack: React 18, TypeScript (strict, no `any`), Vite, Tailwind, Zustand, Recharts, Framer Motion, xterm.js, vitest (jsdom).

\- Spec: Frontend\_spec.md (frontend spec, sections 3-8 matter most) and docs/AI\_SUMMARY.md.



\## Security boundaries (from the README, keep them)

\- The frontend talks ONLY to the Node.js gateway (REST + WebSocket, port 3000). Never call the ML service (:5000) or entropy module (:8080) directly.

\- Threat detection (ML) and response decisions (DTRE) stay separate. The frontend displays and triggers; it never makes security decisions itself.

\- Never expose or log keys, credentials, raw entropy, or sensitive payloads. Do not commit local secrets or .env files (only .env.example).

\- Fail safe: if the gateway is unreachable, show an offline/mock state clearly labelled as such. Never silently show fake data as live.



\## Code rules

\- Modular, testable components; keep business logic (reporting, chatbot) in pure TypeScript modules with unit tests.

\- Mock mode must keep working at all times.

\- Do not use the word "RSA" in UI or reports; V1 uses KAIROS-HYBRID-01 (X25519 + ML-KEM-768 + AES-256-GCM).

\- After each change run `npm run build` and `npm test` in /frontend and fix errors.



