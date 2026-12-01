# Automation Implementation Roadmap — Phase 12.2

Generated: 2026-12-01T09:22:54Z

Feasibility candidates below are **not** live AUTOMATED promotions.

## Priority channels

| Channel | Meaning | Approx count |
|---------|---------|-------------:|
| P0 | priority=1 & planned_only | 12 |
| P1 | priority=2 (planned or deepen PARTIAL) | 148 |
| P2 / HUMAN | priority=3 or HUMAN/UNSUPPORTED | 21 |

## P0 — high-value, low-risk

Deepen HTTP/TLS/recon/exposure/error and static secrets using existing engines. Preserve SPA soft-404 policy.

Acceptance: control-specific evidence; no PASS from missing evidence; tests green; honesty change only after DIRECT validated evidence.

## P1 — credentials / configuration

Auth session, multi-role authz, OpenAPI/API runner, gated browser.

Acceptance: missing prereq → BLOCKED; test accounts never production; PARTIAL until full property coverage.

## P2 — advanced

Workflow/business specs, ops effectiveness, WASM, AI/LLM threat models.

## Proposed implementation sequence

| Phase | Theme | Depends on |
|-------|-------|------------|
| 13 | HTTP/TLS/recon P0 MANUAL deepen | registry |
| 14 | Secrets/crypto static expansion | 13 |
| 15 | Auth session + multi-role authz | credential UX |
| 16 | OpenAPI/API schema runner | allow_api_probes |
| 17 | Browser automation (opt-in) — HTTP+DOM + optional Playwright | sandbox policy |
| 18 | Deep verification replay + remaining CLNT/WASM/ops | product decision |

## Transport freeze

These 16 IDs remain as Phase 12.1 transport decisions unless evidence-backed defect is documented:

`checklist.27`, `checklist.46`, `checklist.47`, `checklist.48`, `checklist.68`, `wstg.WSTG-ATHN-05`, `wstg.WSTG-CLNT-07`, `wstg.WSTG-CLNT-08`, `wstg.WSTG-CLNT-16`, `wstg.WSTG-CONF-06`, `wstg.WSTG-CONF-10`, `wstg.WSTG-CONF-12`, `wstg.WSTG-CONF-14`, `wstg.WSTG-CRYP-01`, `wstg.WSTG-CRYP-03`, `wstg.WSTG-SESS-02`
