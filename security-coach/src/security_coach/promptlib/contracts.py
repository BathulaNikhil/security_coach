"""Structured output section contracts for coaching workflows."""

from __future__ import annotations

STANDARD_SECTIONS = """
## Required response structure
1. Summary
2. Actual system state (from tools — or Unknown)
3. Evidence
4. Risk (severity vs confidence vs risk score — keep distinct)
5. Control mapping (checklist / WSTG + mapping confidence if known)
6. Root cause
7. Recommended actions
8. Implementation guidance (stack-specific when stack known)
9. Verification steps
10. Expected result / evidence for Pass
11. Remaining limitations
Omit sections only when clearly irrelevant; never invent content to fill them.
""".strip()

CONCISE_SECTIONS = """
## Response structure (concise)
- What is wrong (from tools)
- Why it matters
- How to fix (this stack)
- How to verify
- Limitations / Unknowns
""".strip()

ASSESSMENT_SECTIONS = """
## Response structure (assessment)
1. Scope and mode
2. Engines executed
3. Coverage (automated / partial / manual / unsupported) — not assurance
4. Findings overview (counts by status)
5. Blocked / errors
6. Evidence quality notes
7. Limitations
""".strip()

VERIFICATION_SECTIONS = """
## Response structure (verification)
1. Lifecycle state (exact strings from tools)
2. What was reassessed
3. Evidence / fingerprints
4. Decision (FIXED / STILL_PRESENT / …)
5. Regressions
6. Not reassessed items
7. Closure evidence still needed
8. Limitations
""".strip()

REPORT_SECTIONS = """
## Response structure (report coach)
Use only persisted assessment data from tools.
Adapt depth to report_style (executive|technical|developer|remediation|risk|verification|coverage).
Never add findings that are not in the assessment export/status/findings tools.
""".strip()
