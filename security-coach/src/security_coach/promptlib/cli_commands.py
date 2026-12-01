"""CLI command references verified against cli.py (do not invent commands)."""

from __future__ import annotations

CLI_TREE = """
## Security Coach CLI (actual commands)
```
security-coach assess|assess-url <url>
security-coach assess-repo <repo_path>
security-coach assess-project [--repo] [--url]
security-coach status <assessment_id>
security-coach fix-queue <assessment_id>
security-coach explain <assessment_id> <check_id>
security-coach evidence <assessment_id>
security-coach report <assessment_id>
security-coach export <assessment_id> [--format json|markdown]
security-coach compare <a> <b>
security-coach coverage [--assessment-id ...]
security-coach catalog validate|show <control_id>
security-coach manual list|show|pending|submit ...
security-coach risk overview|findings|correlations|duplicates|attack-paths|fix-priority|compare|explain ...
security-coach verify [id] | finding|plan|status|history|regressions|report|manual|scenarios|inspect|replay|compare ...
security-coach remediate list|inspect|generate|history|verify-plan|verify|report ...
security-coach workspace create|inspect|list|cleanup ...
security-coach patch generate|inspect|preview|validate|approve|reject|apply|validation-history ...
security-coach config|doctor
security-coach db backup|restore|integrity
```
Prefer these exact names. Do not invent subcommands.
""".strip()

CLI_FINDING_FLOW = [
    "security-coach status <assessment_id>",
    "security-coach fix-queue <assessment_id>",
    "security-coach explain <assessment_id> <check_id>",
    "security-coach evidence <assessment_id>",
    "security-coach risk explain <assessment_id> <finding_id>",
    "security-coach verify finding <finding_id> --assessment <assessment_id>",
]
