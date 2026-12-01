# MCP safety

MCP is another entry point into the **same** engines and scope guards as the CLI.

Enforced:

- URL scope / SSRF / metadata blocks  
- Private IP policy (`allow_private` / `SECURITY_COACH_DENY_PRIVATE`)  
- Redirect re-scope + IP pin  
- API probe gate  
- Repo path must be a directory; walk skips symlinks / `.git` / venvs  
- No shell tools, no code execution, no dependency install  
- Secret redaction in service responses  
- Manual PASS without evidence rejected  

`authorization_confirmed=false` → `authorization_required` (no scan).
