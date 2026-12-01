# Browser engine architecture

```
authorized URL → ScopeGuard → scoped HTTP GET
→ HTML parse → discovery + script heuristics
→ inert marker GET → HTML context classification
→ (optional) Playwright storage keys only
→ evidence fingerprints
```

Network policy reuses `assert_in_scope` for navigations and filtered link/script URLs.  
`javascript:` / `file:` / `data:` schemes are blocked.
