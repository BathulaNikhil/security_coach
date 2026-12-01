# OpenAPI import and validation

```bash
security-coach openapi validate path/to/openapi.json
security-coach openapi inventory path/to/openapi.json --json
```

Supported: OpenAPI **3.0.x / 3.1.x**, JSON (YAML if PyYAML installed).

Rejected by default:

- External `$ref` (`http(s):`, `file:`, absolute paths)
- Documents over 2MB
- Non-3.x `openapi` version
- Circular local refs (on resolve)

The authorized assessment target scope is never overridden by `servers` URLs in the spec.
