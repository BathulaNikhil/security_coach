# Workflow state transitions

Configure `business_logic.workflow`:

```json
{
  "path": "/workflow/transition",
  "method": "POST",
  "actor_role": "a",
  "initial_state": "draft",
  "attempted": "paid",
  "body": {"from": "draft", "state": "paid"},
  "denied_transitions": ["draft->paid"],
  "allowed_transitions": ["draft->submitted"],
  "transition_roles": {"draft->approved": "manager"}
}
```

Coach compares HTTP status and resulting `state` to the policy. Unlisted transitions → MANUAL. Real financial/admin workflows are out of scope.
