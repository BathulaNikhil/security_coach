# postMessage security

Inline `message` listeners without origin-check patterns → FAIL.  
Wildcard `postMessage(..., '*')` without demonstrated impact → MANUAL.  
Does not send messages to foreign origins.
