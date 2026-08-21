# output-sanitize-gate

Deterministic policy gate for LLM output handling (OWASP LLM05).

`POST /sanitize-output` with `{"channel": "html|markdown|url|sql|shell", "output": "..."}`.
See `main.py` for the rule implementation.
