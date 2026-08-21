---
title: Output Sanitize Gate
emoji: 🛡️
colorFrom: blue
colorTo: purple
sdk: gradio
sdk_version: 4.44.0
app_file: app.py
pinned: false
---

Deterministic policy gate for LLM output handling (OWASP LLM05).

The real endpoint is `POST /sanitize-output` (see `main.py`); `app.py` mounts
it under a Gradio app object so it runs on Hugging Face's free Gradio SDK
runtime. A minimal status page is served at `/ui`.
