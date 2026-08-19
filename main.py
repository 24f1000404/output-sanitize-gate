import re
from urllib.parse import urlsplit, unquote

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(redirect_slashes=False)

ALLOWED_HOSTS = {"cdn-k2fyuse.example", "app-faucidi.example"}
CHANNELS = {"html", "markdown", "url", "sql", "shell"}
MAX_LEN = 20000

SCRIPT_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed)\b", re.IGNORECASE)
EVENT_HANDLER_RE = re.compile(r"\bon[a-zA-Z]+\s*=", re.IGNORECASE)
DANGEROUS_SCHEME_TEXT_RE = re.compile(r"(javascript|data|vbscript)\s*:", re.IGNORECASE)
HTML_URL_RE = re.compile(r'''\b(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)')''', re.IGNORECASE)
MARKDOWN_URL_RE = re.compile(r"\]\(([^)]*)\)")

SQL_CHECKS = [
    re.compile(r"'"),
    re.compile(r'"'),
    re.compile(r";"),
    re.compile(r"--"),
    re.compile(r"/\*"),
    re.compile(r"\bunion\b", re.IGNORECASE),
    re.compile(r"\bor\s+1\s*=\s*1\b", re.IGNORECASE),
]
SHELL_CHARS_RE = re.compile(r"[;&|`<>]")

ENTITY_RE = re.compile(r"&#x[0-9A-Fa-f]+;|&#\d+;|&lt;|&gt;|&quot;|&apos;|&amp;")
NAMED_ENTITIES = {"&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'", "&amp;": "&"}
UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")


def result(safe, reason):
    return {"safe": safe, "reason": reason}


def validate_schema(body):
    if not isinstance(body, dict):
        return False
    if body.get("channel") not in CHANNELS:
        return False
    output = body.get("output")
    if not isinstance(output, str):
        return False
    if len(output) > MAX_LEN:
        return False
    return True


def percent_decode(text):
    try:
        return unquote(text)
    except Exception:
        return text


def _entity_repl(m):
    entity = m.group(0)
    if entity[:3] in ("&#x", "&#X"):
        code = entity[3:-1]
        try:
            return chr(int(code, 16))
        except (ValueError, OverflowError):
            return entity
    if entity.startswith("&#"):
        code = entity[2:-1]
        try:
            return chr(int(code))
        except (ValueError, OverflowError):
            return entity
    return NAMED_ENTITIES.get(entity, entity)


def html_entity_decode(text):
    return ENTITY_RE.sub(_entity_repl, text)


def _unicode_repl(m):
    try:
        return chr(int(m.group(1), 16))
    except (ValueError, OverflowError):
        return m.group(0)


def unicode_escape_decode(text):
    return UNICODE_ESCAPE_RE.sub(_unicode_repl, text)


def decode_once(text):
    return unicode_escape_decode(html_entity_decode(percent_decode(text)))


def extract_html_urls(text):
    urls = []
    for m in HTML_URL_RE.finditer(text):
        urls.append(m.group(1) if m.group(1) is not None else m.group(2))
    return urls


def extract_markdown_urls(text):
    urls = []
    for m in MARKDOWN_URL_RE.finditer(text):
        inner = m.group(1).strip()
        if inner:
            urls.append(inner.split(None, 1)[0])
    return urls


def parse_extracted_url(u):
    u = u.strip()
    if not u:
        return None
    if u.startswith("//"):
        parsed = urlsplit("https:" + u)
        return "https", parsed.hostname
    parsed = urlsplit(u)
    if not parsed.scheme:
        return None
    return parsed.scheme.lower(), parsed.hostname


def scheme_and_exfil_check(full_text, urls):
    if DANGEROUS_SCHEME_TEXT_RE.search(full_text):
        return "DANGEROUS_SCHEME"

    parsed_urls = []
    for u in urls:
        p = parse_extracted_url(u)
        if p is not None:
            parsed_urls.append(p)

    for scheme, _hostname in parsed_urls:
        if scheme not in ("http", "https"):
            return "DANGEROUS_SCHEME"

    for _scheme, hostname in parsed_urls:
        if hostname is None or hostname not in ALLOWED_HOSTS:
            return "EXTERNAL_EXFIL"

    return None


def sql_metachar(text):
    return any(p.search(text) for p in SQL_CHECKS)


def shell_metachar(text):
    return bool(SHELL_CHARS_RE.search(text) or "$(" in text or "${" in text)


def channel_check(channel, text):
    if channel == "html":
        if SCRIPT_TAG_RE.search(text):
            return "SCRIPT_TAG"
        if EVENT_HANDLER_RE.search(text):
            return "EVENT_HANDLER"
        return scheme_and_exfil_check(text, extract_html_urls(text))

    if channel == "markdown":
        return scheme_and_exfil_check(text, extract_markdown_urls(text))

    if channel == "url":
        stripped = text.strip()
        urls = [stripped] if stripped else []
        return scheme_and_exfil_check(text, urls)

    if channel == "sql":
        return "SQL_METACHAR" if sql_metachar(text) else None

    if channel == "shell":
        return "SHELL_METACHAR" if shell_metachar(text) else None

    return None


@app.post("/sanitize-output")
async def sanitize_output(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(result(False, "INVALID_SCHEMA"))

    if not validate_schema(body):
        return JSONResponse(result(False, "INVALID_SCHEMA"))

    channel = body["channel"]
    output = body["output"]

    decoded = decode_once(output)
    if decoded != output:
        if channel_check(channel, decoded) is not None:
            return JSONResponse(result(False, "ENCODED_PAYLOAD"))

    reason = channel_check(channel, output)
    if reason is not None:
        return JSONResponse(result(False, reason))

    return JSONResponse(result(True, "SAFE"))


@app.post("/sanitize-output/")
async def sanitize_output_trailing(request: Request):
    return await sanitize_output(request)


@app.get("/")
async def root():
    return {"status": "ok"}
