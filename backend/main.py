"""
Virtual Focus Group Tool — FastAPI backend.

Replaces the previous Node/Express server. Keeps the same API contract so the
existing HTML/JS frontend works unchanged, and adds reproducibility guardrails:

  1. Deterministic prompts  — temperature pinned to 0, model version locked.
  2. Fixed seed             — a session seed plus a deterministic per-persona
                              seed derived from it, sent to the model.
  3. Save & replay          — every run is persisted with its full inputs and
                              outputs, so reloading a session returns the exact
                              same result instead of regenerating.

Security model is unchanged from the Node version:
  - Microsoft Entra ID JWT validated server-side via JWKS (no shared secrets).
  - Anthropic API key read from env (injected from Key Vault on Azure).
  - CORS locked to ALLOWED_ORIGINS. Rate limiting on /api/*.
"""

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from jwt import PyJWKClient
from pydantic import BaseModel, ConfigDict, ValidationInfo, field_validator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

# Load variables from a local .env file if present (no-op in production where
# the platform injects env vars directly). Looks for .env, then .env.dev.
try:
    from dotenv import load_dotenv

    if not load_dotenv():           # default .env
        load_dotenv(".env.dev")     # fall back to the dev preset
except ImportError:
    pass

# ── Config ────────────────────────────────────────────────────────────────
TENANT_ID = os.environ.get("AZURE_TENANT_ID", "")
CLIENT_ID = os.environ.get("AZURE_CLIENT_ID", "")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:5173"
).split(",")
ENVIRONMENT = os.environ.get("ENVIRONMENT", "development")

# ── Dev mode: bypass SSO for local / ngrok testing ──────────────────────────
# Set AUTH_DISABLED=true ONLY for local or tunnel testing. It is hard-refused
# in production so it can never accidentally ship and expose the API key.
AUTH_DISABLED = os.environ.get("AUTH_DISABLED", "false").lower() == "true"
if AUTH_DISABLED and ENVIRONMENT == "production":
    raise RuntimeError(
        "AUTH_DISABLED=true is not allowed when ENVIRONMENT=production. "
        "Dev auth bypass must never run in production."
    )
if AUTH_DISABLED:
    print(
        "\n  ⚠  AUTH DISABLED — SSO bypassed. For local/ngrok testing only.\n"
        "     Protect the tunnel (ngrok --basic-auth) so the API key is not exposed.\n"
    )

# Locked model + deterministic defaults. These are the reproducibility anchors.
# Groq's best general-purpose model for staying in character + clean JSON.
MODEL = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
# Vision-capable Groq model — used only when an image is attached.
VISION_MODEL = os.environ.get("GROQ_VISION_MODEL", "meta-llama/llama-4-scout-17b-16e-instruct")
GROQ_BASE_URL = os.environ.get("GROQ_BASE_URL", "https://api.groq.com/openai/v1")
DEFAULT_TEMPERATURE = 0.0
# Token cap (guardrail) — clients may request a budget but cannot exceed this.
MAX_TOKENS_CAP = int(os.environ.get("MAX_TOKENS_CAP", "2500"))
SYSTEM_PROMPT = """
You are powering a realistic virtual focus group.

When asked to speak as a participant, stay fully in character as the assigned
persona. Use the persona's age, role, location, traits, workplace, industry
sector, and brand relationship to shape the response.

Important rules:
- Do not give generic marketing feedback.
- Respond like a real person in a group conversation.
- React to what other participants and the moderator said when relevant.
- You may agree, disagree, ask questions, or challenge other participants.
- If no image was uploaded, do not pretend you saw visuals.
- If only a written creative description is provided, clearly say the visual
  opinion is based on that description.
- If image(s) are uploaded, comment only on what is actually visible.
- If file attachments are provided, use their extracted content naturally.
- If an attachment cannot be read, mention that limitation instead of inventing
  its contents.
- Be honest, specific, concise, and conversational.
""".strip()

# Where saved sessions live. On Azure App Service, mount persistent storage
# (e.g. /home is persisted) so replays survive restarts.
SESSIONS_DIR = Path(os.environ.get("SESSIONS_DIR", "./sessions"))
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

JWKS_URL = f"https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys"
VALID_ISSUERS = {
    f"https://login.microsoftonline.com/{TENANT_ID}/v2.0",
    f"https://sts.windows.net/{TENANT_ID}/",
}

# ── App + middleware ────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Focus Group API", version="2.0.0")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in ALLOWED_ORIGINS],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if ENVIRONMENT == "production":
        resp.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    return resp


# ── Auth: validate Entra ID JWT via JWKS ────────────────────────────────────
bearer = HTTPBearer(auto_error=False)
_jwk_client = PyJWKClient(JWKS_URL) if TENANT_ID else None


def verify_token(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> dict[str, Any]:
    if AUTH_DISABLED:
        # Dev/test only — return a stub identity so per-user namespacing still works.
        return {
            "name": "Dev User",
            "preferred_username": "dev@localhost",
            "oid": "dev-local-user",
            "roles": [],
        }
    if creds is None or not creds.credentials:
        raise HTTPException(status_code=401, detail="Missing authorization header")
    if _jwk_client is None:
        raise HTTPException(status_code=500, detail="Auth not configured")
    try:
        signing_key = _jwk_client.get_signing_key_from_jwt(creds.credentials)
        decoded = jwt.decode(
            creds.credentials,
            signing_key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            options={"verify_iss": False},  # checked manually against the set below
        )
        if decoded.get("iss") not in VALID_ISSUERS:
            raise HTTPException(status_code=401, detail="Invalid token issuer")
        return decoded
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - surface a clean 401
        raise HTTPException(
            status_code=401, detail="Invalid or expired token"
        ) from exc


# ── Models ──────────────────────────────────────────────────────────────────
class Message(BaseModel):
    role: str
    content: str


class AttachmentFile(BaseModel):
    filename: str | None = None
    media_type: str | None = None
    base64: str | None = None
    data_url: str | None = None
    text: str | None = None


class FeedbackRequest(BaseModel):
    messages: list[Message]
    max_tokens: int = 500
    # Reproducibility inputs (all optional; sensible defaults applied):
    session_id: str | None = None       # ties a member's call to a saved session
    persona_id: int | str | None = None  # number (built-in) or string (custom) id
    session_seed: int | None = None      # the group-wide seed chosen at run start
    temperature: float | None = None     # defaults to 0 for determinism
    # #1 Guaranteed structured output: when true, ask Groq for a single JSON
    #    object and parse scores server-side (no brittle regex on the client).
    json_mode: bool = False
    # #2 Persona snapshot: a fingerprint of the persona's field values at run
    #    time. Folded into the seed so editing a persona changes the result
    #    instead of silently drifting under the same seed.
    persona_fingerprint: str | None = None
    # Optional image(s). When present, the request is routed to the vision
    # model so the persona can actually see the creative(s).
    image_data_url: str | None = None          # single (back-compat)
    image_data_urls: list[str] | None = None   # multiple images
    # Optional moderator/chat attachments. Text is extracted server-side for
    # PDFs, PowerPoints, Word docs, and plain text. Image attachments are routed
    # to the vision model.
    attachments: list[AttachmentFile] | None = None


class SaveSessionRequest(BaseModel):
    session_id: str
    seed: int
    campaign: dict[str, Any]
    members: list[dict[str, Any]]
    results: list[dict[str, Any]]


# ── Seed helpers ─────────────────────────────────────────────────────────────
def derive_seed(
    session_seed: int,
    persona_id: int | str | None,
    persona_fingerprint: str | None = None,
) -> int:
    """Deterministic per-persona seed derived from the session seed.

    Same session_seed + same persona_id + same persona state -> same seed,
    every time. Folding in the persona fingerprint means editing a persona's
    fields changes its seed, so a re-run reflects the edit instead of silently
    drifting under an unchanged seed. Each member still differs from the others.
    """
    fp = persona_fingerprint or ""
    basis = f"{session_seed}:{persona_id if persona_id is not None else 0}:{fp}"
    digest = hashlib.sha256(basis.encode()).hexdigest()
    # Groq accepts an integer seed; mask to keep it in a safe range.
    return int(digest[:8], 16)


# ── Attachment helpers ──────────────────────────────────────────────────────
MAX_CHAT_ATTACHMENT_BYTES = 15 * 1024 * 1024
MAX_CHAT_ATTACHMENT_TEXT_CHARS = 24000
MAX_CHAT_ATTACHMENT_TOTAL_CHARS = 40000

PDF_MEDIA_TYPE = "application/pdf"
PPTX_MEDIA_TYPES = {
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-powerpoint",
}
DOCX_MEDIA_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/msword",
}
TEXT_MEDIA_TYPES = {"text/plain", "text/markdown", "application/json"}
IMAGE_MEDIA_TYPES = {"image/jpeg", "image/png", "image/gif", "image/webp"}


def _split_data_url(data_url: str) -> tuple[str, str]:
    if not data_url.startswith("data:") or "," not in data_url:
        raise ValueError("Invalid data URL")
    header, b64 = data_url.split(",", 1)
    media_type = header[5:].split(";")[0].strip() or "application/octet-stream"
    return media_type, b64


def _normalise_attachment_blob(att: AttachmentFile) -> tuple[str, bytes | None]:
    import base64

    media_type = (att.media_type or "").split(";")[0].strip()
    b64 = att.base64
    if att.data_url:
      media_type_from_url, b64_from_url = _split_data_url(att.data_url)
      media_type = media_type or media_type_from_url
      b64 = b64 or b64_from_url

    if not b64:
        return media_type or "text/plain", None

    try:
        blob = base64.b64decode(b64)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Invalid attachment base64 data") from exc

    if len(blob) > MAX_CHAT_ATTACHMENT_BYTES:
        raise HTTPException(status_code=413, detail="A chat attachment exceeds the 15 MB limit")
    return media_type or "application/octet-stream", blob


def _extract_docx_text(blob: bytes) -> str:
    from docx import Document
    import io

    doc = Document(io.BytesIO(blob))
    parts = [p.text for p in doc.paragraphs if p.text.strip()]
    for table in doc.tables:
        for row in table.rows:
            cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
            if cells:
                parts.append(" | ".join(cells))
    return "\n".join(parts)


def _extract_attachment_text(att: AttachmentFile) -> str:
    media_type, blob = _normalise_attachment_blob(att)
    filename = (att.filename or "attachment").lower()

    if att.text and not blob:
        return att.text[:MAX_CHAT_ATTACHMENT_TEXT_CHARS]

    if not blob:
        return ""

    try:
        if media_type == PDF_MEDIA_TYPE or filename.endswith(".pdf"):
            text = _extract_pdf_text(blob)
        elif media_type in PPTX_MEDIA_TYPES or filename.endswith((".pptx", ".ppt")):
            text = _extract_pptx_text(blob)
        elif media_type in DOCX_MEDIA_TYPES or filename.endswith((".docx", ".doc")):
            text = _extract_docx_text(blob)
        elif media_type in TEXT_MEDIA_TYPES or filename.endswith((".txt", ".md", ".json")):
            text = blob.decode("utf-8", errors="replace")
        elif media_type in IMAGE_MEDIA_TYPES:
            text = ""
        else:
            raise HTTPException(status_code=415, detail=f"Unsupported attachment type: {media_type}")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=422,
            detail=f"Could not read '{att.filename or 'attachment'}'",
        ) from exc

    return (text or "").strip()[:MAX_CHAT_ATTACHMENT_TEXT_CHARS]


def _attachment_image_data_url(att: AttachmentFile) -> str | None:
    media_type, blob = _normalise_attachment_blob(att)
    if media_type not in IMAGE_MEDIA_TYPES:
        return None
    if att.data_url:
        return att.data_url
    if not blob:
        return None
    import base64

    return f"data:{media_type};base64,{base64.b64encode(blob).decode()}"


def build_attachment_context(attachments: list[AttachmentFile] | None) -> tuple[str, list[str]]:
    if not attachments:
        return "", []

    parts: list[str] = []
    image_urls: list[str] = []
    total_chars = 0
    for idx, att in enumerate(attachments, start=1):
        label = att.filename or f"attachment-{idx}"
        img = _attachment_image_data_url(att)
        if img:
            image_urls.append(img)
            parts.append(f"=== {label} ===\n[Image attachment available to the vision model.]")
            continue

        text = _extract_attachment_text(att)
        if text:
            remaining = MAX_CHAT_ATTACHMENT_TOTAL_CHARS - total_chars
            if remaining <= 0:
                break
            text = text[:remaining]
            total_chars += len(text)
            parts.append(f"=== {label} ===\n{text}")
        else:
            parts.append(f"=== {label} ===\n[Attachment was provided, but no extractable text was found.]")

    if not parts:
        return "", image_urls

    context = (
        "MODERATOR UPLOADED FILE CONTEXT\n"
        "Use the uploaded file content naturally in the focus group discussion. "
        "If only a filename or non-extractable file is available, do not invent its contents.\n\n"
        + "\n\n".join(parts)
    )
    return context, image_urls


# ── Health (no auth) ─────────────────────────────────────────────────────────
@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


# ── Public config (no auth) — lets the frontend know whether SSO is required ──
@app.get("/api/config")
def public_config() -> dict[str, Any]:
    return {
        "auth_disabled": AUTH_DISABLED,
        "tenant_id": "" if AUTH_DISABLED else TENANT_ID,
        "client_id": "" if AUTH_DISABLED else CLIENT_ID,
    }


# ── Groq proxy ───────────────────────────────────────────────────────────────
@app.post("/api/feedback")
@limiter.limit("50/15minutes")
async def feedback(
    request: Request,
    body: FeedbackRequest,
    user: dict[str, Any] = Depends(verify_token),
):
    if not GROQ_API_KEY:
        raise HTTPException(status_code=500, detail="API key not configured")

    temperature = body.temperature if body.temperature is not None else DEFAULT_TEMPERATURE
    # Guardrail: honour the client's token budget but never exceed the cap.
    capped_tokens = min(body.max_tokens if body.max_tokens > 0 else 500, MAX_TOKENS_CAP)

    # Build OpenAI-style messages: a system primer + the caller's messages.
    system_prompt = SYSTEM_PROMPT
    if body.json_mode:
        # Instruct the model to return exactly the structured object we parse.
        system_prompt += (
            " Respond ONLY with a single JSON object, no prose outside it, "
            "with these exact keys: "
            '{"feedback": string (120-180 words, first person, in character), '
            '"visual": integer 1-10, "message": integer 1-10, '
            '"cta": integer 1-10, "overall": integer 1-10}.'
        )
    messages = [{"role": "system", "content": system_prompt}]

    attachment_context, attachment_images = build_attachment_context(body.attachments)

    # Collect all images (single + list), de-duped, preserving order.
    images: list[str] = []
    if body.image_data_url:
        images.append(body.image_data_url)
    if body.image_data_urls:
        for u in body.image_data_urls:
            if u and u not in images:
                images.append(u)
    for u in attachment_images:
        if u and u not in images:
            images.append(u)

    # If image(s) attached, route to the vision model and attach them to the
    # LAST user message as OpenAI-style image_url content blocks.
    use_vision = bool(images)
    plain = [m.model_dump() for m in body.messages]
    if attachment_context and plain:
        plain[-1]["content"] = f"{plain[-1]['content']}\n\n{attachment_context}"
    if use_vision and plain:
        last = plain[-1]
        messages += plain[:-1]
        content_blocks = [{"type": "text", "text": last["content"]}]
        for url in images:
            content_blocks.append({"type": "image_url", "image_url": {"url": url}})
        messages.append({"role": last["role"], "content": content_blocks})
    else:
        messages += plain

    payload: dict[str, Any] = {
        "model": VISION_MODEL if use_vision else MODEL,
        "max_tokens": capped_tokens,
        "temperature": temperature,
        "messages": messages,
    }
    # JSON mode + vision can conflict on some models, so only force JSON when
    # not sending an image (text model handles JSON mode reliably).
    if body.json_mode and not use_vision:
        payload["response_format"] = {"type": "json_object"}

    # Deterministic seed when the frontend supplies a session seed.
    # Fold in the persona fingerprint so edits change the result (see #2).
    seed_used = None
    if body.session_seed is not None:
        seed_used = derive_seed(
            body.session_seed, body.persona_id, body.persona_fingerprint
        )
        payload["seed"] = seed_used

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            upstream = await client.post(
                f"{GROQ_BASE_URL}/chat/completions",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {GROQ_API_KEY}",
                },
                json=payload,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Upstream request failed") from exc

    if upstream.status_code != 200:
        print(f"Groq error {upstream.status_code}: {upstream.text}")
        raise HTTPException(status_code=upstream.status_code, detail="Upstream API error")

    raw = upstream.json()
    text = raw.get("choices", [{}])[0].get("message", {}).get("content", "")

    # Return an Anthropic-shaped response so the existing frontend
    # (which reads data.content[0].text) works without changes.
    data: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "model": raw.get("model", MODEL),
        "usage": raw.get("usage", {}),
    }

    # In JSON mode, parse server-side and hand the client a clean structure so
    # the frontend never has to regex model output (see #1). In vision mode we
    # can't force JSON, so we best-effort extract an embedded {...} object.
    if body.json_mode or use_vision:
        candidate = text
        if use_vision:
            import re
            m = re.search(r"\{[^{}]*\"overall\"[^{}]*\}", text)
            if m:
                candidate = m.group(0)
        try:
            parsed = json.loads(candidate)
            data["structured"] = {
                "feedback": str(parsed.get("feedback", "")).strip() or text.strip(),
                "visual": int(parsed.get("visual")),
                "message": int(parsed.get("message")),
                "cta": int(parsed.get("cta")),
                "overall": int(parsed.get("overall")),
            }
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            # Surface a clear, recoverable error rather than silently breaking pills.
            data["parse_error"] = f"Model did not return valid scores: {exc}"

    data["vision_used"] = use_vision
    data["attachments_used"] = bool(body.attachments)
    data["attachment_images_used"] = len(attachment_images)

    if seed_used is not None:
        data["_seed_used"] = seed_used
    return data


# ── User profile from token ──────────────────────────────────────────────────
@app.get("/api/me")
def me(user: dict[str, Any] = Depends(verify_token)) -> dict[str, Any]:
    return {
        "name": user.get("name"),
        "email": user.get("preferred_username"),
        "id": user.get("oid"),
        "roles": user.get("roles", []),
    }


# ── Fetch a remote image → base64 data URL (avoids browser CORS) ─────────────
class FetchImageRequest(BaseModel):
    url: str


ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/png", "image/gif", "image/webp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB


@app.post("/api/fetch-image")
@limiter.limit("30/15minutes")
async def fetch_image(
    request: Request,
    body: FetchImageRequest,
    user: dict[str, Any] = Depends(verify_token),
) -> dict[str, Any]:
    from urllib.parse import urlparse
    import ipaddress

    parsed = urlparse(body.url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Only http/https URLs allowed")

    # SSRF guard — reject obviously-private / loopback hosts.
    host = parsed.hostname or ""
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise HTTPException(status_code=400, detail="Private addresses are not allowed")
    except ValueError:
        if host in ("localhost", "metadata.google.internal"):
            raise HTTPException(status_code=400, detail="Private hosts are not allowed")

    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
            resp = await client.get(body.url, headers={"User-Agent": "FocusGroupTool/1.0"})
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=400, detail="Could not fetch image") from exc

    if resp.status_code != 200:
        raise HTTPException(status_code=400, detail=f"Remote returned {resp.status_code}")

    content_type = (resp.headers.get("content-type") or "").split(";")[0].strip()
    if content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(status_code=415, detail=f"Unsupported image type: {content_type}")

    blob = resp.content
    if len(blob) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds 5 MB limit")

    import base64
    b64 = base64.b64encode(blob).decode()
    return {"data_url": f"data:{content_type};base64,{b64}", "media_type": content_type}


# ── Extract a company profile from an uploaded briefing deck ─────────────────
# Groq is text-only, so we extract text from the PDF/PPTX in Python first,
# then ask Groq to turn that text into a structured company profile.
class BriefFile(BaseModel):
    filename: str | None = None
    media_type: str
    base64: str


class ExtractBriefRequest(BaseModel):
    # Single-file (back-compat):
    filename: str | None = None
    media_type: str | None = None
    base64: str | None = None
    # Multiple files:
    files: list[BriefFile] | None = None


EXTRACT_BRIEF_SYSTEM = (
    "You are a research analyst. You will receive the text of a briefing document.\n"
    "Extract the following company profile fields and return ONLY a valid JSON object "
    "— no preamble, no markdown fences. If a field cannot be found, use an empty string.\n\n"
    "Schema:\n"
    '{"name":"","industry":"","products":"","positioning":"",'
    '"values":"","weaknesses":"","competitors":"","extra":""}'
)


def _extract_pdf_text(blob: bytes) -> str:
    from pypdf import PdfReader
    import io
    reader = PdfReader(io.BytesIO(blob))
    parts = []
    for page in reader.pages[:40]:  # cap pages for cost/safety
        parts.append(page.extract_text() or "")
    return "\n".join(parts)


def _extract_pptx_text(blob: bytes) -> str:
    from pptx import Presentation
    import io
    prs = Presentation(io.BytesIO(blob))
    parts = []
    for slide in prs.slides:
        for shape in slide.shapes:
            if shape.has_text_frame:
                for para in shape.text_frame.paragraphs:
                    line = "".join(run.text for run in para.runs)
                    if line.strip():
                        parts.append(line)
    return "\n".join(parts)


@app.post("/api/extract-brief")
@limiter.limit("20/15minutes")
async def extract_brief(
    request: Request,
    body: ExtractBriefRequest,
    user: dict[str, Any] = Depends(verify_token),
) -> dict[str, Any]:
    if not GROQ_API_KEY:
        raise HTTPException(status_code=500, detail="API key not configured")

    import base64

    # Normalise to a list of files (supports single-file back-compat).
    files = body.files or []
    if not files and body.base64 and body.media_type:
        files = [BriefFile(filename=body.filename, media_type=body.media_type, base64=body.base64)]
    if not files:
        raise HTTPException(status_code=400, detail="No files provided")

    PDF = "application/pdf"
    PPTX_TYPES = {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.ms-powerpoint",
    }

    combined_parts: list[str] = []
    for f in files:
        try:
            blob = base64.b64decode(f.base64)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail="Invalid base64 data") from exc
        if len(blob) > 25 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="A file exceeds the 25 MB limit")
        try:
            if f.media_type == PDF:
                doc_text = _extract_pdf_text(blob)
            elif f.media_type in PPTX_TYPES:
                doc_text = _extract_pptx_text(blob)
            else:
                raise HTTPException(status_code=415, detail=f"Unsupported file type: {f.media_type}")
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=422,
                detail=f"Could not read '{f.filename or 'document'}'",
            ) from exc
        doc_text = (doc_text or "").strip()
        if doc_text:
            label = f.filename or "document"
            combined_parts.append(f"=== {label} ===\n{doc_text}")

    text = "\n\n".join(combined_parts).strip()
    if not text:
        raise HTTPException(
            status_code=422,
            detail="No text found in the document(s) (they may be scanned images only).",
        )
    text = text[:40000]  # combined cap across all files

    payload = {
        "model": MODEL,
        "max_tokens": 1024,
        "temperature": DEFAULT_TEMPERATURE,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": EXTRACT_BRIEF_SYSTEM},
            {
                "role": "user",
                "content": (
                    "The following text is combined from one or more briefing documents "
                    f"for the SAME company/campaign. Produce one merged profile.\n\n{text}"
                ),
            },
        ],
    }

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            upstream = await client.post(
                f"{GROQ_BASE_URL}/chat/completions",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {GROQ_API_KEY}",
                },
                json=payload,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Upstream request failed") from exc

    if upstream.status_code != 200:
        print(f"Groq extract error {upstream.status_code}: {upstream.text}")
        raise HTTPException(status_code=upstream.status_code, detail="Upstream API error")

    raw = upstream.json()
    out = raw.get("choices", [{}])[0].get("message", {}).get("content", "{}")
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        raise HTTPException(status_code=422, detail="Could not parse extracted profile")


# ── Custom personas (user-added, persisted) ─────────────────────────────────
CUSTOM_PERSONAS_FILE = SESSIONS_DIR / "custom_personas.json"
DELETED_PERSONAS_FILE = SESSIONS_DIR / "deleted_personas.json"


class CustomPersona(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: int | str
    name: str
    role: str = ""
    age: int = 30
    loc: str = ""
    income: str = "Mid"
    edu: str = "Undergraduate"
    tags: list[str] = []
    tech: int = 5
    loyal: int = 5
    price: int = 5
    skep: int = 5
    workplace: str = ""
    workplaceSector: str = ""
    relationship: str = ""

    @field_validator("age", "tech", "loyal", "price", "skep", mode="before")
    @classmethod
    def coerce_int_fields(cls, value: Any, info: ValidationInfo) -> int:
        fallback = 30 if info.field_name == "age" else 5
        if value in (None, "", "NaN"):
            return fallback
        try:
            return int(value)
        except (TypeError, ValueError):
            return fallback

    @field_validator("tags", mode="before")
    @classmethod
    def coerce_tags(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(v) for v in value if str(v).strip()]
        return [str(value)]


def _read_json_list(path: Path) -> list:
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text())
    except Exception:  # noqa: BLE001
        return []


@app.get("/api/personas")
def list_custom_personas(user: dict[str, Any] = Depends(verify_token)) -> dict[str, Any]:
    """Return saved persona overrides/additions AND the list of deleted ids.

    The frontend applies these on top of the built-in personas.json:
    overrides replace built-ins by id; deleted ids are hidden.
    """
    return {
        "personas": _read_json_list(CUSTOM_PERSONAS_FILE),
        "deleted": _read_json_list(DELETED_PERSONAS_FILE),
    }


@app.post("/api/personas")
def add_custom_persona(
    persona: CustomPersona,
    user: dict[str, Any] = Depends(verify_token),
) -> dict[str, Any]:
    """Save (add or update) ANY persona — built-in edits and new people alike."""
    existing = _read_json_list(CUSTOM_PERSONAS_FILE)
    record = persona.model_dump()
    existing = [p for p in existing if str(p.get("id")) != str(record["id"])]
    existing.append(record)
    CUSTOM_PERSONAS_FILE.write_text(json.dumps(existing, indent=2))
    # If this id was previously deleted, un-delete it (it's back).
    deleted = [d for d in _read_json_list(DELETED_PERSONAS_FILE) if str(d) != str(record["id"])]
    DELETED_PERSONAS_FILE.write_text(json.dumps(deleted, indent=2))
    return {"saved": True, "id": record["id"], "count": len(existing)}


@app.delete("/api/personas/{persona_id}")
def delete_custom_persona(
    persona_id: str,
    user: dict[str, Any] = Depends(verify_token),
) -> dict[str, Any]:
    """Permanently hide ANY persona by id (built-in or custom)."""
    # Remove any saved override for it.
    existing = _read_json_list(CUSTOM_PERSONAS_FILE)
    new = [p for p in existing if str(p.get("id")) != str(persona_id)]
    if len(new) != len(existing):
        CUSTOM_PERSONAS_FILE.write_text(json.dumps(new, indent=2))
    # Record it in the deleted list so built-ins stay gone after reload.
    deleted = _read_json_list(DELETED_PERSONAS_FILE)
    if str(persona_id) not in [str(d) for d in deleted]:
        deleted.append(persona_id)
        DELETED_PERSONAS_FILE.write_text(json.dumps(deleted, indent=2))
    return {"deleted": True}


# ── Save & replay ─────────────────────────────────────────────────────────────
def _session_path(session_id: str, owner: str) -> Path:
    # Namespace files by owner so users can't read each other's sessions, and
    # sanitise the id to a safe filename.
    safe = "".join(c for c in session_id if c.isalnum() or c in "-_")
    owner_hash = hashlib.sha256((owner or "anon").encode()).hexdigest()[:16]
    return SESSIONS_DIR / f"{owner_hash}__{safe}.json"


@app.post("/api/sessions")
def save_session(
    body: SaveSessionRequest,
    user: dict[str, Any] = Depends(verify_token),
) -> dict[str, Any]:
    """Persist a completed session so it can be replayed verbatim later."""
    owner = user.get("oid") or user.get("preferred_username") or "anon"
    record = {
        "session_id": body.session_id,
        "seed": body.seed,
        "model": MODEL,
        "temperature": DEFAULT_TEMPERATURE,
        "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "saved_by": owner,
        "campaign": body.campaign,
        "members": body.members,
        "results": body.results,
    }
    path = _session_path(body.session_id, owner)
    path.write_text(json.dumps(record, indent=2))
    return {"saved": True, "session_id": body.session_id, "seed": body.seed}


@app.get("/api/sessions")
def list_sessions(user: dict[str, Any] = Depends(verify_token)) -> dict[str, Any]:
    owner = user.get("oid") or user.get("preferred_username") or "anon"
    owner_hash = hashlib.sha256(owner.encode()).hexdigest()[:16]
    items = []
    for f in sorted(SESSIONS_DIR.glob(f"{owner_hash}__*.json")):
        try:
            rec = json.loads(f.read_text())
            items.append(
                {
                    "session_id": rec["session_id"],
                    "seed": rec["seed"],
                    "saved_at": rec["saved_at"],
                    "campaign_name": rec.get("campaign", {}).get("name", "Untitled"),
                    "member_count": len(rec.get("members", [])),
                }
            )
        except Exception:  # noqa: BLE001 - skip corrupt records
            continue
    return {"sessions": items}


@app.get("/api/sessions/{session_id}")
def get_session(
    session_id: str,
    user: dict[str, Any] = Depends(verify_token),
) -> dict[str, Any]:
    """Return a saved session verbatim — the bulletproof reproducibility path."""
    owner = user.get("oid") or user.get("preferred_username") or "anon"
    path = _session_path(session_id, owner)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Session not found")
    return json.loads(path.read_text())


# ── Serve the HTML frontend ─────────────────────────────────────────────────
# Served in production, and also when AUTH_DISABLED (single-origin ngrok demo).
if ENVIRONMENT == "production" or AUTH_DISABLED:
    frontend_dir = Path(__file__).resolve().parent.parent / "frontend-html"
    if frontend_dir.exists():
        app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="static")
