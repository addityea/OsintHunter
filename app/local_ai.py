from __future__ import annotations

import importlib.util
import io
import json
import re
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .config import settings
from .db import db

_ocr_engine = None
_whisper_model = None


def _has_pkg(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _dhash_pil(img, size: int = 8) -> str:
    gray = img.convert("L").resize((size + 1, size))
    px = list(gray.getdata())
    bits = []
    for y in range(size):
        row = px[y * (size + 1) : (y + 1) * (size + 1)]
        for x in range(size):
            bits.append("1" if row[x] > row[x + 1] else "0")
    return f"{int(''.join(bits), 2):016x}"


def compute_photo_hashes(data: bytes) -> dict[str, str]:
    from PIL import Image

    img = Image.open(io.BytesIO(data)).convert("RGB")
    dhash = _dhash_pil(img)

    w, h = img.size
    cw, ch = int(w * 0.7), int(h * 0.7)
    left, top = (w - cw) // 2, (h - ch) // 2
    center_img = img.crop((left, top, left + cw, top + ch))
    center_dhash = _dhash_pil(center_img)

    phash = dhash
    try:
        import numpy as np  # type: ignore

        arr = np.asarray(img.convert("L").resize((32, 32)), dtype=float)
        dct = np.fft.fft2(arr).real[:8, :8]
        med = np.median(dct)
        bits = "".join("1" if v > med else "0" for v in dct.flatten())
        phash = f"{int(bits, 2):016x}"
    except Exception:
        pass

    return {"dhash": dhash, "phash": phash, "center_dhash": center_dhash}


def extract_text_ocr(data: bytes) -> str:
    global _ocr_engine
    try:
        from rapidocr_onnxruntime import RapidOCR  # type: ignore
    except ImportError:
        return ""
    try:
        if _ocr_engine is None:
            _ocr_engine = RapidOCR()
        result, _ = _ocr_engine(data)
        if not result:
            return ""
        return "\n".join(str(item[1]) for item in result if len(item) >= 2 and item[1]).strip()
    except Exception:
        return ""


def transcribe_media(path: str | Path) -> dict[str, Any]:
    global _whisper_model
    try:
        from faster_whisper import WhisperModel  # type: ignore
    except ImportError:
        return {"ok": False, "error": "faster-whisper not installed", "text": ""}

    model_name = str(settings.get("whisper_model") or "base")
    try:
        if _whisper_model is None:
            try:
                _whisper_model = WhisperModel(model_name, device="cuda", compute_type="float16")
            except Exception:
                _whisper_model = WhisperModel(model_name, device="cpu", compute_type="int8")
        segments, info = _whisper_model.transcribe(str(path), beam_size=5)
        text = " ".join(seg.text.strip() for seg in segments).strip()
        return {"ok": True, "language": getattr(info, "language", None), "text": text}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "text": ""}


def _case_summary(case_id: int) -> str:
    g = db.graph(case_id)
    lines = [f"Entities ({len(g['entities'])}):"]
    for e in g["entities"][:40]:
        lines.append(f"- [{e['id']}] ({e['type']}) {e['label']}")
    lines.append(f"Edges ({len(g['edges'])}):")
    for ed in g["edges"][:40]:
        lines.append(f"- {ed['src']} --{ed['label']}--> {ed['dst']}")
    return "\n".join(lines)


async def ai_chat(case_id: int, message: str, history: list[dict] | None = None) -> dict[str, Any]:
    base = (settings.get("ai_base_url") or "http://localhost:11434/v1").rstrip("/")
    model = settings.get("ai_model") or "llama3.2"
    headers = {"Content-Type": "application/json"}
    if settings.key("ai"):
        headers["Authorization"] = f"Bearer {settings.key('ai')}"

    sys_prompt = (
        "You are an expert OSINT analyst. Reply concisely in English, quoting the relevant entity IDs.\n\n"
        + _case_summary(case_id)
    )
    msgs = [{"role": "system", "content": sys_prompt}]
    for h in (history or [])[-8:]:
        if isinstance(h, dict) and h.get("role") and h.get("content"):
            msgs.append({"role": h["role"], "content": h["content"]})
    msgs.append({"role": "user", "content": message})

    try:
        async with httpx.AsyncClient(timeout=300.0) as client:
            r = await client.post(
                f"{base}/chat/completions",
                headers=headers,
                json={"model": model, "messages": msgs, "temperature": 0.2},
            )
            if r.status_code == 200:
                data = r.json()
                reply = data["choices"][0]["message"]["content"]
                return {"ok": True, "reply": reply, "model": model}
            return {"ok": False, "reply": f"LLM responded with {r.status_code}", "model": model}
    except Exception as exc:
        return {"ok": False, "reply": f"No connection to the local LLM ({exc}).", "model": model}


async def ai_suggest(case_id: int) -> dict[str, Any]:
    g = db.graph(case_id)
    suggestions: list[dict[str, str]] = []
    for e in g["entities"]:
        t = e["type"]
        if t == "username":
            suggestions.append({
                "title": f"Deep sweep of {e['value']}",
                "reason": "Look for additional profiles and public gists",
                "entity_id": e["id"],
                "module": "dev_profiles",
            })
        elif t == "email":
            suggestions.append({
                "title": f"Check infostealers for {e['value']}",
                "reason": "Check exposure on HudsonRock and PGP keys",
                "entity_id": e["id"],
                "module": "hudsonrock",
            })
        elif t == "domain":
            suggestions.append({
                "title": f"Deep web analysis of {e['value']}",
                "reason": "Extract favicon mmh3, GA/GTM IDs and tech stack",
                "entity_id": e["id"],
                "module": "domain_deep_free",
            })
        elif t == "ip":
            suggestions.append({
                "title": f"Query BGP/ASN for {e['value']}",
                "reason": "Identify the announced prefix and organization on RIPEstat",
                "entity_id": e["id"],
                "module": "ip_bgp",
            })
        if len(suggestions) >= 5:
            break

    if not suggestions and g["entities"]:
        e0 = g["entities"][0]
        suggestions.append({
            "title": f"Explore pivots from {e0['label']}",
            "reason": "Run the standard scan over the main entity",
            "entity_id": e0["id"],
            "module": "standard",
        })

    return {"suggestions": suggestions[:5], "source": "heuristic"}


OBF_EMAIL_RE = re.compile(
    r"([a-zA-Z0-9._%+\-]+)\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\s+at\s+)\s*([a-zA-Z0-9.\-]+)\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\.)\s*([a-zA-Z]{2,})",
    re.IGNORECASE,
)


async def ai_ner(case_id: int, apply: bool = False) -> dict[str, Any]:
    g = db.graph(case_id)
    found_emails: list[dict[str, str]] = []
    for e in g["entities"]:
        txt = json.dumps(e.get("attrs") or {}, ensure_ascii=False)
        for m in OBF_EMAIL_RE.finditer(txt):
            em = f"{m.group(1)}@{m.group(2)}.{m.group(3)}".lower()
            found_emails.append({"email": em, "source_entity": e["id"]})
            if apply:
                ent, _ = db.upsert_entity(case_id, "email", em, {"Origin": "Obfuscated NER"})
                db.add_edge(case_id, e["id"], ent["id"], "mentions", "ai_ner")
    return {"obfuscated_emails": found_emails, "applied": apply}


def _model_pidfile():
    from pathlib import Path
    return Path(__file__).resolve().parent.parent / "data" / "geniex.pid"


def model_server_up() -> bool:
    base = (settings.get("ai_base_url") or "").rstrip("/")
    if not base:
        return False
    try:
        return httpx.get(f"{base}/models", timeout=1.5).status_code == 200
    except Exception:
        return False


def stop_model_server() -> bool:
    """Terminate the local model server started via the launch script (pidfile based)."""
    import os
    import signal
    import time

    pf = _model_pidfile()
    try:
        pid = int(pf.read_text().strip())
    except Exception:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            time.sleep(0.2)
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
        else:
            os.kill(pid, signal.SIGKILL)
        return True
    except ProcessLookupError:
        return False
    finally:
        try:
            pf.unlink()
        except FileNotFoundError:
            pass


def local_ai_status() -> dict[str, Any]:
    ollama_ok = False
    try:
        r = httpx.get("http://localhost:11434/api/tags", timeout=1.2)
        ollama_ok = r.status_code == 200
    except Exception:
        ollama_ok = False

    tor_ok = False
    try:
        tp = settings.get("tor_proxy") or "socks5://127.0.0.1:9050"
        u = urlparse(tp)
        host = u.hostname or "127.0.0.1"
        port = u.port or 9050
        with socket.create_connection((host, port), timeout=0.5):
            tor_ok = True
    except Exception:
        tor_ok = False

    cuda_ok = False
    try:
        import ctranslate2  # type: ignore
        cuda_ok = ctranslate2.get_cuda_device_count() > 0
    except Exception:
        cuda_ok = False

    return {
        "rapidocr": _has_pkg("rapidocr_onnxruntime"),
        "faster_whisper": _has_pkg("faster_whisper"),
        "playwright": _has_pkg("playwright"),
        "duckdb": _has_pkg("duckdb"),
        "curl_cffi": _has_pkg("curl_cffi"),
        "ollama": ollama_ok,
        "ai_endpoint_up": model_server_up(),
        "tor": tor_ok,
        "cuda": cuda_ok,
    }
