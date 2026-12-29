"""Case-level analysis: repeated profile photos, identity confidence and AI verification."""

import asyncio
import io
import json
import re
import time
import unicodedata
from collections import Counter, defaultdict

import httpx
from PIL import Image, ImageStat

from .config import settings
from .db import db
from .models import ENTITY_TYPES

CASE_EID = "case"
PHOTO_REL = "same profile photo"
DEFAULT_AVATAR = re.compile(
    r"default|placeholder|no[-_]?avatar|blank|anonymous|silhouette|/avatar_default|d=mp|d=identicon|sticky/default_profile",
    re.IGNORECASE,
)
NAME_KEYS = ("Name", "Display name", "Real name")


def _emit_entity(job, ent: dict | None) -> None:
    if ent:
        job.emit({"type": "entity", "entity": ent, "created": False})


def _record(job, module: str, status: str, message: str, found: int, started: float) -> None:
    run = db.add_run(job.case_id, CASE_EID, module, status, message, found, started)
    job.emit({"type": "run", "run": run})


# ---------------------------------------------------------------- photos


def dhash(data: bytes) -> int | None:
    img = Image.open(io.BytesIO(data))
    img.seek(0)
    gray = img.convert("L")
    if ImageStat.Stat(gray).stddev[0] < 6:  # nearly flat image: generic avatar
        return None
    px = list(gray.resize((9, 8), Image.LANCZOS).getdata())
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | int(px[row * 9 + col] > px[row * 9 + col + 1])
    return bits


async def _hash_avatar(http: httpx.AsyncClient, url: str) -> str:
    try:
        r = await http.get(url, timeout=12)
        if r.status_code != 200 or len(r.content) > 6_000_000 or "image" not in r.headers.get("content-type", "image"):
            return ""
        try:
            from .local_ai import compute_photo_hashes
            hashes = compute_photo_hashes(r.content)
            return hashes.get("dhash", "")
        except Exception:
            h = dhash(r.content)
            return f"{h:016x}" if h is not None else ""
    except Exception:  # noqa: BLE001  (unsupported formats, network errors...)
        return ""


async def photo_match(engine, job) -> None:
    started = time.time()
    graph = db.graph(job.case_id)
    targets = [
        e for e in graph["entities"]
        if isinstance(e["attrs"].get("_avatar"), str) and e["attrs"]["_avatar"].startswith("http")
        and not DEFAULT_AVATAR.search(e["attrs"]["_avatar"])
    ]
    todo = [e for e in targets if e["attrs"].get("_phash_src") != e["attrs"]["_avatar"]]
    sem = asyncio.Semaphore(8)

    async def one(e):
        async with sem:
            h = await _hash_avatar(engine.http, e["attrs"]["_avatar"])
            ent = db.update_attrs(job.case_id, e["id"], {"_phash": h, "_phash_src": e["attrs"]["_avatar"]}, replace=True)
            e["attrs"]["_phash"] = h
            _emit_entity(job, ent)

    await asyncio.gather(*(one(e) for e in todo))
    hashed = [(e, int(e["attrs"]["_phash"], 16)) for e in targets if e["attrs"].get("_phash")]
    if len(hashed) < 2:
        if todo:
            _record(job, "photo_match", "empty", f"{len(hashed)} comparable photos", 0, started)
        return
    # The same hash repeated across very many accounts is usually a generic platform image.
    counts = Counter(h for _, h in hashed)
    pairs = []
    for i in range(len(hashed)):
        for j in range(i + 1, len(hashed)):
            (a, ha), (b, hb) = hashed[i], hashed[j]
            if counts[ha] > 6 or counts[hb] > 6:
                continue
            # the same image URL for two different users of a site is that site's generic image
            if a["attrs"]["_avatar"] == b["attrs"]["_avatar"] and a["attrs"].get("Platform") == b["attrs"].get("Platform"):
                continue
            dist = bin(ha ^ hb).count("1")
            if dist <= 6:
                pairs.append((a, b, dist))
    new = 0
    with db.batch():
        for a, b, dist in pairs:
            if db.add_edge(job.case_id, a["id"], b["id"], PHOTO_REL, "photo_match"):
                new += 1
                job.emit({"type": "edge", "edge": {"src": a["id"], "dst": b["id"], "label": PHOTO_REL, "source": "photo_match"}})
            sim = round(100 - dist * 100 / 64)
            for x, y in ((a, b), (b, a)):
                ent = db.update_attrs(job.case_id, x["id"], {"Photo matches": [f"{y['label']} ({sim}%)"]})
                _emit_entity(job, ent)
    if todo or new:
        _record(job, "photo_match", "ok" if pairs else "empty",
                f"{len(hashed)} photos compared · {len(pairs)} matches" + (f" ({new} new)" if new else ""),
                len(pairs), started)


# ---------------------------------------------------------------- identity confidence


def _tokens(name: str) -> set[str]:
    name = unicodedata.normalize("NFKC", name or "")
    return {t for t in re.findall(r"[a-záéíóúñüçàèìòùâêîôûäëïöü]+", name.lower()) if len(t) >= 3}


def _overlap(toks: set[str], ref: set[str]) -> bool:
    """Words in common; a nickname counts if it is the start of the other word («santi» → «santiago»)."""
    return any(t == r or (min(len(t), len(r)) >= 4 and (t.startswith(r) or r.startswith(t))) for t in toks for r in ref)


def score_identities(job) -> int:
    graph = db.graph(job.case_id)
    ents = {e["id"]: e for e in graph["entities"]}
    adj: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for ed in graph["edges"]:
        adj[ed["src"]].add((ed["dst"], ed["label"]))
        adj[ed["dst"]].add((ed["src"], ed["label"]))
    accounts = [e for e in ents.values() if e["type"] == "account"]
    usernames = {e["value"].lower() for e in ents.values() if e["type"] == "username"}

    confirmed = {a["id"] for a in accounts if a["attrs"].get("_verdict") == "confirmed"}
    discarded = {a["id"] for a in accounts if a["attrs"].get("_verdict") == "discarded"}

    names: dict[str, tuple[str, set[str]]] = {}
    for a in accounts:
        for k in NAME_KEYS + ("Names in commits",):
            v = a["attrs"].get(k)
            if isinstance(v, list):
                v = v[0] if v else None
            if isinstance(v, str) and v.strip():
                toks = _tokens(v) - usernames
                if toks:
                    names[a["id"]] = (v.strip(), toks)
                break
    token_accounts = Counter(t for aid, (_, toks) in names.items() if aid not in discarded for t in toks)
    ref_tokens = {t for t, n in token_accounts.items() if n >= 2}
    ref_tokens |= {t for e in ents.values() if e["type"] == "person" and e.get("root") for t in _tokens(e["value"])}
    confirmed_tokens = {t for aid in confirmed if aid in names for t in names[aid][1]}
    linked_from = {ed["dst"]: ed["src"] for ed in graph["edges"] if ed["label"] in ("links to", "same SSH key")}
    marks = {"confirmed": confirmed, "discarded": discarded, "confirmed_tokens": confirmed_tokens}

    scores: dict[str, int] = {}
    reasons: dict[str, list[str]] = {}
    # Two passes: an account linked from another one inherits the confidence of the account that links it.
    for _ in range(2):
        for a in accounts:
            scores[a["id"]], reasons[a["id"]] = _score_account(a, ents, adj, names, ref_tokens, linked_from, scores, marks)

    changed = 0
    with db.batch():
        for a in accounts:
            at = a["attrs"]
            score, why = scores[a["id"]], reasons[a["id"]]
            level = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
            if at.get("Confidence") != score or at.get("Signals") != why:
                ent = db.update_attrs(job.case_id, a["id"], {"Confidence": score, "Confidence level": level, "Signals": why},
                                      replace=True)
                _emit_entity(job, ent)
                changed += 1
    return changed


def _score_account(a, ents, adj, names, ref_tokens, linked_from, prev_scores, marks) -> tuple[int, list[str]]:
    at = a["attrs"]
    if at.get("_verdict") == "confirmed":
        return 100, ["Confirmed by you as an account of the person under investigation"]
    if at.get("_verdict") == "discarded":
        return 0, ["Discarded by you: it is not the person under investigation"]
    confirmed, discarded = marks["confirmed"], marks["discarded"]
    verif = str(at.get("Verification") or "")
    why: list[str] = []
    if at.get("Registration"):
        score = 80
        why.append("The email under investigation is registered with this service")
    elif verif.startswith("Listed on Wikidata"):
        score = 80
        why.append("Official account according to Wikidata")
    elif verif.startswith(("Linked from", "Same SSH key")) and a["id"] in linked_from:
        base = prev_scores.get(linked_from[a["id"]], 35)
        score = base + 10
        how = "they share an SSH key" if verif.startswith("Same SSH key") else "the owner themselves placed the link"
        src = linked_from[a["id"]]
        state = ("you confirmed it" if src in confirmed else "you discarded it" if src in discarded
                 else f"has confidence {base}")
        why.append(f"{verif} ({how}; that account {state})")
    elif verif.startswith("Exists"):
        score = 25
        why.append("Only checked that the username exists")
    elif verif.startswith("Web search: profile with the full name"):
        score = 35
        why.append("Found by searching the full name: it could be a namesake")
    elif verif.startswith("Web search: partial match"):
        score = 20
        why.append("Only part of the name matches: check that it is the same person")
    elif verif.startswith("Only seen in the archive"):
        score = 25
        why.append("Only appears in Internet Archive")
    else:
        score = 35
        why.append("Profile with public data")
    if a["id"] in names:
        v, toks = names[a["id"]]
        conf_toks = marks["confirmed_tokens"]
        if conf_toks and _overlap(toks, conf_toks):
            score += 25
            why.append(f"The name «{v}» matches that of a confirmed account")
        elif conf_toks and len(toks) >= 2 and not _overlap(toks, ref_tokens):
            score -= 30
            why.append(f"The name «{v}» does not match that of the confirmed accounts")
        elif ref_tokens and _overlap(toks, ref_tokens):
            score += 20
            why.append(f"The name «{v}» matches other accounts")
        elif ref_tokens and len(toks) >= 2:
            score -= 25
            why.append(f"The name «{v}» does not match the rest of the accounts")
    if str(at.get("Profile page") or "").startswith("Doesn't exist"):
        score -= 15
        why.append("The profile page answers «doesn't exist»: it could be a false positive")
    photo_peers = [x for x, lbl in adj[a["id"]] if lbl == PHOTO_REL and x not in discarded]
    if any(x in confirmed for x in photo_peers):
        score += 40
        why.append("Uses the same profile photo as a confirmed account")
    elif photo_peers:
        score += 30
        why.append("Uses the same profile photo as another account")
    shared, shared_confirmed = [], []
    for nb, _ in adj[a["id"]]:
        ne = ents.get(nb)
        if not ne or ne["type"] not in ("email", "url", "domain", "location", "phone"):
            continue
        others = [x for x, _ in adj[nb]
                  if x != a["id"] and x not in discarded and ents.get(x, {}).get("type") == "account"]
        label = f"{ENTITY_TYPES[ne['type']]['label'].lower()} {ne['label']}"
        if any(x in confirmed for x in others):
            shared_confirmed.append(label)
        elif others:
            shared.append(label)
    if shared_confirmed:
        score += min(40, 25 * len(shared_confirmed))
        why.append("Shares " + ", ".join(shared_confirmed[:3]) + " with a confirmed account")
    if shared:
        score += min(20, 10 * len(shared))
        why.append("Shares " + ", ".join(shared[:3]) + " with other accounts")
    verdict = str(at.get("AI: verdict") or "").lower()
    if verdict:
        if "different person" in verdict:
            score -= 30
        elif "same person" in verdict:
            score += 15
        why.append(f"AI: {at['IA: veredicto']}")
    # 100 is reserved for what the analyst confirms
    return max(0, min(95, score)), why


# ---------------------------------------------------------------- AI


AI_SYSTEM = (
    "You are a rigorous OSINT analyst. You receive a target and a list of accounts found on the Internet that might "
    "belong to them. Decide for each account whether it is the same person based only on the data given (name, bio, "
    "location, dates, links, signals). An identical username is NOT enough: it is common for other people to use the "
    "same alias. Accounts marked confirmed_by_analyst belong to the person for certain: use them as the reference "
    "for judging the rest. Reply exclusively with valid JSON, no extra text, in this shape: "
    '{"summary": "brief profile of the person in English with only what can be stated with confidence", '
    '"accounts": [{"n": 0, "verdict": "same person|likely|doubtful|different person", "reason": "short sentence"}]}'
    " The «verdict» values always go verbatim, in English."
)


def _extract_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("The AI did not return JSON")
    return json.loads(text[start:end + 1])


async def ai_verify(engine, job) -> None:
    started = time.time()
    base = (settings.get("ai_base_url") or "").strip().rstrip("/")
    model = (settings.get("ai_model") or "").strip()
    if not base or not model:
        _record(job, "ai_verify", "skipped", "Set up an AI provider in Settings (local Ollama, Groq, Gemini, OpenAI…)", 0, started)
        return
    graph = db.graph(job.case_id)
    roots = [e for e in graph["entities"] if e["root"]]
    accounts = sorted((e for e in graph["entities"] if e["type"] == "account" and e["attrs"].get("_verdict") != "discarded"),
                      key=lambda e: -(e["attrs"].get("Confidence") or 0))[:60]
    if not accounts:
        _record(job, "ai_verify", "empty", "No accounts to verify", 0, started)
        return

    def clip(v, n=220):
        return str(v)[:n] if v not in (None, "", []) else None

    items = []
    for i, a in enumerate(accounts):
        at = a["attrs"]
        item = {
            "n": i, "platform": at.get("Platform"), "user": at.get("Username"),
            "name": clip(at.get("Name") or at.get("Display name") or at.get("Real name"), 80),
            "bio": clip(at.get("Bio") or at.get("Resumen")), "created": clip(at.get("Registered") or at.get("Miembro desde"), 20),
            "signals": at.get("Signals"), "rule_confidence": at.get("Confidence"),
            "same_photos": at.get("Photo matches"),
            "confirmed_by_analyst": True if at.get("_verdict") == "confirmed" else None,
        }
        items.append({k: v for k, v in item.items() if v not in (None, "", [])})
    target = [{"type": ENTITY_TYPES[r["type"]]["label"], "value": r["value"]} for r in roots]
    persons = sorted({e["value"] for e in graph["entities"] if e["type"] == "person"})[:10]
    locations = sorted({e["value"] for e in graph["entities"] if e["type"] == "location"})[:10]
    user_msg = json.dumps({"target": target, "names_seen": persons, "locations_seen": locations, "accounts": items},
                          ensure_ascii=False)
    headers = {"Authorization": f"Bearer {settings.key('ai')}"} if settings.key("ai") else {}
    try:
        r = await engine.http.post(f"{base}/chat/completions", headers=headers, timeout=300, json={
            "model": model, "temperature": 0.1,
            "messages": [{"role": "system", "content": AI_SYSTEM}, {"role": "user", "content": user_msg}],
        })
    except httpx.HTTPError as e:
        _record(job, "ai_verify", "error", f"Could not reach the AI ({type(e).__name__}). Is it running?", 0, started)
        return
    if r.status_code != 200:
        _record(job, "ai_verify", "error", f"The AI answered {r.status_code}: {r.text[:200]}", 0, started)
        return
    try:
        data = _extract_json(r.json()["choices"][0]["message"]["content"])
    except (ValueError, KeyError, IndexError, TypeError) as e:
        _record(job, "ai_verify", "error", f"Invalid AI response: {e}", 0, started)
        return
    n = 0
    for c in data.get("accounts") or []:
        try:
            a = accounts[int(c.get("n"))]
        except (TypeError, ValueError, IndexError):
            continue
        ent = db.update_attrs(job.case_id, a["id"], {"AI: verdict": str(c.get("verdict") or "")[:40],
                                                     "AI: reason": str(c.get("reason") or "")[:300]}, replace=True)
        _emit_entity(job, ent)
        n += 1
    if data.get("summary") and roots:
        ent = db.update_attrs(job.case_id, roots[0]["id"], {"AI: summary": str(data["summary"])[:2000], "AI: model": model},
                              replace=True)
        _emit_entity(job, ent)
    _record(job, "ai_verify", "ok", f"{n} accounts evaluated with {model}", n, started)


# ---------------------------------------------------------------- orchestration


async def run(engine, job, use_ai: bool) -> None:
    await photo_match(engine, job)
    score_identities(job)
    if use_ai:
        await ai_verify(engine, job)
        score_identities(job)
