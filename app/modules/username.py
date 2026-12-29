import asyncio
import html
import json
import random
import re
import string
import time
import unicodedata
import xml.etree.ElementTree as ET
from collections import Counter

import httpx

from ..config import DATA_DIR, RESOURCES_DIR, settings
from ..db import db
from ..util import URL_RE, clean_emails, social_from_url
from .base import Module, Skip, register

# ---------------------------------------------------------------------------
# Enriched profiles: platforms with a public API we pull data from
# ---------------------------------------------------------------------------

PROFILE_URLS = {
    "X/Twitter": "https://x.com/{}",
    "GitHub": "https://github.com/{}",
    "Reddit": "https://www.reddit.com/user/{}",
    "Instagram": "https://www.instagram.com/{}",
    "Facebook": "https://www.facebook.com/{}",
    "LinkedIn": "https://www.linkedin.com/in/{}",
    "YouTube": "https://www.youtube.com/@{}",
    "TikTok": "https://www.tiktok.com/@{}",
    "Telegram": "https://t.me/{}",
    "Twitch": "https://www.twitch.tv/{}",
    "Bluesky": "https://bsky.app/profile/{}",
    "Hacker News": "https://news.ycombinator.com/user?id={}",
    "Mastodon": "{}",
    "Threads": "https://www.threads.net/@{}",
}


class Blocked(Exception):
    """The platform has limited or blocked the query: we don't know whether the account exists."""


def _txt(html: str | None) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).strip()


def _date(ts) -> str | None:
    if ts in (None, ""):
        return None
    if isinstance(ts, (int, float)):
        if ts > 1e11:
            ts /= 1000
        return time.strftime("%Y-%m-%d", time.gmtime(ts))
    return str(ts)[:10]


async def p_github(ctx, u):
    h = {"Accept": "application/vnd.github+json"}
    if ctx.key("github"):
        h["Authorization"] = f"Bearer {ctx.key('github')}"
    st, d = await ctx.get_json(f"https://api.github.com/users/{u}", headers=h)
    if st != 200 or not isinstance(d, dict):
        return None
    login = d["login"]
    emails: list[str] = [d.get("email") or ""]
    names: list[str] = []
    own_names = {login.lower(), (d.get("name") or "").strip().lower()} - {""}
    # emails from public commits: events first, then commits from their repos.
    # A push can include other people's commits: only the user's own count.
    st, ev = await ctx.get_json(f"https://api.github.com/users/{login}/events/public?per_page=100", headers=h)
    if st == 200 and isinstance(ev, list):
        for e in ev:
            for c in (e.get("payload") or {}).get("commits") or []:
                a = c.get("author") or {}
                em, nm = (a.get("email") or "").lower(), (a.get("name") or "").strip()
                if nm.lower() in own_names or login.lower() in em.split("@")[0]:
                    emails.append(em)
                    names.append(nm)
    if not [e for e in emails if e and "noreply" not in e]:
        st, repos = await ctx.get_json(
            f"https://api.github.com/users/{login}/repos?sort=pushed&per_page=10&type=owner", headers=h
        )
        if st == 200 and isinstance(repos, list):
            own = [r for r in repos if not r.get("fork")][:3]
            for r in own:
                st, commits = await ctx.get_json(
                    f"https://api.github.com/repos/{login}/{r['name']}/commits?author={login}&per_page=5", headers=h
                )
                if st == 200 and isinstance(commits, list):
                    for c in commits:
                        a = (c.get("commit") or {}).get("author") or {}
                        emails.append(a.get("email") or "")
                        names.append(a.get("name") or "")
    emails = [e.lower() for e in emails if e and "noreply" not in e.lower() and "@" in e]
    return {
        "platform": "GitHub",
        "user": login,
        "url": d["html_url"],
        "attrs": {
            "Name": d.get("name"),
            "Bio": d.get("bio"),
            "Company": d.get("company"),
            "Website": d.get("blog"),
            "Public repos": d.get("public_repos"),
            "Followers": d.get("followers"),
            "Registered": _date(d.get("created_at")),
            "Names in commits": sorted({n for n in names if n}) or None,
            "_avatar": d.get("avatar_url"),
        },
        "name": d.get("name"),
        "location": d.get("location"),
        "emails": emails,
        "urls": [d.get("blog")],
        "linked": [("X/Twitter", d.get("twitter_username"))],
    }


async def p_gitlab(ctx, u):
    st, d = await ctx.get_json(f"https://gitlab.com/api/v4/users?username={u}")
    if st != 200 or not d:
        return None
    base = d[0]
    st, full = await ctx.get_json(f"https://gitlab.com/api/v4/users/{base['id']}")
    full = full if st == 200 and isinstance(full, dict) else base
    return {
        "platform": "GitLab",
        "user": base["username"],
        "url": base["web_url"],
        "attrs": {
            "Name": full.get("name"),
            "Bio": full.get("bio"),
            "Organization": full.get("organization"),
            "Job title": full.get("job_title"),
            "Registered": _date(full.get("created_at")),
            "_avatar": full.get("avatar_url"),
        },
        "name": full.get("name"),
        "location": full.get("location"),
        "emails": [full.get("public_email")],
        "urls": [full.get("website_url")],
        "linked": [("X/Twitter", full.get("twitter")), ("LinkedIn", full.get("linkedin"))],
    }


async def p_keybase(ctx, u):
    st, d = await ctx.get_json(
        f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}&fields=basics,profile,proofs_summary,pictures"
    )
    them = (d or {}).get("them") if isinstance(d, dict) else None
    if st != 200 or not them or not them[0]:
        return None
    t = them[0]
    prof = t.get("profile") or {}
    linked, urls = [], []
    for p in (t.get("proofs_summary") or {}).get("all") or []:
        kind, tag, surl = p.get("proof_type"), p.get("nametag"), p.get("service_url")
        mapping = {"twitter": "X/Twitter", "github": "GitHub", "reddit": "Reddit", "hackernews": "Hacker News",
                   "facebook": "Facebook", "mastodon": "Mastodon"}
        if kind in mapping:
            linked.append((mapping[kind], tag))
        elif kind in ("dns", "generic_web_site", "https", "http"):
            urls.append(surl or f"https://{tag}")
    pic = ((t.get("pictures") or {}).get("primary") or {}).get("url")
    return {
        "platform": "Keybase",
        "user": t["basics"]["username"],
        "url": f"https://keybase.io/{t['basics']['username']}",
        "attrs": {"Name": prof.get("full_name"), "Bio": prof.get("bio"), "_avatar": pic},
        "name": prof.get("full_name"),
        "location": prof.get("location"),
        "urls": urls,
        "linked": linked,
    }


async def p_hackernews(ctx, u):
    st, d = await ctx.get_json(f"https://hacker-news.firebaseio.com/v0/user/{u}.json")
    if st != 200 or not isinstance(d, dict):
        return None
    about = _txt(d.get("about"))
    return {
        "platform": "Hacker News",
        "user": d["id"],
        "url": f"https://news.ycombinator.com/user?id={d['id']}",
        "attrs": {"Bio": about, "Karma": d.get("karma"), "Registered": _date(d.get("created"))},
        "bio": about,
    }


async def p_bluesky(ctx, u):
    actor = u if "." in u else f"{u}.bsky.social"
    st, d = await ctx.get_json(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={actor}")
    if st != 200 or not isinstance(d, dict) or not d.get("handle"):
        return None
    return {
        "platform": "Bluesky",
        "user": d["handle"],
        "url": f"https://bsky.app/profile/{d['handle']}",
        "attrs": {
            "Name": d.get("displayName"),
            "Bio": d.get("description"),
            "Followers": d.get("followersCount"),
            "Posts": d.get("postsCount"),
            "Registered": _date(d.get("createdAt")),
            "DID": d.get("did"),
            "_avatar": d.get("avatar"),
        },
        "name": d.get("displayName"),
        "bio": d.get("description"),
    }


async def p_mastodon(ctx, u):
    st, d = await ctx.get_json(f"https://mastodon.social/api/v1/accounts/lookup?acct={u}")
    if st != 200 or not isinstance(d, dict) or not d.get("url"):
        return None
    fields = {f["name"]: _txt(f.get("value")) for f in d.get("fields") or []}
    note = _txt(d.get("note"))
    return {
        "platform": "Mastodon",
        "user": d.get("acct"),
        "url": d["url"],
        "attrs": {
            "Name": d.get("display_name"),
            "Bio": note,
            "Followers": d.get("followers_count"),
            "Registered": _date(d.get("created_at")),
            "Fields": fields or None,
            "_avatar": d.get("avatar"),
        },
        "name": d.get("display_name"),
        "bio": note + " " + " ".join(fields.values()),
    }


async def p_telegram(ctx, u):
    if not re.match(r"^[A-Za-z][A-Za-z0-9_]{4,31}$", u):
        return None
    r = await ctx.http.get(f"https://t.me/{u}")
    html = r.text
    if r.status_code != 200 or "tgme_page_title" not in html:
        return None
    title = re.search(r'<div class="tgme_page_title"[^>]*>\s*<span[^>]*>(.*?)</span>', html, re.DOTALL)
    desc = re.search(r'<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>', html, re.DOTALL)
    extra = re.search(r'<div class="tgme_page_extra">(.*?)</div>', html, re.DOTALL)
    photo = re.search(r'<img class="tgme_page_photo_image" src="([^"]+)"', html)
    bio = _txt(desc.group(1)) if desc else ""
    attrs = {
        "Name": _txt(title.group(1)) if title else None,
        "Bio": bio,
        "Info": _txt(extra.group(1)) if extra else None,
        "_avatar": photo.group(1) if photo else None,
    }
    # Public channels have a preview with the latest posts.
    posts_text = ""
    r2 = await ctx.http.get(f"https://t.me/s/{u}")
    if r2.status_code == 200 and "tgme_widget_message" in r2.text:
        page = r2.text
        counters = {t: v for v, t in re.findall(
            r'<span class="counter_value">([^<]+)</span>\s*<span class="counter_type">([^<]+)</span>', page)}
        posts = [_txt(p) for p in re.findall(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', page, re.DOTALL)]
        dates = re.findall(r'<time datetime="([^"]+)"', page)
        attrs.update({
            "Type": "Public channel",
            "Subscribers": counters.get("subscribers") or counters.get("members"),
            "Last post": dates[-1][:10] if dates else None,
            "Recent posts": [p[:280] for p in posts[-5:]][::-1] or None,
        })
        posts_text = " ".join(posts[-20:])
    return {
        "platform": "Telegram",
        "user": u,
        "url": f"https://t.me/{u}",
        "attrs": attrs,
        "name": attrs["Name"],
        "bio": bio,
        "emails": clean_emails(posts_text),
    }


async def p_twitter(ctx, u):
    if not re.match(r"^[A-Za-z0-9_]{1,15}$", u):
        return None
    st, d = await ctx.get_json(f"https://api.fxtwitter.com/{u}")
    user = (d or {}).get("user") if isinstance(d, dict) else None
    if st != 200 or not user:
        return None
    joined = None
    try:
        joined = time.strftime("%Y-%m-%d", time.strptime(user.get("joined") or "", "%a %b %d %H:%M:%S %z %Y"))
    except ValueError:
        pass
    site = user.get("website")
    site = site.get("url") if isinstance(site, dict) else site
    return {
        "platform": "X/Twitter",
        "user": user.get("screen_name") or u,
        "url": user.get("url") or f"https://x.com/{u}",
        "attrs": {
            "Name": user.get("name"),
            "Bio": user.get("description"),
            "Followers": user.get("followers"),
            "Following": user.get("following"),
            "Posts": user.get("tweets"),
            "Registered": joined,
            "Verified": "Yes" if (user.get("verification") or {}).get("verified") else None,
            "Protected": "Yes" if user.get("protected") else None,
            "_avatar": (user.get("avatar_url") or "").replace("_normal.", "_400x400.") or None,
        },
        "name": user.get("name"),
        "location": (user.get("location") or "").strip() or None,
        "urls": [site],
        "bio": user.get("description"),
    }


def _sleep_window(hours: Counter) -> str | None:
    """Estimates the time zone by finding the 6 consecutive hours with the least activity (assumes they sleep between 1 and 7 a.m.)."""
    total = sum(hours.values())
    if total < 30:
        return None
    start = min(range(24), key=lambda s: sum(hours[(s + i) % 24] for i in range(6)))
    offset = (1 - start + 12) % 24 - 12
    return f"UTC{offset:+d} approx. (inactive between {start:02d}:00 and {(start + 6) % 24:02d}:00 UTC, {total} comments)"


async def p_reddit(ctx, u):
    if not re.match(r"^[A-Za-z0-9_\-]{3,20}$", u):
        return None
    base = "https://arctic-shift.photon-reddit.com/api"
    st, d = await ctx.get_json(f"{base}/users/search", params={"author": u, "limit": 1})
    rows = (d or {}).get("data") if isinstance(d, dict) else None
    if st != 200 or not rows or (rows[0].get("author") or "").lower() != u.lower():
        return None
    name = rows[0]["author"]
    meta = rows[0].get("_meta") or {}
    first = [x for x in (meta.get("earliest_comment_at"), meta.get("earliest_post_at")) if x]
    last = [x for x in (meta.get("last_comment_at"), meta.get("last_post_at")) if x]
    attrs = {
        "Karma": meta.get("total_karma"),
        "Comments": meta.get("num_comments"),
        "Posts": meta.get("num_posts"),
        "First activity": _date(min(first)) if first else None,
        "Last activity": _date(max(last)) if last else None,
    }
    emails: list[str] = []
    st, c = await ctx.get_json(f"{base}/comments/search",
                               params={"author": name, "limit": 100, "fields": "subreddit,created_utc,body"})
    comments = (c or {}).get("data") if isinstance(c, dict) else None
    if st == 200 and comments:
        subs = Counter(x.get("subreddit") for x in comments if x.get("subreddit"))
        hours = Counter(time.gmtime(x["created_utc"]).tm_hour for x in comments if x.get("created_utc"))
        attrs["Frequent subreddits"] = [f"r/{s} ({n})" for s, n in subs.most_common(10)]
        attrs["Most active hours (UTC)"] = [f"{h:02d}h" for h, _ in hours.most_common(3)]
        attrs["Estimated time zone"] = _sleep_window(hours)
        emails = clean_emails(" ".join(x.get("body") or "" for x in comments))
    return {
        "platform": "Reddit",
        "user": name,
        "url": f"https://www.reddit.com/user/{name}",
        "attrs": attrs,
        "emails": emails,
    }


async def p_youtube(ctx, u):
    if not re.match(r"^[A-Za-z0-9_.\-]{3,30}$", u):
        return None
    r = await ctx.http.get(f"https://www.youtube.com/@{u}", headers={"Cookie": "CONSENT=YES+1; SOCS=CAI"})
    marker = '"channelMetadataRenderer":'
    i = r.text.find(marker)
    if r.status_code != 200 or i < 0:
        return None
    try:
        meta, _ = json.JSONDecoder().raw_decode(r.text, i + len(marker))
    except ValueError:
        return None
    subs = re.search(r'"content":"([^"]{1,30}(?:suscriptores|subscribers))"', r.text)
    thumbs = (meta.get("avatar") or {}).get("thumbnails") or []
    return {
        "platform": "YouTube",
        "user": u,
        "url": meta.get("vanityChannelUrl") or f"https://www.youtube.com/@{u}",
        "attrs": {
            "Name": meta.get("title"),
            "Bio": meta.get("description"),
            "Channel ID": meta.get("externalId"),
            "Subscribers": subs.group(1) if subs else None,
            "_avatar": thumbs[-1]["url"] if thumbs else None,
        },
        "bio": meta.get("description"),
    }


async def p_twitch(ctx, u):
    if not re.match(r"^[A-Za-z0-9_]{3,25}$", u):
        return None
    q = ("query($l:String!){user(login:$l){login displayName description createdAt profileImageURL(width:300) "
         "followers{totalCount} lastBroadcast{startedAt title}}}")
    r = await ctx.http.post("https://gql.twitch.tv/gql", headers={"Client-Id": "kimne78kx3ncx6brgo4mv6wki5h1ko"},
                            json={"query": q, "variables": {"l": u.lower()}})
    user = ((r.json() if r.status_code == 200 else {}).get("data") or {}).get("user")
    if not user:
        return None
    lb = user.get("lastBroadcast") or {}
    return {
        "platform": "Twitch",
        "user": user["login"],
        "url": f"https://www.twitch.tv/{user['login']}",
        "attrs": {
            "Display name": user.get("displayName"),
            "Bio": user.get("description"),
            "Followers": (user.get("followers") or {}).get("totalCount"),
            "Registered": _date(user.get("createdAt")),
            "Last stream": _date(lb.get("startedAt")),
            "Last stream title": lb.get("title"),
            "_avatar": user.get("profileImageURL"),
        },
        "bio": user.get("description"),
    }


IG_META = re.compile(r'<meta property="og:(title|description|image)" content="([^"]*)"')
IG_COUNTS = re.compile(r"^([\d.,]+[KMB]?) Followers, ([\d.,]+[KMB]?) Following, ([\d.,]+[KMB]?) Posts")


async def _instagram_preview(ctx, u):
    """The API rate-limits by IP very fast; the link preview (the one Facebook or WhatsApp reads) keeps responding."""
    r = await ctx.http.get(f"https://www.instagram.com/{u}/", headers={"User-Agent": "facebookexternalhit/1.1"})
    page = re.search(r'"pageID":"(\w+)"', r.text) if r.status_code == 200 else None
    if page and page.group(1) == "httpErrorPage":
        return None
    meta = {k: html.unescape(v) for k, v in IG_META.findall(r.text)}
    if not page or page.group(1) != "profilePage" or "title" not in meta:
        raise Blocked("Instagram")
    m = re.match(r"^(.*?)\s*\(@([A-Za-z0-9_.]+)\)", meta["title"])
    name, user = (m.group(1).strip(), m.group(2)) if m else (None, u)
    counts = IG_COUNTS.match(meta.get("description", ""))
    pid = re.search(r'"profile_id":"(\d+)"', r.text)
    return {
        "platform": "Instagram",
        "user": user,
        "url": f"https://www.instagram.com/{user}",
        "attrs": {
            "Name": name if name and name != user else None,
            "Followers": counts and counts.group(1),
            "Following": counts and counts.group(2),
            "Posts": counts and counts.group(3),
            "Instagram ID": pid and pid.group(1),
            "Note": "Data from the public preview (Instagram rate-limited its API): no bio or links",
            "_avatar": meta.get("image"),
        },
        "name": name,
    }


_PACE: dict[str, list] = {}


async def _paced(platform: str, gap: float) -> None:
    """Spaces out queries to networks that rate-limit by IP once they get several in a row."""
    slot = _PACE.setdefault(platform, [asyncio.Lock(), 0.0])
    async with slot[0]:
        wait = slot[1] + gap - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        slot[1] = time.monotonic()


async def p_instagram(ctx, u):
    if not re.match(r"^[A-Za-z0-9_.]{1,30}$", u):
        return None
    await _paced("Instagram", 1.5)
    r = await ctx.http.get(f"https://i.instagram.com/api/v1/users/web_profile_info/?username={u}",
                           headers={"x-ig-app-id": "936619743392459"})
    if r.status_code == 404:
        return None
    if r.status_code != 200:
        return await _instagram_preview(ctx, u)
    user = ((r.json() or {}).get("data") or {}).get("user")
    if not user:
        return None
    links = [l.get("url") for l in user.get("bio_links") or [] if l.get("url")] + [user.get("external_url")]
    return {
        "platform": "Instagram",
        "user": user.get("username") or u,
        "url": f"https://www.instagram.com/{user.get('username') or u}",
        "attrs": {
            "Name": user.get("full_name"),
            "Bio": user.get("biography"),
            "Followers": (user.get("edge_followed_by") or {}).get("count"),
            "Following": (user.get("edge_follow") or {}).get("count"),
            "Posts": (user.get("edge_owner_to_timeline_media") or {}).get("count"),
            "Private": "Yes" if user.get("is_private") else None,
            "Verified": "Yes" if user.get("is_verified") else None,
            "Category": user.get("category_name"),
            "Business phone": user.get("business_phone_number"),
            "_avatar": user.get("profile_pic_url_hd") or user.get("profile_pic_url"),
        },
        "name": user.get("full_name"),
        "emails": [user.get("business_email")],
        "urls": links,
        "bio": user.get("biography"),
    }


MOBILE_UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 "
             "(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")


async def _tiktok_oembed(ctx, u):
    """Fallback: the embed service only says whether the profile exists and its display name."""
    r = await ctx.http.get("https://www.tiktok.com/oembed", params={"url": f"https://www.tiktok.com/@{u}"})
    if r.status_code == 400:
        return None
    try:
        d = r.json() if r.status_code == 200 else None
    except ValueError:
        d = None
    if not isinstance(d, dict) or not d.get("author_url"):
        raise Blocked("TikTok")
    user = d["author_url"].rstrip("/").rsplit("@", 1)[-1] or u
    return {
        "platform": "TikTok",
        "user": user,
        "url": f"https://www.tiktok.com/@{user}",
        "attrs": {"Name": d.get("author_name"), "Note": "Minimal data (TikTok didn't show the full profile)"},
        "name": d.get("author_name"),
    }


async def p_tiktok(ctx, u):
    if not re.match(r"^[A-Za-z0-9_.]{2,24}$", u):
        return None
    await _paced("TikTok", 1.0)
    # a desktop browser hits the anti-bot wall; the mobile version brings the profile data
    r = await ctx.http.get(f"https://www.tiktok.com/@{u}", headers={"User-Agent": MOBILE_UA})
    m = re.search(r'<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>', r.text, re.DOTALL)
    detail = None
    if m:
        try:
            detail = json.loads(m.group(1))["__DEFAULT_SCOPE__"]["webapp.user-detail"]
        except (ValueError, KeyError):
            detail = None
    if detail is None:
        return await _tiktok_oembed(ctx, u)
    if detail.get("statusCode") != 0:
        return None
    user = (detail.get("userInfo") or {}).get("user") or {}
    stats = (detail.get("userInfo") or {}).get("stats") or {}
    return {
        "platform": "TikTok",
        "user": user.get("uniqueId") or u,
        "url": f"https://www.tiktok.com/@{user.get('uniqueId') or u}",
        "attrs": {
            "Name": user.get("nickname"),
            "Bio": user.get("signature"),
            "Followers": stats.get("followerCount"),
            "Following": stats.get("followingCount"),
            "Likes": stats.get("heartCount"),
            "Videos": stats.get("videoCount"),
            "Registered": _date(user.get("createTime")),
            "Region": user.get("region"),
            "Verified": "Yes" if user.get("verified") else None,
            "Private": "Yes" if user.get("privateAccount") else None,
            "_avatar": user.get("avatarLarger"),
        },
        "name": user.get("nickname"),
        "bio": user.get("signature"),
    }


async def p_chesscom(ctx, u):
    st, d = await ctx.get_json(f"https://api.chess.com/pub/player/{u.lower()}")
    if st != 200 or not isinstance(d, dict) or not d.get("username"):
        return None
    return {
        "platform": "Chess.com",
        "user": d["username"],
        "url": d.get("url") or f"https://www.chess.com/member/{d['username']}",
        "attrs": {
            "Name": d.get("name"),
            "Country": (d.get("country") or "").rsplit("/", 1)[-1] or None,
            "Followers": d.get("followers"),
            "Registered": _date(d.get("joined")),
            "Last seen": _date(d.get("last_online")),
            "_avatar": d.get("avatar"),
        },
        "name": d.get("name"),
        "location": d.get("location"),
    }


async def p_lichess(ctx, u):
    st, d = await ctx.get_json(f"https://lichess.org/api/user/{u}")
    if st != 200 or not isinstance(d, dict) or not d.get("username") or d.get("disabled"):
        return None
    prof = d.get("profile") or {}
    name = prof.get("realName") or " ".join(x for x in (prof.get("firstName"), prof.get("lastName")) if x) or None
    return {
        "platform": "Lichess",
        "user": d["username"],
        "url": d.get("url") or f"https://lichess.org/@/{d['username']}",
        "attrs": {"Name": name, "Bio": prof.get("bio"), "Country": prof.get("flag") or prof.get("country"),
                  "Registered": _date(d.get("createdAt")), "Last seen": _date(d.get("seenAt"))},
        "name": name,
        "location": prof.get("location"),
        "bio": (prof.get("bio") or "") + " " + (prof.get("links") or ""),
    }


async def p_duolingo(ctx, u):
    st, d = await ctx.get_json(f"https://www.duolingo.com/2017-06-30/users?username={u}")
    users = (d or {}).get("users") if isinstance(d, dict) else None
    match = [x for x in users or [] if (x.get("username") or "").lower() == u.lower()]
    if st != 200 or not match:
        return None
    x = match[0]
    pic = x.get("picture")
    return {
        "platform": "Duolingo",
        "user": x["username"],
        "url": f"https://www.duolingo.com/profile/{x['username']}",
        "attrs": {
            "Name": x.get("name"),
            "Bio": x.get("bio"),
            "Streak": x.get("streak"),
            "Total XP": x.get("totalXp"),
            "Languages": [c.get("title") for c in x.get("courses") or [] if c.get("title")] or None,
            "Registered": _date(x.get("creationDate")),
            "_avatar": f"https:{pic}/xlarge" if pic and pic.startswith("//") else None,
        },
        "name": x.get("name"),
    }


async def p_roblox(ctx, u):
    r = await ctx.http.post(
        "https://users.roblox.com/v1/usernames/users", json={"usernames": [u], "excludeBannedUsers": False}
    )
    data = (r.json() or {}).get("data") if r.status_code == 200 else None
    if not data:
        return None
    uid = data[0]["id"]
    st, full = await ctx.get_json(f"https://users.roblox.com/v1/users/{uid}")
    full = full if st == 200 and isinstance(full, dict) else {}
    return {
        "platform": "Roblox",
        "user": data[0]["name"],
        "url": f"https://www.roblox.com/users/{uid}/profile",
        "attrs": {"Display name": data[0].get("displayName"), "Bio": full.get("description"),
                  "Registered": _date(full.get("created")), "Banned": full.get("isBanned") or None, "ID": uid},
        "bio": full.get("description"),
    }


async def p_minecraft(ctx, u):
    st, d = await ctx.get_json(f"https://api.mojang.com/users/profiles/minecraft/{u}")
    if st != 200 or not isinstance(d, dict) or not d.get("id"):
        return None
    return {
        "platform": "Minecraft",
        "user": d["name"],
        "url": f"https://namemc.com/profile/{d['name']}",
        "attrs": {"UUID": d["id"], "_avatar": f"https://mc-heads.net/avatar/{d['id']}"},
    }


async def p_steam(ctx, u):
    r = await ctx.http.get(f"https://steamcommunity.com/id/{u}/?xml=1")
    if r.status_code != 200 or "<steamID64>" not in r.text:
        return None
    try:
        root = ET.fromstring(r.text)
    except ET.ParseError:
        return None
    g = lambda tag: (root.findtext(tag) or "").strip() or None
    return {
        "platform": "Steam",
        "user": u,
        "url": f"https://steamcommunity.com/id/{u}",
        "attrs": {
            "Display name": g("steamID"),
            "Real name": g("realname"),
            "SteamID64": g("steamID64"),
            "Member since": g("memberSince"),
            "Summary": _txt(g("summary")),
            "_avatar": g("avatarFull"),
        },
        "name": g("realname"),
        "location": g("location"),
        "bio": _txt(g("summary")),
    }


async def p_devto(ctx, u):
    st, d = await ctx.get_json(f"https://dev.to/api/users/by_username?url={u}")
    if st != 200 or not isinstance(d, dict) or not d.get("username"):
        return None
    return {
        "platform": "Dev.to",
        "user": d["username"],
        "url": f"https://dev.to/{d['username']}",
        "attrs": {"Name": d.get("name"), "Bio": d.get("summary"), "Registered": d.get("joined_at"),
                  "_avatar": d.get("profile_image")},
        "name": d.get("name"),
        "location": d.get("location"),
        "urls": [d.get("website_url")],
        "linked": [("X/Twitter", d.get("twitter_username")), ("GitHub", d.get("github_username"))],
    }


async def p_dockerhub(ctx, u):
    st, d = await ctx.get_json(f"https://hub.docker.com/v2/users/{u}/")
    if st != 200 or not isinstance(d, dict) or not d.get("username"):
        return None
    return {
        "platform": "Docker Hub",
        "user": d["username"],
        "url": f"https://hub.docker.com/u/{d['username']}",
        "attrs": {"Name": d.get("full_name"), "Company": d.get("company"), "Registered": _date(d.get("date_joined")),
                  "_avatar": d.get("gravatar_url")},
        "name": d.get("full_name"),
        "location": d.get("location"),
        "urls": [d.get("profile_url")],
    }


async def p_lobsters(ctx, u):
    st, d = await ctx.get_json(f"https://lobste.rs/~{u}.json")
    if st != 200 or not isinstance(d, dict) or not d.get("username"):
        return None
    avatar = d.get("avatar_url")
    return {
        "platform": "Lobsters",
        "user": d["username"],
        "url": f"https://lobste.rs/~{d['username']}",
        "attrs": {"Bio": _txt(d.get("about")), "Karma": d.get("karma"), "Registered": _date(d.get("created_at")),
                  "Invited by": d.get("invited_by_user"),
                  "_avatar": f"https://lobste.rs{avatar}" if avatar and avatar.startswith("/") else avatar},
        "bio": _txt(d.get("about")),
        "linked": [("GitHub", d.get("github_username")), ("X/Twitter", d.get("twitter_username"))],
    }


async def p_stackoverflow(ctx, u):
    st, d = await ctx.get_json(
        "https://api.stackexchange.com/2.3/users",
        params={"inname": u, "site": "stackoverflow", "pagesize": 30, "order": "desc", "sort": "reputation"},
    )
    if st != 200 or not isinstance(d, dict):
        return None
    exact = [x for x in d.get("items") or [] if (x.get("display_name") or "").lower() == u.lower()]
    if not exact:
        return None
    x = exact[0]
    return {
        "platform": "Stack Overflow",
        "user": x.get("display_name"),
        "url": x.get("link") or f"https://stackoverflow.com/users/{x['user_id']}",
        "attrs": {"Reputation": x.get("reputation"), "Registered": _date(x.get("creation_date")),
                  "Last seen": _date(x.get("last_access_date")), "ID": x.get("user_id"),
                  "Others with the same name": len(exact) - 1 or None, "_avatar": x.get("profile_image")},
        "location": x.get("location"),
        "urls": [x.get("website_url")],
    }


PROFILE_CHECKS = {
    "GitHub": p_github, "GitLab": p_gitlab, "Keybase": p_keybase,
    "Hacker News": p_hackernews, "Bluesky": p_bluesky, "Mastodon": p_mastodon, "Telegram": p_telegram,
    "Chess.com": p_chesscom, "Lichess": p_lichess, "Duolingo": p_duolingo, "Roblox": p_roblox,
    "Minecraft": p_minecraft, "Steam": p_steam, "Dev.to": p_devto, "Docker Hub": p_dockerhub,
    "X/Twitter": p_twitter, "Reddit": p_reddit, "YouTube": p_youtube, "Twitch": p_twitch,
    "Instagram": p_instagram, "TikTok": p_tiktok, "Lobsters": p_lobsters, "Stack Overflow": p_stackoverflow,
}
# equivalent names in the Sherlock database, so the sweep doesn't repeat them
COVERED_BY_PROFILES = {n.lower() for n in PROFILE_CHECKS} | {
    "hackernews", "chess", "docker hub", "devto", "dev community", "mastodon.social", "mastodon (mastodon.social)",
    "steam community (user)", "steamid", "minecraft", "roblox", "lichess", "bluesky", "twitter", "x",
    "lobsters", "stackoverflow", "stack overflow",
}


def _norm_url(u: str | None) -> str | None:
    if not u or not isinstance(u, str):
        return None
    u = u.strip()
    if not u:
        return None
    if not u.startswith("http"):
        u = "https://" + u
    return u


def add_profile(ctx, res: dict, parent: str | None = None) -> str | None:
    attrs = {k: v for k, v in res.get("attrs", {}).items()}
    attrs.update({"Platform": res["platform"], "Username": res.get("user"), "_links": [["Open profile", res["url"]]]})
    acc = ctx.add("account", res["url"], attrs, rel="account", parent=parent, pivot=False)
    if not acc:
        return None
    if res.get("name") and len(res["name"]) > 2 and " " in res["name"].strip():
        ctx.add("person", res["name"], rel="name", parent=acc, pivot=False)
    if res.get("location"):
        ctx.add("location", res["location"], rel="declared location", parent=acc)
    text = " ".join(str(x) for x in (res.get("bio"), attrs.get("Bio")) if x)
    for e in list(res.get("emails") or []) + clean_emails(text):
        if e and "@" in e:
            ctx.add("email", e, rel="email", parent=acc)
    urls = [_norm_url(u) for u in (res.get("urls") or [])] + URL_RE.findall(text)
    linked = [(p, x) for p, x in res.get("linked") or [] if x]
    for u in dict.fromkeys(u for u in urls if u):
        s = social_from_url(u)
        if s:
            linked.append(s)
        else:
            ctx.add("url", u, {"_links": [["Open", u]]}, rel="web", parent=acc, pivot=False)
    current = (ctx.value or "").lower()
    for platform, user in linked:
        user = user.strip().lstrip("@")
        tpl = PROFILE_URLS.get(platform)
        if not tpl or platform == "Mastodon":
            continue
        url = tpl.format(user)
        other = ctx.add("account", url, {"Platform": platform, "Username": user, "_links": [["Open profile", url]],
                                         "Verification": f"Linked from {res['platform']}"},
                        rel="links to", parent=acc, pivot=False)
        if user.lower() != current and other:
            ctx.add("username", user, rel="user", parent=other)
    return acc


@register
class UsernameProfiles(Module):
    name = "username_profiles"
    title = "Profiles with data"
    description = "Looks up the username on platforms with a public API and extracts name, bio, location, commit emails and linked accounts."
    inputs = ("username",)
    optional_keys = ("github",)
    sources = tuple(PROFILE_CHECKS)
    timeout = 60

    async def run(self, ctx):
        u = ctx.value
        results = await asyncio.gather(*(f(ctx, u) for f in PROFILE_CHECKS.values()), return_exceptions=True)
        found, blocked = [], []
        for res in results:
            if isinstance(res, dict):
                add_profile(ctx, res)
                found.append(res["platform"])
            elif isinstance(res, Blocked):
                blocked.append(str(res))
        ctx.enrich({"_bloq_perfiles": blocked}, replace=True)
        msg = f"Found on {len(found)} of {len(PROFILE_CHECKS)}: {', '.join(found)}" if found else "No profiles"
        if blocked:
            msg += f" · couldn't check (rate-limited): {', '.join(blocked)}"
        ctx.message = msg


# ---------------------------------------------------------------------------
# Mass sweep (Sherlock-compatible data format)
# ---------------------------------------------------------------------------

SHERLOCK_URL = "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json"
WAF_MARKERS = (
    ".loading-spinner{visibility:hidden}body.no-js .challenge-running{display:none}",
    '<span id="challenge-error-text">',
    "AwsWafIntegration.forceRefreshToken",
    "perimeterxIdentifiers",
    "_cf_chl_opt",
    "cf-browser-verification",
)
_sites_cache: dict[tuple[bool, bool], tuple[float, dict]] = {}

WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
MAIGRET_URL = "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json"


def _site_domain(url: str) -> str:
    try:
        from urllib.parse import urlparse
        h = (urlparse(url).hostname or "").lower()
        return h.removeprefix("www.")
    except Exception:
        return ""


def _load_broken_sites() -> set[str]:
    p = DATA_DIR / "broken_sites.json"
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x) for x in data}
        if isinstance(data, dict):
            return {str(k) for k in data.get("broken", [])}
    except Exception:
        pass
    return set()


def _convert_wmn_site(entry: dict) -> tuple[str, dict] | None:
    name = (entry.get("name") or "").strip()
    uri = (entry.get("uri_check") or "").strip()
    if not name or not uri or "{account}" not in uri:
        return None
    url = uri.replace("{account}", "{}")
    e_str = entry.get("e_string")
    m_str = entry.get("m_string")
    e_code = entry.get("e_code")
    m_code = entry.get("m_code")
    site: dict = {"url": url, "urlMain": uri.split("{account}")[0]}
    if entry.get("cat") == "nsfw":
        site["isNSFW"] = True
    if m_str:
        site["errorType"] = "message"
        site["errorMsg"] = m_str
    elif m_code and m_code != e_code:
        site["errorType"] = "status_code"
        site["errorCode"] = m_code
    elif e_str:
        site["errorType"] = "message"
        site["errorMsg"] = e_str
    else:
        site["errorType"] = "status_code"
    return name, site


def _convert_maigret_site(name: str, entry: dict) -> dict | None:
    url = (entry.get("url") or "").strip()
    if not url or "{username}" not in url and "{}" not in url:
        return None
    url = url.replace("{username}", "{}")
    probe = (entry.get("urlProbe") or "").replace("{username}", "{}")
    site: dict = {"url": url}
    if probe:
        site["urlProbe"] = probe
    if entry.get("regexCheck"):
        site["regexCheck"] = entry["regexCheck"]
    if "nsfw" in [str(t).lower() for t in (entry.get("tags") or [])]:
        site["isNSFW"] = True
    ct = entry.get("checkType")
    if ct == "message" and entry.get("absenceStrs"):
        site["errorType"] = "message"
        site["errorMsg"] = entry["absenceStrs"]
    else:
        site["errorType"] = "status_code"
    return site


async def load_sites(http: httpx.AsyncClient, include_maigret: bool | None = None) -> dict:
    use_wmn = bool(settings.get("use_wmn", True))
    use_maigret = bool(settings.get("use_maigret", False)) if include_maigret is None else bool(include_maigret)
    cache_key = (use_wmn, use_maigret)
    cached = _sites_cache.get(cache_key)
    if cached and time.time() - cached[0] < 3600:
        return cached[1]

    sites: dict = {}
    seen_domains: set[str] = set()

    def _add_site(name: str, spec: dict, dedup_domain: bool = False) -> None:
        dom = _site_domain(spec.get("url", ""))
        if dedup_domain and dom and dom in seen_domains:
            return
        sites[name] = spec
        if dom:
            seen_domains.add(dom)

    if settings.get("sherlock_db", True):
        cache = DATA_DIR / "sherlock.json"
        stale = not cache.exists() or time.time() - cache.stat().st_mtime > 7 * 86400
        if stale:
            try:
                r = await http.get(SHERLOCK_URL, timeout=30)
                if r.status_code == 200 and isinstance(r.json(), dict):
                    cache.write_text(r.text, encoding="utf-8")
            except (httpx.HTTPError, ValueError):
                pass
        if cache.exists():
            try:
                data = json.loads(cache.read_text(encoding="utf-8"))
                for k, v in data.items():
                    if not k.startswith("$") and isinstance(v, dict) and "url" in v:
                        _add_site(k, v)
            except ValueError:
                pass

    if use_wmn:
        wmn_cache = DATA_DIR / "wmn.json"
        stale = not wmn_cache.exists() or time.time() - wmn_cache.stat().st_mtime > 7 * 86400
        if stale:
            try:
                r = await http.get(WMN_URL, timeout=30)
                if r.status_code == 200 and isinstance(r.json(), dict):
                    wmn_cache.write_text(r.text, encoding="utf-8")
            except (httpx.HTTPError, ValueError):
                pass
        if wmn_cache.exists():
            try:
                wmn_data = json.loads(wmn_cache.read_text(encoding="utf-8"))
                for entry in wmn_data.get("sites", []):
                    conv = _convert_wmn_site(entry)
                    if conv:
                        _add_site(conv[0], conv[1], dedup_domain=True)
            except ValueError:
                pass

    if use_maigret:
        m_cache = DATA_DIR / "maigret.json"
        stale = not m_cache.exists() or time.time() - m_cache.stat().st_mtime > 7 * 86400
        if stale:
            try:
                r = await http.get(MAIGRET_URL, timeout=45)
                if r.status_code == 200 and isinstance(r.json(), dict):
                    m_cache.write_text(r.text, encoding="utf-8")
            except (httpx.HTTPError, ValueError):
                pass
        if m_cache.exists():
            try:
                m_data = json.loads(m_cache.read_text(encoding="utf-8"))
                raw_sites = m_data.get("sites", m_data) if isinstance(m_data, dict) else {}
                for k, v in raw_sites.items():
                    if isinstance(v, dict):
                        conv = _convert_maigret_site(k, v)
                        if conv:
                            _add_site(k, conv, dedup_domain=True)
            except ValueError:
                pass

    for k, v in json.loads((RESOURCES_DIR / "sites.json").read_text(encoding="utf-8")).items():
        _add_site(k, v)

    broken = _load_broken_sites() | _load_ignored_sites()
    if broken:
        for b in broken:
            sites.pop(b, None)

    _sites_cache[cache_key] = (time.time(), sites)
    return sites


def _ignored_sites_path():
    return DATA_DIR / "ignored_sites.json"


def _load_ignored_sites() -> set[str]:
    p = _ignored_sites_path()
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()
    except (OSError, ValueError):
        return set()


def ignore_site(name: str) -> list[str]:
    cur = _load_ignored_sites()
    if name and name != "*":
        cur.add(name)
        _ignored_sites_path().write_text(json.dumps(sorted(cur), indent=2, ensure_ascii=False), encoding="utf-8")
        _sites_cache.clear()
    return sorted(cur)


def _as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _eval_site_response(site: dict, types: list, status_code: int, text: str) -> str:
    if status_code == 429 or any(m in text for m in WAF_MARKERS):
        return "blocked"
    for t in types:
        if t == "message":
            if any(m and m in text for m in _as_list(site.get("errorMsg"))):
                return "missing"
        elif t == "status_code":
            codes = _as_list(site.get("errorCode"))
            if status_code in codes or not 200 <= status_code < 300:
                return "missing"
        elif t == "response_url":
            if not 200 <= status_code < 300:
                return "missing"
    return "found"


async def check_site(http: httpx.AsyncClient, site: dict, username: str, timeout: float, stealth_session=None) -> str:
    rx = site.get("regexCheck")
    if rx:
        try:
            if not re.search(rx, username):
                return "invalid"
        except re.error:
            pass
    probe = (site.get("urlProbe") or site["url"]).replace("{}", username)
    payload = site.get("request_payload")
    if payload is not None:
        payload = json.loads(json.dumps(payload).replace("{}", username))
    types = _as_list(site.get("errorType"))
    method = (site.get("request_method") or "GET").upper()
    follow = "response_url" not in types
    headers = site.get("headers") or None
    res = "error"
    try:
        r = await http.request(
            method, probe, json=payload, headers=headers, timeout=timeout, follow_redirects=follow,
        )
        text = r.text if len(r.content) < 3_000_000 else r.text[:3_000_000]
        res = _eval_site_response(site, types, r.status_code, text)
    except (httpx.HTTPError, ValueError):
        res = "error"

    # If httpx got blocked by TLS/WAF fingerprint, retry with a Chrome TLS fingerprint (curl_cffi)
    if res == "blocked" and stealth_session is not None and method in ("GET", "POST", "HEAD"):
        try:
            r2 = await stealth_session.request(
                method, probe, json=payload, headers=headers, timeout=timeout, allow_redirects=follow,
            )
            txt2 = r2.text if len(r2.content) < 3_000_000 else r2.text[:3_000_000]
            res = _eval_site_response(site, types, r2.status_code, txt2)
        except Exception:
            pass
    return res


def _random_username(site: dict) -> str | None:
    rx = site.get("regexCheck")
    for _ in range(5):
        cand = "zq" + "".join(random.choices(string.ascii_lowercase, k=10))
        try:
            if not rx or re.search(rx, cand):
                return cand
        except re.error:
            return cand
    return None


def sweep_targets(sites: dict) -> dict:
    nsfw = settings.get("include_nsfw", False)
    return {
        name: s for name, s in sites.items()
        if (nsfw or not s.get("isNSFW")) and name.lower() not in COVERED_BY_PROFILES
    }


async def sweep_sites(ctx, sites: dict, u: str, concurrency: int, timeout: float, pause: float = 0) -> dict:
    """Checks the username on each site; what's genuinely blocked stays in stats["pending"] (site → URL)."""
    sem = asyncio.Semaphore(concurrency)
    stats = {"found": 0, "blocked": 0, "error": 0, "false_positive": 0, "pending": {}}

    stealth = None
    if settings.get("use_curl_cffi", True):
        try:
            from curl_cffi.requests import AsyncSession
            stealth = AsyncSession(impersonate="chrome", max_clients=24)
        except Exception:
            stealth = None

    async def one(name, site):
        async with sem:
            if pause:
                await asyncio.sleep(pause)
            res = await check_site(ctx.http, site, u, timeout, stealth_session=stealth)
            url = site["url"].replace("{}", u)
            if res == "found":
                fake = _random_username(site)
                if fake and await check_site(ctx.http, site, fake, timeout, stealth_session=stealth) == "found":
                    stats["false_positive"] += 1
                    return
                stats["found"] += 1
                ctx.add(
                    "account", url,
                    {"Platform": name, "Username": u, "_links": [["Open profile", url]],
                     "Verification": "Exists (checked against a made-up username)"},
                    rel="account", pivot=False,
                )
            elif res == "blocked":
                stats["blocked"] += 1
                stats["pending"][name] = url
            elif res == "error":
                stats["error"] += 1

    try:
        await asyncio.gather(*(one(n, s) for n, s in sites.items()))
    finally:
        if stealth is not None:
            try:
                await stealth.close()
            except Exception:
                pass
    return stats


@register
class UsernameSweep(Module):
    name = "username_sweep"
    title = "Username sweep (400+ sites)"
    description = "Checks whether the username exists on hundreds of sites and rules out false positives by repeating the test with a made-up username."
    inputs = ("username",)
    sources = ("Sherlock site database", "Own list")
    timeout = 300

    async def run(self, ctx):
        u = ctx.value
        if not re.match(r"^[\w.\-]{2,40}$", u, re.UNICODE):
            raise Skip("The username contains characters websites don't accept")
        include_maigret = True if getattr(ctx.job, "preset", None) == "deep" else None
        selected = sweep_targets(await load_sites(ctx.http, include_maigret=include_maigret))
        stats = await sweep_sites(ctx, selected, u, 48, float(settings.get("username_timeout", 15)))
        ctx.enrich({"_bloq_sitios": stats["pending"]}, replace=True)
        ctx.message = (
            f"{stats['found']} profiles on {len(selected)} sites · {stats['false_positive']} false positives ruled out"
            f" · {stats['blocked']} blocked · {stats['error']} without answer"
        )


@register
class RetryBlocked(Module):
    name = "retry_blocked"
    title = "Retry what was blocked"
    description = ("Tries again, more slowly and in several rounds, the networks and sites that rate-limited or blocked the "
                   "search. Whatever stays blocked (anti-bot protection) is left in a list for you to open yourself.")
    inputs = ("username",)
    sources = ("Profiles with data", "Username sweep (400+ sites)")
    timeout = 300
    deep = True

    async def run(self, ctx):
        u = ctx.value
        a = ctx.entity.get("attrs") or {}
        before = set(ctx.job.created)
        # with no record of what was blocked (cases analyzed with earlier versions), everything is redone

        async def profiles():
            pending = [p for p in a.get("_bloq_perfiles", PROFILE_CHECKS) if p in PROFILE_CHECKS]
            for wait in (0, 8, 20):
                if not pending:
                    break
                await asyncio.sleep(wait)
                res = await asyncio.gather(*(PROFILE_CHECKS[p](ctx, u) for p in pending), return_exceptions=True)
                still = []
                for p, r in zip(pending, res):
                    if isinstance(r, dict):
                        add_profile(ctx, r)
                    elif isinstance(r, Blocked):
                        still.append(p)
                pending = still
            return pending

        async def sites():
            if not re.match(r"^[\w.\-]{2,40}$", u, re.UNICODE):
                return {}
            every = sweep_targets(await load_sites(ctx.http))
            if "_bloq_sitios" in a:
                pending = {n: s for n, s in every.items() if n in a["_bloq_sitios"]}
            else:
                pending = {n: every[n] for n in (await sweep_sites(ctx, every, u, 48, 15))["pending"]}
                await asyncio.sleep(5)
            return (await sweep_sites(ctx, pending, u, 6, 25, pause=0.3))["pending"] if pending else {}

        left_profiles, left_sites = await asyncio.gather(profiles(), sites())
        ctx.enrich({"_bloq_perfiles": left_profiles, "_bloq_sitios": left_sites}, replace=True)
        new = [x for x in ctx.job.created if x not in before and x.startswith("account:")]
        msg = [f"{len(new)} new accounts" if new else "Nothing new"]
        if left_profiles:
            msg.append(f"still rate-limiting: {', '.join(left_profiles)}")
        if left_sites:
            msg.append(f"{len(left_sites)} sites with anti-bot protection: check them by hand in the panel")
        ctx.message = " · ".join(msg)


# ---------------------------------------------------------------------------
# Username variants (deep search, on request)
# ---------------------------------------------------------------------------

STRIP_PREFIXES = ("private", "priv", "official", "oficial", "real", "its", "iam", "the", "soy", "not")
STRIP_SUFFIXES = ("private", "priv", "official", "oficial", "real", "backup", "bkp", "alt", "spam", "fake", "xx")
EXPANSIONS = (
    "{c}_", "_{c}", "{c}__", "priv.{c}", "priv_{c}", "{c}.priv", "{c}_priv", "{c}priv", "real{c}", "real.{c}",
    "its{c}", "{c}.oficial", "{c}_oficial", "{c}official", "{c}.official", "{c}2", "{c}_2", "{c}x", "x{c}", "the{c}",
)
VARIANT_CHECKS = {
    "Instagram": p_instagram, "TikTok": p_tiktok, "X/Twitter": p_twitter,
    "Telegram": p_telegram, "Twitch": p_twitch, "YouTube": p_youtube,
}
VALID_USER = re.compile(r"^(?!.*\.\.)[a-z0-9_][a-z0-9_.]{1,29}(?<!\.)$")


def _strip_once(c: str, digits: bool = True) -> set[str]:
    out = set()
    for p in STRIP_PREFIXES:
        for sep in (".", "_", "-", ""):
            rest = c[len(p + sep):]
            if c.startswith(p + sep) and len(rest) >= 3 and (sep or len(p) >= 4):
                out.add(rest)
    for s in STRIP_SUFFIXES:
        for sep in (".", "_", "-", ""):
            rest = c[: -len(sep + s)]
            if c.endswith(sep + s) and len(rest) >= 3 and (sep or len(s) >= 4):
                out.add(rest)
    if digits and re.search(r"[a-z]\d{1,4}$", c):
        out.add(re.sub(r"\d+$", "", c))
    return {x.strip("._-") for x in out if len(x.strip("._-")) >= 3}


# ---- alias families: the same nickname written in different ways (xxlunaxx, luunna, lun4_…)

LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
TO_LEET = {v: k for k, v in LEET.items() if k.isdigit()}


def alias_key(u: str) -> str:
    """Alias skeleton: no «priv.», separators, decorative digits, digits in place of letters, or repeated letters."""
    s = u.lower().strip().lstrip("@")
    for _ in range(2):
        st = _strip_once(s, digits=False)
        if st:
            s = min(st, key=len)
    s = re.sub(r"[^a-z0-9@$]", "", s)
    s = re.sub(r"\d{2,}$", "", s)
    s = "".join(LEET.get(c, c) for c in s)
    return re.sub(r"\d", "", re.sub(r"(.)\1+", r"\1", s))


def _common(a: str, b: str) -> str:
    best = ""
    for i in range(len(a)):
        for j in range(i + len(best) + 1, len(a) + 1):
            if a[i:j] not in b:
                break
            best = a[i:j]
    return best


def alias_related(a: str, b: str) -> bool:
    ka, kb = alias_key(a), alias_key(b)
    n = len(_common(ka, kb))
    return n >= 4 and n >= 0.6 * min(len(ka), len(kb))


def alias_root(members: list[str]) -> str:
    keys = [alias_key(m) for m in members]
    root = keys[0]
    for k in keys[1:]:
        root = _common(root, k)
    return root if len(root) >= 3 else min(keys, key=len)


def alias_families(names: list[str]) -> list[list[str]]:
    names = list(dict.fromkeys(n for n in names if alias_key(n)))
    parent = list(range(len(names)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            if alias_related(names[i], names[j]):
                parent[find(i)] = find(j)
    groups: dict[int, list[str]] = {}
    for i, n in enumerate(names):
        groups.setdefault(find(i), []).append(n)
    return [g for g in groups.values() if len(g) >= 2]


def family_variants(members: list[str]) -> list[str]:
    """Combines what repeats in the family: root + the prefixes/suffixes seen + its spelling style (0 for o, doubled letters)."""
    root = alias_root(members)
    if len(root) < 3:
        return []
    pres, sufs = {""}, {""}
    for k in (alias_key(m) for m in members):
        i = k.find(root)
        if i >= 0:
            pres.add(k[:i])
            sufs.add(k[i + len(root):])
    low = [m.lower() for m in members]
    leet = {LEET[d] for m in low for d in m if d in LEET and d.isdigit()}
    doubles = {c for m in low for c in re.findall(r"([a-z])\1", m)}
    out: list[str] = []
    for b in sorted({p + root + s for p in pres for s in sufs}, key=lambda x: (len(x), x)):
        forms = [b, "".join(TO_LEET[c] if c in leet else c for c in b)]
        for f in dict.fromkeys(forms):
            out.append(f)
            out += [f[:i] + d + f[i:] for d in sorted(doubles) if (i := f.find(d, 1)) > 0]
    return out


def _mutations(u: str) -> list[str]:
    """Single-letter changes typical of aliases: dropping or doubling letters and digits in place of letters."""
    out = [re.sub(r"(.)\1+", r"\1", u), "".join(LEET.get(c, c) if c.isdigit() else c for c in u)]
    for i, c in enumerate(u):
        if c in TO_LEET:
            out.append(u[:i] + TO_LEET[c] + u[i + 1:])
        elif c in LEET and c.isdigit():
            out.append(u[:i] + LEET[c] + u[i + 1:])
    for i, c in enumerate(u):
        if i and c.isalpha() and (i + 1 >= len(u) or u[i + 1] != c) and u[i - 1] != c:
            out.append(u[:i + 1] + c + u[i + 1:])
    return out


def _name_tokens(s: str | None) -> list[str]:
    """Words of a display name, without decorative letters (𝔉𝔯𝔞𝔫𝔫𝔶 → frany), accents, or repeated letters."""
    s = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", s or "")).lower()
    s = "".join(c if c.isalpha() else " " for c in s if not unicodedata.combining(c))
    return [re.sub(r"(.)\1+", r"\1", t) for t in s.split()]


def known_names(entities: list[dict]) -> dict[str, str]:
    """Words from the names already gathered in the case (people and their accounts' names) → original name."""
    out: dict[str, str] = {}
    for e in entities:
        a = e.get("attrs") or {}
        if a.get("_verdict") == "discarded":
            continue
        if e["type"] == "person" or (e["type"] == "username" and not re.match(r"^[\w.\-]+$", e["value"])):
            names = [e["value"]]  # a "username" with spaces or symbols is actually a display name
        elif e["type"] == "account":
            names = [a.get(k) for k in ("Name", "Display name", "Real name")]
        else:
            names = []
        for n in names:
            if isinstance(n, str):
                for t in _name_tokens(n):
                    if len(t) >= 4:
                        out.setdefault(t, n.strip())
    return out


def name_match(name: str | None, known: dict[str, str], ignore: str) -> str | None:
    """Case name that the display name matches; a mere echo of the alias itself doesn't count."""
    for t in _name_tokens(name):
        if len(t) < 4 or t in ignore:
            continue
        for k, orig in known.items():
            if k not in ignore and (k == t or (min(len(k), len(t)) >= 5 and (k in t or t in k))):
                return orig
    return None


def username_variants(u: str, limit: int = 36, family: list[str] | None = None, skip: set[str] | None = None) -> list[str]:
    """Ways the same person might have written their username on another network (or before changing it)."""
    u = u.lower().strip().lstrip("@")
    cores = [u]
    for _ in range(2):
        for c in list(cores):
            cores += [x for x in sorted(_strip_once(c)) if x not in cores]
    stripped = cores[1:]
    ordered: list[str] = family_variants(family)[:30] if family else []
    ordered += stripped
    ordered += _mutations(stripped[0] if stripped else u)
    for c in cores:
        parts = [p for p in re.split(r"[._\-]+", c) if p]
        if len(parts) > 1:
            for seq in (parts, parts[::-1]):
                ordered += [".".join(seq), "_".join(seq), "".join(seq)]
    base = stripped[:2] or [re.sub(r"[._\-]", "", u)]
    for c in base:
        ordered += [t.format(c=c) for t in EXPANSIONS]
    seen, out = {u} | (skip or set()), []
    for v in ordered:
        if v not in seen and VALID_USER.match(v):
            seen.add(v)
            out.append(v)
    return out[:limit]


@register
class UsernameVariants(Module):
    name = "username_variants"
    title = "Username variants"
    description = ("Tries similar forms of the username (without “priv.”, with underscores, with dots, doubled letters, 0 for o…) "
                   "on Instagram, TikTok, X, Telegram, Twitch and YouTube. If the case has other aliases from the same family, "
                   "it combines what they have in common. It doesn't fill the graph: it leaves the list in the panel so you add "
                   "only the ones you want.")
    inputs = ("username",)
    sources = tuple(VARIANT_CHECKS)
    timeout = 240
    deep = True

    async def run(self, ctx):
        entities = db.graph(ctx.case_id)["entities"]
        in_case = {e["value"].lower() for e in entities if e["type"] == "username"}
        family = next((f for f in alias_families(sorted(in_case)) if ctx.value.lower() in f), None)
        known = known_names(entities)
        root = alias_root(family) if family else alias_key(ctx.value)
        variants = username_variants(ctx.value, 48, family, in_case)
        if not variants:
            raise Skip("No variants come to mind for this username")
        sems = {p: asyncio.Semaphore(3) for p in VARIANT_CHECKS}
        found: dict[str, list] = {}
        blocked: set[str] = set()

        async def one(v, platform, check):
            async with sems[platform]:
                try:
                    res = await check(ctx, v)
                except Blocked:
                    blocked.add(platform)
                    return
                except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
                    return
            if not isinstance(res, dict):
                return
            a = res.get("attrs") or {}
            name = a.get("Name") or a.get("Display name") or res.get("name")
            found.setdefault(v, []).append({
                "platform": platform, "url": res["url"], "user": res.get("user") or v, "name": name,
                "followers": a.get("Followers") or a.get("Subscribers"),
                "private": a.get("Private"), "avatar": a.get("_avatar"),
                "match": name_match(name, known, f"{alias_key(v)}|{root}"),
            })

        await asyncio.gather(*(one(v, p, f) for v in variants for p, f in VARIANT_CHECKS.items()))
        hits = {v: sorted(found[v], key=lambda x: (not x["match"], x["platform"])) for v in variants if v in found}
        likely = [v for v, h in hits.items() if any(x["match"] for x in h)]
        hits = {v: hits[v] for v in likely + [v for v in hits if v not in likely]}
        ctx.enrich({
            "_variantes": hits or None,
            "_variantes_probadas": len(variants),
            "_variantes_bloqueadas": sorted(blocked) or None,
        }, replace=True)
        ctx.enriched = bool(hits)
        ctx.message = (f"{len(hits)} of {len(variants)} variants exist on some network" if hits
                       else f"None of the {len(variants)} variants exist on the networks tried")
        if likely:
            ctx.message += f" · {len(likely)} with a name already in the case"
        if family:
            ctx.message += f" · family “{root}” ({len(family)} aliases)"
        if blocked:
            ctx.message += f" · rate-limited: {', '.join(sorted(blocked))}"
