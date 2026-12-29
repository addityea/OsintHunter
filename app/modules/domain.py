import asyncio
import ipaddress
import re

import httpx

from ..util import find_analytics_ids, parse_page, resolve, tech_from_response
from .base import Module, register


def _vcard(entity: dict) -> dict:
    out = {}
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if len(item) >= 4 and item[0] in ("fn", "org", "email", "tel", "adr"):
            val = item[3]
            if item[0] == "adr" and isinstance(val, list):
                val = ", ".join(str(x) for x in val if x)
            if val and not re.search(r"redacted|privacy|withheld|not disclosed", str(val), re.IGNORECASE):
                out[item[0]] = val
    return out


ROLE_NAMES = {"registrant": "Registrant", "administrative": "Administrative", "technical": "Technical",
              "registrar": "Registrar", "abuse": "Abuse", "billing": "Billing"}


def add_page(ctx, page: dict, headers, html: str, parent: str | None = None) -> None:
    """Pushes what was found on a web page into the graph."""
    from .username import PROFILE_URLS

    ctx.enrich({
        "Web title": page["title"],
        "Web description": page["description"],
        "Technologies": tech_from_response(headers, html) + ([page["generator"]] if page["generator"] else []),
        "Analytics/ads IDs": find_analytics_ids(html),
    }, eid=parent)
    from .enrich import DISCORD_INVITE

    for e in page["emails"][:30]:
        ctx.add("email", e, rel="email on web", parent=parent)
    for rut, context in page.get("ruts", [])[:20]:
        ctx.add("rut", rut, {"Contexto en la web": [context]}, rel="RUT on web", parent=parent, pivot=False)
    for l in [l for l in page["external_links"] if DISCORD_INVITE.match(l)][:5]:
        ctx.add("url", l, {"_links": [["Open", l]]}, rel="Discord invite", parent=parent, pivot=False)
    for platform, user, url in page["socials"][:30]:
        tpl = PROFILE_URLS.get(platform)
        acc = ctx.add("account", tpl.format(user) if tpl else url,
                      {"Platform": platform, "Username": user, "_links": [["Open profile", url]]},
                      rel="social network on web", parent=parent, pivot=False)
        if acc and platform not in ("LinkedIn", "Facebook"):
            ctx.add("username", user, rel="user", parent=acc, pivot=False)


@register
class DnsRecords(Module):
    name = "dns_records"
    title = "DNS records"
    description = "A, AAAA, MX, NS, TXT, SOA, CAA and DMARC; extracts IPs, servers and services verified in TXT."
    inputs = ("domain",)
    sources = ("DNS",)

    async def run(self, ctx):
        d = ctx.value
        types = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "CNAME")
        results = dict(zip(types, await asyncio.gather(*(resolve(d, t) for t in types))))
        dmarc = await resolve(f"_dmarc.{d}", "TXT")
        ctx.enrich({f"DNS {t}": v for t, v in results.items() if v} | ({"DMARC": dmarc} if dmarc else {}))
        for ip in results["A"] + results["AAAA"]:
            ctx.add("ip", ip, rel="resolves to")
        for mx in results["MX"]:
            host = mx.split()[-1].rstrip(".")
            if host and host != d:
                ctx.add("domain", host, {"Role": "Mail server"}, rel="MX", pivot=False)
        for ns in results["NS"]:
            ctx.add("domain", ns.rstrip("."), {"Role": "DNS server"}, rel="NS", pivot=False)
        verified = []
        for txt in results["TXT"]:
            m = re.match(r"^([a-z0-9\-_]+)-(?:site-)?verification=", txt, re.IGNORECASE)
            if m:
                verified.append(m.group(1))
            for inc in re.findall(r"include:([^\s]+)", txt):
                ctx.add("domain", inc, {"Role": "Authorized provider in SPF"}, rel="SPF", pivot=False)
        if verified:
            ctx.enrich({"Servicios verificados (TXT)": sorted(set(verified))})
        for rec in dmarc:
            for mail in re.findall(r"mailto:([^,;\s!]+)", rec):
                ctx.add("email", mail.lower(), {"Role": "Receives DMARC reports"}, rel="DMARC", pivot=False)


@register
class Rdap(Module):
    name = "rdap"
    title = "WHOIS (RDAP)"
    description = "Registrar, creation and expiry dates, status and non-redacted contacts."
    inputs = ("domain",)
    sources = ("RDAP (rdap.org)",)

    async def run(self, ctx):
        st, d = await ctx.get_json(f"https://rdap.org/domain/{ctx.value}")
        if st != 200 or not isinstance(d, dict):
            ctx.message = "The registry doesn't publish RDAP for this domain" if st == 404 else f"RDAP answered {st}"
            return
        events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events") or []}
        attrs = {
            "Registered": events.get("registration"),
            "Caduca": events.get("expiration"),
            "Last modified": events.get("last changed"),
            "Status": d.get("status"),
            "DNSSEC": "Yes" if (d.get("secureDNS") or {}).get("delegationSigned") else None,
        }
        for ent in d.get("entities") or []:
            roles = ent.get("roles") or []
            card = _vcard(ent)
            nested = [_vcard(x) for x in ent.get("entities") or []]
            if "registrar" in roles:
                attrs["Registrador"] = card.get("fn") or card.get("org")
                for n in nested:
                    if n.get("email"):
                        attrs["Email abuso registrador"] = n["email"]
                continue
            label = "/".join(ROLE_NAMES.get(r, r) for r in roles)
            org = card.get("org") or card.get("fn")
            if org:
                ctx.add("organization", org, {"Rol WHOIS": label, "Address": card.get("adr"), "Phone": card.get("tel")},
                        rel=f"WHOIS {label}")
            if card.get("email"):
                ctx.add("email", card["email"], {"Rol WHOIS": label}, rel=f"WHOIS {label}")
        ctx.enrich(attrs)


@register
class Subdomains(Module):
    name = "subdomains"
    title = "Subdomains (certificates)"
    description = "Subdomains found in public TLS certificate logs."
    inputs = ("domain",)
    sources = ("crt.sh", "CertSpotter")
    timeout = 90

    async def run(self, ctx):
        d = ctx.value
        names: set[str] = set()
        try:
            r = await ctx.http.get("https://crt.sh/", params={"q": f"%.{d}", "output": "json"}, timeout=60)
            if r.status_code == 200:
                for row in r.json():
                    for n in (row.get("name_value") or "").split("\n"):
                        names.add(n.strip().lower().lstrip("*."))
        except (httpx.HTTPError, ValueError):
            pass
        if not names:
            st, data = await ctx.get_json(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": d, "include_subdomains": "true", "expand": "dns_names"},
            )
            if st == 200 and isinstance(data, list):
                for row in data:
                    for n in row.get("dns_names") or []:
                        names.add(n.lower().lstrip("*."))
        subs = sorted(n for n in names if n.endswith("." + d) and n != d and " " not in n)
        if not subs:
            return
        ctx.enrich({"Subdominios": subs, "Nº subdominios": len(subs)})
        interesting = re.compile(r"(admin|vpn|dev|test|stag|intranet|mail|portal|api|panel|git|jenkins|old|backup|beta|internal)")
        ordered = sorted(subs, key=lambda s: (not interesting.search(s), s))
        for s in ordered[:60]:
            ctx.add("domain", s, {"Role": "Subdomain"}, rel="subdomain", pivot=False)
        if len(subs) > 60:
            ctx.message = f"{len(subs)} subdomains (60 in the graph, full list in the details)"


@register
class Website(Module):
    name = "website"
    title = "Website"
    description = "Title, technologies, emails, social networks and analytics IDs of the domain's website."
    inputs = ("domain",)
    sources = ("Direct HTTP",)

    async def run(self, ctx):
        r = None
        for scheme in ("https", "http"):
            try:
                r = await ctx.http.get(f"{scheme}://{ctx.value}", timeout=20)
                break
            except httpx.HTTPError:
                continue
        if r is None:
            ctx.message = "The website doesn't respond"
            return
        html = r.text[:2_000_000]
        page = parse_page(html, str(r.url))
        ctx.enrich({"Web: HTTP status": r.status_code, "Web: final URL": str(r.url)})
        add_page(ctx, page, r.headers, html)


@register
class Wayback(Module):
    name = "wayback"
    title = "Historical archive (Wayback)"
    description = "First and last capture on archive.org and number of captures."
    inputs = ("domain", "url")
    sources = ("Internet Archive",)
    timeout = 45

    async def run(self, ctx):
        target = ctx.value
        params = {"url": target, "output": "json", "fl": "timestamp", "collapse": "timestamp:6"}
        st, rows = await ctx.get_json("https://web.archive.org/cdx/search/cdx", params=params, timeout=40)
        if st != 200 or not isinstance(rows, list) or len(rows) < 2:
            return
        stamps = [r[0] for r in rows[1:]]
        fmt = lambda s: f"{s[:4]}-{s[4:6]}-{s[6:8]}"
        ctx.enrich({
            "Wayback: first capture": fmt(stamps[0]),
            "Wayback: last capture": fmt(stamps[-1]),
            "Wayback: meses con capturas": len(stamps),
            "_links": [
                ["First capture", f"https://web.archive.org/web/{stamps[0]}/{target}"],
                ["All captures", f"https://web.archive.org/web/*/{target}*"],
            ],
        })


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
