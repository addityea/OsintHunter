import re
import time
import unicodedata
from urllib.parse import quote_plus

from ..config import settings
from ..db import db
from ..models import CRYPTO_NAMES, crypto_chain
from .base import Module, register
from .people import name_variants

# ---------------------------------------------------------------------------
# Hashes
# ---------------------------------------------------------------------------

HASH_TYPES = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool"],
}


@register
class HashIdentify(Module):
    name = "hash_identify"
    title = "Identify hash"
    description = "Possible algorithms by length and links to look it up."
    inputs = ("hash",)
    sources = ("Local",)

    async def run(self, ctx):
        h = ctx.value
        ctx.enrich({
            "Algoritmos posibles": HASH_TYPES.get(len(h), ["Unknown"]),
            "_links": [
                ["Search on Google", f'https://www.google.com/search?q="{h}"'],
                ["VirusTotal", f"https://www.virustotal.com/gui/search/{h}"],
                ["MalwareBazaar", f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{h}"],
                ["Hashes.com (passwords)", "https://hashes.com/en/decrypt/hash"],
            ],
        })


@register
class MalwareBazaar(Module):
    name = "malwarebazaar"
    title = "MalwareBazaar"
    description = "Looks up the hash in abuse.ch's malware sample database."
    inputs = ("hash",)
    keys = ("abusech",)
    sources = ("MalwareBazaar",)

    async def run(self, ctx):
        r = await ctx.http.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": ctx.value},
                                headers={"Auth-Key": ctx.key("abusech")})
        d = r.json() if r.status_code == 200 else {}
        if d.get("query_status") != "ok" or not d.get("data"):
            return
        s = d["data"][0]
        ctx.enrich({
            "Malware: familia": s.get("signature"),
            "Malware: archivo": s.get("file_name"),
            "Malware: tipo": s.get("file_type"),
            "Malware: visto": s.get("first_seen"),
            "Malware: etiquetas": s.get("tags"),
            "_links": [["MalwareBazaar", f"https://bazaar.abuse.ch/sample/{s.get('sha256_hash')}/"]],
        })


# ---------------------------------------------------------------------------
# Cryptocurrencies
# ---------------------------------------------------------------------------

EXPLORERS = {
    "btc": "https://mempool.space/address/{}",
    "eth": "https://etherscan.io/address/{}",
    "ltc": "https://blockchair.com/litecoin/address/{}",
    "doge": "https://blockchair.com/dogecoin/address/{}",
    "trx": "https://tronscan.org/#/address/{}",
}


@register
class CryptoWallet(Module):
    name = "crypto_wallet"
    title = "Crypto wallet"
    description = "Balance, number of transactions, dates and main counterparties of an address."
    inputs = ("crypto",)
    sources = ("mempool.space", "Ethplorer", "Blockchair")

    async def run(self, ctx):
        a = ctx.value
        chain = crypto_chain(a)
        links = [["Explorer", EXPLORERS[chain].format(a)]] if chain else []
        ctx.enrich({"Network": CRYPTO_NAMES.get(chain, "Unknown"), "_links": links})
        if chain == "btc":
            await self._btc(ctx, a)
        elif chain == "eth":
            await self._eth(ctx, a)
        elif chain in ("ltc", "doge"):
            await self._blockchair(ctx, a, {"ltc": "litecoin", "doge": "dogecoin"}[chain], 1e8)

    async def _btc(self, ctx, a):
        st, d = await ctx.get_json(f"https://mempool.space/api/address/{a}")
        if st != 200 or not isinstance(d, dict):
            return
        cs = d.get("chain_stats") or {}
        bal = (cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0)) / 1e8
        ctx.enrich({"Balance": f"{bal:.8f} BTC", "Recibido total": f"{cs.get('funded_txo_sum', 0) / 1e8:.8f} BTC",
                    "Transacciones": cs.get("tx_count")})
        if not cs.get("tx_count"):
            return
        st, txs = await ctx.get_json(f"https://mempool.space/api/address/{a}/txs")
        if st != 200 or not isinstance(txs, list):
            return
        times = [t["status"]["block_time"] for t in txs if (t.get("status") or {}).get("block_time")]
        counter: dict[str, int] = {}
        for t in txs:
            addrs = {(v.get("prevout") or {}).get("scriptpubkey_address") for v in t.get("vin") or []}
            addrs |= {v.get("scriptpubkey_address") for v in t.get("vout") or []}
            for x in addrs:
                if x and x != a:
                    counter[x] = counter.get(x, 0) + 1
        if times:
            ctx.enrich({"Última actividad (muestra)": time.strftime("%Y-%m-%d", time.gmtime(max(times)))})
        for x, n in sorted(counter.items(), key=lambda kv: -kv[1])[:8]:
            ctx.add("crypto", x, {"Network": "Bitcoin", "Shared transactions (sample)": n,
                                  "_links": [["Explorer", EXPLORERS["btc"].format(x)]]},
                    rel=f"counterparty ×{n}", pivot=False)

    async def _eth(self, ctx, a):
        st, d = await ctx.get_json(f"https://api.ethplorer.io/getAddressInfo/{a}?apiKey=freekey")
        if st != 200 or not isinstance(d, dict) or d.get("error"):
            return
        tokens = [f"{(t.get('tokenInfo') or {}).get('symbol') or '?'}" for t in d.get("tokens") or []]
        ctx.enrich({
            "Balance": f"{(d.get('ETH') or {}).get('balance', 0):.6f} ETH",
            "Transacciones": d.get("countTxs"),
            "Tokens": tokens[:40] or None,
            "Es contrato": "Yes" if d.get("contractInfo") else None,
        })

    async def _blockchair(self, ctx, a, chain, unit):
        st, d = await ctx.get_json(f"https://api.blockchair.com/{chain}/dashboards/address/{a}")
        data = ((d or {}).get("data") or {}).get(a) if isinstance(d, dict) else None
        if st != 200 or not data:
            return
        ad = data.get("address") or {}
        sym = chain[:4].upper() if chain != "litecoin" else "LTC"
        ctx.enrich({
            "Balance": f"{(ad.get('balance') or 0) / unit:.8f} {sym}",
            "Recibido total": f"{(ad.get('received') or 0) / unit:.8f} {sym}",
            "Transacciones": ad.get("transaction_count"),
            "Primera actividad": (ad.get("first_seen_receiving") or "")[:10] or None,
            "Última actividad": (ad.get("last_seen_receiving") or "")[:10] or None,
        })


# ---------------------------------------------------------------------------
# People and dorks
# ---------------------------------------------------------------------------

def _ascii(s: str) -> str:
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()


def username_candidates(full_name: str) -> list[str]:
    parts = [re.sub(r"[^a-z0-9]", "", _ascii(p)) for p in full_name.split()]
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return parts
    f = parts[0]
    # In 4-part Hispanic names the main surname is the second-to-last;
    # with 3 parts it can be a middle name or two surnames, so both are tried.
    if len(parts) >= 4:
        surnames = [parts[-2], parts[-1]]
    elif len(parts) == 3:
        surnames = [parts[-1], parts[1]]
    else:
        surnames = [parts[-1]]
    c = []
    for l in surnames:
        c += [f + l, f + "." + l, f + "_" + l, f[0] + l, f[0] + "." + l, f + l[0], l + f, l + "." + f, l + f[0], f + "-" + l]
    if len(parts) >= 3:
        s1, s2 = parts[-2], parts[-1]
        c += [f + s1 + s2, f[0] + s1 + s2, f + s1[0] + s2[0], f[0] + s1 + s2[0], f + s1 + s2[0]]
    if len(parts) >= 4:
        m, s1, s2 = parts[1], parts[-2], parts[-1]
        c += [f[0] + m[0] + s1, f + m + s1, f[0] + m[0] + s1 + s2[0]]
    return list(dict.fromkeys(c))


@register
class PersonSearch(Module):
    name = "person_search"
    title = "Person: likely usernames"
    description = "Generates the most likely usernames from the name so you can investigate them with one click."
    inputs = ("person",)
    sources = ("Local",)

    async def run(self, ctx):
        ctx.enrich({"_candidatos": username_candidates(ctx.value)})


def _g(q: str) -> str:
    return f"https://www.google.com/search?q={quote_plus(q)}"


PASTE_SITES = " OR ".join(f"site:{s}" for s in (
    "pastebin.com", "rentry.co", "justpaste.it", "controlc.com", "paste.ee", "ghostbin.co", "dpaste.org",
    "throwbin.io", "pastes.io", "hastebin.com", "privatebin.net",
))


def _sites(*sites: str) -> str:
    return " OR ".join(f"site:{s}" for s in sites)


def _bing(q: str) -> str:
    return f"https://www.bing.com/search?q={quote_plus(q)}"


def _yandex(q: str) -> str:
    return f"https://yandex.com/search/?text={quote_plus(q)}"


def _ddg(q: str) -> str:
    return f"https://duckduckgo.com/?q={quote_plus(q)}"


CLOUD_SITES = _sites("drive.google.com", "docs.google.com", "1drv.ms", "onedrive.live.com", "dropbox.com",
                     "s3.amazonaws.com", "blob.core.windows.net", "storage.googleapis.com", "notion.site", "trello.com")
INTERNAL_SITES = _sites("atlassian.net", "postman.com", "swaggerhub.com", "app.swaggerhub.com", "readme.io",
                        "gitbook.io", "airtable.com", "miro.com", "figma.com")
DOC_SITES = _sites("scribd.com", "issuu.com", "slideshare.net", "calameo.com", "academia.edu", "researchgate.net",
                   "yumpu.com", "studocu.com")
CV_SITES = _sites("linkedin.com/in", "computrabajo.com", "laborum.cl", "bumeran.com.ar", "zonajobs.com.ar",
                  "trabajando.com", "indeed.com", "about.me")

# official registries per country (ISO code of the "default country" setting)
REGIONAL = {
    "CL": [
        ["Chile · Official Gazette", _sites("diariooficial.interior.gob.cl")],
        ["Chile · Mercado Público (tenders)", _sites("mercadopublico.cl")],
        ["Chile · Judiciary and cases", _sites("pjud.cl", "tribunalconstitucional.cl")],
        ["Chile · Transparency (staff lists and public salaries)", _sites("portaltransparencia.cl", "transparencia.cl", "gob.cl") + " (planta OR contrata OR honorarios)"],
        ["Chile · Companies", _sites("tuempresaenundia.cl", "registrodeempresasysociedades.cl", "genealog.cl")],
        ["Chile · Congress and Comptroller", _sites("bcn.cl", "camara.cl", "senado.cl", "contraloria.cl")],
    ],
    "AR": [
        ["Argentina · Official Gazette", _sites("boletinoficial.gob.ar")],
        ["Argentina · Public procurement", _sites("comprar.gob.ar", "contrataciones.gob.ar")],
        ["Argentina · Judiciary", _sites("pjn.gov.ar", "csjn.gov.ar", "cij.gov.ar")],
        ["Argentina · Public agencies", _sites("argentina.gob.ar", "gob.ar")],
        ["Argentina · Provincial gazettes", _sites("boletinoficial.gba.gob.ar", "boletinoficial.cba.gov.ar", "boletinoficial.buenosaires.gob.ar")],
    ],
    "ES": [
        ["Spain · BOE and gazettes", _sites("boe.es", "borme.es")],
        ["Spain · Companies (BORME)", _sites("librebor.me", "infoempresa.com", "empresia.es")],
    ],
    "MX": [
        ["Mexico · DOF", _sites("dof.gob.mx")],
        ["Mexico · Procurement and government", _sites("compranet.hacienda.gob.mx", "gob.mx")],
    ],
}


def _regional(q: str) -> list[list[str]]:
    region = (settings.get("default_region") or "").upper()
    groups = REGIONAL.get(region) or (REGIONAL["CL"] + REGIONAL["AR"])
    return [[label, _g(f"{q} {sites}"), "Official records"] for label, sites in groups]


def dorks_for(t: str, v: str) -> list[list[str]]:
    """[label, url, group] of prepared searches for the value."""
    q = f'"{v}"'
    out: list[list[str]] = []

    def add(group: str, *items):
        out.extend([label, url, group] for label, url in items)

    if t == "username":
        add("Basics",
            ["Exact mentions", _g(q)],
            ["On social networks", _g(f'{q} {_sites("twitter.com", "x.com", "instagram.com", "tiktok.com", "facebook.com", "threads.net")}')],
            ["On forums", _g(f'{q} inurl:forum OR inurl:thread OR inurl:member OR inurl:profile OR inurl:showthread')],
            ["With email", _g(f'{q} "@gmail.com" OR "@hotmail.com" OR "@outlook.com" OR "@yahoo.com"')],
            ["Images", f"https://www.google.com/search?tbm=isch&q={quote_plus(q)}"])
        add("Breaches and code",
            ["Pastes", _g(f"{q} {PASTE_SITES}")],
            ["Code", _g(f'{q} {_sites("github.com", "gist.github.com", "gitlab.com", "bitbucket.org")}')],
            ["Credentials or combos", _g(f'{q} (password OR passwd OR contraseña OR "user:pass")')],
            ["Telegram", _g(f'{q} {_sites("t.me", "tgstat.com", "telemetr.io")}')])
        add("Less common",
            ["Game lists and Discord", _g(f'{q} {_sites("discord.me", "disboard.org", "top.gg", "steamcommunity.com", "namemc.com")}')],
            ["Stores and reviews", _g(f'{q} {_sites("mercadolibre.cl", "mercadolibre.com.ar", "ebay.com", "etsy.com", "wallapop.com")}')],
            ["Music and creators", _g(f'{q} {_sites("soundcloud.com", "bandcamp.com", "patreon.com", "ko-fi.com", "linktr.ee", "beacons.ai")}')],
            ["Dating and communities", _g(f'{q} {_sites("badoo.com", "tinder.com", "okcupid.com", "meetup.com")}')])
        add("Other search engines",
            ["Bing", _bing(q)], ["Yandex (best for aliases and Russian forums)", _yandex(q)], ["DuckDuckGo", _ddg(q)])
    elif t == "email":
        user, _, _dom = v.partition("@")
        add("Basics",
            ["Exact mentions", _g(q)],
            ["Local part only", _g(f'"{user}" -"{v}"')],
            ["On networks and profiles", _g(f'{q} {_sites("facebook.com", "linkedin.com", "twitter.com", "x.com", "instagram.com")}')])
        add("Documents and cloud",
            ["Documents", _g(f"{q} filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv OR filetype:txt")],
            ["Exposed cloud (Drive, OneDrive, S3…)", _g(f"{q} {CLOUD_SITES}")],
            ["Document platforms", _g(f"{q} {DOC_SITES}")],
            ["Resumes and jobs", _g(f"{q} {CV_SITES}")])
        add("Breaches and code",
            ["Pastes", _g(f"{q} {PASTE_SITES}")],
            ["Code and boards", _g(f"{q} {_sites('github.com', 'gitlab.com', 'trello.com', 'bitbucket.org')}")],
            ["Internal tools (Jira, Postman…)", _g(f"{q} {INTERNAL_SITES}")],
            ["With a password nearby", _g(f'{q} (password OR contraseña OR pass OR pwd)')])
        add("Other search engines", ["Bing", _bing(q)], ["Yandex", _yandex(q)], ["DuckDuckGo", _ddg(q)])
    elif t == "phone":
        digits = re.sub(r"\D", "", v)
        local = digits[-9:] if len(digits) > 9 else digits
        add("Basics",
            ["Mentions", _g(f'"{v}" OR "{digits}" OR "{local}"')],
            ["Listings and profiles", _g(f'"{local}" {_sites("facebook.com", "instagram.com", "linkedin.com", "mercadolibre.cl", "yapo.cl", "olx.com")}')],
            ["Public WhatsApp and Telegram", _g(f'"{digits}" (wa.me OR "chat.whatsapp.com" OR t.me)')],
            ["Documents", _g(f'"{local}" filetype:pdf OR filetype:xlsx OR filetype:csv')],
            ["Exposed cloud", _g(f'"{local}" {CLOUD_SITES}')])
        add("Other search engines", ["Bing", _bing(f'"{local}"')], ["Yandex", _yandex(f'"{local}"')])
    elif t == "domain":
        add("Basics",
            ["Indexed pages", _g(f"site:{v}")],
            ["Subdomains", _g(f"site:*.{v} -site:www.{v}")],
            ["Domain emails", _g(f'"@{v}" -site:{v}')],
            ["Employees on LinkedIn", _g(f'"{v}" site:linkedin.com/in')])
        add("Documents and cloud",
            ["Exposed documents", _g(f"site:{v} filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:csv")],
            ["Internal documents", _g(f'site:{v} (confidencial OR "uso interno" OR "internal use" OR confidential) filetype:pdf OR filetype:docx')],
            ["Exposed cloud (Drive, S3, Azure…)", _g(f'"{v}" {CLOUD_SITES}')],
            ["Document platforms", _g(f'"{v}" {DOC_SITES}')])
        add("Security",
            ["Login panels", _g(f"site:{v} inurl:login OR inurl:admin OR inurl:panel OR intitle:login OR inurl:wp-admin")],
            ["Configuration files", _g(f"site:{v} ext:env OR ext:log OR ext:sql OR ext:bak OR ext:conf OR ext:ini OR ext:yml")],
            ["Directory listings", _g(f'site:{v} intitle:"index of"')],
            ["Errors and stack traces", _g(f'site:{v} ("SQL syntax" OR "Warning: mysql" OR "stack trace" OR "Traceback" OR "Fatal error")')],
            ["APIs and Swagger", _g(f'site:{v} inurl:swagger OR inurl:api-docs OR inurl:graphql OR intitle:"Swagger UI"')],
            ["Leaked internal tools", _g(f'"{v}" {INTERNAL_SITES}')],
            ["Secrets in code", _g(f'"{v}" (password OR api_key OR apikey OR secret OR token) {_sites("github.com", "gitlab.com", "gist.github.com")}')],
            ["Mentions in pastes", _g(f'"{v}" {PASTE_SITES}')])
        add("Other search engines", ["Bing", _bing(f"site:{v}")], ["Yandex", _yandex(f"site:{v}")])
    elif t == "person":
        add("Basics",
            ["Exact mentions", _g(q)],
            ["LinkedIn", _g(f"{q} site:linkedin.com/in")],
            ["Social networks", _g(f"{q} {_sites('facebook.com', 'instagram.com', 'twitter.com', 'x.com', 'tiktok.com', 'threads.net')}")],
            ["Images", f"https://www.google.com/search?tbm=isch&q={quote_plus(q)}"],
            ["News", f"https://www.google.com/search?tbm=nws&q={quote_plus(q)}"])
        add("Documents and cloud",
            ["Documents and resumes", _g(f"{q} filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xlsx")],
            ["Resume", _g(f'{q} ("curriculum vitae" OR currículum OR CV OR "experiencia laboral")')],
            ["Resumes and job portals", _g(f"{q} {CV_SITES}")],
            ["Document platforms", _g(f"{q} {DOC_SITES}")],
            ["Exposed cloud", _g(f"{q} {CLOUD_SITES}")],
            ["Theses and academic work", _g(f'{q} (tesis OR memoria OR "trabajo de título" OR thesis) filetype:pdf')],
            ["Their RUT in public documents (Chile)", _g(f'{q} ("RUT" OR "R.U.T." OR "RUN") filetype:pdf OR filetype:xlsx OR filetype:xls OR filetype:csv')])
        add("Chile: government and courts",
            ["Lobbying meetings (as lobbyist or authority)", _g(f"{q} site:leylobby.gob.cl")],
            ["Asset declarations", _g(f"{q} site:infoprobidad.cl")],
            ["Published court cases", _g(f"{q} {_sites('pjud.cl', 'tribunalconstitucional.cl', 'diarioconstitucional.cl')}")],
            ["Official Gazette (companies, notices)", _g(f"{q} site:diariooficial.interior.gob.cl")],
            ["Public salaries and contracts (Transparency)", _g(f"{q} {_sites('portaltransparencia.cl', 'transparencia.gob.cl', 'mercadopublico.cl')}")],
            ["Theses in Chilean repositories", _g(f"{q} {_sites('repositorio.uchile.cl', 'repositorio.uc.cl', 'repositorio.usm.cl', 'repositorio.udec.cl', 'repositorio.uv.cl', 'bibliotecadigital.uach.cl')}")])
        variants = name_variants(v)
        if variants:
            anyq = " OR ".join(f'"{x}"' for x in [v] + variants[:4])
            group = "Name variants (partial matches)"
            add(group,
                ["All variants at once", _g(anyq)],
                ["LinkedIn with any variant", _g(f"({anyq}) site:linkedin.com/in")],
                ["Facebook and Instagram with any variant", _g(f"({anyq}) {_sites('facebook.com', 'instagram.com')}")])
            for x in variants[:4]:
                add(group, [f"«{x}» on social networks", _g(f'"{x}" {_sites("linkedin.com/in", "facebook.com", "instagram.com", "x.com", "tiktok.com")}')])
        out.extend(_regional(q))
        add("Other search engines",
            ["Bing", _bing(q)], ["Yandex (best for faces and names)", _yandex(q)], ["DuckDuckGo", _ddg(q)])
    elif t == "rut":
        from .chile import rut_parts

        num, dv = rut_parts(v)
        forms = f'"{v}" OR "{num}-{dv}" OR "{num}{dv}"'
        add("Basics",
            ["Mentions (all ways of writing it)", _g(forms)],
            ["Documents (PDF, Excel, Word)", _g(f"({forms}) filetype:pdf OR filetype:xlsx OR filetype:xls OR filetype:docx OR filetype:csv")],
            ["Exposed cloud", _g(f"({forms}) {CLOUD_SITES}")])
        add("Official records",
            ["Judiciary and Constitutional Court", _g(f"({forms}) {_sites('pjud.cl', 'tribunalconstitucional.cl', 'tdlc.cl')}")],
            ["Official Gazette (companies, notices)", _g(f"({forms}) {_sites('diariooficial.interior.gob.cl')}")],
            ["Mercado Público and government purchases", _g(f"({forms}) {_sites('mercadopublico.cl', 'chilecompra.cl')}")],
            ["Transparency, staff lists and public salaries", _g(f"({forms}) {_sites('portaltransparencia.cl', 'transparencia.cl', 'gob.cl')}")],
            ["Companies (registry, CMF, SII)", _g(f"({forms}) {_sites('registrodeempresasysociedades.cl', 'tuempresaenundia.cl', 'cmfchile.cl', 'sii.cl')}")],
            ["Universities and schools (lists, results)", _g(f"({forms}) site:cl (lista OR nómina OR seleccionados OR resultados)")])
        add("Other search engines", ["Bing", _bing(forms)], ["DuckDuckGo", _ddg(forms)])
    elif t == "plate":
        from .chile import plate_display

        shown = plate_display(v)
        dashed = shown.replace("·", "-")
        forms = f'"{v}" OR "{dashed}" OR "{shown.replace("·", " ")}"'
        add("Basics",
            ["Mentions of the plate", _g(forms)],
            ["Sale listings (Chileautos, MercadoLibre, Yapo…)", _g(f"({forms}) {_sites('chileautos.cl', 'mercadolibre.cl', 'autos.mercadolibre.cl', 'yapo.cl', 'autocosmos.cl', 'olx.cl')}")],
            ["On social networks (groups, reports, thefts)", _g(f"({forms}) {_sites('facebook.com', 'instagram.com', 'x.com', 'twitter.com', 'tiktok.com')}")],
            ["Thefts and reports", _g(f"({forms}) (robado OR robada OR encargo OR portonazo OR denuncia)")],
            ["Images", f"https://www.google.com/search?tbm=isch&q={quote_plus(forms)}"])
        add("Unofficial sites (verify what they say)",
            ["Plate search engines", _g(f"({forms}) {_sites('patentechile.com', 'volanteomaleta.com', 'autofact.cl')}")])
    elif t == "ip":
        add("Basics", ["Mentions", _g(q)], ["Censys", f"https://search.censys.io/hosts/{v}"],
            ["Shodan", f"https://www.shodan.io/host/{v}"], ["In pastes and blacklists", _g(f"{q} {PASTE_SITES} OR site:abuseipdb.com")])
    elif t == "url":
        add("Basics", ["Links to the URL", _g(q)], ["Archive.today", f"https://archive.ph/{v}"],
            ["Wayback", f"https://web.archive.org/web/*/{v}"])
    elif t == "crypto":
        add("Basics", ["Mentions", _g(q)],
            ["In forums and pastes", _g(f"{q} site:bitcointalk.org OR site:reddit.com OR {PASTE_SITES}")],
            ["Donations on profiles", _g(f'{q} (donate OR donación OR tip) {_sites("github.com", "twitter.com", "x.com")}')])
    else:
        add("Basics", ["Mentions", _g(q)])
    return out


@register
class Dorks(Module):
    name = "dorks"
    title = "Search dorks"
    description = "Advanced Google searches prepared for the target (they open in your browser)."
    inputs = ("username", "email", "phone", "domain", "person", "ip", "url", "crypto", "rut", "plate")
    sources = ("Local",)

    async def run(self, ctx):
        ent = db.update_attrs(ctx.case_id, ctx.entity["id"], {"_dorks": dorks_for(ctx.entity["type"], ctx.value)},
                              replace=True)
        if ent:
            ctx.job.emit({"type": "entity", "entity": ent, "created": False})
            ctx.enriched = True
