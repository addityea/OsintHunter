"""Person in structured public sources: academic publications (OpenAlex, ORCID) and Wikidata."""
import asyncio
import re
import unicodedata
from collections import Counter

from .base import Module, register
from .username import PROFILE_URLS

# Wikimedia requires a User-Agent that identifies the tool
WIKI_UA = {"User-Agent": "OsintHunter/1.0 (https://github.com/osinthunter; local desktop OSINT tool)",
           "Accept": "application/json"}


def tokens(s: str) -> list[str]:
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z ]+", " ", s).split()


def same_name(a: str, b: str) -> bool:
    """Same name ignoring accents and capitals; tolerates one side omitting a middle name or surname."""
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return False
    if ta == tb:
        return True
    short, long_ = sorted((ta, tb), key=len)
    return len(short) >= 2 and short[0] == long_[0] and all(t in long_ for t in short)


PARTICLES = {"de", "del", "la", "las", "los", "y", "da", "das", "do", "dos", "di", "van", "von", "der", "san"}


def name_parts(full: str) -> list[str]:
    """Words of a name with particles attached to the following surname («de la Fuente»)."""
    out, pending = [], []
    for w in full.split():
        if w.lower() in PARTICLES:
            pending.append(w)
            continue
        out.append(" ".join(pending + [w]))
        pending = []
    if pending and out:
        out[-1] += " " + " ".join(pending)
    return out


def name_variants(full: str) -> list[str]:
    """Short forms people usually show up with on social networks (dropping a middle name or surname)."""
    p = name_parts(full)
    n = len(p)
    if n < 3:
        return []
    f, s1, s2 = p[0], p[-2], p[-1]
    if n == 3:
        # «Name Surname Surname» or «Name MiddleName Surname»
        v = [f"{f} {p[1]}", f"{f} {s2}", f"{p[1]} {s2}"]
    else:
        mids = p[1:-2]
        v = [f"{f} {s1} {s2}", f"{f} {s1}", f"{f} {' '.join(mids)} {s1}", f"{mids[0]} {s1} {s2}",
             f"{mids[0]} {s1}", f"{f} {mids[0][0]}. {s1}", f"{f} {s2}"]
    full_t = tokens(full)
    return [x for x in dict.fromkeys(v) if tokens(x) != full_t]


def _contains_seq(hay: list[str], seq: list[str]) -> bool:
    n = len(seq)
    return any(hay[i:i + n] == seq for i in range(len(hay) - n + 1))


def name_match(text: str, full: str, variants: list[str] | None = None) -> tuple[str, str] | None:
    """('exact', name) if the text carries the full name, ('partial', variant) if only a short form."""
    hay = tokens(text)
    ft = tokens(full)
    if _contains_seq(hay, ft) or (len(ft) >= 3 and all(t in hay for t in ft)):
        return "exact", full
    for v in variants if variants is not None else name_variants(full):
        vt = [t for t in tokens(v) if len(t) > 1]
        if len(vt) >= 2 and _contains_seq([t for t in hay if len(t) > 1], vt):
            return "partial", v
    return None


@register
class Academic(Module):
    name = "academic"
    title = "Academic publications (OpenAlex, ORCID)"
    description = "Articles, theses and patents signed with that name: affiliation, co-authors, topics and ORCID"
    inputs = ("person",)
    sources = ("api.openalex.org", "pub.orcid.org")

    async def run(self, ctx):
        name = ctx.value.strip()
        if len(tokens(name)) < 2:
            ctx.message = "First name and surname are needed"
            return
        await asyncio.gather(self._openalex(ctx, name), self._orcid(ctx, name))

    async def _openalex(self, ctx, name):
        for query in [name] + name_variants(name)[:2]:
            st, d = await ctx.get_json("https://api.openalex.org/authors", params={"search": query, "per-page": 15})
            if st != 200 or not isinstance(d, dict):
                return
            matches = [a for a in d.get("results") or []
                       if same_name(a.get("display_name", ""), name)
                       or any(same_name(x, name) for x in a.get("display_name_alternatives") or [])]
            if matches:
                break
        else:
            return
        matches.sort(key=lambda a: -(a.get("works_count") or 0))
        if query != name:
            ctx.enrich({
                "OpenAlex: authors with a similar name": [
                    f"{a['display_name']} · {a.get('works_count', 0)} works · "
                    + ", ".join(i.get("display_name", "") for i in a.get("last_known_institutions") or [])[:80]
                    for a in matches[:8]],
                "_links": [[f"OpenAlex {a['display_name']}", f"https://openalex.org/authors/{a['id'].rsplit('/', 1)[-1]}"]
                           for a in matches[:5]],
            })
            ctx.found += len(matches)
            return
        if len(matches) > 1:
            ctx.enrich({"OpenAlex: authors with this name": [
                f"{a['display_name']} · {a.get('works_count', 0)} works · "
                + ", ".join(i.get("display_name", "") for i in a.get("last_known_institutions") or [])[:80]
                for a in matches[:8]]})
        best = matches[0]
        aid = best["id"].rsplit("/", 1)[-1]
        insts = [i for i in best.get("last_known_institutions") or [] if i.get("display_name")]
        attrs = {
            "OpenAlex: works": best.get("works_count"),
            "OpenAlex: citations": best.get("cited_by_count"),
            "OpenAlex: h-index": (best.get("summary_stats") or {}).get("h_index"),
            "Research topics": [t["display_name"] for t in (best.get("topics") or [])[:6]] or None,
            "Affiliation (OpenAlex)": [f"{i['display_name']} ({i.get('country_code') or '?'})" for i in insts] or None,
            "_links": [["OpenAlex profile", f"https://openalex.org/authors/{aid}"]],
        }
        if best.get("orcid"):
            attrs["ORCID"] = best["orcid"].rsplit("/", 1)[-1]
            attrs["_links"].append(["ORCID", best["orcid"]])
        st, w = await ctx.get_json("https://api.openalex.org/works", params={
            "filter": f"author.id:{aid}", "sort": "cited_by_count:desc", "per-page": 8,
            "select": "title,publication_year,doi,authorships,primary_location",
        })
        coauthors = Counter()
        if st == 200 and isinstance(w, dict):
            works = w.get("results") or []
            attrs["Featured publications"] = list(dict.fromkeys(
                f"{x.get('publication_year')} · {x.get('title')}" for x in works if x.get("title"))) or None
            for x in works:
                for au in x.get("authorships") or []:
                    nm = (au.get("author") or {}).get("display_name")
                    if nm and not same_name(nm, name):
                        coauthors[nm] += 1
            attrs["Frequent co-authors"] = [f"{n} ({c})" for n, c in coauthors.most_common(8)] or None
        ctx.enrich(attrs)
        if len(matches) == 1:
            for i in insts[:3]:
                ctx.add("organization", i["display_name"], {"Country": i.get("country_code"), "Type": i.get("type")},
                        rel="academic affiliation", pivot=False)
        ctx.found += 1

    async def _orcid(self, ctx, name):
        t = name.split()
        given, family = t[0], t[1] if len(t) >= 3 else t[-1]
        q = f'given-names:"{given}" AND family-names:"{family}"'
        st, d = await ctx.get_json("https://pub.orcid.org/v3.0/expanded-search/", params={"q": q, "rows": 20},
                                   headers={"Accept": "application/json"})
        if st != 200 or not isinstance(d, dict):
            return
        hits = [h for h in d.get("expanded-result") or []
                if same_name(f"{h.get('given-names') or ''} {h.get('family-names') or ''}", name)
                or same_name(h.get("credit-name") or "", name)]
        if not hits:
            return
        lines, links = [], []
        for h in hits[:10]:
            inst = ", ".join((h.get("institution-name") or [])[:2])
            full = f"{h.get('given-names') or ''} {h.get('family-names') or ''}".strip()
            lines.append(f"{h['orcid-id']} · {full}" + (f" · {inst}" if inst else ""))
            links.append([f"ORCID {full}", f"https://orcid.org/{h['orcid-id']}"])
        ctx.enrich({"ORCID: profiles with this name": lines, "_links": links[:5]})
        if len(hits) == 1:
            for e in hits[0].get("email") or []:
                ctx.add("email", e, rel="email on ORCID", pivot=True)
            for inst in (hits[0].get("institution-name") or [])[:3]:
                ctx.add("organization", inst, rel="institution (ORCID)", pivot=False)
        ctx.found += len(hits)


# ---------------------------------------------------------------- Wikidata

WD_ITEM_PROPS = {
    "P19": "Birthplace", "P27": "Nationality", "P106": "Occupation", "P39": "Positions",
    "P108": "Employers", "P69": "Education", "P102": "Political party", "P26": "Spouse", "P22": "Father",
    "P25": "Mother", "P40": "Children", "P3373": "Siblings",
}
WD_SOCIAL = {
    "P2002": ("X/Twitter", None), "P2003": ("Instagram", None), "P2013": ("Facebook", None),
    "P6634": ("LinkedIn", None), "P2037": ("GitHub", None), "P7085": ("TikTok", None),
    "P2397": ("YouTube", "https://www.youtube.com/channel/{}"), "P11892": ("Threads", None),
}


def _claims(entity: dict, pid: str) -> list:
    out = []
    for c in entity.get("claims", {}).get(pid, []):
        v = ((c.get("mainsnak") or {}).get("datavalue") or {}).get("value")
        if v is not None:
            out.append(v)
    return out


@register
class Wikidata(Module):
    name = "wikidata"
    title = "Wikidata / Wikipedia"
    description = ("If the person is public: date and place of birth, positions, education, family, "
                   "website and official accounts")
    inputs = ("person",)
    sources = ("wikidata.org",)

    async def run(self, ctx):
        name = ctx.value.strip()
        for query in [name] + name_variants(name)[:2]:
            st, d = await ctx.get_json("https://www.wikidata.org/w/api.php", headers=WIKI_UA, params={
                "action": "wbsearchentities", "search": query, "language": "es", "uselang": "es", "type": "item",
                "limit": 10, "format": "json",
            })
            if st != 200 or not isinstance(d, dict):
                raise RuntimeError(f"Wikidata answered {st}")
            cands = [c["id"] for c in d.get("search") or []
                     if same_name(c.get("label", ""), name) or any(same_name(a, name) for a in c.get("aliases") or [])][:5]
            if cands:
                break
        else:
            return
        partial = query != name
        st, ents = await ctx.get_json("https://www.wikidata.org/w/api.php", headers=WIKI_UA, params={
            "action": "wbgetentities", "ids": "|".join(cands), "props": "claims|sitelinks|descriptions|labels",
            "languages": "es|en", "format": "json",
        })
        if st != 200 or not isinstance(ents, dict):
            return
        humans = [e for e in (ents.get("entities") or {}).values()
                  if any(v.get("id") == "Q5" for v in _claims(e, "P31") if isinstance(v, dict))]
        if not humans:
            return
        desc = lambda e: ((e.get("descriptions") or {}).get("es") or (e.get("descriptions") or {}).get("en") or {}).get("value", "")
        if len(humans) > 1 or partial:
            label = lambda e: ((e.get("labels") or {}).get("es") or (e.get("labels") or {}).get("en") or {}).get("value", "")
            key = "Wikidata: people with a similar name" if partial else "Wikidata: people with this name"
            ctx.enrich({key: [f"{e['id']} · {label(e)} · {desc(e)}" for e in humans],
                        "_links": [[f"Wikidata {e['id']}", f"https://www.wikidata.org/wiki/{e['id']}"] for e in humans]})
            ctx.message = (f"Only with “{query}”: may be someone else" if partial else
                           f"{len(humans)} public people with this name: check which one before attributing data")
            ctx.found += len(humans)
            return
        e = humans[0]
        ref_ids = {v["id"] for pid in WD_ITEM_PROPS for v in _claims(e, pid) if isinstance(v, dict) and "id" in v}
        labels = await self._labels(ctx, ref_ids)
        attrs = {"Description (Wikidata)": desc(e), "Wikidata": e["id"]}
        birth = [v.get("time", "")[1:11] for v in _claims(e, "P569") if isinstance(v, dict)]
        death = [v.get("time", "")[1:11] for v in _claims(e, "P570") if isinstance(v, dict)]
        attrs["Date of birth"] = birth[0].replace("-00", "") if birth else None
        attrs["Date of death"] = death[0].replace("-00", "") if death else None
        for pid, label in WD_ITEM_PROPS.items():
            vals = list(dict.fromkeys(labels.get(v["id"], v["id"]) for v in _claims(e, pid) if isinstance(v, dict) and "id" in v))
            if vals:
                attrs[label] = vals if len(vals) > 1 else vals[0]
        links = [["Wikidata", f"https://www.wikidata.org/wiki/{e['id']}"]]
        for site, base in (("eswiki", "https://es.wikipedia.org/wiki/"), ("enwiki", "https://en.wikipedia.org/wiki/")):
            title = ((e.get("sitelinks") or {}).get(site) or {}).get("title")
            if title:
                links.append([f"Wikipedia ({site[:2]})", base + title.replace(" ", "_")])
        attrs["_links"] = links
        images = _claims(e, "P18")
        if images:
            attrs["_avatar"] = f"https://commons.wikimedia.org/wiki/Special:FilePath/{images[0].replace(' ', '_')}?width=300"
        ctx.enrich(attrs)

        place = attrs.get("Birthplace")
        if isinstance(place, str):
            ctx.add("location", place, rel="birthplace")
        for site in _claims(e, "P856")[:3]:
            if isinstance(site, str):
                ctx.add("url", site, {"_links": [["Open", site]]}, rel="official web", pivot=False)
        for pid, (platform, tpl) in WD_SOCIAL.items():
            for handle in _claims(e, pid)[:2]:
                if not isinstance(handle, str):
                    continue
                url = (tpl or PROFILE_URLS.get(platform, "")).format(handle)
                if not url:
                    continue
                acc = ctx.add("account", url, {
                    "Platform": platform, "Username": handle, "_links": [["Open profile", url]],
                    "Verification": "Listed on Wikidata (official account)",
                }, rel="official account", pivot=False)
                if acc and platform != "YouTube" and re.fullmatch(r"[\w.\-]{2,40}", handle):
                    ctx.add("username", handle, rel="user", parent=acc)
        ctx.found += 1

    async def _labels(self, ctx, ids: set[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        ids_l = sorted(ids)
        for i in range(0, len(ids_l), 50):
            st, d = await ctx.get_json("https://www.wikidata.org/w/api.php", headers=WIKI_UA, params={
                "action": "wbgetentities", "ids": "|".join(ids_l[i:i + 50]), "props": "labels",
                "languages": "es|en", "format": "json",
            })
            if st == 200 and isinstance(d, dict):
                for qid, ent in (d.get("entities") or {}).items():
                    lab = ent.get("labels") or {}
                    out[qid] = (lab.get("es") or lab.get("en") or {}).get("value", qid)
        return out
