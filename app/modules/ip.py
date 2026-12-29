from ..util import reverse_dns
from .base import Module, Skip, register
from .domain import is_public_ip


def _public(ctx):
    if not is_public_ip(ctx.value):
        raise Skip("Private or reserved IP: no public data")


@register
class IpGeo(Module):
    name = "ip_geo"
    title = "Geolocation and ISP"
    description = "Country, city, approximate coordinates, ASN, ISP and whether it's a proxy/VPN/hosting."
    inputs = ("ip",)
    sources = ("ipwho.is", "ip-api.com")

    async def run(self, ctx):
        _public(ctx)
        st, d = await ctx.get_json(f"https://ipwho.is/{ctx.value}")
        if st == 200 and isinstance(d, dict) and d.get("success"):
            conn = d.get("connection") or {}
            geo = {"country": d.get("country"), "region": d.get("region"), "city": d.get("city"),
                   "lat": d.get("latitude"), "lon": d.get("longitude"), "asn": conn.get("asn"),
                   "org": conn.get("org") or conn.get("isp"), "isp": conn.get("isp"), "tz": (d.get("timezone") or {}).get("id")}
        else:
            st, d = await ctx.get_json(
                f"http://ip-api.com/json/{ctx.value}?fields=status,country,regionName,city,lat,lon,timezone,isp,org,as,proxy,hosting,mobile"
            )
            if not isinstance(d, dict) or d.get("status") != "success":
                return
            asn = (d.get("as") or "").split(" ")[0].lstrip("AS")
            geo = {"country": d.get("country"), "region": d.get("regionName"), "city": d.get("city"), "lat": d.get("lat"),
                   "lon": d.get("lon"), "asn": int(asn) if asn.isdigit() else None, "org": d.get("org"), "isp": d.get("isp"),
                   "tz": d.get("timezone"), "proxy": d.get("proxy"), "hosting": d.get("hosting"), "mobile": d.get("mobile")}
        ctx.enrich({
            "Country": geo["country"], "Region": geo["region"], "Ciudad": geo["city"], "ISP": geo["isp"],
            "Zona horaria": geo["tz"],
            "Proxy/VPN": "Yes" if geo.get("proxy") else None,
            "Hosting/centro de datos": "Yes" if geo.get("hosting") else None,
            "Mobile network": "Yes" if geo.get("mobile") else None,
        })
        loc = ", ".join(x for x in (geo["city"], geo["region"], geo["country"]) if x)
        if loc:
            ctx.add("location", loc, {"_lat": geo["lat"], "_lon": geo["lon"], "Accuracy": "Approximate (city)",
                                      "_links": [["View on map", f"https://www.openstreetmap.org/?mlat={geo['lat']}&mlon={geo['lon']}#map=11/{geo['lat']}/{geo['lon']}"]]},
                    rel="geolocated at", pivot=False)
        if geo["asn"]:
            ctx.add("asn", f"AS{geo['asn']}", {"Organization": geo["org"],
                                               "_links": [["bgp.he.net", f"https://bgp.he.net/AS{geo['asn']}"]]},
                    rel="network", pivot=False)


@register
class InternetDB(Module):
    name = "internetdb"
    title = "Ports and vulnerabilities (InternetDB)"
    description = "Open ports, software, CVEs and hostnames from Shodan's free passive scan."
    inputs = ("ip",)
    sources = ("Shodan InternetDB",)

    async def run(self, ctx):
        _public(ctx)
        st, d = await ctx.get_json(f"https://internetdb.shodan.io/{ctx.value}")
        if st != 200 or not isinstance(d, dict):
            return
        ctx.enrich({
            "Puertos abiertos": d.get("ports"),
            "Software (CPE)": d.get("cpes"),
            "Etiquetas": d.get("tags"),
            "Vulnerabilidades (CVE)": d.get("vulns"),
        })
        for h in (d.get("hostnames") or [])[:30]:
            ctx.add("domain", h, rel="hostname", pivot=False)


@register
class ReverseDns(Module):
    name = "reverse_dns"
    title = "Reverse DNS"
    description = "Hostname linked to the IP (PTR record)."
    inputs = ("ip",)
    sources = ("DNS",)

    async def run(self, ctx):
        for h in await reverse_dns(ctx.value):
            ctx.add("domain", h, {"Role": "PTR"}, rel="reverse DNS", pivot=False)


@register
class ShodanHost(Module):
    name = "shodan_host"
    title = "Shodan"
    description = "Services, banners, organization and operating system seen by Shodan."
    inputs = ("ip",)
    keys = ("shodan",)
    sources = ("Shodan",)

    async def run(self, ctx):
        _public(ctx)
        st, d = await ctx.get_json(f"https://api.shodan.io/shodan/host/{ctx.value}", params={"key": ctx.key("shodan")})
        if st == 404:
            return
        if st != 200 or not isinstance(d, dict):
            ctx.message = (d or {}).get("error", f"Shodan answered {st}") if isinstance(d, dict) else f"Shodan answered {st}"
            return
        services = [f"{s.get('port')}/{s.get('transport')} {s.get('product') or ''} {s.get('version') or ''}".strip()
                    for s in d.get("data") or []]
        ctx.enrich({"Shodan: organization": d.get("org"), "Shodan: SO": d.get("os"), "Shodan: servicios": services,
                    "Shodan: last seen": (d.get("last_update") or "")[:10],
                    "_links": [["Shodan", f"https://www.shodan.io/host/{ctx.value}"]]})
        for dom in d.get("domains") or []:
            ctx.add("domain", dom, rel="domain (Shodan)", pivot=False)


@register
class AbuseIPDB(Module):
    name = "abuseipdb"
    title = "AbuseIPDB"
    description = "Abuse reports (spam, attacks, scans) and confidence score."
    inputs = ("ip",)
    keys = ("abuseipdb",)
    sources = ("AbuseIPDB",)

    async def run(self, ctx):
        _public(ctx)
        st, d = await ctx.get_json(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ctx.value, "maxAgeInDays": 365},
            headers={"Key": ctx.key("abuseipdb"), "Accept": "application/json"},
        )
        data = (d or {}).get("data") if isinstance(d, dict) else None
        if not data:
            ctx.message = f"AbuseIPDB answered {st}"
            return
        ctx.enrich({
            "AbuseIPDB: score": f"{data.get('abuseConfidenceScore')}%",
            "AbuseIPDB: reports (1 year)": data.get("totalReports"),
            "AbuseIPDB: uso": data.get("usageType"),
            "AbuseIPDB: last report": (data.get("lastReportedAt") or "")[:10] or None,
            "Tor node": "Yes" if data.get("isTor") else None,
        })


@register
class GreyNoise(Module):
    name = "greynoise"
    title = "GreyNoise"
    description = "Tells whether the IP mass-scans the Internet or belongs to a known service."
    inputs = ("ip",)
    optional_keys = ("greynoise",)
    sources = ("GreyNoise Community",)

    async def run(self, ctx):
        _public(ctx)
        headers = {"key": ctx.key("greynoise")} if ctx.key("greynoise") else {}
        st, d = await ctx.get_json(f"https://api.greynoise.io/v3/community/{ctx.value}", headers=headers)
        if st == 429:
            raise Skip("GreyNoise limit reached; add a free key in Settings")
        if st not in (200, 404) or not isinstance(d, dict) or "noise" not in d:
            return
        ctx.enrich({
            "GreyNoise: mass scanner": "Yes" if d.get("noise") else "No",
            "GreyNoise: servicio conocido": d.get("name") if d.get("riot") else None,
            "GreyNoise: classification": d.get("classification"),
            "GreyNoise: visto": d.get("last_seen"),
        })
