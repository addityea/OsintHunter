"""Chilean data sources and types: RUT, vehicle plates and NIC Chile (.cl) WHOIS."""
import html
import re

from .base import Module, register

# ---------------------------------------------------------------- RUT


def rut_dv(num: int) -> str:
    s, m = 0, 2
    for d in reversed(str(num)):
        s += int(d) * m
        m = 2 if m == 7 else m + 1
    r = 11 - s % 11
    return {11: "0", 10: "K"}.get(r, str(r))


def rut_parts(value: str) -> tuple[int, str] | None:
    v = re.sub(r"[.\s]", "", value or "").upper()
    m = re.fullmatch(r"(\d{6,9})-?([\dK])", v)
    return (int(m.group(1)), m.group(2)) if m else None


def rut_fmt(num: int, dv: str) -> str:
    return f"{num:,}".replace(",", ".") + f"-{dv}"


def rut_valid(value: str) -> bool:
    p = rut_parts(value)
    return bool(p) and rut_dv(p[0]) == p[1]


# hyphen required: without it too many numbers pass as a RUT
RUT_TEXT_RE = re.compile(r"(?<![\d.\-])(\d{1,2}\.\d{3}\.\d{3}|\d{7,8})\s?-\s?([\dkK])(?![\w])")


def find_ruts(text: str, limit: int = 40) -> list[tuple[str, str]]:
    """[(formatted RUT, context)] for the valid RUTs found in a text."""
    out: dict[str, str] = {}
    for m in RUT_TEXT_RE.finditer(text or ""):
        num = int(m.group(1).replace(".", ""))
        dv = m.group(2).upper()
        if num < 1_000_000 or rut_dv(num) != dv:
            continue
        rut = rut_fmt(num, dv)
        if rut not in out:
            ctx = " ".join(text[max(0, m.start() - 70):m.end() + 40].split())
            out[rut] = ctx
        if len(out) >= limit:
            break
    return list(out.items())


def rut_kind(num: int) -> str:
    if 60_000_000 <= num < 62_000_000:
        return "Legal entity: likely a public body or agency"
    if num >= 50_000_000:
        return "Legal entity (company, partnership or organization)"
    return "Natural person"


@register
class RutInfo(Module):
    name = "rut_info"
    title = "Chilean RUT"
    description = ("Validates the check digit, says whether it is a natural or a legal person and prepares the lookups "
                   "on SII, Registro de Empresas, Poder Judicial, Mercado Público and other official sources")
    inputs = ("rut",)
    sources = ("Local",)
    auto = True

    async def run(self, ctx):
        p = rut_parts(ctx.value)
        if not p:
            ctx.message = "Not formatted as a RUT"
            return
        num, dv = p
        good = rut_dv(num)
        if good != dv:
            ctx.enrich({"Check digit": f"Invalid: for {num} the correct digit is {good}"})
            ctx.message = f"Invalid check digit (should be {good})"
            return
        plain = f"{num}-{dv}"
        split = [["RUT without check digit", str(num)], ["Check digit", dv]]
        links = [
            ["SII · third-party tax situation (name or legal name, activities)", "https://zeus.sii.cl/cvc/stc/stc.html", split],
            ["Registro de Empresas y Sociedades", "https://www.registrodeempresasysociedades.cl/", [["RUT", plain]]],
            ["Poder Judicial · unified case lookup", "https://oficinajudicialvirtual.pjud.cl/indexN.php", split],
            ["Mercado Público (government vendors)", "https://www.mercadopublico.cl/Home", [["RUT", rut_fmt(num, dv)]]],
        ]
        if num >= 50_000_000:
            links.append(["CMF · supervised entities", "https://www.cmfchile.cl/portal/principal/613/w3-channel.html",
                          [["RUT without check digit", str(num)]]])
        ctx.enrich({
            "Check digit": "Valid",
            "Type": rut_kind(num),
            "Ways to write it": [rut_fmt(num, dv), plain, f"{num}{dv}", str(num)],
            "_links": links,
        })
        ctx.found += 1


# ---------------------------------------------------------------- plates

PLATE_LETTERS = "BCDFGHJKLPRSTVWXYZ"
PLATE_NEW = re.compile(rf"^[{PLATE_LETTERS}]{{4}}\d{{2}}$")
PLATE_OLD = re.compile(r"^[A-Z]{2}\d{4}$")
PLATE_MOTO_NEW = re.compile(rf"^[{PLATE_LETTERS}]{{3}}\d{{2}}$")
PLATE_MOTO_OLD = re.compile(r"^[A-Z]{2}\d{3}$")


def plate_clean(value: str) -> str:
    return re.sub(r"[\s.\-·•]", "", value or "").upper()


def plate_kind(value: str) -> str | None:
    p = plate_clean(value)
    if PLATE_NEW.match(p):
        return "Vehicle, new format (since 2007): 4 letters and 2 digits"
    if PLATE_OLD.match(p):
        return "Vehicle, old format (before 2007): 2 letters and 4 digits"
    if PLATE_MOTO_NEW.match(p):
        return "Motorcycle, new format: 3 letters and 2 digits"
    if PLATE_MOTO_OLD.match(p):
        return "Motorcycle, old format: 2 letters and 3 digits"
    return None


def plate_display(value: str) -> str:
    p = plate_clean(value)
    if PLATE_NEW.match(p):
        return f"{p[:2]}·{p[2:4]}·{p[4:]}"
    if PLATE_OLD.match(p):
        return f"{p[:2]}·{p[2:]}"
    return f"{p[:-2]}·{p[-2:]}" if len(p) > 3 else p


@register
class PlateInfo(Module):
    name = "plate_info"
    title = "Vehicle plate (Chile)"
    description = ("Recognizes the plate format and prepares the official lookups (theft report, unpaid fines, "
                   "annotations certificate) and searches on classifieds and social media")
    inputs = ("plate",)
    sources = ("Local",)
    auto = True

    async def run(self, ctx):
        kind = plate_kind(ctx.value)
        if not kind:
            ctx.message = "Does not match any Chilean plate format"
            return
        fill = [["Plate", plate_clean(ctx.value)]]
        ctx.enrich({
            "Format": kind,
            "Written as": plate_display(ctx.value),
            "_links": [
                ["Autoseguro · theft report (encargo por robo)?", "https://www.autoseguro.gob.cl/", fill],
                ["Registro Civil · unpaid traffic fines", "https://consultamultas.srcei.cl/ConsultaMultas/", fill],
                ["Registro Civil · current annotations certificate (owner; paid)", "https://www.registrocivil.cl/principal/servicios-en-linea", fill],
            ],
        })
        ctx.found += 1


# ---------------------------------------------------------------- NIC Chile

NIC_FIELD = re.compile(r"<b>\s*([^<:]+?)\s*:\s*</b>\s*</div>\s*<div[^>]*>(.*?)</div>", re.DOTALL | re.IGNORECASE)


def _nic_text(s: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", s)).split())


def clean_holder(s: str) -> str:
    """«Servicio Nacional del Consumidor (SERNAC) (SERVICIO NACIONAL DEL CONSUMIDOR)» -> without the uppercase repetition."""
    m = re.match(r"^(.*\S)\s*\(([^()]*)\)$", s)
    if m and m.group(2).isupper() and m.group(2).lower() in m.group(1).lower():
        return m.group(1).strip()
    return s


@register
class NicChile(Module):
    name = "nic_chile"
    title = "WHOIS .cl (NIC Chile)"
    description = "Registrant of the .cl domain (person or organization), registrar agent, dates and DNS servers"
    inputs = ("domain",)
    sources = ("nic.cl",)

    def applies(self, entity: dict) -> bool:
        return entity["type"] == "domain" and entity["value"].lower().endswith(".cl")

    async def run(self, ctx):
        from .documents import classify_author

        d = ctx.value.lower()
        r = await ctx.http.get("https://www.nic.cl/registry/Whois.do", params={"d": d}, timeout=25)
        if r.status_code != 200:
            raise RuntimeError(f"NIC Chile returned {r.status_code}")
        fields: dict[str, list[str]] = {}
        for label, val in NIC_FIELD.findall(r.text):
            fields.setdefault(_nic_text(label), []).append(_nic_text(val))
        if not fields.get("Titular"):
            ctx.message = "Domain not registered at NIC Chile" if "no existe" in r.text.lower() or "disponible" in r.text.lower() else "NIC Chile returned no registrant"
            return
        holder = clean_holder(fields["Titular"][0])
        first = lambda k: (fields.get(k) or [None])[0]
        ctx.enrich({
            "Registrant (NIC Chile)": holder,
            "Registrar agent": first("Agente Registrador"),
            "Created (NIC Chile)": first("Fecha de creación"),
            "Last modified (NIC Chile)": first("Fecha de última modificación"),
            "Expires (NIC Chile)": first("Fecha de expiración"),
            "DNS servers (NIC Chile)": fields.get("Servidor de Nombre"),
            "_links": [["NIC Chile record", f"https://www.nic.cl/registry/Whois.do?d={d}"],
                       ["Other .cl domains containing the name («Contenga» option)", "https://www.nic.cl/registry/BuscarDominio.do",
                        [["Name", d.removesuffix(".cl").split(".")[-1]]]]],
        })
        kind = classify_author(holder)
        etype = "person" if kind and kind[0] == "person" else "organization"
        ctx.add(etype, kind[1] if kind and kind[0] == "person" else holder,
                {"Role": "Registrant of the .cl domain"}, rel="registrant (NIC Chile)", pivot=False)
        ctx.found += 1
