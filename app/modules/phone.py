import phonenumbers
from phonenumbers import carrier, geocoder, timezone
from phonenumbers.phonenumberutil import NumberParseException, PhoneNumberType

from .base import Module, Skip, register

TYPE_NAMES = {
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE: "Landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Landline or mobile",
    PhoneNumberType.TOLL_FREE: "Toll-free",
    PhoneNumberType.PREMIUM_RATE: "Premium rate",
    PhoneNumberType.SHARED_COST: "Shared cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Personal number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "Voicemail",
}


def parse(ctx) -> phonenumbers.PhoneNumber:
    region = (ctx.settings.get("default_region") or "").upper() or None
    raw = ctx.value
    try:
        return phonenumbers.parse(raw, None if raw.startswith("+") else region)
    except NumberParseException as e:
        raise Skip(
            "Couldn't parse the number. Write it with the international prefix (+34…, +54…) "
            "or set your default country in Settings."
        ) from e


@register
class PhoneInfo(Module):
    name = "phone_info"
    title = "Phone analysis"
    description = "Country, region, original carrier, line type and time zone (offline, Google libphonenumber database)."
    inputs = ("phone",)
    sources = ("libphonenumber",)

    async def run(self, ctx):
        n = parse(ctx)
        e164 = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        region = phonenumbers.region_code_for_number(n)
        country = geocoder.country_name_for_number(n, "en")
        place = geocoder.description_for_number(n, "en")
        ctx.enrich({
            "Valid": "Yes" if phonenumbers.is_valid_number(n) else "No (possible format but unassigned)",
            "E.164": e164,
            "International": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "National": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL),
            "Country": f"{country} ({region})" if country else region,
            "Area": place if place and place != country else None,
            "Original carrier": carrier.name_for_number(n, "en") or None,
            "Line type": TYPE_NAMES.get(phonenumbers.number_type(n), "Unknown"),
            "Time zone": list(timezone.time_zones_for_number(n)) or None,
            "_links": [
                ["WhatsApp", f"https://wa.me/{digits}"],
                ["Telegram", f"https://t.me/+{digits}"],
                ["Search on Google", f'https://www.google.com/search?q="{e164}" OR "{digits}"'],
                ["Sync.me", f"https://sync.me/search/?number={digits}"],
            ],
        })
        loc = ", ".join(x for x in (place if place != country else None, country) if x)
        if loc:
            ctx.add("location", loc, rel="prefix location", pivot=False)


@register
class Numverify(Module):
    name = "numverify"
    title = "Numverify"
    description = "Online validation of the number and current carrier."
    inputs = ("phone",)
    keys = ("numverify",)
    sources = ("Numverify",)

    async def run(self, ctx):
        n = parse(ctx)
        e164 = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
        st, d = await ctx.get_json(
            "http://apilayer.net/api/validate", params={"access_key": ctx.key("numverify"), "number": e164.lstrip("+")}
        )
        if not isinstance(d, dict) or d.get("error"):
            ctx.message = str((d or {}).get("error", {}).get("info", f"Response {st}"))
            return
        ctx.enrich({
            "Numverify: valid": d.get("valid"),
            "Numverify: carrier": d.get("carrier"),
            "Numverify: type": d.get("line_type"),
            "Numverify: location": d.get("location"),
        })
