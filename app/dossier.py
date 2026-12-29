from __future__ import annotations

import time
from typing import Any

import networkx as nx

from .config import settings
from .db import db
from .graph_intel import activity_heatmap

# EN names for graph edge labels (stored in Spanish); used when settings lang == "en"
EN_REL = {
    "usuario": "user",
    "enlaza a": "links to",
    "cuenta": "account",
    "perfil": "profile",
    "aparece en": "appears in",
    "web oficial": "official web",
    "visto en (URLScan)": "seen in (URLScan)",
    "usuario en metadatos": "user in metadata",
    "ubicación del prefijo": "prefix location",
    "ubicación declarada": "declared location",
    "transacción ETH": "ETH transaction",
    "titular (NIC Chile)": "registrant (NIC Chile)",
    "subdominio": "subdomain",
    "servidor": "server",
    "resuelve a": "resolves to",
    "registrado en": "registered at",
    "redirige a": "redirects to",
    "red": "network",
    "red social en la web": "social network on web",
    "razón social": "legal name",
    "publicado en": "published at",
    "propiedad declarada (InfoProbidad)": "declared property (InfoProbidad)",
    "posible usuario": "possible user",
    "posible perfil (nombre completo)": "possible profile (full name)",
    "nombre": "name",
    "nombre de host": "hostname",
    "mismo servidor": "same server",
    "mismo nombre (InfoProbidad)": "same name (InfoProbidad)",
    "misma clave SSH": "same SSH key",
    "miembro de": "member of",
    "mencionado en Tor": "mentioned on Tor",
    "lugar de nacimiento": "birthplace",
    "invitación de Discord": "Discord invite",
    "invitación creada por": "invite created by",
    "institución (ORCID)": "institution (ORCID)",
    "histórico": "historical",
    "geolocalizada en": "geolocated at",
    "foto tomada en": "photo taken at",
    "empresa en metadatos": "company in metadata",
    "empresa con su nombre": "company by name",
    "email en metadatos": "email in metadata",
    "email en la web": "email on web",
    "email en ORCID": "email on ORCID",
    "dominio": "domain",
    "dominio (Shodan)": "domain (Shodan)",
    "cónyuge (InfoProbidad)": "spouse (InfoProbidad)",
    "cuenta oficial": "official account",
    "comprometido en": "breached at",
    "autor de documentos": "document author",
    "archivada": "archived",
    "alojada en": "hosted at",
    "afiliación académica": "academic affiliation",
    "RUT en la web": "RUT on web",
    "RUT en documentos": "RUT in documents",
    "DNS inverso": "reverse DNS",
    "relacionado": "related",
    "vinculado": "linked",
    "menciona": "mentions",
    "remitente": "sender",
    "destinatario": "recipient",
    "salto Received": "Received hop",
    "tomada en": "taken at",
    "búsqueda inversa": "reverse search",
    "misma foto de perfil": "same profile photo",
    "mención": "mention",
}


def build_case_dossier(case_id: int) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise ValueError("Caso no encontrado")
    g = db.graph(case_id)
    ents = {e["id"]: e for e in g["entities"]}
    en = (settings.get("lang") or "en") == "en"

    def _rel(label: str) -> str:
        return EN_REL.get(label, label) if en else label

    def _L(es: str, english: str) -> str:
        return english if en else es

    G = nx.Graph()
    edge_labels: dict[tuple[str, str], str] = {}
    for eid in ents:
        G.add_node(eid)
    for ed in g["edges"]:
        s, d = ed["src"], ed["dst"]
        if s in ents and d in ents:
            G.add_edge(s, d)
            edge_labels[(s, d)] = ed["label"]
            edge_labels[(d, s)] = ed["label"]

    roots = [e for e in g["entities"] if e.get("root")]
    if not roots and g["entities"]:
        roots = [g["entities"][0]]

    def _proof_chain(target_id: str) -> str:
        best_path = None
        for r in roots:
            if r["id"] == target_id:
                return f"{r['label']} {_L('(objetivo raíz)', '(root target)')}"
            if r["id"] in G and target_id in G:
                try:
                    p = nx.shortest_path(G, r["id"], target_id)
                    if best_path is None or len(p) < len(best_path):
                        best_path = p
                except nx.NetworkXNoPath:
                    pass
        if not best_path:
            return ents[target_id]["label"]
        parts = [ents[best_path[0]]["label"]]
        for i in range(len(best_path) - 1):
            u, v = best_path[i], best_path[i + 1]
            rel = _rel(edge_labels.get((u, v), "vinculado"))
            parts.append(f"──[{rel}]──▶ {ents[v]['label']}")
        return " ".join(parts)

    # Clasificación de cuentas por confianza/veredicto
    confirmed_accounts = []
    probable_accounts = []
    for e in g["entities"]:
        if e["type"] != "account":
            continue
        at = e.get("attrs") or {}
        if at.get("_verdict") == "descartada":
            continue
        conf = int(at.get("Confianza") or 0)
        item = {
            "id": e["id"],
            "label": e["label"],
            "url": e["value"],
            "confidence": conf,
            "verdict": at.get("_verdict") or "",
            "signals": (at.get("Señales") or [])[:3],
            "chain": _proof_chain(e["id"]),
        }
        if at.get("_verdict") == "confirmada" or conf >= 70:
            confirmed_accounts.append(item)
        elif conf >= 40:
            probable_accounts.append(item)

    confirmed_accounts.sort(key=lambda x: -x["confidence"])
    probable_accounts.sort(key=lambda x: -x["confidence"])

    locations = [
        {"id": e["id"], "label": e["label"], "chain": _proof_chain(e["id"])}
        for e in g["entities"]
        if e["type"] == "location"
    ]
    breaches = [
        {"id": e["id"], "label": e["label"], "attrs": e.get("attrs") or {}, "chain": _proof_chain(e["id"])}
        for e in g["entities"]
        if e["type"] == "breach"
    ]
    orgs_persons = [
        {"id": e["id"], "type": e["type"], "label": e["label"], "chain": _proof_chain(e["id"])}
        for e in g["entities"]
        if e["type"] in ("person", "organization", "rut", "email", "phone", "domain") and not e.get("root")
    ]

    # Pistas abiertas (entidades pivotables que aún no tienen ejecuciones ok)
    scanned_ids = {r["entity_id"] for r in g["runs"] if r["status"] in ("ok", "empty")}
    open_leads = [
        {"id": e["id"], "type": e["type"], "label": e["label"]}
        for e in g["entities"]
        if e.get("pivot") and e["id"] not in scanned_ids and e["type"] in ("username", "email", "domain", "phone", "rut", "ip", "crypto")
    ][:12]

    hm = activity_heatmap(case_id)

    # Generar Markdown ejecutivo listo para copiar/entregar
    md = [
        f"# {_L('Dossier Ejecutivo', 'Executive Dossier')}: {case['name']}",
        f"_{_L('Generado', 'Generated')}: {time.strftime('%Y-%m-%d %H:%M')} · {len(g['entities'])} {_L('entidades', 'entities')} · {len(g['edges'])} {_L('conexiones', 'connections')}_",
        "",
        f"## 1. {_L('Objetivo(s) Iniciales', 'Initial Target(s)')}",
    ]
    for r in roots:
        md.append(f"- **{r['type'].upper()}**: `{r['label']}`")

    md.append(f"\n## 2. {_L('Identidades de Alta Confianza / Confirmadas', 'High-Confidence / Confirmed Identities')} ({len(confirmed_accounts)})")
    if confirmed_accounts:
        for a in confirmed_accounts[:20]:
            md.append(f"- **{a['label']}** ({a['confidence']}%)\n  - {_L('Cadena de prueba', 'Proof chain')}: `{a['chain']}`")
            if a["signals"]:
                md.append(f"  - {_L('Señales', 'Signals')}: {'; '.join(a['signals'])}")
    else:
        md.append(f"- {_L('_Sin cuentas de confianza ≥70% todavía._', '_No accounts with confidence ≥70% yet._')}")

    if probable_accounts:
        md.append(f"\n## 3. {_L('Identidades Probables a Verificar', 'Likely Identities to Verify')} ({len(probable_accounts)})")
        for a in probable_accounts[:15]:
            md.append(f"- **{a['label']}** ({a['confidence']}%) — `{a['chain']}`")

    if orgs_persons:
        md.append(f"\n## 4. {_L('Datos Clave Vinculados', 'Linked Key Data')} ({len(orgs_persons)})")
        for x in orgs_persons[:20]:
            md.append(f"- **[{x['type']}] {x['label']}** — `{x['chain']}`")

    md.append(f"\n## 5. {_L('Huella Geográfica y Horaria', 'Geographic and Time Footprint')}")
    if hm.get("total_events"):
        off = hm.get("estimated_utc_offset")
        off_str = f"UTC{off:+d}" if isinstance(off, int) else _L("N/D", "N/A")
        md.append(f"- **{_L('Patrón horario', 'Time pattern')}**: {hm['total_events']} {_L('marcas temporales', 'time stamps')} · {_L('Sueño est.', 'Est. sleep')}: `{hm['sleep_window_utc']}` · {_L('Zona probable', 'Likely zone')}: **{off_str}**")
    for loc in locations[:15]:
        md.append(f"- 📍 **{loc['label']}** — `{loc['chain']}`")

    if breaches:
        md.append(f"\n## 6. {_L('Exposición en Filtraciones', 'Breach Exposure')} ({len(breaches)})")
        for b in breaches[:15]:
            md.append(f"- ⚠️ **{b['label']}** — `{b['chain']}`")

    if open_leads:
        md.append(f"\n## 7. {_L('Pistas Abiertas Pendientes de Investigar', 'Open Leads Pending Investigation')} ({len(open_leads)})")
        for ld in open_leads:
            md.append(f"- 🔍 `[{ld['type']}]` **{ld['label']}**")

    if case.get("notes"):
        md.append(f"\n## 8. {_L('Notas del Analista', 'Analyst Notes')}\n" + case["notes"])

    return {
        "case_name": case["name"],
        "roots": [{"id": r["id"], "type": r["type"], "label": r["label"]} for r in roots],
        "confirmed_accounts": confirmed_accounts,
        "probable_accounts": probable_accounts,
        "key_entities": orgs_persons[:25],
        "locations": locations,
        "breaches": breaches,
        "open_leads": open_leads,
        "heatmap": hm,
        "markdown": "\n".join(md),
    }
