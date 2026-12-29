from __future__ import annotations

import time
from typing import Any

import networkx as nx

from .db import db
from .graph_intel import activity_heatmap


def build_case_dossier(case_id: int) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise ValueError("Case not found")
    g = db.graph(case_id)
    ents = {e["id"]: e for e in g["entities"]}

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
                return f"{r['label']} (root target)"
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
            rel = edge_labels.get((u, v), "linked")
            parts.append(f"──[{rel}]──▶ {ents[v]['label']}")
        return " ".join(parts)

    # Classify accounts by confidence/verdict
    confirmed_accounts = []
    probable_accounts = []
    for e in g["entities"]:
        if e["type"] != "account":
            continue
        at = e.get("attrs") or {}
        if at.get("_verdict") == "discarded":
            continue
        conf = int(at.get("Confidence") or 0)
        item = {
            "id": e["id"],
            "label": e["label"],
            "url": e["value"],
            "confidence": conf,
            "verdict": at.get("_verdict") or "",
            "signals": (at.get("Signals") or [])[:3],
            "chain": _proof_chain(e["id"]),
        }
        if at.get("_verdict") == "confirmed" or conf >= 70:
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

    # Open leads (pivotable entities that do not have ok runs yet)
    scanned_ids = {r["entity_id"] for r in g["runs"] if r["status"] in ("ok", "empty")}
    open_leads = [
        {"id": e["id"], "type": e["type"], "label": e["label"]}
        for e in g["entities"]
        if e.get("pivot") and e["id"] not in scanned_ids and e["type"] in ("username", "email", "domain", "phone", "rut", "ip", "crypto")
    ][:12]

    hm = activity_heatmap(case_id)

    # Generate an executive Markdown report ready to copy/deliver
    md = [
        f"# Executive Dossier: {case['name']}",
        f"_Generated: {time.strftime('%Y-%m-%d %H:%M')} · {len(g['entities'])} entities · {len(g['edges'])} connections_",
        "",
        "## 1. Initial Target(s)",
    ]
    for r in roots:
        md.append(f"- **{r['type'].upper()}**: `{r['label']}`")

    md.append(f"\n## 2. High-Confidence / Confirmed Identities ({len(confirmed_accounts)})")
    if confirmed_accounts:
        for a in confirmed_accounts[:20]:
            md.append(f"- **{a['label']}** ({a['confidence']}%)\n  - Proof chain: `{a['chain']}`")
            if a["signals"]:
                md.append(f"  - Signals: {'; '.join(a['signals'])}")
    else:
        md.append("- _No accounts with confidence ≥70% yet._")

    if probable_accounts:
        md.append(f"\n## 3. Likely Identities to Verify ({len(probable_accounts)})")
        for a in probable_accounts[:15]:
            md.append(f"- **{a['label']}** ({a['confidence']}%) — `{a['chain']}`")

    if orgs_persons:
        md.append(f"\n## 4. Linked Key Data ({len(orgs_persons)})")
        for x in orgs_persons[:20]:
            md.append(f"- **[{x['type']}] {x['label']}** — `{x['chain']}`")

    md.append("\n## 5. Geographic and Time Footprint")
    if hm.get("total_events"):
        off = hm.get("estimated_utc_offset")
        off_str = f"UTC{off:+d}" if isinstance(off, int) else "N/A"
        md.append(f"- **Time pattern**: {hm['total_events']} time stamps · Est. sleep: `{hm['sleep_window_utc']}` · Likely zone: **{off_str}**")
    for loc in locations[:15]:
        md.append(f"- 📍 **{loc['label']}** — `{loc['chain']}`")

    if breaches:
        md.append(f"\n## 6. Breach Exposure ({len(breaches)})")
        for b in breaches[:15]:
            md.append(f"- ⚠️ **{b['label']}** — `{b['chain']}`")

    if open_leads:
        md.append(f"\n## 7. Open Leads Pending Investigation ({len(open_leads)})")
        for ld in open_leads:
            md.append(f"- 🔍 `[{ld['type']}]` **{ld['label']}**")

    if case.get("notes"):
        md.append("\n## 8. Analyst Notes\n" + case["notes"])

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
