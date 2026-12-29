import io
import os
import tempfile
import unittest
import zipfile

os.environ.setdefault("OSINT_DATA_DIR", tempfile.mkdtemp(prefix="osint_lab_test_"))

from PIL import Image, ImageDraw

from app.db import db
from app.forensics_doc import (
    diff_documents,
    inspect_document_forensics,
    stylometry_analyze,
)
from app.forensics_img import analyze_image_forensics
from app.geoint import chronolocate_solar, chronolocate_year_dates, solar_position
from app.intel_advanced import (
    analyze_copresence,
    analyze_financial_csv,
    evaluate_ach,
    find_fuzzy_duplicates,
)
from app.opsec import (
    decrypt_case_vault,
    encrypt_case_vault,
    export_redacted_case,
    scan_case_with_rules,
)


class LabForensicsTests(unittest.TestCase):
    def test_image_provenance_c2pa_and_ai_markers(self):
        from PIL import PngImagePlugin

        xmp = (
            '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description xmlns:crs="http://ns.adobe.com/camera-raw-settings/1.0/" crs:claim_generator_alt="Firefly Image 3"/>'
            '</rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
        )
        im = Image.new("RGB", (64, 64), (10, 30, 50))
        buf = io.BytesIO()
        info = PngImagePlugin.PngInfo()
        info.add_text("XML:com.adobe.xmp", xmp)
        info.add_text("openai/parameters", '{"model":"gpt-image-1"}')
        im.save(buf, "PNG", pnginfo=info)
        res = analyze_image_forensics(buf.getvalue(), "t.png")
        self.assertTrue(res["provenance"]["c2pa_present"])
        self.assertEqual(res["provenance"]["claim_generator"], "Firefly Image 3")
        self.assertIn("Adobe Firefly", res["provenance"]["ai_markers"])
        self.assertIn("OpenAI image API", res["provenance"]["ai_markers"])

        clean = io.BytesIO()
        Image.new("RGB", (64, 64), (10, 30, 50)).save(clean, "PNG")
        res2 = analyze_image_forensics(clean.getvalue(), "clean.png")
        self.assertFalse(res2["provenance"]["c2pa_present"])
        self.assertEqual(res2["provenance"]["ai_markers"], [])

    def test_yaml_plugins_registered(self):
        from app.modules.base import REGISTRY
        from app.modules.yaml_plugins import load_yaml_plugins

        load_yaml_plugins()
        for name in ("keybase_profile", "gitlab_profile", "bluesky_profile"):
            self.assertIn(name, REGISTRY)
            self.assertIn("username", REGISTRY[name].inputs)

    def test_image_forensics_ela_clone_and_stego(self):
        im = Image.new("RGB", (320, 240), (40, 45, 50))
        d = ImageDraw.Draw(im)
        # Create a rich texture and clone it exactly to another spot (copy-move)
        for y in range(20, 84, 4):
            for x in range(20, 84, 4):
                c = ((x * 7 + y * 13) % 200) + 30
                d.rectangle([x, y, x + 3, y + 3], fill=(c, (c * 2) % 255, 180))
        patch = im.crop((20, 20, 84, 84))
        im.paste(patch, (180, 120))

        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=85)
        raw = buf.getvalue() + b"SECRET_PAYLOAD_AFTER_EOF_12345"

        res = analyze_image_forensics(raw, "evidence.jpg", ela_quality=90)
        self.assertTrue(res["ela"]["image"].startswith("data:image/png;base64,"))
        self.assertTrue(res["noise"]["image"].startswith("data:image/png;base64,"))
        self.assertTrue(res["luminance_gradient"].startswith("data:image/png;base64,"))
        self.assertGreater(res["clone"]["clusters"], 0)
        self.assertEqual(res["binary"]["trailing_bytes"], len(b"SECRET_PAYLOAD_AFTER_EOF_12345"))
        self.assertIn("SECRET_PAYLOAD_AFTER_EOF_12345", res["binary"]["trailing_strings"])

    def test_document_forensics_diff_and_stylometry(self):
        # DOCX with text deleted via Tracked Changes and a leaked local path
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("docProps/core.xml", '<cp:coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:creator>Juan</dc:creator><cp:lastModifiedBy>Pedro</cp:lastModifiedBy></cp:coreProperties>')
            zf.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:del w:author="Juan"><w:r><w:delText>MONTO ORIGINAL OCULTO 9999</w:delText></w:r></w:del></w:p></w:body></w:document>')
            zf.writestr("word/_rels/document.xml.rels", '<Relationships><Relationship Target="file:///C:\\Users\\juan_sospechoso\\Desktop\\secreto.docx"/></Relationships>')
        fdoc = inspect_document_forensics("contrato.docx", zbuf.getvalue())
        self.assertTrue(any("MONTO ORIGINAL OCULTO 9999" in x for x in fdoc["deleted_tracked_text"]))
        self.assertTrue(any("juan_sospechoso" in p for p in fdoc["leaked_paths"]))

        # Diff with altered figures
        diff = diff_documents("v1.txt", b"Contrato por 1.500.000 pesos el 2026-01-10", "v2.txt", b"Contrato por 9.500.000 pesos el 2026-01-10")
        self.assertIn("1.500.000", diff["changed_numbers"]["only_in_a"])
        self.assertIn("9.500.000", diff["changed_numbers"]["only_in_b"])

        # Stylometry
        a_style = "Hola!! Como estas?? Yo siempre pienso que la verdad sale a la luz... pero bueno, hay que esperar porque todo llega cuando corresponde!! 😊"
        b_style = "En consecuencia, resulta pertinente señalar que los antecedentes técnicos permiten verificar la consistencia documental conforme a los criterios establecidos."
        unk = "Mira!! Yo creo que la verdad siempre sale a la luz... pero bueno, hay que tener paciencia porque todo llega!! 😊"
        st = stylometry_analyze(unk, [{"name": "Author A", "text": a_style}, {"name": "Author B", "text": b_style}])
        self.assertEqual(st["ranking"][0]["name"], "Author A")

    def test_geoint_solar_chronolocation(self):
        import datetime as dt
        # Santiago, Chile at 15:00 local (18:00 UTC) on 2026-11-20
        az, el = solar_position(-33.4489, -70.6693, dt.datetime(2026, 11, 20, 18, 0))
        self.assertGreater(el, 40.0)
        sh_az = (az + 180.0) % 360.0
        import math
        sh_ratio = 1.0 / math.tan(math.radians(el))
        res = chronolocate_solar(-33.4489, -70.6693, "2026-11-20", tz_offset=-3.0, shadow_azimuth=sh_az, shadow_ratio=sh_ratio)
        self.assertEqual(res["best_time_matches"][0]["local_time"], "15:00")
        yr = chronolocate_year_dates(-33.4489, -70.6693, "15:00", tz_offset=-3.0, shadow_azimuth=sh_az, shadow_ratio=sh_ratio, year=2026)
        self.assertGreater(len(yr["best_dates"]), 0)

    def test_ach_finint_fuzzy_and_copresence(self):
        # ACH
        ach = {
            "hypotheses": [{"id": "H1", "title": "Same person"}, {"id": "H2", "title": "Namesake"}],
            "evidences": [
                {"id": "E1", "text": "Same original photo", "credibility": 3},
                {"id": "E2", "text": "Same alias", "credibility": 1},
            ],
            "ratings": {"E1": {"H1": "++", "H2": "--"}, "E2": {"H1": "+", "H2": "+"}},
        }
        ev = evaluate_ach(ach)
        self.assertEqual(ev["leading_hypothesis"]["id"], "H1")
        self.assertEqual(ev["decisive_evidence"][0]["id"], "E1")

        # FININT CSV: cycle + smurfing + mule
        csv_data = (
            "from,to,amount,date\n"
            "Alfa,Beta,9500,2026-05-01\n"
            "Alfa,Beta,9400,2026-05-02\n"
            "Alfa,Beta,9600,2026-05-03\n"
            "Beta,Gamma,28000,2026-05-04\n"
            "Gamma,Alfa,27500,2026-05-05\n"
        )
        fin = analyze_financial_csv(csv_data, smurf_threshold=10000.0)
        self.assertGreaterEqual(fin["summary"]["cycles_found"], 1)
        self.assertGreaterEqual(fin["summary"]["smurfing_alerts"], 1)
        self.assertGreaterEqual(fin["summary"]["mule_candidates"], 1)

        # Fuzzy + co-presence in DB
        c = db.create_case("Intel Test Case")
        db.upsert_entity(c["id"], "organization", "Inversiones Los Robles SpA", {"Registered": "2026-06-10 10:00"})
        db.upsert_entity(c["id"], "organization", "Inversiones Los Roblez Ltda", {"Registered": "2026-06-10 14:00"})
        l1, _ = db.upsert_entity(c["id"], "location", "Valparaiso Centro", {"_lat": -33.0472, "_lon": -71.6127})
        l2, _ = db.upsert_entity(c["id"], "location", "Vina del Mar", {"_lat": -33.0245, "_lon": -71.5518})
        a1, _ = db.upsert_entity(c["id"], "account", "https://example.com/u1", {"Platform": "X", "Username": "u1"})
        a2, _ = db.upsert_entity(c["id"], "account", "https://example.com/u2", {"Platform": "IG", "Username": "u2"})
        db.add_edge(c["id"], a1["id"], l1["id"], "located at", "test")
        db.add_edge(c["id"], a2["id"], l2["id"], "located at", "test")

        fuz = find_fuzzy_duplicates(c["id"], threshold=0.75)
        self.assertGreaterEqual(fuz["total"], 1)
        cop = analyze_copresence(c["id"], window_hours=24, radius_km=20)
        self.assertGreaterEqual(len(cop["spatial_coincidences"]), 1)
        self.assertGreaterEqual(len(cop["temporal_coincidences"]), 1)

    def test_opsec_redact_vault_and_rules(self):
        c = db.create_case("Juan Secret Case")
        db.upsert_entity(c["id"], "person", "Juan Perez Soto", {"Note": "Contact juan@secreto.example"})
        db.upsert_entity(c["id"], "email", "juan@secreto.example", {})
        db.update_case(c["id"], notes="Urgent transfer to Banco Patagonia")

        # Redaction
        red = export_redacted_case(c["id"])
        self.assertNotIn("juan@secreto.example", red["redacted_markdown"])
        self.assertIn("[EMAIL-1]", red["redacted_markdown"])

        # AES-256-GCM Vault
        blob, fname = encrypt_case_vault(c["id"], "ClaveMaestra2026!")
        self.assertTrue(fname.endswith(".osintenc"))
        with self.assertRaises(ValueError):
            decrypt_case_vault(blob, "ClaveIncorrecta")
        dec = decrypt_case_vault(blob, "ClaveMaestra2026!")
        self.assertIn("(decrypted)", dec["name"])

        # Custom Rules Engine
        rule = db.add_opsec_rule("Bank alert", "Banco Patagonia", kind="keyword", severity="alta")
        scan = scan_case_with_rules(c["id"])
        self.assertGreaterEqual(scan["total_hits"], 1)
        db.delete_opsec_rule(rule["id"])

    def test_carbon_id_decoder_and_dossier(self):
        from app.dossier import build_case_dossier
        from app.forensics_ids import decode_forensic_id

        # Discord Snowflake -> 2016-04-30
        d1 = decode_forensic_id("175928847299117063")
        self.assertTrue(any("Discord" in f["kind"] and "2016-04-30" in f.get("timestamp_utc", "") for f in d1["findings"]))

        # UUIDv1 -> MAC address extraction
        d2 = decode_forensic_id("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
        self.assertEqual(d2["findings"][0]["mac_address"], "00:c0:4f:d4:30:c8")

        # MongoDB ObjectId -> 2012-10-17
        d3 = decode_forensic_id("507f1f77bcf86cd799439011")
        self.assertIn("2012-10-17", d3["findings"][0]["timestamp_utc"])

        # Dossier with proof chain
        c = db.create_case("Dossier Case")
        u, _ = db.upsert_entity(c["id"], "username", "nyxaluna", {}, root=True)
        g, _ = db.upsert_entity(c["id"], "account", "https://github.com/nyxaluna", {"Platform": "GitHub", "Confidence": 85})
        ig, _ = db.upsert_entity(c["id"], "account", "https://instagram.com/nyxa.lun4", {"Platform": "Instagram", "Confidence": 92})
        db.add_edge(c["id"], u["id"], g["id"], "account", "test")
        db.add_edge(c["id"], g["id"], ig["id"], "same profile photo", "test")

        dos = build_case_dossier(c["id"])
        self.assertEqual(len(dos["confirmed_accounts"]), 2)
        ig_item = next(a for a in dos["confirmed_accounts"] if "Instagram" in a["label"])
        self.assertIn("──[same profile photo]──▶", ig_item["chain"])


if __name__ == "__main__":
    unittest.main()
