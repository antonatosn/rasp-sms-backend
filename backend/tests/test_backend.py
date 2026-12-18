from datetime import datetime
import tempfile
import os

os.environ.setdefault("DISABLE_MODEM_WORKERS", "1")

from fastapi.testclient import TestClient
import psycopg
import pytest

from app.config import settings
from app.main import app
from app.services.multipart import assemble_inbox_rows, estimate_sms_parts, parse_udh, to_gsm7_translit
from app.services.send_service import normalize_destination
from scripts.import_spool import import_all_spools, parse_spool_dir


def test_estimate_sms_parts_gsm7_and_ucs2():
    res_empty = estimate_sms_parts("")
    assert res_empty["encoding"] == "GSM-7"
    assert res_empty["parts"] == 1

    res_ascii = estimate_sms_parts("Hello world")
    assert res_ascii["encoding"] == "GSM-7"
    assert res_ascii["parts"] == 1
    assert res_ascii["length"] == 11

    res_long_ascii = estimate_sms_parts("A" * 161)
    assert res_long_ascii["encoding"] == "GSM-7"
    assert res_long_ascii["parts"] == 2
    assert res_long_ascii["per_part"] == 153

    # Extended characters with gsm7_translit=True convert to GSM 03.38 capitals (160 chars single part)
    res_translit_gsm7 = estimate_sms_parts("Καλημέρα σας", gsm7_translit=True)
    assert res_translit_gsm7["encoding"] == "GSM-7"
    assert res_translit_gsm7["parts"] == 1
    assert res_translit_gsm7["effective_text"] == "KAΛHMEPA ΣAΣ"

    # Extended lowercase with gsm7_translit=False uses UCS-2 (70 chars single, 67 chars multi-part)
    res_ucs2 = estimate_sms_parts("Καλημέρα σας", gsm7_translit=False)
    assert res_ucs2["encoding"] == "UCS-2"
    assert res_ucs2["parts"] == 1

    res_long_ucs2 = estimate_sms_parts("α" * 71, gsm7_translit=False)
    assert res_long_ucs2["encoding"] == "UCS-2"
    assert res_long_ucs2["parts"] == 2
    assert res_long_ucs2["per_part"] == 67


def test_normalize_destination_short_and_mobile_numbers():
    # Short numbers (2-6 digits) must be preserved as-is
    assert normalize_destination("1252") == "1252"
    assert normalize_destination("13033") == "13033"
    assert normalize_destination("54122") == "54122"
    # 10-digit mobile/landline numbers and E.164 numbers are preserved cleanly
    assert normalize_destination("1000000001") == "1000000001"
    assert normalize_destination("100 000 0001") == "1000000001"
    assert normalize_destination("+44 770 090 0001") == "+447700900001"
    assert normalize_destination("00447700900001") == "+447700900001"
    # Alphanumeric sender IDs must be rejected
    with pytest.raises(ValueError):
        normalize_destination("Vodafone")




def test_parse_udh_and_assemble_multipart():
    assert parse_udh("") is None
    assert parse_udh("050003AB0201") == (0xAB, 2, 1)
    assert parse_udh("06080412340302") == (0x1234, 3, 2)

    dt1 = datetime(2026, 10, 17, 12, 0, 1)
    dt2 = datetime(2026, 10, 17, 12, 0, 3)
    rows = [
        {
            "ID": 10,
            "RecipientID": "1000000001",
            "SenderNumber": "+447700900000",
            "ReceivingDateTime": dt1,
            "UDH": "050003CC0201",
            "TextDecoded": "First part - ",
            "read_at": None,
            "forwarded_at": None,
        },
        {
            "ID": 11,
            "RecipientID": "1000000001",
            "SenderNumber": "+447700900000",
            "ReceivingDateTime": dt2,
            "UDH": "050003CC0202",
            "TextDecoded": "Second part!",
            "read_at": None,
            "forwarded_at": None,
        },
    ]
    assembled = assemble_inbox_rows(rows)
    assert len(assembled) == 1
    assert assembled[0].text == "First part - Second part!"
    assert assembled[0].part_ids == [10, 11]
    assert assembled[0].parts_total == 2
    assert assembled[0].parts_received == 2


def test_parse_spool_dir_synthesizes_udh():
    assert parse_spool_dir("/nonexistent/spool/path/xyz") == []
    with tempfile.TemporaryDirectory() as tmp:
        sim_inbox = os.path.join(tmp, "1000000001", "inbox")
        os.makedirs(sim_inbox, exist_ok=True)
        p1 = os.path.join(sim_inbox, "IN20240818_163449_00_Vodafone_00.txt")
        p2 = os.path.join(sim_inbox, "IN20240818_163449_00_Vodafone_01.txt")
        p3 = os.path.join(sim_inbox, "IN20240819_100000_00_INFO_00.txt")
        p_invalid_name = os.path.join(sim_inbox, "README.txt")
        p_invalid_date = os.path.join(sim_inbox, "IN20249999_999999_00_Test_00.txt")
        p_orphan_part = os.path.join(sim_inbox, "IN20240820_100000_00_Orphan_01.txt")
        with open(p1, "w", encoding="utf-8") as f:
            f.write("Part A ")
        with open(p2, "w", encoding="utf-8") as f:
            f.write("Part B")
        with open(p3, "wb") as f:
            # ISO-8859-7 encoded bytes
            f.write("Καλημέρα".encode("iso-8859-7"))
        with open(p_invalid_name, "w", encoding="utf-8") as f:
            f.write("ignore")
        with open(p_invalid_date, "w", encoding="utf-8") as f:
            f.write("ignore")
        with open(p_orphan_part, "w", encoding="utf-8") as f:
            f.write("Orphan")

        items = parse_spool_dir(sim_inbox)
        assert len(items) == 4
        assert items[0].udh.endswith("0201")
        assert items[1].udh.endswith("0202")
        assert items[0].udh[:8] == items[1].udh[:8]
        assert items[2].udh == ""

        # Test import_all_spools idempotency against database
        stats1 = import_all_spools(settings.database_url, spool_base=tmp)
        assert stats1.get("1000000001", 0) == 4
        stats2 = import_all_spools(settings.database_url, spool_base=tmp)
        assert stats2.get("1000000001", 0) == 0

        # Clean up temporary spool rows from DB
        with psycopg.connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    DELETE FROM inbox
                    WHERE "ID" IN (
                        SELECT inbox_id FROM inbox_meta
                        WHERE spool_filename IN (
                            'IN20240818_163449_00_Vodafone_00.txt',
                            'IN20240818_163449_00_Vodafone_01.txt',
                            'IN20240819_100000_00_INFO_00.txt',
                            'IN20240820_100000_00_Orphan_01.txt'
                        )
                    )
                    """
                )
                conn.commit()



def test_api_rbac_and_compliance_flow():
    with psycopg.connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO sim (phone_id, label, color, imsi, device_path, active, forward_enabled, forward_emails)
                VALUES
                  ('1000000001', 'SIM 1 (1000000001)', '#10b981', '001010000000001', 'agent://rpi-ci/001010000000001', true, true, ARRAY['test@example.com']),
                  ('1000000002', 'SIM 2 (1000000002)', '#3b82f6', '001010000000002', 'agent://rpi-ci/001010000000002', true, true, ARRAY['test@example.com']),
                  ('1000000003', 'SIM 3 (1000000003)', '#8b5cf6', '001010000000003', 'agent://rpi-ci/001010000000003', true, true, ARRAY['test@example.com']),
                  ('1000000004', 'SIM 4 (1000000004)', '#64748b', '001010000000004', 'agent://rpi-ci/001010000000004', false, true, ARRAY['test@example.com'])
                ON CONFLICT (phone_id) DO NOTHING;
                """
            )
            conn.commit()
    with TestClient(app) as client:
        # 1. Login as admin
        r = client.post(
            "/api/auth/login",
            json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
        )
        assert r.status_code == 200, r.text
        sims = client.get("/api/sims").json()
        phone_ids = [s["phone_id"] for s in sims]
        assert "1000000001" in phone_ids
        assert "1000000004" in phone_ids
        inactive_sim = next(s for s in sims if s["phone_id"] == "1000000004")
        assert inactive_sim["active"] is False

        # 2. Inactive SIM must reject sending
        r_inactive = client.post(
            "/api/sims/1000000004/messages",
            json={"to": "+447711111111", "text": "Should fail"},
        )
        assert r_inactive.status_code == 400

        # 3. Create a scoped user who only owns 1000000001
        client.post(
            "/api/users",
            json={
                "username": "test_scoped_user",
                "password": "scopedpassword",
                "role": "user",
                "allowed_sims": ["1000000001"],
            },
        )

        # Login as scoped user and verify SIM isolation
        r_login = client.post(
            "/api/auth/login",
            json={"username": "test_scoped_user", "password": "scopedpassword"},
        )
        assert r_login.status_code == 200
        scoped_sims = client.get("/api/sims").json()
        assert [s["phone_id"] for s in scoped_sims] == ["1000000001"]

        # Accessing another SIM is forbidden
        r_forbidden = client.get("/api/sims/1000000003/threads")
        assert r_forbidden.status_code == 403

        # Switch back to admin
        client.post(
            "/api/auth/login",
            json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
        )

        # Seed sample inbox rows so fuzzy & homoglyph search works on clean CI databases
        with psycopg.connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute('DELETE FROM inbox WHERE "ID" IN (999997, 999998)')
                cur.execute(
                    """
                    INSERT INTO inbox ("ID", "RecipientID", "SenderNumber", "Coding", "UDH", "Text", "TextDecoded", "Processed")
                    VALUES
                      (999997, '1000000001', 'Vodafone', 'Default_No_Compression', '', '', 'Your Vodafone bill is ready', true),
                      (999998, '1000000001', '+447700000099', 'Default_No_Compression', '', '', 'KAΛHMEPA ΣAKA TEST', true)
                    """
                )
                conn.commit()

        # Verify fuzzy & homoglyph search on threads (e.g. typo 'vodafne' matches 'Vodafone', 'σακα' matches 'ΣAKA')
        fuzzy_vodafone = client.get("/api/sims/1000000001/threads?q=vodafne").json()
        assert any("vodafone" in t["peer"].lower() or "vodafone" in t["last_text"].lower() for t in fuzzy_vodafone)
        homoglyph_saka = client.get("/api/sims/1000000001/threads?q=σακα").json()
        assert len(homoglyph_saka) >= 1

        # 4. Test compliance audit trail on sentitems insert + DeliveryOK update
        with psycopg.connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM outbound_message WHERE gammu_id = 999999")
                cur.execute('DELETE FROM sentitems WHERE "ID" = 999999')
                # Simulate gammu-smsd inserting into sentitems with ID=999999
                cur.execute(
                    """
                    INSERT INTO sentitems (
                        "ID", "SequencePosition", "SenderID", "DestinationNumber",
                        "Coding", "UDH", "Text", "TextDecoded", "Status", "CreatorID", "TPMR"
                    )
                    VALUES (999999, 1, '1000000001', '+447722222222',
                            'Unicode_No_Compression', '', '', 'Compliance test SMS', 'SendingOK', 'admin', 42)
                    """
                )
                # Simulate carrier delivery report arriving
                cur.execute(
                    """
                    UPDATE sentitems
                    SET "Status" = 'DeliveryOK',
                        "DeliveryDateTime" = '2026-10-17 20:55:00'
                    WHERE "ID" = 999999 AND "SequencePosition" = 1
                    """
                )
                conn.commit()

                # Verify sms_status_log is immutable (DELETE must raise an error)
                with pytest.raises(psycopg.Error):
                    cur.execute("DELETE FROM sms_status_log WHERE gammu_id = 999999")
                conn.rollback()

        logs = client.get("/api/compliance/logs?phone_id=1000000001&q=7722222222").json()
        assert len(logs) >= 1
        entry = next(l for l in logs if l["gammu_id"] == 999999)
        assert entry["current_status"] == "DeliveryOK"
        assert entry["delivered_at"] is not None
        assert entry["carrier_delivery_at"] == "2026-10-17T20:55:00"
        events = [e["event_type"] for e in entry["audit_trail"]]
        assert "SENT_PART" in events
        assert "DELIVERED" in events

        # Clean up test user & test rows
        with psycopg.connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute('DELETE FROM inbox WHERE "ID" IN (999997, 999998)')
                cur.execute("DELETE FROM outbound_message WHERE gammu_id = 999999")
                cur.execute('DELETE FROM sentitems WHERE "ID" = 999999')
                conn.commit()
        users_list = client.get("/api/users").json()
        for u in users_list:
            if u["username"] == "test_scoped_user":
                client.delete(f"/api/users/{u['id']}")


def test_system_manager_and_endpoints():
    with TestClient(app) as client:
        client.post(
            "/api/auth/login",
            json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
        )
        overview = client.get("/api/system/overview")
        assert overview.status_code == 200
        data = overview.json()
        assert data["app_version"] == settings.app_version
        assert "sims" in data
        assert "agents" in data
        assert "modems" in data
        assert any(s["phone_id"] == "1000000001" for s in data["sims"])

        logs_res = client.get("/api/system/logs?source=sim:1000000001&lines=20")
        assert logs_res.status_code == 200
        assert "lines" in logs_res.json()


