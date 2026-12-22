from pathlib import Path
from datetime import datetime, timedelta
import base64
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile

# This test works on a temporary copy of the project,
# so your real database and keys are not touched.
SOURCE_DIR = Path(__file__).parent
TEMP_DIR = Path(tempfile.mkdtemp())

try:
    # Copy the project files (not the tests) and create new keys
    for file in SOURCE_DIR.glob("*.py"):
        if not file.name.startswith("test_"):
            shutil.copy(file, TEMP_DIR / file.name)

    shutil.copytree(SOURCE_DIR / "templates", TEMP_DIR / "templates")

    (TEMP_DIR / "keys").mkdir()
    (TEMP_DIR / "data").mkdir()

    for version in [1, 2]:
        with open(TEMP_DIR / "keys" / f"key_v{version}.bin", "wb") as key_file:
            key_file.write(secrets.token_bytes(32))

    # Create synthetic data and encrypt it
    for script in ["generate_data1.py", "encrypt_records.py"]:

        result = subprocess.run(
            [sys.executable, str(TEMP_DIR / script)],
            capture_output=True,
            text=True,
            cwd=TEMP_DIR
        )

        if result.returncode != 0:
            raise SystemExit(script + " failed:\n" + result.stderr)

    sys.path.insert(0, str(TEMP_DIR))

    import app
    import secure_messaging
    import totp8

    app.create_permissions_table()
    app.create_audit_table()
    totp8.create_totp_table()
    secure_messaging.create_messaging_tables()

    client = app.app.test_client()

    # ---------- helper functions ----------

    def get_audit_reasons():
        connection = sqlite3.connect(app.DB_FILE)
        rows = connection.execute("SELECT reason FROM audit_logs").fetchall()
        connection.close()
        return [row[0] for row in rows]

    def run_sql(sql, values=()):
        connection = sqlite3.connect(app.DB_FILE)
        connection.execute(sql, values)
        connection.commit()
        connection.close()

    def get_value(sql, values=()):
        connection = sqlite3.connect(app.DB_FILE)
        row = connection.execute(sql, values).fetchone()
        connection.close()
        return row[0]

    def grant_access():
        expires_at = (datetime.now() + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M")

        client.post("/patient", data={
            "patient_id": patient_id,
            "doctor_id": doctor_id,
            "record_id": record_id,
            "expires_at": expires_at
        })

    def open_record(user, code):
        response = client.post("/doctor", data={
            "doctor_id": user,
            "record_id": record_id,
            "action": "access",
            "otp": code
        })
        return response.get_data(as_text=True)

    def must_fail(function, *arguments):
        try:
            function(*arguments)
        except ValueError:
            return
        raise AssertionError("This should have been rejected!")

    # ---------- test data ----------

    connection = sqlite3.connect(app.DB_FILE)
    record_id, patient_id = connection.execute(
        "SELECT record_id, patient_id FROM medical_records LIMIT 1"
    ).fetchone()
    connection.close()

    doctor_id = "D001"
    other_doctor_id = "D002"

    # ---------- 1. invalid input ----------

    client.post("/patient", data={
        "patient_id": "", "doctor_id": "", "record_id": "", "expires_at": ""
    })

    reasons = get_audit_reasons()
    assert any("missing input" in reason for reason in reasons)
    print("PASS - invalid input is audited")

    # ---------- 2. correct code ----------

    grant_access()

    page = client.post("/doctor", data={
        "doctor_id": doctor_id, "record_id": record_id, "action": "setup"
    }).get_data(as_text=True)

    secret_text = re.search(r"\b([A-Z2-7]{16,}=*)", page).group(1)
    secret = base64.b32decode(secret_text)

    good_code = totp8.generate_totp(secret)

    assert "Diagnosis" in open_record(doctor_id, good_code)
    print("PASS - authorized doctor with a correct code opens the record")

    # ---------- 3. wrong code ----------

    count_before = len(get_audit_reasons())

    page = open_record(doctor_id, "000000")

    assert "Diagnosis" not in page
    assert len(get_audit_reasons()) > count_before

    all_reasons = " ".join(get_audit_reasons())
    assert good_code not in all_reasons
    assert "000000" not in all_reasons
    print("PASS - wrong code is denied and audited (no code in the log)")

    # ---------- 4. secure messaging ----------

    for user in [doctor_id, patient_id]:
        secure_messaging.register_account(user)
        secure_messaging.enroll_trusted_key(user, "admin")

    session_id = secure_messaging.create_message_session(
        doctor_id, patient_id, record_id, 15
    )

    message_id = secure_messaging.send_message(session_id, doctor_id, "hello patient")

    text = secure_messaging.receive_message(message_id, patient_id)
    assert text == "hello patient"
    print("PASS - encrypted message round trip")

    # wrong recipient
    must_fail(secure_messaging.receive_message, message_id, doctor_id)

    # tampered ciphertext
    run_sql(
        "UPDATE secure_messages SET ciphertext = ? WHERE message_id = ?",
        (bytes(41), message_id)
    )
    must_fail(secure_messaging.receive_message, message_id, patient_id)

    reasons = get_audit_reasons()
    assert any("authentication failed" in reason.lower() for reason in reasons)
    print("PASS - wrong recipient and tampered message are rejected")

    # unknown session and unknown message
    must_fail(secure_messaging.send_message, "no-such-session", doctor_id, "hi")
    must_fail(secure_messaging.receive_message, "no-such-message", patient_id)

    reasons = get_audit_reasons()
    assert any("session not found" in reason.lower() for reason in reasons)
    assert any("message not found" in reason.lower() for reason in reasons)
    print("PASS - unknown session and message are audited")

    # ---------- 5. revoke ----------

    permission_id = get_value("SELECT permission_id FROM permissions WHERE is_active = 1")

    client.post(f"/revoke/{permission_id}")

    assert get_value("SELECT is_active FROM message_sessions") == 0
    must_fail(secure_messaging.send_message, session_id, doctor_id, "after revoke")

    later_code = totp8.generate_totp(secret, datetime.now().timestamp() + 30)
    assert "Diagnosis" not in open_record(doctor_id, later_code)
    print("PASS - after revoke, record access and messaging are denied")

    # ---------- 6. expired permission ----------

    grant_access()

    run_sql("UPDATE permissions SET expires_at = '2000-01-01T00:00' WHERE is_active = 1")

    later_code = totp8.generate_totp(secret, datetime.now().timestamp() + 60)
    assert "Diagnosis" not in open_record(doctor_id, later_code)

    reasons = get_audit_reasons()
    assert any("expired" in reason.lower() for reason in reasons)
    print("PASS - expired permission is denied and audited")

    # ---------- 7. another doctor ----------

    page = open_record(other_doctor_id, "123456")
    assert "Diagnosis" not in page

    denied = get_value(
        "SELECT COUNT(*) FROM audit_logs WHERE user_id = ? AND decision = 'DENIED'",
        (other_doctor_id,)
    )
    assert denied >= 1
    print("PASS - another doctor is denied")

    print("All audit and messaging tests passed.")

finally:
    shutil.rmtree(TEMP_DIR, ignore_errors=True)