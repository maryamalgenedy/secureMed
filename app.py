import os
from flask import Flask, render_template, request, redirect, url_for, flash
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import sqlite3
from pathlib import Path
from datetime import datetime

from totp import create_totp_table, create_totp_account, verify_totp


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "securemed-local-dev-only")

BASE_DIR = Path(__file__).parent
DB_FILE = BASE_DIR / "data" / "medical_system.db"

# Record format version. It is bound into the AAD together with the record ID
# and the patient ID. The key version is stored in its own column.
FORMAT_VERSION = 1


# الاتصال بقاعدة البيانات
def get_db_connection():

    connection = sqlite3.connect(DB_FILE, timeout=10)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.row_factory = sqlite3.Row

    return connection


# إنشاء جدول سجل المراجعة
def create_audit_table():

    connection = get_db_connection()

    connection.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT,
        record_id TEXT,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        timestamp TEXT NOT NULL
    )
    """)

    connection.commit()
    connection.close()


# تسجيل حدث في سجل المراجعة
def write_audit_log(connection, user_id, record_id, decision, reason):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    connection.execute("""
    INSERT INTO audit_logs
    (user_id, record_id, decision, reason, timestamp)
    VALUES (?, ?, ?, ?, ?)
    """, (user_id, record_id, decision, reason, timestamp))

    connection.commit()


# فك تشفير السجل الطبي
def decrypt_record(record_id, patient_id, ciphertext, nonce, key_version):

    if key_version == 1:
        key_file = BASE_DIR / "keys" / "key_v1.bin"
        aad_version = FORMAT_VERSION

    elif key_version == 2:
        key_file = BASE_DIR / "keys" / "key_v2.bin"
        aad_version = FORMAT_VERSION

    else:
        raise ValueError("Unknown key version!")

    with open(key_file, "rb") as file:
        key = file.read()

    aesgcm = AESGCM(key)

    aad = f"{record_id}|{patient_id}|{aad_version}".encode("utf-8")

    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)

    return plaintext.decode("utf-8")


# إنشاء جدول الصلاحيات وتنظيف التكرارات القديمة
def create_permissions_table():

    connection = get_db_connection()

    connection.execute("""
    CREATE TABLE IF NOT EXISTS permissions (
        permission_id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient_id TEXT NOT NULL,
        doctor_id TEXT NOT NULL,
        record_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,

        FOREIGN KEY (patient_id)
        REFERENCES patients(patient_id),

        FOREIGN KEY (doctor_id)
        REFERENCES doctors(doctor_id),

        FOREIGN KEY (record_id)
        REFERENCES medical_records(record_id)
    )
    """)

    # البحث عن المجموعات التي تحتوي على صلاحيات نشطة مكررة
    duplicates = connection.execute("""
    SELECT patient_id, doctor_id, record_id
    FROM permissions
    WHERE is_active = 1
    GROUP BY patient_id, doctor_id, record_id
    HAVING COUNT(*) > 1
    """).fetchall()

    # الاحتفاظ بالصلاحية ذات تاريخ الانتهاء الأبعد
    for item in duplicates:

        permissions = connection.execute("""
        SELECT permission_id
        FROM permissions
        WHERE patient_id = ?
        AND doctor_id = ?
        AND record_id = ?
        AND is_active = 1
        ORDER BY expires_at DESC, permission_id DESC
        """, (
            item["patient_id"],
            item["doctor_id"],
            item["record_id"]
        )).fetchall()

        # إلغاء الصلاحيات المكررة فقط
        for old_permission in permissions[1:]:

            connection.execute("""
            UPDATE permissions
            SET is_active = 0
            WHERE permission_id = ?
            """, (old_permission["permission_id"],))

    # منع تكرار الصلاحيات النشطة مستقبلاً
    connection.execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS unique_active_permission
    ON permissions (patient_id, doctor_id, record_id)
    WHERE is_active = 1
    """)

    connection.commit()
    connection.close()


# الصفحة الرئيسية
@app.route("/")
def home():

    return render_template("index.html")


# صفحة المريض وإدارة الصلاحيات
@app.route("/patient", methods=["GET", "POST"])
def patient():

    connection = get_db_connection()

    if request.method == "POST":

        patient_id = request.form.get("patient_id", "").strip()
        doctor_id = request.form.get("doctor_id", "").strip()
        record_id = request.form.get("record_id", "").strip()
        expires_at = request.form.get("expires_at", "").strip()

        if not patient_id or not doctor_id or not record_id or not expires_at:

            write_audit_log(
                connection,
                patient_id or None,
                record_id or None,
                "DENIED",
                "Invalid permission request: missing input."
            )

            flash("Please fill in all fields.")

        else:

            try:

                expiry_time = datetime.strptime(
                    expires_at,
                    "%Y-%m-%dT%H:%M"
                )

                if expiry_time <= datetime.now():

                    write_audit_log(
                        connection,
                        patient_id,
                        record_id,
                        "DENIED",
                        "Invalid permission request: expiry time is not in the future."
                    )

                    flash("Expiry time must be in the future!")

                else:

                    cursor = connection.cursor()

                    # التأكد أن السجل تابع للمريض
                    cursor.execute("""
                    SELECT record_id
                    FROM medical_records
                    WHERE record_id = ?
                    AND patient_id = ?
                    """, (record_id, patient_id))

                    record = cursor.fetchone()

                    # التأكد أن الطبيب موجود
                    cursor.execute("""
                    SELECT doctor_id
                    FROM doctors
                    WHERE doctor_id = ?
                    """, (doctor_id,))

                    doctor = cursor.fetchone()

                    if record is None:

                        write_audit_log(
                            connection,
                            patient_id,
                            record_id,
                            "DENIED",
                            "Invalid permission request: record does not belong to patient."
                        )

                        flash("This record does not belong to this patient!")

                    elif doctor is None:

                        write_audit_log(
                            connection,
                            patient_id,
                            record_id,
                            "DENIED",
                            "Invalid permission request: doctor not found."
                        )

                        flash("Doctor not found!")

                    else:

                        # البحث عن صلاحية نشطة لنفس المجموعة
                        cursor.execute("""
                        SELECT permission_id
                        FROM permissions
                        WHERE patient_id = ?
                        AND doctor_id = ?
                        AND record_id = ?
                        AND is_active = 1
                        """, (patient_id, doctor_id, record_id))

                        existing_permission = cursor.fetchone()

                        if existing_permission is not None:

                            # تحديث الصلاحية الموجودة
                            cursor.execute("""
                            UPDATE permissions
                            SET expires_at = ?
                            WHERE permission_id = ?
                            """, (
                                expires_at,
                                existing_permission["permission_id"]
                            ))

                            write_audit_log(
                                connection,
                                patient_id,
                                record_id,
                                "ALLOWED",
                                "Patient updated existing doctor access."
                            )

                            flash("Existing access permission updated successfully!")

                        else:

                            # إنشاء صلاحية جديدة
                            cursor.execute("""
                            INSERT INTO permissions
                            (patient_id, doctor_id, record_id, expires_at)
                            VALUES (?, ?, ?, ?)
                            """, (
                                patient_id,
                                doctor_id,
                                record_id,
                                expires_at
                            ))

                            write_audit_log(
                                connection,
                                patient_id,
                                record_id,
                                "ALLOWED",
                                "Patient granted doctor access."
                            )

                            flash("Access granted successfully!")

            except ValueError:

                write_audit_log(
                    connection,
                    patient_id or None,
                    record_id or None,
                    "DENIED",
                    "Invalid permission request: invalid expiry date."
                )

                flash("Invalid expiry date!")

        connection.close()

        return redirect(url_for("patient"))

    # تحميل بيانات المرضى
    cursor = connection.cursor()

    cursor.execute("SELECT patient_id FROM patients")
    patients = cursor.fetchall()

    # تحميل بيانات الأطباء
    cursor.execute("SELECT doctor_id FROM doctors")
    doctors = cursor.fetchall()

    # تحميل السجلات الطبية
    cursor.execute("""
    SELECT record_id, patient_id
    FROM medical_records
    """)
    records = cursor.fetchall()

    # تحميل سجل الصلاحيات
    cursor.execute("""
    SELECT
        permission_id,
        patient_id,
        doctor_id,
        record_id,
        expires_at,
        is_active
    FROM permissions
    ORDER BY permission_id DESC
    """)

    permissions = cursor.fetchall()

    connection.close()

    current_time = datetime.now().strftime("%Y-%m-%dT%H:%M")

    return render_template(
        "patient.html",
        patients=patients,
        doctors=doctors,
        records=records,
        permissions=permissions,
        current_time=current_time
    )


# إلغاء صلاحية الطبيب
@app.route("/revoke/<int:permission_id>", methods=["POST"])
def revoke_access(permission_id):

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
    SELECT patient_id, doctor_id, record_id
    FROM permissions
    WHERE permission_id = ?
    AND is_active = 1
    """, (permission_id,))

    permission = cursor.fetchone()

    cursor.execute("""
    UPDATE permissions
    SET is_active = 0
    WHERE permission_id = ?
    AND is_active = 1
    """, (permission_id,))

    if permission is not None:

        # Close any messaging session that depended on this permission
        try:
            connection.execute("""
            UPDATE message_sessions
            SET is_active = 0
            WHERE doctor_id = ?
            AND patient_id = ?
            AND record_id = ?
            """, (
                permission["doctor_id"],
                permission["patient_id"],
                permission["record_id"]
            ))
        except sqlite3.OperationalError:
            pass  # messaging tables have not been created yet

        write_audit_log(
            connection,
            permission["patient_id"],
            permission["record_id"],
            "REVOKED",
            "Patient revoked doctor access."
        )

        flash("Access has been revoked successfully!")

    else:

        write_audit_log(
            connection,
            None,
            None,
            "DENIED",
            "Invalid revocation request: permission not found or already revoked."
        )

        flash("Permission was not found or was already revoked.")

    connection.commit()
    connection.close()

    return redirect(url_for("patient"))


# صفحة الطبيب والوصول للسجلات الطبية
@app.route("/doctor", methods=["GET", "POST"])
def doctor():

    connection = get_db_connection()
    cursor = connection.cursor()

    message = None
    message_type = "error"
    record_content = None
    setup_secret = None

    selected_doctor = ""
    selected_record = ""

    if request.method == "POST":

        doctor_id = request.form.get("doctor_id", "").strip()
        record_id = request.form.get("record_id", "").strip()
        action = request.form.get("action")

        selected_doctor = doctor_id
        selected_record = record_id

        if not doctor_id or not record_id or not action:

            write_audit_log(
                connection,
                doctor_id or None,
                record_id or None,
                "DENIED",
                "Invalid doctor request: missing input."
            )

            message = "Please select a doctor, a record, and an action."

        # إعداد تطبيق المصادقة
        elif action == "setup":

            doctor_exists = connection.execute("""
            SELECT doctor_id
            FROM doctors
            WHERE doctor_id = ?
            """, (doctor_id,)).fetchone()

            if doctor_exists is None:

                write_audit_log(
                    connection,
                    doctor_id,
                    record_id,
                    "DENIED",
                    "Authenticator setup failed: doctor not found."
                )

                message = "Doctor not found."

            else:

                account = connection.execute("""
                SELECT secret
                FROM totp_accounts
                WHERE user_id = ?
                """, (doctor_id,)).fetchone()

                if account is not None:

                    setup_secret = base64.b32encode(
                        account["secret"]
                    ).decode("utf-8")

                    message = "Your Authenticator setup key is ready."
                    message_type = "info"

                else:

                    setup_secret = create_totp_account(doctor_id)

                    message = "Authenticator setup key created. Add it to your Authenticator app."
                    message_type = "info"

        # فتح سجل طبي
        elif action == "access":

            otp_code = request.form.get("otp", "").strip()

            cursor.execute("""
            SELECT
                permissions.patient_id,
                medical_records.record_content,
                medical_records.nonce,
                medical_records.key_version,
                permissions.expires_at
            FROM permissions
            JOIN medical_records
            ON permissions.record_id = medical_records.record_id
            WHERE permissions.doctor_id = ?
            AND permissions.record_id = ?
            AND permissions.is_active = 1
            ORDER BY permissions.expires_at DESC
            LIMIT 1
            """, (doctor_id, record_id))

            permission = cursor.fetchone()

            if permission is None:

                write_audit_log(
                    connection,
                    doctor_id,
                    record_id,
                    "DENIED",
                    "Access denied: no active permission."
                )

                message = "Access denied: No active permission found."

            else:

                expiry_time = datetime.strptime(
                    permission["expires_at"],
                    "%Y-%m-%dT%H:%M"
                )

                if expiry_time <= datetime.now():

                    write_audit_log(
                        connection,
                        doctor_id,
                        record_id,
                        "DENIED",
                        "Access denied: permission has expired."
                    )

                    message = "Access denied: Permission has expired."

                elif not otp_code:

                    write_audit_log(
                        connection,
                        doctor_id,
                        record_id,
                        "DENIED",
                        "Access denied: missing authenticator code."
                    )

                    message = "Please enter your Authenticator code."

                else:

                    account = connection.execute("""
                    SELECT user_id
                    FROM totp_accounts
                    WHERE user_id = ?
                    """, (doctor_id,)).fetchone()

                    if account is None:

                        write_audit_log(
                            connection,
                            doctor_id,
                            record_id,
                            "DENIED",
                            "Access denied: authenticator is not set up."
                        )

                        message = "Please set up your Authenticator first."

                    else:

                        connection.close()

                        try:

                            is_valid, result_message = verify_totp(
                                doctor_id,
                                otp_code
                            )

                        finally:

                            connection = get_db_connection()
                            cursor = connection.cursor()

                        if not is_valid:

                            write_audit_log(
                                connection,
                                doctor_id,
                                record_id,
                                "DENIED",
                                "Access denied: authenticator verification failed."
                            )

                            message = result_message

                        else:

                            try:

                                record_content = decrypt_record(
                                    record_id,
                                    permission["patient_id"],
                                    permission["record_content"],
                                    permission["nonce"],
                                    permission["key_version"]
                                )

                                write_audit_log(
                                    connection,
                                    doctor_id,
                                    record_id,
                                    "ALLOWED",
                                    "Access granted: permission and authenticator verified."
                                )

                                message = "Access granted successfully!"
                                message_type = "success"

                            except Exception:

                                write_audit_log(
                                    connection,
                                    doctor_id,
                                    record_id,
                                    "DENIED",
                                    "Access denied: record decryption failed."
                                )

                                print("Record decryption failed.")

                                message = "Unable to read this medical record."

        else:

            write_audit_log(
                connection,
                doctor_id or None,
                record_id or None,
                "DENIED",
                "Invalid doctor request: unknown action."
            )

            message = "Invalid request."

    # تحميل بيانات الأطباء والسجلات
    cursor.execute("SELECT doctor_id FROM doctors")
    doctors = cursor.fetchall()

    cursor.execute("""
    SELECT record_id, patient_id
    FROM medical_records
    """)
    records = cursor.fetchall()

    connection.close()

    return render_template(
        "doctor.html",
        doctors=doctors,
        records=records,
        message=message,
        message_type=message_type,
        record_content=record_content,
        setup_secret=setup_secret,
        selected_doctor=selected_doctor,
        selected_record=selected_record
    )
    
    

@app.route("/visualization")
def visualization():
    connection = get_db_connection()

    def get_event(decision, reason):
        return connection.execute("""
            SELECT user_id, record_id, decision, reason, timestamp
            FROM audit_logs
            WHERE decision = ? AND reason = ?
            ORDER BY log_id DESC
            LIMIT 1
        """, (decision, reason)).fetchone()

    allowed_event = get_event(
        "ALLOWED",
        "Access granted: permission and authenticator verified."
    )

    # نستخدم رقم السجل نفسه لربط حالات الرفض بسجل الوصول الناجح
    record_id = allowed_event["record_id"] if allowed_event else "R001"

    scenarios = [
        {
            "key": "allowed",
            "title": "Successful Access",
            "stop_step": 4,
            "description": "Permission is active, TOTP is valid, and AES-GCM decryption succeeds.",
            "event": allowed_event
        },
        {
            "key": "no_permission",
            "title": "No Active Permission",
            "stop_step": 1,
            "description": "The doctor has no active permission to access this record.",
            "event": get_event(
                "DENIED",
                "Access denied: no active permission."
            )
        },
        {
            "key": "expired",
            "title": "Expired Permission",
            "stop_step": 1,
            "description": "The permission has expired, so the request is denied before TOTP verification.",
            "event": get_event(
                "DENIED",
                "Access denied: permission has expired."
            )
        },
        {
            "key": "revoked",
            "title": "Revoked Permission",
            "stop_step": 1,
            "description": "The patient revoked the doctor's permission. The system must deny further access.",
            "event": connection.execute("""
                SELECT user_id, record_id, decision, reason, timestamp
                FROM audit_logs
                WHERE decision = 'REVOKED' AND record_id = ?
                ORDER BY log_id DESC
                LIMIT 1
            """, (record_id,)).fetchone()
        },
        {
            "key": "missing_otp",
            "title": "Missing Authenticator Code",
            "stop_step": 2,
            "description": "The doctor did not provide an authenticator code, so verification cannot continue.",
            "event": get_event(
                "DENIED",
                "Access denied: missing authenticator code."
            )
        },
        {
            "key": "no_authenticator",
            "title": "Authenticator Not Set Up",
            "stop_step": 2,
            "description": "The doctor has not registered an authenticator account. Access is denied.",
            "event": get_event(
                "DENIED",
                "Access denied: authenticator is not set up."
            )
        },
        {
            "key": "invalid_otp",
            "title": "Invalid Authenticator Code",
            "stop_step": 2,
            "description": "The authenticator verification failed. The encrypted record is not decrypted.",
            "event": get_event(
                "DENIED",
                "Access denied: authenticator verification failed."
            )
        },
        {
            "key": "decryption_failed",
            "title": "Record Decryption Failed",
            "stop_step": 3,
            "description": "Authorization and TOTP succeeded, but AES-GCM could not decrypt the record.",
            "event": get_event(
                "DENIED",
                "Access denied: record decryption failed."
            )
        }
    ]

    connection.close()

    return render_template(
        "visualization.html",
        scenarios=[
            {
                **scenario,
                "event": dict(scenario["event"]) if scenario["event"] else None
            }
            for scenario in scenarios
        ]
    )



# تشغيل المشروع
if __name__ == "__main__":

    create_permissions_table()
    create_totp_table()
    create_audit_table()

    app.run()
