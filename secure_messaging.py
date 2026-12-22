import sqlite3
import secrets
import hashlib
from pathlib import Path
from datetime import datetime, timedelta

# مكتبات التشفير وتبادل المفاتيح والتوقيع الرقمي
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


# تحديد مكان المشروع وقاعدة البيانات ومجلد المفاتيح
BASE_DIR = Path(__file__).parent
DB_FILE = BASE_DIR / "data" / "medical_system.db"
KEYS_DIR = BASE_DIR / "keys"


# فتح اتصال بقاعدة البيانات مع تفعيل التحقق من العلاقات
def get_connection():
    connection = sqlite3.connect(DB_FILE, timeout=10)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.row_factory = sqlite3.Row
    return connection


# إرجاع الوقت الحالي
def get_current_time():
    return datetime.now()


# تسجيل نتيجة العملية في Audit Log بدون تخزين الرسائل أو المفاتيح
def save_audit(connection, user_id, record_id, decision, reason):
    timestamp = get_current_time().strftime("%Y-%m-%d %H:%M:%S")

    connection.execute("""
        INSERT INTO audit_logs
        (user_id, record_id, decision, reason, timestamp)
        VALUES (?, ?, ?, ?, ?)
    """, (user_id, record_id, decision, reason, timestamp))


# إنشاء الجداول المطلوبة للرسائل والمفاتيح الموثوقة
def create_messaging_tables():
    connection = get_connection()

    # تخزين المفاتيح العامة وتوقيع مفتاح تبادل المفاتيح
    connection.execute("""
        CREATE TABLE IF NOT EXISTS messaging_keys (
            user_id TEXT PRIMARY KEY,
            exchange_public_key BLOB NOT NULL,
            signing_public_key BLOB NOT NULL,
            public_key_signature BLOB NOT NULL
        )
    """)

    # تخزين بصمات المفاتيح التي اعتمدها المسؤول بعد التحقق من هوية صاحب الحساب
    connection.execute("""
        CREATE TABLE IF NOT EXISTS trusted_public_keys (
            user_id TEXT PRIMARY KEY,
            exchange_fingerprint TEXT NOT NULL,
            signing_fingerprint TEXT NOT NULL,
            approved_by TEXT NOT NULL,
            trusted_at TEXT NOT NULL
        )
    """)

    # تخزين جلسات التواصل بين الطبيب والمريض ووقت انتهائها
    connection.execute("""
        CREATE TABLE IF NOT EXISTS message_sessions (
            session_id TEXT PRIMARY KEY,
            doctor_id TEXT NOT NULL,
            patient_id TEXT NOT NULL,
            record_id TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        )
    """)

    # تخزين الرسائل المشفرة فقط مع بيانات فك التشفير اللازمة
    connection.execute("""
        CREATE TABLE IF NOT EXISTS secure_messages (
            message_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            ciphertext BLOB NOT NULL,
            nonce BLOB NOT NULL,
            salt BLOB NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # سجل التدقيق (نفس تعريف app.py) حتى تعمل هذه الوحدة وحدها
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


# التأكد من وجود الحساب في جدول المرضى أو الأطباء
def account_exists(user_id):
    connection = get_connection()

    patient = connection.execute("""
        SELECT patient_id FROM patients
        WHERE patient_id = ?
    """, (user_id,)).fetchone()

    doctor = connection.execute("""
        SELECT doctor_id FROM doctors
        WHERE doctor_id = ?
    """, (user_id,)).fetchone()

    connection.close()

    return patient is not None or doctor is not None


# تحويل المفتاح الخاص إلى bytes وحفظه في ملف منفصل
def save_private_key(user_id, key_type, private_key):
    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    file_path = KEYS_DIR / f"{user_id}_{key_type}.bin"

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )

    with open(file_path, "wb") as file:
        file.write(private_bytes)


# قراءة المفتاح الخاص من ملف الحساب
def load_private_key(user_id, key_type):
    file_path = KEYS_DIR / f"{user_id}_{key_type}.bin"

    if not file_path.exists():
        raise ValueError("Account keys are not registered.")

    with open(file_path, "rb") as file:
        private_bytes = file.read()

    # استخدام نوع المفتاح الصحيح عند قراءة البيانات
    if key_type == "exchange":
        return x25519.X25519PrivateKey.from_private_bytes(private_bytes)

    if key_type == "signing":
        return ed25519.Ed25519PrivateKey.from_private_bytes(private_bytes)

    raise ValueError("Unknown private key type.")


# حساب بصمة SHA-256 للمفتاح العام لاستخدامها في التحقق من هويته
def calculate_fingerprint(public_key_bytes):
    return hashlib.sha256(public_key_bytes).hexdigest()


# إنشاء مفاتيح التبادل والتوقيع لحساب موجود بالفعل
def register_account(user_id):
    if not account_exists(user_id):
        raise ValueError("Account does not exist.")

    connection = get_connection()

    existing = connection.execute("""
        SELECT user_id FROM messaging_keys
        WHERE user_id = ?
    """, (user_id,)).fetchone()

    connection.close()

    if existing is not None:
        raise ValueError("Account keys are already registered.")

    # إنشاء زوج مفاتيح X25519 لتبادل السر المشترك
    exchange_private = x25519.X25519PrivateKey.generate()
    exchange_public = exchange_private.public_key()

    # إنشاء زوج مفاتيح Ed25519 للتوقيع والتحقق من المفتاح العام
    signing_private = ed25519.Ed25519PrivateKey.generate()
    signing_public = signing_private.public_key()

    # تحويل المفتاحين العامين إلى bytes لتخزينهما
    exchange_public_bytes = exchange_public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    signing_public_bytes = signing_public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    # توقيع مفتاح X25519 العام باستخدام المفتاح الخاص Ed25519
    signature = signing_private.sign(exchange_public_bytes)

    # حفظ المفاتيح الخاصة في ملفات الحساب
    save_private_key(user_id, "exchange", exchange_private)
    save_private_key(user_id, "signing", signing_private)

    # حفظ المفاتيح العامة والتوقيع في قاعدة البيانات
    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO messaging_keys
            (user_id, exchange_public_key, signing_public_key,
             public_key_signature)
            VALUES (?, ?, ?, ?)
        """, (
            user_id,
            exchange_public_bytes,
            signing_public_bytes,
            signature
        ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    return "Account keys registered successfully."


# اعتماد بصمات مفاتيح الحساب بعد أن يتحقق المسؤول من هوية صاحبه
# يجب تنفيذ هذه الخطوة من خلال إجراء إداري موثوق، وليس اعتماد أي مفتاح تلقائيًا
def enroll_trusted_key(user_id, approved_by):
    if not approved_by or not approved_by.strip():
        raise ValueError("Administrator identity is required.")

    connection = get_connection()

    try:
        # جلب المفاتيح العامة والتوقيع المسجلين للحساب
        account = connection.execute("""
            SELECT exchange_public_key,
                   signing_public_key,
                   public_key_signature
            FROM messaging_keys
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if account is None:
            raise ValueError("Account public key not found.")

        # التأكد أولًا من أن توقيع مفتاح X25519 صحيح
        verifier = ed25519.Ed25519PublicKey.from_public_bytes(
            account["signing_public_key"]
        )

        verifier.verify(
            account["public_key_signature"],
            account["exchange_public_key"]
        )

        # حساب بصمة مستقلة لكل مفتاح عام
        exchange_fingerprint = calculate_fingerprint(
            account["exchange_public_key"]
        )

        signing_fingerprint = calculate_fingerprint(
            account["signing_public_key"]
        )

        # منع استبدال بصمة موثوقة موجودة تلقائيًا
        existing = connection.execute("""
            SELECT user_id FROM trusted_public_keys
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if existing is not None:
            raise ValueError(
                "Trusted key already exists. Manual re-enrollment is required."
            )

        trusted_at = get_current_time().strftime("%Y-%m-%d %H:%M:%S")

        # حفظ البصمات المعتمدة واسم المسؤول ووقت الاعتماد
        connection.execute("""
            INSERT INTO trusted_public_keys
            (user_id, exchange_fingerprint, signing_fingerprint,
             approved_by, trusted_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            exchange_fingerprint,
            signing_fingerprint,
            approved_by.strip(),
            trusted_at
        ))

        connection.commit()

        return "Public key successfully enrolled as trusted."

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# التحقق من التوقيع ومن تطابق بصمات المفاتيح مع السجل الموثوق
def get_verified_public_key(user_id):
    connection = get_connection()

    try:
        # جلب المفتاح العام والتوقيع من جدول المفاتيح
        account = connection.execute("""
            SELECT exchange_public_key,
                   signing_public_key,
                   public_key_signature
            FROM messaging_keys
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        # جلب البصمات التي اعتمدها المسؤول مسبقًا
        trusted = connection.execute("""
            SELECT exchange_fingerprint,
                   signing_fingerprint
            FROM trusted_public_keys
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    finally:
        connection.close()

    if account is None:
        raise ValueError("Account public key not found.")

    if trusted is None:
        raise ValueError("Public key has not been trusted by an administrator.")

    exchange_public = account["exchange_public_key"]
    signing_public = account["signing_public_key"]
    signature = account["public_key_signature"]

    try:
        # التحقق من صحة التوقيع باستخدام مفتاح Ed25519 العام
        verifier = ed25519.Ed25519PublicKey.from_public_bytes(
            signing_public
        )

        verifier.verify(signature, exchange_public)

        # إعادة حساب البصمات ومقارنتها بالقيم المعتمدة
        current_exchange_fingerprint = calculate_fingerprint(
            exchange_public
        )

        current_signing_fingerprint = calculate_fingerprint(
            signing_public
        )

        if current_exchange_fingerprint != trusted["exchange_fingerprint"]:
            raise ValueError("Trusted exchange key fingerprint mismatch.")

        if current_signing_fingerprint != trusted["signing_fingerprint"]:
            raise ValueError("Trusted signing key fingerprint mismatch.")

        # التأكد من أن المفتاح العام صالح بصيغة X25519
        return x25519.X25519PublicKey.from_public_bytes(exchange_public)

    except (InvalidSignature, ValueError):
        raise ValueError("Public key authentication failed.")


# اشتقاق مفتاح تشفير خاص بالجلسة باستخدام HKDF وSHA-256
def derive_message_key(
    shared_secret,
    salt,
    session_id,
    sender_id,
    recipient_id
):
    # ربط المفتاح بالجلسة والمرسل والمستقبل لمنع استخدامه في سياق آخر
    information = (
        f"SecureMed|{session_id}|{sender_id}|{recipient_id}"
    ).encode("utf-8")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=information
    )

    return hkdf.derive(shared_secret)


# التحقق من صلاحية الجلسة وصلاحية الطبيب للوصول إلى السجل
def check_session(session_id, user_id):
    connection = get_connection()

    try:
        # التأكد من أن الجلسة موجودة وما زالت مفعلة
        session = connection.execute("""
            SELECT *
            FROM message_sessions
            WHERE session_id = ?
            AND is_active = 1
        """, (session_id,)).fetchone()

        if session is None:
            save_audit(
                connection,
                user_id,
                None,
                "DENIED",
                "Messaging denied: session not found or inactive."
            )
            connection.commit()
            raise ValueError("Session not found or inactive.")

        now = get_current_time()

        # مقارنة وقت انتهاء الجلسة بالوقت الحالي
        expiry = datetime.strptime(
            session["expires_at"],
            "%Y-%m-%dT%H:%M"
        )

        if expiry <= now:
            save_audit(
                connection,
                user_id,
                session["record_id"],
                "DENIED",
                "Messaging session has expired."
            )
            connection.commit()
            raise ValueError("Messaging session has expired.")

        # التأكد من أن المستخدم أحد طرفي المحادثة
        if user_id not in (
            session["doctor_id"],
            session["patient_id"]
        ):
            save_audit(
                connection,
                user_id,
                session["record_id"],
                "DENIED",
                "Messaging denied: user is not part of this session."
            )
            connection.commit()
            raise ValueError("User is not part of this session.")

        # إعادة التحقق من صلاحية الطبيب في كل عملية إرسال أو استقبال
        permission = connection.execute("""
            SELECT permission_id
            FROM permissions
            WHERE doctor_id = ?
            AND patient_id = ?
            AND record_id = ?
            AND is_active = 1
            AND expires_at > ?
            ORDER BY expires_at DESC
            LIMIT 1
        """, (
            session["doctor_id"],
            session["patient_id"],
            session["record_id"],
            now.strftime("%Y-%m-%dT%H:%M")
        )).fetchone()

        if permission is None:
            save_audit(
                connection,
                user_id,
                session["record_id"],
                "DENIED",
                "Messaging denied: permission expired or revoked."
            )
            connection.commit()
            raise ValueError("Permission expired or revoked.")

        # إرجاع بيانات الجلسة لاستخدامها في بقية العملية
        return session

    finally:
        connection.close()


# إنشاء جلسة تواصل مؤقتة بين الطبيب والمريض
def create_message_session(
    doctor_id,
    patient_id,
    record_id,
    duration_minutes=15
):
    # رفض المدة غير الصحيحة
    if not isinstance(duration_minutes, (int, float)) or duration_minutes <= 0:
        raise ValueError("Invalid session duration.")

    # التأكد من أن مفاتيح الطرفين مسجلة وموثوقة قبل إنشاء الجلسة
    get_verified_public_key(doctor_id)
    get_verified_public_key(patient_id)

    now = get_current_time()
    connection = get_connection()

    try:
        # البحث عن أحدث صلاحية نشطة وغير منتهية للطبيب
        permission = connection.execute("""
            SELECT expires_at
            FROM permissions
            WHERE doctor_id = ?
            AND patient_id = ?
            AND record_id = ?
            AND is_active = 1
            AND expires_at > ?
            ORDER BY expires_at DESC
            LIMIT 1
        """, (
            doctor_id,
            patient_id,
            record_id,
            now.strftime("%Y-%m-%dT%H:%M")
        )).fetchone()

        if permission is None:
            save_audit(
                connection,
                doctor_id,
                record_id,
                "DENIED",
                "Messaging session denied: no valid active permission."
            )
            connection.commit()
            raise ValueError("No valid active permission found.")

        # قراءة تاريخ انتهاء الصلاحية الأصلية
        permission_expiry = datetime.strptime(
            permission["expires_at"],
            "%Y-%m-%dT%H:%M"
        )

        # تحديد انتهاء الجلسة بحيث لا تتجاوز صلاحية الطبيب
        session_expiry = min(
            now + timedelta(minutes=duration_minutes),
            permission_expiry
        )

        session_id = secrets.token_hex(16)

        # حفظ الجلسة ووقت انتهائها
        connection.execute("""
            INSERT INTO message_sessions
            (session_id, doctor_id, patient_id, record_id, expires_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            session_id,
            doctor_id,
            patient_id,
            record_id,
            session_expiry.strftime("%Y-%m-%dT%H:%M")
        ))

        save_audit(
            connection,
            doctor_id,
            record_id,
            "ALLOWED",
            "Secure messaging session created."
        )

        connection.commit()
        return session_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# إرسال رسالة مشفرة من أحد طرفي الجلسة إلى الطرف الآخر
def send_message(session_id, sender_id, message):
    # رفض الرسالة الفارغة أو التي تحتوي على مسافات فقط
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Message cannot be empty.")

    # التأكد من صلاحية الجلسة والصلاحية الطبية
    session = check_session(session_id, sender_id)

    # تحديد المستقبل بناءً على هوية المرسل
    if sender_id == session["doctor_id"]:
        recipient_id = session["patient_id"]
    elif sender_id == session["patient_id"]:
        recipient_id = session["doctor_id"]
    else:
        raise ValueError("Sender is not part of this session.")

    # تحميل المفتاح الخاص بالمرسل والمفتاح العام الموثوق للمستقبل
    sender_private = load_private_key(sender_id, "exchange")
    recipient_public = get_verified_public_key(recipient_id)

    # إنشاء السر المشترك باستخدام X25519
    shared_secret = sender_private.exchange(recipient_public)

    # إنشاء Salt وNonce عشوائيين لكل رسالة
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)

    # اشتقاق مفتاح تشفير الرسالة باستخدام HKDF
    key = derive_message_key(
        shared_secret,
        salt,
        session_id,
        sender_id,
        recipient_id
    )

    # بيانات إضافية يتم التحقق منها ولا يتم تشفيرها
    aad = (
        f"{session_id}|{sender_id}|{recipient_id}"
    ).encode("utf-8")

    # تشفير الرسالة والتحقق من سلامتها باستخدام ChaCha20-Poly1305
    cipher = ChaCha20Poly1305(key)

    ciphertext = cipher.encrypt(
        nonce,
        message.encode("utf-8"),
        aad
    )

    message_id = secrets.token_hex(16)
    connection = get_connection()

    try:
        # تخزين النص المشفر فقط وليس النص الأصلي
        connection.execute("""
            INSERT INTO secure_messages
            (message_id, session_id, sender_id, recipient_id,
             ciphertext, nonce, salt, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            message_id,
            session_id,
            sender_id,
            recipient_id,
            ciphertext,
            nonce,
            salt,
            get_current_time().strftime("%Y-%m-%d %H:%M:%S")
        ))

        save_audit(
            connection,
            sender_id,
            session["record_id"],
            "ALLOWED",
            "Secure message sent."
        )

        connection.commit()
        return message_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# استقبال رسالة وفك تشفيرها بعد التحقق من الجلسة والمفاتيح
def receive_message(message_id, recipient_id):
    connection = get_connection()

    try:
        # جلب الرسالة بشرط أن يكون المستخدم هو المستقبل المسجل
        message = connection.execute("""
            SELECT *
            FROM secure_messages
            WHERE message_id = ?
            AND recipient_id = ?
        """, (message_id, recipient_id)).fetchone()

    finally:
        connection.close()

    if message is None:
        connection = get_connection()

        try:
            save_audit(
                connection,
                recipient_id,
                None,
                "DENIED",
                "Messaging denied: message not found."
            )
            connection.commit()

        finally:
            connection.close()

        raise ValueError("Message not found.")

    # التأكد من أن الجلسة لا تزال سارية وأن الصلاحية لم تُلغَ
    session = check_session(
        message["session_id"],
        recipient_id
    )

    sender_id = message["sender_id"]

    # التأكد من أن المرسل هو الطرف الآخر في الجلسة
    if sender_id not in (session["doctor_id"], session["patient_id"]):
        raise ValueError("Invalid message sender.")

    if sender_id == recipient_id:
        raise ValueError("Sender and recipient cannot be the same.")

    # تحميل المفتاح الخاص بالمستقبل والمفتاح العام الموثوق للمرسل
    recipient_private = load_private_key(
        recipient_id,
        "exchange"
    )

    sender_public = get_verified_public_key(sender_id)

    # إنشاء السر المشترك نفسه الذي أنشأه المرسل
    shared_secret = recipient_private.exchange(sender_public)

    # اشتقاق مفتاح فك التشفير باستخدام نفس Salt وبيانات الجلسة
    key = derive_message_key(
        shared_secret,
        message["salt"],
        message["session_id"],
        sender_id,
        recipient_id
    )

    # إعادة تكوين البيانات الإضافية نفسها المستخدمة عند التشفير
    aad = (
        f"{message['session_id']}|{sender_id}|{recipient_id}"
    ).encode("utf-8")

    cipher = ChaCha20Poly1305(key)

    try:
        # فك التشفير والتحقق من سلامة الرسالة وعدم التلاعب بها
        plaintext = cipher.decrypt(
            message["nonce"],
            message["ciphertext"],
            aad
        )

        # تحويل البيانات من bytes إلى نص قابل للقراءة
        return plaintext.decode("utf-8")

    except (InvalidTag, UnicodeDecodeError):
        # تسجيل فشل التحقق دون تسجيل محتوى الرسالة
        connection = get_connection()

        try:
            save_audit(
                connection,
                recipient_id,
                session["record_id"],
                "DENIED",
                "Secure message authentication failed."
            )
            connection.commit()

        finally:
            connection.close()

        raise ValueError("Message authentication failed.")


# إنشاء جداول نظام الرسائل عند تشغيل الملف مباشرة
if __name__ == "__main__":
    create_messaging_tables()
    print("Secure messaging tables are ready.")