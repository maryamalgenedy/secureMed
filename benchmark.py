import csv
import math
import os
import platform
import sys
import time
import sqlite3
import ctypes
import statistics
import tempfile

from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app import BASE_DIR, FORMAT_VERSION, decrypt_record, write_audit_log


# ==========================================
# إعدادات الـ Benchmark
# ==========================================

# أحجام السجلات المستخدمة في التجربة:
# 1 KB و 10 KB و 100 KB
SIZES = [1024, 10 * 1024, 100 * 1024]

# عدد مرات قياس كل عملية فعلية
REPEATS = 30

# عدد مرات تشغيل العملية قبل القياس (Warm-up)
# الهدف منها تقليل تأثير بداية التشغيل على النتائج
WARMUP = 5

# مسار مفتاح التشفير المستخدم في التجربة
KEY_FILE = BASE_DIR / "keys" / "key_v2.bin"

# مسار ملف النتائج النهائي
OUTPUT_FILE = BASE_DIR / "benchmark_results.csv"


# ==========================================
# قراءة حجم RAM
# ==========================================

def get_ram_size():

    try:

        # تعريف شكل البيانات التي نحتاجها من Windows
        class MEMORYSTATUSEX(ctypes.Structure):

            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong)
            ]

        # إنشاء كائن لحفظ معلومات الذاكرة
        memory = MEMORYSTATUSEX()

        # تحديد حجم هيكل البيانات
        memory.dwLength = ctypes.sizeof(MEMORYSTATUSEX)

        # طلب معلومات الذاكرة من Windows
        result = ctypes.windll.kernel32.GlobalMemoryStatusEx(
            ctypes.byref(memory)
        )

        # تحويل حجم RAM من Bytes إلى GB
        if result:
            return round(memory.ullTotalPhys / (1024 ** 3), 2)

    except Exception:
        pass

    # لو لم نتمكن من قراءة الحجم
    return "Not measured"


# ==========================================
# قراءة مواصفات الجهاز
# ==========================================

def get_device_specs():

    return {
        "os": platform.platform(),
        "processor": platform.processor() or "Unknown",
        "cpu_cores": os.cpu_count(),
        "ram_gb": get_ram_size(),
        "python": sys.version.split()[0]
    }


# ==========================================
# حساب Median و P95
# ==========================================

def calculate_results(times):

    # Median: القيمة الموجودة في منتصف القياسات بعد ترتيبها
    median = statistics.median(times)

    # ترتيب أزمنة التنفيذ من الأصغر إلى الأكبر
    sorted_times = sorted(times)

    # حساب P95 باستخدام Nearest Rank
    # أي الزمن الذي تقع عنده 95% من القياسات أو أقل منه
    p95 = sorted_times[
        math.ceil(0.95 * len(sorted_times)) - 1
    ]

    # تقريب النتائج إلى 4 أرقام عشرية
    return round(median, 4), round(p95, 4)


# ==========================================
# قياس زمن تنفيذ عملية معينة
# ==========================================

def measure(operation):

    # أولًا: تشغيل العملية عدة مرات للإحماء
    # هذه المرات لا تدخل في النتائج النهائية
    for _ in range(WARMUP):
        operation()

    times = []

    # ثانيًا: قياس زمن العملية 30 مرة
    for _ in range(REPEATS):

        # تسجيل وقت البداية بدقة عالية
        start = time.perf_counter_ns()

        # تنفيذ العملية المطلوب قياسها
        operation()

        # تسجيل وقت النهاية
        end = time.perf_counter_ns()

        # تحويل الزمن من Nanoseconds إلى Milliseconds
        elapsed_ms = (end - start) / 1_000_000

        times.append(elapsed_ms)

    # إرجاع Median و P95
    return calculate_results(times)


# ==========================================
# إنشاء قاعدة بيانات SQLite مؤقتة
# ==========================================

def create_test_database(db_path):

    # إنشاء قاعدة البيانات في المسار المؤقت
    connection = sqlite3.connect(str(db_path))

    # السماح بالتعامل مع نتائج الاستعلام باستخدام أسماء الأعمدة
    connection.row_factory = sqlite3.Row

    # جدول السجلات الطبية التجريبية
    connection.execute("""
    CREATE TABLE medical_records (
        record_id TEXT,
        patient_id TEXT,
        record_content BLOB,
        nonce BLOB,
        key_version INTEGER
    )
    """)

    # جدول الصلاحيات التجريبية
    connection.execute("""
    CREATE TABLE permissions (
        patient_id TEXT,
        doctor_id TEXT,
        record_id TEXT,
        expires_at TEXT,
        is_active INTEGER
    )
    """)

    # جدول سجل المراجعة Audit Logs
    connection.execute("""
    CREATE TABLE audit_logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT,
        record_id TEXT,
        decision TEXT,
        reason TEXT,
        timestamp TEXT
    )
    """)

    # إضافة سجل طبي تجريبي
    connection.execute("""
    INSERT INTO medical_records
    VALUES ('BENCH-R001', 'BENCH-P001', X'', X'', 2)
    """)

    # إضافة صلاحية تجريبية للطبيب
    # تاريخ الانتهاء في المستقبل حتى تكون الصلاحية فعالة أثناء الاختبار
    connection.execute("""
    INSERT INTO permissions
    VALUES (?, ?, ?, ?, 1)
    """, (
        "BENCH-P001",
        "BENCH-D001",
        "BENCH-R001",
        "2099-12-31T23:59"
    ))

    connection.commit()

    return connection


# ==========================================
# قياس زمن التحقق من صلاحية الطبيب
# ==========================================

def verify_permission(connection):

    # البحث عن صلاحية الطبيب للسجل المطلوب
    # والتأكد من أن الصلاحية ما زالت مفعلة
    permission = connection.execute("""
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
    """, ("BENCH-D001", "BENCH-R001")).fetchone()

    # لو لم توجد صلاحية، نرفض الوصول
    if permission is None:
        return False

    # تحويل تاريخ انتهاء الصلاحية إلى datetime
    expiry = datetime.strptime(
        permission["expires_at"],
        "%Y-%m-%dT%H:%M"
    )

    # السماح فقط لو الصلاحية لم تنتهِ
    return expiry > datetime.now()


# ==========================================
# تشغيل اختبارات القياس
# ==========================================

def main():

    # التأكد من وجود مفتاح التشفير
    if not KEY_FILE.exists():

        print("Error: key_v2.bin was not found.")
        return

    # قراءة المفتاح من الملف
    key = KEY_FILE.read_bytes()

    # التأكد أن المفتاح 32 Bytes
    # لأن AES-256 يحتاج مفتاحًا بطول 256 Bit
    if len(key) != 32:

        print("Error: AES-256 key must contain 32 bytes.")
        return

    # قراءة مواصفات الجهاز
    specs = get_device_specs()

    # قائمة لتجميع نتائج جميع العمليات
    results = []

    # إنشاء قاعدة بيانات مؤقتة
    # سيتم حذفها تلقائيًا بعد انتهاء الاختبار
    with tempfile.TemporaryDirectory() as temp_dir:

        db_path = Path(temp_dir) / "benchmark_test.db"

        connection = create_test_database(db_path)

        print("Starting Benchmark...")
        print("Warm-up:", WARMUP)
        print("Measurements:", REPEATS)
        print("RAM (GB):", specs["ram_gb"])

        try:

            # ==================================
            # أولًا: قياس التشفير وفك التشفير
            # حسب أحجام السجلات الثلاثة
            # ==================================

            for size in SIZES:

                print(f"\nTesting record size: {size} bytes")

                record_id = "BENCH-R001"
                patient_id = "BENCH-P001"

                # إنشاء بيانات تجريبية بالحجم المطلوب
                plaintext = ("A" * size).encode("utf-8")

                # بيانات إضافية AAD يتم ربطها بالتشفير
                # حتى لا يمكن نقل السجل المشفر إلى سجل آخر
                aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

                # إنشاء كائن AES-GCM
                aesgcm = AESGCM(key)

                # تجهيز نسخة مشفرة مسبقًا
                # لاستخدامها في اختبار فك التشفير
                nonce = os.urandom(12)

                ciphertext = aesgcm.encrypt(
                    nonce,
                    plaintext,
                    aad
                )

                # --------------------------
                # 1. قياس زمن التشفير
                # --------------------------

                def encrypt_operation():

                    # إنشاء Nonce جديد لكل عملية تشفير
                    new_nonce = os.urandom(12)

                    # تنفيذ التشفير باستخدام AES-256-GCM
                    AESGCM(key).encrypt(
                        new_nonce,
                        plaintext,
                        aad
                    )

                median, p95 = measure(encrypt_operation)

                results.append([
                    size, "Encryption", median, p95
                ])

                # --------------------------
                # 2. قياس زمن فك التشفير
                # --------------------------

                def decrypt_operation():

                    # فك تشفير السجل باستخدام دالة المشروع
                    decrypt_record(
                        record_id,
                        patient_id,
                        ciphertext,
                        nonce,
                        2
                    )

                median, p95 = measure(decrypt_operation)

                results.append([
                    size, "Decryption", median, p95
                ])

            # ==================================
            # ثانيًا: قياس العمليات المستقلة
            # عن حجم السجل
            # ==================================

            print("\nTesting Permission Verification...")

            # قياس التحقق من الصلاحية مرة واحدة فقط
            # بدل تكراره مع كل حجم سجل
            median, p95 = measure(
                lambda: verify_permission(connection)
            )

            results.append([
                "N/A", "Permission Verification", median, p95
            ])

            print("Testing Audit Log Writing...")

            # قياس كتابة سجل التدقيق مرة واحدة فقط
            # كل عملية تضيف سجلًا تجريبيًا جديدًا
            median, p95 = measure(
                lambda: write_audit_log(
                    connection,
                    "BENCH-D001",
                    "BENCH-R001",
                    "ALLOWED",
                    "Benchmark test."
                )
            )

            results.append([
                "N/A", "Audit Log Writing", median, p95
            ])

        finally:

            # إغلاق قاعدة البيانات بعد انتهاء الاختبارات
            connection.close()

    # ==========================================
    # حفظ النتائج في ملف CSV
    # ==========================================

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.writer(file)

        # كتابة أسماء الأعمدة
        writer.writerow([
            "Record Size (Bytes)",
            "Operation",
            "Median (ms)",
            "P95 (ms)",
            "Iterations",
            "Warmup",
            "Operating System",
            "Processor",
            "CPU Cores",
            "RAM (GB)",
            "Python Version"
        ])

        # إضافة النتائج ومواصفات الجهاز
        for row in results:

            writer.writerow(
                row + [
                    REPEATS,
                    WARMUP,
                    specs["os"],
                    specs["processor"],
                    specs["cpu_cores"],
                    specs["ram_gb"],
                    specs["python"]
                ]
            )

    print("\nBenchmark completed!")
    print("CSV saved at:", OUTPUT_FILE)


# ==========================================
# نقطة بداية تشغيل البرنامج
# ==========================================

if __name__ == "__main__":

    main()