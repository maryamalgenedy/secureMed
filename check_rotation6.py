import sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).parent

# Record format version bound into the AAD (the key version is separate)
FORMAT_VERSION = 1

with open(BASE_DIR / "backup" / "keys" / "key_v2.bin", "rb") as file:
    key = file.read()

aesgcm = AESGCM(key)

connection = sqlite3.connect(
    BASE_DIR / "backup" / "version_test.db"
)
cursor = connection.cursor()

cursor.execute("""
SELECT record_id, patient_id, record_content, nonce, key_version
FROM test_records
""")

for record_id, patient_id, ciphertext, nonce, version in cursor.fetchall():

    if version != 2:
        print(record_id, "FAIL - Wrong key version")
        continue

    aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)

    print(record_id, "PASS - Decryption with Version 2")
    print(plaintext.decode("utf-8"))

connection.close()