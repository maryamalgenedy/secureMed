import sqlite3
import json
import random
from pathlib import Path

# Database location
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DB_FILE = DATA_DIR / "medical_system.db"

DATA_DIR.mkdir(exist_ok=True)

# Reproducible synthetic data: the same SEED always gives the same data
SEED = 42
PATIENT_COUNT = 5
DOCTOR_COUNT = 3
RECORDS_PER_PATIENT = 2

DIAGNOSES = ["Hypertension", "Migraine", "Asthma", "Type 2 diabetes",
             "Seasonal allergy", "Anemia", "Gastritis"]
NOTES = ["Routine examination", "Follow-up required", "Regular check-up",
         "Lab results pending", "Medication adjusted"]

rng = random.Random(SEED)

patients = [(f"P{i:03d}", f"Patient {i:03d}") for i in range(1, PATIENT_COUNT + 1)]
doctors = [(f"D{i:03d}", f"Doctor {i:03d}") for i in range(1, DOCTOR_COUNT + 1)]

records = []
number = 0
for patient_id, _ in patients:
    for _ in range(RECORDS_PER_PATIENT):
        number += 1
        records.append((
            f"R{number:03d}",
            patient_id,
            rng.choice(doctors)[0],
            {"diagnosis": rng.choice(DIAGNOSES), "notes": rng.choice(NOTES)}
        ))

# Connect to SQLite database
connection = sqlite3.connect(DB_FILE)
cursor = connection.cursor()

# Enable foreign keys
cursor.execute("PRAGMA foreign_keys = ON")

# Create patients table
cursor.execute("""
CREATE TABLE IF NOT EXISTS patients (
    patient_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL
)
""")

# Create doctors table
cursor.execute("""
CREATE TABLE IF NOT EXISTS doctors (
    doctor_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL
)
""")

# Create medical records table
cursor.execute("""
CREATE TABLE IF NOT EXISTS medical_records (
    record_id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    doctor_id TEXT,
    record_content TEXT NOT NULL,
    nonce BLOB,
    key_version INTEGER,

    FOREIGN KEY (patient_id) REFERENCES patients(patient_id),
    FOREIGN KEY (doctor_id) REFERENCES doctors(doctor_id)
)
""")

# Insert patients
cursor.executemany("""
INSERT OR IGNORE INTO patients
VALUES (?, ?)
""", patients)

# Insert doctors
cursor.executemany("""
INSERT OR IGNORE INTO doctors
VALUES (?, ?)
""", doctors)

# Insert medical records
for record_id, patient_id, doctor_id, content in records:

    cursor.execute("""
    INSERT OR IGNORE INTO medical_records
    (
        record_id,
        patient_id,
        doctor_id,
        record_content,
        nonce,
        key_version
    )
    VALUES (?, ?, ?, ?, NULL, NULL)
    """, (
        record_id,
        patient_id,
        doctor_id,
        json.dumps(content)
    ))

# Save changes
connection.commit()

# Display database information
cursor.execute("SELECT COUNT(*) FROM patients")
print("Patients:", cursor.fetchone()[0])

cursor.execute("SELECT COUNT(*) FROM doctors")
print("Doctors:", cursor.fetchone()[0])

cursor.execute("SELECT COUNT(*) FROM medical_records")
print("Medical Records:", cursor.fetchone()[0])

# Display all records
cursor.execute("""
SELECT record_id, patient_id, doctor_id, record_content
FROM medical_records
""")

all_records = cursor.fetchall()

for record in all_records:
    print(record)

connection.close()

print("Synthetic database created successfully!")