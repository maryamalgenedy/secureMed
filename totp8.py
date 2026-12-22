
import sqlite3
import hmac
import hashlib
import secrets
import struct
import time
import base64
from pathlib import Path


# Project paths
BASE_DIR = Path(__file__).parent
DB_FILE = BASE_DIR / "data" / "medical_system.db"


# TOTP settings
TIME_STEP = 30
DIGITS = 6
MAX_ATTEMPTS = 3
LOCK_TIME = 30


# Create TOTP table
def create_totp_table():

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS totp_accounts (
        user_id TEXT PRIMARY KEY,
        secret BLOB NOT NULL,
        last_used_counter INTEGER DEFAULT -1,
        failed_attempts INTEGER DEFAULT 0,
        locked_until INTEGER DEFAULT 0
    )
    """)

    connection.commit()
    connection.close()


# Generate a new secret for an account
def create_totp_account(user_id):

    secret = secrets.token_bytes(32)

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    cursor.execute("""
    INSERT INTO totp_accounts (user_id, secret)
    VALUES (?, ?)
    """, (user_id, secret))

    connection.commit()
    connection.close()

    return base64.b32encode(secret).decode("utf-8")


# Generate TOTP code
def generate_totp(secret, timestamp=None, digits=DIGITS):

    if timestamp is None:
        timestamp = time.time()

    counter = int(timestamp // TIME_STEP)

    counter_bytes = struct.pack(">Q", counter)

    hmac_result = hmac.new(
        secret,
        counter_bytes,
        hashlib.sha256
    ).digest()

    offset = hmac_result[-1] & 0x0F

    selected_bytes = hmac_result[offset:offset + 4]

    number = struct.unpack(">I", selected_bytes)[0]

    number = number & 0x7FFFFFFF

    otp = number % (10 ** digits)

    return str(otp).zfill(digits)


# Verify a TOTP code
def verify_totp(user_id, entered_code, timestamp=None):

    if timestamp is None:
        timestamp = time.time()

    current_time = int(timestamp)
    current_counter = current_time // TIME_STEP

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    try:

        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
        SELECT secret, last_used_counter,
               failed_attempts, locked_until
        FROM totp_accounts
        WHERE user_id = ?
        """, (user_id,))

        account = cursor.fetchone()

        if account is None:
            connection.rollback()
            return False, "TOTP account not found."

        secret, last_used, attempts, locked_until = account

        # Check temporary lock
        if current_time < locked_until:
            connection.rollback()
            return False, "Too many attempts. Try again later."

        # Reset attempts after lock expires
        if locked_until > 0 and current_time >= locked_until:
            attempts = 0
            locked_until = 0

        # Check maximum attempts
        if attempts >= MAX_ATTEMPTS:
            attempts = 0
            locked_until = current_time + LOCK_TIME

            cursor.execute("""
            UPDATE totp_accounts
            SET failed_attempts = ?, locked_until = ?
            WHERE user_id = ?
            """, (attempts, locked_until, user_id))

            connection.commit()
            return False, "Too many attempts. Account temporarily locked."

        # Generate expected code
        expected_code = generate_totp(
            secret,
            timestamp=current_time
        )

        # Check the entered code
        if not hmac.compare_digest(
            str(entered_code),
            expected_code
        ):

            attempts += 1

            new_locked_until = 0

            if attempts >= MAX_ATTEMPTS:
                new_locked_until = current_time + LOCK_TIME

            cursor.execute("""
            UPDATE totp_accounts
            SET failed_attempts = ?, locked_until = ?
            WHERE user_id = ?
            """, (attempts, new_locked_until, user_id))

            connection.commit()

            if attempts >= MAX_ATTEMPTS:
                return False, "Too many attempts. Account temporarily locked."

            return False, "Invalid verification code."

        # Reject a previously used code
        if current_counter <= last_used:
            connection.rollback()
            return False, "This code has already been used."

        # Save successful verification
        cursor.execute("""
        UPDATE totp_accounts
        SET last_used_counter = ?,
            failed_attempts = 0,
            locked_until = 0
        WHERE user_id = ?
        """, (current_counter, user_id))

        connection.commit()

        return True, "TOTP verification successful."

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Create the database table when this file is run
if __name__ == "__main__":

    create_totp_table()

    print("TOTP table created successfully!")
