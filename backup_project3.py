from pathlib import Path
import shutil

BASE_DIR = Path(__file__).parent

# Original project files
DB_FILE = BASE_DIR / "data" / "medical_system.db"
KEYS_DIR = BASE_DIR / "keys"

# Backup folder
BACKUP_DIR = BASE_DIR / "backup"

BACKUP_DIR.mkdir(exist_ok=True)

# Copy database
shutil.copy2(
    DB_FILE,
    BACKUP_DIR / "medical_system.db"
)

# Copy encryption keys
shutil.copytree(
    KEYS_DIR,
    BACKUP_DIR / "keys",
    dirs_exist_ok=True
)

print("Backup completed successfully!")