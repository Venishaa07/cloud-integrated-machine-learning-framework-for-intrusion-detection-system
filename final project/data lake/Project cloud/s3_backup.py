"""
S3 backup helper for users.db.

- Uploads a timestamped copy of users.db to the configured S3 bucket
- Server-side encryption (AES-256) is enabled on every upload
- Provides list/download helpers for disaster recovery

Configuration is loaded from `.env` in this directory. Missing config or
network errors are logged but never crash the host app.
"""
import os
import threading
import time
from datetime import datetime

from dotenv import load_dotenv

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
    _BOTO_AVAILABLE = True
except ImportError:
    _BOTO_AVAILABLE = False

_HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_HERE, '.env'))

AWS_ACCESS_KEY_ID = os.getenv('AWS_ACCESS_KEY_ID')
AWS_SECRET_ACCESS_KEY = os.getenv('AWS_SECRET_ACCESS_KEY')
AWS_REGION = os.getenv('AWS_REGION', 'us-east-1')
S3_BUCKET = os.getenv('S3_BUCKET')
BACKUP_INTERVAL_SECONDS = int(os.getenv('BACKUP_INTERVAL_SECONDS', '54000'))  # default 15 hours

DB_PATH = os.path.join(_HERE, 'users.db')
BACKUP_PREFIX = 'backups/'

# Shared state (protected by a lock)
_last_backup_time = None
_last_backup_key = None
_last_backup_error = None
_lock = threading.Lock()


def _client():
    if not _BOTO_AVAILABLE:
        raise RuntimeError("boto3 is not installed")
    if not (AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY and S3_BUCKET):
        raise RuntimeError("AWS credentials or bucket not configured (.env missing?)")
    return boto3.client(
        's3',
        aws_access_key_id=AWS_ACCESS_KEY_ID,
        aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
        region_name=AWS_REGION,
    )


def upload_db_backup():
    """Upload users.db to S3 with a timestamped key. Returns (success, message)."""
    global _last_backup_time, _last_backup_key, _last_backup_error
    if not os.path.exists(DB_PATH):
        return False, f"users.db not found at {DB_PATH}"
    try:
        s3 = _client()
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        key = f"{BACKUP_PREFIX}users_db_{timestamp}.db"
        s3.upload_file(
            DB_PATH,
            S3_BUCKET,
            key,
            ExtraArgs={
                'ServerSideEncryption': 'AES256',
                'ContentType': 'application/vnd.sqlite3',
                'Metadata': {
                    'uploaded_at': datetime.now().isoformat(),
                    'source': 'security-analysis-app',
                },
            },
        )
        with _lock:
            _last_backup_time = datetime.now()
            _last_backup_key = key
            _last_backup_error = None
        print(f"[S3] Backup uploaded: s3://{S3_BUCKET}/{key}")
        return True, key
    except (BotoCoreError, ClientError, NoCredentialsError, RuntimeError) as e:
        msg = f"{type(e).__name__}: {e}"
        with _lock:
            _last_backup_error = msg
        print(f"[S3] Backup FAILED: {msg}")
        return False, msg


def list_backups(limit=50):
    """Return a list of backup objects in S3, newest first."""
    try:
        s3 = _client()
        resp = s3.list_objects_v2(Bucket=S3_BUCKET, Prefix=BACKUP_PREFIX, MaxKeys=limit)
        items = resp.get('Contents', []) or []
        items.sort(key=lambda o: o['LastModified'], reverse=True)
        return [{
            'key': o['Key'],
            'size': o['Size'],
            'last_modified': o['LastModified'].strftime('%Y-%m-%d %H:%M:%S UTC'),
        } for o in items]
    except (BotoCoreError, ClientError, NoCredentialsError, RuntimeError) as e:
        print(f"[S3] list_backups failed: {e}")
        return []


def download_backup(key, dest_path):
    """Download a specific backup object to `dest_path`."""
    try:
        s3 = _client()
        s3.download_file(S3_BUCKET, key, dest_path)
        return True, dest_path
    except (BotoCoreError, ClientError, NoCredentialsError, RuntimeError) as e:
        return False, str(e)


def get_status():
    """Return the current backup status for the admin dashboard."""
    with _lock:
        return {
            'configured': bool(AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY and S3_BUCKET),
            'bucket': S3_BUCKET,
            'region': AWS_REGION,
            'interval_seconds': BACKUP_INTERVAL_SECONDS,
            'interval_human': _humanize(BACKUP_INTERVAL_SECONDS),
            'last_backup_time': _last_backup_time.strftime('%Y-%m-%d %H:%M:%S') if _last_backup_time else None,
            'last_backup_key': _last_backup_key,
            'last_backup_error': _last_backup_error,
        }


def _humanize(seconds):
    if seconds >= 3600:
        return f"{seconds // 3600} hour(s)"
    if seconds >= 60:
        return f"{seconds // 60} minute(s)"
    return f"{seconds} second(s)"


def start_scheduler():
    """Spawn a background daemon thread that uploads on `BACKUP_INTERVAL_SECONDS`."""
    if not _BOTO_AVAILABLE:
        print("[S3] boto3 not installed — scheduler disabled")
        return
    if not (AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY and S3_BUCKET):
        print("[S3] Credentials missing — scheduler disabled")
        return

    def _loop():
        # Wait the full interval between uploads; a manual /admin/backup_now
        # can be used for an immediate backup.
        while True:
            time.sleep(BACKUP_INTERVAL_SECONDS)
            upload_db_backup()

    t = threading.Thread(target=_loop, name='s3-backup-scheduler', daemon=True)
    t.start()
    print(f"[S3] Scheduler started — uploads every {_humanize(BACKUP_INTERVAL_SECONDS)}")
