"""Security helpers: file encryption at rest, login throttling, audit logging."""
import os
import time
import uuid
from functools import wraps

from cryptography.fernet import Fernet
from flask import abort, current_app, request
from flask_login import current_user

from models import AuditLog, db

_failed = {}  # key -> (count, first_failure_time)


def get_fernet():
    key = current_app.config.get("FERNET_KEY")
    if not key:
        # Dev convenience: persist a generated key next to the app (NOT for production)
        key_path = os.path.join(current_app.instance_path, "dev_fernet.key")
        os.makedirs(current_app.instance_path, exist_ok=True)
        if not os.path.exists(key_path):
            with open(key_path, "wb") as f:
                f.write(Fernet.generate_key())
        with open(key_path, "rb") as f:
            key = f.read()
    return Fernet(key)


def save_encrypted(file_storage):
    """Encrypt an uploaded file and store it; returns the stored file name."""
    os.makedirs(current_app.config["UPLOAD_DIR"], exist_ok=True)
    stored = uuid.uuid4().hex + ".enc"
    data = get_fernet().encrypt(file_storage.read())
    with open(os.path.join(current_app.config["UPLOAD_DIR"], stored), "wb") as f:
        f.write(data)
    return stored


def read_decrypted(stored_name):
    path = os.path.join(current_app.config["UPLOAD_DIR"], os.path.basename(stored_name))
    with open(path, "rb") as f:
        return get_fernet().decrypt(f.read())


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in current_app.config["ALLOWED_EXTENSIONS"]


def is_locked_out(email):
    entry = _failed.get(email)
    if not entry:
        return False
    count, first = entry
    if time.time() - first > current_app.config["LOCKOUT_SECONDS"]:
        _failed.pop(email, None)
        return False
    return count >= current_app.config["MAX_FAILED_LOGINS"]


def record_failure(email):
    count, first = _failed.get(email, (0, time.time()))
    _failed[email] = (count + 1, first)


def clear_failures(email):
    _failed.pop(email, None)


def audit(action, user_id=None):
    uid = user_id if user_id is not None else (current_user.id if current_user.is_authenticated else None)
    db.session.add(AuditLog(user_id=uid, action=action, ip=request.remote_addr))
    db.session.commit()


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper
