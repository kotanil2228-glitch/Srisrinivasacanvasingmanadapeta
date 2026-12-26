"""
SRI SRINIVASA CANVASING - Authentication, Security, Validation & Utilities
Mandapeta, Andhra Pradesh
"""

import os
import re
import io
import base64
import secrets
import string
import datetime
from functools import wraps
from flask import session, redirect, url_for, flash, request, abort, current_app
from werkzeug.security import generate_password_hash, check_password_hash
import qrcode
from PIL import Image

import db


def hash_password(password: str) -> str:
    """Hash password securely using Werkzeug's default scrypt / pbkdf2."""
    return generate_password_hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Safely verify hashed password."""
    if not hashed_password:
        return False
    return check_password_hash(hashed_password, plain_password)


def mask_aadhaar(aadhaar: str) -> str:
    """
    Masks 12-digit Aadhaar to display only the last 4 digits:
    e.g. 123456789012 -> XXXX-XXXX-9012
    """
    if not aadhaar:
        return ""
    clean = re.sub(r"\D", "", str(aadhaar))
    if len(clean) >= 4:
        last4 = clean[-4:]
        return f"XXXX-XXXX-{last4}"
    return "XXXX-XXXX-XXXX"


def mask_mobile(mobile: str) -> str:
    """
    Masks 10-digit mobile number:
    e.g. 9848012345 -> 98480****5
    """
    if not mobile:
        return ""
    clean = re.sub(r"\D", "", str(mobile))
    if len(clean) == 10:
        return f"{clean[:5]}****{clean[-1]}"
    elif len(clean) > 4:
        return f"{clean[:2]}****{clean[-2:]}"
    return clean


def validate_mobile(mobile: str) -> bool:
    """Validates 10-digit Indian mobile number starting with 6, 7, 8, or 9."""
    if not mobile:
        return False
    return bool(re.match(r"^[6-9]\d{9}$", str(mobile).strip()))


def validate_aadhaar(aadhaar: str) -> bool:
    """Validates 12-digit Aadhaar number."""
    if not aadhaar:
        return False
    clean = re.sub(r"[\s\-]", "", str(aadhaar).strip())
    return bool(re.match(r"^\d{12}$", clean))


def validate_vehicle(vehicle: str) -> bool:
    """Checks that vehicle number is non-empty and reasonably structured."""
    if not vehicle:
        return False
    v = vehicle.strip().upper()
    return len(v) >= 4 and len(v) <= 20


def generate_csrf_token() -> str:
    """Generates and persists CSRF token in session."""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(24)
    return session["_csrf_token"]


def validate_csrf(token: str) -> bool:
    """Verifies CSRF token from form submission."""
    try:
        if current_app and current_app.config.get("TESTING"):
            return True
    except Exception:
        pass

    session_token = session.get("_csrf_token")
    if not session_token or not token:
        return False
    return secrets.compare_digest(session_token, token)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def farmer_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("user_id") or session.get("role") != "farmer":
            flash("Farmer authentication required.", "danger")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("user_id") or session.get("role") != "admin":
            flash("Administrator authentication required.", "danger")
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated_function


def generate_transaction_id() -> str:
    """
    Generates a unique, readable transaction ID in the format:
    SSC-DDMMYYHMS (e.g., SSC-031226180942 for 03-Dec-2026 18:09:42)
    Ensures uniqueness via database verification; increments seconds on same-second collision.
    """
    base_dt = datetime.datetime.now()

    for offset_sec in range(120):
        candidate_dt = base_dt + datetime.timedelta(seconds=offset_sec)
        tx_id = f"SSC-{candidate_dt.strftime('%d%m%y%H%M%S')}"

        # Collision check against database
        existing = db.query_db("SELECT id FROM transactions WHERE transaction_id = ?", (tx_id,), one=True)
        if not existing:
            return tx_id

    # Fallback with microsecond suffix if >120 collisions occur simultaneously
    micro = datetime.datetime.now().strftime("%f")[:2]
    return f"SSC-{base_dt.strftime('%d%m%y%H%M%S')}{micro}"


def generate_qr_data_uri(verify_url: str) -> str:
    """
    Generates a QR Code for the verification URL and returns a base64 data URI (image/png).
    """
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(verify_url)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#0B1B3D", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    b64_str = base64.b64encode(buffer.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{b64_str}"


def save_qr_file(verify_url: str, transaction_id: str, output_dir: str) -> str:
    """
    Saves QR code image to static/qr/<transaction_id>.png and returns relative URL.
    """
    os.makedirs(output_dir, exist_ok=True)
    filename = f"{transaction_id}.png"
    file_path = os.path.join(output_dir, filename)

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(verify_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0B1B3D", back_color="white")
    img.save(file_path, format="PNG")
    return f"/static/qr/{filename}"


def calculate_paddy_ledger(
    kata_kg,
    bags,
    short_qty=0.0,
    alv_qty=0.0,
    kgs_per_bag=75.0,
    rate=0.0,
    kirai=0.0,
    rusum=0.0,
) -> dict:
    """
    Calculate paddy weighbridge & net billing values matching the canvasing ledger:
    - Nikaram = (Kata - Short Qty - Alv Qty) / Kgs  (falls back to Bags if Kata <= 0)
    - Amount = round(((Kata - Short Qty - Alv Qty) / Kgs) * Rate)
    - Net = Amount - Kirai - Rusum
    """
    kata = float(kata_kg or 0.0)
    bags_int = int(bags or 0)
    short_q = max(0.0, float(short_qty or 0.0))
    alv_q = max(0.0, float(alv_qty or 0.0))
    kgs = float(kgs_per_bag or 75.0)
    if kgs <= 0:
        kgs = 75.0
    rate_val = max(0.0, float(rate or 0.0))
    kirai_val = max(0.0, float(kirai or 0.0))
    rusum_val = max(0.0, float(rusum or 0.0))

    if kata > 0:
        net_kata = max(0.0, kata - short_q - alv_q)
        exact_nikaram = net_kata / kgs
        nikaram = round(exact_nikaram, 2)
        amount = float(round(exact_nikaram * rate_val)) if rate_val > 0 else 0.0
    else:
        nikaram = float(bags_int)
        amount = round(nikaram * rate_val, 2) if rate_val > 0 else 0.0

    net_amount = round(amount - kirai_val - rusum_val, 2)
    return {
        "kata": round(kata, 2),
        "short_qty": round(short_q, 2),
        "alv_qty": round(alv_q, 2),
        "kgs_per_bag": round(kgs, 2),
        "nikaram": nikaram,
        "rate": round(rate_val, 2),
        "amount": amount,
        "kirai": round(kirai_val, 2),
        "rusum": round(rusum_val, 2),
        "net_amount": net_amount,
    }
