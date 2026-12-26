"""
SRI SRINIVASA CANVASING
Mandapeta, East Godavari District, Andhra Pradesh, India
Paddy Canvasing & Commission Business Web Application
"""

import os
import sys
import re
import datetime
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort,
    send_from_directory,
)

import db
import auth

app = Flask(__name__)

# Application Configuration
app.secret_key = os.environ.get("SECRET_KEY", "srinivasa_secret_key_mandapeta_godavari_2026")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = datetime.timedelta(hours=12)

# Ensure database tables exist & migrations run
db.migrate_and_init_db()


# ---------------- CONTEXT PROCESSORS & FILTERS ----------------

@app.context_processor
def inject_global_data():
    return {
        "business_name": "SRI SRINIVASA CANVASING",
        "business_location": "Mandapeta, East Godavari District, Andhra Pradesh",
        "business_address": "Main Road, Mandapeta, East Godavari District, AP - 533308",
        "current_year": datetime.datetime.now().year,
        "csrf_token": auth.generate_csrf_token,
        "mask_aadhaar": auth.mask_aadhaar,
        "mask_mobile": auth.mask_mobile,
    }


# ---------------- HOME ROUTE ----------------

@app.route("/")
def home():
    """
    Public Home Page:
    Accessible without logging in.
    Displays Sri Srinivasa Canvasing business introduction, Mandapeta East Godavari location,
    and action buttons for Farmer Login, Farmer Registration, and Admin Login.
    """
    return render_template("home.html")


# ---------------- FARMER REGISTRATION ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    """
    Farmer Registration:
    - Server-side validation of all fields (Name, Mobile, Aadhaar, Village, Password).
    - Validates 10-digit mobile number format and checks for duplicates.
    - Validates 12-digit Aadhaar number format.
    - Verifies password confirmation.
    - Hashes password securely before saving.
    """
    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security validation failed (CSRF). Please try again.", "danger")
            return redirect(url_for("register"))

        name = request.form.get("name", "").strip()
        mobile = request.form.get("mobile", "").strip()
        aadhaar = request.form.get("aadhaar", "").strip()
        village = request.form.get("village", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Server-side validation
        errors = []
        if not name or len(name) < 2:
            errors.append("Please enter a valid farmer name.")
        if not auth.validate_mobile(mobile):
            errors.append("Please enter a valid 10-digit mobile number starting with 6, 7, 8, or 9.")
        if not auth.validate_aadhaar(aadhaar):
            errors.append("Please enter a valid 12-digit Aadhaar number.")
        if not village or len(village) < 2:
            errors.append("Please enter your village name.")
        if not password or len(password) < 6:
            errors.append("Password must be at least 6 characters long.")
        if password != confirm_password:
            errors.append("Password and Confirm Password do not match.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "register.html",
                name=name,
                mobile=mobile,
                aadhaar=aadhaar,
                village=village,
            )

        # Check duplicate mobile number
        existing = db.query_db("SELECT id FROM farmers WHERE mobile = ?", (mobile,), one=True)
        if existing:
            flash("Mobile number is already registered. Please login to your account.", "warning")
            return redirect(url_for("login"))

        # Secure password hashing
        pwd_hash = auth.hash_password(password)
        now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            db.query_db(
                """
                INSERT INTO farmers (name, mobile, aadhaar, village, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (name, mobile, aadhaar, village, pwd_hash, now_iso),
                commit=True,
            )
            flash("Registration successful! You can now log in with your mobile number.", "success")
            return redirect(url_for("login"))
        except Exception as e:
            flash(f"An error occurred while creating your account. Please try again.", "danger")
            return redirect(url_for("register"))

    return render_template("register.html")


# ---------------- FARMER LOGIN & LOGOUT ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Farmer Login:
    - Verifies mobile number and hashed password.
    - Regenerates session to prevent fixation.
    - Redirects to farmer dashboard upon success.
    """
    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed. Please refresh and try again.", "danger")
            return redirect(url_for("login"))

        mobile = request.form.get("mobile", "").strip()
        password = request.form.get("password", "")

        if not mobile or not password:
            flash("Please enter both mobile number and password.", "danger")
            return render_template("login.html", mobile=mobile)

        farmer = db.query_db("SELECT * FROM farmers WHERE mobile = ?", (mobile,), one=True)

        if farmer:
            stored_hash = farmer["password_hash"]
            if stored_hash and auth.verify_password(password, stored_hash):
                session.clear()
                session.permanent = True
                session["user_id"] = farmer["id"]
                session["user_name"] = farmer["name"]
                session["mobile"] = farmer["mobile"]
                session["village"] = farmer["village"]
                session["role"] = "farmer"

                flash(f"Welcome back, {farmer['name']}!", "success")
                return redirect(url_for("farmer_dashboard"))
            elif not stored_hash and farmer.get("password") == password:
                new_hash = auth.hash_password(password)
                db.query_db("UPDATE farmers SET password_hash = ? WHERE id = ?", (new_hash, farmer["id"]), commit=True)
                session.clear()
                session.permanent = True
                session["user_id"] = farmer["id"]
                session["user_name"] = farmer["name"]
                session["mobile"] = farmer["mobile"]
                session["village"] = farmer["village"]
                session["role"] = "farmer"

                flash(f"Welcome, {farmer['name']}! Your account security was upgraded.", "success")
                return redirect(url_for("farmer_dashboard"))

        flash("Invalid mobile number or password. Please verify and try again.", "danger")
        return render_template("login.html", mobile=mobile)

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been safely logged out.", "info")
    return redirect(url_for("home"))


# ---------------- FARMER DASHBOARD ----------------

def _enrich_tx_row(tx):
    """Convert sqlite3.Row / dict into a dict enriched with computed ledger fields."""
    row = dict(tx)
    calc = auth.calculate_paddy_ledger(
        kata_kg=row.get("vehicle_weight_kg") or 0,
        bags=row.get("number_of_bags") or 0,
        short_qty=row.get("short_qty") or 0,
        alv_qty=row.get("alv_qty") or 0,
        kgs_per_bag=row.get("kgs_per_bag") or 75,
        rate=row.get("rate_per_bag") or 0,
        kirai=row.get("kirai") or 0,
        rusum=row.get("rusum") or 0,
    )
    row["waybill_no"] = row.get("waybill_no") or "X"
    row["kata"] = calc["kata"]
    row["short_qty"] = calc["short_qty"]
    row["alv_qty"] = calc["alv_qty"]
    row["kgs_per_bag"] = calc["kgs_per_bag"]
    row["nikaram"] = calc["nikaram"]
    row["effective_rate"] = calc["rate"]
    row["computed_amount"] = calc["amount"]
    row["kirai"] = calc["kirai"]
    row["rusum"] = calc["rusum"]
    row["net_amount"] = calc["net_amount"]
    return row


@app.route("/farmer/dashboard")
@auth.farmer_required
def farmer_dashboard():
    """
    Farmer Dashboard:
    - Displays farmer info and direct transaction ledger (no approval gate).
    - Summary cards: Total Transactions, Total Bags, Total Paddy Net (Debit), Credit Received & Balance.
    - Quick navigation, administrative notifications, and RTGS / payment credits.
    """
    farmer_id = session.get("user_id")
    farmer = db.query_db("SELECT * FROM farmers WHERE id = ?", (farmer_id,), one=True)
    if not farmer:
        session.clear()
        return redirect(url_for("login"))

    all_farmer_txs_raw = db.query_db(
        """
        SELECT t.*, r.mill_name AS current_mill_name
        FROM transactions t
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        WHERE t.farmer_id = ?
        ORDER BY t.id DESC
        """,
        (farmer_id,),
    )
    all_farmer_txs = [_enrich_tx_row(tx) for tx in all_farmer_txs_raw]

    total_tx = len(all_farmer_txs)
    total_bags = sum(int(r.get("number_of_bags") or 0) for r in all_farmer_txs)
    total_net_amount = round(sum(float(r.get("net_amount") or 0) for r in all_farmer_txs), 2)
    paid_tx = sum(1 for r in all_farmer_txs if r.get("payment_status") == "COMPLETED")

    # Fetch RTGS / credit payments for this farmer
    farmer_payments = db.query_db(
        """
        SELECT fp.*, r.mill_name AS mill_name
        FROM farmer_payments fp
        LEFT JOIN rice_mills r ON fp.rice_mill_id = r.id
        WHERE fp.farmer_id = ?
        ORDER BY fp.payment_date ASC, fp.id ASC
        """,
        (farmer_id,),
    )
    total_credit_amount = round(sum(float(p["credit_amount"] or 0) for p in farmer_payments), 2)
    balance_amount = round(total_net_amount - total_credit_amount, 2)

    recent_transactions = all_farmer_txs[:10]

    notifications = db.query_db(
        """
        SELECT * FROM notifications
        WHERE farmer_id = ?
        ORDER BY id DESC
        LIMIT 10
        """,
        (farmer_id,),
    )

    unread_notifications_count = db.query_db(
        "SELECT COUNT(*) FROM notifications WHERE farmer_id = ? AND is_read = 0",
        (farmer_id,),
        one=True,
    )[0]

    return render_template(
        "farmer_dashboard.html",
        farmer=farmer,
        total_tx=total_tx,
        total_bags=total_bags,
        total_net_amount=total_net_amount,
        total_credit_amount=total_credit_amount,
        balance_amount=balance_amount,
        farmer_payments=farmer_payments,
        paid_tx=paid_tx,
        recent_transactions=recent_transactions,
        notifications=notifications,
        unread_notifications_count=unread_notifications_count,
    )


@app.route("/farmer/notifications/<int:notif_id>/dismiss", methods=["POST"])
@auth.farmer_required
def farmer_dismiss_notification(notif_id):
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("farmer_dashboard"))

    farmer_id = session.get("user_id")
    db.query_db(
        "UPDATE notifications SET is_read = 1 WHERE id = ? AND farmer_id = ?",
        (notif_id, farmer_id),
        commit=True,
    )
    return redirect(url_for("farmer_dashboard"))


@app.route("/farmer/notifications/mark-all-read", methods=["POST"])
@auth.farmer_required
def farmer_mark_all_notifications_read():
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("farmer_dashboard"))

    farmer_id = session.get("user_id")
    db.query_db(
        "UPDATE notifications SET is_read = 1 WHERE farmer_id = ?",
        (farmer_id,),
        commit=True,
    )
    flash("All notifications marked as read.", "info")
    return redirect(url_for("farmer_dashboard"))


# ---------------- NEW PADDY TRANSACTION ----------------

@app.route("/farmer/transactions/new", methods=["GET", "POST"])
@auth.farmer_required
def new_transaction():
    farmer_id = session.get("user_id")
    farmer = db.query_db("SELECT * FROM farmers WHERE id = ?", (farmer_id,), one=True)
    if not farmer:
        return redirect(url_for("login"))

    active_mills = db.query_db(
        "SELECT id, mill_name, location FROM rice_mills WHERE is_active = 1 ORDER BY mill_name ASC"
    )

    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed. Please submit again.", "danger")
            return redirect(url_for("new_transaction"))

        rice_mill_id = request.form.get("rice_mill_id")
        paddy_type = request.form.get("paddy_type", "").strip()
        number_of_bags = request.form.get("number_of_bags", "").strip()
        vehicle_number = request.form.get("vehicle_number", "").strip().upper()
        vehicle_weight_kg = request.form.get("vehicle_weight_kg", "").strip()
        driver_mobile = request.form.get("driver_mobile", "").strip()
        village = request.form.get("village", farmer["village"]).strip()

        errors = []

        if not active_mills:
            errors.append("No active rice mills are currently available. Please contact administrator.")
        elif not rice_mill_id:
            errors.append("Please select a rice mill from the list.")
        else:
            try:
                mill_record = db.query_db(
                    "SELECT id, mill_name, is_active FROM rice_mills WHERE id = ?",
                    (int(rice_mill_id),),
                    one=True,
                )
                if not mill_record:
                    errors.append("Selected rice mill does not exist.")
                elif not mill_record["is_active"]:
                    errors.append("Selected rice mill is currently inactive. Please choose an active mill.")
            except (ValueError, TypeError):
                errors.append("Invalid rice mill selection.")

        if not paddy_type:
            errors.append("Please select or enter the paddy variety/type.")

        try:
            bags_int = int(number_of_bags)
            if bags_int <= 0:
                errors.append("Number of bags must be greater than zero.")
        except ValueError:
            errors.append("Please enter a valid whole number for bags.")

        if not auth.validate_vehicle(vehicle_number):
            errors.append("Please enter a valid vehicle number (e.g., AP 31 TX 1234).")

        try:
            weight_val = float(vehicle_weight_kg)
            if weight_val <= 0:
                errors.append("Vehicle weight must be greater than zero kilograms.")
        except ValueError:
            errors.append("Please enter a valid numeric vehicle weight in kilograms.")

        if not auth.validate_mobile(driver_mobile):
            errors.append("Please enter a valid 10-digit driver mobile number.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "transaction_form.html",
                farmer=farmer,
                active_mills=active_mills,
                form_data=request.form,
            )

        transaction_id = auth.generate_transaction_id()
        mill_snapshot = mill_record["mill_name"]
        now_dt = datetime.datetime.now()
        timestamp_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        calc = auth.calculate_paddy_ledger(kata_kg=weight_val, bags=bags_int, kgs_per_bag=75)

        try:
            db.query_db(
                """
                INSERT INTO transactions (
                    transaction_id, farmer_id, rice_mill_id, rice_mill_name_snapshot,
                    paddy_type, number_of_bags, vehicle_number, vehicle_weight_kg,
                    driver_mobile, transaction_timestamp, status, payment_status,
                    waybill_no, short_qty, alv_qty, kgs_per_bag, nikaram,
                    rate_per_bag, total_amount, kirai, rusum, net_amount, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RECORDED', 'PENDING', 'X', 0, 0, 75, ?, 0, 0, 0, 0, 0, ?)
                """,
                (
                    transaction_id,
                    farmer_id,
                    int(rice_mill_id),
                    mill_snapshot,
                    paddy_type,
                    bags_int,
                    vehicle_number,
                    weight_val,
                    driver_mobile,
                    timestamp_str,
                    calc["nikaram"],
                    timestamp_str,
                ),
                commit=True,
            )

            verify_url = request.url_root.rstrip("/") + url_for("verify_transaction", tx_id=transaction_id)
            qr_dir = os.path.join(app.root_path, "static", "qr")
            auth.save_qr_file(verify_url, transaction_id, qr_dir)

            flash(
                f"Paddy transaction {transaction_id} submitted successfully and recorded on both Farmer & Admin dashboards.",
                "success",
            )
            return redirect(url_for("farmer_transactions"))

        except Exception as e:
            flash(f"Failed to submit transaction: {e}", "danger")
            return render_template(
                "transaction_form.html",
                farmer=farmer,
                active_mills=active_mills,
                form_data=request.form,
            )

    return render_template("transaction_form.html", farmer=farmer, active_mills=active_mills, form_data={})


# ---------------- FARMER TRANSACTION HISTORY & DETAILS ----------------

@app.route("/farmer/transactions")
@auth.farmer_required
def farmer_transactions():
    """
    Farmer Transaction History:
    - Search by Transaction ID.
    - Filter by Status (ALL, PENDING, APPROVED, REJECTED).
    - Filter by Payment Status (ALL, PENDING, COMPLETED).
    - Filter by Date.
    - Displays only transactions belonging to the logged-in farmer.
    - Shows Rice Mill name, Bags, Weight, Approval Status, and Payment Status.
    """
    farmer_id = session.get("user_id")
    search_q = request.args.get("search", "").strip()
    status_filter = request.args.get("status", "ALL").strip().upper()
    payment_filter = request.args.get("payment_status", "ALL").strip().upper()
    date_filter = request.args.get("date", "").strip()

    sql = """
    SELECT t.*, r.mill_name AS current_mill_name
    FROM transactions t
    LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
    WHERE t.farmer_id = ?
    """
    params = [farmer_id]

    if search_q:
        sql += " AND t.transaction_id LIKE ?"
        params.append(f"%{search_q}%")

    if status_filter in ["PENDING", "APPROVED", "REJECTED"]:
        sql += " AND t.status = ?"
        params.append(status_filter)

    if payment_filter in ["PENDING", "COMPLETED"]:
        sql += " AND t.payment_status = ?"
        params.append(payment_filter)

    if date_filter:
        sql += " AND t.transaction_timestamp LIKE ?"
        params.append(f"{date_filter}%")

    sql += " ORDER BY t.id DESC"

    transactions_raw = db.query_db(sql, params)
    transactions = [_enrich_tx_row(tx) for tx in transactions_raw]

    return render_template(
        "transaction_history.html",
        transactions=transactions,
        search_q=search_q,
        status_filter=status_filter,
        payment_filter=payment_filter,
        date_filter=date_filter,
    )


@app.route("/farmer/transactions/<tx_id>")
@auth.farmer_required
def farmer_transaction_details(tx_id):
    farmer_id = session.get("user_id")
    tx_raw = db.query_db(
        """
        SELECT t.*, f.name AS farmer_name, f.mobile AS farmer_mobile, f.village AS farmer_village,
               r.mill_name AS current_mill_name, r.location AS mill_location
        FROM transactions t
        JOIN farmers f ON t.farmer_id = f.id
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        WHERE t.transaction_id = ? AND t.farmer_id = ?
        """,
        (tx_id, farmer_id),
        one=True,
    )

    if not tx_raw:
        flash("Transaction not found or you do not have permission to view it.", "danger")
        return redirect(url_for("farmer_transactions"))

    tx = _enrich_tx_row(tx_raw)
    return render_template("transaction_details.html", tx=tx)


# ---------------- ADMINISTRATOR LOGIN & LOGOUT ----------------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed. Please refresh and try again.", "danger")
            return redirect(url_for("admin_login"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter both username and password.", "danger")
            return render_template("admin_login.html", username=username)

        admin = db.query_db("SELECT * FROM admins WHERE username = ?", (username,), one=True)

        if admin:
            stored_hash = admin["password_hash"]
            if stored_hash and auth.verify_password(password, stored_hash):
                session.clear()
                session.permanent = True
                session["user_id"] = admin["id"]
                session["username"] = admin["username"]
                session["role"] = "admin"

                flash(f"Administrator {admin['username']} authenticated successfully.", "success")
                return redirect(url_for("admin_dashboard"))
            elif not stored_hash and admin.get("password") == password:
                new_hash = auth.hash_password(password)
                db.query_db("UPDATE admins SET password_hash = ? WHERE id = ?", (new_hash, admin["id"]), commit=True)
                session.clear()
                session.permanent = True
                session["user_id"] = admin["id"]
                session["username"] = admin["username"]
                session["role"] = "admin"

                flash(f"Administrator {admin['username']} authenticated.", "success")
                return redirect(url_for("admin_dashboard"))

        flash("Invalid administrator credentials.", "danger")
        return render_template("admin_login.html", username=username)

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    flash("Administrator session closed.", "info")
    return redirect(url_for("admin_login"))


@app.route("/admin/change-credentials", methods=["GET", "POST"])
@auth.admin_required
def admin_change_credentials():
    admin_id = session.get("user_id")
    admin = db.query_db("SELECT * FROM admins WHERE id = ?", (admin_id,), one=True)
    if not admin:
        flash("Administrator record not found.", "danger")
        return redirect(url_for("admin_login"))

    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed. Please refresh and try again.", "danger")
            return redirect(url_for("admin_change_credentials"))

        current_password = request.form.get("current_password", "")
        new_username = request.form.get("new_username", "").strip()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = []

        # 1. Verify current password
        stored_hash = admin["password_hash"]
        if not stored_hash or not auth.verify_password(current_password, stored_hash):
            errors.append("Current password entered is incorrect.")

        # 2. Validate new username
        if not new_username:
            errors.append("Username cannot be empty.")
        elif len(new_username) < 3 or len(new_username) > 50:
            errors.append("Username must be between 3 and 50 characters.")
        elif not re.match(r"^[a-zA-Z0-9_.-]+$", new_username):
            errors.append("Username may only contain letters, numbers, underscores, dots, or hyphens.")
        else:
            existing = db.query_db(
                "SELECT id FROM admins WHERE username = ? AND id != ?",
                (new_username, admin_id),
                one=True,
            )
            if existing:
                errors.append(f"Username '{new_username}' is already in use by another administrator.")

        # 3. Validate new password
        if not new_password:
            errors.append("New password cannot be empty.")
        elif len(new_password) < 6:
            errors.append("New password must be at least 6 characters long.")
        elif new_password != confirm_password:
            errors.append("New password and confirmation do not match.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("admin_change_credentials.html", admin=admin, new_username=new_username)

        # 4. Perform update
        new_hash = auth.hash_password(new_password)
        db.query_db(
            "UPDATE admins SET username = ?, password_hash = ? WHERE id = ?",
            (new_username, new_hash, admin_id),
            commit=True,
        )

        session["username"] = new_username
        flash(f"Administrator credentials updated successfully! New username: '{new_username}'.", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin_change_credentials.html", admin=admin, new_username=admin["username"])


# ---------------- ADMINISTRATOR DASHBOARD ----------------

@app.route("/admin/dashboard")
@auth.admin_required
def admin_dashboard():
    total_farmers = db.query_db("SELECT COUNT(*) FROM farmers", one=True)[0]
    total_mills = db.query_db("SELECT COUNT(*) FROM rice_mills", one=True)[0]
    active_mills = db.query_db("SELECT COUNT(*) FROM rice_mills WHERE is_active = 1", one=True)[0]

    all_txs_raw = db.query_db(
        """
        SELECT t.*, f.name AS farmer_name, f.mobile AS farmer_mobile, f.village AS farmer_village,
               r.mill_name AS current_mill_name
        FROM transactions t
        JOIN farmers f ON t.farmer_id = f.id
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        ORDER BY t.id DESC
        """
    )
    all_txs = [_enrich_tx_row(tx) for tx in all_txs_raw]

    total_tx = len(all_txs)
    total_bags = sum(int(r.get("number_of_bags") or 0) for r in all_txs)
    total_net_amount = round(sum(float(r.get("net_amount") or 0) for r in all_txs), 2)
    paid_tx = sum(1 for r in all_txs if r.get("payment_status") == "COMPLETED")

    total_credit_amount = db.query_db("SELECT COALESCE(SUM(credit_amount), 0) FROM farmer_payments", one=True)[0] or 0
    total_credit_amount = round(float(total_credit_amount), 2)
    balance_amount = round(total_net_amount - total_credit_amount, 2)

    recent_transactions = all_txs[:12]

    return render_template(
        "admin_dashboard.html",
        total_farmers=total_farmers,
        total_mills=total_mills,
        active_mills=active_mills,
        total_tx=total_tx,
        total_bags=total_bags,
        total_net_amount=total_net_amount,
        total_credit_amount=total_credit_amount,
        balance_amount=balance_amount,
        paid_tx=paid_tx,
        recent_transactions=recent_transactions,
    )


# ---------------- RICE MILL MANAGEMENT (ADMIN ONLY) ----------------

@app.route("/admin/rice-mills")
@auth.admin_required
def manage_rice_mills():
    search_q = request.args.get("q", "").strip()
    if search_q:
        mills = db.query_db(
            "SELECT * FROM rice_mills WHERE mill_name LIKE ? OR location LIKE ? ORDER BY id DESC",
            (f"%{search_q}%", f"%{search_q}%"),
        )
    else:
        mills = db.query_db("SELECT * FROM rice_mills ORDER BY id DESC")

    return render_template("manage_rice_mills.html", mills=mills, search_q=search_q)


@app.route("/admin/rice-mills/new", methods=["GET", "POST"])
@auth.admin_required
def add_rice_mill():
    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed.", "danger")
            return redirect(url_for("add_rice_mill"))

        mill_name = request.form.get("mill_name", "").strip()
        location = request.form.get("location", "").strip()

        if not mill_name:
            flash("Rice mill name is required.", "danger")
            return render_template("rice_mill_form.html", mode="Add", mill_name=mill_name, location=location)

        existing = db.query_db(
            "SELECT id FROM rice_mills WHERE LOWER(TRIM(mill_name)) = LOWER(?)",
            (mill_name,),
            one=True,
        )
        if existing:
            flash(f"A rice mill with the name '{mill_name}' already exists.", "warning")
            return render_template("rice_mill_form.html", mode="Add", mill_name=mill_name, location=location)

        now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.query_db(
            "INSERT INTO rice_mills (mill_name, location, is_active, created_at, updated_at) VALUES (?, ?, 1, ?, ?)",
            (mill_name, location, now_iso, now_iso),
            commit=True,
        )
        flash(f"Rice mill '{mill_name}' added successfully.", "success")
        return redirect(url_for("manage_rice_mills"))

    return render_template("rice_mill_form.html", mode="Add", mill_name="", location="")


@app.route("/admin/rice-mills/<int:mill_id>/edit", methods=["GET", "POST"])
@auth.admin_required
def edit_rice_mill(mill_id):
    mill = db.query_db("SELECT * FROM rice_mills WHERE id = ?", (mill_id,), one=True)
    if not mill:
        flash("Rice mill not found.", "danger")
        return redirect(url_for("manage_rice_mills"))

    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed.", "danger")
            return redirect(url_for("edit_rice_mill", mill_id=mill_id))

        mill_name = request.form.get("mill_name", "").strip()
        location = request.form.get("location", "").strip()

        if not mill_name:
            flash("Rice mill name cannot be empty.", "danger")
            return render_template("rice_mill_form.html", mode="Edit", mill=mill, mill_name=mill_name, location=location)

        existing = db.query_db(
            "SELECT id FROM rice_mills WHERE LOWER(TRIM(mill_name)) = LOWER(?) AND id != ?",
            (mill_name, mill_id),
            one=True,
        )
        if existing:
            flash(f"Another rice mill with the name '{mill_name}' already exists.", "warning")
            return render_template("rice_mill_form.html", mode="Edit", mill=mill, mill_name=mill_name, location=location)

        now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.query_db(
            "UPDATE rice_mills SET mill_name = ?, location = ?, updated_at = ? WHERE id = ?",
            (mill_name, location, now_iso, mill_id),
            commit=True,
        )
        flash(f"Rice mill '{mill_name}' updated successfully.", "success")
        return redirect(url_for("manage_rice_mills"))

    return render_template("rice_mill_form.html", mode="Edit", mill=mill, mill_name=mill["mill_name"], location=mill["location"])


@app.route("/admin/rice-mills/<int:mill_id>/toggle", methods=["POST"])
@auth.admin_required
def toggle_rice_mill(mill_id):
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security check failed.", "danger")
        return redirect(url_for("manage_rice_mills"))

    mill = db.query_db("SELECT id, mill_name, is_active FROM rice_mills WHERE id = ?", (mill_id,), one=True)
    if not mill:
        flash("Rice mill not found.", "danger")
        return redirect(url_for("manage_rice_mills"))

    new_status = 0 if mill["is_active"] else 1
    now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    db.query_db(
        "UPDATE rice_mills SET is_active = ?, updated_at = ? WHERE id = ?",
        (new_status, now_iso, mill_id),
        commit=True,
    )

    action_label = "activated" if new_status == 1 else "deactivated"
    flash(f"Rice mill '{mill['mill_name']}' has been {action_label}.", "info")
    return redirect(url_for("manage_rice_mills"))


# ---------------- ADMIN TRANSACTION MANAGEMENT & APPROVAL ----------------

def _parse_iso_date(date_str):
    """Validate YYYY-MM-DD date string; return normalized string or empty string."""
    if not date_str:
        return ""
    cleaned = date_str.strip()
    try:
        datetime.datetime.strptime(cleaned, "%Y-%m-%d")
        return cleaned
    except ValueError:
        return ""


def _build_admin_tx_query(search_q="", status_filter="ALL", payment_filter="ALL",
                          mill_filter="", farmer_filter="", from_date="", to_date="",
                          date_filter="", sort_order="DESC"):
    """Build parameterized SQL and filter values for admin ledger & bank-style statements."""
    sql = """
    SELECT t.*, f.name AS farmer_name, f.mobile AS farmer_mobile, f.village AS farmer_village,
           r.mill_name AS current_mill_name, r.location AS mill_location,
           a.username AS decider_admin_username
    FROM transactions t
    JOIN farmers f ON t.farmer_id = f.id
    LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
    LEFT JOIN admins a ON t.decided_by_admin_id = a.id
    WHERE 1=1
    """
    params = []

    if search_q:
        sql += """ AND (
            t.transaction_id LIKE ? OR
            f.name LIKE ? OR
            f.mobile LIKE ? OR
            t.vehicle_number LIKE ? OR
            t.rice_mill_name_snapshot LIKE ? OR
            r.mill_name LIKE ?
        )"""
        q_wild = f"%{search_q}%"
        params.extend([q_wild, q_wild, q_wild, q_wild, q_wild, q_wild])

    if status_filter in ["PENDING", "APPROVED", "REJECTED"]:
        sql += " AND t.status = ?"
        params.append(status_filter)

    if payment_filter in ["PENDING", "COMPLETED"]:
        sql += " AND t.payment_status = ?"
        params.append(payment_filter)

    if mill_filter:
        try:
            sql += " AND t.rice_mill_id = ?"
            params.append(int(mill_filter))
        except ValueError:
            pass

    if farmer_filter:
        try:
            sql += " AND t.farmer_id = ?"
            params.append(int(farmer_filter))
        except ValueError:
            pass

    if from_date:
        sql += " AND t.transaction_timestamp >= ?"
        params.append(from_date)

    if to_date:
        sql += " AND t.transaction_timestamp <= ?"
        params.append(f"{to_date} 23:59:59")

    if date_filter and not from_date and not to_date:
        sql += " AND t.transaction_timestamp LIKE ?"
        params.append(f"{date_filter}%")

    order_dir = "ASC" if str(sort_order).upper() == "ASC" else "DESC"
    sql += f" ORDER BY t.transaction_timestamp {order_dir}, t.id {order_dir}"
    return sql, params


@app.route("/admin/transactions")
@auth.admin_required
def admin_transactions():
    search_q = request.args.get("search", "").strip()
    status_filter = request.args.get("status", "ALL").strip().upper()
    payment_filter = request.args.get("payment_status", "ALL").strip().upper()
    mill_filter = request.args.get("mill_id", "").strip()
    date_filter = _parse_iso_date(request.args.get("date", ""))
    from_date = _parse_iso_date(request.args.get("from_date", ""))
    to_date = _parse_iso_date(request.args.get("to_date", ""))

    if date_filter and not from_date and not to_date:
        from_date = date_filter
        to_date = date_filter

    sql, params = _build_admin_tx_query(
        search_q=search_q,
        status_filter=status_filter,
        payment_filter=payment_filter,
        mill_filter=mill_filter,
        from_date=from_date,
        to_date=to_date,
        date_filter=date_filter,
        sort_order="DESC",
    )

    transactions_raw = db.query_db(sql, params)
    transactions = [_enrich_tx_row(tx) for tx in transactions_raw]
    mills = db.query_db("SELECT id, mill_name FROM rice_mills ORDER BY mill_name ASC")

    return render_template(
        "admin_transactions.html",
        transactions=transactions,
        mills=mills,
        search_q=search_q,
        status_filter=status_filter,
        payment_filter=payment_filter,
        mill_filter=mill_filter,
        date_filter=date_filter,
        from_date=from_date,
        to_date=to_date,
    )


@app.route("/admin/transactions/statement")
@auth.admin_required
def admin_transaction_statement():
    """
    Printable Excel-Style Consolidated Sales & Ledger Statement:
    Matches the standard paddy canvasing sales sheet (S.No, Date, Lorry, Waybill,
    Variety, Bags, Kata, Short Qty, Alv Qty, Kgs, Nikaram, Rate, Amount, Kirai, Rusum, Net)
    and Payment Credit / Debit / Balance summary below.
    """
    search_q = request.args.get("search", "").strip()
    status_filter = request.args.get("status", "ALL").strip().upper()
    payment_filter = request.args.get("payment_status", "ALL").strip().upper()
    mill_filter = request.args.get("mill_id", "").strip()
    farmer_filter = request.args.get("farmer_id", "").strip()
    raw_from = request.args.get("from_date", "").strip()
    raw_to = request.args.get("to_date", "").strip()
    raw_date = request.args.get("date", "").strip()
    sort_order = request.args.get("sort", "ASC").strip().upper()
    if sort_order not in ("ASC", "DESC"):
        sort_order = "ASC"

    from_date = _parse_iso_date(raw_from)
    to_date = _parse_iso_date(raw_to)
    date_filter = _parse_iso_date(raw_date)

    if (raw_from and not from_date) or (raw_to and not to_date):
        flash("Invalid date format provided. Please use YYYY-MM-DD dates.", "warning")

    if date_filter and not from_date and not to_date:
        from_date = date_filter
        to_date = date_filter

    if from_date and to_date and from_date > to_date:
        from_date, to_date = to_date, from_date
        flash("From Date was after To Date; the date range was adjusted automatically.", "info")

    sql, params = _build_admin_tx_query(
        search_q=search_q,
        status_filter=status_filter,
        payment_filter=payment_filter,
        mill_filter=mill_filter,
        farmer_filter=farmer_filter,
        from_date=from_date,
        to_date=to_date,
        date_filter=date_filter,
        sort_order=sort_order,
    )

    transactions = db.query_db(sql, params)
    mills = db.query_db("SELECT id, mill_name FROM rice_mills ORDER BY mill_name ASC")
    farmers = db.query_db("SELECT id, name, mobile, village FROM farmers ORDER BY name ASC")

    # Enrich each row with computed Nikaram, Amount, Kirai, Rusum, Net
    tx_rows = [_enrich_tx_row(tx) for tx in transactions]

    total_count = len(tx_rows)
    total_bags = sum(int(r.get("number_of_bags") or 0) for r in tx_rows)
    total_weight_kg = sum(float(r.get("kata") or 0) for r in tx_rows)
    total_nikaram = round(sum(float(r.get("nikaram") or 0) for r in tx_rows), 2)
    grand_total_amount = round(sum(float(r.get("computed_amount") or 0) for r in tx_rows), 2)
    total_kirai = round(sum(float(r.get("kirai") or 0) for r in tx_rows), 2)
    total_rusum = round(sum(float(r.get("rusum") or 0) for r in tx_rows), 2)
    total_net_amount = round(sum(float(r.get("net_amount") or 0) for r in tx_rows), 2)
    est_net_weight_kg = total_bags * 75

    approved_count = sum(1 for r in tx_rows if r["status"] in ("APPROVED", "RECORDED"))
    pending_count = sum(1 for r in tx_rows if r["status"] == "PENDING")
    rejected_count = sum(1 for r in tx_rows if r["status"] == "REJECTED")
    paid_count = sum(1 for r in tx_rows if r["payment_status"] == "COMPLETED")
    unpaid_count = total_count - paid_count

    approved_bags = sum(int(r.get("number_of_bags") or 0) for r in tx_rows if r["status"] in ("APPROVED", "RECORDED"))
    paid_bags = sum(int(r.get("number_of_bags") or 0) for r in tx_rows if r["payment_status"] == "COMPLETED")

    # Fetch Credit / RTGS payments matching filters
    pay_sql = """
    SELECT fp.*, f.name AS farmer_name, r.mill_name AS mill_name
    FROM farmer_payments fp
    LEFT JOIN farmers f ON fp.farmer_id = f.id
    LEFT JOIN rice_mills r ON fp.rice_mill_id = r.id
    WHERE 1=1
    """
    pay_params = []
    if farmer_filter and farmer_filter.isdigit():
        pay_sql += " AND fp.farmer_id = ?"
        pay_params.append(int(farmer_filter))
    if mill_filter and mill_filter.isdigit():
        pay_sql += " AND fp.rice_mill_id = ?"
        pay_params.append(int(mill_filter))
    if from_date:
        pay_sql += " AND fp.payment_date >= ?"
        pay_params.append(from_date)
    if to_date:
        pay_sql += " AND fp.payment_date <= ?"
        pay_params.append(to_date)
    pay_sql += " ORDER BY fp.payment_date ASC, fp.id ASC"

    payment_entries = db.query_db(pay_sql, pay_params)
    total_credit_amount = round(sum(float(p["credit_amount"] or 0) for p in payment_entries), 2)
    total_debit_amount = total_net_amount
    balance_amount = round(total_debit_amount - total_credit_amount, 2)

    # Resolve selected mill / farmer display names
    selected_mill_name = None
    if mill_filter:
        for m in mills:
            if str(m["id"]) == str(mill_filter):
                selected_mill_name = m["mill_name"]
                break

    selected_farmer_name = None
    if farmer_filter:
        for f in farmers:
            if str(f["id"]) == str(farmer_filter):
                selected_farmer_name = f"{f['name']} ({f['village']})"
                break

    if from_date and to_date:
        period_label = f"{from_date}" if from_date == to_date else f"{from_date} to {to_date}"
    elif from_date:
        period_label = f"From {from_date} onwards"
    elif to_date:
        period_label = f"Up to {to_date}"
    else:
        period_label = "All Recorded Dates"

    now_dt = datetime.datetime.now()
    generated_at = now_dt.strftime("%Y-%m-%d %H:%M:%S")
    statement_ref = f"SSC-STMT-{now_dt.strftime('%Y%m%d-%H%M%S')}"

    today_str = now_dt.strftime("%Y-%m-%d")
    week_start_str = (now_dt - datetime.timedelta(days=6)).strftime("%Y-%m-%d")
    month_start_str = now_dt.strftime("%Y-%m-01")

    return render_template(
        "admin_statement.html",
        transactions=tx_rows,
        mills=mills,
        farmers=farmers,
        search_q=search_q,
        status_filter=status_filter,
        payment_filter=payment_filter,
        mill_filter=mill_filter,
        farmer_filter=farmer_filter,
        from_date=from_date,
        to_date=to_date,
        sort_order=sort_order,
        total_count=total_count,
        total_bags=total_bags,
        total_weight_kg=total_weight_kg,
        total_nikaram=total_nikaram,
        grand_total_amount=grand_total_amount,
        total_kirai=total_kirai,
        total_rusum=total_rusum,
        total_net_amount=total_net_amount,
        payment_entries=payment_entries,
        total_credit_amount=total_credit_amount,
        total_debit_amount=total_debit_amount,
        balance_amount=balance_amount,
        est_net_weight_kg=est_net_weight_kg,
        approved_count=approved_count,
        pending_count=pending_count,
        rejected_count=rejected_count,
        paid_count=paid_count,
        unpaid_count=unpaid_count,
        approved_bags=approved_bags,
        paid_bags=paid_bags,
        selected_mill_name=selected_mill_name,
        selected_farmer_name=selected_farmer_name,
        period_label=period_label,
        generated_at=generated_at,
        statement_ref=statement_ref,
        today_str=today_str,
        week_start_str=week_start_str,
        month_start_str=month_start_str,
    )


@app.route("/admin/transactions/statement/save-rates", methods=["POST"])
@auth.admin_required
def admin_save_statement_rates():
    """
    Save all inline Excel sheet fields (Waybill, Kata, Short Qty, Alv Qty, Kgs, Rate, Kirai, Rusum)
    entered in the Admin Statement view, compute Nikaram/Amount/Net, and notify affected farmers.
    """
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed. Please refresh and try again.", "danger")
        return redirect(url_for("admin_transaction_statement"))

    # Gather all transaction IDs submitted via rate_<tx_id> or kata_<tx_id>
    tx_ids = []
    seen = set()
    for key in request.form.keys():
        for prefix in ("rate_", "kata_", "waybill_", "short_", "alv_", "kgs_", "kirai_", "rusum_"):
            if key.startswith(prefix):
                tid = key[len(prefix):].strip()
                if tid and tid not in seen:
                    seen.add(tid)
                    tx_ids.append(tid)

    def _safe_float(raw, default_val=0.0):
        try:
            v = float(str(raw).strip())
            return v if v >= 0 else default_val
        except (ValueError, TypeError):
            return default_val

    updated_count = 0
    for tx_id in tx_ids:
        tx_row = db.query_db(
            """
            SELECT farmer_id, number_of_bags, vehicle_weight_kg, waybill_no,
                   short_qty, alv_qty, kgs_per_bag, rate_per_bag, kirai, rusum
            FROM transactions WHERE transaction_id = ?
            """,
            (tx_id,),
            one=True,
        )
        if not tx_row:
            continue

        bags = int(tx_row["number_of_bags"] or 0)
        waybill_no = request.form.get(f"waybill_{tx_id}", tx_row["waybill_no"] or "X").strip() or "X"
        kata = _safe_float(request.form.get(f"kata_{tx_id}"), float(tx_row["vehicle_weight_kg"] or 0))
        short_q = _safe_float(request.form.get(f"short_{tx_id}"), float(tx_row["short_qty"] or 0))
        alv_q = _safe_float(request.form.get(f"alv_{tx_id}"), float(tx_row["alv_qty"] or 0))
        kgs = _safe_float(request.form.get(f"kgs_{tx_id}"), float(tx_row["kgs_per_bag"] or 75))
        if kgs <= 0:
            kgs = 75.0
        rate_val = _safe_float(request.form.get(f"rate_{tx_id}"), float(tx_row["rate_per_bag"] or 0))
        kirai_val = _safe_float(request.form.get(f"kirai_{tx_id}"), float(tx_row["kirai"] or 0))
        rusum_val = _safe_float(request.form.get(f"rusum_{tx_id}"), float(tx_row["rusum"] or 0))

        calc = auth.calculate_paddy_ledger(
            kata_kg=kata,
            bags=bags,
            short_qty=short_q,
            alv_qty=alv_q,
            kgs_per_bag=kgs,
            rate=rate_val,
            kirai=kirai_val,
            rusum=rusum_val,
        )

        db.query_db(
            """
            UPDATE transactions
            SET waybill_no = ?,
                vehicle_weight_kg = ?,
                short_qty = ?,
                alv_qty = ?,
                kgs_per_bag = ?,
                nikaram = ?,
                rate_per_bag = ?,
                total_amount = ?,
                kirai = ?,
                rusum = ?,
                net_amount = ?
            WHERE transaction_id = ?
            """,
            (
                waybill_no,
                calc["kata"],
                calc["short_qty"],
                calc["alv_qty"],
                calc["kgs_per_bag"],
                calc["nikaram"],
                calc["rate"],
                calc["amount"],
                calc["kirai"],
                calc["rusum"],
                calc["net_amount"],
                tx_id,
            ),
            commit=True,
        )
        updated_count += 1

    flash(f"Saved Rate/Bag and calculated Total Amount for {updated_count} transaction(s) (with Net Amount & Weighbridge Ledger updated).", "success")
    return redirect(
        url_for(
            "admin_transaction_statement",
            from_date=request.form.get("filter_from_date", ""),
            to_date=request.form.get("filter_to_date", ""),
            status=request.form.get("filter_status", "ALL"),
            payment_status=request.form.get("filter_payment_status", "ALL"),
            mill_id=request.form.get("filter_mill_id", ""),
            farmer_id=request.form.get("filter_farmer_id", ""),
            sort=request.form.get("filter_sort", "ASC"),
            search=request.form.get("filter_search", ""),
        )
    )


@app.route("/admin/payments/add", methods=["POST"])
@auth.admin_required
def admin_add_payment():
    """
    Admin feature: Record RTGS / NEFT / Cash payment credit entry against a farmer's ledger.
    Visible on Admin Statement (Credit / Debit / Balance) and Farmer Dashboard.
    """
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_statement"))

    payment_date = _parse_iso_date(request.form.get("payment_date", "")) or datetime.datetime.now().strftime("%Y-%m-%d")
    description = request.form.get("description", "RTGS").strip() or "RTGS"
    credit_str = request.form.get("credit_amount", "").strip()
    farmer_id_str = request.form.get("farmer_id", "").strip()
    mill_id_str = request.form.get("rice_mill_id", "").strip()
    notes = request.form.get("notes", "").strip()

    try:
        credit_val = float(credit_str)
        if credit_val <= 0:
            raise ValueError("Must be positive")
    except ValueError:
        flash("Please enter a valid positive Credit / Payment amount.", "danger")
        return redirect(url_for("admin_transaction_statement"))

    farmer_id_val = int(farmer_id_str) if farmer_id_str.isdigit() else None
    mill_id_val = int(mill_id_str) if mill_id_str.isdigit() else None
    admin_id = session.get("user_id")
    now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    db.query_db(
        """
        INSERT INTO farmer_payments (
            farmer_id, rice_mill_id, payment_date, description, credit_amount,
            notes, created_by_admin_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (farmer_id_val, mill_id_val, payment_date, description, round(credit_val, 2), notes, admin_id, now_iso),
        commit=True,
    )

    if farmer_id_val:
        db.create_notification(
            farmer_id=farmer_id_val,
            title=f"💰 Payment Credit Recorded ({description}: ₹{credit_val:,.0f})",
            message=f"Sri Srinivasa Canvasing recorded a payment credit of ₹{credit_val:,.2f} via {description} on {payment_date}."
                    + (f" Note: {notes}" if notes else ""),
        )

    flash(f"Payment entry '{description}' of ₹{credit_val:,.2f} on {payment_date} added to statement ledger.", "success")
    return redirect(
        url_for(
            "admin_transaction_statement",
            from_date=request.form.get("filter_from_date", ""),
            to_date=request.form.get("filter_to_date", ""),
            status=request.form.get("filter_status", "ALL"),
            payment_status=request.form.get("filter_payment_status", "ALL"),
            mill_id=request.form.get("filter_mill_id", ""),
            farmer_id=request.form.get("filter_farmer_id", ""),
            sort=request.form.get("filter_sort", "ASC"),
            search=request.form.get("filter_search", ""),
        )
    )


@app.route("/admin/payments/<int:pay_id>/delete", methods=["POST"])
@auth.admin_required
def admin_delete_payment(pay_id):
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_statement"))

    db.query_db("DELETE FROM farmer_payments WHERE id = ?", (pay_id,), commit=True)
    flash("Payment credit entry removed from statement ledger.", "info")
    return redirect(
        url_for(
            "admin_transaction_statement",
            from_date=request.form.get("filter_from_date", ""),
            to_date=request.form.get("filter_to_date", ""),
            status=request.form.get("filter_status", "ALL"),
            payment_status=request.form.get("filter_payment_status", "ALL"),
            mill_id=request.form.get("filter_mill_id", ""),
            farmer_id=request.form.get("filter_farmer_id", ""),
            sort=request.form.get("filter_sort", "ASC"),
            search=request.form.get("filter_search", ""),
        )
    )


@app.route("/admin/transactions/<tx_id>")
@auth.admin_required
def admin_transaction_details(tx_id):
    tx_raw = db.query_db(
        """
        SELECT t.*, f.name AS farmer_name, f.mobile AS farmer_mobile, f.village AS farmer_village,
               f.aadhaar AS farmer_aadhaar,
               r.mill_name AS current_mill_name, r.location AS mill_location,
               a.username AS decider_admin_username
        FROM transactions t
        JOIN farmers f ON t.farmer_id = f.id
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        LEFT JOIN admins a ON t.decided_by_admin_id = a.id
        WHERE t.transaction_id = ?
        """,
        (tx_id,),
        one=True,
    )

    if not tx_raw:
        flash("Transaction not found.", "danger")
        return redirect(url_for("admin_transactions"))

    tx = _enrich_tx_row(tx_raw)
    mills = db.query_db("SELECT id, mill_name FROM rice_mills WHERE is_active = 1 ORDER BY mill_name ASC")

    return render_template("admin_transaction_details.html", tx=tx, mills=mills)


@app.route("/admin/transactions/<tx_id>/decision", methods=["POST"])
@auth.admin_required
def admin_transaction_decision(tx_id):
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    decision = request.form.get("decision", "").strip().upper()
    rejection_reason = request.form.get("rejection_reason", "").strip()

    if decision not in ["APPROVED", "REJECTED"]:
        flash("Invalid decision specified.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    tx = db.query_db("SELECT id, status, transaction_id FROM transactions WHERE transaction_id = ?", (tx_id,), one=True)
    if not tx:
        flash("Transaction not found.", "danger")
        return redirect(url_for("admin_transactions"))

    if tx["status"] != "PENDING":
        flash(
            f"Transaction {tx_id} has already been processed with status '{tx['status']}'. Repeated decisions are prevented.",
            "warning",
        )
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    admin_id = session.get("user_id")
    now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    db.query_db(
        """
        UPDATE transactions
        SET status = ?, decided_by_admin_id = ?, decision_timestamp = ?, rejection_reason = ?
        WHERE transaction_id = ? AND status = 'PENDING'
        """,
        (decision, admin_id, now_iso, rejection_reason if decision == "REJECTED" else None, tx_id),
        commit=True,
    )

    if decision == "APPROVED":
        verify_url = request.url_root.rstrip("/") + url_for("verify_transaction", tx_id=tx_id)
        qr_dir = os.path.join(app.root_path, "static", "qr")
        auth.save_qr_file(verify_url, tx_id, qr_dir)

    flash(f"Transaction {tx_id} successfully marked as {decision}.", "success")
    return redirect(url_for("admin_transaction_details", tx_id=tx_id))


# ---------------- ADMIN PAYMENT COMPLETION WORKFLOW ----------------

@app.route("/admin/transactions/<tx_id>/payment", methods=["POST"])
@auth.admin_required
def admin_transaction_payment(tx_id):
    """
    Admin feature: Mark payment as completed or pending for a transaction.
    This settlement status is immediately visible to the farmer across their
    dashboard, transaction history, details, and receipt.
    """
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    tx = db.query_db("SELECT id, status, payment_status FROM transactions WHERE transaction_id = ?", (tx_id,), one=True)
    if not tx:
        flash("Transaction not found.", "danger")
        return redirect(url_for("admin_transactions"))

    payment_status = request.form.get("payment_status", "COMPLETED").strip().upper()
    payment_notes = request.form.get("payment_notes", "").strip()
    now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if payment_status == "COMPLETED":
        db.query_db(
            """
            UPDATE transactions
            SET payment_status = 'COMPLETED', payment_timestamp = ?, payment_notes = ?
            WHERE transaction_id = ?
            """,
            (now_iso, payment_notes or "Settled via Sri Srinivasa Canvasing office", tx_id),
            commit=True,
        )
        flash(f"Payment marked as COMPLETED for transaction {tx_id}. The farmer can now see this status.", "success")
    else:
        db.query_db(
            """
            UPDATE transactions
            SET payment_status = 'PENDING', payment_timestamp = NULL, payment_notes = ?
            WHERE transaction_id = ?
            """,
            (payment_notes, tx_id),
            commit=True,
        )
        flash(f"Payment status reset to PENDING for transaction {tx_id}.", "info")

    return redirect(url_for("admin_transaction_details", tx_id=tx_id))


@app.route("/admin/transactions/<tx_id>/rate", methods=["POST"])
@auth.admin_required
def admin_transaction_rate(tx_id):
    """
    Admin feature: Set or update rate per bag (INR) and calculate total_amount & net_amount for a transaction.
    """
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    tx = db.query_db(
        """
        SELECT id, farmer_id, number_of_bags, vehicle_weight_kg, short_qty, alv_qty,
               kgs_per_bag, kirai, rusum
        FROM transactions WHERE transaction_id = ?
        """,
        (tx_id,),
        one=True,
    )
    if not tx:
        flash("Transaction not found.", "danger")
        return redirect(url_for("admin_transactions"))

    rate_str = request.form.get("rate_per_bag", "").strip()
    try:
        rate_val = float(rate_str) if rate_str != "" else 0.0
        if rate_val < 0:
            raise ValueError("Negative rate")
    except ValueError:
        flash("Please enter a valid non-negative rate per bag.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    calc = auth.calculate_paddy_ledger(
        kata_kg=tx["vehicle_weight_kg"] or 0,
        bags=tx["number_of_bags"] or 0,
        short_qty=tx["short_qty"] or 0,
        alv_qty=tx["alv_qty"] or 0,
        kgs_per_bag=tx["kgs_per_bag"] or 75,
        rate=rate_val,
        kirai=tx["kirai"] or 0,
        rusum=tx["rusum"] or 0,
    )
    db.query_db(
        "UPDATE transactions SET nikaram = ?, rate_per_bag = ?, total_amount = ?, net_amount = ? WHERE transaction_id = ?",
        (calc["nikaram"], calc["rate"], calc["amount"], calc["net_amount"], tx_id),
        commit=True,
    )
    flash(f"Rate updated to ₹{calc['rate']:,.2f} (Amount: ₹{calc['amount']:,.2f}, Net: ₹{calc['net_amount']:,.2f}).", "success")
    return redirect(url_for("admin_transaction_details", tx_id=tx_id))


@app.route("/admin/transactions/<tx_id>/ledger", methods=["POST"])
@auth.admin_required
def admin_transaction_ledger(tx_id):
    """
    Admin feature: Update full weighbridge & billing ledger fields
    (Waybill, Kata, Short Qty, Alv Qty, Kgs, Rate, Kirai, Rusum) and notify farmer.
    """
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    tx = db.query_db("SELECT * FROM transactions WHERE transaction_id = ?", (tx_id,), one=True)
    if not tx:
        flash("Transaction not found.", "danger")
        return redirect(url_for("admin_transactions"))

    def _flt(name, default_val=0.0):
        raw = request.form.get(name, "").strip()
        if raw == "":
            return default_val
        v = float(raw)
        if v < 0:
            raise ValueError(f"{name} cannot be negative")
        return v

    try:
        waybill_no = request.form.get("waybill_no", "X").strip() or "X"
        kata = _flt("vehicle_weight_kg", float(tx["vehicle_weight_kg"] or 0))
        short_q = _flt("short_qty", float(tx["short_qty"] or 0))
        alv_q = _flt("alv_qty", float(tx["alv_qty"] or 0))
        kgs = _flt("kgs_per_bag", float(tx["kgs_per_bag"] or 75))
        if kgs <= 0:
            kgs = 75.0
        rate_val = _flt("rate_per_bag", float(tx["rate_per_bag"] or 0))
        kirai_val = _flt("kirai", float(tx["kirai"] or 0))
        rusum_val = _flt("rusum", float(tx["rusum"] or 0))
    except ValueError:
        flash("Please enter valid non-negative numbers for Kata, Short Qty, Alv Qty, Kgs, Rate, Kirai, and Rusum.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    calc = auth.calculate_paddy_ledger(
        kata_kg=kata,
        bags=tx["number_of_bags"] or 0,
        short_qty=short_q,
        alv_qty=alv_q,
        kgs_per_bag=kgs,
        rate=rate_val,
        kirai=kirai_val,
        rusum=rusum_val,
    )

    now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.query_db(
        """
        UPDATE transactions
        SET waybill_no = ?,
            vehicle_weight_kg = ?,
            short_qty = ?,
            alv_qty = ?,
            kgs_per_bag = ?,
            nikaram = ?,
            rate_per_bag = ?,
            total_amount = ?,
            kirai = ?,
            rusum = ?,
            net_amount = ?,
            is_admin_edited = 1,
            admin_edit_timestamp = ?,
            admin_edit_notes = ?
        WHERE transaction_id = ?
        """,
        (
            waybill_no,
            calc["kata"],
            calc["short_qty"],
            calc["alv_qty"],
            calc["kgs_per_bag"],
            calc["nikaram"],
            calc["rate"],
            calc["amount"],
            calc["kirai"],
            calc["rusum"],
            calc["net_amount"],
            now_iso,
            f"Weighbridge/Billing updated (Nikaram: {calc['nikaram']}, Rate: {calc['rate']}, Net: ₹{calc['net_amount']:,.0f})",
            tx_id,
        ),
        commit=True,
    )

    db.create_notification(
        farmer_id=tx["farmer_id"],
        transaction_id=tx_id,
        title=f"📊 Weighbridge & Billing Updated ({tx_id})",
        message=(
            f"Sri Srinivasa Canvasing updated weighbridge & billing for {tx_id}: "
            f"Kata {calc['kata']:,.0f} kg, Alv {calc['alv_qty']:,.0f}, Nikaram {calc['nikaram']}, "
            f"Rate ₹{calc['rate']:,.0f}, Kirai ₹{calc['kirai']:,.0f}, Rusum ₹{calc['rusum']:,.0f}, "
            f"Net Payable ₹{calc['net_amount']:,.0f}."
        ),
    )

    flash(f"Weighbridge & Net Billing updated for {tx_id} (Nikaram: {calc['nikaram']}, Net: ₹{calc['net_amount']:,.2f}). Farmer notified.", "success")
    return redirect(url_for("admin_transaction_details", tx_id=tx_id))


@app.route("/admin/transactions/<tx_id>/assign-mill", methods=["POST"])
@auth.admin_required
def admin_assign_mill(tx_id):
    token = request.form.get("csrf_token")
    if not auth.validate_csrf(token):
        flash("Security validation failed.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    mill_id = request.form.get("rice_mill_id")
    if not mill_id:
        flash("Please select a rice mill.", "warning")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    mill = db.query_db("SELECT id, mill_name FROM rice_mills WHERE id = ?", (int(mill_id),), one=True)
    if not mill:
        flash("Selected rice mill does not exist.", "danger")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    db.query_db(
        "UPDATE transactions SET rice_mill_id = ?, rice_mill_name_snapshot = ? WHERE transaction_id = ?",
        (mill["id"], mill["mill_name"], tx_id),
        commit=True,
    )

    flash(f"Rice mill '{mill['mill_name']}' assigned to transaction {tx_id}.", "success")
    return redirect(url_for("admin_transaction_details", tx_id=tx_id))


# ---------------- ADMIN FARMERS DIRECTORY ----------------

@app.route("/admin/farmers")
@auth.admin_required
def admin_farmers():
    farmers = db.query_db(
        """
        SELECT f.*, COUNT(t.id) AS tx_count
        FROM farmers f
        LEFT JOIN transactions t ON f.id = t.farmer_id
        GROUP BY f.id
        ORDER BY f.id DESC
        """
    )
    return render_template("admin_farmers.html", farmers=farmers)


# ---------------- ADMIN FARMER EDIT & MISTAKE CORRECTION ----------------

@app.route("/admin/farmers/<int:farmer_id>/edit", methods=["GET", "POST"])
@auth.admin_required
def admin_farmer_edit(farmer_id):
    farmer = db.query_db("SELECT * FROM farmers WHERE id = ?", (farmer_id,), one=True)
    if not farmer:
        flash("Farmer not found.", "danger")
        return redirect(url_for("admin_farmers"))

    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed. Please try again.", "danger")
            return redirect(url_for("admin_farmer_edit", farmer_id=farmer_id))

        name = request.form.get("name", "").strip()
        mobile = request.form.get("mobile", "").strip()
        aadhaar = request.form.get("aadhaar", "").strip()
        village = request.form.get("village", "").strip()
        new_password = request.form.get("new_password", "").strip()
        edit_notes = request.form.get("edit_notes", "").strip()

        errors = []
        if not name:
            errors.append("Farmer name is required.")
        if not auth.validate_mobile(mobile):
            errors.append("Valid 10-digit mobile number starting with 6, 7, 8, or 9 is required.")
        else:
            existing = db.query_db("SELECT id FROM farmers WHERE mobile = ? AND id != ?", (mobile, farmer_id), one=True)
            if existing:
                errors.append(f"Mobile number {mobile} is already registered with another farmer account.")

        if not auth.validate_aadhaar(aadhaar):
            errors.append("Valid 12-digit Aadhaar number is required.")

        if not village:
            errors.append("Village is required.")

        if not edit_notes:
            errors.append("Reason for modification is required for administrative audit trail.")

        if new_password and len(new_password) < 6:
            errors.append("New password must be at least 6 characters long.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "admin_farmer_edit.html",
                farmer=farmer,
                name=name,
                mobile=mobile,
                aadhaar=aadhaar,
                village=village,
                edit_notes=edit_notes,
            )

        # Track changes for notification & audit log
        changes = []
        if name != farmer["name"]:
            changes.append(f"Name updated to '{name}'")
        if mobile != farmer["mobile"]:
            changes.append(f"Mobile number updated to '{mobile}'")
        if village != farmer["village"]:
            changes.append(f"Village updated to '{village}'")
        clean_new_aadhaar = re.sub(r"[\s\-]", "", aadhaar)
        clean_old_aadhaar = re.sub(r"[\s\-]", "", farmer["aadhaar"] or "")
        if clean_new_aadhaar != clean_old_aadhaar:
            changes.append("Aadhaar details corrected")

        # Database update
        if new_password:
            new_hash = auth.hash_password(new_password)
            db.query_db(
                "UPDATE farmers SET name = ?, mobile = ?, aadhaar = ?, village = ?, password_hash = ? WHERE id = ?",
                (name, mobile, clean_new_aadhaar, village, new_hash, farmer_id),
                commit=True,
            )
            changes.append("Account password reset by office")
        else:
            db.query_db(
                "UPDATE farmers SET name = ?, mobile = ?, aadhaar = ?, village = ? WHERE id = ?",
                (name, mobile, clean_new_aadhaar, village, farmer_id),
                commit=True,
            )

        # Create notification for farmer
        now_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        change_summary = "; ".join(changes) if changes else "Account profile details confirmed"
        notif_msg = (
            f"Sri Srinivasa Canvasing office corrected your account registration details on {now_time}. "
            f"Details: {change_summary}. Office Note: {edit_notes}"
        )
        db.create_notification(
            farmer_id=farmer_id,
            title="👤 Account Registration Details Updated by Office",
            message=notif_msg,
        )

        flash(f"Farmer #{farmer_id} ({name}) profile updated successfully. Notification sent to farmer's dashboard.", "success")
        return redirect(url_for("admin_farmers"))

    return render_template(
        "admin_farmer_edit.html",
        farmer=farmer,
        name=farmer["name"],
        mobile=farmer["mobile"],
        aadhaar=farmer["aadhaar"],
        village=farmer["village"],
    )


# ---------------- ADMIN TRANSACTION / APPLICATION EDIT ----------------

@app.route("/admin/transactions/<tx_id>/edit", methods=["GET", "POST"])
@auth.admin_required
def admin_transaction_edit(tx_id):
    tx = db.query_db(
        """
        SELECT t.*, f.name AS farmer_name, f.mobile AS farmer_mobile, f.village AS farmer_village,
               r.mill_name AS current_mill_name
        FROM transactions t
        JOIN farmers f ON t.farmer_id = f.id
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        WHERE t.transaction_id = ?
        """,
        (tx_id,),
        one=True,
    )
    if not tx:
        flash("Transaction not found.", "danger")
        return redirect(url_for("admin_transactions"))

    mills = db.query_db("SELECT id, mill_name, location FROM rice_mills WHERE is_active = 1 ORDER BY mill_name ASC")

    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not auth.validate_csrf(token):
            flash("Security check failed. Please try again.", "danger")
            return redirect(url_for("admin_transaction_edit", tx_id=tx_id))

        rice_mill_id_str = request.form.get("rice_mill_id", "").strip()
        paddy_type = request.form.get("paddy_type", "").strip()
        number_of_bags_str = request.form.get("number_of_bags", "").strip()
        vehicle_number = request.form.get("vehicle_number", "").strip().upper()
        vehicle_weight_kg_str = request.form.get("vehicle_weight_kg", "").strip()
        driver_mobile = request.form.get("driver_mobile", "").strip()
        waybill_no = request.form.get("waybill_no", tx["waybill_no"] or "X").strip() or "X"
        short_qty_str = request.form.get("short_qty", "").strip()
        alv_qty_str = request.form.get("alv_qty", "").strip()
        kgs_per_bag_str = request.form.get("kgs_per_bag", "").strip()
        rate_per_bag_str = request.form.get("rate_per_bag", "").strip()
        kirai_str = request.form.get("kirai", "").strip()
        rusum_str = request.form.get("rusum", "").strip()
        edit_notes = request.form.get("edit_notes", "").strip()

        errors = []
        if not rice_mill_id_str.isdigit():
            errors.append("Please select a valid destination rice mill.")
            selected_mill = None
        else:
            selected_mill = db.query_db("SELECT id, mill_name FROM rice_mills WHERE id = ?", (int(rice_mill_id_str),), one=True)
            if not selected_mill:
                errors.append("Selected rice mill does not exist.")

        if not paddy_type:
            errors.append("Paddy variety/type is required.")

        try:
            number_of_bags = int(number_of_bags_str)
            if number_of_bags <= 0 or number_of_bags > 10000:
                errors.append("Number of bags must be between 1 and 10,000.")
        except ValueError:
            errors.append("Number of bags must be a valid integer.")
            number_of_bags = tx["number_of_bags"]

        if not auth.validate_vehicle(vehicle_number):
            errors.append("Please enter a valid vehicle registration number.")

        try:
            vehicle_weight_kg = float(vehicle_weight_kg_str)
            if vehicle_weight_kg <= 0:
                errors.append("Vehicle weight must be greater than zero.")
        except ValueError:
            errors.append("Vehicle weight must be a valid number.")
            vehicle_weight_kg = tx["vehicle_weight_kg"]

        if not auth.validate_mobile(driver_mobile):
            errors.append("Driver mobile must be a valid 10-digit number.")

        existing_rate = float(tx["rate_per_bag"] or 0.0) if "rate_per_bag" in tx.keys() else 0.0
        existing_short = float(tx["short_qty"] or 0.0) if "short_qty" in tx.keys() else 0.0
        existing_alv = float(tx["alv_qty"] or 0.0) if "alv_qty" in tx.keys() else 0.0
        existing_kgs = float(tx["kgs_per_bag"] or 75.0) if "kgs_per_bag" in tx.keys() else 75.0
        existing_kirai = float(tx["kirai"] or 0.0) if "kirai" in tx.keys() else 0.0
        existing_rusum = float(tx["rusum"] or 0.0) if "rusum" in tx.keys() else 0.0

        def _parse_opt_num(raw_str, fallback, label, allow_zero=True):
            if raw_str == "":
                return fallback
            try:
                v = float(raw_str)
                if v < 0 or (not allow_zero and v == 0):
                    errors.append(f"{label} must be {'non-negative' if allow_zero else 'greater than zero'}.")
                    return fallback
                return v
            except ValueError:
                errors.append(f"{label} must be a valid number.")
                return fallback

        short_qty = _parse_opt_num(short_qty_str, existing_short, "Short Qty")
        alv_qty = _parse_opt_num(alv_qty_str, existing_alv, "Alv Qty")
        kgs_per_bag = _parse_opt_num(kgs_per_bag_str, existing_kgs, "Kgs per Bag", allow_zero=False)
        rate_per_bag = _parse_opt_num(rate_per_bag_str, existing_rate, "Rate")
        kirai = _parse_opt_num(kirai_str, existing_kirai, "Kirai")
        rusum = _parse_opt_num(rusum_str, existing_rusum, "Rusum")

        if not edit_notes:
            errors.append("Reason for modification is required for administrative audit trail.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "admin_transaction_edit.html",
                tx=tx,
                mills=mills,
                selected_mill_id=int(rice_mill_id_str) if rice_mill_id_str.isdigit() else None,
                paddy_type=paddy_type,
                number_of_bags=number_of_bags,
                vehicle_number=vehicle_number,
                vehicle_weight_kg=vehicle_weight_kg,
                driver_mobile=driver_mobile,
                waybill_no=waybill_no,
                short_qty=short_qty,
                alv_qty=alv_qty,
                kgs_per_bag=kgs_per_bag,
                rate_per_bag=rate_per_bag,
                kirai=kirai,
                rusum=rusum,
                edit_notes=edit_notes,
            )

        # Track changes for notification
        changes = []
        if selected_mill and selected_mill["id"] != tx["rice_mill_id"]:
            changes.append(f"Destination Rice Mill changed to '{selected_mill['mill_name']}'")
        if paddy_type != tx["paddy_type"]:
            changes.append(f"Variety changed from '{tx['paddy_type']}' to '{paddy_type}'")
        if number_of_bags != tx["number_of_bags"]:
            changes.append(f"Bags updated from {tx['number_of_bags']} to {number_of_bags}")
        if vehicle_number != tx["vehicle_number"]:
            changes.append(f"Vehicle updated to '{vehicle_number}'")
        if abs(vehicle_weight_kg - tx["vehicle_weight_kg"]) > 0.01:
            changes.append(f"Kata Weight updated to {vehicle_weight_kg:,.1f} kg")
        if driver_mobile != tx["driver_mobile"]:
            changes.append(f"Driver contact updated to '{driver_mobile}'")
        if abs(rate_per_bag - existing_rate) > 0.01:
            changes.append(f"Rate set to ₹{rate_per_bag:,.2f}")
        if abs(kirai - existing_kirai) > 0.01:
            changes.append(f"Kirai set to ₹{kirai:,.2f}")
        if abs(rusum - existing_rusum) > 0.01:
            changes.append(f"Rusum set to ₹{rusum:,.2f}")

        now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        mill_snapshot = selected_mill["mill_name"] if selected_mill else tx["rice_mill_name_snapshot"]
        calc = auth.calculate_paddy_ledger(
            kata_kg=vehicle_weight_kg,
            bags=number_of_bags,
            short_qty=short_qty,
            alv_qty=alv_qty,
            kgs_per_bag=kgs_per_bag,
            rate=rate_per_bag,
            kirai=kirai,
            rusum=rusum,
        )

        db.query_db(
            """
            UPDATE transactions
            SET rice_mill_id = ?,
                rice_mill_name_snapshot = ?,
                paddy_type = ?,
                number_of_bags = ?,
                vehicle_number = ?,
                vehicle_weight_kg = ?,
                driver_mobile = ?,
                waybill_no = ?,
                short_qty = ?,
                alv_qty = ?,
                kgs_per_bag = ?,
                nikaram = ?,
                rate_per_bag = ?,
                total_amount = ?,
                kirai = ?,
                rusum = ?,
                net_amount = ?,
                is_admin_edited = 1,
                admin_edit_timestamp = ?,
                admin_edit_notes = ?
            WHERE transaction_id = ?
            """,
            (
                selected_mill["id"] if selected_mill else tx["rice_mill_id"],
                mill_snapshot,
                paddy_type,
                number_of_bags,
                vehicle_number,
                calc["kata"],
                driver_mobile,
                waybill_no,
                calc["short_qty"],
                calc["alv_qty"],
                calc["kgs_per_bag"],
                calc["nikaram"],
                calc["rate"],
                calc["amount"],
                calc["kirai"],
                calc["rusum"],
                calc["net_amount"],
                now_iso,
                edit_notes,
                tx_id,
            ),
            commit=True,
        )

        # Notify the farmer
        now_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        change_summary = "; ".join(changes) if changes else "Lot details re-verified by office"
        notif_msg = (
            f"Sri Srinivasa Canvasing administration adjusted application specifications for transaction {tx_id} on {now_time}. "
            f"Adjustments: {change_summary}. Office Note: {edit_notes}"
        )
        db.create_notification(
            farmer_id=tx["farmer_id"],
            transaction_id=tx_id,
            title=f"🌾 Paddy Lot Application Updated ({tx_id})",
            message=notif_msg,
        )

        flash(f"Transaction {tx_id} application successfully updated and notification sent to farmer's dashboard.", "success")
        return redirect(url_for("admin_transaction_details", tx_id=tx_id))

    return render_template("admin_transaction_edit.html", tx=tx, mills=mills)


# ---------------- RECEIPT GENERATION & PRINTING ----------------

@app.route("/receipt/<tx_id>")
def view_receipt(tx_id):
    role = session.get("role")
    user_id = session.get("user_id")

    if not user_id:
        flash("Please log in to view this receipt.", "warning")
        return redirect(url_for("login"))

    tx_raw = db.query_db(
        """
        SELECT t.*, f.name AS farmer_name, f.mobile AS farmer_mobile, f.village AS farmer_village,
               r.mill_name AS current_mill_name, r.location AS mill_location,
               a.username AS decider_admin_username
        FROM transactions t
        JOIN farmers f ON t.farmer_id = f.id
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        LEFT JOIN admins a ON t.decided_by_admin_id = a.id
        WHERE t.transaction_id = ?
        """,
        (tx_id,),
        one=True,
    )

    if not tx_raw:
        abort(404)

    if role == "farmer" and tx_raw["farmer_id"] != user_id:
        abort(403)

    if tx_raw["status"] == "REJECTED":
        flash("Receipts are not issued for rejected transactions.", "warning")
        if role == "admin":
            return redirect(url_for("admin_transaction_details", tx_id=tx_id))
        return redirect(url_for("farmer_transaction_details", tx_id=tx_id))

    tx = _enrich_tx_row(tx_raw)
    verify_url = request.url_root.rstrip("/") + url_for("verify_transaction", tx_id=tx_id)
    qr_data_uri = auth.generate_qr_data_uri(verify_url)

    qr_dir = os.path.join(app.root_path, "static", "qr")
    auth.save_qr_file(verify_url, tx_id, qr_dir)

    return render_template(
        "receipt.html",
        tx=tx,
        verify_url=verify_url,
        qr_data_uri=qr_data_uri,
    )


# ---------------- QR CODE PUBLIC VERIFICATION ----------------

@app.route("/verify/<tx_id>")
def verify_transaction(tx_id):
    tx_raw = db.query_db(
        """
        SELECT t.transaction_id, t.paddy_type, t.number_of_bags, t.vehicle_number,
               t.vehicle_weight_kg, t.transaction_timestamp, t.status, t.decision_timestamp,
               t.rice_mill_name_snapshot, t.payment_status, t.payment_timestamp, t.payment_notes,
               t.waybill_no, t.short_qty, t.alv_qty, t.kgs_per_bag, t.nikaram,
               t.rate_per_bag, t.total_amount, t.kirai, t.rusum, t.net_amount,
               r.mill_name AS current_mill_name, r.location AS mill_location,
               f.name AS farmer_name, f.village AS farmer_village
        FROM transactions t
        JOIN farmers f ON t.farmer_id = f.id
        LEFT JOIN rice_mills r ON t.rice_mill_id = r.id
        WHERE t.transaction_id = ?
        """,
        (tx_id,),
        one=True,
    )
    tx = _enrich_tx_row(tx_raw) if tx_raw else None

    return render_template("verify_transaction.html", tx=tx, query_id=tx_id)


# ---------------- ERROR HANDLERS ----------------

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Access Forbidden: You do not have permission to view this resource."), 403


@app.errorhandler(404)
def page_not_found(e):
    return render_template("error.html", code=404, message="Page or record not found."), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", code=500, message="An internal server error occurred. Please contact system support."), 500


# ---------------- CLI AND STARTUP ----------------

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("--change-admin", "--reset-admin"):
        if len(sys.argv) >= 4:
            new_u = sys.argv[2]
            new_p = sys.argv[3]
            h = auth.hash_password(new_p)
            existing_admin = db.query_db("SELECT id FROM admins ORDER BY id ASC LIMIT 1", one=True)
            if existing_admin:
                db.query_db(
                    "UPDATE admins SET username = ?, password_hash = ? WHERE id = ?",
                    (new_u, h, existing_admin["id"]),
                    commit=True,
                )
                print(f"Administrator credentials updated successfully! Username: '{new_u}'")
            else:
                now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                db.query_db(
                    "INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (new_u, h, now_iso),
                    commit=True,
                )
                print(f"Admin '{new_u}' created successfully.")
        else:
            print("Usage: python app.py --change-admin <new_username> <new_password>")
        sys.exit(0)

    if len(sys.argv) > 1 and sys.argv[1] == "--create-admin":
        if len(sys.argv) >= 4:
            new_u = sys.argv[2]
            new_p = sys.argv[3]
            h = auth.hash_password(new_p)
            now_iso = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            db.query_db(
                "INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?)",
                (new_u, h, now_iso),
                commit=True,
            )
            print(f"Admin '{new_u}' created successfully.")
        else:
            print("Usage: python app.py --create-admin <username> <password>")
        sys.exit(0)

    if len(sys.argv) > 1 and sys.argv[1] == "--init-db":
        db.migrate_and_init_db()
        print("Database schema successfully migrated & initialized.")
        sys.exit(0)

    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
