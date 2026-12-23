from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from datetime import timedelta

import pyotp
import qrcode
import io
import base64
import re
import os

# Database functions
from database import (
    init_db,
    create_user,
    get_user_by_email,
    get_user_by_id,
    update_two_factor,
    record_login_activity,
    count_users,
    get_recent_activity
)


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "dev-only-change-this-secret-before-deployment"
)

# Session security
app.config["SESSION_COOKIE_HTTPONLY"] = True

app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = False

app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

# CSRF protection
csrf = CSRFProtect(app)

# Initialize database
init_db()


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return render_template("index.html")


# ==========================================
# USER REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Username validation
        if not re.fullmatch(
            r"[A-Za-z0-9_]{3,20}",
            username
        ):

            flash(
                "Username must contain 3-20 letters, numbers or underscores.",
                "error"
            )

            return redirect(url_for("register"))

        # Email validation
        if not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            email
        ):

            flash(
                "Please enter a valid email address.",
                "error"
            )

            return redirect(url_for("register"))

        # Password length
        if len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

            return redirect(url_for("register"))

        # Uppercase validation
        if not re.search(r"[A-Z]", password):

            flash(
                "Password must contain an uppercase letter.",
                "error"
            )

            return redirect(url_for("register"))

        # Lowercase validation
        if not re.search(r"[a-z]", password):

            flash(
                "Password must contain a lowercase letter.",
                "error"
            )

            return redirect(url_for("register"))

        # Number validation
        if not re.search(r"\d", password):

            flash(
                "Password must contain at least one number.",
                "error"
            )

            return redirect(url_for("register"))

        # Special character validation
        if not re.search(
            r"[^A-Za-z0-9]",
            password
        ):

            flash(
                "Password must contain a special character.",
                "error"
            )

            return redirect(url_for("register"))

        # Confirm password
        if password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

            return redirect(url_for("register"))

        # Secure password hashing
        password_hash = generate_password_hash(password)

        # Save user in database
        success = create_user(
            username,
            email,
            password_hash
        )

        if success:

            flash(
                "Account created successfully! Please login.",
                "success"
            )

            return redirect(url_for("login"))

        else:

            flash(
                "This email is already registered.",
                "error"
            )

            return redirect(url_for("register"))

    return render_template("register.html")


# ==========================================
# USER LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        # Find user
        user = get_user_by_email(email)

        # Verify password
        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            # Clear old session
            session.clear()

            # Check 2FA status
            if user["two_factor_enabled"]:

                session["pending_user_id"] = user["id"]

                return redirect(
                    url_for("verify_otp")
                )

            # Create authenticated session
            session.permanent = True

            session["user_id"] = user["id"]

            # Record successful login
            record_login_activity(
                email,
                "SUCCESS"
            )

            flash(
                "Login successful! Welcome back.",
                "success"
            )

            return redirect(
                url_for("dashboard")
            )

        else:

            # Record failed login
            record_login_activity(
                email,
                "FAILED"
            )

            flash(
                "Invalid email or password.",
                "error"
            )

            return redirect(
                url_for("login")
            )

    return render_template("login.html")


# ==========================================
# TWO-FACTOR OTP VERIFICATION
# ==========================================

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():

    pending_id = session.get("pending_user_id")

    if not pending_id:

        return redirect(url_for("login"))

    user = get_user_by_id(pending_id)

    if not user or not user["two_factor_enabled"]:

        session.clear()

        return redirect(url_for("login"))

    if request.method == "POST":

        otp = request.form.get(
            "otp", ""
        ).strip()

        # Validate OTP format
        if not re.fullmatch(r"\d{6}", otp):

            flash(
                "Please enter a valid 6-digit OTP.",
                "error"
            )

            return redirect(
                url_for("verify_otp")
            )

        # Verify OTP
        totp = pyotp.TOTP(
            user["two_factor_secret"]
        )

        if totp.verify(
            otp,
            valid_window=1
        ):

            # Clear pending session
            session.clear()

            # Create authenticated session
            session.permanent = True

            session["user_id"] = user["id"]

            # Record successful login
            record_login_activity(
                user["email"],
                "SUCCESS"
            )

            flash(
                "Two-factor authentication successful!",
                "success"
            )

            return redirect(
                url_for("dashboard")
            )

        else:

            flash(
                "Invalid or expired OTP. Try again.",
                "error"
            )

            return redirect(
                url_for("verify_otp")
            )

    return render_template("verify_otp.html")


# ==========================================
# SECURITY DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    # Check authentication
    if "user_id" not in session:

        flash(
            "Please login to access your dashboard.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # Get logged-in user
    user = get_user_by_id(
        session["user_id"]
    )

    if not user:

        session.clear()

        flash(
            "Session expired. Please login again.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # Dashboard statistics
    total_users = count_users()

    # Recent login activity
    activities = get_recent_activity()

    return render_template(
        "dashboard.html",
        user=user,
        total_users=total_users,
        activities=activities
    )


# ==========================================
# ENABLE TWO-FACTOR AUTHENTICATION
# ==========================================

@app.route("/setup-2fa", methods=["GET", "POST"])
def setup_2fa():

    # Check login
    if "user_id" not in session:

        return redirect(
            url_for("login")
        )

    user = get_user_by_id(
        session["user_id"]
    )

    if not user:

        session.clear()

        return redirect(
            url_for("login")
        )

    # Check existing 2FA
    if user["two_factor_enabled"]:

        flash(
            "Two-factor authentication is already enabled.",
            "success"
        )

        return redirect(
            url_for("dashboard")
        )

    # Generate QR code
    if request.method == "GET":

        secret = pyotp.random_base32()

        session["setup_2fa_secret"] = secret

        totp = pyotp.TOTP(secret)

        uri = totp.provisioning_uri(
            name=user["email"],
            issuer_name="NEXUS SECURITY"
        )

        qr = qrcode.make(uri)

        buffer = io.BytesIO()

        qr.save(
            buffer,
            format="PNG"
        )

        qr_image = base64.b64encode(
            buffer.getvalue()
        ).decode("utf-8")

        return render_template(
            "setup_2fa.html",
            qr_image=qr_image,
            secret=secret
        )

    # Verify OTP during setup
    secret = session.get(
        "setup_2fa_secret"
    )

    otp = request.form.get(
        "otp", ""
    ).strip()

    if not secret:

        flash(
            "Please restart the 2FA setup process.",
            "error"
        )

        return redirect(
            url_for("setup_2fa")
        )

    if not re.fullmatch(r"\d{6}", otp):

        flash(
            "Enter a valid 6-digit OTP.",
            "error"
        )

        return redirect(
            url_for("setup_2fa")
        )

    totp = pyotp.TOTP(secret)

    if totp.verify(
        otp,
        valid_window=1
    ):

        # Save 2FA settings
        update_two_factor(
            user["id"],
            secret,
            1
        )

        session.pop(
            "setup_2fa_secret",
            None
        )

        flash(
            "Two-factor authentication enabled successfully!",
            "success"
        )

        return redirect(
            url_for("dashboard")
        )

    flash(
        "Incorrect OTP. Please try again.",
        "error"
    )

    return redirect(
        url_for("setup_2fa")
    )


# ==========================================
# USER LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
def logout():

    # Clear all session information
    session.clear()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(
        url_for("login")
    )


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":

    app.run(
        debug=True
    )