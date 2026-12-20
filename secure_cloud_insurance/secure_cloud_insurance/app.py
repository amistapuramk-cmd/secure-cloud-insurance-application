import io
import re

import click
from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_file, url_for)
from flask_login import (LoginManager, current_user, login_required,
                         login_user, logout_user)
from flask_wtf.csrf import CSRFProtect

from config import Config
from models import PLANS, AuditLog, Claim, Policy, User, calculate_premium, db
from security import (admin_required, allowed_file, audit, clear_failures,
                      is_locked_out, read_decrypted, record_failure,
                      save_encrypted)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    db.init_app(app)
    CSRFProtect(app)
    login_manager = LoginManager(app)
    login_manager.login_view = "login"

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
        if app.config["SESSION_COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    # ---------- Public / auth ----------
    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        return render_template("index.html", plans=PLANS)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            error = None
            if not name or len(name) > 100:
                error = "Please enter your name."
            elif not EMAIL_RE.match(email):
                error = "Please enter a valid email."
            elif len(password) < 10 or password.isalpha() or password.isdigit():
                error = "Password must be 10+ characters and mix letters with numbers/symbols."
            elif User.query.filter_by(email=email).first():
                error = "That email is already registered."
            if error:
                flash(error, "error")
            else:
                user = User(name=name, email=email)
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
                audit("register", user.id)
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if is_locked_out(email):
                flash("Too many failed attempts. Try again in a few minutes.", "error")
                return render_template("login.html"), 429
            user = User.query.filter_by(email=email).first()
            if user and user.check_password(password):
                clear_failures(email)
                login_user(user)
                audit("login", user.id)
                return redirect(url_for("dashboard"))
            record_failure(email)
            audit(f"failed login for {email[:80]}")
            flash("Invalid email or password.", "error")
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        audit("logout")
        logout_user()
        return redirect(url_for("index"))

    # ---------- Customer ----------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        if current_user.is_admin:
            return redirect(url_for("admin"))
        policies = Policy.query.filter_by(user_id=current_user.id).all()
        claims = Claim.query.filter_by(user_id=current_user.id).order_by(Claim.created_at.desc()).all()
        return render_template("dashboard.html", policies=policies, claims=claims)

    @app.route("/policies/new", methods=["GET", "POST"])
    @login_required
    def new_policy():
        if request.method == "POST":
            plan = request.form.get("plan")
            try:
                coverage = float(request.form.get("coverage", "0"))
            except ValueError:
                coverage = 0
            if plan not in PLANS or not (10000 <= coverage <= 10_000_000):
                flash("Choose a valid plan and coverage between 10,000 and 10,000,000.", "error")
            else:
                policy = Policy(user_id=current_user.id, plan=plan, coverage=coverage,
                                premium=calculate_premium(plan, coverage))
                db.session.add(policy)
                db.session.commit()
                audit(f"purchased policy {policy.id}")
                flash("Policy purchased successfully.", "success")
                return redirect(url_for("dashboard"))
        return render_template("new_policy.html", plans=PLANS)

    @app.route("/claims/new", methods=["GET", "POST"])
    @login_required
    def new_claim():
        policies = Policy.query.filter_by(user_id=current_user.id, status="active").all()
        if request.method == "POST":
            policy = Policy.query.filter_by(id=request.form.get("policy_id", type=int),
                                            user_id=current_user.id).first()
            description = request.form.get("description", "").strip()
            try:
                amount = float(request.form.get("amount", "0"))
            except ValueError:
                amount = 0
            upload = request.files.get("document")
            error = None
            if not policy:
                error = "Select one of your active policies."
            elif not description or amount <= 0:
                error = "Provide a description and a positive claim amount."
            elif amount > policy.coverage:
                error = "Claim amount exceeds your coverage."
            elif upload and upload.filename and not allowed_file(upload.filename):
                error = "Only PDF, PNG or JPG files are allowed."
            if error:
                flash(error, "error")
            else:
                claim = Claim(policy_id=policy.id, user_id=current_user.id,
                              description=description, amount=amount)
                if upload and upload.filename:
                    claim.stored_name = save_encrypted(upload)
                    claim.original_name = upload.filename.replace("/", "_").replace("\\", "_")[:255]
                db.session.add(claim)
                db.session.commit()
                audit(f"filed claim {claim.id}")
                flash("Claim submitted.", "success")
                return redirect(url_for("view_claim", claim_id=claim.id))
        return render_template("new_claim.html", policies=policies)

    @app.route("/claims/<int:claim_id>")
    @login_required
    def view_claim(claim_id):
        claim = db.get_or_404(Claim, claim_id)
        if claim.user_id != current_user.id and not current_user.is_admin:
            abort(403)
        return render_template("claim.html", claim=claim)

    @app.route("/claims/<int:claim_id>/document")
    @login_required
    def claim_document(claim_id):
        claim = db.get_or_404(Claim, claim_id)
        if claim.user_id != current_user.id and not current_user.is_admin:
            abort(403)
        if not claim.stored_name:
            abort(404)
        audit(f"downloaded document for claim {claim.id}")
        return send_file(io.BytesIO(read_decrypted(claim.stored_name)),
                         as_attachment=True, download_name=claim.original_name)

    # ---------- Admin ----------
    @app.route("/admin")
    @admin_required
    def admin():
        claims = Claim.query.order_by(Claim.created_at.desc()).all()
        logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(25).all()
        stats = {
            "users": User.query.filter_by(role="customer").count(),
            "policies": Policy.query.count(),
            "pending": Claim.query.filter_by(status="pending").count(),
        }
        return render_template("admin.html", claims=claims, logs=logs, stats=stats)

    @app.route("/admin/claims/<int:claim_id>/decide", methods=["POST"])
    @admin_required
    def decide_claim(claim_id):
        claim = db.get_or_404(Claim, claim_id)
        decision = request.form.get("decision")
        if decision not in ("approved", "rejected"):
            abort(400)
        claim.status = decision
        claim.admin_note = request.form.get("note", "").strip()[:1000]
        db.session.commit()
        audit(f"{decision} claim {claim.id}")
        flash(f"Claim #{claim.id} {decision}.", "success")
        return redirect(url_for("admin"))

    @app.errorhandler(403)
    def forbidden(_):
        return render_template("error.html", code=403, message="You don't have access to this page."), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", code=404, message="Page not found."), 404

    @app.errorhandler(413)
    def too_large(_):
        return render_template("error.html", code=413, message="File too large (max 5 MB)."), 413

    # ---------- CLI ----------
    @app.cli.command("init-db")
    def init_db():
        """Create database tables."""
        db.create_all()
        click.echo("Database initialised.")

    @app.cli.command("create-admin")
    @click.option("--name", prompt=True)
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(name, email, password):
        """Create an administrator account."""
        db.create_all()
        user = User(name=name, email=email.lower(), role="admin")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Admin {email} created.")

    with app.app_context():
        db.create_all()
    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False)
