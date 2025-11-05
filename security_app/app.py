from flask import (
    Flask, request, render_template, redirect, url_for, flash, g
)
from security.authentication import AuthenticationEnforcer
from security.authorization import AuthorizationEnforcer
from security.validation import InputValidator
from security.audit import SecurityAuditLogger
import logging

app = Flask(__name__)
app.secret_key = "change_me_in_production"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=1800
)

logging.basicConfig(
    filename="security_app.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

audit = SecurityAuditLogger()
auth = AuthenticationEnforcer(app, audit=audit)
authz = AuthorizationEnforcer(audit=audit)
validator = InputValidator(audit=audit)

_users = {
    "admin": {
        "password_hash": auth.hash_password("admin123"),
        "email": "admin@gmail.com",
        "role": "Admin"
    },
    "editor": {
        "password_hash": auth.hash_password("editor123"),
        "email": "editor@gmail.com",
        "role": "Editor"
    },
    "viewer": {
        "password_hash": auth.hash_password("viewer123"),
        "email": "viewer@gmail.com",
        "role": "Viewer"
    },
}



@app.before_request
def load_user():
    g.current_user = auth.check_authentication()

def _client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr)

@app.route("/")
def home():
    if g.current_user:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        ip = _client_ip()

        combined = f"{username} {password}"
        if validator.detect_sql_injection(combined, ip_address=ip):
            flash("Entrée invalide détectée.", "error")
            return render_template("login.html")

        def lookup(u): return _users.get(u)
        success = auth.login_user(username, password, lookup, ip_address=ip)
        if success:
            flash("Connexion réussie.", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Échec de la connexion.", "error")
            return render_template("login.html")
    return render_template("login.html")


@app.route("/dashboard")
@auth.require_auth
def dashboard():
    user = g.current_user
    return render_template("dashboard.html", user=user)

@app.route("/admin")
@auth.require_auth
@authz.require_permission("admin")
def admin_panel():
    user = g.current_user
    return f"Admin area — bonjour {user}"

@app.route("/register", methods=["GET", "POST"])
def register():
    ip = _client_ip()
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        email = (request.form.get("email") or "").strip()
        age = request.form.get("age") or ""

        errors = []

        combined_input = f"{username} {password} {email} {age}"
        if validator.detect_sql_injection(combined_input, ip_address=ip):
            errors.append("Entrée invalide détectée (SQL Injection).")
        if not validator.validate_username(username, ip_address=ip):
            errors.append("Nom d'utilisateur : 3-20 caractères alphanumériques")
        if not validator.validate_password(password, ip_address=ip):
            errors.append("Mot de passe : min 8 caractères, 1 majuscule, 1 minuscule, 1 chiffre, 1 caractère spécial")
        if not validator.validate_email(email, ip_address=ip):
            errors.append("Email n'est pas un format d'email.")
        if not validator.validate_age(age, ip_address=ip):
            errors.append("Âge : entre 13 et 120")

        sanitized_username = validator.sanitize_html(username, ip_address=ip)
        sanitized_email = validator.sanitize_html(email, ip_address=ip)

        if audit:
            audit.register_attempt(
                user=username,
                ip_address=ip,
                errors=errors,
                sanitized_username=sanitized_username,
                sanitized_email=sanitized_email
            )

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html",
                                   username=sanitized_username,
                                   email=sanitized_email,
                                   age=age)

        _users[sanitized_username] = {
            "password_hash": auth.hash_password(password),
            "email": sanitized_email,
            "age": int(age)
        }

        if audit:
            audit.permission_change(
                user=sanitized_username,
                ip_address=ip,
                changed_by=g.current_user or "system",
                permission="create_user",
                action="grant"
            )

        flash(f"Utilisateur {sanitized_username} créé avec succès !", "success")
        return redirect(url_for("dashboard"))

    return render_template("register.html")

@app.route("/logout")
def logout():
    user = g.current_user
    auth.logout_user()
    audit.log_event(event_type="LOGOUT", user=user or "unknown", ip_address=_client_ip(), severity="INFO")
    flash("Déconnecté.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
