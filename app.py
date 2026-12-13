from datetime import datetime
from functools import wraps
import hmac
import secrets
from urllib.parse import urlparse

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import get_db, init_database
from mail_service import send_password_reset_otp
from scanner import ScanError, assess_url, normalise_url, validate_target_url
from scoring import get_rules, score_findings

app = Flask(__name__)
app.config.from_object(Config)


@app.before_request
def connect_db():
    g.db = get_db(app.config)
    if request.method == "POST":
        token = session.get("csrf_token", "")
        if not token or not hmac.compare_digest(token, request.form.get("_csrf", "")):
            abort(400, "The form expired. Reload the page and try again.")


@app.context_processor
def csrf_context():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db:
        db.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.template_filter("dateformat")
def dateformat(value, fmt="%d %b %Y, %H:%M"):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    return value.strftime(fmt) if value else "—"


@app.get("/")
def index():
    return redirect(url_for("dashboard" if session.get("user_id") else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or len(name) > 100 or "@" not in email or len(password) < 10:
            flash("Enter your name, a valid email, and a password of at least 10 characters.", "error")
        else:
            cur = g.db.cursor()
            try:
                cur.execute("INSERT INTO users (name, email, password_hash) VALUES (%s,%s,%s)",
                            (name, email, generate_password_hash(password)))
                g.db.commit()
                session["user_id"] = cur.lastrowid
                session["user_name"] = name
                return redirect(url_for("dashboard"))
            except Exception as exc:
                g.db.rollback()
                if getattr(exc, "errno", None) == 1062:
                    flash("An account with that email already exists.", "error")
                else:
                    raise
            finally:
                cur.close()
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        cur = g.db.cursor(dictionary=True)
        cur.execute("SELECT id,name,password_hash FROM users WHERE email=%s", (request.form.get("email", "").strip().lower(),))
        user = cur.fetchone()
        cur.close()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            return redirect(url_for("dashboard"))
        flash("Email or password is incorrect.", "error")
    return render_template("auth.html", mode="login")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        cur = g.db.cursor(dictionary=True)
        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        user = cur.fetchone()
        if not user:
            cur.close()
            flash("No account uses that email. Please create an account first.", "error")
            return redirect(url_for("register"))

        cur.execute("SELECT COUNT(*) AS n, MAX(created_at) AS last_sent FROM password_reset_otps WHERE user_id=%s AND created_at >= DATE_SUB(NOW(), INTERVAL 1 HOUR)", (user["id"],))
        limit = cur.fetchone()
        if limit["n"] >= 5:
            cur.close()
            flash("Too many reset codes were requested. Try again in an hour.", "error")
            return redirect(url_for("forgot_password"))
        cur.execute("SELECT id FROM password_reset_otps WHERE user_id=%s AND created_at >= DATE_SUB(NOW(), INTERVAL 1 MINUTE) LIMIT 1", (user["id"],))
        recent = cur.fetchone()
        if recent:
            cur.close()
            flash("Please wait a minute before requesting another code.", "error")
            return redirect(url_for("forgot_password"))

        otp = f"{secrets.randbelow(1_000_000):06d}"
        cur.execute("UPDATE password_reset_otps SET consumed_at=NOW() WHERE user_id=%s AND consumed_at IS NULL", (user["id"],))
        cur.execute("INSERT INTO password_reset_otps (user_id,code_hash,expires_at) VALUES (%s,%s,DATE_ADD(NOW(), INTERVAL 10 MINUTE))",
                    (user["id"], generate_password_hash(otp)))
        challenge_id = cur.lastrowid
        g.db.commit()
        cur.close()
        try:
            send_password_reset_otp(app.config, email, otp)
        except Exception:
            cur = g.db.cursor()
            cur.execute("UPDATE password_reset_otps SET consumed_at=NOW() WHERE id=%s", (challenge_id,))
            g.db.commit()
            cur.close()
            app.logger.exception("Password reset email could not be sent")
            flash("The reset email could not be sent. Check the email settings in .env and try again.", "error")
            return redirect(url_for("forgot_password"))
        session["password_reset_challenge_id"] = challenge_id
        session["password_reset_user_id"] = user["id"]
        session.pop("password_reset_verified", None)
        flash("A reset code was sent to your email address.", "success")
        return redirect(url_for("verify_otp"))
    return render_template("forgot_password.html")


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    challenge_id = session.get("password_reset_challenge_id")
    user_id = session.get("password_reset_user_id")
    if not challenge_id or not user_id:
        return redirect(url_for("forgot_password"))
    cur = g.db.cursor(dictionary=True)
    cur.execute("SELECT * FROM password_reset_otps WHERE id=%s AND user_id=%s AND consumed_at IS NULL AND expires_at>NOW()",
                (challenge_id, user_id))
    challenge = cur.fetchone()
    if not challenge:
        cur.close()
        session.pop("password_reset_challenge_id", None)
        session.pop("password_reset_user_id", None)
        session.pop("password_reset_verified", None)
        flash("That code has expired. Request a new one.", "error")
        return redirect(url_for("forgot_password"))
    if request.method == "POST":
        if challenge["attempts"] >= 5:
            cur.execute("UPDATE password_reset_otps SET consumed_at=NOW() WHERE id=%s", (challenge_id,))
            g.db.commit()
            cur.close()
            session.pop("password_reset_challenge_id", None)
            session.pop("password_reset_user_id", None)
            flash("Too many incorrect attempts. Request a new code.", "error")
            return redirect(url_for("forgot_password"))
        code = request.form.get("otp", "").strip()
        if len(code) == 6 and code.isdigit() and check_password_hash(challenge["code_hash"], code):
            cur.execute("UPDATE password_reset_otps SET verified_at=NOW() WHERE id=%s", (challenge_id,))
            g.db.commit()
            cur.close()
            session["password_reset_verified"] = True
            return redirect(url_for("reset_password"))
        cur.execute("UPDATE password_reset_otps SET attempts=attempts+1 WHERE id=%s", (challenge_id,))
        g.db.commit()
        cur.close()
        flash("That code is incorrect. Check the email and try again.", "error")
        return redirect(url_for("verify_otp"))
    cur.close()
    return render_template("verify_otp.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    challenge_id = session.get("password_reset_challenge_id")
    user_id = session.get("password_reset_user_id")
    if not challenge_id or not user_id or not session.get("password_reset_verified"):
        return redirect(url_for("forgot_password"))
    cur = g.db.cursor()
    cur.execute("SELECT id FROM password_reset_otps WHERE id=%s AND user_id=%s AND verified_at IS NOT NULL AND consumed_at IS NULL AND expires_at>NOW()",
                (challenge_id, user_id))
    if not cur.fetchone():
        cur.close()
        session.pop("password_reset_challenge_id", None)
        session.pop("password_reset_user_id", None)
        session.pop("password_reset_verified", None)
        flash("The verified code has expired. Request a new one.", "error")
        return redirect(url_for("forgot_password"))
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 10:
            flash("Choose a password with at least 10 characters.", "error")
        elif password != confirm:
            flash("The passwords do not match.", "error")
        else:
            cur.execute("UPDATE users SET password_hash=%s WHERE id=%s", (generate_password_hash(password), user_id))
            cur.execute("UPDATE password_reset_otps SET consumed_at=NOW() WHERE id=%s", (challenge_id,))
            g.db.commit()
            cur.close()
            session.pop("password_reset_challenge_id", None)
            session.pop("password_reset_user_id", None)
            session.pop("password_reset_verified", None)
            flash("Your password has been reset. Sign in with your new password.", "success")
            return redirect(url_for("login"))
    cur.close()
    return render_template("reset_password.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/dashboard")
@login_required
def dashboard():
    cur = g.db.cursor(dictionary=True)
    cur.execute("SELECT COUNT(*) AS total, SUM(risk_level='High') AS high_count FROM assessments WHERE user_id=%s", (session["user_id"],))
    stats = cur.fetchone()
    cur.execute("SELECT id,display_url,risk_level,risk_score,created_at FROM assessments WHERE user_id=%s ORDER BY created_at DESC LIMIT 8", (session["user_id"],))
    recent = cur.fetchall()
    cur.execute("SELECT display_url,risk_score,created_at FROM assessments WHERE user_id=%s ORDER BY created_at DESC LIMIT 10", (session["user_id"],))
    chart_rows = list(reversed(cur.fetchall()))
    cur.execute("SELECT id,display_url,created_at FROM targets WHERE user_id=%s ORDER BY created_at DESC", (session["user_id"],))
    targets = cur.fetchall()
    cur.close()
    return render_template("dashboard.html", stats=stats, recent=recent, targets=targets, chart_rows=chart_rows, active="dashboard")


@app.route("/targets", methods=["GET", "POST"])
@login_required
def targets_page():
    if request.method == "POST":
        try:
            normalized = normalise_url(request.form.get("url", ""))
            validate_target_url(normalized, allow_private=app.config["ALLOW_PRIVATE_TARGETS"])
            parsed = urlparse(normalized)
            host = parsed.hostname.lower()
            cur = g.db.cursor()
            cur.execute("INSERT INTO targets (user_id, display_url, hostname, authorised) VALUES (%s,%s,%s,1)",
                        (session["user_id"], normalized, host))
            g.db.commit()
            cur.close()
            flash("Permitted target added. You will still confirm authorisation before every assessment.", "success")
            return redirect(url_for("targets_page"))
        except (ScanError, ValueError) as exc:
            flash(str(exc), "error")
        except Exception as exc:
            g.db.rollback()
            if getattr(exc, "errno", None) == 1062:
                flash("That target is already in your list.", "error")
            else:
                raise
    cur = g.db.cursor(dictionary=True)
    cur.execute("SELECT t.id,t.display_url,t.hostname,t.created_at,COUNT(a.id) AS scans FROM targets t LEFT JOIN assessments a ON a.target_id=t.id WHERE t.user_id=%s GROUP BY t.id ORDER BY t.created_at DESC", (session["user_id"],))
    targets = cur.fetchall()
    cur.close()
    return render_template("targets.html", targets=targets, active="targets")


@app.post("/targets/<int:target_id>/delete")
@login_required
def delete_target(target_id):
    cur = g.db.cursor()
    cur.execute("DELETE FROM targets WHERE id=%s AND user_id=%s", (target_id, session["user_id"]))
    g.db.commit()
    cur.close()
    flash("Target removed.", "success")
    return redirect(url_for("targets_page"))


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    cur = g.db.cursor(dictionary=True)
    cur.execute("SELECT id,display_url,hostname FROM targets WHERE user_id=%s ORDER BY display_url", (session["user_id"],))
    targets = cur.fetchall()
    if request.method == "GET":
        cur.close()
        return render_template("scan.html", targets=targets, active="scan")

    target_id = request.form.get("target_id", type=int)
    cur.execute("SELECT id,display_url,hostname FROM targets WHERE id=%s AND user_id=%s", (target_id, session["user_id"]))
    target = cur.fetchone()
    if not target or request.form.get("authorised") != "yes":
        cur.close()
        flash("Select a permitted target and confirm you are authorised to assess it.", "error")
        return render_template("scan.html", targets=targets, active="scan")
    try:
        g.db.commit()
        result = assess_url(target["display_url"], expected_host=target["hostname"], max_redirects=5, timeout=8,
                            allow_private=app.config["ALLOW_PRIVATE_TARGETS"],
                            local_ca_cert=app.config.get("LOCAL_DEMO_CA_CERT"))
        scored = score_findings(result["findings"])
        g.db.start_transaction()
        cur.execute("INSERT INTO assessments (user_id,target_id,display_url,status_code,https_available,https_enforced,tls_version,certificate_subject,certificate_expiry,risk_score,risk_level,request_count,checks_saved,redirect_chain,authorization_confirmed_at,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s,NOW(),NOW())",
                    (session["user_id"], target_id, result["url"], result.get("status_code"), result.get("https_available"), result.get("https_enforced"), result.get("tls_version"), result.get("certificate_subject"), result.get("certificate_expiry"), scored["score"], scored["level"], result["request_count"], "\n".join(result["redirect_chain"])))
        assessment_id = cur.lastrowid
        for check in scored["checks"]:
            cur.execute("INSERT INTO findings (assessment_id,rule_key,title,severity,weight,observed,explanation,recommendation,passed) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (assessment_id, check["key"], check["title"], check["severity"], check["weight"], check.get("observed", ""), check["explanation"], check["recommendation"], check["passed"]))
        g.db.commit()
        cur.close()
        return redirect(url_for("assessment", assessment_id=assessment_id))
    except (ScanError, ValueError) as exc:
        g.db.rollback()
        cur.close()
        flash(str(exc), "error")
        return render_template("scan.html", targets=targets, active="scan")


@app.get("/assessments/<int:assessment_id>")
@login_required
def assessment(assessment_id):
    cur = g.db.cursor(dictionary=True)
    cur.execute("SELECT * FROM assessments WHERE id=%s AND user_id=%s", (assessment_id, session["user_id"]))
    result = cur.fetchone()
    if not result:
        cur.close()
        return "Assessment not found", 404
    cur.execute("SELECT * FROM findings WHERE assessment_id=%s ORDER BY passed,weight DESC,title", (assessment_id,))
    checks = cur.fetchall()
    cur.execute("SELECT id,risk_score,risk_level,created_at,display_url,checks_saved FROM assessments WHERE target_id=%s AND user_id=%s AND (created_at < %s OR (created_at=%s AND id<%s)) ORDER BY created_at DESC,id DESC LIMIT 1",
                (result["target_id"], session["user_id"], result["created_at"], result["created_at"], assessment_id))
    previous = cur.fetchone()
    comparison = None
    if previous:
        cur.execute("SELECT rule_key,passed FROM findings WHERE assessment_id=%s", (previous["id"],))
        previous_checks = {row["rule_key"]: bool(row["passed"]) for row in cur.fetchall()}
        previous_scheme = urlparse(previous["display_url"]).scheme
        def previous_check_state(check):
            key = check["rule_key"]
            if not previous["checks_saved"]:
                return None
            if key in previous_checks:
                return previous_checks[key]
            if (key == "https_redirect" and previous_scheme != "http") or (key == "https_downgrade" and previous_scheme != "https"):
                return "not_applicable"
            return None
        comparison = {
            "assessment": previous,
            "score_change": result["risk_score"] - previous["risk_score"],
            "checks": [{"key": check["rule_key"], "title": check["title"],
                        "before": previous_check_state(check), "after": bool(check["passed"])}
                       for check in checks],
        }
    cur.close()
    scored = score_findings([{"key": check["rule_key"], "passed": bool(check["passed"]), "observed": check["observed"]} for check in checks])
    missing_rules = [rule for rule in get_rules()["rules"] if rule["key"] not in {check["rule_key"] for check in checks}]
    not_assessed = []
    if result["checks_saved"]:
        scheme = urlparse(result["display_url"]).scheme
        for rule in missing_rules:
            if (rule["key"] == "https_redirect" and scheme != "http") or (rule["key"] == "https_downgrade" and scheme != "https"):
                reason = "Not applicable to the URL scheme used for this assessment."
            else:
                reason = "No observation was recorded for this check."
            not_assessed.append({"title": rule["title"], "reason": reason})
    passed_count = sum(bool(check["passed"]) for check in checks)
    pass_percent = round(passed_count * 100 / len(checks)) if checks else 0
    return render_template("assessment.html", result=result, checks=checks, scored=scored,
                           comparison=comparison, not_assessed=not_assessed,
                           passed_count=passed_count, pass_percent=pass_percent, active="history")


@app.get("/history")
@login_required
def history():
    cur = g.db.cursor(dictionary=True)
    cur.execute("SELECT id,display_url,status_code,risk_score,risk_level,created_at FROM assessments WHERE user_id=%s ORDER BY created_at DESC", (session["user_id"],))
    results = cur.fetchall()
    cur.close()
    return render_template("history.html", results=results, active="history")


@app.get("/scoring")
@login_required
def scoring_guide():
    return render_template("scoring_guide.html", rules=get_rules(), active="scoring")


@app.cli.command("init-db")
def init_db_command():
    init_database(app.config)
    print("Database and tables are ready.")


if __name__ == "__main__":
    with app.app_context():
        init_database(app.config)
    app.run(debug=app.config["DEBUG"])
