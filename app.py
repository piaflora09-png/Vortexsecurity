import os
import json
import hmac
from urllib.parse import urlparse

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv

from config import Config
from database import db, Website, Scan
from scanner import scan_website

load_dotenv()

app = Flask(__name__)
app.config.from_object(Config)

if not app.config["SECRET_KEY"] or len(app.config["SECRET_KEY"]) < 32:
    raise RuntimeError("Set a SECRET_KEY of at least 32 characters in .env")

admin_password = os.getenv("ADMIN_PASSWORD", "")

if len(admin_password) < 12:
    raise RuntimeError("Set a strong ADMIN_PASSWORD in .env")

CSRFProtect(app)
db.init_app(app)

with app.app_context():
    db.create_all()


def logged_in():
    return session.get("admin") is True


def valid_url(url):
    try:
        parsed = urlparse(url)
        return (
            parsed.scheme == "https"
            and parsed.hostname
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        return False


@app.route("/", methods=["GET", "POST"])
def login():
    if logged_in():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        password = request.form.get("password", "")

        if hmac.compare_digest(password, admin_password):
            session.clear()
            session["admin"] = True
            return redirect(url_for("dashboard"))

        flash("Incorrect password.", "error")

    return render_template("login.html")


@app.get("/dashboard")
def dashboard():
    if not logged_in():
        return redirect(url_for("login"))

    websites = Website.query.order_by(Website.id.desc()).all()
    scans = Scan.query.order_by(Scan.id.desc()).limit(10).all()

    return render_template(
        "dashboard.html",
        websites=websites,
        scans=scans
    )


@app.post("/add-website")
def add_website():
    if not logged_in():
        return redirect(url_for("login"))

    name = request.form.get("name", "").strip()
    url = request.form.get("url", "").strip()

    if not name or len(name) > 100 or len(url) > 500 or not valid_url(url):
        flash("Enter a name and valid HTTPS website URL.", "error")
        return redirect(url_for("dashboard"))

    website = Website(name=name, url=url)

    db.session.add(website)
    db.session.commit()

    flash("Website added successfully.", "success")

    return redirect(url_for("dashboard"))


@app.post("/scan/<int:website_id>")
def run_scan(website_id):
    if not logged_in():
        return redirect(url_for("login"))

    website = db.session.get(Website, website_id)

    if website is None:
        flash("Website not found.", "error")
        return redirect(url_for("dashboard"))

    try:
        result = scan_website(website.url)

        scan = Scan(
            website_id=website.id,
            score=result["header_score"],
            status="Completed",
            results=json.dumps(result)
        )

        db.session.add(scan)
        db.session.commit()

        flash("Website scan completed.", "success")

    except Exception as error:
        flash(f"Scan failed: {error}", "error")

    return redirect(url_for("dashboard"))


@app.post("/delete/<int:website_id>")
def delete_website(website_id):
    if not logged_in():
        return redirect(url_for("login"))

    website = db.session.get(Website, website_id)

    if website:
        Scan.query.filter_by(website_id=website.id).delete()
        db.session.delete(website)
        db.session.commit()
        flash("Website removed.", "success")

    return redirect(url_for("dashboard"))


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.getenv("PORT", "5000")),
        debug=False
    )
