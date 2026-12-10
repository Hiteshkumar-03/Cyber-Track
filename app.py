import os
import json
import sqlite3
from datetime import datetime, timezone
from flask import Flask, render_template, request, redirect, url_for, flash

app = Flask(__name__)
app.secret_key = "cybertrack_smart_governance_secret"

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "incidents.db")
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "incident_events.json")

CATEGORIES = [
    "Phishing",
    "Malware",
    "Suspicious Login",
    "Unauthorized Access",
    "Data Breach",
    "Network Attack",
]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUSES = ["Pending", "Investigating", "Resolved"]


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db_and_logs():
    os.makedirs(LOG_DIR, exist_ok=True)
    if not os.path.exists(LOG_FILE):
        open(LOG_FILE, "a", encoding="utf-8").close()

    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            reporter_name TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            affected_system TEXT,
            status TEXT NOT NULL,
            description TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def generate_incident_id(conn):
    row = conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
    next_num = 101 + (row["cnt"] if row else 0)
    return f"INC-{next_num}"


def write_json_event(event_data):
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event_data) + "\n")


@app.route("/")
def index():
    conn = get_db_connection()
    total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    pending = conn.execute("SELECT COUNT(*) FROM incidents WHERE status = 'Pending'").fetchone()[0]
    investigating = conn.execute("SELECT COUNT(*) FROM incidents WHERE status = 'Investigating'").fetchone()[0]
    resolved = conn.execute("SELECT COUNT(*) FROM incidents WHERE status = 'Resolved'").fetchone()[0]
    conn.close()
    return render_template(
        "index.html",
        total=total,
        pending=pending,
        investigating=investigating,
        resolved=resolved,
    )


@app.route("/report", methods=["GET", "POST"])
def report():
    if request.method == "POST":
        reporter_name = request.form.get("reporter_name", "").strip()
        category = request.form.get("category", "").strip()
        severity = request.form.get("severity", "").strip()
        source_ip = request.form.get("source_ip", "").strip()
        affected_system = request.form.get("affected_system", "").strip()
        description = request.form.get("description", "").strip()

        if not reporter_name or category not in CATEGORIES or severity not in SEVERITIES or not source_ip or not description:
            flash("Please fill in all required fields with valid selections.", "error")
            return redirect(url_for("report"))

        conn = get_db_connection()
        incident_id = generate_incident_id(conn)
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        status = "Pending"

        conn.execute(
            """
            INSERT INTO incidents (
                incident_id, timestamp, reporter_name, category,
                severity, source_ip, affected_system, status, description
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                timestamp,
                reporter_name,
                category,
                severity,
                source_ip,
                affected_system,
                status,
                description,
            ),
        )
        conn.commit()
        conn.close()

        # Emit structured JSON event for Splunk Enterprise ingestion
        json_event = {
            "timestamp": timestamp,
            "incident_id": incident_id,
            "category": category,
            "severity": severity,
            "status": status,
            "source_ip": source_ip,
            "affected_system": affected_system,
            "reporter": reporter_name,
            "description": description,
        }
        write_json_event(json_event)

        flash(f"Incident {incident_id} submitted successfully and logged for Splunk monitoring.", "success")
        return redirect(url_for("manage"))

    return render_template("report.html", categories=CATEGORIES, severities=SEVERITIES)


@app.route("/incidents")
def manage():
    conn = get_db_connection()
    incidents = conn.execute("SELECT * FROM incidents ORDER BY timestamp DESC").fetchall()
    total = len(incidents)
    pending = sum(1 for row in incidents if row["status"] == "Pending")
    investigating = sum(1 for row in incidents if row["status"] == "Investigating")
    resolved = sum(1 for row in incidents if row["status"] == "Resolved")
    conn.close()

    return render_template(
        "manage.html",
        incidents=incidents,
        statuses=STATUSES,
        total=total,
        pending=pending,
        investigating=investigating,
        resolved=resolved,
    )


@app.route("/incidents/update/<incident_id>", methods=["POST"])
def update_status(incident_id):
    new_status = request.form.get("status", "").strip()
    if new_status not in STATUSES:
        flash("Invalid status value selected.", "error")
        return redirect(url_for("manage"))

    conn = get_db_connection()
    row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if row:
        conn.execute("UPDATE incidents SET status = ? WHERE incident_id = ?", (new_status, incident_id))
        conn.commit()

        # Append status transition event to JSON log for Splunk tracking
        update_event = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "incident_id": row["incident_id"],
            "category": row["category"],
            "severity": row["severity"],
            "status": new_status,
            "source_ip": row["source_ip"],
            "reporter": row["reporter_name"],
            "description": f"Status updated to {new_status}: {row['description']}",
        }
        write_json_event(update_event)
        flash(f"Incident {incident_id} status updated to {new_status}.", "success")

    conn.close()
    return redirect(url_for("manage"))


if __name__ == "__main__":
    init_db_and_logs()
    app.run(host="0.0.0.0", port=5000, debug=True)
