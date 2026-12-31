# imports für Flask und andere benötigte Module
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort
)

from functools import wraps
from datetime import date
from werkzeug.security import check_password_hash

from database import get_db, close_db
from config import Config
import secrets
from mysql.connector import Error

app = Flask(__name__)

from datetime import timedelta
from dotenv import load_dotenv
import os

load_dotenv()

app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]
app.config["SESSION_PERMANENT"] = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config.from_object(Config)

# Anmeldung eines Benutzers

def studienarzt_required(f): # Er überprüft bei jedem geschützten Aufruf auch den aktuellen Benutzerstatus in MySQL.

    @wraps(f)
    def decorated_function(*args, **kwargs):

        if not session.get("benutzer_id"):
            return redirect(url_for("login"))

        db = get_db()
        cursor = db.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT username, rolle, standort_id
                FROM benutzer
                WHERE benutzer_id = %s
                AND gesperrt = 0
                AND ablaufdatum >= CURRENT_DATE
            """, (session["benutzer_id"],))

            benutzer = cursor.fetchone()

        finally:
            cursor.close()

        if not benutzer:
            session.clear()
            return redirect(url_for("login"))

        if benutzer["rolle"] != "Studienarzt":
            abort(403)

        if benutzer["standort_id"] is None:
            abort(403)

        session["username"] = benutzer["username"]
        session["rolle"] = benutzer["rolle"]
        session["standort_id"] = benutzer["standort_id"]

        return f(*args, **kwargs)

    return decorated_function

# http://127.0.0.1:5000/login
@app.route("/login", methods=["GET", "POST"])
def login():
    
    if request.method == "POST":

        username = request.form["username"].strip()
        password = request.form["password"]

        db = get_db()
        cursor = db.cursor(dictionary=True)


        try:
            # 1. Benutzer in der Datenbank suchen
            query = """
                SELECT * FROM benutzer
                WHERE username = %s
                FOR UPDATE
            """

            cursor.execute(query, (username,))
            benutzer = cursor.fetchone()

            # 2. Existiert der Benutzer?
            if benutzer is None:
                flash("Anmeldung fehlgeschlagen.")
                return redirect(url_for("login"))

            # 3. Ist das Konto gesperrt?
            if benutzer["gesperrt"]:
                flash("Anmeldung nicht möglich.")
                return redirect(url_for("login"))

            # 4. Ist das Konto abgelaufen?
            if benutzer["ablaufdatum"] < date.today():
                flash("Anmeldung nicht möglich.")
                return redirect(url_for("login"))

            # 5. Darf der Benutzer das Webportal nutzen?
            if benutzer["rolle"] != "Studienarzt":
                flash("Anmeldung nicht möglich.")
                return redirect(url_for("login"))

            # 6. Passwort überprüfen
            if not check_password_hash(
                benutzer["passwort_hash"], password
            ):

                versuche = benutzer["login_versuche"] + 1

                sperren = (
                    versuche >= app.config["MAX_LOGIN_VERSUCHE"]
                )

                query = """
                    UPDATE benutzer
                    SET login_versuche = %s,
                        gesperrt = %s
                    WHERE benutzer_id = %s
                """

                cursor.execute(query, (
                    versuche,
                    sperren,
                    benutzer["benutzer_id"]
                ))

                db.commit()

                flash("Anmeldung fehlgeschlagen.")

                return redirect(url_for("login"))

            # 7. Login-Versuche zurücksetzen
            cursor.execute("""
                UPDATE benutzer
                SET login_versuche = 0
                WHERE benutzer_id = %s
            """, (benutzer["benutzer_id"],))

            db.commit()

            # 8. Session erstellen
            session.clear()
            session.permanent = True

            session["benutzer_id"] = benutzer["benutzer_id"]
            session["username"] = benutzer["username"]
            session["rolle"] = benutzer["rolle"]
            session["standort_id"] = benutzer["standort_id"]

            return redirect(url_for("dashboard"))

        except Exception:
            db.rollback()
            raise

        finally:
            cursor.close()

    return render_template("login.html")

# logout Route
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash("Sie wurden erfolgreich abgemeldet.")

    return redirect(url_for("login"))

# dashboard Route. Hier werden die Benutzerdaten aus der Session abgerufen und an das Dashboard-Template übergeben.
# Nach erfolgreicher Anmeldung wird der Benutzer auf das Dashboard weitergeleitet, wo er seine persönlichen Informationen und den Standort sehen kann.
@app.route("/dashboard")
@studienarzt_required
def dashboard():
    return render_template(
        "dashboard.html",
        username=session["username"],
        rolle=session["rolle"],
        standort=session["standort_id"]
    )

# Probanden Route mit HTTP-Methode GET
@app.route("/probanden", methods=["GET"])
def probanden():

    standort_id = session["standort_id"]

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
# 
        query = """
            SELECT
                p.pseudonym,
                p.standort_id,
                i.nachname,
                i.vorname,
                i.strasse,
                i.plz,
                i.ort,
                i.geschlecht
            FROM probanden AS p
            INNER JOIN probanden_identitaet AS i
                ON p.pseudonym = i.pseudonym
            WHERE p.standort_id = %s
            ORDER BY p.pseudonym
        """

        cursor.execute(query, (standort_id,))

        records = cursor.fetchall()

    finally:
        cursor.close()

    return render_template(
        "probanden.html",
        probanden=records,
        anzahl=len(records),
        standort=standort_id
    )


@app.route("/probanden/neu", methods=["GET", "POST"])
@studienarzt_required
def proband_neu():

    if request.method == "POST":

        daten = {
            "nachname": request.form.get(
                "nachname", "").strip(),

            "vorname": request.form.get(
                "vorname", "").strip(),

            "alter": request.form.get(
                "alter", type=int),

            "geschlecht": request.form.get(
                "geschlecht"),

            "strasse": request.form.get(
                "strasse", "").strip(),

            "plz": request.form.get(
                "plz", "").strip(),

            "ort": request.form.get(
                "ort", "").strip(),

            "telefon": request.form.get(
                "telefon", "").strip(),

            "email": request.form.get(
                "email", "").strip()
        }

        # Eingaben überprüfen # Enthält keine INSERT Anweisung. Die Daten weerden nur in der Session gespeichert, um sie später zu überprüfen und zu speichern.
        if (
            not daten["nachname"]
            or not daten["vorname"]
            or daten["alter"] is None
            or not 0 <= daten["alter"] <= 120
            or daten["geschlecht"] not in
                ("m", "w", "d", "unbekannt")
            or not daten["plz"]
        ):
            flash("Bitte überprüfen Sie Ihre Eingaben.")

            return render_template(
                "proband_neu.html",
                daten=daten
            ), 400

        # Noch keine Speicherung in MySQL
        session["proband_entwurf"] = daten

        return redirect(url_for("proband_pruefen"))

    daten = session.get("proband_entwurf", {})

    return render_template(
        "proband_neu.html",
        daten=daten
    )


@app.route("/probanden/pruefen", methods=["GET", "POST"])
@studienarzt_required
def proband_pruefen():

    daten = session.get("proband_entwurf")

    if not daten:
        return redirect(url_for("proband_neu"))

    if request.method == "POST":

        aktion = request.form.get("aktion")

        # Zurück zur Dateneingabe
        if aktion == "korrigieren":
            return redirect(url_for("proband_neu"))

        if aktion != "bestaetigen":
            abort(400)

        # Pseudonym automatisch generieren
        pseudonym = "BZ-" + secrets.token_hex(8).upper()

        # Angaben aus der Benutzersession
        standort_id = session["standort_id"]
        username = session["username"]

        db = get_db()
        cursor = db.cursor()

        try:

            # 1. Pseudonymisierte Daten speichern
            query = """
                INSERT INTO probanden
                (pseudonym, standort_id, erfasst_von)
                VALUES (%s, %s, %s)
            """

            cursor.execute(query, (
                pseudonym,
                standort_id,
                username
            ))

            # 2. Identitätsdaten speichern
            query = """
                INSERT INTO probanden_identitaet
                (
                    pseudonym,
                    nachname,
                    vorname,
                    `alter`,
                    geschlecht,
                    strasse,
                    plz,
                    ort,
                    telefon,
                    email,
                    erfasst_von
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s
                )
            """

            cursor.execute(query, (
                pseudonym,
                daten["nachname"],
                daten["vorname"],
                daten["alter"],
                daten["geschlecht"],
                daten["strasse"],
                daten["plz"],
                daten["ort"],
                daten["telefon"],
                daten["email"],
                username
            ))

            db.commit()

        except Error:

            db.rollback()

            app.logger.exception(
                "Fehler bei der Probandenerfassung"
            )

            flash("Proband konnte nicht gespeichert werden.")

            return render_template(
                "proband_pruefen.html",
                daten=daten
            ), 500

        finally:
            cursor.close()

        # Temporäre Daten entfernen
        session.pop("proband_entwurf", None)

        flash("Proband erfolgreich gespeichert.")

        return redirect(url_for("probanden"))

    return render_template(
        "proband_pruefen.html",
        daten=daten
    )

    
if __name__ == "__main__":
    app.run(debug=True)