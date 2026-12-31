from app import app
from database import get_db
from werkzeug.security import generate_password_hash
from getpass import getpass

users = [
    ("arzt1", "Studienarzt", 1),
    ("arzt2", "Studienarzt", 2),
    ("arzt3", "Studienarzt", 3),
    ("monitor1", "Studienmonitor", None),
    ("monitor2", "Studienmonitor", None),
    ("admin1", "Admin", None)
]

with app.app_context():

    db = get_db()
    cursor = db.cursor()

    query = """
        INSERT INTO benutzer
        (username, passwort_hash, rolle,
         standort_id, ablaufdatum)
        VALUES (%s, %s, %s, %s, %s)
    """

    try:
        for username, rolle, standort in users:

            password = getpass(f"Passwort für {username}: ")

            cursor.execute(query, (
                username,
                generate_password_hash(password),
                rolle,
                standort,
                "2027-12-31"
            ))

        db.commit()

        print("Benutzer erfolgreich erstellt.")

    except Exception:
        db.rollback()
        raise

    finally:
        cursor.close()