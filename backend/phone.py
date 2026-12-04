"""Phone-call and SMS reminders (Twilio) plus the background sender.

Reminders of type 'phone_call' or 'sms' are delivered by this server, so
they arrive even when the app is closed. Notification and in-app-call
reminders are still handled on the phone.
"""

import base64
import calendar
import hashlib
import hmac
import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import psycopg2
from dotenv import load_dotenv
from psycopg2 import sql
from psycopg2.extras import RealDictCursor

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
TWILIO_SID = (os.getenv("TWILIO_ACCOUNT_SID") or "").strip()
TWILIO_TOKEN = (os.getenv("TWILIO_AUTH_TOKEN") or "").strip()
TWILIO_FROM = (os.getenv("TWILIO_PHONE_NUMBER") or "").strip()
TWILIO_VOICE = os.getenv("TWILIO_VOICE", "Polly.Joanna")
# Public https address of this server (ngrok or AWS). Trial Twilio accounts
# cannot send TwiML directly, so Twilio fetches it from here instead.
PUBLIC_BASE_URL = (os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")
SIGN_KEY = (os.getenv("JWT_SECRET") or "dev").encode()

DAILY_LIMIT = int(os.getenv("PHONE_DAILY_LIMIT", "20"))  # per user, per 24h
ESCALATE_MINUTES = int(os.getenv("ESCALATE_MINUTES", "15"))  # ignored this long -> call/text
DRY_RUN = os.getenv("PHONE_DRY_RUN", "").strip().lower() in ("1", "true", "yes")
LATE_MINUTES = 15  # older than this when found -> "missed", never sent late
CHECK_SECONDS = 20

SERVER_TYPES = ("sms", "phone_call")
REPEATS = ("daily", "weekdays", "weekly", "biweekly", "monthly")

TZ_NAME = os.getenv("APP_TIMEZONE", "America/Indiana/Indianapolis")

try:
    from zoneinfo import ZoneInfo

    APP_TZ = ZoneInfo(TZ_NAME)
except Exception:
    APP_TZ = timezone.utc
    print(
        "Time zone data missing. Run: pip install tzdata "
        "(repeating phone reminders use UTC until then)"
    )

_time_has_tz = True  # is reminders.reminder_time timestamptz?
_started = False


def twilio_ready():
    return bool(TWILIO_SID and TWILIO_TOKEN and TWILIO_FROM)


# ---------------------------------------------------------------
# phone numbers
# ---------------------------------------------------------------


def normalize_phone(raw):
    """Return +E.164 (e.g. +14632809436) or None if it is not valid."""
    text = str(raw or "").strip()
    if not text:
        return None

    digits = re.sub(r"\D", "", text)

    if text.startswith("+"):
        candidate = "+" + digits
    elif len(digits) == 10:
        candidate = "+1" + digits
    elif len(digits) == 11 and digits.startswith("1"):
        candidate = "+" + digits
    else:
        return None

    return candidate if re.fullmatch(r"\+[1-9]\d{7,14}", candidate) else None


# ---------------------------------------------------------------
# database: add what we need, never break startup
# ---------------------------------------------------------------


def ensure_schema():
    """Add the new columns and allow the new reminder values."""
    global _time_has_tz

    try:
        conn = psycopg2.connect(DATABASE_URL)
    except Exception as error:
        print("Phone setup: cannot reach the database:", type(error).__name__)
        return

    conn.autocommit = True
    cur = conn.cursor()
    notes = []

    try:
        cur.execute(
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS phone VARCHAR(20)"
        )
        cur.execute(
            "ALTER TABLE reminders "
            "ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ"
        )
        cur.execute(
            "ALTER TABLE reminders "
            "ADD COLUMN IF NOT EXISTS delivery_status TEXT"
        )
        cur.execute(
            "ALTER TABLE reminders "
            "ADD COLUMN IF NOT EXISTS escalation VARCHAR(10) DEFAULT 'none'"
        )

        cur.execute(
            """
            SELECT column_name, data_type, udt_name
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'reminders'
              AND column_name IN
                  ('reminder_time', 'reminder_type', 'repeat_type')
            """
        )
        columns = {row[0]: (row[1], row[2]) for row in cur.fetchall()}

        _time_has_tz = columns.get("reminder_time", ("", ""))[0] == (
            "timestamp with time zone"
        )

        wanted = {
            "reminder_type": ["notification", "sms", "in_app_call", "phone_call"],
            "repeat_type": [
                "none",
                "daily",
                "weekdays",
                "weekly",
                "biweekly",
                "monthly",
            ],
        }

        # enum columns: add the new values
        for column, (data_type, udt_name) in columns.items():
            if data_type == "USER-DEFINED" and column in wanted:
                for value in wanted[column]:
                    cur.execute(
                        sql.SQL("ALTER TYPE {} ADD VALUE IF NOT EXISTS {}").format(
                            sql.Identifier(udt_name), sql.Literal(value)
                        )
                    )
                notes.append(f"{column}: enum widened")

        # CHECK constraints: replace the ones that block the new values
        cur.execute(
            """
            SELECT conname, pg_get_constraintdef(oid)
            FROM pg_constraint
            WHERE conrelid = 'reminders'::regclass AND contype = 'c'
            """
        )
        rebuild = set()
        for name, definition in cur.fetchall():
            for column, values in wanted.items():
                if column in definition and not all(
                    f"'{value}'" in definition for value in values
                ):
                    cur.execute(
                        sql.SQL("ALTER TABLE reminders DROP CONSTRAINT {}").format(
                            sql.Identifier(name)
                        )
                    )
                    rebuild.add(column)
                    notes.append(f"dropped old rule {name}")

        for column in rebuild:
            values = ", ".join(f"'{value}'" for value in wanted[column])
            cur.execute(
                sql.SQL(
                    "ALTER TABLE reminders ADD CONSTRAINT {} "
                    "CHECK ({} IN (" + values + "))"
                ).format(
                    sql.Identifier(f"reminders_{column}_check"),
                    sql.Identifier(column),
                )
            )
            notes.append(f"{column}: new rule added")

        print("Phone setup OK" + (": " + "; ".join(notes) if notes else ""))
    except Exception as error:
        print("Phone setup problem:", type(error).__name__, str(error)[:300])
    finally:
        cur.close()
        conn.close()


# ---------------------------------------------------------------
# Twilio (plain HTTPS, no extra package)
# ---------------------------------------------------------------


def _twilio_post(path, fields):
    url = (
        f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_SID}/{path}.json"
    )
    auth = base64.b64encode(f"{TWILIO_SID}:{TWILIO_TOKEN}".encode()).decode()
    request = urllib.request.Request(
        url,
        data=urlencode(fields).encode("utf-8"),
        headers={"Authorization": "Basic " + auth},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return True, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        try:
            detail = json.loads(error.read().decode("utf-8", "ignore"))
            message = detail.get("message") or f"HTTP {error.code}"
        except Exception:
            message = f"HTTP {error.code}"
        return False, message[:220]
    except Exception as error:
        return False, f"could not reach Twilio ({type(error).__name__})"


def _say(text):
    return html.escape(text, quote=False)


def build_twiml(name, title, message):
    first = (name or "").strip().split(" ")[0]
    greeting = f"Hi {first}." if first else "Hi."
    detail = f" {message.strip()}" if message and message.strip() else ""
    voice = html.escape(TWILIO_VOICE, quote=True)

    return (
        "<Response>"
        '<Pause length="1"/>'
        f'<Say voice="{voice}">{_say(greeting)} This is your Remind Me '
        f"reminder. {_say(title)}.{_say(detail)}</Say>"
        '<Pause length="2"/>'
        f'<Say voice="{voice}">I will say that again. {_say(title)}.'
        f"{_say(detail)}</Say>"
        "</Response>"
    )


def sign_voice(name, title, message):
    text = "\n".join([name or "", title or "", message or ""])
    return hmac.new(SIGN_KEY, text.encode("utf-8"), hashlib.sha256).hexdigest()


def voice_url(name, title, message):
    query = urlencode(
        {
            "n": name or "",
            "t": title or "",
            "m": message or "",
            "s": sign_voice(name, title, message),
        }
    )
    return f"{PUBLIC_BASE_URL}/twilio/voice?{query}"


def send_call(to, name, title, message=""):
    fields = {"To": to, "From": TWILIO_FROM}

    if PUBLIC_BASE_URL:
        fields["Url"] = voice_url(name, title, message)
        fields["Method"] = "GET"
    else:
        fields["Twiml"] = build_twiml(name, title, message)

    return _twilio_post("Calls", fields)


def send_sms(to, title, message=""):
    body = f"RemindME: {title}"
    if message and message.strip():
        body += f" - {message.strip()}"

    return _twilio_post(
        "Messages", {"To": to, "From": TWILIO_FROM, "Body": body[:600]}
    )


# ---------------------------------------------------------------
# repeats created by the server
# ---------------------------------------------------------------


def next_occurrence(when, kind):
    """Next time (UTC, aware) after now for a repeating reminder."""
    if kind not in REPEATS:
        return None

    if when.tzinfo is None:
        when = when.replace(tzinfo=APP_TZ)

    local = when.astimezone(APP_TZ).replace(tzinfo=None)  # wall clock
    day = local.day
    now_local = datetime.now(APP_TZ).replace(tzinfo=None)
    guard = 0

    while True:
        if kind == "daily":
            local += timedelta(days=1)
        elif kind == "weekly":
            local += timedelta(days=7)
        elif kind == "biweekly":
            local += timedelta(days=14)
        elif kind == "weekdays":
            local += timedelta(days=1)
            while local.weekday() >= 5:
                local += timedelta(days=1)
        else:  # monthly
            year = local.year + (local.month // 12)
            month = local.month % 12 + 1
            last = calendar.monthrange(year, month)[1]
            local = local.replace(
                year=year, month=month, day=min(day, last)
            )

        guard += 1
        if local > now_local or guard > 400:
            break

    return local.replace(tzinfo=APP_TZ).astimezone(timezone.utc)


# ---------------------------------------------------------------
# the sender
# ---------------------------------------------------------------


def _now_sql():
    # a plain timestamp column holds the database session's local time
    # (that is how the app's inserts are stored), so compare with that
    return "now()" if _time_has_tz else "now()::timestamp"


def _handle(conn, cur, row):
    # claim it first so it can never be sent twice
    cur.execute(
        """
        UPDATE reminders
        SET delivered_at = now(), delivery_status = 'sending'
        WHERE reminder_id = %s AND delivered_at IS NULL
        RETURNING reminder_id
        """,
        (row["reminder_id"],),
    )
    claimed = cur.fetchone()
    conn.commit()

    if not claimed:
        return

    late = float(row["late_minutes"] or 0)

    escalated = row.get("via") == "escalation"
    kind = row["reminder_type"]
    if escalated:
        kind = "phone_call" if row["escalation"] == "call" else "sms"

    if late > LATE_MINUTES:
        status = "missed: the server was off at that time"
    elif not row["phone"]:
        status = "failed: no phone number saved"
    else:
        cur.execute(
            """
            SELECT count(*) AS n FROM reminders
            WHERE user_id = %s
              AND delivery_status LIKE 'sent%%'
              AND delivered_at > now() - interval '24 hours'
            """,
            (row["user_id"],),
        )
        sent_today = cur.fetchone()["n"]
        conn.commit()

        if sent_today >= DAILY_LIMIT:
            status = "blocked: daily limit reached"
        else:
            if DRY_RUN:
                ok, info = True, "dry run"
            elif kind == "phone_call":
                ok, info = send_call(
                    row["phone"],
                    row["name"],
                    row["title"],
                    row["message"] or "",
                )
            else:
                ok, info = send_sms(
                    row["phone"], row["title"], row["message"] or ""
                )

            status = (
                "sent"
                + (" (dry run)" if DRY_RUN else "")
                + (" (escalation)" if escalated else "")
                if ok
                else f"failed: {info}"
            )

    cur.execute(
        "UPDATE reminders SET delivery_status = %s WHERE reminder_id = %s",
        (status[:250], row["reminder_id"]),
    )

    # repeating reminders: create the next one here (the app does not)
    following = (
        None
        if escalated  # the app makes the next one when you mark it done
        else next_occurrence(row["reminder_time"], row["repeat_type"])
    )
    if following is not None:
        value = following  # aware; the database converts it like the app's
        cur.execute(
            """
            INSERT INTO reminders
            (user_id, title, message, reminder_time,
             reminder_type, repeat_type, status)
            VALUES (%s, %s, %s, %s, %s, %s, 'pending')
            """,
            (
                row["user_id"],
                row["title"],
                row["message"] or "",
                value,
                row["reminder_type"],
                row["repeat_type"],
            ),
        )

    conn.commit()
    print(f"Reminder {row['reminder_id']} ({kind}{' escalation' if escalated else ''}): {status}")


def deliver_due_reminders():
    conn = psycopg2.connect(DATABASE_URL)

    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        now = _now_sql()
        cur.execute(
            f"""
            SELECT r.reminder_id, r.user_id, r.title, r.message,
                   r.reminder_type, r.repeat_type, r.reminder_time,
                   EXTRACT(EPOCH FROM ({now} - r.reminder_time)) / 60
                       AS late_minutes,
                   u.name, u.phone
            FROM reminders r
            JOIN users u ON u.user_id = r.user_id
            WHERE r.reminder_type IN ('sms', 'phone_call')
              AND r.status = 'pending'
              AND r.delivered_at IS NULL
              AND r.reminder_time <= {now}
            ORDER BY r.reminder_time
            LIMIT 20
            """
        )
        due = cur.fetchall()
        conn.commit()

        # reminders that were ignored: call or text after ESCALATE_MINUTES
        try:
            cur.execute(
                f"""
                SELECT r.reminder_id, r.user_id, r.title, r.message,
                       r.reminder_type, r.repeat_type, r.reminder_time,
                       r.escalation,
                       EXTRACT(EPOCH FROM ({now} - r.reminder_time)) / 60
                           - %s AS late_minutes,
                       u.name, u.phone
                FROM reminders r
                JOIN users u ON u.user_id = r.user_id
                WHERE r.reminder_type IN ('notification', 'in_app_call')
                  AND r.escalation IN ('call', 'text')
                  AND r.status = 'pending'
                  AND r.delivered_at IS NULL
                  AND r.reminder_time + (%s * interval '1 minute') <= {now}
                ORDER BY r.reminder_time
                LIMIT 20
                """,
                (ESCALATE_MINUTES, ESCALATE_MINUTES),
            )
            for item in cur.fetchall():
                item["via"] = "escalation"
                due.append(item)
            conn.commit()
        except Exception as error:
            conn.rollback()
            print("Escalation check problem:", type(error).__name__)

        for row in due:
            try:
                _handle(conn, cur, row)
            except Exception as error:
                conn.rollback()
                print("Reminder send problem:", type(error).__name__)
    finally:
        conn.close()


def _loop():
    while True:
        try:
            deliver_due_reminders()
        except Exception as error:
            print("Phone sender problem:", type(error).__name__, str(error)[:200])
        time.sleep(CHECK_SECONDS)


def start_sender():
    """Start the background sender once (safe to call twice)."""
    global _started

    if _started:
        return

    if not twilio_ready() and not DRY_RUN:
        print(
            "Phone calls/SMS are OFF: add TWILIO_ACCOUNT_SID, "
            "TWILIO_AUTH_TOKEN and TWILIO_PHONE_NUMBER to backend/.env"
        )
        return

    _started = True
    threading.Thread(target=_loop, daemon=True).start()
    print(f"Phone sender ON (checks every {CHECK_SECONDS}s)")
