from flask import Flask, abort, render_template, request, redirect, url_for, flash, jsonify, session
from flask import Response
from functools import wraps
import csv
from datetime import date
import hmac
import io
import os
import re
import secrets
import sqlite3
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'))
except ImportError:
    pass

try:
    from twilio.rest import Client
except ImportError:
    Client = None

app = Flask(__name__, static_folder='public', static_url_path='')
app.secret_key = os.getenv('FLASK_SECRET_KEY') or secrets.token_hex(32)
if os.getenv('APP_ENV', '').lower() == 'production':
    required_settings = ('FLASK_SECRET_KEY',)
    missing_settings = [name for name in required_settings if not os.getenv(name)]
    if missing_settings:
        raise RuntimeError(f"Missing required production settings: {', '.join(missing_settings)}")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv(
        'SESSION_COOKIE_SECURE',
        'true' if os.getenv('APP_ENV', '').lower() == 'production' else 'false'
    ).lower() == 'true',
    SESSION_COOKIE_NAME='educare_session',
)


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    return response


def get_db_connection():
    default_database_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'students.db')
    if os.getenv('VERCEL'):
        default_database_path = os.path.join('/tmp', 'education-system-demo.sqlite')
    database_path = os.getenv('DATABASE_PATH', default_database_path)
    conn = sqlite3.connect(database_path)
    conn.row_factory = sqlite3.Row
    return conn


def csrf_token():
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_urlsafe(32)
    return session['_csrf_token']


app.jinja_env.globals['csrf_token'] = csrf_token


@app.before_request
def validate_csrf_token():
    if request.method == 'POST':
        expected = session.get('_csrf_token', '')
        submitted = request.form.get('csrf_token', '')
        if not expected or not submitted or not hmac.compare_digest(expected, submitted):
            abort(400, description='Invalid or missing form security token.')


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            role = session.get('user_role')
            if not session.get('user_id'):
                return redirect(url_for('login'))
            if role not in roles:
                if role == 'student':
                    return redirect(url_for('student_portal'))
                abort(403)
            return view(*args, **kwargs)
        return wrapped_view
    return decorator


staff_required = roles_required('admin', 'staff')
admin_required = roles_required('admin')
student_required = roles_required('student')


@app.context_processor
def provide_auth_context():
    return {
        'current_user_role': session.get('user_role'),
        'current_username': session.get('username'),
    }


def init_db():
    conn = get_db_connection()
    c = conn.cursor()

    c.execute('''
    CREATE TABLE IF NOT EXISTS students (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usn TEXT,
        name TEXT,
        attendance REAL,
        marks REAL,
        status TEXT,
        parent_phone TEXT,
        attended_today INTEGER NOT NULL DEFAULT 1,
        father_name TEXT,
        mother_name TEXT,
        address TEXT,
        marks_assessed INTEGER NOT NULL DEFAULT 0
    )
    ''')

    c.execute('''
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER,
        phone TEXT,
        message TEXT,
        delivery_status TEXT NOT NULL DEFAULT 'unknown',
        sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    notification_columns = [
        row[1] for row in c.execute("PRAGMA table_info(notifications)")
    ]
    if 'delivery_status' not in notification_columns:
        c.execute(
            "ALTER TABLE notifications ADD COLUMN delivery_status "
            "TEXT NOT NULL DEFAULT 'unknown'"
        )

    c.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'staff', 'student')),
        student_id INTEGER UNIQUE,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    c.execute('''
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE,
        ip_address TEXT NOT NULL,
        attempted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    ''')

    c.execute('''
    CREATE TABLE IF NOT EXISTS attendance_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        attendance_date TEXT NOT NULL,
        attended INTEGER NOT NULL CHECK (attended IN (0, 1)),
        UNIQUE (student_id, attendance_date)
    )
    ''')

    subject_attendance_exists = c.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'subject_attendance_records'"
    ).fetchone()
    migrate_subject_attendance = False
    if subject_attendance_exists:
        subject_attendance_columns = [
            row[1] for row in c.execute("PRAGMA table_info(subject_attendance_records)")
        ]
        if 'session_name' not in subject_attendance_columns:
            c.execute("ALTER TABLE subject_attendance_records RENAME TO subject_attendance_records_legacy")
            migrate_subject_attendance = True

    c.execute('''
    CREATE TABLE IF NOT EXISTS subject_attendance_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        attendance_date TEXT NOT NULL,
        subject TEXT NOT NULL COLLATE NOCASE,
        session_name TEXT NOT NULL DEFAULT 'Class 1',
        attended INTEGER NOT NULL CHECK (attended IN (0, 1)),
        UNIQUE (student_id, attendance_date, subject, session_name)
    )
    ''')
    if migrate_subject_attendance:
        c.execute(
            "INSERT INTO subject_attendance_records "
            "(id, student_id, attendance_date, subject, session_name, attended) "
            "SELECT id, student_id, attendance_date, subject, 'Class 1', attended "
            "FROM subject_attendance_records_legacy"
        )
        c.execute("DROP TABLE subject_attendance_records_legacy")

    subject_marks_exists = c.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'subject_marks_records'"
    ).fetchone()
    migrate_subject_marks = False
    if subject_marks_exists:
        subject_marks_columns = [
            row[1] for row in c.execute("PRAGMA table_info(subject_marks_records)")
        ]
        if 'exam_type' not in subject_marks_columns:
            c.execute("ALTER TABLE subject_marks_records RENAME TO subject_marks_records_legacy")
            migrate_subject_marks = True

    c.execute('''
    CREATE TABLE IF NOT EXISTS subject_marks_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        subject TEXT NOT NULL COLLATE NOCASE,
        exam_type TEXT NOT NULL CHECK (exam_type IN ('Semester Exam', 'Internal Exam', 'Unclassified')),
        marks REAL NOT NULL CHECK (marks >= 0 AND marks <= 100),
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (student_id, subject, exam_type)
    )
    ''')
    if migrate_subject_marks:
        c.execute(
            "INSERT INTO subject_marks_records "
            "(id, student_id, subject, exam_type, marks, updated_at) "
            "SELECT id, student_id, subject, 'Unclassified', marks, updated_at "
            "FROM subject_marks_records_legacy"
        )
        c.execute("DROP TABLE subject_marks_records_legacy")

    c.execute(
        "INSERT OR IGNORE INTO subject_attendance_records "
        "(student_id, attendance_date, subject, session_name, attended) "
        "SELECT student_id, attendance_date, 'General', 'Class 1', attended FROM attendance_records"
    )

    columns = [row[1] for row in c.execute("PRAGMA table_info(students)")]
    if 'usn' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN usn TEXT")
        rows = c.execute("SELECT id FROM students WHERE usn IS NULL OR usn = ''").fetchall()
        for row in rows:
            c.execute("UPDATE students SET usn = ? WHERE id = ?", (f"USN-{row[0]}", row[0]))
    if 'parent_phone' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN parent_phone TEXT")
    if 'attended_today' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN attended_today INTEGER NOT NULL DEFAULT 1")
    if 'father_name' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN father_name TEXT")
    if 'mother_name' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN mother_name TEXT")
    if 'address' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN address TEXT")
    if 'marks_assessed' not in columns:
        c.execute("ALTER TABLE students ADD COLUMN marks_assessed INTEGER NOT NULL DEFAULT 0")

    c.execute("UPDATE students SET marks_assessed = 1 WHERE marks > 0")

    refresh_student_assessments(conn)
    admin_username = os.getenv('INITIAL_ADMIN_USERNAME', '').strip()
    admin_password = os.getenv('INITIAL_ADMIN_PASSWORD', '')
    existing_admin = c.execute(
        "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
    ).fetchone()
    if not existing_admin and admin_username and admin_password:
        if not re.fullmatch(r'[a-zA-Z0-9._-]{3,64}', admin_username):
            conn.close()
            raise RuntimeError(
                'INITIAL_ADMIN_USERNAME must be 3–64 letters, numbers, dots, underscores, or hyphens.'
            )
        if len(admin_password) < 12:
            conn.close()
            raise RuntimeError('INITIAL_ADMIN_PASSWORD must be at least 12 characters.')
        c.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
            (admin_username, generate_password_hash(admin_password))
        )

    conn.commit()
    has_admin = c.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
    conn.close()
    if os.getenv('APP_ENV', '').lower() == 'production' and not has_admin:
        raise RuntimeError(
            'Create the first administrator by setting INITIAL_ADMIN_USERNAME and '
            'INITIAL_ADMIN_PASSWORD in the private environment before starting the app.'
        )


def calculate_status(attendance, marks):
    if attendance is None or marks is None:
        return "PENDING"
    if attendance < 75 or marks < 40:
        return "HIGH RISK"
    elif attendance < 85 or marks < 60:
        return "MEDIUM RISK"
    return "SAFE"


def refresh_student_assessments(conn, student_ids=None):
    if student_ids is None:
        students = conn.execute(
            "SELECT id, usn, name, attendance, marks, marks_assessed, status, parent_phone "
            "FROM students"
        ).fetchall()
    else:
        student_ids = list(student_ids)
        if not student_ids:
            return []
        placeholders = ','.join('?' for _ in student_ids)
        students = conn.execute(
            "SELECT id, usn, name, attendance, marks, marks_assessed, status, parent_phone "
            f"FROM students WHERE id IN ({placeholders})",
            student_ids
        ).fetchall()

    updated_students = []
    for student in students:
        average = conn.execute(
            "SELECT AVG(marks) FROM subject_marks_records "
            "WHERE student_id = ? AND exam_type IN ('Semester Exam', 'Internal Exam')",
            (student['id'],)
        ).fetchone()[0]
        marks = round(average, 2) if average is not None else student['marks']
        marks_assessed = int(average is not None or student['marks_assessed'])
        status = (
            calculate_status(student['attendance'], marks)
            if marks_assessed
            else 'PENDING'
        )
        conn.execute(
            "UPDATE students SET marks = ?, marks_assessed = ?, status = ? WHERE id = ?",
            (marks, marks_assessed, status, student['id'])
        )
        updated_students.append({
            **dict(student),
            'marks': marks,
            'marks_assessed': marks_assessed,
            'status': status,
            'previous_status': student['status'],
        })
    return updated_students


def should_send_parent_alert(student):
    status = student.get('status', '')
    if status == 'PENDING' and student.get('attended_today', True):
        return False
    attendance = float(student.get('attendance', 0) or 0)
    return (
        status in ('MEDIUM RISK', 'HIGH RISK')
        or attendance < 85
        or not student.get('attended_today', True)
    )


def build_parent_message(student):
    if not student.get('attended_today', True):
        attendance_date = student.get('attendance_date', 'today')
        subject = student.get('subject', 'class')
        session_name = student.get('session_name', '')
        session_description = f" ({session_name})" if session_name else ''
        attendance_issue = (
            f"Our records show the student did not attend {subject}{session_description} "
            f"on {attendance_date}."
        )
    elif float(student.get('attendance', 0) or 0) < 85:
        attendance_issue = "The student has low overall attendance."
    else:
        attendance_issue = "Academic and attendance performance is being reviewed."
    current_status = 'Not assessed' if student['status'] == 'PENDING' else student['status']
    attendance_value = (
        f"{student['attendance']}%"
        if student.get('attendance') is not None
        else 'Not assessed'
    )
    marks_value = (
        f"{student['marks']}"
        if student.get('marks') is not None
        else 'Not assessed'
    )
    return (
        f"Dear Parent, this is a notice for {student['name']} (USN: {student['usn']}). "
        f"Current status: {current_status}. {attendance_issue} "
        f"Attendance: {attendance_value}, Marks: {marks_value}. "
        f"Please contact the school office for support."
    )


def send_parent_message(student):
    if not should_send_parent_alert(student):
        return None
    if not student.get('parent_phone'):
        return None

    message = build_parent_message(student)
    phone = student['parent_phone']

    twilio_sid = os.getenv('TWILIO_ACCOUNT_SID')
    twilio_token = os.getenv('TWILIO_AUTH_TOKEN')
    twilio_from = os.getenv('TWILIO_PHONE_NUMBER')
    twilio_whatsapp_from = os.getenv('TWILIO_WHATSAPP_FROM', '').strip()

    sender = None
    recipient = phone
    if twilio_whatsapp_from:
        sender = twilio_whatsapp_from
        if not sender.startswith('whatsapp:'):
            sender = f'whatsapp:{sender}'
        if not recipient.startswith('whatsapp:'):
            recipient = f'whatsapp:{recipient}'
    elif twilio_from:
        sender = twilio_from

    delivery_status = 'not_configured'
    if Client and twilio_sid and twilio_token and sender:
        try:
            client = Client(twilio_sid, twilio_token)
            client.messages.create(
                body=message,
                from_=sender,
                to=recipient,
            )
            delivery_status = 'sent'
        except Exception:
            delivery_status = 'failed'
            app.logger.exception('Twilio parent message delivery failed.')
    else:
        app.logger.warning(
            'Parent alert was recorded but not delivered; configure Twilio credentials and sender.'
        )

    conn = get_db_connection()
    conn.execute(
        "INSERT INTO notifications (student_id, phone, message, delivery_status) "
        "VALUES (?, ?, ?, ?)",
        (student['id'], phone, message, delivery_status)
    )
    conn.commit()
    conn.close()
    return delivery_status


init_db()


@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('user_id'):
        if session.get('user_role') == 'student':
            return redirect(url_for('student_portal'))
        return redirect(url_for('home'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        ip_address = request.remote_addr or 'unknown'
        conn = get_db_connection()
        conn.execute(
            "DELETE FROM login_attempts WHERE attempted_at < datetime('now', '-1 day')"
        )
        attempts = conn.execute(
            "SELECT COUNT(*) FROM login_attempts "
            "WHERE (username = ? OR ip_address = ?) "
            "AND attempted_at >= datetime('now', '-15 minutes')",
            (username, ip_address)
        ).fetchone()[0]
        if attempts >= 10:
            conn.close()
            flash('Too many sign-in attempts. Try again in 15 minutes.', 'error')
            return render_template('login.html'), 429

        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        if not user or not check_password_hash(user['password_hash'], password):
            conn.execute(
                "INSERT INTO login_attempts (username, ip_address) VALUES (?, ?)",
                (username or 'unknown', ip_address)
            )
            conn.commit()
            conn.close()
            flash('Invalid username/USN or password.', 'error')
            return render_template('login.html'), 401

        conn.execute(
            "DELETE FROM login_attempts WHERE username = ? OR ip_address = ?",
            (username, ip_address)
        )
        conn.commit()
        conn.close()
        session.clear()
        session['user_id'] = user['id']
        session['user_role'] = user['role']
        session['username'] = user['username']
        if user['role'] == 'student':
            return redirect(url_for('student_portal'))
        return redirect(url_for('home'))

    return render_template('login.html')


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    flash('You have been signed out.', 'success')
    return redirect(url_for('login'))


@app.route('/change-password', methods=['GET', 'POST'])
@roles_required('admin', 'staff', 'student')
def change_password():
    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        conn = get_db_connection()
        user = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (session['user_id'],)
        ).fetchone()
        if not user or not check_password_hash(user['password_hash'], current_password):
            conn.close()
            flash('Current password is incorrect.', 'error')
            return render_template('change_password.html'), 400
        if len(new_password) < 12:
            conn.close()
            flash('New passwords must be at least 12 characters.', 'error')
            return render_template('change_password.html'), 400
        if new_password != confirm_password:
            conn.close()
            flash('New passwords do not match.', 'error')
            return render_template('change_password.html'), 400
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), session['user_id'])
        )
        conn.commit()
        conn.close()
        flash('Password updated successfully.', 'success')
        return redirect(url_for('student_portal' if session['user_role'] == 'student' else 'home'))
    return render_template('change_password.html')


@app.route('/admin/accounts', methods=['GET', 'POST'])
@admin_required
def manage_accounts():
    conn = get_db_connection()
    if request.method == 'POST':
        account_type = request.form.get('account_type', '').strip()
        password = request.form.get('password', '')
        if account_type not in ('staff', 'student'):
            conn.close()
            flash('Choose a valid account type.', 'error')
            return redirect(url_for('manage_accounts'))
        if len(password) < 12:
            conn.close()
            flash('Passwords must be at least 12 characters.', 'error')
            return redirect(url_for('manage_accounts'))

        if account_type == 'staff':
            username = request.form.get('username', '').strip().lower()
            if not re.fullmatch(r'[a-z0-9._-]{3,64}', username):
                conn.close()
                flash('Staff username must be 3–64 letters, numbers, dots, underscores, or hyphens.', 'error')
                return redirect(url_for('manage_accounts'))
            existing = conn.execute(
                "SELECT id, role FROM users WHERE username = ?",
                (username,)
            ).fetchone()
            if existing and existing['role'] != 'staff':
                conn.close()
                flash('That username is already used by another account.', 'error')
                return redirect(url_for('manage_accounts'))
            if existing:
                conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(password), existing['id'])
                )
                action = 'updated'
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'staff')",
                    (username, generate_password_hash(password))
                )
                action = 'created'
        else:
            try:
                student_id = int(request.form.get('student_id', ''))
            except ValueError:
                conn.close()
                flash('Choose a valid student.', 'error')
                return redirect(url_for('manage_accounts'))
            student = conn.execute(
                "SELECT id, usn FROM students WHERE id = ?",
                (student_id,)
            ).fetchone()
            if not student:
                conn.close()
                flash('Student not found.', 'error')
                return redirect(url_for('manage_accounts'))
            username = student['usn'].strip()
            existing_student_account = conn.execute(
                "SELECT id FROM users WHERE student_id = ?",
                (student_id,)
            ).fetchone()
            username_owner = conn.execute(
                "SELECT id, student_id FROM users WHERE username = ?",
                (username,)
            ).fetchone()
            if username_owner and username_owner['student_id'] != student_id:
                conn.close()
                flash('This USN is already used by another account.', 'error')
                return redirect(url_for('manage_accounts'))
            if existing_student_account:
                conn.execute(
                    "UPDATE users SET username = ?, password_hash = ? WHERE id = ?",
                    (username, generate_password_hash(password), existing_student_account['id'])
                )
                action = 'updated'
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, student_id) "
                    "VALUES (?, ?, 'student', ?)",
                    (username, generate_password_hash(password), student_id)
                )
                action = 'created'

        conn.commit()
        conn.close()
        flash(f'{account_type.title()} account {action}.', 'success')
        return redirect(url_for('manage_accounts'))

    accounts = conn.execute(
        "SELECT id, username, role, student_id, created_at FROM users ORDER BY role, username"
    ).fetchall()
    students_for_account = conn.execute(
        "SELECT s.id, s.usn, s.name, u.id AS account_id FROM students s "
        "LEFT JOIN users u ON u.student_id = s.id "
        "ORDER BY s.name COLLATE NOCASE"
    ).fetchall()
    conn.close()
    return render_template(
        'admin_accounts.html',
        accounts=accounts,
        students_for_account=students_for_account
    )


@app.route('/my-record')
@student_required
def student_portal():
    conn = get_db_connection()
    student = conn.execute(
        "SELECT id, usn, name, attendance, marks, status FROM students WHERE id = "
        "(SELECT student_id FROM users WHERE id = ? AND role = 'student')",
        (session['user_id'],)
    ).fetchone()
    if not student:
        conn.close()
        session.clear()
        flash('This student account is no longer linked to a student record.', 'error')
        return redirect(url_for('login'))
    attendance_records = conn.execute(
        "SELECT attendance_date, subject, session_name, attended FROM subject_attendance_records "
        "WHERE student_id = ? ORDER BY attendance_date DESC LIMIT 100",
        (student['id'],)
    ).fetchall()
    subject_marks = conn.execute(
        "SELECT subject, exam_type, marks FROM subject_marks_records "
        "WHERE student_id = ? AND exam_type IN ('Semester Exam', 'Internal Exam') "
        "ORDER BY exam_type COLLATE NOCASE, subject COLLATE NOCASE",
        (student['id'],)
    ).fetchall()
    conn.close()
    return render_template(
        'student_portal.html',
        student=student,
        attendance_records=attendance_records,
        subject_marks=subject_marks
    )


@app.route('/')
@staff_required
def home():
    conn = get_db_connection()
    try:
        total_students = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    finally:
        conn.close()
    return render_template('index.html', total_students=total_students)


@app.route('/attendance', methods=['GET', 'POST'])
@staff_required
def daily_attendance():
    today = date.today().isoformat()
    selected_date = request.values.get('date', today)
    selected_subject = ' '.join(request.values.get('subject', '').split())
    selected_session = ' '.join(request.values.get('session_name', '').split()) or 'Class 1'
    try:
        selected_date = date.fromisoformat(selected_date).isoformat()
    except ValueError:
        flash('Please choose a valid attendance date.', 'error')
        return redirect(url_for('daily_attendance', date=today))

    conn = get_db_connection()
    if request.method == 'POST':
        if not selected_subject or len(selected_session) > 80:
            conn.close()
            flash('Enter a subject and a class/session name (up to 80 characters).', 'error')
            return redirect(url_for(
                'daily_attendance',
                date=selected_date,
                subject=selected_subject,
                session_name=selected_session
            ))

        students = conn.execute(
            "SELECT id, usn, name, attendance, marks, marks_assessed, status, parent_phone FROM students"
        ).fetchall()
        parent_alerts = []

        for student in students:
            mark = request.form.get(f"attendance_{student['id']}")
            if mark not in ('present', 'absent'):
                continue

            attended = int(mark == 'present')
            previous = conn.execute(
                "SELECT attended FROM subject_attendance_records "
                "WHERE student_id = ? AND attendance_date = ? AND subject = ? AND session_name = ?",
                (student['id'], selected_date, selected_subject, selected_session)
            ).fetchone()
            conn.execute(
                "INSERT INTO subject_attendance_records "
                "(student_id, attendance_date, subject, session_name, attended) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(student_id, attendance_date, subject, session_name) "
                "DO UPDATE SET attended = excluded.attended",
                (student['id'], selected_date, selected_subject, selected_session, attended)
            )

            totals = conn.execute(
                "SELECT COUNT(*) AS marked_classes, COALESCE(SUM(attended), 0) AS present_classes "
                "FROM subject_attendance_records WHERE student_id = ?",
                (student['id'],)
            ).fetchone()
            overall_attendance = round(
                totals['present_classes'] * 100 / totals['marked_classes'],
                2
            )
            status = (
                'PENDING'
                if not student['marks_assessed']
                else calculate_status(overall_attendance, student['marks'])
            )
            conn.execute(
                "UPDATE students SET attendance = ?, status = ? WHERE id = ?",
                (overall_attendance, status, student['id'])
            )

            if (
                selected_date == today
                and attended == 0
                and (previous is None or previous['attended'] != 0)
            ):
                parent_alerts.append({
                    **dict(student),
                    'attendance': overall_attendance,
                    'status': status,
                    'attended_today': False,
                    'attendance_date': selected_date,
                    'subject': selected_subject,
                    'session_name': selected_session,
                })

        conn.commit()
        conn.close()

        for student in parent_alerts:
            send_parent_message(student)

        flash(f'{selected_subject} attendance saved for {selected_date}.', 'success')
        return redirect(url_for(
            'daily_attendance',
            date=selected_date,
            subject=selected_subject,
            session_name=selected_session
        ))

    students = conn.execute(
        "SELECT s.*, ar.attended AS daily_attended FROM students s "
        "LEFT JOIN subject_attendance_records ar ON ar.student_id = s.id "
        "AND ar.attendance_date = ? AND ar.subject = ? AND ar.session_name = ? "
        "ORDER BY s.name COLLATE NOCASE",
        (selected_date, selected_subject, selected_session)
    ).fetchall()
    subjects = conn.execute(
        "SELECT DISTINCT subject FROM subject_attendance_records ORDER BY subject COLLATE NOCASE"
    ).fetchall()
    sessions = conn.execute(
        "SELECT DISTINCT session_name FROM subject_attendance_records "
        "WHERE attendance_date = ? AND subject = ? ORDER BY session_name COLLATE NOCASE",
        (selected_date, selected_subject)
    ).fetchall()
    conn.close()
    return render_template(
        'attendance.html',
        students=students,
        selected_date=selected_date,
        today=today,
        selected_subject=selected_subject,
        selected_session=selected_session,
        subjects=subjects,
        sessions=sessions
    )


@app.route('/add', methods=['POST'])
@staff_required
def add_student():
    usn = request.form.get('usn', '').strip()
    name = request.form.get('name', '').strip()
    attendance = request.form.get('attendance', '').strip()
    marks = request.form.get('marks', '').strip()
    parent_phone = request.form.get('parent_phone', '').strip()
    father_name = request.form.get('father_name', '').strip()
    mother_name = request.form.get('mother_name', '').strip()
    address = request.form.get('address', '').strip()

    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'

    if not usn:
        message = 'USN is required.'
        if is_ajax:
            return jsonify({'success': False, 'message': message})
        flash(message, 'error')
        return redirect(url_for('home'))

    if not name:
        message = 'Student name is required.'
        if is_ajax:
            return jsonify({'success': False, 'message': message})
        flash(message, 'error')
        return redirect(url_for('home'))

    if not parent_phone:
        message = 'Parent phone number is required to send attendance alerts.'
        if is_ajax:
            return jsonify({'success': False, 'message': message})
        flash(message, 'error')
        return redirect(url_for('home'))

    if not father_name or not mother_name or not address:
        message = "Father's name, mother's name, and address are required."
        if is_ajax:
            return jsonify({'success': False, 'message': message})
        flash(message, 'error')
        return redirect(url_for('home'))

    assessment_provided = bool(attendance or marks)
    if assessment_provided and (not attendance or not marks):
        message = 'Enter both attendance and marks, or leave both for later assessment.'
        if is_ajax:
            return jsonify({'success': False, 'message': message})
        flash(message, 'error')
        return redirect(url_for('home'))

    if assessment_provided:
        try:
            attendance_value = float(attendance)
            marks_value = float(marks)
        except ValueError:
            message = 'Attendance and marks must be valid numbers.'
            if is_ajax:
                return jsonify({'success': False, 'message': message})
            flash(message, 'error')
            return redirect(url_for('home'))

        if attendance_value < 0 or attendance_value > 100 or marks_value < 0 or marks_value > 100:
            message = 'Attendance and marks must be between 0 and 100.'
            if is_ajax:
                return jsonify({'success': False, 'message': message})
            flash(message, 'error')
            return redirect(url_for('home'))
        marks_assessed = 1
        status = calculate_status(attendance_value, marks_value)
    else:
        attendance_value = None
        marks_value = None
        marks_assessed = 0
        status = 'PENDING'

    conn = get_db_connection()
    c = conn.cursor()

    existing = c.execute("SELECT id FROM students WHERE usn = ?", (usn,)).fetchone()
    if existing:
        conn.close()
        message = 'This USN already exists.'
        if is_ajax:
            return jsonify({'success': False, 'message': message})
        flash(message, 'error')
        return redirect(url_for('home'))

    c.execute(
        "INSERT INTO students (usn, name, attendance, marks, marks_assessed, status, parent_phone, father_name, mother_name, address) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (usn, name, attendance_value, marks_value, marks_assessed, status, parent_phone, father_name, mother_name, address)
    )

    student_id = c.lastrowid
    conn.commit()
    total_students = c.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    conn.close()

    if should_send_parent_alert({
        'status': status,
        'attendance': attendance_value,
        'parent_phone': parent_phone,
        'attended_today': True,
    }):
        student = {
            'id': student_id,
            'usn': usn,
            'name': name,
            'attendance': attendance_value,
            'marks': marks_value,
            'status': status,
            'parent_phone': parent_phone,
            'attended_today': True,
        }
        send_parent_message(student)

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({
            'success': True,
            'message': 'Student added successfully.',
            'total_students': total_students,
        })

    flash('Student added successfully.', 'success')
    return redirect(url_for('home'))


@app.route('/marks', methods=['GET', 'POST'])
@staff_required
def subject_marks():
    selected_subject = ' '.join(request.values.get('subject', '').split())
    selected_exam_type = request.values.get('exam_type', '').strip()
    exam_types = ('Semester Exam', 'Internal Exam')
    conn = get_db_connection()

    if request.method == 'POST':
        if not selected_subject or selected_exam_type not in exam_types:
            conn.close()
            flash('Choose a subject and exam type before saving marks.', 'error')
            return redirect(url_for('subject_marks'))

        students = conn.execute(
            "SELECT id, attendance, marks, marks_assessed, status, parent_phone "
            "FROM students"
        ).fetchall()
        submitted_marks = []
        for student in students:
            raw_marks = request.form.get(f"marks_{student['id']}", '').strip()
            if not raw_marks:
                continue
            try:
                marks_value = float(raw_marks)
            except ValueError:
                conn.close()
                flash('Marks must be valid numbers between 0 and 100.', 'error')
                return redirect(url_for(
                    'subject_marks',
                    subject=selected_subject,
                    exam_type=selected_exam_type
                ))
            if not 0 <= marks_value <= 100:
                conn.close()
                flash('Marks must be between 0 and 100.', 'error')
                return redirect(url_for(
                    'subject_marks',
                    subject=selected_subject,
                    exam_type=selected_exam_type
                ))
            submitted_marks.append((
                student['id'],
                selected_subject,
                selected_exam_type,
                marks_value
            ))

        if not submitted_marks:
            conn.close()
            flash('Enter at least one mark before saving.', 'error')
            return redirect(url_for(
                'subject_marks',
                subject=selected_subject,
                exam_type=selected_exam_type
            ))

        conn.executemany(
            "INSERT INTO subject_marks_records (student_id, subject, exam_type, marks) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(student_id, subject, exam_type) "
            "DO UPDATE SET marks = excluded.marks, updated_at = CURRENT_TIMESTAMP",
            submitted_marks
        )
        updated_students = refresh_student_assessments(
            conn,
            {student_id for student_id, _, _, _ in submitted_marks}
        )
        parent_alerts = [
            {**student, 'attended_today': True}
            for student in updated_students
            if student['status'] != student['previous_status']
            and should_send_parent_alert({**student, 'attended_today': True})
        ]
        conn.commit()
        conn.close()
        for student in parent_alerts:
            send_parent_message(student)

        flash(
            f'{selected_exam_type} marks for {selected_subject} saved for '
            f'{len(submitted_marks)} students.',
            'success'
        )
        return redirect(url_for(
            'subject_marks',
            subject=selected_subject,
            exam_type=selected_exam_type
        ))

    subjects = conn.execute(
        "SELECT subject FROM subject_marks_records "
        "UNION SELECT subject FROM subject_attendance_records "
        "ORDER BY subject COLLATE NOCASE"
    ).fetchall()
    students = []
    if selected_subject and selected_exam_type in exam_types:
        students = conn.execute(
            "SELECT s.id, s.usn, s.name, sm.marks AS subject_marks "
            "FROM students s LEFT JOIN subject_marks_records sm "
            "ON sm.student_id = s.id AND sm.subject = ? AND sm.exam_type = ? "
            "ORDER BY s.name COLLATE NOCASE",
            (selected_subject, selected_exam_type)
        ).fetchall()
    conn.close()
    return render_template(
        'marks.html',
        students=students,
        subjects=subjects,
        exam_types=exam_types,
        selected_subject=selected_subject,
        selected_exam_type=selected_exam_type
    )


@app.route('/report')
@staff_required
def report():
    search = request.args.get('q', '').strip()
    status_filter = request.args.get('status', '').strip()
    attendance_filter = request.args.get('attendance', '').strip()
    exam_type_filter = request.args.get('exam_type', '').strip()
    exam_types = ('Semester Exam', 'Internal Exam')
    if exam_type_filter not in exam_types:
        exam_type_filter = ''
    today = date.today().isoformat()

    conn = get_db_connection()
    query = "SELECT * FROM students WHERE 1=1"
    params = []

    if search:
        query += " AND (name LIKE ? OR usn LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])

    if status_filter:
        query += " AND status = ?"
        params.append(status_filter)

    if attendance_filter in ('present', 'absent'):
        query += (
            " AND EXISTS (SELECT 1 FROM subject_attendance_records ar WHERE ar.student_id = students.id "
            "AND ar.attendance_date = ? AND ar.attended = ?)"
        )
        params.extend([today, 1 if attendance_filter == 'present' else 0])

    students = conn.execute(query + " ORDER BY id DESC", params).fetchall()

    summary = {
        'total': conn.execute("SELECT COUNT(*) FROM students").fetchone()[0],
        'safe': conn.execute("SELECT COUNT(*) FROM students WHERE status = 'SAFE'").fetchone()[0],
        'medium': conn.execute("SELECT COUNT(*) FROM students WHERE status = 'MEDIUM RISK'").fetchone()[0],
        'high': conn.execute("SELECT COUNT(*) FROM students WHERE status = 'HIGH RISK'").fetchone()[0],
        'pending': conn.execute("SELECT COUNT(*) FROM students WHERE status = 'PENDING'").fetchone()[0],
    }

    notifications = {
        row['student_id']: {
            'message': row['message'],
            'delivery_status': row['delivery_status'],
        }
        for row in conn.execute(
            "SELECT student_id, message, delivery_status FROM notifications ORDER BY id ASC"
        ).fetchall()
    }

    today_attendance = {
        row['student_id']: f"{row['present_classes']}/{row['total_classes']} classes"
        for row in conn.execute(
            "SELECT student_id, SUM(attended) AS present_classes, COUNT(*) AS total_classes "
            "FROM subject_attendance_records WHERE attendance_date = ? GROUP BY student_id",
            (today,)
        ).fetchall()
    }
    class_totals = {
        row['student_id']: f"{row['present_classes']}/{row['total_classes']}"
        for row in conn.execute(
            "SELECT student_id, SUM(attended) AS present_classes, COUNT(*) AS total_classes "
            "FROM subject_attendance_records GROUP BY student_id"
        ).fetchall()
    }
    subject_attendance = {}
    for row in conn.execute(
        "SELECT student_id, subject, SUM(attended) AS attended_classes, COUNT(*) AS total_classes, "
        "ROUND(SUM(attended) * 100.0 / COUNT(*), 2) AS attendance_percent "
        "FROM subject_attendance_records GROUP BY student_id, subject "
        "ORDER BY subject COLLATE NOCASE"
    ).fetchall():
        subject_attendance.setdefault(row['student_id'], []).append(row)

    subject_marks = {}
    subject_marks_query = (
        "SELECT student_id, subject, exam_type, marks FROM subject_marks_records "
        "WHERE exam_type IN ('Semester Exam', 'Internal Exam')"
    )
    subject_marks_params = []
    if exam_type_filter:
        subject_marks_query += " AND exam_type = ?"
        subject_marks_params.append(exam_type_filter)
    subject_marks_query += " ORDER BY exam_type COLLATE NOCASE, subject COLLATE NOCASE"
    for row in conn.execute(subject_marks_query, subject_marks_params).fetchall():
        subject_marks.setdefault(row['student_id'], []).append(row)

    conn.close()

    return render_template(
        'report.html',
        students=students,
        search=search,
        status_filter=status_filter,
        attendance_filter=attendance_filter,
        exam_type_filter=exam_type_filter,
        exam_types=exam_types,
        today_attendance=today_attendance,
        class_totals=class_totals,
        subject_attendance=subject_attendance,
        subject_marks=subject_marks,
        summary=summary,
        notifications=notifications
    )


@app.route('/student/<int:student_id>')
@staff_required
def student_profile(student_id):
    conn = get_db_connection()
    student = conn.execute(
        "SELECT * FROM students WHERE id = ?",
        (student_id,)
    ).fetchone()

    if student is None:
        conn.close()
        flash('Student not found.', 'error')
        return redirect(url_for('report'))

    notification = conn.execute(
        "SELECT message, delivery_status FROM notifications "
        "WHERE student_id = ? ORDER BY id DESC LIMIT 1",
        (student_id,)
    ).fetchone()
    subject_marks = conn.execute(
        "SELECT subject, exam_type, marks FROM subject_marks_records "
        "WHERE student_id = ? AND exam_type IN ('Semester Exam', 'Internal Exam') "
        "ORDER BY exam_type COLLATE NOCASE, subject COLLATE NOCASE",
        (student_id,)
    ).fetchall()
    today_record = conn.execute(
        "SELECT SUM(attended) AS present_classes, COUNT(*) AS total_classes "
        "FROM subject_attendance_records WHERE student_id = ? AND attendance_date = ?",
        (student_id, date.today().isoformat())
    ).fetchone()
    attendance_history = conn.execute(
        "SELECT attendance_date, subject, session_name, attended FROM subject_attendance_records "
        "WHERE student_id = ? ORDER BY attendance_date DESC LIMIT 30",
        (student_id,)
    ).fetchall()
    subject_summary = conn.execute(
        "SELECT subject, SUM(attended) AS attended_classes, COUNT(*) AS total_classes, "
        "ROUND(SUM(attended) * 100.0 / COUNT(*), 2) AS attendance_percent "
        "FROM subject_attendance_records WHERE student_id = ? GROUP BY subject "
        "ORDER BY subject COLLATE NOCASE",
        (student_id,)
    ).fetchall()
    conn.close()

    return render_template(
        'student_profile.html',
        student=student,
        notification=notification,
        today_attendance=(
            f"{today_record['present_classes']}/{today_record['total_classes']} classes"
            if today_record['total_classes'] else 'Not marked'
        ),
        attendance_history=attendance_history,
        subject_summary=subject_summary,
        subject_marks=subject_marks
    )


@app.route('/export')
@staff_required
def export_students():
    search = request.args.get('q', '').strip()
    status_filter = request.args.get('status', '').strip()
    attendance_filter = request.args.get('attendance', '').strip()

    today = date.today().isoformat()
    query = (
        "SELECT usn, name, father_name, mother_name, address, attendance, "
        "(SELECT SUM(ar.attended) FROM subject_attendance_records ar WHERE ar.student_id = students.id "
        "AND ar.attendance_date = ?) AS today_present_classes, "
        "(SELECT COUNT(*) FROM subject_attendance_records ar WHERE ar.student_id = students.id "
        "AND ar.attendance_date = ?) AS today_total_classes, "
        "(SELECT SUM(ar.attended) FROM subject_attendance_records ar WHERE ar.student_id = students.id) AS classes_present, "
        "(SELECT COUNT(*) FROM subject_attendance_records ar WHERE ar.student_id = students.id) AS classes_marked, "
        "marks, status, parent_phone FROM students WHERE 1=1"
    )
    params = [today, today]

    if search:
        query += " AND (name LIKE ? OR usn LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])

    if status_filter in ('SAFE', 'MEDIUM RISK', 'HIGH RISK', 'PENDING'):
        query += " AND status = ?"
        params.append(status_filter)

    if attendance_filter in ('present', 'absent'):
        query += (
            " AND EXISTS (SELECT 1 FROM subject_attendance_records ar WHERE ar.student_id = students.id "
            "AND ar.attendance_date = ? AND ar.attended = ?)"
        )
        params.extend([today, 1 if attendance_filter == 'present' else 0])

    conn = get_db_connection()
    students = conn.execute(query + " ORDER BY id DESC", params).fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['USN', 'Name', "Father's Name", "Mother's Name", 'Address', 'Attendance %', 'Classes Present', 'Classes Marked', "Today's Classes Present", "Today's Classes Marked", 'Marks', 'Status', 'Parent Phone'])
    for student in students:
        writer.writerow([
            student['usn'],
            student['name'],
            student['father_name'],
            student['mother_name'],
            student['address'],
            student['attendance'],
            student['classes_present'] or 0,
            student['classes_marked'] or 0,
            student['today_present_classes'] or 0,
            student['today_total_classes'] or 0,
            student['marks'],
            student['status'],
            student['parent_phone'],
        ])

    return Response(
        '\ufeff' + output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=student-report.csv'}
    )


@app.route('/delete/<int:student_id>', methods=['POST'])
@admin_required
def delete_student(student_id):
    conn = get_db_connection()
    conn.execute("DELETE FROM users WHERE student_id = ?", (student_id,))
    conn.execute("DELETE FROM subject_marks_records WHERE student_id = ?", (student_id,))
    conn.execute("DELETE FROM subject_attendance_records WHERE student_id = ?", (student_id,))
    conn.execute("DELETE FROM attendance_records WHERE student_id = ?", (student_id,))
    conn.execute("DELETE FROM notifications WHERE student_id = ?", (student_id,))
    conn.execute("DELETE FROM students WHERE id = ?", (student_id,))
    conn.commit()
    conn.close()

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': True, 'message': 'Student deleted successfully.'})

    flash('Student deleted successfully.', 'success')
    return redirect(url_for('report'))


@app.route('/edit/<int:student_id>', methods=['GET', 'POST'])
@staff_required
def edit_student(student_id):
    conn = get_db_connection()
    student = conn.execute("SELECT * FROM students WHERE id = ?", (student_id,)).fetchone()

    if student is None:
        conn.close()
        flash('Student not found.', 'error')
        return redirect(url_for('report'))

    if request.method == 'POST':
        usn = request.form.get('usn', '').strip()
        name = request.form.get('name', '').strip()
        attendance = request.form.get('attendance', '')
        marks = request.form.get('marks', '')
        parent_phone = request.form.get('parent_phone', '').strip()
        father_name = request.form.get('father_name', '').strip()
        mother_name = request.form.get('mother_name', '').strip()
        address = request.form.get('address', '').strip()

        if not usn:
            flash('USN is required.', 'error')
            return redirect(url_for('edit_student', student_id=student_id))

        if not name:
            flash('Student name is required.', 'error')
            return redirect(url_for('edit_student', student_id=student_id))

        if not parent_phone:
            conn.close()
            flash('Parent phone number is required to send attendance alerts.', 'error')
            return redirect(url_for('edit_student', student_id=student_id))

        if not father_name or not mother_name or not address:
            conn.close()
            flash("Father's name, mother's name, and address are required.", 'error')
            return redirect(url_for('edit_student', student_id=student_id))

        if bool(attendance) != bool(marks):
            conn.close()
            flash('Enter both attendance and marks, or leave both blank for later assessment.', 'error')
            return redirect(url_for('edit_student', student_id=student_id))

        if attendance and marks:
            try:
                attendance_value = float(attendance)
                marks_value = float(marks)
            except ValueError:
                conn.close()
                flash('Attendance and marks must be valid numbers.', 'error')
                return redirect(url_for('edit_student', student_id=student_id))

            if attendance_value < 0 or attendance_value > 100 or marks_value < 0 or marks_value > 100:
                conn.close()
                flash('Attendance and marks must be between 0 and 100.', 'error')
                return redirect(url_for('edit_student', student_id=student_id))
            marks_assessed = 1
            status = calculate_status(attendance_value, marks_value)
        else:
            attendance_value = student['attendance']
            marks_value = student['marks']
            marks_assessed = student['marks_assessed']
            status = (
                calculate_status(attendance_value, marks_value)
                if marks_assessed
                else 'PENDING'
            )

        duplicate = conn.execute(
            "SELECT id FROM students WHERE usn = ? AND id != ?",
            (usn, student_id)
        ).fetchone()

        conflicting_login = conn.execute(
            "SELECT id FROM users WHERE username = ? AND (student_id IS NULL OR student_id != ?)",
            (usn, student_id)
        ).fetchone()

        if duplicate or conflicting_login:
            conn.close()
            flash('This USN is already used by another student or account.', 'error')
            return redirect(url_for('edit_student', student_id=student_id))

        conn.execute(
            "UPDATE users SET username = ? WHERE student_id = ?",
            (usn, student_id)
        )
        conn.execute(
            "UPDATE students SET usn = ?, name = ?, attendance = ?, marks = ?, marks_assessed = ?, "
            "status = ?, parent_phone = ?, father_name = ?, mother_name = ?, address = ? WHERE id = ?",
            (usn, name, attendance_value, marks_value, marks_assessed, status, parent_phone, father_name, mother_name, address, student_id)
        )
        conn.commit()
        conn.close()

        if marks_assessed and should_send_parent_alert({
            'status': status,
            'attendance': attendance_value,
            'parent_phone': parent_phone,
            'attended_today': True,
        }):
            student = {
                'id': student_id,
                'usn': usn,
                'name': name,
                'attendance': attendance_value,
                'marks': marks_value,
                'status': status,
                'parent_phone': parent_phone,
                'attended_today': True,
            }
            send_parent_message(student)

        flash('Student updated successfully.', 'success')
        return redirect(url_for('report'))

    conn.close()
    return render_template('edit_student.html', student=student)


if __name__ == '__main__':
    app.run()