from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file
from flask_mail import Mail, Message
import imaplib
import email
from email.header import decode_header
import sqlite3
import pickle
import pandas as pd
import numpy as np
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
from datetime import datetime, timedelta
import re
import ipaddress
from urllib.parse import urlparse
import csv
import io
import json
import uuid
import secrets
import functools
from collections import Counter, defaultdict
from crypto_utils import encrypt, decrypt
import s3_backup
import report_generator
import atexit


def _decrypt_file_row(row):
    """Return a new tuple with encrypted `files` columns decrypted.
    Column order: (id, filename, file_content, file_link, prediction,
                   confidence, uploaded_by, uploaded_at, is_anomaly,
                   result_id, storage_path, details)
    """
    if row is None:
        return None
    row = list(row)
    # filename
    if len(row) > 1:
        row[1] = decrypt(row[1])
    # file_content
    if len(row) > 2:
        row[2] = decrypt(row[2])
    # file_link
    if len(row) > 3:
        row[3] = decrypt(row[3])
    # details
    if len(row) > 11:
        row[11] = decrypt(row[11])
    return tuple(row)

app = Flask(__name__)
app.secret_key = 'your_secret_key_here'
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5 MB upload limit
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)

UPLOAD_EXTENSIONS = {'.csv', '.log', '.txt'}
UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
if not os.path.exists(UPLOAD_DIR):
    os.makedirs(UPLOAD_DIR)

# ===== EMAIL CONFIGURATION =====
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'monicamurugan174@gmail.com'
app.config['MAIL_PASSWORD'] = 'vstzmhmlxsyjijsd'
app.config['MAIL_DEFAULT_SENDER'] = 'monicamurugan174@gmail.com'
app.config['MAIL_DEBUG'] = True

mail = Mail(app)

# ===== EMAIL ALERT FUNCTION =====
def _get_receiver_emails():
    """Return a list of decrypted email addresses for all users with role='receiver'."""
    emails = []
    try:
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT email FROM users WHERE role = 'user' AND email IS NOT NULL AND email != ''")
        for (enc_email,) in c.fetchall():
            plain = decrypt(enc_email)
            if plain and '@' in plain:
                emails.append(plain)
        conn.close()
    except Exception as e:
        print(f"[EMAIL] Failed to load receiver emails: {e}")
    return emails


def send_attack_alert_email(alerts_list):
    """Send alert email when attacks are detected to ALL receiver-role users."""
    try:
        if not alerts_list:
            return True
            
        print("\n" + "="*60)
        print("📧 ATTEMPTING TO SEND EMAIL BATCH ALERT")
        print("="*60)

        # Recipients = all users with role='receiver' (decrypted from DB)
        alert_emails = _get_receiver_emails()
        # Always CC the admin/dev inbox so alerts are never silently lost
        fallback = 'developerharry18@gmail.com'
        if fallback not in alert_emails:
            alert_emails.append(fallback)

        if not alert_emails:
            print("❌ No recipients — no receiver users have emails set")
            return False
        
        print(f"📧 Sending to: {alert_emails}")
        print(f"📧 Number of Threats: {len(alerts_list)}")
        
        # Create the email message
        msg = Message(
            subject=f'🚨 SECURITY ALERT: {len(alerts_list)} Threats Detected in Latest Scan',
            sender=app.config['MAIL_DEFAULT_SENDER'],
            recipients=alert_emails
        )
        
        body_text = f"🚨 SECURITY ALERT - BATCH ANALYSIS DETECTED {len(alerts_list)} ANOMALIES\n\n"
        
        for idx, alert in enumerate(alerts_list):
            body_text += f"Threat #{idx+1}:\n"
            body_text += f"• Type: {alert.get('type')}\n"
            body_text += f"• Confidence: {(alert.get('confidence', 0) * 100):.1f}%\n"
            body_text += f"• Detected by: {alert.get('uploaded_by')}\n"
            body_text += f"• Time: {alert.get('timestamp')}\n"
            body_text += f"• File: {alert.get('filename')}\n\n"
            body_text += f"Log Content: {alert.get('content')[:150]}...\n"
            body_text += "-" * 40 + "\n\n"
            
        body_text += """⚠️ ACTION REQUIRED:
1. Review these detections in the receiver dashboard
2. Check the full log content
3. Take appropriate security measures

This is an automated alert from your Security Analysis System.
"""
        msg.body = body_text
        
        # Send the email
        mail.send(msg)
        print("✅ EMAIL BATCH SENT SUCCESSFULLY!")
        return True
        
    except Exception as e:
        print(f"❌ EMAIL BATCH SEND FAILED: {e}")
        return False

# ===== PREDICTION STORAGE DIRECTORY =====
PREDICTION_STORAGE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'prediction_results')
if not os.path.exists(PREDICTION_STORAGE_DIR):
    os.makedirs(PREDICTION_STORAGE_DIR)

# ===== DATABASE INITIALIZATION =====
def init_db():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    # Audit History Table
    c.execute('''CREATE TABLE IF NOT EXISTS audit_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        subject TEXT,
        from_name TEXT,
        from_email TEXT,
        is_suspicious BOOLEAN,
        threat_type TEXT,
        audit_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')
    
    # Users table
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  password TEXT NOT NULL,
                  role TEXT NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Files table
    c.execute('''CREATE TABLE IF NOT EXISTS files
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  filename TEXT NOT NULL,
                  file_content TEXT NOT NULL,
                  file_link TEXT,
                  prediction TEXT NOT NULL,
                  confidence REAL NOT NULL,
                  uploaded_by TEXT NOT NULL,
                  uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  is_anomaly BOOLEAN NOT NULL,
                  result_id TEXT,
                  storage_path TEXT,
                  details TEXT)''')
    
    # Seed default user account
    try:
        c.execute("INSERT INTO users (username, password, role, email) VALUES (?, ?, ?, ?)",
                 ('user', generate_password_hash('user123'), 'user', encrypt('user@localhost')))
    except:
        pass

    # Seed default admin account
    try:
        c.execute("INSERT INTO users (username, password, role, email) VALUES (?, ?, ?, ?)",
                 ('admin', generate_password_hash('admin123'), 'admin',
                  encrypt('admin@localhost')))
    except:
        pass

    # Audit log table (Feature 4)
    c.execute('''CREATE TABLE IF NOT EXISTS audit_log
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER,
                  username TEXT,
                  action TEXT NOT NULL,
                  details TEXT,
                  ip_address TEXT,
                  timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

    # Password reset tokens table (Feature 7)
    c.execute('''CREATE TABLE IF NOT EXISTS password_reset_tokens
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER NOT NULL,
                  token TEXT UNIQUE NOT NULL,
                  expires_at TIMESTAMP NOT NULL,
                  used BOOLEAN DEFAULT 0)''')

    # Ensure email column exists on legacy databases
    c.execute("PRAGMA table_info(users)")
    cols = [r[1] for r in c.fetchall()]
    if 'email' not in cols:
        c.execute("ALTER TABLE users ADD COLUMN email TEXT")

    conn.commit()
    conn.close()
    print("✅ Database initialized successfully")


# ===== AUDIT LOGGING (Feature 4) =====
def log_activity(action, details=None):
    """Record an entry in the audit_log table for the current user."""
    try:
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute(
            "INSERT INTO audit_log (user_id, username, action, details, ip_address) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                session.get('user_id'),
                session.get('username', 'anonymous'),
                action,
                details,
                request.remote_addr if request else None,
            ),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[AUDIT] Error: {e}")


# ===== SESSION TIMEOUT (Feature 7) =====
@app.before_request
def enforce_session_timeout():
    session.permanent = True
    now = datetime.now().timestamp()
    last = session.get('_last_active')
    if last and (now - last) > 1800:  # 30 minutes
        session.clear()
        flash('Session expired – please log in again.', 'error')
        return redirect(url_for('main_login'))
    session['_last_active'] = now

@app.after_request
def add_security_headers(response):
    """Ensure pages are not cached by the browser to prevent Back-button security leaks."""
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '-1'
    return response


# ===== ATTACK PATTERNS =====
def load_attack_patterns():
    """Load and parse attack patterns from the provided dataset"""
    attack_patterns = {
        'csrf': [
            r'CSRF.*attack.*detected',
            r'Request.*token.*mismatch',
            r'CSRF.*protection.*activated',
            r'HTTP POST.*blocked.*missing.*token',
            r'Possible CSRF.*attack',
            r'Cross-Site Request Forgery'
        ],
        'ddos': [
            r'DDoS.*potential',
            r'Multiple connection.*attempts',
            r'High traffic.*detected',
            r'Load spikes',
            r'Firewall.*engaged',
            r'excessive.*requests',
            r'Distributed Denial of Service'
        ],
        'brute_force': [
            r'failed.*login.*attempts',
            r'Account.*locked',
            r'Brute.*Force.*Attack',
            r'Repeated.*password.*guesses',
            r'Multiple failed.*login'
        ],
        'sql_injection': [
            r'SQL.*injection',
            r'SQL.*query.*rejected',
            r'Suspicious.*SQL.*query',
            r'SELECT.*FROM.*users',
            r'SQL.*syntax.*error'
        ],
        'xss': [
            r'XSS.*attack',
            r'Cross-Site.*Scripting',
            r'malicious.*script',
            r'<script>',
            r'javascript:',
            r'alert\('
        ],
        'malware_ransomware': [
            r'Ransomware.*detected',
            r'Malware.*signature',
            r'File.*encryption.*detected',
            r'Antivirus.*quarantined',
            r'malware.*infection',
            r'Malware and Ransomware'
        ],
        'data_exfiltration': [
            r'Data.*exfiltration',
            r'Large.*data.*transfer',
            r'Data.*leakage',
            r'Suspicious.*outbound.*connection',
            r'Unauthorized.*download',
            r'Data Exfiltration'
        ],
        'phishing': [
            r'Phishing.*attempt',
            r'Credential.*Harvesting',
            r'malicious.*URL',
            r'untrusted.*domain',
            r'phishing.*domain',
            r'Phishing and Credential Harvesting',
            r'Phishing via Malicious Links'
        ],
        'privilege_escalation': [
            r'Privilege.*escalation',
            r'Unauthorized.*command',
            r'Sudo.*access.*denied',
            r'admin.*group',
            r'rm -rf',
            r'Privilege Escalation'
        ],
        'mitm': [
            r'Man-in-the-Middle',
            r'MITM.*attack',
            r'Session.*token.*replay',
            r'SSL.*certificate.*mismatch',
            r'Connection.*intercepted',
            r'Man-in-the-Middle \(MITM\)'
        ],
        'zero_day': [
            r'Zero-Day.*Exploit',
            r'Unrecognized.*exploit',
            r'Zero-day.*vulnerability',
            r'unpatched.*software',
            r'Zero-Day Exploit'
        ],
        'insider_threats': [
            r'Insider.*Threats',
            r'Unauthorized.*access.*attempt',
            r'restricted.*resource',
            r'confidential.*file.*accessed',
            r'Insider Threats'
        ],
        'directory_traversal': [
            r'Directory.*traversal',
            r'Path.*traversal',
            r'\.\./\.\./',
            r'restricted.*directory',
            r'Directory Traversal'
        ],
        'rce': [
            r'Remote.*Code.*Execution',
            r'RCE.*attack',
            r'Command.*injection',
            r'Shell.*command.*injection',
            r'Remote Code Execution \(RCE\)'
        ]
    }
    return attack_patterns

# ===== BENIGN PATTERNS =====
def load_benign_patterns():
    """Load patterns that indicate normal/benign activities"""
    benign_patterns = {
        'normal_operations': [
            r'successful.*login',
            r'connection.*established',
            r'access.*granted',
            r'operation.*completed',
            r'service.*started',
            r'user.*logged.*out',
            r'backup.*completed',
            r'transfer.*completed.*successfully',
            r'query.*executed',
            r'login.*successful'
        ],
        'routine_system_activities': [
            r'Service.*is.*unreachable.*due.*to.*heavy.*traffic',
            r'Printer.*is.*out.*of.*paper',
            r'Kernel.*panic.*occurred',
            r'Error.*loading.*module',
            r'Failed.*to.*initialize.*database.*connection',
            r'Query.*execution.*failed',
            r'Insufficient.*permissions',
            r'Antivirus.*scan.*failed',
            r'Cron.*job.*started',
            r'Process.*executed.*with.*parameters'
        ],
        'security_protections': [
            r'Access.*attempt.*blocked',
            r'Action.*blocked',
            r'Attempt.*blocked',
            r'Blocked.*due.*to.*suspicious',
            r'Firewall.*engaged',
            r'Mitigated.*traffic.*surge',
            r'Quarantine.*action.*initiated',
            r'Risk.*identified.*and.*blocked',
            r'Suspicious.*request.*blocked'
        ],
        'normal_errors': [
            r'Error.*message.*kernel.*panic',
            r'Authentication.*failed.*Access.*denied',
            r'File.*deletion.*reason.*Access.*denied',
            r'Unauthorized.*access.*attempt.*logged',
            r'Login.*failed',
            r'Permission.*denied'
        ]
    }
    return benign_patterns

# Initialize patterns
attack_patterns = load_attack_patterns()
benign_patterns = load_benign_patterns()

# ===== ROUTES =====
@app.route('/')
def index():
    return redirect(url_for('main_login'))

@app.route('/main_login', methods=['GET', 'POST'])
def main_login():
    if session.get('user_id'):
        role = session.get('role')
        if role == 'admin':
            return redirect(url_for('admin_dashboard'))
        elif role == 'user':
            return redirect(url_for('receiver_dashboard'))
        else:
            session.clear() # Handle legacy session roles

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()
        conn.close()
        
        if user and check_password_hash(user[2], password):
            # Only generate session IDs or handle login here 
            # Note: We must NOT log before session tracking is set!
            session['user_id'] = user[0]
            session['username'] = user[1]
            session['role'] = user[3]
            session['login_time'] = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
            log_activity('login_success')
            if user[3] == 'admin':
                return redirect(url_for('admin_dashboard'))
            elif user[3] == 'user':
                return redirect(url_for('receiver_dashboard'))
            else:
                flash("Unauthorized access role", "error")
                session.clear()
                return redirect(url_for('main_login'))
        else:
            log_activity('login_failed', f'Username: {username}')  # Feature 4
            flash('Invalid username or password', 'error')
    
    return render_template('main_login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = 'user'  # All self-registered accounts are standard users; admins are provisioned separately
        email = request.form.get('email', '').strip()

        if not email:
            flash('Email is required', 'error')
            return render_template('register.html')

        hashed_password = generate_password_hash(password)
        encrypted_email = encrypt(email)

        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        try:
            c.execute("INSERT INTO users (username, password, role, email) VALUES (?, ?, ?, ?)",
                     (username, hashed_password, role, encrypted_email))
            conn.commit()
            log_activity('user_registered', f'Username: {username}')  # Feature 4
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('main_login'))
        except sqlite3.IntegrityError:
            flash('Username already exists', 'error')
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/admin_dashboard')
def admin_dashboard():
    if 'user_id' not in session or session.get('role') != 'admin':
        flash('Admin access required', 'error')
        return redirect(url_for('main_login'))

    conn = sqlite3.connect('users.db')
    c = conn.cursor()

    # All users (decrypt email)
    c.execute("SELECT id, username, role, email, created_at FROM users ORDER BY id")
    users_rows = c.fetchall()
    users_list = [{
        'id': r[0],
        'username': r[1],
        'role': r[2],
        'email': decrypt(r[3]) if r[3] else '',
        'created_at': r[4],
    } for r in users_rows]

    # All files/logs (decrypt sensitive columns)
    c.execute('''SELECT id, filename, file_content, file_link, prediction,
                        confidence, uploaded_by, uploaded_at, is_anomaly,
                        result_id, storage_path, details
                 FROM files ORDER BY uploaded_at DESC''')
    logs = []
    for row in c.fetchall():
        dr = _decrypt_file_row(row)
        details = {}
        if dr[11]:
            try:
                details = json.loads(dr[11])
            except Exception:
                details = {}
        logs.append({
            'id': dr[0],
            'filename': dr[1],
            'content': dr[2],
            'file_link': dr[3],
            'prediction': dr[4],
            'confidence': round((dr[5] or 0) * 100, 2),
            'uploaded_by': dr[6],
            'uploaded_at': dr[7],
            'is_anomaly': bool(dr[8]),
            'result_id': dr[9],
            'details': details,
        })

    # Quick stats
    total_logs = len(logs)
    total_attacks = sum(1 for l in logs if l['is_anomaly'])
    total_normal = total_logs - total_attacks
    conn.close()

    return render_template('admin_dashboard.html',
                           users=users_list,
                           logs=logs,
                           total_users=len(users_list),
                           total_logs=total_logs,
                           total_attacks=total_attacks,
                           total_normal=total_normal,
                           backup_status=s3_backup.get_status(),
                           backup_list=s3_backup.list_backups(limit=10))


@app.route('/admin/create_user', methods=['POST'])
def admin_create_user():
    if 'user_id' not in session or session.get('role') != 'admin':
        flash('Admin access required', 'error')
        return redirect(url_for('main_login'))

    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', '').strip()
    email = request.form.get('email', '').strip()

    if not username or not password or role not in ('user', 'admin'):
        flash('Username, password, and a valid role are required', 'error')
        return redirect(url_for('admin_dashboard'))
    if not email:
        flash('Email is required', 'error')
        return redirect(url_for('admin_dashboard'))

    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    try:
        c.execute("INSERT INTO users (username, password, role, email) VALUES (?, ?, ?, ?)",
                  (username, generate_password_hash(password), role, encrypt(email)))
        conn.commit()
        flash(f"User '{username}' created as {role}", 'success')
    except sqlite3.IntegrityError:
        flash(f"Username '{username}' already exists", 'error')
    finally:
        conn.close()

    return redirect(url_for('admin_dashboard'))


@app.route('/admin/backup_now', methods=['POST'])
def admin_backup_now():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('main_login'))
    ok, msg = s3_backup.upload_db_backup()
    if ok:
        flash(f"Backup uploaded to S3: {msg}", 'success')
    else:
        flash(f"Backup failed: {msg}", 'error')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/download_user_report/<int:user_id>')
def download_user_report(user_id):
    if session.get('role') != 'admin':
        return redirect(url_for('main_login'))
    
    from report_generator import generate_pdf
    
    # Fetch analyst name (current admin)
    analyst = session.get('username', 'Admin')
    
    pdf_bytes = generate_pdf(analyst_name=analyst, user_id=user_id)
    
    if not pdf_bytes:
        flash('Failed to generate report or no data found for this user.', 'error')
        return redirect(url_for('admin_dashboard'))
    
    buf = io.BytesIO(pdf_bytes)
    return send_file(
        buf,
        as_attachment=True,
        download_name=f"USER_REPORT_{user_id}_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )


@app.route('/admin/list_backups')
def admin_list_backups():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify({
        'status': s3_backup.get_status(),
        'backups': s3_backup.list_backups(),
    })


@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
def admin_delete_user(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('main_login'))
    if user_id == session.get('user_id'):
        flash("You can't delete your own account", 'error')
        return redirect(url_for('admin_dashboard'))
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    flash('User deleted', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/sender_dashboard')
def sender_dashboard():
    return redirect(url_for('receiver_dashboard'))
    
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute("SELECT * FROM files WHERE uploaded_by = ? ORDER BY uploaded_at DESC LIMIT 10", (session['username'],))
    uploads = [_decrypt_file_row(r) for r in c.fetchall()]
    conn.close()
    
    return render_template('sender_dashboard.html', uploads=uploads)

@app.route('/receiver_dashboard')
def receiver_dashboard():
    if 'user_id' not in session or session['role'] != 'user':
        return redirect(url_for('main_login'))
    
    try:
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        
        c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='files'")
        if not c.fetchone():
            conn.close()
            return render_template('receiver_dashboard.html', 
                                 predictions=[],
                                 latest_prediction=None,
                                 has_prediction=False,
                                 prediction_count=0)
        
        c.execute('''SELECT id, filename, file_content, file_link,
                            prediction, confidence, uploaded_by,
                            uploaded_at, is_anomaly, result_id,
                            storage_path, details
                     FROM files
                     WHERE uploaded_by = ? AND uploaded_at >= ?
                     ORDER BY uploaded_at DESC''', (session['username'], session.get('login_time', '2000-01-01 00:00:00')))
        all_predictions = [_decrypt_file_row(r) for r in c.fetchall()]
        conn.close()
        
        predictions = []
        for pred in all_predictions:
            try:
                details = {}
                if pred[11]:
                    try:
                        details = json.loads(pred[11])
                    except:
                        details = {}
                
                predictions.append({
                    'id': pred[0],
                    'filename': pred[1],
                    'content': pred[2],
                    'file_link': pred[3],
                    'prediction': pred[4],
                    'confidence': float(pred[5]) if pred[5] else 0.0,
                    'uploaded_by': pred[6],
                    'uploaded_at': pred[7],
                    'is_anomaly': bool(pred[8]) if len(pred) > 8 else False,
                    'result_id': pred[9] if len(pred) > 9 else None,
                    'storage_path': pred[10] if len(pred) > 10 else None,
                    'details': details
                })
            except Exception as e:
                continue
        
        latest_prediction = predictions[0] if predictions else None
        
        return render_template('receiver_dashboard.html', 
                             predictions=predictions,
                             latest_prediction=latest_prediction,
                             has_prediction=bool(predictions),
                             prediction_count=len(predictions))
                             
    except Exception as e:
        print(f"❌ Error in receiver_dashboard: {str(e)}")
        return render_template('receiver_dashboard.html', 
                             predictions=[],
                             latest_prediction=None,
                             has_prediction=False,
                             prediction_count=0)

# ===== NEW PERSONALIZED LOG UPLOAD ROUTE =====
@app.route('/api/upload_logs', methods=['POST'])
def upload_logs():
    if 'user_id' not in session:
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    
    if 'file' not in request.files:
        return jsonify({'success': False, 'error': 'No file part'}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({'success': False, 'error': 'No selected file'}), 400
        
    try:
        filename = secure_filename(file.filename)
        ext = os.path.splitext(filename)[1].lower()
        
        if ext not in ['.csv', '.txt']:
            return jsonify({'success': False, 'error': 'Unsupported file type. Use .csv or .txt'}), 400
            
        content = file.read().decode('utf-8', errors='ignore')
        lines = [l.strip() for l in content.split('\n') if l.strip()]
        
        # Limit processing for demo
        max_lines = 50
        processed_lines = lines[:max_lines]
        
        results = []
        threat_count = 0
        alerts_to_send = []
        
        for line in processed_lines:
            # Analyze each log line
            prediction, confidence, reasons, details = analyze_log_content(line)
            is_anomaly = (prediction == 'Attack')
            
            # Store prediction in database
            result_id = str(uuid.uuid4())
            file_id = store_prediction_result(
                filename=f"upload_{filename}",
                content=line,
                prediction=prediction,
                confidence=confidence,
                uploaded_by=session['username'],
                details=details,
                result_id=result_id,
                storage_path=None,
                detection_reasons=reasons,
                is_anomaly=is_anomaly
            )
            
            if is_anomaly:
                threat_count += 1
                alerts_to_send.append({
                    'type': details.get('subtype', 'Security Threat'),
                    'confidence': confidence,
                    'timestamp': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
                    'uploaded_by': session['username'],
                    'content': line[:200],
                    'result_id': result_id,
                    'filename': filename
                })
            
            results.append({
                'id': str(result_id),
                'subject': str(line[:100] + ('...' if len(line) > 100 else '')),
                'threat_type': str(details.get('subtype', 'Normal')),
                'is_suspicious': bool(is_anomaly),
                'date': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
            })
            
        # Send one batch email if there are threats
        if alerts_to_send:
            try:
                send_attack_alert_email(alerts_to_send)
            except Exception as e:
                print(f"⚠️ Batch Email alert failed: {str(e)}")
            
        log_activity('log_file_upload', f'File: {filename}, Rows: {len(processed_lines)}')
        
        return jsonify({
            'success': True,
            'message': f'File processed. Scanned {len(processed_lines)} rows. Found {threat_count} threats.',
            'logs': results,
            'threat_count': threat_count
        })
        
    except Exception as e:
        print(f"❌ Error in upload_logs: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500

# ===== ADMIN USER DRILLDOWN ROUTE =====
@app.route('/admin/view_user/<int:user_id>')
def admin_user_view(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('main_login'))
        
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    # Get user details
    c.execute("SELECT id, username, role, email FROM users WHERE id = ?", (user_id,))
    user = c.fetchone()
    if not user:
        conn.close()
        flash('User not found', 'error')
        return redirect(url_for('admin_dashboard'))
    
    user_data = {
        'id': user[0],
        'username': user[1],
        'role': user[2],
        'email': decrypt(user[3]) if user[3] else ''
    }
    
    # Get user's logs
    c.execute('''SELECT id, filename, file_content, file_link,
                        prediction, confidence, uploaded_by,
                        uploaded_at, is_anomaly, result_id,
                        storage_path, details
                 FROM files 
                 WHERE uploaded_by = ?
                 ORDER BY uploaded_at DESC''', (user_data['username'],))
    
    all_predictions = [_decrypt_file_row(r) for r in c.fetchall()]
    conn.close()
    
    predictions = []
    for pred in all_predictions:
        try:
            details = json.loads(pred[11]) if pred[11] else {}
            predictions.append({
                'id': pred[0],
                'filename': pred[1],
                'content': pred[2],
                'prediction': pred[4],
                'confidence': float(pred[5]) if pred[5] else 0.0,
                'uploaded_at': pred[7],
                'is_anomaly': bool(pred[8]),
                'details': details
            })
        except: continue
        
    return render_template('admin_user_view.html', user=user_data, predictions=predictions)

@app.route('/api/user_stats/<username>')
def api_user_stats(username):
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    # Filter by session login time to match the dashboard view
    c.execute("SELECT prediction, details FROM files WHERE uploaded_by = ? AND uploaded_at >= ?", 
              (username, session.get('login_time', '2000-01-01 00:00:00')))
    rows = c.fetchall()
    conn.close()
    
    stats = {
        'brute_force': 0, 'sql_injection': 0, 'ddos': 0, 'xss': 0,
        'csrf': 0, 'phishing': 0, 'malware': 0, 'other_attack': 0, 'safe': 0
    }
    
    # Comprehensive subtype keyword → stats key mapping
    subtype_map = [
        (['brute', 'brute_force'],           'brute_force'),
        (['sql', 'sql_injection'],            'sql_injection'),
        (['ddos', 'denial', 'dos'],           'ddos'),
        (['xss', 'cross-site scripting', 'cross_site'],  'xss'),
        (['csrf', 'cross-site request'],      'csrf'),
        (['phishing', 'credential'],          'phishing'),
        (['malware', 'ransomware', 'malware_ransomware'], 'malware'),
    ]
    
    for pred, details_enc in rows:
        if pred == 'Attack':
            matched = False
            try:
                # Try decrypting
                raw = decrypt(details_enc)
                details = json.loads(raw)
                subtype = details.get('subtype', '').lower()
                for keywords, stat_key in subtype_map:
                    if any(k in subtype for k in keywords):
                        stats[stat_key] += 1
                        matched = True
                        break
                if not matched:
                    stats['other_attack'] += 1
            except Exception:
                # Plaintext fallback (legacy rows)
                try:
                    details = json.loads(details_enc)
                    subtype = details.get('subtype', '').lower()
                    for keywords, stat_key in subtype_map:
                        if any(k in subtype for k in keywords):
                            stats[stat_key] += 1
                            matched = True
                            break
                    if not matched:
                        stats['other_attack'] += 1
                except Exception:
                    stats['other_attack'] += 1
        else:
            stats['safe'] += 1
            
    return jsonify({'success': True, 'threat_stats': stats})

@app.route('/predict_anomaly', methods=['POST'])
def predict_anomaly():
    if 'user_id' not in session or session['role'] != 'sender':
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        input_data = request.form.get('input_data', '')
        
        if not input_data:
            return jsonify({'error': 'Please provide input data'}), 400
        
        print(f"📝 Analyzing content: {input_data[:100]}...")
        
        # Analyze the content
        final_prediction, final_confidence, detection_reasons, details = analyze_log_content(input_data)
        
        print(f"🔍 ANALYSIS RETURNED: '{final_prediction}' with confidence {final_confidence}")
        
        is_anomaly = (final_prediction == "Attack")
        print(f"✅ Using prediction: '{final_prediction}'")
        print(f"✅ Is anomaly: {is_anomaly}")
        
        # Generate unique ID for this prediction
        result_id = str(uuid.uuid4())
        
        # Create filename based on ACTUAL prediction
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        prediction_type = "ATTACK" if final_prediction == "Attack" else "NORMAL"
        filename = f"{prediction_type}_{timestamp}_{result_id[:8]}.json"
        
        print(f"✅ File will be named: {filename}")
        
        # Create result data
        prediction_data = {
            'result_id': result_id,
            'prediction': final_prediction,
            'confidence': final_confidence,
            'content': input_data,
            'uploaded_by': session['username'],
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'type': details.get('subtype', 'Security Analysis'),
            'is_anomaly': is_anomaly,
            'detection_reasons': detection_reasons,
            'details': details,
            'attack_score': details.get('attack_score', 0),
            'benign_score': details.get('benign_score', 0),
            'status': prediction_type
        }
        
        # Store in the single folder
        storage_path = os.path.join(PREDICTION_STORAGE_DIR, filename)
        
        # Save JSON file (encrypted on disk)
        try:
            with open(storage_path, 'w', encoding='utf-8') as f:
                f.write(encrypt(json.dumps(prediction_data, indent=2)))
            print(f"✅ JSON file saved (encrypted): {filename}")
        except Exception as e:
            print(f"❌ Error saving JSON file: {str(e)}")
            storage_path = None
        
        # Store in database
        file_id = store_prediction_result(
            filename=f"analysis_{timestamp}.txt",
            content=input_data,
            prediction=final_prediction,
            confidence=final_confidence,
            uploaded_by=session['username'],
            details=details,
            result_id=result_id,
            storage_path=storage_path,
            detection_reasons=detection_reasons,
            is_anomaly=is_anomaly
        )
        
        # ===== EMAIL ALERT LOGIC =====
        email_sent = False
        if final_prediction == "Attack":
            print("\n" + "="*50)
            print("🚨🚨🚨 ATTACK DETECTED - ATTEMPTING EMAIL ALERT 🚨🚨🚨")
            print("="*50)
            
            email_sent = send_attack_alert_email(prediction_data)
            
            if email_sent:
                print("✅ Email alert sent successfully")
            else:
                print("⚠️ Email alert failed to send")
            
            # Store email status in details
            details['email_sent'] = email_sent
            details['email_timestamp'] = datetime.now().isoformat() if email_sent else None
        else:
            print("✅ Normal activity - no email alert needed")
        # ===== END OF EMAIL LOGIC =====
        
        if file_id:
            print(f"✅ Complete! Database ID: {file_id}")
            
            return jsonify({
                'success': True,
                'prediction': final_prediction,
                'confidence': round(final_confidence * 100, 2),
                'is_anomaly': is_anomaly,
                'result_id': result_id,
                'filename': filename,
                'storage_path': storage_path,
                'file_id': file_id,
                'email_sent': email_sent,
                'message': f"Prediction saved as {prediction_type}"
            })
        else:
            return jsonify({'error': 'Failed to store prediction in database'}), 500
        
    except Exception as e:
        print(f"❌ Error in predict_anomaly: {str(e)}")
        return jsonify({'error': str(e)}), 500

def store_prediction_result(filename, content, prediction, confidence, uploaded_by, details, 
                          result_id=None, storage_path=None, detection_reasons=None, is_anomaly=None):
    """Store prediction results in the database"""
    print(f"\n📦 Storing in database...")
    print(f"   Prediction to store: '{prediction}'")
    
    try:
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        
        if is_anomaly is None:
            is_anomaly = (prediction == "Attack")
        
        print(f"   Is anomaly: {is_anomaly}")
        
        # Create file link based on prediction
        if prediction == "Attack":
            file_link = f"Attack: {details.get('subtype', 'Security Threat')}"
        else:
            file_link = f"Normal: {details.get('subtype', 'Routine Activity')}"
        
        # Truncate content if too long
        truncated_content = content[:500] + "..." if len(content) > 500 else content
        
        # Generate result_id if not provided
        if not result_id:
            result_id = str(uuid.uuid4())
        
        # Create detailed JSON
        details_json = json.dumps({
            'subtype': details.get('subtype', 'Security Analysis'),
            'attack_score': details.get('attack_score', 0),
            'benign_score': details.get('benign_score', 0),
            'detection_reasons': detection_reasons or [],
            'type': 'Attack' if prediction == "Attack" else 'Normal',
            'confidence': confidence
        })
        
        # Insert into database — sensitive text fields are encrypted at rest
        c.execute('''INSERT INTO files
                    (filename, file_content, file_link, prediction, confidence,
                     uploaded_by, is_anomaly, result_id, storage_path, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                 (encrypt(filename),
                  encrypt(truncated_content),
                  encrypt(file_link),
                  prediction,
                  confidence,
                  uploaded_by,
                  is_anomaly,
                  result_id,
                  storage_path or '',
                  encrypt(details_json)))
        
        conn.commit()
        file_id = c.lastrowid
        conn.close()
        
        print(f"✅ Database stored: ID={file_id}, Prediction='{prediction}'")
        return file_id
        
    except Exception as e:
        print(f"❌ Database error: {e}")
        return None

def analyze_log_content(log_data):
    """Analyze log content for security threats AND normal activities using pattern matching"""
    
    detection_reasons = []
    attack_score = 0
    benign_score = 0
    detected_attack_types = []
    detected_benign_types = []
    
    # Convert to lowercase for case-insensitive matching
    log_lower = log_data.lower()
    
    # Check for attack patterns
    for attack_type, patterns in attack_patterns.items():
        for pattern in patterns:
            if re.search(pattern.lower(), log_lower):
                attack_score += 1
                detected_attack_types.append(attack_type)
                reason = f"{attack_type.replace('_', ' ').title()} detected"
                if reason not in detection_reasons:
                    detection_reasons.append(reason)
                break
    
    # Check for benign/normal patterns
    for benign_type, patterns in benign_patterns.items():
        for pattern in patterns:
            if re.search(pattern.lower(), log_lower):
                benign_score += 1
                detected_benign_types.append(benign_type)
                reason = f"Normal {benign_type.replace('_', ' ')} activity"
                if reason not in detection_reasons:
                    detection_reasons.append(reason)
                break
    
    # Additional heuristic checks
    heuristic_attack_score, heuristic_benign_score, heuristic_reasons = apply_heuristic_checks(log_data)
    attack_score += heuristic_attack_score
    benign_score += heuristic_benign_score
    detection_reasons.extend(heuristic_reasons)
    
    # Calculate density and confidence
    total_patterns = attack_score + benign_score + 1
    forensic_density = len(detection_reasons)
    
    # Determine final prediction with weighted confidence
    if attack_score > benign_score:
        # Logistic-style confidence scaling based on pattern density
        confidence = (attack_score / total_patterns) * 0.95
        if forensic_density > 2: confidence += 0.05 # Bonus for high density
        confidence = min(confidence, 0.99)
        
        attack_type = ', '.join(list(set(detected_attack_types))) if detected_attack_types else 'Security Anomaly'
        details = {
            'type': 'Attack', 
            'subtype': attack_type, 
            'attack_score': round(attack_score, 2), 
            'benign_score': round(benign_score, 2),
            'forensic_density': forensic_density,
            'threat_level': 'CRITICAL' if confidence > 0.8 else 'HIGH' if confidence > 0.5 else 'SUSPICIOUS'
        }
        return "Attack", confidence, detection_reasons, details
    
    elif benign_score > attack_score:
        confidence = min(benign_score / (attack_score + benign_score + 1), 0.95)
        benign_type = ', '.join(list(set(detected_benign_types))) if detected_benign_types else 'Normal Operations'
        details = {'type': 'Normal', 'subtype': benign_type, 'attack_score': attack_score, 'benign_score': benign_score}
        return "Normal", confidence, detection_reasons, details
    
    else:
        if len(log_data) < 50 or is_likely_benign_content(log_data):
            details = {'type': 'Normal', 'subtype': 'Routine Activity', 'attack_score': attack_score, 'benign_score': benign_score}
            return "Normal", 0.60, detection_reasons + ["Balanced patterns - leaning normal"], details
        else:
            details = {'type': 'Attack', 'subtype': 'Suspicious Activity', 'attack_score': attack_score, 'benign_score': benign_score}
            return "Attack", 0.60, detection_reasons + ["Balanced patterns - leaning suspicious"], details

def is_likely_benign_content(log_data):
    """Check if content is likely benign based on common patterns"""
    log_lower = log_data.lower()
    
    benign_indicators = [
        'printer is out of paper',
        'service is unreachable due to heavy traffic',
        'kernel panic occurred',
        'error loading module',
        'action required: login',
        'process executed with parameters',
        'ftp transfer completed successfully',
        'table updated in database',
        'user logged out',
        'connection established with server'
    ]
    
    return any(indicator in log_lower for indicator in benign_indicators)

def apply_heuristic_checks(log_data):
    """Apply additional heuristic checks for both attacks and normal activities"""
    attack_score = 0
    benign_score = 0
    reasons = []
    
    log_lower = log_data.lower()
    
    # Check for IP addresses in context
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ip_matches = re.findall(ip_pattern, log_data)
    
    if len(ip_matches) > 3:
        attack_score += 0.5
        reasons.append("Multiple IP addresses - possible scanning")
    elif len(ip_matches) == 1:
        benign_score += 0.3
        reasons.append("Single IP address - normal network activity")
    
    # Check for specific attack keywords
    strong_attack_keywords = [
        'exploit', 'vulnerability', 'buffer overflow', 'injection',
        'malicious', 'unauthorized', 'intrusion', 'compromise'
    ]
    
    for keyword in strong_attack_keywords:
        if keyword in log_lower:
            attack_score += 0.5
            if f"Attack keyword: {keyword}" not in reasons:
                reasons.append(f"Attack keyword: {keyword}")
    
    # Check for normal operation keywords
    normal_keywords = [
        'successful', 'completed', 'established', 'granted',
        'normal', 'routine', 'scheduled', 'backup'
    ]
    
    for keyword in normal_keywords:
        if keyword in log_lower:
            benign_score += 0.3
            if f"Normal operation: {keyword}" not in reasons:
                reasons.append(f"Normal operation: {keyword}")
    
    # Check for system commands in logs
    dangerous_commands = ['rm -rf', 'chmod 777', 'wget', 'curl', 'nc ', 'netcat']
    for cmd in dangerous_commands:
        if cmd in log_lower:
            attack_score += 0.7
            reasons.append(f"Dangerous command: {cmd}")
    
    # Check for blocked/mitigated actions (these are actually good - security working)
    if any(word in log_lower for word in ['blocked', 'mitigated', 'quarantined', 'prevented']):
        benign_score += 0.4
        reasons.append("Security control active - threat mitigated")
    
    return attack_score, benign_score, reasons

@app.route('/bulk_analyze', methods=['POST'])
def bulk_analyze():
    """Analyze multiple log entries at once"""
    if 'user_id' not in session or session['role'] != 'sender':
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        bulk_data = request.form.get('bulk_data', '')
        if not bulk_data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Split by lines and analyze each
        lines = bulk_data.split('\n')
        results = []
        
        for i, line in enumerate(lines):
            if line.strip():
                prediction, confidence, reasons, details = analyze_log_content(line.strip())
                results.append({
                    'line': i + 1,
                    'content': line.strip()[:100] + "..." if len(line.strip()) > 100 else line.strip(),
                    'prediction': prediction,
                    'confidence': round(confidence * 100, 2),
                    'type': details.get('subtype', 'Unknown'),
                    'attack_score': details.get('attack_score', 0),
                    'benign_score': details.get('benign_score', 0),
                    'reasons': reasons[:2]
                })
        
        total_lines = len(results)
        attack_lines = len([r for r in results if r['prediction'] == 'Attack'])
        normal_lines = total_lines - attack_lines
        
        return jsonify({
            'statistics': {
                'total_lines': total_lines,
                'attack_lines': attack_lines,
                'normal_lines': normal_lines,
                'attack_percentage': round((attack_lines / total_lines) * 100, 2) if total_lines > 0 else 0
            },
            'results': results
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/get_prediction_details/<result_id>')
def get_prediction_details(result_id):
    if 'user_id' not in session or session['role'] != 'receiver':
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT * FROM files WHERE result_id = ?", (result_id,))
        pred = _decrypt_file_row(c.fetchone())
        conn.close()

        if pred:
            details = {}
            if len(pred) > 11 and pred[11]:
                try:
                    details = json.loads(pred[11])
                except:
                    details = {}

            json_data = {}
            storage_path = pred[10] if len(pred) > 10 else None
            if storage_path and os.path.exists(storage_path):
                try:
                    with open(storage_path, 'r', encoding='utf-8') as f:
                        json_data = json.loads(decrypt(f.read()))
                except:
                    json_data = {}
            
            response_data = {
                'id': pred[0],
                'filename': pred[1],
                'content': pred[2],
                'prediction': pred[4],
                'confidence': round(pred[5] * 100, 2),
                'uploaded_by': pred[6],
                'uploaded_at': pred[7],
                'is_anomaly': bool(pred[8]),
                'result_id': pred[9],
                'storage_path': storage_path,
                'storage_file': os.path.basename(storage_path) if storage_path else None,
                'type': details.get('subtype', 'Unknown'),
                'attack_score': details.get('attack_score', 0),
                'benign_score': details.get('benign_score', 0),
                'detection_reasons': details.get('detection_reasons', []),
                'timestamp': pred[7],
                'source': 'database'
            }
            
            if json_data:
                response_data['json_file_data'] = {
                    'prediction': json_data.get('prediction'),
                    'is_anomaly': json_data.get('is_anomaly'),
                    'status': json_data.get('status')
                }
            
            return jsonify(response_data)
        else:
            return jsonify({'error': 'Prediction not found in database'}), 404
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/download_prediction/<result_id>')
def download_prediction(result_id):
    if 'user_id' not in session or session['role'] != 'receiver':
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT storage_path, prediction FROM files WHERE result_id = ?", (result_id,))
        row = c.fetchone()
        conn.close()
        
        if row and row[0] and os.path.exists(row[0]):
            prediction_type = "ATTACK" if row[1] == "Attack" else "NORMAL"
            download_name = f"{prediction_type}_{result_id[:8]}.json"

            # Decrypt the on-disk JSON before sending to the client
            with open(row[0], 'r', encoding='utf-8') as f:
                plaintext = decrypt(f.read())
            return send_file(io.BytesIO(plaintext.encode('utf-8')),
                           as_attachment=True,
                           download_name=download_name,
                           mimetype='application/json')
        else:
            return jsonify({'error': 'Storage file not found'}), 404
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.template_filter('basename')
def basename_filter(path):
    return os.path.basename(path) if path else ''

@app.route('/test_email_alert')
def test_email_alert():
    """Test email alert without making prediction"""
    try:
        test_data = {
            'type': 'Brute Force Attack',
            'confidence': 85.5,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'uploaded_by': 'test_user',
            'content': 'Multiple failed login attempts from IP 192.168.1.100',
            'detection_reasons': ['Brute Force detected', 'Multiple IP addresses'],
            'result_id': 'TEST_' + str(uuid.uuid4())[:8]
        }
        
        success = send_attack_alert_email(test_data)
        if success:
            return "✅ Test email alert sent successfully!"
        else:
            return "❌ Test email alert failed"
    except Exception as e:
        return f"❌ Error: {str(e)}"

@app.route('/logout')
def logout():
    log_activity('logout')  # Feature 4
    session.clear()
    flash('You have been logged out', 'info')
    return redirect(url_for('main_login'))

# ===== OTHER ROUTES (keep existing) =====
@app.route('/get_file_details/<int:file_id>')
def get_file_details(file_id):
    if 'user_id' not in session or session['role'] != 'receiver':
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute("SELECT * FROM files WHERE id = ?", (file_id,))
    file = _decrypt_file_row(c.fetchone())
    conn.close()
    
    if file:
        return jsonify({
            'id': file[0],
            'filename': file[1],
            'file_content': file[2],
            'file_link': file[3],
            'prediction': file[4],
            'confidence': round(file[5] * 100, 2),
            'uploaded_by': file[6],
            'uploaded_at': file[7],
            'is_anomaly': bool(file[8]),
            'details': {
                'subtype': file[3].replace('Type: ', '') if file[3] else 'Unknown',
                'attack_score': 0,
                'benign_score': 0
            },
            'detection_reasons': []
        })
    else:
        return jsonify({'error': 'File not found'}), 404

@app.route('/debug_database')
def debug_database():
    """Check what's actually in the database"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='files'")
    table_exists = c.fetchone()
    
    if table_exists:
        c.execute("SELECT * FROM files")
        files = [_decrypt_file_row(r) for r in c.fetchall()]
        files_data = []
        for file in files:
            files_data.append({
                'id': file[0],
                'filename': file[1],
                'content': file[2][:50] + '...' if len(file[2]) > 50 else file[2],
                'prediction': file[4] if len(file) > 4 else 'N/A',
                'confidence': file[5] if len(file) > 5 else 'N/A',
                'uploaded_by': file[6] if len(file) > 6 else 'N/A'
            })
    else:
        files_data = []
    
    conn.close()
    
    return jsonify({
        'table_exists': bool(table_exists),
        'total_files': len(files_data),
        'files': files_data
    })

@app.route('/cleanup_predictions')
def cleanup_predictions():
    """Remove all prediction files and database entries"""
    deleted_files = []
    if os.path.exists(PREDICTION_STORAGE_DIR):
        for filename in os.listdir(PREDICTION_STORAGE_DIR):
            if filename.endswith('.json'):
                filepath = os.path.join(PREDICTION_STORAGE_DIR, filename)
                try:
                    os.remove(filepath)
                    deleted_files.append(filename)
                except Exception as e:
                    deleted_files.append(f"{filename}: {str(e)}")
    
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute("DELETE FROM files")
    conn.commit()
    conn.close()
    
    return jsonify({
        'message': 'All predictions cleaned up',
        'deleted_files': deleted_files,
        'folder': PREDICTION_STORAGE_DIR
    })

# ==========================================
# FINAL YEAR PROJECT: 8 MAJOR NEW FEATURES
# ==========================================

# Feature 1: Interactive Analytics API
@app.route('/api/analytics')
def api_analytics():
    if 'user_id' not in session or session['role'] not in ['receiver', 'admin']:
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute("SELECT prediction, uploaded_at, details FROM files")
    rows = c.fetchall()
    conn.close()

    total_attacks = 0
    total_normal = 0
    attack_types = defaultdict(int)
    time_series = defaultdict(lambda: {'attack': 0, 'normal': 0})
    heatmap_data = defaultdict(int)

    for pred, uploaded_at, details_enc in rows:
        is_attack = (pred == 'Attack')
        if is_attack:
            total_attacks += 1
            if details_enc:
                try:
                    js = json.loads(decrypt(details_enc))
                    attack_types[js.get('subtype', 'Unknown')] += 1
                except:
                    attack_types['Unknown'] += 1
        else:
            total_normal += 1

        if uploaded_at:
            try:
                dt = datetime.strptime(uploaded_at, '%Y-%m-%d %H:%M:%S')
                day_str = dt.strftime('%Y-%m-%d')
                if is_attack:
                    time_series[day_str]['attack'] += 1
                else:
                    time_series[day_str]['normal'] += 1
                
                # heatmap grouping by hour of day (0-23)
                heatmap_data[str(dt.hour)] += 1 if is_attack else 0
            except:
                pass

    return jsonify({
        'pie_chart': {'attack': total_attacks, 'normal': total_normal},
        'bar_chart': dict(sorted(attack_types.items(), key=lambda x: -x[1])[:10]),
        'time_series': dict(sorted(time_series.items())),
        'heatmap': dict(heatmap_data)
    })

# Feature 2: Bulk File Upload
@app.route('/upload_file', methods=['POST'])
def upload_file():
    if 'user_id' not in session or session['role'] != 'sender':
        return jsonify({'error': 'Unauthorized'}), 401

    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in UPLOAD_EXTENSIONS:
        return jsonify({'error': f'Unsupported extension {ext}'}), 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_DIR, filename)
    file.save(filepath)

    log_activity('file_upload', f'File: {filename}')
    
    # Simple line-by-line processing
    results = []
    attacks_found = 0
    with open(filepath, 'r', encoding='utf-8') as f:
        for idx, line in enumerate(f):
            if not line.strip(): continue
            pred, conf, reasons, details = analyze_log_content(line.strip())
            file_id = store_prediction_result(filename, line, pred, conf, session['username'], details=details, detection_reasons=reasons)
            if pred == 'Attack': attacks_found += 1
            if idx > 1000: break # limit to 1000 lines for demo

    os.remove(filepath)
    return jsonify({
        'success': True,
        'message': f'Processed {idx} lines. Found {attacks_found} attacks.',
        'attacks_found': attacks_found
    })

# Feature 3: ETL Transformation Studio
@app.route('/transform')
def transform_studio():
    if 'user_id' not in session or session['role'] not in ['receiver', 'admin']:
        flash('Unauthorized', 'error')
        return redirect(url_for('main_login'))
    return render_template('transform.html')

@app.route('/api/transform', methods=['POST'])
def api_transform():
    if 'user_id' not in session or session['role'] not in ['receiver', 'admin']:
        return jsonify({'error': 'Unauthorized'}), 401
    
    if 'file' not in request.files:
         return jsonify({'error': 'No CSV file provided'}), 400
    
    file = request.files['file']
    df = pd.read_csv(file)
    
    action = request.form.get('action')
    column = request.form.get('column')
    
    try:
        # Some basic ETL actions
        if action == 'drop_nulls':
            df = df.dropna()
        elif action == 'uppercase' and column in df.columns:
            df[column] = df[column].astype(str).str.upper()
        elif action == 'normalize' and column in df.columns:
            # Min-max scaling
            df[column] = pd.to_numeric(df[column], errors='coerce')
            min_val = df[column].min()
            max_val = df[column].max()
            df[column] = (df[column] - min_val) / (max_val - min_val)
        
        # Save output
        out_path = os.path.join(UPLOAD_DIR, 'transformed.csv')
        df.to_csv(out_path, index=False)
        
        log_activity('etl_transform', f'Action: {action} on {column}')
        
        return jsonify({
            'success': True, 
            'rows': len(df),
            'columns': list(df.columns),
            'preview': df.head(5).fillna('').to_dict(orient='records')
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# Feature 5: Threat intelligence PDF Generation
@app.route('/generate_report')
def generate_report():
    if 'user_id' not in session or session['role'] not in ['receiver', 'admin']:
        flash('Unauthorized', 'error')
        return redirect(url_for('main_login'))
    
    try:
        pdf_bytes = report_generator.generate_pdf(analyst_name=session['username'])
        log_activity('generated_report')
        
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype='application/pdf',
            as_attachment=True,
            download_name=f"Threat_Report_{datetime.now().strftime('%Y%m%d')}.pdf"
        )
    except Exception as e:
        flash(f'Failed to generate report: {str(e)}', 'error')
        return redirect(request.referrer or url_for('receiver_dashboard'))

@app.route('/generate_audit_report/<int:audit_id>')
def generate_audit_report(audit_id):
    if 'user_id' not in session or session['role'] not in ['receiver', 'admin']:
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    
    try:
        pdf_bytes = report_generator.generate_pdf(analyst_name=session.get('username', 'Analyst'), audit_id=audit_id)
        if not pdf_bytes:
            flash('Audit record not found', 'error')
            return redirect(url_for('audit_history_page'))
            
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype='application/pdf',
            as_attachment=True,
            download_name=f"Forensic_Report_A{audit_id}.pdf"
        )
    except Exception as e:
        flash(f'Failed to generate forensic report: {str(e)}', 'error')
        return redirect(url_for('audit_history_page'))

# Feature 7: Password Reset Flow
@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email_or_user = request.form.get('identifier')
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT id, username, email FROM users")
        found_user = None
        for r in c.fetchall():
            if r[1] == email_or_user:
                found_user = r
                break
            if r[2] and decrypt(r[2]) == email_or_user:
                found_user = r
                break
        
        if found_user:
            token = secrets.token_urlsafe(32)
            expires = datetime.now() + timedelta(minutes=15)
            c.execute("INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES (?, ?, ?)",
                      (found_user[0], token, expires))
            conn.commit()
            
            # Print to console for demo purposes (would send email in prod)
            reset_url = url_for('reset_password', token=token, _external=True)
            print(f"🔒 Password Reset Link for {found_user[1]}: {reset_url}")
            
            flash('If an account exists, a reset link has been generated (check terminal).', 'info')
        else:
            flash('If an account exists, a reset link has been generated.', 'info')
            
        conn.close()
        return redirect(url_for('main_login'))
        
    return render_template('forgot_password.html')

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute("SELECT id, user_id FROM password_reset_tokens WHERE token = ? AND used = 0 AND expires_at > ?", 
              (token, datetime.now()))
    reset_record = c.fetchone()
    
    if not reset_record:
        conn.close()
        flash('Invalid or expired reset token.', 'error')
        return redirect(url_for('forgot_password'))
        
    if request.method == 'POST':
        new_password = generate_password_hash(request.form.get('password'))
        c.execute("UPDATE users SET password = ? WHERE id = ?", (new_password, reset_record[1]))
        c.execute("UPDATE password_reset_tokens SET used = 1 WHERE id = ?", (reset_record[0],))
        conn.commit()
        conn.close()
        
        log_activity('password_reset', f'User ID: {reset_record[1]}')
        flash('Password updated successfully. You can now log in.', 'success')
        return redirect(url_for('main_login'))
        
    conn.close()
    return render_template('reset_password.html', token=token)

# Feature 8: Storage Metrics API
@app.route('/api/storage_metrics')
def api_storage_metrics():
    if 'user_id' not in session or session['role'] != 'admin':
        return jsonify({'error': 'Unauthorized'}), 401
        
    def get_dir_size(path):
        total = 0
        if os.path.exists(path):
            for f in os.listdir(path):
                fp = os.path.join(path, f)
                if os.path.isfile(fp):
                    total += os.path.getsize(fp)
        return total
        
    db_size = os.path.getsize('users.db') if os.path.exists('users.db') else 0
    predictions_size = get_dir_size(PREDICTION_STORAGE_DIR)
    
    return jsonify({
        'database_bytes': db_size,
        'predictions_bytes': predictions_size,
        'total_mb': round((db_size + predictions_size) / (1024 * 1024), 2),
        'encryption_status': 'Active (AES-128-CBC + HMAC)'
    })

# ===== GMAIL CONNECTOR (Feature Upgrade) =====
# ===== OLD LOGS CONNECTOR (Feature Upgrade) =====
@app.route('/api/log_fetch')
def log_fetch():
    if 'user_id' not in session:
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    
    try:
        # Load the CSV dataset
        csv_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_dataset_Attackes_detection.csv')
        if not os.path.exists(csv_path):
            return jsonify({'success': False, 'error': 'Log dataset not found'})
            
        df = pd.read_csv(csv_path)
        # Take a sample for demo
        sample_size = 20
        df_sample = df.sample(n=min(len(df), sample_size))
        
        log_list = []
        threat_counts = defaultdict(int)
        
        for idx, row in df_sample.iterrows():
            log_content = str(row['log'])
            log_class = str(row['class'])
            
            is_suspicious = (log_class.lower() != 'benign')
            threat_type = log_class.lower() if is_suspicious else 'safe'
            
            # Map threat names to recognizable categories
            if 'brute force' in threat_type: threat_type = 'brute_force'
            elif 'sql injection' in threat_type: threat_type = 'sql_injection'
            elif 'ddos' in threat_type: threat_type = 'ddos'
            elif 'xss' in threat_type: threat_type = 'xss'
            
            threat_counts[threat_type] += 1
            
            log_entry = {
                'id': f"log_{idx}",
                'subject': log_content[:100] + ('...' if len(log_content) > 100 else ''),
                'from_name': 'System Analytics',
                'from_email': 'forensics@data-lake.local',
                'date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'threat_type': threat_type,
                'is_suspicious': is_suspicious,
                'links': [],
                'has_pdf': False
            }
            log_list.append(log_entry)
            
            # Unified Archive Sync
            try:
                db_conn = sqlite3.connect('users.db')
                db_c = db_conn.cursor()
                db_c.execute('INSERT INTO audit_history (user_id, subject, from_name, from_email, is_suspicious, threat_type) VALUES (?, ?, ?, ?, ?, ?)',
                           (session['user_id'], log_entry['subject'], log_entry['from_name'], log_entry['from_email'], log_entry['is_suspicious'], log_entry['threat_type']))
                db_conn.commit()
                db_conn.close()
            except:
                pass
                
        return jsonify({
            'success': True, 
            'emails': log_list, 
            'threat_stats': dict(threat_counts)
        })
        
    except Exception as exc:
        return jsonify({'success': False, 'error': str(exc)})

@app.route('/audit-history')
def audit_history_page():
    if 'user_id' not in session:
        return redirect(url_for('main_login'))
        
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    # Fetch from files table (consolidated forensic history)
    c.execute('''SELECT id, filename, file_content, prediction, uploaded_at, is_anomaly, uploaded_by
                 FROM files 
                 WHERE uploaded_by = ? 
                 ORDER BY uploaded_at DESC''', (session['username'],))
    
    rows = c.fetchall()
    conn.close()
    
    history = []
    for r in rows:
        # Decrypt sensitive fields
        content = decrypt(r[2]) if r[2] else "N/A"
        history.append({
            'is_suspicious': bool(r[5]),
            'subject': content[:100] + ('...' if len(content) > 100 else ''),
            'from_name': 'System Forensics',
            'from_email': 'analyzer@data-lake.security',
            'threat_type': r[3],
            'audit_date': r[4]
        })
        
    return render_template('audit_history.html', history=history)

@app.route('/api/ai_copilot', methods=['POST'])
def api_ai_copilot():
    if 'user_id' not in session:
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
        
    data = request.json
    subject = data.get('subject', '')
    
    # Simulate a deep neural analysis based on the log content
    prediction, confidence, reasons, details = analyze_log_content(subject)
    
    response_text = ""
    if prediction == 'Attack':
        response_text = f"🚨 FORENSIC ALERT: Detected {details['subtype']}. "
        response_text += f"Confidence level is {round(confidence * 100, 1)}%. "
        response_text += f"Recommendation: Immediate quarantine of the source. "
        response_text += f"Primary Indicators: {', '.join(reasons[:2])}."
    else:
        response_text = f"✅ SCAN CLEAN: The log matches normal telemetry patterns. "
        response_text += f"Validated with {round(confidence * 100, 1)}% certainty. "
        response_text += "No immediate security action required."

    return jsonify({
        'success': True,
        'analysis': response_text,
        'threat_details': details
    })

# ==========================================
if __name__ == '__main__':
    init_db()

    # Start background S3 backup scheduler and register graceful-shutdown upload
    s3_backup.start_scheduler()
    atexit.register(lambda: s3_backup.upload_db_backup())

    print("\n" + "="*60)
    print("🚀 Security Analysis System Started")
    print("="*60)
    print(f"📧 Email configured for: {app.config['MAIL_USERNAME']}")
    print(f"🌐 Access at: http://localhost:5000")
    print("="*60 + "\n")
    print("\n📋 Test Email Alert: http://localhost:5000/test_email_alert")
    print("="*60 + "\n")
    app.run(debug=False, port=5000)