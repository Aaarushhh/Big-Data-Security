"""
app.py — Big Data Security: Secure Storage & Access Control
HITK — Department of CSBS
"""

import os
import uuid
import jwt
import bcrypt
from datetime import datetime, timedelta
from functools import wraps
from dotenv import load_dotenv

from flask import (Flask, request, jsonify, g, render_template,
                   send_file, redirect, url_for, session)
from werkzeug.utils import secure_filename

load_dotenv()

from models import db, User, FileRecord, AuditLog, TokenBlacklist
from encryption import encrypt_file, decrypt_file, run_benchmark
from rbac import require_permission, has_permission, ROLE_LABELS, PERMISSIONS
from audit import log_event

# ── App setup ──────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY']             = os.getenv('SECRET_KEY', 'dev-secret')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///bigdata_security.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER']          = os.getenv('UPLOAD_FOLDER', 'storage')
app.config['MAX_CONTENT_LENGTH']     = int(os.getenv('MAX_CONTENT_LENGTH', 536870912))

db.init_app(app)
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)


# ══════════════════════════════════════════════════════════════════════════
#  AUTH HELPERS
# ══════════════════════════════════════════════════════════════════════════

def generate_token(user: User) -> str:
    payload = {
        'user_id':  user.id,
        'username': user.username,
        'role':     user.role,
        'exp':      datetime.utcnow() + timedelta(hours=1),
        'iat':      datetime.utcnow(),
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ')[1]
        if not token:
            token = request.cookies.get('token') or session.get('token')
        if not token:
            return jsonify({'error': 'Token missing'}), 401

        # Check blacklist
        if TokenBlacklist.query.filter_by(token=token).first():
            return jsonify({'error': 'Token has been revoked'}), 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid token'}), 401

        user = User.query.get(data['user_id'])
        if not user or not user.is_active:
            return jsonify({'error': 'User not found or inactive'}), 401

        g.current_user = user
        g.token        = token
        return f(*args, **kwargs)
    return decorated


def login_required_html(f):
    """For HTML routes — redirects to login page instead of JSON 401."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = session.get('token')
        if not token:
            return redirect(url_for('login_page'))
        if TokenBlacklist.query.filter_by(token=token).first():
            session.clear()
            return redirect(url_for('login_page'))
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        except jwt.PyJWTError:
            session.clear()
            return redirect(url_for('login_page'))
        user = User.query.get(data['user_id'])
        if not user or not user.is_active:
            session.clear()
            return redirect(url_for('login_page'))
        g.current_user = user
        g.token        = token
        return f(*args, **kwargs)
    return decorated


# ══════════════════════════════════════════════════════════════════════════
#  HTML PAGE ROUTES
# ══════════════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    if session.get('token'):
        return redirect(url_for('dashboard'))
    return redirect(url_for('login_page'))


@app.route('/login')
def login_page():
    return render_template('login.html')


@app.route('/dashboard')
@login_required_html
def dashboard():
    user  = g.current_user
    files = FileRecord.query.all() if user.role == 'admin' else \
            FileRecord.query.filter_by(owner_id=user.id).all()
    users = User.query.all() if user.role == 'admin' else []
    logs  = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(50).all() \
            if user.role == 'admin' else []
    total_files   = FileRecord.query.count()
    total_users   = User.query.count()
    critical_events = AuditLog.query.filter_by(severity='CRITICAL').count()
    return render_template('dashboard.html',
        user=user, files=files, users=users, logs=logs,
        total_files=total_files, total_users=total_users,
        critical_events=critical_events,
        role_label=ROLE_LABELS.get(user.role, user.role),
        permissions=PERMISSIONS.get(user.role, set())
    )


@app.route('/benchmark-page')
@login_required_html
def benchmark_page():
    return render_template('benchmark.html', user=g.current_user,
                           role_label=ROLE_LABELS.get(g.current_user.role))


# ══════════════════════════════════════════════════════════════════════════
#  AUTH API
# ══════════════════════════════════════════════════════════════════════════

@app.route('/api/login', methods=['POST'])
def api_login():
    data     = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    user = User.query.filter_by(username=username).first()

    if not user:
        log_event(username, 'LOGIN', status='FAILURE', severity='WARNING',
                  details='User not found')
        return jsonify({'error': 'Invalid credentials'}), 401

    # Lockout check
    if user.locked_until and datetime.utcnow() < user.locked_until:
        remaining = int((user.locked_until - datetime.utcnow()).total_seconds() / 60)
        log_event(username, 'LOGIN', status='FAILURE', severity='CRITICAL',
                  details=f'Account locked for {remaining} more minutes')
        return jsonify({'error': f'Account locked. Try again in {remaining} minutes.'}), 423

    # Password check
    if not bcrypt.checkpw(password.encode(), user.password_hash.encode()):
        user.failed_logins += 1
        if user.failed_logins >= 5:
            user.locked_until  = datetime.utcnow() + timedelta(minutes=30)
            user.failed_logins = 0
            db.session.commit()
            log_event(username, 'ACCOUNT_LOCKED', status='FAILURE', severity='CRITICAL',
                      details='Locked after 5 failed attempts')
            return jsonify({'error': 'Account locked for 30 minutes after too many failures.'}), 423
        db.session.commit()
        log_event(username, 'LOGIN', status='FAILURE', severity='WARNING',
                  details=f'Wrong password (attempt {user.failed_logins})')
        return jsonify({'error': 'Invalid credentials'}), 401

    # Success
    user.failed_logins = 0
    user.locked_until  = None
    db.session.commit()
    token = generate_token(user)
    session['token'] = token
    log_event(username, 'LOGIN', status='SUCCESS', severity='INFO',
              details=f'Role: {user.role}')
    return jsonify({'token': token, 'role': user.role,
                    'username': user.username,
                    'role_label': ROLE_LABELS.get(user.role)}), 200


@app.route('/api/logout', methods=['POST'])
@token_required
def api_logout():
    bl = TokenBlacklist(token=g.token)
    db.session.add(bl)
    db.session.commit()
    session.clear()
    log_event(g.current_user.username, 'LOGOUT', status='SUCCESS')
    return jsonify({'message': 'Logged out'}), 200


# ══════════════════════════════════════════════════════════════════════════
#  FILE API
# ══════════════════════════════════════════════════════════════════════════

@app.route('/api/files', methods=['GET'])
@token_required
def list_files():
    user = g.current_user
    if user.role == 'admin':
        files = FileRecord.query.order_by(FileRecord.uploaded_at.desc()).all()
    else:
        files = FileRecord.query.filter_by(owner_id=user.id)\
                                .order_by(FileRecord.uploaded_at.desc()).all()
    return jsonify([{
        'id':             f.id,
        'name':           f.original_name,
        'size':           f.file_size,
        'owner':          f.owner.username,
        'sha256':         f.sha256_hash[:16] + '...',
        'algo':           f.encryption_algo,
        'loa_score':      round(f.loa_key_score, 6) if f.loa_key_score else None,
        'uploaded_at':    f.uploaded_at.strftime('%Y-%m-%d %H:%M'),
    } for f in files]), 200


@app.route('/api/files/upload', methods=['POST'])
@token_required
@require_permission('upload')
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    f        = request.files['file']
    use_loa  = request.form.get('use_loa', 'true').lower() == 'true'
    filename = secure_filename(f.filename)
    data     = f.read()

    result      = encrypt_file(data, use_loa=use_loa)
    stored_name = f"{uuid.uuid4().hex}.enc"
    path        = os.path.join(app.config['UPLOAD_FOLDER'], stored_name)

    with open(path, 'wb') as out:
        out.write(result['ciphertext'])

    record = FileRecord(
        original_name   = filename,
        stored_name     = stored_name,
        file_size       = len(data),
        owner_id        = g.current_user.id,
        sha256_hash     = result['sha256_hash'],
        iv_hex          = result['iv_hex'],
        salt_hex        = result['salt_hex'],
        loa_key_score   = result['loa_key_score'],
        loa_winner_idx  = result['winner_idx'],
        loa_winner_key  = result['winner_key_hex'],
        encryption_algo = 'AES-256-CBC-LOA' if use_loa else 'AES-256-CBC',
    )
    db.session.add(record)
    db.session.commit()

    log_event(g.current_user.username, 'FILE_UPLOAD', resource=filename,
              status='SUCCESS', details=f'{len(data)//1024} KB | LOA={use_loa} | '
                                        f'time={result["encryption_time_ms"]}ms')

    return jsonify({
        'message':           'File encrypted and stored successfully',
        'file_id':           record.id,
        'sha256':            result['sha256_hash'][:16] + '...',
        'encryption_time_ms': result['encryption_time_ms'],
        'loa_score':         result['loa_key_score'],
        'algorithm':         record.encryption_algo,
    }), 201


@app.route('/api/files/<int:file_id>/download', methods=['GET'])
@token_required
@require_permission('download')
def download_file(file_id):
    record = FileRecord.query.get_or_404(file_id)
    user   = g.current_user

    # Viewers can only download their own files
    if user.role == 'viewer' and record.owner_id != user.id:
        log_event(user.username, 'FILE_DOWNLOAD', resource=record.original_name,
                  status='FAILURE', severity='CRITICAL',
                  details='Viewer attempted to access another user\'s file')
        return jsonify({'error': 'Access denied to this file'}), 403

    path = os.path.join(app.config['UPLOAD_FOLDER'], record.stored_name)
    if not os.path.exists(path):
        return jsonify({'error': 'File not found on disk'}), 404

    with open(path, 'rb') as fh:
        ciphertext = fh.read()

    try:
        use_loa = 'LOA' in record.encryption_algo
        plaintext = decrypt_file(ciphertext, record.iv_hex, record.salt_hex,
                                 record.sha256_hash, use_loa=use_loa,
                                 winner_key_hex=record.loa_winner_key)
    except ValueError as e:
        log_event(user.username, 'INTEGRITY_FAILURE', resource=record.original_name,
                  status='FAILURE', severity='CRITICAL', details=str(e))
        return jsonify({'error': 'Data integrity check failed — file may be tampered'}), 500

    import io
    log_event(user.username, 'FILE_DOWNLOAD', resource=record.original_name,
              status='SUCCESS', details=f'{len(plaintext)//1024} KB')

    return send_file(
        io.BytesIO(plaintext),
        download_name=record.original_name,
        as_attachment=True
    )


@app.route('/api/files/<int:file_id>', methods=['DELETE'])
@token_required
@require_permission('delete')
def delete_file(file_id):
    record = FileRecord.query.get_or_404(file_id)
    path   = os.path.join(app.config['UPLOAD_FOLDER'], record.stored_name)
    if os.path.exists(path):
        os.remove(path)
    name = record.original_name
    db.session.delete(record)
    db.session.commit()
    log_event(g.current_user.username, 'FILE_DELETE', resource=name, status='SUCCESS')
    return jsonify({'message': f'{name} deleted successfully'}), 200


# ══════════════════════════════════════════════════════════════════════════
#  ADMIN API
# ══════════════════════════════════════════════════════════════════════════

@app.route('/api/users', methods=['GET'])
@token_required
@require_permission('manage_users')
def list_users():
    users = User.query.all()
    return jsonify([{
        'id':       u.id,
        'username': u.username,
        'role':     u.role,
        'role_label': ROLE_LABELS.get(u.role),
        'is_active': u.is_active,
        'created_at': u.created_at.strftime('%Y-%m-%d'),
    } for u in users]), 200


@app.route('/api/users', methods=['POST'])
@token_required
@require_permission('manage_users')
def create_user():
    data     = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    role     = data.get('role', 'viewer')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    if role not in ('admin', 'analyst', 'viewer'):
        return jsonify({'error': 'Invalid role'}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already exists'}), 409

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
    user   = User(username=username, password_hash=hashed, role=role)
    db.session.add(user)
    db.session.commit()
    log_event(g.current_user.username, 'USER_CREATED', resource=username,
              status='SUCCESS', details=f'Role: {role}')
    return jsonify({'message': f'User {username} created with role {role}'}), 201


@app.route('/api/users/<int:user_id>/role', methods=['PUT'])
@token_required
@require_permission('assign_roles')
def update_role(user_id):
    target = User.query.get_or_404(user_id)
    data   = request.get_json()
    new_role = data.get('role')
    if new_role not in ('admin', 'analyst', 'viewer'):
        return jsonify({'error': 'Invalid role'}), 400
    old_role     = target.role
    target.role  = new_role
    db.session.commit()
    log_event(g.current_user.username, 'ROLE_CHANGED', resource=target.username,
              status='SUCCESS', severity='HIGH',
              details=f'{old_role} → {new_role}')
    return jsonify({'message': f'{target.username} role updated to {new_role}'}), 200


@app.route('/api/logs', methods=['GET'])
@token_required
@require_permission('view_logs')
def get_logs():
    severity = request.args.get('severity')
    query    = AuditLog.query.order_by(AuditLog.timestamp.desc())
    if severity:
        query = query.filter_by(severity=severity.upper())
    logs = query.limit(200).all()
    return jsonify([l.to_dict() for l in logs]), 200


# ══════════════════════════════════════════════════════════════════════════
#  BENCHMARK API
# ══════════════════════════════════════════════════════════════════════════
@app.route('/api/pipeline', methods=['POST'])
@token_required
@require_permission('upload')
def api_pipeline():
    try:
        import subprocess, sys
        result = subprocess.run(
            [sys.executable, 'bigdata_pipeline.py'],
            capture_output=True, text=True, timeout=300,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        output = result.stdout
        summary = {}
        for line in output.split('\n'):
            if 'Total Records Loaded:' in line:
                summary['total_records'] = line.split(':')[-1].strip()
            if 'Records Requiring Encrypt:' in line:
                summary['encrypted_records'] = line.split(':')[-1].strip()
            if 'Encryption Time:' in line:
                summary['enc_time'] = line.split(':')[-1].strip()
            if 'LOA Score:' in line:
                summary['loa_score'] = line.split(':')[-1].strip()
            if 'Tamper detection' in line:
                summary['tamper'] = 'Working ✅'
        log_event(g.current_user.username, 'PIPELINE_RUN',
                  status='SUCCESS' if result.returncode == 0 else 'FAILURE')
        return jsonify({'success': result.returncode == 0,
                        'summary': summary}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
@app.route('/api/benchmark', methods=['GET'])
@token_required
def api_benchmark():
    sizes = [10, 50, 100, 500, 1000]
    results = run_benchmark(sizes_kb=sizes)
    log_event(g.current_user.username, 'BENCHMARK_RUN', status='SUCCESS',
              details=f'Sizes: {sizes} KB')
    return jsonify(results), 200


# ══════════════════════════════════════════════════════════════════════════
#  INIT DB + SEED
# ══════════════════════════════════════════════════════════════════════════

def seed_users():
    """Create default admin/analyst/viewer accounts if they don't exist."""
    defaults = [
        ('admin',   'admin123',   'admin'),
        ('analyst', 'analyst123', 'analyst'),
        ('viewer',  'viewer123',  'viewer'),
    ]
    for username, password, role in defaults:
        if not User.query.filter_by(username=username).first():
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
            db.session.add(User(username=username, password_hash=hashed, role=role))
    db.session.commit()


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        seed_users()
        print("\n✅ Big Data Security System started!")
        print("   Admin    → admin / admin123")
        print("   Analyst  → analyst / analyst123")
        print("   Viewer   → viewer / viewer123")
        print("   URL: http://localhost:5000\n")
    app.run(debug=True, port=5000)
