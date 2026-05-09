from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role          = db.Column(db.String(20), nullable=False, default='viewer')
    # roles: 'admin', 'analyst', 'viewer'
    is_active     = db.Column(db.Boolean, default=True)
    failed_logins = db.Column(db.Integer, default=0)
    locked_until  = db.Column(db.DateTime, nullable=True)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<User {self.username} [{self.role}]>'


class FileRecord(db.Model):
    __tablename__ = 'file_records'
    id              = db.Column(db.Integer, primary_key=True)
    original_name   = db.Column(db.String(255), nullable=False)
    stored_name     = db.Column(db.String(255), nullable=False, unique=True)
    file_size       = db.Column(db.Integer, nullable=False)
    owner_id        = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    sha256_hash     = db.Column(db.String(64), nullable=False)
    iv_hex          = db.Column(db.String(32), nullable=False)
    salt_hex        = db.Column(db.String(32), nullable=False)
    loa_key_score   = db.Column(db.Float, nullable=True)
    loa_winner_idx  = db.Column(db.Integer, nullable=True)
    loa_winner_key  = db.Column(db.String(64), nullable=True)  # hex of winning AES key
    encryption_algo = db.Column(db.String(20), default='AES-256-CBC')
    uploaded_at     = db.Column(db.DateTime, default=datetime.utcnow)
    owner           = db.relationship('User', backref='files')

    def __repr__(self):
        return f'<File {self.original_name}>'


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id         = db.Column(db.Integer, primary_key=True)
    timestamp  = db.Column(db.DateTime, default=datetime.utcnow)
    user       = db.Column(db.String(80), nullable=False)
    action     = db.Column(db.String(100), nullable=False)
    resource   = db.Column(db.String(255), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    status     = db.Column(db.String(10), nullable=False)   # SUCCESS / FAILURE
    severity   = db.Column(db.String(10), default='INFO')   # INFO/WARNING/CRITICAL
    details    = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            'id':         self.id,
            'timestamp':  self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'user':       self.user,
            'action':     self.action,
            'resource':   self.resource,
            'ip_address': self.ip_address,
            'status':     self.status,
            'severity':   self.severity,
            'details':    self.details,
        }


class TokenBlacklist(db.Model):
    __tablename__ = 'token_blacklist'
    id         = db.Column(db.Integer, primary_key=True)
    token      = db.Column(db.Text, nullable=False)
    revoked_at = db.Column(db.DateTime, default=datetime.utcnow)
