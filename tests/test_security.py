"""
tests/test_security.py
Run with: pytest tests/ -v
"""
import sys, os, io, json
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from app import app, db, seed_users
from encryption import encrypt_file, decrypt_file


@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    with app.app_context():
        db.create_all()
        seed_users()
    with app.test_client() as c:
        yield c


def get_token(client, username, password):
    r = client.post('/api/login',
                    json={'username': username, 'password': password})
    return json.loads(r.data).get('token')


# ── Auth Tests ──────────────────────────────────────────────────────────────

def test_valid_login(client):
    r = client.post('/api/login', json={'username': 'admin', 'password': 'admin123'})
    assert r.status_code == 200
    assert 'token' in json.loads(r.data)

def test_invalid_login(client):
    r = client.post('/api/login', json={'username': 'admin', 'password': 'wrongpass'})
    assert r.status_code == 401

def test_missing_token(client):
    r = client.get('/api/files')
    assert r.status_code == 401


# ── Encryption Tests ────────────────────────────────────────────────────────

def test_encrypt_decrypt():
    data = b'HITK Big Data Security Test Data!' * 100
    result = encrypt_file(data, use_loa=True)
    assert 'ciphertext' in result
    assert 'sha256_hash' in result
    plain = decrypt_file(result['ciphertext'], result['iv_hex'],
                         result['salt_hex'], result['sha256_hash'],
                         use_loa=True, winner_key_hex=result['winner_key_hex'])
    assert plain == data

def test_tamper_detection():
    data = b'Sensitive Big Data Content' * 50
    result = encrypt_file(data, use_loa=False)
    tampered = bytearray(result['ciphertext'])
    tampered[10] ^= 0xFF
    with pytest.raises(ValueError):
        decrypt_file(bytes(tampered), result['iv_hex'], result['salt_hex'],
                     result['sha256_hash'], use_loa=False)

def test_unique_ciphertext():
    data = b'Same data every time'
    r1 = encrypt_file(data, use_loa=False)
    r2 = encrypt_file(data, use_loa=False)
    assert r1['ciphertext'] != r2['ciphertext']  # different IVs


# ── RBAC Tests ──────────────────────────────────────────────────────────────

def test_viewer_cannot_delete(client):
    token = get_token(client, 'viewer', 'viewer123')
    r = client.delete('/api/files/1',
                      headers={'Authorization': f'Bearer {token}'})
    assert r.status_code == 403

def test_viewer_cannot_upload(client):
    token = get_token(client, 'viewer', 'viewer123')
    r = client.post('/api/files/upload',
                    data={'file': (io.BytesIO(b'test'), 'test.txt')},
                    headers={'Authorization': f'Bearer {token}'},
                    content_type='multipart/form-data')
    assert r.status_code == 403

def test_admin_can_list_users(client):
    token = get_token(client, 'admin', 'admin123')
    r = client.get('/api/users',
                   headers={'Authorization': f'Bearer {token}'})
    assert r.status_code == 200

def test_analyst_cannot_view_logs(client):
    token = get_token(client, 'analyst', 'analyst123')
    r = client.get('/api/logs',
                   headers={'Authorization': f'Bearer {token}'})
    assert r.status_code == 403

def test_admin_can_view_logs(client):
    token = get_token(client, 'admin', 'admin123')
    r = client.get('/api/logs',
                   headers={'Authorization': f'Bearer {token}'})
    assert r.status_code == 200
