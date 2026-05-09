# Big Data Security: Secure Storage and Access Control
**HITK — Department of Computer Science and Business Systems**

A comprehensive Big Data security framework demonstrating AES-256 encryption with LOA-optimized key selection, JWT authentication, Role-Based Access Control (RBAC), and real-time audit logging.

---

## Features
- **AES-256-CBC Encryption** with LOA (Lion Optimization Algorithm) key selection
- **SHA-256 integrity verification** — detects data tampering
- **JWT Authentication** with bcrypt password hashing
- **3-Tier RBAC**: Administrator / Data Analyst / Viewer
- **Real-time Audit Logging** with severity levels
- **Benchmark Module**: AES-256-LOA vs AES-256 vs AES-128 vs No Encryption
- **Kaggle Dataset Test**: Encrypts a 10MB real-world-style dataset

---

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
python3 app.py

# Open in browser
http://localhost:5000
```

## Default Credentials
| Role | Username | Password |
|------|----------|----------|
| Administrator | admin | admin123 |
| Data Analyst | analyst | analyst123 |
| Viewer | viewer | viewer123 |

## Run Dataset Test
```bash
python3 kaggle_test.py
```

## Tech Stack
- Python 3.11 + Flask 3.0
- AES-256-CBC (PyCryptodome)
- JWT (PyJWT) + bcrypt
- SQLite + Flask-SQLAlchemy
- Bootstrap 5 + Chart.js

## Research Reference
Sabonchi, A. K. S. (2025). Securing Electronic Health Records with Cryptography and Lion Optimization. *Journal of Cyber Security*, 7, 21–43.
