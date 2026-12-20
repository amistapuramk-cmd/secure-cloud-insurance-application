# SecureCloud Insurance Application

A simple, security-focused insurance web app built with **Flask + SQLite**.

## Features
- Customer registration/login (scrypt password hashing, strong-password rule, login lockout)
- Buy policies (Health, Life, Auto, Home) with automatic premium calculation
- File claims with supporting documents — **files are encrypted at rest (Fernet/AES)**
- Admin dashboard: approve/reject claims, view stats and audit log
- Role-based access control, CSRF protection, secure cookies, security headers, audit logging

## Run locally
```bash
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
flask --app app create-admin                        # create the admin account
python app.py                                       # http://127.0.0.1:5000
```

## Run tests
```bash
pytest -q
```

## Deploy to the cloud (Docker)
```bash
docker build -t secure-insurance .
docker run -p 8000:8000 \
  -e SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))") \
  -e FERNET_KEY=$(python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())") \
  secure-insurance
```
Works on AWS (ECS/App Runner), Azure App Service, GCP Cloud Run, etc. Put it behind HTTPS.
For production: use PostgreSQL via `DATABASE_URL`, store `SECRET_KEY`/`FERNET_KEY` in a secrets manager,
and use object storage (S3/Blob) for uploads. **Back up FERNET_KEY — without it documents can't be decrypted.**

## Structure
```
app.py        routes, app factory, CLI commands
models.py     User, Policy, Claim, AuditLog
security.py   encryption, lockout, audit, admin decorator
templates/    Jinja2 pages        static/  CSS
tests/        pytest suite
```
