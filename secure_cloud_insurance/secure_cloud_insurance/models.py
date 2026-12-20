from datetime import datetime, timedelta

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()

# Available insurance plans: key -> (label, premium rate per 1,000 of coverage per year)
PLANS = {
    "health": ("Health Insurance", 12.0),
    "life": ("Life Insurance", 6.5),
    "auto": ("Auto Insurance", 18.0),
    "home": ("Home Insurance", 9.0),
}


def calculate_premium(plan: str, coverage: float) -> float:
    rate = PLANS[plan][1]
    return round(coverage / 1000 * rate, 2)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="customer", nullable=False)  # customer | admin
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    policies = db.relationship("Policy", backref="owner", lazy=True)
    claims = db.relationship("Claim", backref="claimant", lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "admin"


class Policy(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    plan = db.Column(db.String(30), nullable=False)
    coverage = db.Column(db.Float, nullable=False)
    premium = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(20), default="active")
    start_date = db.Column(db.DateTime, default=datetime.utcnow)
    end_date = db.Column(db.DateTime, default=lambda: datetime.utcnow() + timedelta(days=365))

    claims = db.relationship("Claim", backref="policy", lazy=True)

    @property
    def plan_label(self):
        return PLANS.get(self.plan, (self.plan,))[0]


class Claim(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    policy_id = db.Column(db.Integer, db.ForeignKey("policy.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    description = db.Column(db.Text, nullable=False)
    amount = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(20), default="pending")  # pending | approved | rejected
    admin_note = db.Column(db.Text)
    stored_name = db.Column(db.String(64))  # encrypted file name on disk
    original_name = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    action = db.Column(db.String(200), nullable=False)
    ip = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
