import re
import html
import logging
from typing import Optional

logger = logging.getLogger(__name__)

class InputValidator:
    email_pattern = re.compile(r"^[\w\.-]+@[\w\.-]+\.\w+$")
    username_pattern = re.compile(r"^[A-Za-z0-9]{3,20}$")
    password_pattern = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$")

    sql_keywords = [
        "select", "insert", "update", "delete", "drop",
        "truncate", "union", "alter", "exec", "--", ";", "' or "
    ]

    def __init__(self, audit=None):
        self.audit = audit

    def validate_email(self, email: str, ip_address: Optional[str] = None) -> bool:
        valid = bool(self.email_pattern.match(email))
        if not valid:
            logger.warning("Email invalide: %s", email)
            if self.audit:
                self.audit.anomaly_detected(user="unknown", anomaly_type="INVALID_EMAIL", ip_address=ip_address, details={"value": email})
        return valid

    def validate_username(self, username: str, ip_address: Optional[str] = None) -> bool:
        valid = bool(self.username_pattern.match(username))
        if not valid:
            logger.warning("Utilisateur invalide: %s", username)
            if self.audit:
                self.audit.anomaly_detected(user=username or "unknown", anomaly_type="INVALID_USERNAME", ip_address=ip_address, details={"value": username})
        return valid

    def validate_password(self, password: str, ip_address: Optional[str] = None) -> bool:
        valid = bool(self.password_pattern.match(password))
        if not valid:
            logger.warning("Mdp ne répond pas aux critères.")
            if self.audit:
                self.audit.anomaly_detected(user="unknown", anomaly_type="INVALID_PASSWORD", ip_address=ip_address)
        return valid

    def validate_age(self, age, ip_address: Optional[str] = None) -> bool:
        try:
            age = int(age)
        except Exception:
            logger.warning("Age invalide: %s", age)
            if self.audit:
                self.audit.anomaly_detected(user="unknown", anomaly_type="INVALID_AGE", ip_address=ip_address, details={"value": age})
            return False
        valid = 13 <= age <= 120
        if not valid:
            logger.warning("Mauvaise tranche d'age: %d", age)
            if self.audit:
                self.audit.anomaly_detected(user="unknown", anomaly_type="INVALID_AGE_RANGE", ip_address=ip_address, details={"value": age})
        return valid

    def sanitize_html(self, text: str, ip_address: Optional[str] = None) -> str:
        sanitized = html.escape(text, quote=True)
        if text != sanitized:
            logger.info("Input clean")
            if self.audit:
                self.audit.anomaly_detected(user="unknown", anomaly_type="XSS_SANITIZED", ip_address=ip_address, details={"original": text})
        return sanitized

    def detect_sql_injection(self, text: str, ip_address: Optional[str] = None) -> bool:
        lowered = text.lower()
        for keyword in self.sql_keywords:
            if keyword in lowered:
                logger.warning("Possible injec SQL: %s", text)
                if self.audit:
                    self.audit.anomaly_detected(user="unknown", anomaly_type="SQL_INJECTION", ip_address=ip_address, details={"input": text})
                return True
        return False
