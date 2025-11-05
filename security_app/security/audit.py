import logging
import json
from datetime import datetime

class SecurityAuditLogger:
    def __init__(self, logfile="security_audit.log"):
        self.logger = logging.getLogger("security_audit")
        if not self.logger.handlers:
            handler = logging.FileHandler(logfile)
            formatter = logging.Formatter("%(message)s")
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)

    def log_event(self, event_type, user, ip_address=None, severity="INFO", details=None):
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type,
            "user": user,
            "ip_address": ip_address,
            "severity": severity,
            "details": details or {}
        }
        self.logger.info(json.dumps(event))

    def login_attempt(self, user, ip_address=None, success=False):
        self.log_event(
            event_type="LOGIN_ATTEMPT",
            user=user,
            ip_address=ip_address,
            severity="INFO" if success else "WARNING",
            details={"success": success}
        )

    def permission_change(self, user, changed_by, permission, action, ip_address=None):
        self.log_event(
            event_type="PERMISSION_CHANGE",
            user=user,
            ip_address=ip_address,
            severity="INFO",
            details={"changed_by": changed_by, "permission": permission, "action": action}
        )

    def unauthorized_access(self, user, resource, action, ip_address=None):
        self.log_event(
            event_type="UNAUTHORIZED_ACCESS",
            user=user,
            ip_address=ip_address,
            severity="WARNING",
            details={"resource": resource, "action": action}
        )

    def anomaly_detected(self, user, anomaly_type, ip_address=None, details=None):
        self.log_event(
            event_type="ANOMALY_DETECTED",
            user=user,
            ip_address=ip_address,
            severity="WARNING",
            details={"anomaly_type": anomaly_type, **(details or {})}
        )

    def register_attempt(self, user, ip_address=None, errors=None, sanitized_username=None, sanitized_email=None):
        self.log_event(
            event_type="REGISTER_ATTEMPT",
            user=user or "unknown",
            ip_address=ip_address,
            severity="INFO" if not errors else "WARNING",
            details={
                "errors": errors or [],
                "sanitized_username": sanitized_username,
                "sanitized_email": sanitized_email
            }
        )
