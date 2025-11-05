import logging
import secrets
from datetime import datetime, timedelta
from typing import Optional

from flask import session as flask_session
from werkzeug.security import generate_password_hash, check_password_hash

logger = logging.getLogger(__name__)

class AuthenticationEnforcer:
    SESSION_COOKIE_KEY = "security_session_id"
    SESSION_TIMEOUT = timedelta(minutes=30)
    LOCKOUT_THRESHOLD = 5
    LOCKOUT_DURATION = timedelta(minutes=15)

    def __init__(self, app=None, audit=None):
        self._sessions = {}
        self._failed_attempts = {}
        self.audit = audit
        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        app.extensions = getattr(app, "extensions", {})
        app.extensions["auth_enforcer"] = self

    def hash_password(self, raw_password: str) -> str:
        return generate_password_hash(raw_password)

    def verify_password(self, hashed: str, raw_password: str) -> bool:
        return check_password_hash(hashed, raw_password)

    def _record_failed_attempt(self, username: str, ip_address: Optional[str] = None):
        now = datetime.utcnow()
        rec = self._failed_attempts.get(username, {"count": 0})
        count = rec.get("count", 0) + 1
        rec["count"] = count
        rec["last_failed_at"] = now
        if count >= self.LOCKOUT_THRESHOLD and "locked_until" not in rec:
            rec["locked_until"] = now + self.LOCKOUT_DURATION
            logger.warning("Account locked: %s until %s", username, rec["locked_until"].isoformat())
            if self.audit:
                self.audit.anomaly_detected(user=username or "unknown", anomaly_type="BRUTE_FORCE_LOCKOUT", ip_address=ip_address, details={"locked_until": rec["locked_until"].isoformat()})
        self._failed_attempts[username] = rec
        logger.info("Failed login attempt for %s (count=%d)", username, count)
        if self.audit:
            self.audit.login_attempt(user=username or "unknown", ip_address=ip_address, success=False)

    def _reset_failed_attempts(self, username: str):
        if username in self._failed_attempts:
            del self._failed_attempts[username]
            logger.info("Failed attempts reset for %s", username)

    def is_locked(self, username: str) -> bool:
        rec = self._failed_attempts.get(username)
        if not rec:
            return False
        locked_until = rec.get("locked_until")
        if locked_until:
            if datetime.utcnow() < locked_until:
                return True
            else:
                self._reset_failed_attempts(username)
                return False
        return False

    def _create_session(self, username: str) -> str:
        session_id = secrets.token_urlsafe(32)
        now = datetime.utcnow()
        self._sessions[session_id] = {"username": username, "created_at": now, "last_activity": now}
        logger.info("Session created for %s session_id=%s", username, session_id)
        return session_id

    def _destroy_session(self, session_id: str):
        rec = self._sessions.pop(session_id, None)
        if rec:
            logger.info("Session destroyed for %s session_id=%s", rec.get("username"), session_id)

    def _get_session_record(self, session_id: str) -> Optional[dict]:
        return self._sessions.get(session_id)

    def _is_session_expired(self, rec: dict) -> bool:
        last = rec.get("last_activity")
        if not last:
            return True
        return (datetime.utcnow() - last) > self.SESSION_TIMEOUT

    def _refresh_session_activity(self, session_id: str):
        rec = self._sessions.get(session_id)
        if rec:
            rec["last_activity"] = datetime.utcnow()
            logger.debug("Session refreshed for %s session_id=%s", rec.get("username"), session_id)

    def login_user(self, username: str, raw_password: str, user_lookup_callable, ip_address: Optional[str] = None) -> bool:
        if self.is_locked(username):
            logger.warning("Login attempt while locked: %s", username)
            if self.audit:
                self.audit.login_attempt(user=username or "unknown", ip_address=ip_address, success=False)
                self.audit.anomaly_detected(user=username or "unknown", anomaly_type="BRUTE_FORCE_LOCKOUT", ip_address=ip_address)
            return False

        user = user_lookup_callable(username)
        if not user:
            self._record_failed_attempt(username, ip_address=ip_address)
            return False

        if not self.verify_password(user["password_hash"], raw_password):
            self._record_failed_attempt(username, ip_address=ip_address)
            return False

        self._reset_failed_attempts(username)
        session_id = self._create_session(username)
        flask_session[self.SESSION_COOKIE_KEY] = session_id
        flask_session["username"] = username
        logger.info("Successful login for %s from client", username)
        if self.audit:
            self.audit.login_attempt(user=username, ip_address=ip_address, success=True)
        return True

    def logout_user(self):
        sid = flask_session.pop(self.SESSION_COOKIE_KEY, None)
        flask_session.pop("username", None)
        if sid:
            self._destroy_session(sid)

    def check_authentication(self) -> Optional[str]:
        sid = flask_session.get(self.SESSION_COOKIE_KEY)
        if not sid:
            return None
        rec = self._get_session_record(sid)
        if not rec:
            flask_session.pop(self.SESSION_COOKIE_KEY, None)
            flask_session.pop("username", None)
            return None
        if self._is_session_expired(rec):
            logger.info("Session expiré pour %s session_id=%s", rec.get("username"), sid)
            if self.audit:
                self.audit.anomaly_detected(user=rec.get("username") or "unknown", anomaly_type="SESSION_EXPIRED")
            self._destroy_session(sid)
            flask_session.pop(self.SESSION_COOKIE_KEY, None)
            flask_session.pop("username", None)
            return None
        self._refresh_session_activity(sid)
        return rec.get("username")

    def require_auth(self, view_func):
        from functools import wraps
        from flask import redirect, url_for

        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user = self.check_authentication()
            if not user:
                return redirect(url_for("login"))
            return view_func(*args, **kwargs)
        return wrapped

    def dump_sessions(self):
        return {
            sid: {
                "username": rec["username"],
                "created_at": rec["created_at"].isoformat(),
                "last_activity": rec["last_activity"].isoformat(),
            }
            for sid, rec in self._sessions.items()
        }
