import logging
from functools import wraps
from flask import redirect, url_for, flash, g, request
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

class AuthorizationEnforcer:
    def __init__(self, audit=None):
        self.roles_permissions: Dict[str, List[str]] = {
            "Admin": ["read", "write", "delete", "admin"],
            "Editor": ["read", "write"],
            "Viewer": ["read"],
        }
        self.audit = audit

    def can_access(self, user: str, role: str, resource: str, action: str, ip_address: Optional[str] = None) -> bool:
        permissions = self.roles_permissions.get(role, [])
        allowed = action in permissions

        logger.info(
            "Vérif d'autorisation: user=%s role=%s action=%s resource=%s result=%s",
            user, role, action, resource, "ALLOW" if allowed else "DENY"
        )

        if not allowed and self.audit:
            self.audit.unauthorized_access(
                user=user or "unknown",
                resource=resource,
                action=action,
                ip_address=ip_address
            )
        return allowed

    def require_permission(self, action):
        def decorator(view_func):
            @wraps(view_func)
            def wrapper(*args, **kwargs):
                user = getattr(g, "current_user", None)
                if not user:
                    flash("Authentification requise.", "error")
                    return redirect(url_for("login"))
                ip = request.headers.get("X-Forwarded-For", request.remote_addr)

                from app import _users
                role = _users.get(user, {}).get("role", "Viewer")

                if not self.can_access(user, role, view_func.__name__, action, ip_address=ip):
                    flash("Accès refusé : permission insuffisante.", "error")
                    return redirect(url_for("dashboard"))
                return view_func(*args, **kwargs)
            return wrapper
        return decorator
