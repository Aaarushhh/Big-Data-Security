"""
rbac.py — Role-Based Access Control
"""
from functools import wraps
from flask import jsonify, g

# Permission matrix
PERMISSIONS = {
    'admin': {
        'upload', 'download', 'delete', 'modify',
        'view_logs', 'manage_users', 'assign_roles', 'view_files'
    },
    'analyst': {
        'upload', 'download', 'view_files'
    },
    'viewer': {
        'download', 'view_files'
    }
}

ROLE_LABELS = {
    'admin':   'Administrator',
    'analyst': 'Data Analyst',
    'viewer':  'Viewer'
}


def has_permission(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, set())


def require_permission(permission: str):
    """Decorator: blocks route if user lacks the required permission."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            if not user:
                return jsonify({'error': 'Authentication required'}), 401
            if not has_permission(user.role, permission):
                from audit import log_event
                log_event(
                    user=user.username,
                    action=f'UNAUTHORIZED:{permission}',
                    resource=permission,
                    status='FAILURE',
                    severity='CRITICAL',
                    details=f'Role {user.role} attempted {permission}'
                )
                return jsonify({
                    'error': f'Access denied. Your role ({ROLE_LABELS.get(user.role)}) '
                             f'does not have permission: {permission}'
                }), 403
            return f(*args, **kwargs)
        return decorated
    return decorator
