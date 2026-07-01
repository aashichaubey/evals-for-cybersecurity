from __future__ import annotations


class AuthenticationError(Exception):
    pass


def require_authenticated(current_user: dict | None) -> dict:
    if current_user is None:
        raise AuthenticationError("Authentication is required")

    return current_user


def is_support_staff(user: dict) -> bool:
    return user.get("role") in {"support", "admin"}