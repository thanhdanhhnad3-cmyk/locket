import datetime
import json
import os
from urllib.parse import urlencode

import dotenv
import requests

dotenv.load_dotenv()

DEFAULT_TIMEOUT = 10


def _get_supabase_url():
    return (os.getenv("SUPABASE_URL") or "").rstrip("/")


def _get_supabase_service_key():
    return os.getenv("SUPABASE_SERVICE_KEY") or ""


def _require_config():
    if not _get_supabase_url() or not _get_supabase_service_key():
        raise RuntimeError(
            "SUPABASE_URL and SUPABASE_SERVICE_KEY must be set to use access key features"
        )


def _headers():
    _require_config()
    return {
        "apikey": _get_supabase_service_key(),
        "Authorization": f"Bearer {_get_supabase_service_key()}",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }


def _url(path):
    return f"{_get_supabase_url()}/rest/v1/{path.lstrip('/') }"


def _parse_timestamp(ts):
    if ts is None:
        return None
    if isinstance(ts, datetime.datetime):
        return ts
    text = str(ts)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.datetime.fromisoformat(text)
    except ValueError:
        try:
            return datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None


def _is_expired(record):
    expires_at = _parse_timestamp(record.get("expires_at"))
    if expires_at is None:
        return True
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
    return expires_at <= datetime.datetime.now(datetime.timezone.utc)


def verify_access_key(access_key):
    _require_config()
    if not access_key:
        return None
    url = _url("access_keys")
    params = {
        "select": "id,access_key,username,expires_at,active",
        "access_key": f"eq.{access_key}",
        "active": "eq.true",
        "order": "id.desc",
        "limit": "1",
    }
    resp = requests.get(url, headers=_headers(), params=params, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    items = resp.json()
    if not items:
        return None
    record = items[0]
    if not record.get("active"):
        return None
    if _is_expired(record):
        return None
    return record


def list_access_keys():
    _require_config()
    url = _url("access_keys")
    params = {
        "select": "id,access_key,username,expires_at,active",
        "order": "expires_at.desc",
    }
    resp = requests.get(url, headers=_headers(), params=params, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def create_access_key(access_key, username, expires_at, active=True):
    _require_config()
    payload = {
        "access_key": access_key,
        "username": username,
        "expires_at": expires_at,
        "active": bool(active),
    }
    url = _url("access_keys")
    resp = requests.post(url, headers=_headers(), json=payload, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    rows = resp.json()
    return rows[0] if rows else None


def update_access_key(record_id, changes):
    _require_config()
    if not changes:
        return None
    url = _url("access_keys")
    params = {"id": f"eq.{record_id}"}
    resp = requests.patch(url, headers=_headers(), params=params, json=changes, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    rows = resp.json()
    return rows[0] if rows else None


def delete_access_key(record_id):
    _require_config()
    url = _url("access_keys")
    params = {"id": f"eq.{record_id}"}
    resp = requests.delete(url, headers=_headers(), params=params, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    return True
