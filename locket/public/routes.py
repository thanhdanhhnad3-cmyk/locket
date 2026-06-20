import os
from datetime import datetime, timezone

from flask import (
    current_app, jsonify, redirect, render_template, request, send_file, session,
)

from .. import db, site_settings, supabase
from . import bp


def _sanitize_mobileconfig_username(username):
    if not username:
        return None
    clean = ''.join(c for c in username if c.isalnum() or c in ('-', '_', '.'))
    if not clean or '..' in clean or clean[0] == '.' or clean[-1] == '.':
        return None
    return clean[:64]


def _mobileconfig_path(username=None):
    static_dir = os.path.join(current_app.root_path, "static")
    if username:
        username = _sanitize_mobileconfig_username(username)
        if username:
            user_path = os.path.join(static_dir, "mobileconfigs", f"{username}.mobileconfig")
            if os.path.exists(user_path):
                return user_path
    return os.path.join(static_dir, "locket.mobileconfig")


def _mask_username(name):
    if not name:
        return "—"
    s = str(name)
    return s[0] + "*" * min(4, max(0, len(s) - 1))


def _no_accounts_response():
    return jsonify({
        "success": False,
        "msg": "Chưa có tài khoản Locket nào. Admin hãy thêm qua /admin.",
    }), 503


def _maintenance_active():
    m = site_settings.get_maintenance()
    if not m.get("enabled"):
        return None
    if m.get("allow_admin", True) and session.get("admin"):
        return None
    return m


def _maintenance_json_response():
    m = _maintenance_active()
    if m is None:
        return None
    return jsonify({
        "success": False,
        "maintenance": True,
        "msg": m.get("message") or "Hệ thống đang bảo trì.",
        "end_at": m.get("end_at") or None,
    }), 503


def _public_access_key():
    return (os.getenv("PUBLIC_ACCESS_KEY") or "").strip()


def _is_public_auth_required():
    if _public_access_key():
        return True
    return bool(os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_SERVICE_KEY"))


def _parse_expiry(ts):
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts
    text = str(ts).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        try:
            return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None


def _validate_session_key():
    access_key = session.get("public_access_key")
    username = session.get("public_username")
    if not access_key or not username:
        return False
    expires_at = session.get("public_key_expires_at")
    if not expires_at:
        return True
    expiry = _parse_expiry(expires_at)
    if expiry is None:
        return True
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry > datetime.now(timezone.utc)


def _verify_access_key(access_key):
    key = (access_key or "").strip()
    if not key:
        return None

    env_key = _public_access_key()
    if env_key and key == env_key:
        username = (os.getenv("PUBLIC_USERNAME") or "").strip()
        if not username:
            return None
        return {
            "access_key": key,
            "username": username,
            "expires_at": os.getenv("PUBLIC_KEY_EXPIRES_AT") or None,
            "active": True,
        }

    if not (os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_SERVICE_KEY")):
        return None

    try:
        return supabase.verify_access_key(key)
    except RuntimeError:
        return None


def _public_logged_in():
    if not _is_public_auth_required():
        return True
    return _validate_session_key()


@bp.before_request
def _enforce_public_access_key():
    if request.endpoint in ("public.login", "public.logout"):
        return None
    if _public_logged_in():
        return None
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "msg": "Unauthorized"}), 401
    return redirect("/login")


@bp.route("/")
def index():
    m = _maintenance_active()
    if m is not None:
        return render_template("maintenance.html", settings=m), 503
    theme = site_settings.get_theme().get("name", "gold")
    layout = site_settings.get_layout().get("name", "stacked")
    return render_template("index.html", theme=theme, layout=layout)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if _public_logged_in():
        return redirect("/")

    error = None
    if request.method == "POST":
        access_key = (request.form.get("key") or "").strip()
        session.pop("public_access_key", None)
        session.pop("public_username", None)
        session.pop("public_key_expires_at", None)
        if not access_key:
            error = "Key là bắt buộc."
        else:
            try:
                record = _verify_access_key(access_key)
                if not record:
                    error = "Key không hợp lệ hoặc đã hết hạn."
                else:
                    session.clear()
                    session["public_access_key"] = access_key
                    session["public_username"] = record.get("username")
                    session["public_key_expires_at"] = record.get("expires_at")
                    return redirect("/")
            except Exception as e:
                print(f"Access key verify error: {e}")
                error = "Lỗi xác thực key. Vui lòng thử lại sau."

    return render_template("login.html", error=error)


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    session.pop("public_access_key", None)
    session.pop("public_username", None)
    session.pop("public_key_expires_at", None)
    return redirect("/login")


@bp.route("/api/session-info", methods=["GET"])
def session_info():
    if not _public_logged_in():
        return jsonify({"success": False, "msg": "Unauthorized"}), 401
    return jsonify({
        "success": True,
        "username": session["public_username"],
        "expires_at": session.get("public_key_expires_at"),
    })


@bp.route("/api/mobileconfig", methods=["GET"])
def mobileconfig_download():
    """Serve the mobileconfig with the exact headers iOS needs to trigger the
    'Install Profile' system dialog (instead of saving as a regular download).

    - Content-Type: application/x-apple-aspen-config — required by iOS Safari.
    - Content-Disposition: inline — keeps Safari from offering "Save to Files".
    - No-cache — admins can re-upload and clients see the new version.
    """
    username = session.get("public_username")
    path = _mobileconfig_path(username)
    if not os.path.exists(path):
        return jsonify({"success": False, "msg": "Profile not configured"}), 404
    resp = send_file(
        path,
        mimetype="application/x-apple-aspen-config",
        as_attachment=False,
        download_name="locket.mobileconfig",
    )
    resp.headers["Content-Disposition"] = 'inline; filename="locket.mobileconfig"'
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


@bp.route("/api/site-settings", methods=["GET"])
def site_settings_public():
    payload = site_settings.public_view()
    # Whether the current visitor is actually under maintenance (after admin
    # bypass). FE uses this to decide whether to redirect to the maintenance
    # page — `maintenance.enabled` alone would loop admins.
    payload["maintenance_active"] = _maintenance_active() is not None
    return jsonify({"success": True, **payload})


@bp.route("/api/get-user-info", methods=["POST"])
def get_user_info():
    blocked = _maintenance_json_response()
    if blocked is not None:
        return blocked
    if not _public_logged_in():
        return jsonify({"success": False, "msg": "Unauthorized"}), 401

    rotator = current_app.rotator
    qm = current_app.queue_manager
    if rotator is None or rotator.size() == 0:
        return _no_accounts_response()

    username = session.get("public_username")
    if not username:
        return jsonify({"success": False, "msg": "Username not found in session"}), 400

    try:
        print(f"Looking up user: {username}")
        account_info = qm.call_round_robin("getUserByUsername", username)

        if not account_info or "result" not in account_info:
            return jsonify({"success": False, "msg": "User not found or API error"}), 404

        user_data = account_info.get("result", {}).get("data")
        if not user_data:
            return jsonify({"success": False, "msg": "User data not found"}), 404

        return jsonify({
            "success": True,
            "data": {
                "uid": user_data.get("uid"),
                "username": user_data.get("username"),
                "first_name": user_data.get("first_name", ""),
                "last_name": user_data.get("last_name", ""),
                "profile_picture_url": user_data.get("profile_picture_url", ""),
            },
        })

    except Exception as e:
        print(f"Error in get user info: {e}")
        return jsonify({"success": False, "msg": f"An error occurred: {str(e)}"}), 500


@bp.route("/api/restore", methods=["POST"])
def restore_purchase():
    """Add a request to the queue. Returns client_id for polling."""
    blocked = _maintenance_json_response()
    if blocked is not None:
        return blocked
    if not _public_logged_in():
        return jsonify({"success": False, "msg": "Unauthorized"}), 401

    rotator = current_app.rotator
    qm = current_app.queue_manager
    if rotator is None or rotator.size() == 0:
        return _no_accounts_response()

    username = session.get("public_username")
    if not username:
        return jsonify({"success": False, "msg": "Username not found in session"}), 400

    try:
        client_id = qm.add_to_queue(username)
        if client_id is None:
            return jsonify({"success": False, "msg": "Queue is full, please try again later."}), 503

        status = qm.get_status(client_id)
        return jsonify({
            "success": True,
            "client_id": client_id,
            "position": status["position"],
            "total_queue": status["total_queue"],
            "estimated_time": status["estimated_time"],
        })
    except Exception as e:
        print(f"Error adding to queue: {e}")
        return jsonify({"success": False, "msg": f"An error occurred: {str(e)}"}), 500


@bp.route("/api/recent-history", methods=["GET"])
def recent_history():
    """Public-safe recent history. Username is masked (a**** style); slot_id
    and error details are stripped. Returns up to 30 newest entries."""
    cutoff = __import__("time").time() - 24 * 3600
    rows = db.get_conn().execute(
        "SELECT username, status, duration, completed_at "
        "FROM recent_log WHERE completed_at >= ? "
        "ORDER BY id DESC LIMIT 30",
        (cutoff,),
    ).fetchall()
    items = []
    for r in rows:
        completed_at = None
        if r["completed_at"] is not None:
            completed_at = datetime.fromtimestamp(
                r["completed_at"], tz=timezone.utc
            ).isoformat()
        items.append({
            "username": _mask_username(r["username"]),
            "status": r["status"],
            "duration": r["duration"],
            "completed_at": completed_at,
        })
    return jsonify({"success": True, "items": items})


@bp.route("/api/mobileconfig/history", methods=["GET"])
def mobileconfig_history_public():
    """Public-safe profile update history. Filenames are stripped (admins only
    see those); we expose action + size + signed flag + timestamp so users
    know when the profile was last refreshed."""
    rows = db.get_conn().execute(
        "SELECT action, size, signed, created_at "
        "FROM mobileconfig_history ORDER BY id DESC LIMIT 10"
    ).fetchall()
    items = [
        {
            "action": r["action"],
            "size": r["size"],
            "signed": bool(r["signed"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]
    return jsonify({"success": True, "items": items})


@bp.route("/api/queue/global-status", methods=["GET"])
def global_queue_status():
    """Aggregate queue stats — no client_id required."""
    return jsonify({"success": True, **current_app.queue_manager.get_global_status()})


@bp.route("/api/queue/status", methods=["POST"])
def queue_status():
    """Per-client polling endpoint. Returns success even on `not_found` so
    the frontend can recover instead of treating it as fatal."""
    data = request.json or {}
    client_id = data.get("client_id")
    if not client_id:
        return jsonify({"success": False, "msg": "client_id is required"}), 400
    return jsonify({"success": True, **current_app.queue_manager.get_status(client_id)})
