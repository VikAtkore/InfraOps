"""
JDE Extension Packager - a small local Flask utility.

Runs on http://127.0.0.1:5000 and covers the pre-Intune steps:
  Step 1  package the extension into a signed .crx
  Step 2  derive the extension ID and pin it into manifest.json
  Step 3  check the hosting URL answers anonymously
  Step 4  generate update.xml and the Intune force-install value

Start it with:  python app.py
Nothing leaves the machine. Keys are generated locally and never written to disk
by the server - you download them.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

import crxtools as ct

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024 * 1024  # 128 MB of uploaded folder
app.config["APPLICATION_ROOT"] = (os.environ.get("APPLICATION_ROOT") or "").strip()
if app.config["APPLICATION_ROOT"] and not app.config["APPLICATION_ROOT"].startswith("/"):
    app.config["APPLICATION_ROOT"] = "/" + app.config["APPLICATION_ROOT"]
app.config["PREFERRED_URL_SCHEME"] = os.environ.get("PREFERRED_URL_SCHEME", "http")
app.secret_key = "vibe-code-admin-secret-change-me"


@app.context_processor
def inject_app_prefix():
    prefix = (request.script_root or app.config.get("APPLICATION_ROOT") or "").rstrip("/")

    def app_url(path: str) -> str:
        if not path:
            return prefix or "/"
        normalized = path if path.startswith("/") else f"/{path}"
        return f"{prefix}{normalized}" if prefix else normalized

    return {"app_prefix": prefix, "app_url": app_url}

# Finished builds live in memory only, and expire, so a signing key never lingers
# on disk on whichever machine happens to run this.
_BUILDS: Dict[str, dict] = {}
_BUILD_TTL_SECONDS = 30 * 60
_LOCK = threading.Lock()

BASE_DIR = Path(__file__).resolve().parent
VIBE_DB_PATH = BASE_DIR / "vibe_code.db"


def _default_projects_root() -> Path:
    windows_root = Path("D:/")
    if windows_root.exists():
        return Path("D:/Projects")
    return BASE_DIR / "projects_storage"


PROJECTS_ROOT = _default_projects_root()
ADMIN_PASSWORD = "ChangeMe-Admin-2026!"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _init_vibe_db() -> None:
    try:
        PROJECTS_ROOT.mkdir(parents=True, exist_ok=True)
    except OSError:
        fallback = BASE_DIR / "projects_storage"
        fallback.mkdir(parents=True, exist_ok=True)
        globals()["PROJECTS_ROOT"] = fallback
    with sqlite3.connect(VIBE_DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                developer_name TEXT NOT NULL,
                project_name TEXT NOT NULL,
                target_folder TEXT NOT NULL,
                secret_key TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                project_name TEXT NOT NULL,
                developer_name TEXT NOT NULL,
                file_count INTEGER NOT NULL,
                filenames TEXT NOT NULL,
                note TEXT DEFAULT ''
            )
            """
        )
        conn.commit()


def _vibe_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(VIBE_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _get_all_projects() -> list[dict]:
    with _vibe_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM projects ORDER BY enabled DESC, project_name ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def _get_project(project_id: int) -> dict | None:
    with _vibe_conn() as conn:
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        return None
    return dict(row)


def _upsert_project(project: dict) -> None:
    with _vibe_conn() as conn:
        now = _utc_now()
        if project.get("id"):
            conn.execute(
                """
                UPDATE projects
                SET developer_name = ?, project_name = ?, target_folder = ?, secret_key = ?, enabled = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    project["developer_name"],
                    project["project_name"],
                    project["target_folder"],
                    project["secret_key"],
                    int(project.get("enabled", 1)),
                    now,
                    project["id"],
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO projects (developer_name, project_name, target_folder, secret_key, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project["developer_name"],
                    project["project_name"],
                    project["target_folder"],
                    project["secret_key"],
                    int(project.get("enabled", 1)),
                    now,
                    now,
                ),
            )
        conn.commit()


def _delete_project(project_id: int) -> None:
    with _vibe_conn() as conn:
        conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        conn.commit()


def _toggle_project(project_id: int) -> None:
    project = _get_project(project_id)
    if not project:
        return
    with _vibe_conn() as conn:
        conn.execute(
            "UPDATE projects SET enabled = ?, updated_at = ? WHERE id = ?",
            (0 if project["enabled"] else 1, _utc_now(), project_id),
        )
        conn.commit()


def _log_upload(project_name: str, developer_name: str, uploaded_names: Iterable[str], note: str = "") -> None:
    names = list(uploaded_names)
    with _vibe_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp, project_name, developer_name, file_count, filenames, note) VALUES (?, ?, ?, ?, ?, ?)",
            (_utc_now(), project_name, developer_name, len(names), json.dumps(names), note),
        )
        conn.commit()


def _get_audit_log() -> list[dict]:
    with _vibe_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC, id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def _generate_secret_key() -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(10))


def _sanitize_upload_component(name: str) -> str:
    text = (name or "").replace("\\", "/").strip()
    if not text:
        raise ValueError("One uploaded file has no valid name.")
    if re.match(r"^[A-Za-z]:/", text):
        raise ValueError("Absolute filesystem paths are not allowed.")
    text = text.lstrip("/\\")
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("Path traversal is not allowed.")
    parts = []
    for part in path.parts:
        if part in ("", ".", ".."):
            continue
        clean = re.sub(r"[<>:\"/|?*\\\x00-\x1f\x7f]+", "", part)
        clean = clean.strip(". ")
        if not clean:
            continue
        lowered = clean.lower()
        if lowered in {"con", "prn", "aux", "nul"} or re.match(r"^(com|lpt)[1-9]$", lowered):
            raise ValueError(f"The file name '{clean}' is not allowed.")
        blocked = {"autorun.inf", "boot.ini", "bootmgr", "desktop.ini", "ntldr", "ntuser.dat", "thumbs.db"}
        if lowered in blocked:
            raise ValueError(f"The file name '{clean}' is not allowed.")
        if len(clean) > 255:
            clean = clean[:255]
        parts.append(clean)
    if not parts:
        raise ValueError("No valid file name could be extracted from the upload.")
    return str(PurePosixPath(*parts))


def _safe_upload_destination(target_folder: str, incoming_name: str) -> Path:
    root = Path(target_folder).resolve()
    root.mkdir(parents=True, exist_ok=True)
    relative_path = _sanitize_upload_component(incoming_name)
    destination = (root / relative_path).resolve()
    try:
        destination.relative_to(root)
    except ValueError as exc:
        raise ValueError("The uploaded file would fall outside the configured project folder.") from exc
    return destination


def _write_uploaded_files(target_folder: str, uploaded_files) -> list[str]:
    root = Path(target_folder).resolve()
    root.mkdir(parents=True, exist_ok=True)
    saved = []
    for item in uploaded_files:
        if not getattr(item, "filename", None):
            continue
        destination = _safe_upload_destination(target_folder, item.filename)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("wb") as handle:
            handle.write(item.read())
        saved.append(str(Path(destination).relative_to(root).as_posix()))
    return saved


def _admin_authenticated() -> bool:
    return bool(session.get("vibe_admin_authenticated"))


def _flash_admin(message: str, is_error: bool = False) -> None:
    session["vibe_admin_message"] = message
    session["vibe_admin_error"] = "1" if is_error else "0"


def _consume_admin_message() -> tuple[str, bool]:
    message = session.pop("vibe_admin_message", "")
    error = session.pop("vibe_admin_error", "0") == "1"
    return message, error


def _store_build(payload: dict) -> str:
    token = secrets.token_urlsafe(16)
    now = time.time()
    with _LOCK:
        for key in [k for k, v in _BUILDS.items() if now - v["created"] > _BUILD_TTL_SECONDS]:
            _BUILDS.pop(key, None)
        payload["created"] = now
        _BUILDS[token] = payload
    return token


def _get_build(token: str) -> dict:
    with _LOCK:
        build = _BUILDS.get(token)
    if not build:
        abort(404, "That build has expired. Run it again.")
    return build


def _collect_files() -> Dict[str, bytes]:
    """Accept a folder upload, a .zip, or a path to a folder on this machine."""
    folder_path = (request.form.get("folder_path") or "").strip()
    if folder_path:
        return ct.files_from_directory(folder_path)

    zip_upload = request.files.get("zip_file")
    if zip_upload and zip_upload.filename:
        return ct.files_from_zip(zip_upload.read())

    uploads = request.files.getlist("folder_files")
    files = {}
    for item in uploads:
        name = item.filename or ""
        if not name:
            continue
        files[name] = item.read()
    if files:
        return ct.normalise_paths(files)

    raise ct.PackagingError(
        "Nothing to package. Choose the extension folder, upload a .zip of it, or type "
        "the folder path on this machine."
    )


@app.get("/")
def index():
    return render_template("manage_tasks.html")


@app.get("/packager")
def packager():
    return render_template("index.html")


@app.get("/jde-extension-packager")
def packager_alias():
    return render_template("index.html")


_init_vibe_db()


@app.get("/vibe-code")
def vibe_code():
    projects = [project for project in _get_all_projects() if project.get("enabled", 1)]
    return render_template("vibe_code.html", projects=projects, selected_project=None, error=None, success=None)


@app.post("/vibe-code/upload")
def vibe_code_upload():
    projects = [project for project in _get_all_projects() if project.get("enabled", 1)]
    project_id = request.form.get("project_id")
    secret_key = (request.form.get("secret_key") or "").strip()
    try:
        project_id_int = int(project_id) if project_id not in (None, "") else None
    except ValueError:
        project_id_int = None
    project = _get_project(project_id_int) if project_id_int is not None else None
    if not project or not project.get("enabled"):
        return render_template("vibe_code.html", projects=projects, selected_project=None, error="Please select an active project.", success=None)
    if secret_key != (project.get("secret_key") or ""):
        return render_template("vibe_code.html", projects=projects, selected_project=project, error="The secret key is invalid for this project.", success=None)

    uploaded_files = request.files.getlist("uploaded_files")
    if not uploaded_files or not any(getattr(item, "filename", None) for item in uploaded_files):
        return render_template("vibe_code.html", projects=projects, selected_project=project, error="Choose at least one file or folder to upload.", success=None)

    try:
        saved_paths = _write_uploaded_files(project["target_folder"], uploaded_files)
    except ValueError as exc:
        return render_template("vibe_code.html", projects=projects, selected_project=project, error=str(exc), success=None)

    _log_upload(project["project_name"], project["developer_name"], saved_paths, note="Developer upload via vibe code tool")
    return render_template(
        "vibe_code.html",
        projects=projects,
        selected_project=project,
        error=None,
        success=f"Upload complete for {project['project_name']}. {len(saved_paths)} file(s) were copied into the target folder.",
    )


@app.get("/vibe-code/admin")
def vibe_admin():
    if not _admin_authenticated():
        message, error = _consume_admin_message()
        return render_template("vibe_admin.html", authenticated=False, projects=[], audit_log=[], message=message, error=error)

    projects = _get_all_projects()
    audit_log = _get_audit_log()
    message, error = _consume_admin_message()
    return render_template("vibe_admin.html", authenticated=True, projects=projects, audit_log=audit_log, message=message, error=error)


@app.post("/vibe-code/admin/login")
def vibe_admin_login():
    password = (request.form.get("password") or "").strip()
    if password == ADMIN_PASSWORD:
        session["vibe_admin_authenticated"] = True
        return redirect(url_for("vibe_admin"))
    _flash_admin("Invalid admin password.", True)
    return redirect(url_for("vibe_admin"))


@app.post("/vibe-code/admin/logout")
def vibe_admin_logout():
    session.pop("vibe_admin_authenticated", None)
    _flash_admin("Admin session ended.")
    return redirect(url_for("vibe_admin"))


@app.post("/vibe-code/admin/project/add")
def vibe_admin_add_project():
    if not _admin_authenticated():
        abort(403)
    developer_name = (request.form.get("developer_name") or "").strip()
    project_name = (request.form.get("project_name") or "").strip()
    target_folder = (request.form.get("target_folder") or "").strip()
    if not developer_name or not project_name:
        _flash_admin("Developer name and project name are required.", True)
        return redirect(url_for("vibe_admin"))
    if not target_folder:
        target_folder = str(PROJECTS_ROOT / project_name)
    target_folder = target_folder.strip().strip('"').strip("'")
    secret_key = _generate_secret_key()
    _upsert_project({
        "id": None,
        "developer_name": developer_name,
        "project_name": project_name,
        "target_folder": target_folder,
        "secret_key": secret_key,
        "enabled": 1,
    })
    _flash_admin(f"Project added. Secret key: {secret_key}")
    return redirect(url_for("vibe_admin"))


@app.post("/vibe-code/admin/project/<int:project_id>/generate-key")
def vibe_admin_generate_key(project_id: int):
    if not _admin_authenticated():
        abort(403)
    project = _get_project(project_id)
    if not project:
        _flash_admin("Project not found.", True)
        return redirect(url_for("vibe_admin"))
    project["secret_key"] = _generate_secret_key()
    _upsert_project(project)
    _flash_admin(f"New secret key generated for {project['project_name']}: {project['secret_key']}")
    return redirect(url_for("vibe_admin"))


@app.post("/vibe-code/admin/project/<int:project_id>/toggle")
def vibe_admin_toggle_project(project_id: int):
    if not _admin_authenticated():
        abort(403)
    _toggle_project(project_id)
    return redirect(url_for("vibe_admin"))


@app.post("/vibe-code/admin/project/<int:project_id>/delete")
def vibe_admin_delete_project(project_id: int):
    if not _admin_authenticated():
        abort(403)
    _delete_project(project_id)
    _flash_admin("Project removed.")
    return redirect(url_for("vibe_admin"))


@app.post("/api/identity")
def api_identity():
    """Step 2 on its own - the replacement for Get-ExtensionId.ps1."""
    try:
        pem_upload = request.files.get("pem_file")
        key_value = (request.form.get("key_value") or "").strip()
        if pem_upload and pem_upload.filename:
            key = ct.load_private_key(pem_upload.read(), request.form.get("pem_password") or None)
            ident = ct.identity_for_key(key)
        elif key_value:
            ident = ct.identity_from_manifest_key(key_value)
        else:
            raise ct.PackagingError("Upload a .pem or paste a Base64 key value.")
        return jsonify(
            ok=True,
            extension_id=ident.extension_id,
            manifest_key=ident.manifest_key,
            key_size=ident.key_size,
            fingerprint=ident.fingerprint,
        )
    except ct.PackagingError as exc:
        return jsonify(ok=False, error=str(exc)), 400


@app.post("/api/check-url")
def api_check_url():
    """
    Step 3 - fetch the URL with no credentials, exactly as a managed browser would,
    and say plainly whether a real package came back.
    """
    url = (request.json or {}).get("url", "").strip()
    expect = (request.json or {}).get("expect", "crx")
    if not url:
        return jsonify(ok=False, error="No URL supplied."), 400

    result = {"url": url, "advice": ct.check_urls(url, "") if expect == "crx" else []}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; CRXKit)"})
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
            head = resp.read(4096)
            result["status"] = resp.status
            result["content_type"] = resp.headers.get("Content-Type", "")
            result["final_url"] = resp.geturl()
    except urllib.error.HTTPError as exc:
        return jsonify(ok=False, status=exc.code,
                       error=f"The server answered {exc.code} {exc.reason}. "
                             "A managed browser would get the same and install nothing."), 200
    except Exception as exc:
        return jsonify(ok=False, error=f"Could not reach it: {exc}"), 200

    body_start = head[:64].lstrip().lower()
    if expect == "crx":
        if head[:4] == ct.CRX_MAGIC:
            result["verdict"] = "Good - a real CRX package came back with no sign-in."
            result["ok"] = True
        elif b"<html" in body_start or b"<!doctype" in body_start:
            result["verdict"] = ("An HTML page came back, not a package. This is almost always a "
                                 "sign-in redirect. Managed devices will fail silently here.")
            result["ok"] = False
        else:
            result["verdict"] = "Reachable, but the content does not start with the CRX marker (Cr24)."
            result["ok"] = False
    else:
        if b"<gupdate" in head.lower():
            result["verdict"] = "Good - the update manifest came back with no sign-in."
            result["ok"] = True
        elif b"<html" in body_start or b"<!doctype" in body_start:
            result["verdict"] = ("An HTML page came back instead of the update manifest - most "
                                 "likely a sign-in redirect.")
            result["ok"] = False
        else:
            result["verdict"] = "Reachable, but this does not look like a gupdate manifest."
            result["ok"] = False
    if result["final_url"].lower() != url.lower():
        result.setdefault("advice", []).append(
            f"The request was redirected to {result['final_url']}. Point the policy at the final URL."
        )
    return jsonify(result)


@app.post("/build")
def build():
    try:
        files = _collect_files()
        manifest = ct.read_manifest(files)

        pem_upload = request.files.get("pem_file")
        if pem_upload and pem_upload.filename:
            key = ct.load_private_key(pem_upload.read(), request.form.get("pem_password") or None)
            new_key = False
        else:
            key = ct.generate_private_key()
            new_key = True

        ident = ct.identity_for_key(key)
        manifest, key_changed = ct.inject_key(manifest, ident.manifest_key)
        files["manifest.json"] = ct.manifest_bytes(manifest)

        version = str(manifest.get("version", "1.0.0"))
        crx_url = (request.form.get("crx_url") or "").strip()
        update_url = (request.form.get("update_url") or "").strip()
        if crx_url and not update_url:
            update_url = crx_url.rsplit("/", 1)[0] + "/update.xml"

        crx_name = (request.form.get("crx_name") or "jde-bulk-import.crx").strip()
        if not crx_name.lower().endswith(".crx"):
            crx_name += ".crx"

        zip_data = ct.build_zip(files)
        crx = ct.pack_crx(zip_data, key)
        verified = ct.verify_crx(crx)  # never hand over a package we cannot re-verify

        update_xml = ct.build_update_xml(
            ident.extension_id, crx_url or f"https://REPLACE-ME/{crx_name}", version
        )
        pem = ct.private_key_pem(key) if new_key else None
        notes = ct.readme_text(ident, version, crx_url, update_url, crx_name, new_key)
        bundle = ct.build_bundle(crx, crx_name, update_xml, files["manifest.json"], pem, notes)

        token = _store_build({
            "crx": crx, "crx_name": crx_name, "update_xml": update_xml,
            "manifest": files["manifest.json"], "pem": pem, "notes": notes, "bundle": bundle,
        })

        return jsonify(
            ok=True,
            token=token,
            extension_id=ident.extension_id,
            manifest_key=ident.manifest_key,
            version=version,
            new_key=new_key,
            key_changed=key_changed,
            file_count=len(files),
            crx_name=crx_name,
            crx_bytes=verified["total_bytes"],
            update_xml=update_xml,
            forcelist=ct.forcelist_value(ident.extension_id,
                                         update_url or "https://REPLACE-ME/update.xml"),
            crx_url=crx_url,
            update_url=update_url,
            warnings=ct.validate_manifest(manifest) + ct.check_urls(crx_url, update_url)
            if (crx_url or update_url) else ct.validate_manifest(manifest),
            files=sorted(files),
        )
    except ct.PackagingError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:  # pragma: no cover - surfaced to the operator verbatim
        return jsonify(ok=False, error=f"Unexpected failure: {exc}"), 500


DOWNLOADS = {
    "bundle": ("bundle", "application/zip", "jde-extension-intune-bundle.zip"),
    "crx": ("crx", "application/x-chrome-extension", None),
    "pem": ("pem", "application/x-pem-file", "extension-key.pem"),
    "update": ("update_xml", "application/xml", "update.xml"),
    "manifest": ("manifest", "application/json", "manifest.json"),
    "notes": ("notes", "text/plain", "DEPLOYMENT-NOTES.txt"),
}


@app.get("/download/<token>/<what>")
def download(token: str, what: str):
    build_data = _get_build(token)
    if what not in DOWNLOADS:
        abort(404)
    field, mime, name = DOWNLOADS[what]
    data = build_data.get(field)
    if data is None:
        abort(404, "Not part of this build - you supplied an existing key, so no .pem was created.")
    if isinstance(data, str):
        data = data.encode("utf-8")
    return send_file(
        io.BytesIO(data),
        mimetype=mime,
        as_attachment=True,
        download_name=name or build_data["crx_name"],
    )


if __name__ == "__main__":
    url = "http://127.0.0.1:5000"
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"\n  JDE Extension Packager running at {url}\n  Press Ctrl+C to stop.\n")
    app.run(host="127.0.0.1", port=5000, debug=False)
