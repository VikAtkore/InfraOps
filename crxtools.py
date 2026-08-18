"""
crxtools.py - Core packaging helpers for the JDE Bulk Import extension.

Everything Intune needs before you can publish a force-installed extension:
  * derive the stable extension ID from an RSA private key (replaces Get-ExtensionId.ps1)
  * pin that identity into manifest.json via the top-level "key" property
  * build a CRX3 package that Edge and Chrome will accept
  * emit the update.xml manifest the browser polls for new versions

No third-party services, no network calls. Pure local crypto.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import struct
import zipfile
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Files that must never end up inside the package.
EXCLUDED_NAMES = {
    ".ds_store",
    "thumbs.db",
    "desktop.ini",
}
EXCLUDED_DIRS = {
    ".git",
    ".svn",
    ".vs",
    ".vscode",
    ".idea",
    "node_modules",
    "__pycache__",
}
EXCLUDED_SUFFIXES = (".crx", ".pem", ".pyc", ".zip")

CRX_MAGIC = b"Cr24"
CRX_VERSION = 3
SIGNATURE_CONTEXT = b"CRX3 SignedData\x00"


class PackagingError(Exception):
    """Anything the operator needs to fix before the build can continue."""


# --------------------------------------------------------------------------
# Keys and identity
# --------------------------------------------------------------------------


def generate_private_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def load_private_key(pem_bytes: bytes, password: Optional[str] = None) -> rsa.RSAPrivateKey:
    pwd = password.encode("utf-8") if password else None
    try:
        key = serialization.load_pem_private_key(pem_bytes, password=pwd)
    except TypeError:
        raise PackagingError(
            "That private key is password protected. Supply the password, or export an "
            "unencrypted copy of the .pem."
        )
    except ValueError as exc:
        raise PackagingError(f"That file is not a usable private key ({exc}).")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise PackagingError("The extension signing key must be an RSA key.")
    if key.key_size < 2048:
        raise PackagingError(
            f"This key is only {key.key_size} bits. Use 2048 bits or more for a fleet deployment."
        )
    return key


def private_key_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_der(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def extension_id_from_der(der: bytes) -> str:
    """Chromium's ID: first 16 bytes of SHA-256 over the DER public key, hex mapped a-p."""
    digest = hashlib.sha256(der).digest()[:16]
    table = str.maketrans("0123456789abcdef", "abcdefghijklmnop")
    return digest.hex().translate(table)


def manifest_key_from_der(der: bytes) -> str:
    """The Base64 value that goes into manifest.json as the top-level "key"."""
    return base64.b64encode(der).decode("ascii")


@dataclass
class Identity:
    extension_id: str
    manifest_key: str
    key_size: int
    fingerprint: str  # SHA-256 of the public key, for change detection


def identity_for_key(key: rsa.RSAPrivateKey) -> Identity:
    der = public_key_der(key)
    return Identity(
        extension_id=extension_id_from_der(der),
        manifest_key=manifest_key_from_der(der),
        key_size=key.key_size,
        fingerprint=hashlib.sha256(der).hexdigest(),
    )


def identity_from_manifest_key(b64_key: str) -> Identity:
    """Recover the ID from a "key" value already present in a manifest."""
    cleaned = re.sub(r"\s+", "", b64_key or "")
    if not cleaned:
        raise PackagingError("No key value supplied.")
    try:
        der = base64.b64decode(cleaned, validate=True)
    except Exception:
        raise PackagingError("That key value is not valid Base64.")
    return Identity(
        extension_id=extension_id_from_der(der),
        manifest_key=cleaned,
        key_size=0,
        fingerprint=hashlib.sha256(der).hexdigest(),
    )


# --------------------------------------------------------------------------
# Manifest handling
# --------------------------------------------------------------------------


def read_manifest(files: Dict[str, bytes]) -> dict:
    raw = files.get("manifest.json")
    if raw is None:
        raise PackagingError(
            "No manifest.json at the top of the folder. Select the folder that *contains* "
            "manifest.json, not the folder above it."
        )
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise PackagingError(f"manifest.json is not valid JSON: {exc}")


def inject_key(manifest: dict, manifest_key: str) -> Tuple[dict, bool]:
    """Return (manifest with "key" pinned, changed?). "key" is placed first for readability."""
    existing = manifest.get("key")
    if existing == manifest_key:
        return manifest, False
    rebuilt = {"key": manifest_key}
    for k, v in manifest.items():
        if k != "key":
            rebuilt[k] = v
    return rebuilt, True


def manifest_bytes(manifest: dict) -> bytes:
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


VERSION_RE = re.compile(r"^\d{1,5}(\.\d{1,5}){0,3}$")


def validate_manifest(manifest: dict) -> list[str]:
    """Non-fatal warnings worth showing before a fleet-wide push."""
    warnings: list[str] = []
    version = str(manifest.get("version", ""))
    if not version:
        warnings.append("manifest.json has no version. Browsers cannot detect updates without one.")
    elif not VERSION_RE.match(version):
        warnings.append(
            f'version "{version}" is not a valid Chromium version string '
            "(one to four dot-separated integers, e.g. 1.2.0)."
        )
    if not manifest.get("name"):
        warnings.append("manifest.json has no name.")
    if manifest.get("manifest_version") != 3:
        warnings.append(
            "manifest_version is not 3. Edge and Chrome no longer accept new MV2 extensions."
        )
    if "update_url" not in manifest:
        warnings.append(
            "manifest.json has no update_url. That is fine for Intune force-install "
            "(the policy supplies it), but adding it lets sideloaded copies self-update."
        )
    return warnings


# --------------------------------------------------------------------------
# Zip assembly
# --------------------------------------------------------------------------


def should_skip(relpath: str) -> bool:
    parts = relpath.replace("\\", "/").split("/")
    if any(p.lower() in EXCLUDED_DIRS for p in parts[:-1]):
        return True
    name = parts[-1].lower()
    if name in EXCLUDED_NAMES or name.startswith("."):
        return True
    return name.endswith(EXCLUDED_SUFFIXES)


def normalise_paths(files: Dict[str, bytes]) -> Dict[str, bytes]:
    """
    Browsers upload a folder as paths like "jde-bulk-import/manifest.json".
    Strip a single shared top-level directory so manifest.json lands at the root.
    """
    cleaned = {}
    for path, data in files.items():
        rel = path.replace("\\", "/").lstrip("./")
        if not rel or rel.endswith("/") or should_skip(rel):
            continue
        cleaned[rel] = data
    if not cleaned:
        return cleaned
    if "manifest.json" in cleaned:
        return cleaned
    tops = {p.split("/")[0] for p in cleaned if "/" in p}
    if len(tops) == 1 and not any("/" not in p for p in cleaned):
        prefix = tops.pop() + "/"
        return {p[len(prefix):]: d for p, d in cleaned.items()}
    return cleaned


def files_from_zip(data: bytes) -> Dict[str, bytes]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise PackagingError("That upload is not a readable .zip archive.")
    out: Dict[str, bytes] = {}
    for info in archive.infolist():
        if info.is_dir():
            continue
        out[info.filename] = archive.read(info)
    return normalise_paths(out)


def files_from_directory(root: str) -> Dict[str, bytes]:
    root = os.path.abspath(os.path.expanduser(root))
    if not os.path.isdir(root):
        raise PackagingError(f"No such folder: {root}")
    out: Dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in EXCLUDED_DIRS and not d.startswith(".")]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if should_skip(rel):
                continue
            with open(full, "rb") as fh:
                out[rel] = fh.read()
    return normalise_paths(out)


def build_zip(files: Dict[str, bytes]) -> bytes:
    """Deterministic zip: sorted entries, fixed timestamps, so identical input hashes alike."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[path])
    return buf.getvalue()


# --------------------------------------------------------------------------
# CRX3 container
# --------------------------------------------------------------------------


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        out.append(chunk | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _field(number: int, payload: bytes) -> bytes:
    """Protobuf length-delimited field, hand-encoded so we need no protobuf runtime."""
    return bytes([(number << 3) | 2]) + _varint(len(payload)) + payload


def pack_crx(zip_data: bytes, key: rsa.RSAPrivateKey) -> bytes:
    der = public_key_der(key)
    crx_id = hashlib.sha256(der).digest()[:16]

    signed_header_data = _field(1, crx_id)  # SignedData.crx_id

    payload = (
        SIGNATURE_CONTEXT
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_data
    )
    signature = key.sign(payload, padding.PKCS1v15(), hashes.SHA256())

    proof = _field(1, der) + _field(2, signature)  # AsymmetricKeyProof
    header = _field(2, proof) + _field(5, signed_header_data)  # CrxFileHeader

    return (
        CRX_MAGIC
        + struct.pack("<I", CRX_VERSION)
        + struct.pack("<I", len(header))
        + header
        + zip_data
    )


def verify_crx(crx: bytes) -> dict:
    """Re-read a packed CRX and confirm the signature, so we never ship a broken file."""
    if crx[:4] != CRX_MAGIC:
        raise PackagingError("Not a CRX file (missing Cr24 magic).")
    version, header_len = struct.unpack("<II", crx[4:12])
    if version != 3:
        raise PackagingError(f"Unexpected CRX version {version}; expected 3.")
    header = crx[12:12 + header_len]
    zip_data = crx[12 + header_len:]

    # Walk the header fields we wrote.
    der = sig = signed_header_data = None
    pos = 0
    while pos < len(header):
        tag = header[pos]
        pos += 1
        num, wire = tag >> 3, tag & 7
        if wire != 2:
            raise PackagingError("Unsupported CRX header encoding.")
        length, shift = 0, 0
        while True:
            b = header[pos]
            pos += 1
            length |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        value = header[pos:pos + length]
        pos += length
        if num == 2:
            inner, ip = value, 0
            while ip < len(inner):
                t = inner[ip]
                ip += 1
                n = t >> 3
                ln, sh = 0, 0
                while True:
                    b = inner[ip]
                    ip += 1
                    ln |= (b & 0x7F) << sh
                    if not b & 0x80:
                        break
                    sh += 7
                v = inner[ip:ip + ln]
                ip += ln
                if n == 1:
                    der = v
                elif n == 2:
                    sig = v
        elif num == 5:
            signed_header_data = value

    if not (der and sig and signed_header_data):
        raise PackagingError("CRX header is incomplete.")

    payload = (
        SIGNATURE_CONTEXT
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_data
    )
    pub = serialization.load_der_public_key(der)
    pub.verify(sig, payload, padding.PKCS1v15(), hashes.SHA256())  # raises on mismatch

    zipfile.ZipFile(io.BytesIO(zip_data)).testzip()
    return {
        "extension_id": extension_id_from_der(der),
        "zip_bytes": len(zip_data),
        "total_bytes": len(crx),
    }


# --------------------------------------------------------------------------
# Update manifest and Intune values
# --------------------------------------------------------------------------


def build_update_xml(extension_id: str, crx_url: str, version: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">\n'
        f'  <app appid="{extension_id}">\n'
        f'    <updatecheck codebase="{crx_url}" version="{version}" />\n'
        "  </app>\n"
        "</gupdate>\n"
    )


def forcelist_value(extension_id: str, update_xml_url: str) -> str:
    """The single string Intune's ExtensionInstallForcelist expects."""
    return f"{extension_id};{update_xml_url}"


def check_urls(crx_url: str, update_xml_url: str) -> list[str]:
    """Catch the hosting mistakes that fail silently once the policy is live."""
    problems: list[str] = []
    for label, url in (("Package URL", crx_url), ("Update manifest URL", update_xml_url)):
        if not url:
            problems.append(f"{label} is empty.")
            continue
        low = url.lower()
        if not low.startswith("https://"):
            problems.append(f"{label} must start with https:// — browsers reject plain HTTP here.")
        if "sharepoint.com" in low or "-my.sharepoint" in low or "onedrive" in low:
            problems.append(
                f"{label} points at SharePoint or OneDrive. Those answer an unauthenticated "
                "fetch with a sign-in page, so the install fails silently. Use an internal IIS "
                "site or an anonymously readable Azure Blob container."
            )
        if "?" in url and ("sig=" in low or "sp=" in low or "se=" in low):
            problems.append(
                f"{label} carries what looks like a SAS token. When it expires, updates stop "
                "reaching every machine at once. Host the container with anonymous read instead."
            )
    if crx_url and not crx_url.lower().split("?")[0].endswith(".crx"):
        problems.append("Package URL does not end in .crx — double-check you pasted the right link.")
    if update_xml_url and not update_xml_url.lower().split("?")[0].endswith(".xml"):
        problems.append("Update manifest URL does not end in .xml — double-check the link.")
    return problems


def readme_text(ident: Identity, version: str, crx_url: str, update_xml_url: str,
                crx_name: str, new_key: bool) -> str:
    lines = [
        "JDE Bulk Import - Intune deployment values",
        "=" * 44,
        "",
        f"Extension ID   : {ident.extension_id}",
        f"Version        : {version}",
        f"Package URL    : {crx_url or '<not supplied>'}",
        f"Update manifest: {update_xml_url or '<not supplied>'}",
        "",
        "Intune -> Devices -> Configuration -> Microsoft Edge (or Chrome) settings catalog",
        "Setting: Control which extensions are installed silently / ExtensionInstallForcelist",
        "Value  :",
        f"  {forcelist_value(ident.extension_id, update_xml_url or 'https://REPLACE-ME/update.xml')}",
        "",
        "Files in this bundle",
        "--------------------",
        f"  {crx_name:<28} signed package - upload to your HTTPS location",
        "  update.xml                   upload beside the .crx",
        "  manifest.json                the patched manifest, with the key pinned",
        "  extension-key.pem            THE SIGNING KEY" if new_key else
        "  (no .pem included)           you supplied an existing key; keep using it",
        "",
        "Manifest key (top-level \"key\" property, already applied to manifest.json)",
        "------------------------------------------------------------------------",
        ident.manifest_key,
        "",
        "Next steps",
        "----------",
        "1. Store the .pem in a secrets vault or access-controlled share. Every future release",
        "   must be signed with this same key. Lose it and the extension gets a new identity:",
        "   the old copy keeps running as an orphan on every machine while the replacement",
        "   installs alongside it.",
        "2. Upload the .crx and update.xml to the HTTPS location. Confirm both download in a",
        "   private window on a test machine with no credential prompt.",
        "3. Create the device configuration profile with the force-install value above and",
        "   assign it to your pilot group before the full fleet.",
        "4. For the next release: bump version in manifest.json, run this tool again with the",
        "   SAME .pem, and replace both files at the same URLs. Browsers poll update.xml every",
        "   few hours and pick up the new version from there.",
    ]
    return "\n".join(lines) + "\n"


def build_bundle(crx: bytes, crx_name: str, update_xml: str, manifest: bytes,
                 pem: Optional[bytes], notes: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(crx_name, crx)
        zf.writestr("update.xml", update_xml)
        zf.writestr("manifest.json", manifest)
        zf.writestr("DEPLOYMENT-NOTES.txt", notes)
        if pem:
            zf.writestr("extension-key.pem", pem)
    return buf.getvalue()
