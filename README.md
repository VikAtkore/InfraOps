# JDE Extension Packager

This project is a local Flask-based packaging and deployment toolkit for a Chrome/Edge extension. It helps an internal team prepare, sign, verify, and publish browser extensions for managed-device rollout without requiring manual PowerShell or browser workarounds.

In practical terms, this codebase does five major things:

1. Packages an extension folder into a valid CRX3 file.
2. Derives and pins the stable extension identity into the manifest.
3. Builds and validates the update.xml manifest used by Chrome/Edge.
4. Checks whether the hosted package and update URL are actually reachable and suitable for non-interactive managed-device installs.
5. Provides a Vibe Code admin workflow for managing project upload targets, developer keys, and audit logs.

The app is intentionally designed to be run locally on a workstation and to remain simple, deterministic, and safe for deployment prep work.

## What this project is for

This repo was built for a JDE Bulk Import extension deployment workflow. The goal is to make sure an extension can be signed, published, and installed on managed devices without silent failures. In the browser extension world, the most common problems are:

- the extension ID changes whenever a new key is used
- the extension is repackaged without the key pinned to the manifest
- the hosting URL returns HTML instead of a CRX or XML file
- the update manifest points at a URL that requires sign-in
- Intune is configured with the wrong force-install value

This project exists to catch those risks before the policy is pushed out.

## Application architecture

### Flask app
The Flask app in [app.py](app.py) provides the UI and endpoints for:

- the Extension Packager workflow
- the extension ID lookup helper
- the hosting verification tool
- the Vibe Code project management console
- the admin authentication area
- file download endpoints for generated artifacts

The app also includes deployment-prefix support so it works behind reverse proxies that host it under a sub-path such as `/apps/infraops` instead of `/`.

### Core packaging library
The file [crxtools.py](crxtools.py) contains the crypto and packaging logic. It does not depend on Flask, so it can be imported into other scripts or automation if needed.

## Main features

### 1. DRY packaging workflow
The main UI takes an extension folder and packages it as a CRX3 file. The user can provide the folder by:

- selecting it directly from disk
- uploading a ZIP archive
- typing the folder path on the local machine

The tool sanitizes the input, removes problematic files, normalizes folder structure, and packages a clean archive ready for signing.

### 2. Generate a signing key when needed
On the first build, the app generates a new 2048-bit RSA private key if the user leaves the PEM field empty.

On subsequent releases, the same PEM must be supplied. That ensures the browser extension keeps the same identity across updates. If a different key is used later, the extension ID changes and the update process breaks cleanly.

### 3. Pin the identity into the manifest
The app derives the extension ID from the public key and converts it into the Base64 key value used in the manifest top-level `"key"` property.

This is critical because Chromium-based browsers identify an extension by the public key, not just by the app ID string. The tool injects the key into `manifest.json` before creating the package.

### 4. Re-read and verify the generated CRX
After building the CRX, the app verifies the generated file by re-reading the CRX structure and checking the signature. It does not trust the output blindly.

If the package fails verification, the app refuses to hand it over.

### 5. Build update.xml and Intune force-install value
The tool generates:

- `update.xml` for browser update checks
- the `ExtensionInstallForcelist` string expected by Intune
- deployment notes describing package URLs and installation values

This is designed for managed browser deployment scenarios where the extension must be silently installed and updated without interaction.

### 6. Check hosting before deployment
The app includes a hosting validation step that performs a no-authentication fetch to the .crx and update.xml URLs. This simulates what a managed browser sees.

It flags common problems such as:

- SharePoint or OneDrive URLs that answer with sign-in pages
- SAS tokens that can expire unexpectedly
- plain HTTP instead of HTTPS
- HTML responses where a binary or XML file is expected
- redirects that change the final destination unexpectedly

This step is especially important because silent failures are common in managed environments.

### 7. Extension ID lookup for existing keys
The app can accept:

- a `.pem` file
- a base64 `key` value from an existing manifest

It then reports the extension ID that key produces. This supports auditing and troubleshooting when a deployed extension must be matched to a known private key.

### 8. Files are downloaded as a ready-to-share bundle
When a build succeeds, the app creates a ZIP bundle containing:

- the signed CRX file
- `update.xml`
- `manifest.json`
- `DEPLOYMENT-NOTES.txt`
- the private key PEM when a new key was generated

This gives the operator everything needed to deploy and support the extension without hunting through files later.

## Vibe Code workflow

This project also includes a second major feature set for project-based upload management.

### Vibe Code project registry
The app has a project registry that stores:

- developer name
- project name
- target folder
- secret key
- enabled status
- timestamps

The project data is stored in SQLite using a local database file.

### Upload capability
Users can select a project and upload files or folders into the project’s configured target directory. The app validates and sanitizes file names to block traversal and unsafe paths.

This prevents uploads from writing outside the configured target folder.

### Admin console
The app includes an admin page that:

- authenticates with a password
- adds new projects
- generates new secret keys
- toggles project enablement
- removes projects
- shows an audit log of uploads

The admin page is a local management console and is not intended for public exposure.

### Audit log
Every upload is written to a SQLite audit log with:

- timestamp
- project name
- developer name
- file count
- filenames
- optional note

This makes it possible to review what was deployed and by whom.

## Reverse-proxy / deployment-prefix support

The app is explicitly designed to survive hosting behind a reverse proxy with a path prefix such as:

- `/apps/infraops`

This matters because browsers, links, form submissions, and JavaScript fetch calls must not hardcode `/` root paths when the app is mounted under a sub-path.

The Flask app uses:

- `ProxyFix` from Werkzeug
- forwarded-header awareness
- `APPLICATION_ROOT` support
- `url_for()` in templates whenever possible
- JS-generated URLs using request script root when needed

This makes the app work correctly when a proxy is serving it under a prefix while still preserving local execution at `http://127.0.0.1:5000/`.

## Security and operational notes

This project is intentionally local-first and does not expose itself broadly. Some key security characteristics are:

- local-only binding by default
- build artifacts kept in memory with a TTL
- private keys not stored on disk by the server during normal operation
- upload path sanitization to prevent directory traversal
- no secret leakage in the app UI beyond the project’s configured data

That said, the app does intentionally allow the user to download a `.pem` file to the browser. That is required for extension signing, but the operator should move it into a vault or protected share immediately after download.

## Release workflow

A typical release workflow looks like this:

1. Build the extension folder with the app.
2. Keep the same PEM file across all future releases.
3. Let the app inject the key into the manifest and create the CRX.
4. Verify the file and confirm the hosting URLs are reachable.
5. Upload the CRX and update.xml to the HTTPS hosting location.
6. Use the generated Intune force-install value in the managed browser policy.
7. For the next release, bump the extension version and repeat the build using the same key.

This keeps the browser identity stable while allowing updates to be delivered through the update.xml location.

## Project structure

- [app.py](app.py) – Flask routes, UI rendering, project management, admin flows, download endpoints
- [crxtools.py](crxtools.py) – crypto and packaging engine for CRX generation, manifest updates, and validation
- [templates/index.html](templates/index.html) – main extension packaging UI
- [templates/manage_tasks.html](templates/manage_tasks.html) – landing page for tool selection
- [templates/vibe_code.html](templates/vibe_code.html) – project upload interface
- [templates/vibe_admin.html](templates/vibe_admin.html) – admin console for project registry and audit
- [tests/test_deployment_prefix.py](tests/test_deployment_prefix.py) – reverse-proxy deployment prefix regression tests
- [requirements.txt](requirements.txt) – Python dependencies
- [run.bat](run.bat) and [run.sh](run.sh) – local startup helpers
- [projects_storage](projects_storage) – default area for project-managed storage

## Requirements

This app requires Python 3.9+ and the packages in [requirements.txt](requirements.txt):

- Flask
- cryptography

## Running locally

### Windows
Double-click [run.bat](run.bat) or run this in a shell:

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python app.py
```

### macOS / Linux

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./.venv/bin/python app.py
```

Then open:

- http://127.0.0.1:5000/

The app binds to localhost by default and is meant for local management workflows rather than public Internet access.

## Operational runbook

This section is for running the application in an actual environment behind a reverse proxy and then pushing the extension to managed devices.

### 1. Reverse proxy deployment under a prefix

The app supports being hosted under a URL prefix such as `/apps/infraops`. This is important when the application is exposed through a reverse-proxy layer instead of directly at `/`.

Example layout:

- Local app: `http://127.0.0.1:5000/`
- Reverse-proxy URL: `http://ushars19mog1:8080/apps/infraops/`

The Flask app uses forwarded proxy headers and `url_for()` so links, redirects, and JS fetches remain on the same prefix.

Common reverse-proxy settings:

#### NGINX example

```nginx
location /apps/infraops/ {
    proxy_pass http://127.0.0.1:5000/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /apps/infraops;
    proxy_set_header X-Forwarded-Host $host;
}
```

Important notes:

- The proxy must preserve the original request prefix.
- The app will automatically respect the forwarded prefix when the proxy sends headers.
- Do not hardcode `/packager` or `/build` in downstream integrations when the app is hosted under a subpath.

#### IIS / ARR / reverse-proxy equivalents

The same principle applies: ensure the original URL path is preserved and forwarded as the request path, not rewritten to `/`.

### 2. Running behind a prefix with Flask

The app reads the proxied path and generates URLs relative to the active script root. This means it works properly when served at:

- `/`
- `/apps/infraops`
- `/apps/infraops/`

The generated links continue to hit the correct endpoints even when the app is mounted under a prefix.

### 3. Browser and extension deployment values

The app produces the exact deployment values required by the browser policy:

- package URL (`.crx`)
- update manifest URL (`update.xml`)
- extension ID
- Intune `ExtensionInstallForcelist` value

Example value format:

```text
<extension-id>;<update-xml-url>
```

This value is generated by the app and should be copied into the Intune policy for the browser configuration profile.

### 4. Intune policy setup

In Microsoft Intune:

1. Open the browser configuration profile for Edge or Chrome.
2. Configure the setting:
   - `Control which extensions are installed silently`
   - or `ExtensionInstallForcelist`
3. Paste the generated force-install value.
4. Assign it to the pilot group first.
5. Validate that the browser receives the package and update manifest without sign-in prompts.

The app’s `DEPLOYMENT-NOTES.txt` output contains the generated values for that specific build.

### 5. Production deployment checklist

Before pushing a new extension version:

- confirm the `.pem` is the same as the previous release
- confirm the extension version in `manifest.json` is bumped
- confirm the `.crx` URL and `update.xml` URL are HTTPS and anonymous
- confirm the update URL does not require sign-in
- confirm the package responds with a valid CRX payload, not HTML
- confirm the Intune force-install value matches the build output
- confirm the app is served behind the proxy with the correct prefix path

### 6. Common production failures

The app is designed to catch these before they hit the fleet:

- the same extension gets a new identity because a new key was used
- the update manifest URL resolves to a login page
- the CRX URL is a SharePoint link that returns HTML
- the package URL is wrong, expired, or accessible only with credentials
- the update manifest is hosted under a different path than the Intune policy expects

### 7. Operational guidance

For reliable production use:

- store the signing key in a secure vault or controlled share
- keep a copy of the generated deployment notes for each release
- test the package URL and update URL in a clean browser context with no user session
- validate the `ExtensionInstallForcelist` value before broad rollout
- keep the reverse-proxy prefix stable and documented

## Summary

This codebase does more than package an extension. It is an internal toolkit for the full lifecycle of a managed browser extension deployment:

- package creation
- key management
- identity control
- browser update manifest creation
- deployment validation
- project-based upload management
- admin tracking and audit logging

It is built to reduce the chance of silent deployment failures in a managed-device environment while keeping the workflow local, deterministic, and easy to operate.
