# TrueShield Intelligence — CSP prototype

A local defensive scanning prototype for SMS/email text, URLs, TXT, PDF, DOCX, JPG/PNG/WEBP images and APK archives.

## Requirements
- Node.js 18 or newer
- npm
- Internet connection for first-time dependency installation and OCR language data

## Quick start
Install Node.js 18+ once (https://nodejs.org), extract this folder, open a terminal **in this folder** and run:

```bash
npm run dev
```

The first run installs all backend and frontend packages automatically (internet needed), then starts both. Open **http://localhost:5173**.

Other commands (all from this folder):
- `npm start` - builds the site and serves everything on one port: http://localhost:5000 (Windows: double-click `start.bat`)
- `npm run install:all` - only install dependencies
- `npm test` - run the backend tests

## Notes
- Health check: http://localhost:5000/api/health
- Image OCR downloads English language data the first time it is used, so internet is needed once. Without it, images return a "needs manual review" result.
- Max upload size: `MAX_FILE_MB` in `backend/.env` (default 10). `.env` is created automatically.
- `FRONTEND_ORIGIN` in `backend/.env` accepts a comma-separated list of allowed origins (only needed if hosted elsewhere).

## Detection endpoints
- `POST /api/scan/text` JSON: `{"text":"...","type":"sms"}` or type `email`
- `POST /api/scan/url` JSON: `{"url":"https://example.com"}`
- `POST /api/scan/file` multipart form field named `file`

## Important limitations
This is an educational prototype, not a certified antivirus product. Text and URL checks are heuristic rules. The prototype does not perform live reputation lookups, deep PDF active-content analysis, full Android binary-manifest decoding, or comprehensive malware detection. APK files are inspected as archives and never executed. OCR reads English text only by default. A SAFE verdict means only that configured checks did not find indicators; it does not prove a file or message is safe.

For public deployment: add authentication, private storage controls, malware-scanning infrastructure, strict file isolation, audit logging, HTTPS, privacy notice and rate limiting. Do not upload private files to third-party scanning services without informed consent.