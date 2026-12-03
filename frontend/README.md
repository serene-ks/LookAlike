# PhishGuard / Lookalike SOC Engine – Threat Scanner

## Run (needs Node 18+)
    node server.js
Then open http://localhost:3000 (internet needed for Tailwind CDN + Google Fonts).

The server also exposes `GET /api/source?url=<url>` (fetches a page's HTML so the app can
inspect forms automatically) and `GET /api/image?url=<url>` (fetches logo/favicon images, 1 MB max,
image types only, for automatic logo detection). It blocks private/loopback/metadata
addresses (SSRF guard), limits size to 2 MB and time to 8 s, and binds to 127.0.0.1 only.
## ML logo verdict (optional, needs an API key)
Uploading a logo (Brand Intelligence → Run Logo Detection) also sends the image to a vision
model through `POST /api/ml/logo`, which returns brand, phishing likelihood, verdict and reasons.
Set your key before starting the server:

    ANTHROPIC_API_KEY=sk-ant-... node server.js        (Windows PowerShell: $env:ANTHROPIC_API_KEY="..."; node server.js)

Optional: `ANTHROPIC_MODEL` (default `claude-sonnet-5-5`). The key stays on the server and is never
sent to the browser. Uploaded images are sent to the model provider and each check costs API usage.
Without a key the local color/fingerprint check still works and the ML box says it is unavailable.

Opening `index.html` directly still works, but source fetching needs the server.

## Files
- `server.js` – static server + source-fetch API
- `css/base.css` – base styles
- `js/tailwind-config.js` – Tailwind theme (Kinetic Sentinel tokens)
- `js/scanner-modes.js` – scanner tab switching
- `js/engine.js` – URL heuristics + scan state
- `js/views.js` – result card and sidebar tab pages
- `js/nav.js` – navigation, Quick Scan modal, startup
- `js/actions.js` – analyst actions, menus, file import
- `js/source.js` – auto source fetch + form inspection (uses /api/source)
- `js/logo.js` – logo detection: manual upload + automatic from fetched pages (color signature, perceptual hash, official favicon comparison)
- `js/layout.js` – login screenshot layout analyzer
- `assets/` – images; `DESIGN.md` – design spec
