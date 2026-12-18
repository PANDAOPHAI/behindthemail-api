# BehindTheMail — Full-Stack Email OSINT Platform

Real-time passive reverse email lookup & digital footprint intelligence powered by FastAPI, Server-Sent Events (SSE), **Holehe (120+ platforms)**, **GHunt (optional Google/Gaia enrichment)**, Microsoft/Teams account typing, GitHub commit & event correlation, GitLab, Gravatar, Duolingo, Proton/OpenPGP keyservers, XposedOrNot data breaches, and DNS/MX/SPF/DMARC/Website metadata.

## Deploy on Render.com
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn app:app --host 0.0.0.0 --port $PORT`
- **Optional Env Vars:**
  - `GHUNT_CREDS_JSON`: Base64 or raw JSON of `ghunt` credentials to enable live Google Gaia ID, Maps Reviews, and Last Active lookups.
  - `GEMINI_API_KEY`: Optional Gemini API key for AI-authored intelligence briefs.
  - `HIBP_API_KEY`: Optional Have I Been Pwned key.
