# CyberShield AI — Frontend

React 18 + TypeScript + Vite analyst console for the CyberShield AI backend.

## Run locally

```powershell
# Terminal 1 — backend (from the repository root)
cd backend
python -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — frontend
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173. The dev server proxies `/api` and `/health` to
`http://127.0.0.1:8000`, so no extra configuration is required.

## Scripts

| Command | Purpose |
| --- | --- |
| `npm run dev` | Vite dev server with hot reload |
| `npm run build` | Type-check (`tsc -b`) and produce `dist/` |
| `npm run preview` | Serve the production build locally |
| `npm run typecheck` | Type-check without emitting files |

## Structure

```
src/
  api/          typed API client and response types
  components/   Layout, badges, loading/error/empty states
  lib/          formatting helpers and the useAsync data hook
  pages/        Dashboard, Events, Incidents, IncidentDetail, Rules
  App.tsx       routes
  index.css     design tokens and all component styles
```

## Theme

The UI uses a light “analyst console” theme: warm paper surfaces, ink text, and
burgundy/rust accents with olive and gold chart series. Every colour is defined
once as a CSS custom property at the top of `src/index.css`; chart series and
severity colours live near the top of `src/pages/Dashboard.tsx`.

## Pointing at another API

Set `VITE_API_BASE_URL` before building:

```powershell
$env:VITE_API_BASE_URL = "http://127.0.0.1:8000"
npm run build
```

When unset, the app uses same-origin requests (the Vite proxy during development).
