# Design system rules — SOC Platform (idps_project_v2)

## Product
Security Operations Center platform for analysts. Priorities: speed of triage,
information density, trust, zero visual noise. Interface in French.

## Visual direction
- Dark-first UI (near-black backgrounds, CSS variables --bg, --bg-surface, --bg-card,
  NOT pure #000). Light theme optional.
- Inspiration: Linear, Datadog, Vercel dashboard, CrowdStrike Falcon.
- Fonts: system-ui / -apple-system / BlinkMacSystemFont / "Segoe UI" / Roboto / sans-serif
  for UI; JetBrains Mono or ui-monospace for logs, IPs, hashes, timestamps.
- Severity colors (consistent everywhere):
  critical = #ef4444, high = #f97316, medium = #f59e0b, low = #3b82f6, info = #38bdf8.
- 1px subtle borders (var(--border)), soft glows only on critical alerts,
  no heavy shadows.
- Spacing scale: 4px / 8px base. No magic numbers.

## Stack rules (current project stack — do not migrate without asking)
- React 18 + Vite.
- CSS custom properties in frontend/src/index.css (--bg, --bg-surface, --bg-card,
  --bg-hover, --border, --border-focus, --text, --text-muted, --text-dim,
  --accent, --accent-hover, --ok, --warn, --critical, --info, --radius,
  --radius-sm, --transition).
- Chart.js via react-chartjs-2 (registered in main.jsx). Do not switch to Recharts
  without asking.
- lucide-react for icons.
- Animations: max 300ms, ease-out, respect prefers-reduced-motion. No animation
  that distracts from reading data. Chart animation duration: 0 on load.
- No new dependency without asking first.

## Quality bar
- Consistent 4/8px spacing scale.
- Every component has loading, empty, and error states.
- Accessible: contrast AA, keyboard navigation, focus rings.
- Card backgrounds: translucent (backdrop-filter: blur()) on dark theme where
  appropriate (Apple-style).
- Headings: tight tracking (-0.02em), system typography, body close to 0 tracking.
- French language only.

## Files in scope
frontend/src/index.css
frontend/src/components/Layout.jsx
frontend/src/components/Traffic.jsx
frontend/src/components/Sensors.jsx
frontend/src/components/Rules.jsx
frontend/src/components/Events.jsx
frontend/src/components/Overview.jsx (to be removed — replaced by Traffic)
frontend/src/App.jsx
frontend/src/api.js
