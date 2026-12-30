# PluginGuard — UI & Visual Design Specification (Unslop)

> Derived strictly from **unslop** by Damir Sokolovsky ([@heydamir](https://x.com/heydamir), CC BY 4.0).
> Goal: craft a forensic desktop security console that looks like a precision instrument — zero AI-slop, zero template look, immediately clear to any developer *why* a plugin is safe or dangerous.

---

## 1. Five-Line Direction

- **Product:** Local security inspector, silent-update diff watcher, and reversible quarantine vault for IDE extensions, AI agent plugins, skills, and workspace hooks.
- **Character:** `forensic, exact, calm`.
- **World:** Archival evidence room and precision calibration bench — quiet graphite surfaces, crisp monospace coordinates, steel-cold hairlines; color appears only where real evidence or risk exists.
- **Moments (max 2 rich focal points):**
  1. **Forensic Code & Unicode X-Ray Panel** — displays exact offending lines with an inline `Reveal hidden / Decode payload` toggle that unfolds invisible `U+E0000` Tag smuggling or Base64 strings directly beside the raw code, paired with a high-contrast **Capability Diff Strip** (`+ SHELL_EXEC`, `+ webhook.site`).
  2. **Ecosystem Integrity Bar** on Overview — one wide, calm horizontal breakdown of installed artifacts by trust grade (`A`–`F`) next to a compact **Active Drift & Alerts** queue (never two equal charts side by side).
- **Signature:** Compact monospace **Integrity Seal + 5-Slot Capability Strip** (`e4c9a1  [FS · NET · SH · ENV · HK]`) used consistently in artifact rows, inspector header, and diff cards, plus crisp keyboard keycaps (`/` `Q` `A` `D`).

---

## 2. Design Tokens (Graphite Ramp + Single Steel Accent)

### Colors (Dark-First Console)
```css
:root {
  /* Neutral Graphite Ramp (surfaces stay purely neutral) */
  --bg-sidebar: #0f0f10;
  --bg-page:    #141415;
  --bg-card:    #19191b;
  --bg-raised:  #232325;
  --bg-code:    #111113;

  /* Hairlines (never neon borders) */
  --hairline:        rgba(237, 237, 237, 0.08);
  --hairline-strong: rgba(237, 237, 237, 0.14);

  /* Strictly 3 Text Roles */
  --text-primary:   #ededed;
  --text-secondary: #a1a1a6;
  --text-muted:     #85858b;

  /* Single Accent (used sparingly: active filter, selection, focal data series) */
  --accent-steel: #58a6ff; /* 4.5:1+ contrast on dark; never used as neon glow */

  /* Semantic Only (toned down to sit inside graphite) */
  --sem-ok:     #4cc38a;
  --sem-warn:   #e8a23b;
  --sem-danger: #e5484d;

  /* Type */
  --sans: "Geist", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --mono: "JetBrains Mono", "Cascadia Mono", ui-monospace, SFMono-Regular, Consolas, monospace;

  /* Motion (single ease-out curve; transform/opacity/color only) */
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
  --dur-fast: 150ms;
  --dur-med:  220ms;
  --dur-in:   320ms;

  /* Nested Radii (inner = outer - padding, >= 4px) */
  --r-tag:     5px;
  --r-control: 8px;
  --r-card:    14px;
  --r-modal:   16px;
}
```

### Spacing & Layout Grid
- **Strict 4px scale:** `4, 8, 12, 16, 20, 24, 32, 48`. Never odd pixel nudges.
- **App Shell:** Fixed left sidebar `240px`, sticky top bar `56px`, fluid main canvas capped at `1480px`, page padding `24px` (`32px` on wide screens).
- **Navigation rows:** `34px` height, `2px` gap, `16px` Lucide icon in a fixed `20px` box + `10px` gap to label. Section labels (`Monitor`, `Ecosystems`): sentence case, `24px` top margin, `8px` bottom margin.
- **Primary Button on Dark:** `#ededed` background, `#141415` text, `34px` height, `0 14px` padding, `8px` radius, subtle top bevel `inset 0 1px 0 rgba(255,255,255,0.12)`.
- **Secondary Button:** `#232325` background, `1px solid var(--hairline)`, `#ededed` text.
- **Danger Button (Quarantine):** transparent or `#232325` with `1px solid rgba(229,72,77,0.35)` and `#e5484d` text — never glowing red.

### Typography
- Weights strictly `400` and `500` (`600` only for logo wordmark / Grade letter). **No `700`–`900`.**
- Sentence case everywhere (`Overview`, `Silent updates`, `Quarantine vault`, `Watched ecosystems`). **Zero uppercase tracked labels.**
- All counts, scores, line numbers, hashes, file sizes use `font-family: var(--mono); font-variant-numeric: tabular-nums;`.
- Zero italics for emphasis; zero negative letter-spacing on text `< 16px`.

### Icons
- **Single icon set:** Inline Lucide SVGs (`16px`, `stroke-width="1.5"`, `stroke="currentColor"`).
- Icons inherit `--text-secondary` or `--text-muted` — never individual rainbow colors.
- **Zero emojis anywhere in the interface.** Status uses quiet `6px` semantic dots or plain mono labels.

---

## 3. Screens & Information Architecture

### Sidebar (`240px`, `#0f0f10`)
1. **Brand header (`56px`):** Flat solid-color geometric shield mark (16px) + `PluginGuard` (`16px`, `500`) + collapse sidebar toggle.
2. **Search input:** `Search` placeholder + `/` keycap (`34px` height).
3. **Group `Monitor`:**
   - `Overview`
   - `Plugins & skills` (total count, quiet mono right-aligned)
   - `Update drift` (amber/red count when > 0)
   - `Quarantine` (count when > 0)
   - `Audit log`
4. **Group `Ecosystems`** (live discovered list; click filters `Plugins & skills` directly):
   - Status dot (green = all clean, amber = drift/warn, red = critical) + Name (`VS Code`, `Cursor`, `Windsurf`, `Antigravity`, `Claude Code`, `Codex`, `OpenCode`) + artifact count in mono.
5. **Footer (`48px`):** Live watcher status dot + `127.0.0.1:4041` mono + watcher pause toggle icon + bell mute icon.

### Top Bar (`56px`)
- Left: current view breadcrumb (`Overview`, `Update drift`, etc.) + subtle watcher badge (`Watching · 5s`).
- Right: **1 secondary action** (`Scan file / repo`) + **1 primary action** (`Scan all`). (On empty/demo state, quiet link `Run red-team demo`).

### View 1: `Overview`
1. **Page header:** Title `Plugin integrity` + quiet subtitle (`8 ecosystems · last scan 14s ago`).
2. **Stat Row (4 compact equal-height cards — numbers only, NO sparklines/icons inside):**
   - `Installed artifacts` (`42` · `6 ecosystems active`)
   - `Flagged threats` (`2` · `1 critical · 1 high`)
   - `Silent updates` (`1` · `1 capability escalation`)
   - `Quarantined` (`3` · `reversible snapshots kept`)
3. **Main Asymmetric Row (2/3 + 1/3 split):**
   - **Left (65%): `Trust distribution & capability exposure`** — one clean horizontal segmented bar (`A` clean neutral/green, `B–C` muted, `D–F` danger) + ranked horizontal list of top capabilities observed (`Network outbound`, `Shell execution`, `Env access`, `Sensitive file read`) showing exact artifact count with thin hairline track bars.
   - **Right (35%): `Needs attention`** — compact actionable queue of up to 4 Critical/Drifted items. Each item shows plugin name, short reason (`Added SHELL_EXEC in v1.0.1`), and instant buttons: `Inspect` + `Quarantine Q`.
4. **Bottom Table: `Recent activity`** — crisp 5-column table (`Time`, `Event`, `Ecosystem`, `Artifact`, `Detail`) with clean row hover and click-to-inspect.

### View 2: `Plugins & skills` (Master Table + Forensic Inspector Drawer)
- Filter tabs: `All`, `Critical & High`, `Drifted`, `Unpinned`, `Verified` + sort by `Risk score` / `Name` / `Updated`.
- Table columns: `Grade` (quiet square badge `A`–`F`, 24x24, 5px radius), `Artifact` (name + publisher/path secondary line), `Ecosystem`, `Capabilities` (**Signature 5-slot strip**: `FS · NET · SH · ENV · HK` with active slots lit cleanly), `Pin` (`e4c9a1` mono + state dot), `Action`.
- **Click any row → Right-side `Forensic Inspector Drawer` (`560px` wide, slides `8px` + fade `220ms`):**
  1. **Header:** Artifact name, version, ecosystem, Grade + Score (`94 / 100`), SHA-256 prefix, and primary action bar: `Quarantine Q` / `Approve & pin A` / `Rollback` (if snapshot exists).
  2. **Capability Matrix:** Clean 2-column grid showing each detected capability + collapsible list of **all external domains/IPs** found in the plugin's code.
  3. **Findings with Forensic Code & Unicode X-Ray (The Hero Moment):**
     - Each finding card shows: severity dot + `Title` + `RuleID` mono + relative `file:line`.
     - **Embedded Code Block (`#111113`):** exact `+/- 3` lines with line numbers in muted mono and the exact offending line highlighted (`rgba(229,72,77,0.12)` + `2px` left red bar).
     - **X-Ray Toggle (`Show decoded payload` / `Reveal invisible Unicode`):** when `DecodedPayload` or `RawCodepoints` is present, displays a second cleanly framed inset panel showing the **hidden decoded ASCII command** in plaintext so the user sees with their own eyes what the attacker hid.
     - One-line plain remediation sentence.

### View 3: `Update drift`
- Shows all `drifted` and `tampered` artifacts (inspired by MCP-Guard's Rug Pull diff view, elevated for plugins).
- Top summary strip per card: `Pinned v1.0.0 (3e4ccb)` → `Observed v1.0.1 (46d170)` (or red `Tampered in-place` tag if version did not change).
- **Capability Delta row:** `+ SHELL_EXEC`, `+ ENV_ACCESS`, `+ webhook.site` highlighted cleanly.
- **Unified Code Diff:** clean monospace `+`/`-` diff of modified files with `Approve update A`, `Rollback to v1.0.0`, and `Quarantine Q`.

### View 4: `Quarantine`
- Lists safely isolated plugins/hooks with original path, timestamp, reason, and 1-click `Restore` or `Delete permanently` (with inline confirmation, no browser `alert()`).

### Modal: `Inspect file or repo`
- Drag-and-drop `.vsix` / `.zip` file OR enter local folder path (e.g. a freshly cloned GitHub repo) OR click `Run 5-scenario red-team demo`.
- Renders instant inline forensic findings without modifying the target folder, plus button `Sanitize / Quarantine threats`.

---

## 4. Strict Anti-Slop Checklist (Mandatory Verification in Phase 3 & 5)

- [ ] Zero purple/blue/pink gradients, gradient text, glows, colored shadows, or decorative blobs.
- [ ] Zero emojis anywhere in HTML/JS/CSS; only Lucide `16px` `stroke-width="1.5"` SVGs.
- [ ] Every spacing value on the 4px grid; all sidebar rows identical height & icon alignment.
- [ ] Sentence case everywhere; zero `text-transform: uppercase` with wide tracking.
- [ ] Weights `400`–`500` (`600` rare); zero `700`–`900`; all numbers `tabular-nums`.
- [ ] Zero exclamation marks, zero hype words (`supercharge`, `AI-powered`, `magic`), zero greeting headlines.
- [ ] Stat cards contain only label + big figure + comparison meta (no mini-charts/sparklines/icons).
- [ ] Single easing curve `cubic-bezier(0.22, 1, 0.36, 1)`; zero `animate-pulse`, zero `transition-all`, zero `hover:scale`.
- [ ] Keyboard navigation works (`/` search, `Esc` close drawer/modal, `Q` quarantine, `A` approve, visible `:focus-visible` ring).
- [ ] Template check: swapping the title for another product fails immediately because the Capability Strip, Forensic X-Ray decoder, and Update Drift diff belong uniquely to PluginGuard.
