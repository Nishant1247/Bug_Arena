# BugArena Watch Mode — Phase W0 Diagnosis

Generated: 2026-11-27 (branch `upgrade/bugarena-agents`, HEAD `d617c4ad89cdc38429b1640e40b63d09a8ce9d1f`)

## 1. Existing Browser Launch Code & Window Mode

All existing browser launch call sites default to `headless=True`:

1. `src/bugarena/browser/cursor.py:283` (`BrowserCursor.launch`):
   - Signature defaults to `headless: bool = True`.
   - When `headless` is `True` (`cursor.py:311-312`), appends `--headless=new`.
   - Launch args (`cursor.py:299-313`):
     - `--user-data-dir={profile_dir}`
     - `--remote-debugging-port=0`
     - `--remote-debugging-address=127.0.0.1`
     - `--no-first-run`
     - `--no-default-browser-check`
     - `--disable-background-networking`
     - `--disable-extensions`
     - `--disable-sync`
     - `--disable-gpu`
     - `--headless=new` (if `headless`)
     - `about:blank`
   - Missing from launch: anti-throttling flags (`--disable-background-timer-throttling`, `--disable-renderer-backgrounding`, `--disable-backgrounding-occluded-windows`, `--disable-features=CalculateNativeWinOcclusion`, `--disable-ipc-flooding-protection`), `STARTUPINFO` `SW_SHOWNOACTIVATE`, multi-window tiling via `Browser.setWindowBounds`, and `Emulation.setFocusEmulationEnabled(true)`.
2. `src/bugarena/inspect/site_audit.py:87, 341`:
   - `start_and_run_round(..., headless: bool = True)` defaults to `headless=True`.
   - `inspect_panel` hardcodes `headless=True` (`site_audit.py:341`).
3. `src/bugarena/server.py:946, 964`:
   - `site_audit_start(..., headless: bool = True)` and `site_audit_round(..., headless: bool = True)` default to `headless=True`.
   - No `watch_mode` parameter exists anywhere in `server.py`, `questionnaire.py`, or `site_audit.py`.

## 2. Installed Browsers Detected on Host (`<repo-root>`)

Command: `.\.venv\Scripts\python.exe -B -c "from bugarena.browser import discover_browsers; print([b.model_dump() for b in discover_browsers(probe_versions=True) if b.found])"`

- **`chrome`**: `C:\\Users\\<user>\\AppData\Local\imput\Helium\Application\chrome.exe` — `Helium 0.22.4.1 (Chromium 158.0.8127.88)` *(Helium exposes a `chrome.exe` shim earlier on PATH)*
- **`brave`**: `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe` — `Brave Browser 158.1.100.59`
- **`helium`**: `found=False` automatically (`AppData\Local\imput\Helium\Application\chrome.exe` lacks `helium.exe`; user can override with `helium_path`)

## 3. Empirical Complaint Reproduction (Default Launch Visibility)

Calling `BrowserCursor.launch(browser_name=..., executable=...)` with current defaults (`headless=True`):

```text
DEFAULT_LAUNCH[chrome] headless=True pid=5768 visible_windows=[{'hwnd': 133038, 'title': ''}, {'hwnd': 788346, 'title': ''}]
DEFAULT_LAUNCH[brave] headless=True pid=14036 visible_windows=[{'hwnd': 67598, 'title': ''}, {'hwnd': 2033566, 'title': ''}]
```

Result: **Reproduced.** Both browsers launch in `--headless=new`; zero titled visible application windows appear on the desktop (only untitled hidden Chromium helper HWNDs).

## 4. Empirical Covered-Window Throttling & `SW_SHOWNOACTIVATE` Benchmark

Using a local `100ms` `setInterval` test page (`2.5s` measurement window = `25` expected ticks) with a second maximized window covering the audited window and Windows `STARTUPINFO` `wShowWindow = 4` (`SW_SHOWNOACTIVATE`):

| Browser | Mode / Flags | Ticks (`2.5s`) | `document.visibilityState` (Before -> Covered) | Focus Stolen at Launch (`fg_before != fg_after`) | Titled Top-Level Window |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `chrome` (Helium `0.22.4.1`) | Baseline headed (no anti-throttle flags) | `5/25 (20%)` | `visible -> hidden` | `False` | `127.0.0.1:... - Helium` |
| `chrome` (Helium `0.22.4.1`) | All 5 anti-throttle flags | `25/25 (100%)` | `visible -> visible` | `False` | `127.0.0.1:... - Helium` |
| `chrome` (Helium `0.22.4.1`) | 4 anti-throttle flags (excl. `CalculateNativeWinOcclusion`) | `25/25 (100%)` | `visible -> visible` | `False` | `127.0.0.1:... - Helium` |
| `brave` (`158.1.100.59`) | Baseline headed (no anti-throttle flags) | `3/25 (12%)` | `visible -> hidden` | `False` | `127.0.0.1:... - Brave` |
| `brave` (`158.1.100.59`) | All 5 anti-throttle flags | `26/25 (104%)` | `visible -> visible` | `False` | `127.0.0.1:... - Brave` |
| `brave` (`158.1.100.59`) | 4 anti-throttle flags (excl. `CalculateNativeWinOcclusion`) | `25/25 (100%)` | `visible -> visible` | `False` | `127.0.0.1:... - Brave` |

Observations:
- Without anti-throttling flags, covering the headed window flips `document.visibilityState` to `hidden` and drops `setInterval` execution to **12%–20%** (`3/25` Brave, `5/25` Helium).
- With the 5 anti-throttling flags, both installed Chromium 158 engines accept all 5 flags cleanly, keep `document.visibilityState == "visible"` while covered, and sustain **100%–104%** (`25/25`–`26/25`) timer throughput.
- Starting with `STARTF_USESHOWWINDOW` + `SW_SHOWNOACTIVATE` (`4`) kept the Windows foreground window unchanged (`fg_changed=False`) across all 6 test launches on this host.

## 5. Baseline Test Suite & Environment Stack

- `ruff check src tests scripts`: `All checks passed!` (`0` issues)
- `.\.venv\Scripts\python.exe -B -m pytest -q -m "not browser" --tb=short`: **`162 passed, 4 deselected in 138.22s (0:02:18)`**
- Installed HTTP stack in `.venv`: `starlette 1.10.0`, `uvicorn 0.54.0` (bundled with `mcp 2.3.0`), `httpx 0.28.1`, `pydantic 2.14.3`. (`playwright`, `websockets`, `psutil` are not installed; Watch Mode uses stdlib CDP/WebSocket + Starlette/Uvicorn or stdlib HTTP with SSE cleanly without adding new dependencies.)
