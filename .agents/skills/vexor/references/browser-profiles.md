# Browser profiles, isolation, and proxy attribution

This reference explains how Vexor launches and isolates Chromium-family browsers. Read it when a task needs authenticated sessions, stable identities, concurrent browsers, profile switching, or browser diagnostics.

## Core model

Vexor manages headless Chromium processes through CDP. The human sees the live page only through the Vexor Browsers viewport; the AI controls the same process through MCP, CLI, or REST.

Each managed browser has:

- a browser ID (`b1`, `b2`, ...);
- its own Chromium process;
- its own ephemeral proxy port;
- its own CDP port;
- a logical profile (`data_dir`);
- a runtime profile (`runtime_dir`), which is usually the same as `data_dir`;
- an `isolated` flag explaining whether the runtime profile is a temporary copy.

Every request from that browser is routed through its dedicated `mitmdump` listen port and tagged with `browser:<id>` in HTTP History. Localhost and loopback traffic is also routed through Vexor (`--proxy-bypass-list=<-loopback>`); do not assume loopback is excluded.

## Project profiles versus explicit directories

A `data_dir` is resolved before launch:

- omitted: `<project>/browsers/<new-browser-id>-<engine-instance>`, an automatic, non-reused profile;
- a single relative name such as `admin` or `user-a`: `<project>/browsers/admin`;
- an absolute path or any path containing `/` or `\`: used as the filesystem profile path.

Prefer named project profiles for work that must persist cookies and logins across launches. Use an explicit external directory only when the task intentionally targets a separate profile store. Never point Vexor at the human's personal Chrome profile.

The GUI exposes profiles such as `default`, `admin`, and `user-b`. Switching a profile through `vexor_browser_change_data_dir` stops and relaunches the browser with the same browser ID and proxy port. Tabs, page state, and in-memory logins can be lost because the new profile has different storage.

## Chromium's single-writer rule

A Chromium `user-data-dir` is protected by a process singleton lock. Two Chromium processes cannot safely write the same profile concurrently; the second process commonly exits with status `21` before opening its DevTools endpoint.

Vexor therefore allows two browsers to request the same logical `data_dir`:

1. the first browser uses the profile directly;
2. a concurrent browser receives a temporary profile snapshot in `runtime_dir`, with `isolated:true`;
3. the snapshot excludes `SingletonLock`, `SingletonSocket`, `SingletonCookie`, `DevToolsActivePort`, lock files, and disposable caches;
4. the isolated browser is removed when that browser stops.

An isolated copy starts from the profile state that existed when it was copied. Changes made by the isolated browser are **not merged back** into the original profile. If two browsers must observe one live identity, use one browser and multiple tabs; do not rely on isolated copies as a synchronization mechanism.

The same fallback is used when Chrome exits with status `21` because another Vexor manager or an external Chrome process already holds the profile. Vexor retries once with a temporary snapshot. If copying fails, the original launch error is returned with profile-conflict context.

## Inspecting profile state

`BrowserInfo` exposes:

- `data_dir`: the logical profile requested by the caller; two browsers may intentionally show the same value;
- `runtime_dir`: the actual `--user-data-dir` passed to Chromium;
- `isolated`: true when `runtime_dir` is a temporary snapshot;
- `proxy_port` and `cdp_port`: this browser's dedicated ports;
- `running`, `active_tab`, and `tabs`.

In the GUI, an isolated browser is labelled `Profile: <path> (isolated copy)`. Do not treat a shared `data_dir` as proof that two browsers share cookies live.

## Reuse versus launch

Before launching:

1. call `vexor_browser_list`;
2. match the intended identity, profile, and role;
3. reuse the existing browser ID if it is appropriate;
4. coordinate before closing or navigating a browser the human may be using.

Launch another browser when you need a different identity, isolated test state, a separate cookie jar, or a clean profile. Give the browser a clear `name` and a deliberate profile.

Do not launch duplicate browsers merely to "check something". A duplicate browser is a different process and can diverge from the human's live session.

## Proxy routing and attribution

Each browser receives an ephemeral proxy port. This is intentional:

- traffic remains attributable to the browser even when the main proxy port changes;
- two browsers can run simultaneously without sharing request attribution;
- Browser traffic including localhost is captured.

When diagnosing attribution:

- compare `BrowserInfo.proxy_port` with the flow's `browser` field;
- confirm the browser is managed by Vexor, not the human's personal Chrome;
- inspect `vexor_status` for the engine's main proxy listen address;
- look for a browser process launched outside Vexor if its traffic is absent.

## Failure matrix

| Symptom | Meaning | Safe action |
|---|---|---|
| `Chrome exited before opening its DevTools endpoint (exit status: 21)` | Profile singleton conflict or Chrome startup failure | Let Vexor's snapshot retry run; inspect `data_dir`, `runtime_dir`, and other Chrome processes. Do not delete the profile. |
| Launch timed out without an exit status | Chrome is alive but CDP did not become ready, or the executable is wrong | Check the executable, host resources, and Chrome process arguments. Do not start a second daemon. |
| Second browser starts with no prior login | The second browser is an isolated snapshot copied before login state existed, or the profile was empty | Reuse one browser for live shared state, or choose a profile that contains the required state. |
| Browser becomes `running:false` | Chrome exited after registration | Read engine logs and browser process arguments; relaunch with a valid profile/executable. |
| Traffic is missing from History | Browser is not Vexor-managed, proxy bypassed, or engine changed | Verify `proxy_port`, process arguments, active project, and `vexor_status`. |
| Template/profile selection is confusing | A path is not under the project's `browsers/` directory | Inspect `data_dir`; the GUI only recognizes a single profile name under the project profile root. |

## Cleanup and isolation guarantees

- Temporary runtime profiles live under the OS temporary directory in a per-process, per-manager namespace.
- On stop and `kill-all`, Vexor kills/waits for Chrome and then removes the snapshot.
- A process crash can leave a stale temporary directory; it contains profile data, so do not publish it or attach it to a report.
- The original profile is never removed by the isolation cleanup path.
- Do not manually remove a profile that a live Chrome process may still use.

## Security checklist

- Use project-scoped profiles for authorized testing.
- Do not copy cookie databases, local storage, or credentials into reports.
- Do not share the human's personal profile with an AI task.
- Treat an isolated snapshot as sensitive while it exists.
- Prefer one shared browser for a live human+AI session; use separate profiles for genuinely separate identities.
