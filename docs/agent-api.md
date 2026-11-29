# Agent access and Decision Service

The extension and agents use the same `Controller` commands. The local helper authenticates requests and delivers them to the regular Chrome profiles you enroll. It discovers and configures only those profiles. Restarting the helper clears its in-memory mailbox. Profiles register with a random ID and send settings and status. Browser history, cookies, and personal profile names stay out of the mailbox.

## CLI

Run these commands from the project folder. The CLI uses Python's standard library on macOS, Linux, and Windows (`py -3` can replace `python3`). It reads the local helper token from the standard state folder. Use `--state-dir` or `--port` if you changed the default location or port.

```sh
python3 scripts/proxmanctl.py browsers
python3 scripts/proxmanctl.py command '{"type":"state"}'
python3 scripts/proxmanctl.py command '{"type":"refresh"}'
python3 scripts/proxmanctl.py command '{"type":"add-tor","country":"nl"}'
python3 scripts/proxmanctl.py command '{"type":"test-account","id":"ACCOUNT_ID"}'
python3 scripts/proxmanctl.py command '{"type":"proton-prepare","email":"you@example.com","name":"Personal Proton"}'
python3 scripts/proxmanctl.py command '{"type":"proton-resume"}'
python3 scripts/proxmanctl.py command '{"type":"proton-cancel"}'
python3 scripts/proxmanctl.py signins
```

`browsers` returns live profile IDs and a compact UI-state summary. The explicit `state` command returns full settings and rules. Very large retry histories are represented by `rotationCount` plus `omittedFields: ["rotations"]` in agent results; browser controls retain their full internal retry state. With multiple profiles, supply `--profile PROFILE_ID` **before** `command`. Without that argument, the CLI requires exactly one online profile. The extension polls every 30 seconds while the browser runs, and every 2 seconds while settings is open. The latest 100 completed/expired results are retained for up to ten minutes; this history does not consume pending-command capacity. Default command wait is 75 seconds. Commands expire after 65 seconds and are delivered once; an interrupted delivery has an uncertain outcome and must be inspected before retrying a mutation. Every result includes `ok` and either `value` or `error`.

`proton-prepare` fills the form for human authorization. **Authorize Proton setup** authorizes
one account in one tab for one hour. An agent may start existing-account sign-in with
`{"type":"proton-start","mode":"existing","email":"…"}`. In create mode the person
authorizes the flow and submits the free signup on Proton. Agents can inspect, focus,
resume, and cancel an authorized job. Resume preserves verification pages.
The tab fills the supplied email and leaves the existing-account password and
visible human verification to the person. The page banner and `state.proton.pausePoint`
report visible password, CAPTCHA, or terms prompts. Recognized steps resume
when the prompt clears, and the worker accepts pause updates from the authorized
tab only.

A required payment screen sets the terminal status `state.proton.stage = "payment-required"`.
Resume cannot reactivate that attempt. A separate authorization starts a fresh
attempt on Proton Free. Paid plan advertising can coexist with the free form.

With the user's permission, agents can open verification email links using the browser. The helper records and enforces a limit of **3 clicks per account per 24 hours**.

```sh
python3 companion/proxman.py verification-click --account ACC_ID   # {"account":…,"clicks":2,"remaining":1}
python3 companion/proxman.py verification-click --setup SETUP_ID   # the same budget, during signup
```

A fourth click in the same window exits with a nonzero status and tells you how long to wait. Provide exactly one of `--account`/`--setup` and use a known account or setup ID. Once the helper knows the Proton address, signup and the imported account share the same limit of three clicks. For a Proton profile you imported by hand, use `--setup` to record the click. A manual import has no Proton address on file for `--account` to use.

Saved generated passwords are in the helper's private local account store, alongside WireGuard secrets, protected by filesystem permissions. They are not encrypted at rest. Ordinary status, browser storage, logs, rule exports, and distributions exclude passwords/keys. `credentials SIGNIN_ID` is an explicit secret-reveal command; do not put its output in logs, model input, or chat. You can still recover saved sign-ins after cancelling setup or removing a VPN entry. A saved sign-in is evidence of a setup attempt, not proof that Proton created an account.

## Provisioning without a browser

The helper CLI can add account-free routes directly. Each `add-*` call creates
one route record. Use `setup-free` to seed defaults without duplicating them.
The helper starts, probes, and stops the tunnels.

```sh
python3 companion/proxman.py add-riseup --country ca     # RiseupVPN uses an anonymous certificate and a Montreal exit
python3 companion/proxman.py add-vpngate --country jp    # VPN Gate fallback: volunteer relays, jp/ca/ro
python3 companion/proxman.py add-tor --country nl --exclude us   # Opt-in last resort
```

`add-riseup` fetches Riseup's gateway list, client certificate and CA, writes them under the state directory with
owner-only permissions, and launches sing-box's userspace `openvpn-client` endpoint. `add-vpngate` fetches the public
VPN Gate relay list, decodes one relay's OpenVPN profile, extracts only the fields the core needs (endpoint, transport,
validated cipher and digest, inline TLS material) and launches the same endpoint; profiles that ask for a static key or
a program hook are skipped. Country codes are validated
against ISO 3166-1 alpha-2, so `--country uk` is rejected with a pointer to `gb`, and a gateway in a blocked
jurisdiction is refused at creation rather than silently used. VPN Gate is an opt-in fallback: volunteer exits can
observe traffic, so the extension ranks it below every operator-controlled provider and above Tor only.

## Shared browser command messages

| UI action | Message |
|---|---|
| Read settings, accounts, setup and revision | `{"type":"state"}` |
| Save routing settings | `{"type":"save","revision":N,"config":{...}}` |
| Check accounts | `{"type":"refresh"}` |
| Import account | `{"type":"add-account","account":{"provider":"wireguard","name":"...","wireguard":"..."}}`; also `provider:"tor"` with `port`, or `provider:"proxy"` with `host`, `port`, `scheme` |
| Add automatic Tor route | `{"type":"add-tor","name":"...","country":"nl"}` |
| Replace a Tor circuit now | `{"type":"new-circuit","id":"..."}` — the helper refuses an account that is not a Tor route |
| Test one account now | `{"type":"test-account","id":"..."}` |
| Set up built-in free routes in an already paired profile | `{"type":"setup-free","includeVpnGate":false}` (requires routing off) |
| Enable/disable account | `{"type":"toggle-account","id":"...","enabled":true}` |
| Remove account | `{"type":"remove-account","id":"..."}` |
| Next account for a site | `{"type":"rotate","host":"example.com"}` |
| Reset retries | `{"type":"reset"}` |
| Export/import rules | `{"type":"export"}` / `{"type":"import","revision":N,"value":{...}}` |
| Prepare authorization form | `{"type":"proton-prepare","email":"...","name":"...","mode":"create"}` |
| Focus/resume/cancel authorized job | `{"type":"proton-focus"}` / `proton-resume` / `proton-cancel` |
| Start existing-account sign-in | `{"type":"proton-start","mode":"existing","email":"..."}` — agents may queue this; `mode:"create"` is refused and needs the authorization button |
| Reload the extension worker | `{"type":"reload-extension"}` — answers first, then reloads, so a code update needs no click on `chrome://extensions` |
| List saved sign-ins | `{"type":"proton-signins"}` |
| Explicitly reveal a saved sign-in | Use **Saved Proton sign-ins** in settings or the separate `credentials` CLI command. The browser agent mailbox refuses `proton-credentials`. |

Read `capabilities` in the `state` result to see what the running worker supports
(`proton-start:existing`, `reload-extension`, `pause-machine`, `setup-free`). If
you're waiting for a command added in an update, check `state` after the reload.
An older worker may still be running when a new command is refused.

`state.incognito` reports `allowed`, `active`, and any proxy or privacy conflict
in `error`. Chrome controls **Allow in Incognito** and the worker uses the
profile’s saved routing settings after the user grants access. The agent bridge
uses one profile. Site retries and Proton setup run in regular windows.

Read current state before changing config; revision guards reject stale writes. An agent may also use the normal UI through its browser/computer tools. Account creation starts with the explicit authorization button; the mailbox does not grant consent on the person's behalf.

An unfinished Proton setup keeps using its tab while it is open or loading. If you close it, click **Authorize Proton setup** in settings to open a replacement. An agent cannot pass `restart` through the mailbox. When you navigate away from Proton, the next authorization can open a fresh tab.

An explicit Proton authorization after a completed, cancelled, or expired setup
can reuse its still-open provider tab for a fresh job. `state.proton.tabState`
reports `live`, `pending`, `left`, or `closed` for a setup with a tab.

Accounts use provider `tor` (helper-managed or a pre-existing daemon), `wireguard` (single-peer full-tunnel WireGuard `.conf` from another provider), `proton` (a Proton Free WireGuard file, imported by the onboarding flow or by hand), `riseup` (a helper-managed RiseupVPN OpenVPN route, no account), `vpngate` (a helper-managed VPN Gate relay, no account, volunteer exits), or `proxy` (remote HTTP CONNECT or SOCKS5). `windscribe` entries are legacy and always disabled. `save` also accepts `config.fallback`: `block` (default) leaves exhausted matched routes on a deliberately unavailable loopback proxy, while `direct` returns `DIRECT` for them. `test-account` forces one immediate probe and returns the account row plus the probe result.

## Decision Service

The helper can connect to an existing authenticated native d1 service. That requires no extra model download or managed service. The default endpoint is `http://127.0.0.1:8099/v1/decisions`. The default application-key file is `~/mlx-decider/app-key`. The helper reads the key privately and keeps it out of Chrome and CLI output. Set `PROXMAN_DECISION_URL` or `PROXMAN_DECISION_KEY_FILE` in the helper environment to change those defaults. Remote endpoints require HTTPS. The helper rejects redirects. The browser setup works without inference.

For an unfamiliar page layout, setup sends a cached set of yes-or-no facts about the page. It sends no screenshots, page text, passwords, verification codes, cookies, or WireGuard keys. A model result cannot bypass a human gate, choose a paid plan, import an invalid profile, or authorize another tab. Known steps use fixed selectors, which avoids calling the service on every page poll.

Workers can also use the same service for explicit structured decisions: prioritizing a test, choosing an investigation path, classifying a recoverable failure, or ranking allowed next actions. Provide a bounded JSON file or stdin:

```json
{
  "state": {"task":"Review an authorized setup","observed":"Import timed out; helper is responsive; account count is unchanged"},
  "questions": {
    "next_action": {
      "type":"choice",
      "instructions":"Choose the most useful next diagnostic step without duplicating account creation.",
      "criteria": {
        "inspect_saved_setup":"Check the existing setup and account metadata",
        "inspect_page_state":"Read the authorized tab's current setup and pause state",
        "inspect_helper_status":"Check local helper health and the last account probe"
      }
    }
  }
}
```

```sh
python3 scripts/proxmanctl.py decide decision-input.json
```

The native service accepts named `choice`, `bool`, `score`, and `multi_label` questions, subject to the loaded model. Input is capped at 16 KB and eight questions. Explicit input remains the caller's responsibility; credential fields and common key/bearer patterns are rejected. Results include model answers and probabilities/confidence; these are model estimates, not guarantees or human authorization.

For audit triage, batch independent questions about the same facts. Give the
service sanitized observations and permitted actions. Confirm the result with a
source trace or an executable check before using it as release evidence. If the
service is unavailable or uncertain, continue with the deterministic checks.

## HTTP protocol

All requests use `http://127.0.0.1:8765`, `Authorization: Bearer <local-helper-token>`, and JSON for request bodies. Web origins are rejected; loopback Host validation remains enforced. Do not expose this port to a network.

- `GET /v1/browsers` — online profile IDs and public UI state.
- `POST /v1/browser/commands` — `{profileId, command}` → `{id,status}`.
- `GET /v1/browser/commands/ID` — completion/expiry and result.
- `POST /v1/browser/poll` — extension heartbeat `{profileId,state}` → its queued commands.
- `POST /v1/browser/results` — extension completion `{profileId,id,result}`.
- `GET /v1/status` — account list plus top-level `diagnosis {level,code,message}`. Each account carries `provider`, `managed`, `country`, `exitIp`, `latencyMs`, and `error` when known.
- `POST /v1/providers/tor` — `{name?,country?}` creates a helper-managed Tor account → `201` with account metadata.
- `POST /v1/accounts/ID/test` — one immediate probe → `{healthy,exitIp,country,latencyMs,checkedAt,error}`.
- `POST /v1/proton/setups` — save generated sign-in **before** signup; metadata returned. This endpoint alone does not open a browser or create a Proton account.
- `GET /v1/proton/setups` — saved metadata, no passwords.
- `GET /v1/proton/setups/ID` — explicit secret retrieval.
- `POST /v1/decisions/proton` — allowlisted boolean flags only: `captcha`, `verification`, `login`, `email`, `password`, `wireguard`, `unknown`.
- `POST /v1/decisions/evaluate` — explicit worker `{state,questions}` input.

`setupId` on a Proton account import makes retries idempotent; the saved sign-in ID must exist. State/credentials are never shipped in project ZIPs. Error responses deliberately omit request bodies and secrets.

## Permission for agent-started sign-in

With the user's permission, an agent can start an existing-account sign-in with
`{"type":"proton-start","mode":"existing","email":"..."}`. It can open the login page,
fill the email address, and click Sign in. The user enters their password and
handles human verification and legal acceptance. Under Proton's terms, the user
submits a new-account signup.
