# AdGuard Guardian

Lightweight FastAPI service and web UI for **AdGuard Home** + **Home Assistant** that:

1. **Detects unknown / randomized-MAC devices** appearing in AdGuard Home's clients or query log.
2. **Sends actionable Home Assistant mobile notifications** with recent DNS domain clues (e.g. `roblox.com`, `icloud.com`) so you can tap **Add to Son**, **Add to Daughter**, **Trusted**, or **Flag for Later**.
3. **Acts as the single writer to AdGuard Home's `/control/clients/update` API** using an `asyncio.Lock` and atomic read-modify-write—preventing Home Assistant parental-control toggles from clobbering dynamically added IPs or other client settings.
4. **Serves a small responsive web UI** on port `8086` for triaging pending/flagged devices, inspecting group memberships, removing stale IPs, and toggling common blocked services.

---

## Default-Restrict Pattern (Zero-Lag Protection)

AdGuard Home's update API applies immediately, while polling happens every `POLL_INTERVAL_SECONDS` (default `60s`). To restrict unknown/randomized-MAC devices **from their very first DNS query**:

1. In AdGuard Home (**Settings → General / Filters → Blocked services**), set your **Global** blocked services and Safe Search rules to the baseline you want unknown devices to hit.
2. For **`Trusted Devices`** (and your kids' / TV groups), uncheck **"Use global blocked services"** (`use_global_blocked_services: false`) so only known, explicitly assigned devices bypass the default restriction.

When a device switches to a fresh randomized MAC and gets a new IP, it is restricted immediately until you classify it from the phone notification or web UI.

---

## Deploying with Dockhand (or Docker Compose)

1. Pre-create the persistent data directory on your host (required on Synology DSM):
   ```text
   /volume2/docker/adguard-guardian/data
   ```
   *(Or edit the volume path in `compose.yaml` for other hosts.)*
2. Deploy from Git in Dockhand pointing to `compose.yaml`:
   - **Build images on deploy:** `ON`
   - **Port:** `8086:8086`
3. Copy the variables from `.env.example` into your Dockhand encrypted environment variables (or a local `.env` file).

### Notification Button Limit (Android vs. iOS)

- **Android** displays up to **3 action buttons** per notification.
- **iOS** supports **4+ action buttons**.

Use `NOTIFY_ACTION_GROUPS` and `NOTIFY_INCLUDE_FLAG` to control which buttons appear. For example, on Android you might set `NOTIFY_ACTION_GROUPS=son,daughter,trusted` and `NOTIFY_INCLUDE_FLAG=false` (3 buttons), or keep 2 groups + `Flag for Later`. Every device still appears in the web UI under **Pending** / **Flagged**.

---

## API v1 Contract

When `GUARDIAN_API_TOKEN` is set, all `/api/v1/*` endpoints require:

```http
Authorization: Bearer <GUARDIAN_API_TOKEN>
```

`GET /health` is always unauthenticated.

### `POST /api/v1/actions/classify`

Supports either direct passthrough of Home Assistant's `mobile_app_notification_action` string or structured JSON:

```json
{ "action_id": "AG_ASSIGN|son|192.168.1.42" }
```

Supported `action_id` formats:
- `AG_ASSIGN|<slug>|<ip>`
- `AG_FLAG|<ip>`
- `AG_IGNORE|<ip>`

Structured equivalent:

```json
{ "ip": "192.168.1.42", "action": "assign", "group": "son" }
```

### `POST /api/v1/groups/{group}/services`

Updates `blocked_services` on an AdGuard persistent client (accepting either a configured slug like `son` or the full AdGuard client name) while preserving all existing IPs and unrelated client fields:

```json
{ "services": ["youtube", "tiktok"] }
```

To guard against Home Assistant Jinja templating accidentally stringifying lists, `services` also accepts a comma-separated string (`"youtube,tiktok"`) or JSON-encoded array string.

### Other Endpoints

- `GET /health` — liveness probe
- `GET /api/v1/status` — AdGuard reachability, last poll timestamp, auth requirement
- `POST /api/v1/poll` — trigger an immediate scan
- `GET /api/v1/devices?status=pending` — list tracked devices (`pending`, `flagged`, `assigned`, `ignored`)
- `GET /api/v1/groups` — list configured groups and live AdGuard persistent clients
- `DELETE /api/v1/groups/{group}/ips/{ip}` — remove an IP from a group (blocks removing the final IP)

---

## Home Assistant Integration Sketch

```yaml
rest_command:
  adguard_guardian_classify:
    url: "http://192.168.1.10:8086/api/v1/actions/classify"
    method: POST
    headers:
      Authorization: !secret adguard_guardian_auth_header
      Content-Type: "application/json"
    payload: '{"action_id": "{{ action_id }}"}'

  adguard_guardian_set_services:
    url: "http://192.168.1.10:8086/api/v1/groups/{{ group }}/services"
    method: POST
    headers:
      Authorization: !secret adguard_guardian_auth_header
      Content-Type: "application/json"
    payload: '{"services": {{ services | to_json }}}'
```

Listen for `mobile_app_notification_action` events where `trigger.event.data.action.startswith('AG_')` and forward `action_id` to `rest_command.adguard_guardian_classify`.

---

## Local Development & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```
