const TOKEN_KEY = "adguard_guardian_token";

const SERVICE_PRESETS = [
  { id: "youtube", label: "YouTube", services: ["youtube"] },
  {
    id: "social",
    label: "Social",
    services: ["tiktok", "instagram", "snapchat", "facebook", "twitter", "reddit", "discord"],
  },
  {
    id: "gaming",
    label: "Gaming",
    services: ["roblox", "steam", "epic_games", "playstation", "xboxlive", "nintendo", "twitch"],
  },
  { id: "twitch", label: "Twitch", services: ["twitch"] },
];

const state = {
  filter: "active",
  groups: [],
  configuredGroups: [],
  devices: [],
  pendingConfirm: null,
  toastTimer: null,
};

const statusSummaryEl = document.getElementById("status-summary");
const alertBannerEl = document.getElementById("alert-banner");
const devicesTbodyEl = document.getElementById("devices-tbody");
const groupsGridEl = document.getElementById("groups-grid");
const countActiveEl = document.getElementById("count-active");
const countFlaggedEl = document.getElementById("count-flagged");
const scanBtn = document.getElementById("scan-btn");
const tokenBtn = document.getElementById("token-btn");
const refreshGroupsBtn = document.getElementById("refresh-groups-btn");
const tokenDialog = document.getElementById("token-dialog");
const tokenInput = document.getElementById("token-input");
const confirmDialog = document.getElementById("confirm-dialog");
const confirmMessageEl = document.getElementById("confirm-dialog-message");
const toastEl = document.getElementById("toast");

// Progressive light-dismiss fallback for browsers lacking <dialog closedby="any"> (e.g. Safari)
if (!("closedBy" in HTMLDialogElement.prototype)) {
  const outside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => {
      pressedOutside = outside(e, dialog);
    });
    dialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e, dialog)) dialog.close();
    });
  }
}

function getToken() {
  try {
    return localStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

function setToken(token) {
  try {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // ignore storage failures
  }
}

function showToast(message) {
  toastEl.textContent = message;
  toastEl.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    toastEl.hidden = true;
  }, 3200);
}

function showAlert(message) {
  if (!message) {
    alertBannerEl.hidden = true;
    alertBannerEl.textContent = "";
    return;
  }
  alertBannerEl.textContent = message;
  alertBannerEl.hidden = false;
}

async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401) {
    tokenBtn.hidden = false;
    if (!tokenDialog.open) {
      tokenInput.value = getToken();
      tokenDialog.showModal();
    }
    throw new Error("API token required or invalid.");
  }

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `Request failed (${resp.status})`);
  }
  return data;
}

function formatTime(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function makeEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function renderDevices() {
  const activeCount = state.devices.filter(
    (d) => d.status === "pending" || d.status === "flagged",
  ).length;
  const flaggedCount = state.devices.filter((d) => d.status === "flagged").length;
  countActiveEl.textContent = String(activeCount);
  countFlaggedEl.textContent = String(flaggedCount);

  const filtered = state.devices.filter((d) => {
    if (state.filter === "active") return d.status === "pending" || d.status === "flagged";
    return d.status === state.filter;
  });

  devicesTbodyEl.textContent = "";

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = makeEl("td", "empty-cell", "No devices in this view.");
    td.colSpan = 5;
    tr.append(td);
    devicesTbodyEl.append(tr);
    return;
  }

  for (const device of filtered) {
    const tr = document.createElement("tr");

    const th = document.createElement("th");
    th.scope = "row";
    th.append(document.createTextNode(device.ip));
    if (device.hostname || device.assigned_group) {
      const details = [device.hostname, device.assigned_group ? `→ ${device.assigned_group}` : ""]
        .filter(Boolean)
        .join(" · ");
      th.append(makeEl("span", "device-meta", details));
    }
    tr.append(th);

    const statusTd = document.createElement("td");
    statusTd.append(makeEl("span", `badge badge-${device.status}`, device.status));
    tr.append(statusTd);

    const dnsTd = document.createElement("td");
    const domains = Array.isArray(device.sample_domains) ? device.sample_domains : [];
    if (domains.length === 0) {
      dnsTd.append(makeEl("span", "muted", "No queries captured"));
    } else {
      const list = makeEl("div", "chip-list");
      for (const dom of domains) {
        list.append(makeEl("span", "chip", dom));
      }
      dnsTd.append(list);
    }
    tr.append(dnsTd);

    const seenTd = makeEl("td", null, formatTime(device.last_seen));
    tr.append(seenTd);

    const actionsTd = document.createElement("td");
    const actionRow = makeEl("div", "action-row");

    for (const grp of state.configuredGroups) {
      const btn = makeEl("button", "btn btn-sm", grp.slug);
      btn.type = "button";
      btn.title = `Assign ${device.ip} to ${grp.name}`;
      btn.addEventListener("click", () => classifyDevice(device.ip, "assign", grp.slug));
      actionRow.append(btn);
    }

    if (device.status !== "flagged") {
      const flagBtn = makeEl("button", "btn btn-sm", "Flag");
      flagBtn.type = "button";
      flagBtn.addEventListener("click", () => classifyDevice(device.ip, "flag"));
      actionRow.append(flagBtn);
    }

    if (device.status !== "ignored") {
      const ignoreBtn = makeEl("button", "btn btn-sm", "Ignore");
      ignoreBtn.type = "button";
      ignoreBtn.addEventListener("click", () => classifyDevice(device.ip, "ignore"));
      actionRow.append(ignoreBtn);
    }

    actionsTd.append(actionRow);
    tr.append(actionsTd);
    devicesTbodyEl.append(tr);
  }
}

function renderGroups() {
  groupsGridEl.textContent = "";

  if (state.groups.length === 0) {
    groupsGridEl.append(makeEl("p", "empty-cell", "No AdGuard groups found yet."));
    return;
  }

  for (const group of state.groups) {
    const card = makeEl("article", "group-card");

    const header = makeEl("div", "group-card-header");
    header.append(makeEl("h3", null, group.name));
    if (group.slug) {
      header.append(makeEl("span", "group-slug", group.slug));
    }
    card.append(header);

    const idsWrap = document.createElement("div");
    idsWrap.append(makeEl("p", "group-label", `Identifiers (${group.ids.length})`));
    if (!group.exists) {
      idsWrap.append(
        makeEl("p", "muted", "Not created in AdGuard yet (will auto-create on first assign)."),
      );
    } else if (group.ids.length === 0) {
      idsWrap.append(makeEl("p", "muted", "No IPs assigned."));
    } else {
      const chipList = makeEl("div", "chip-list");
      for (const ip of group.ids) {
        const chip = makeEl("span", "chip", ip);
        if (group.ids.length > 1) {
          const removeBtn = makeEl("button", "chip-remove", "×");
          removeBtn.type = "button";
          removeBtn.setAttribute("aria-label", `Remove ${ip} from ${group.name}`);
          removeBtn.addEventListener("click", () => requestRemoveIp(group, ip));
          chip.append(removeBtn);
        }
        chipList.append(chip);
      }
      idsWrap.append(chipList);
    }
    card.append(idsWrap);

    if (group.exists) {
      const svcWrap = document.createElement("div");
      svcWrap.append(makeEl("p", "group-label", "Quick Blocked Services"));
      const toggles = makeEl("div", "service-toggles");
      const activeSet = new Set(group.blocked_services || []);

      for (const preset of SERVICE_PRESETS) {
        const allBlocked = preset.services.every((s) => activeSet.has(s));
        const btn = makeEl("button", "btn btn-sm toggle-btn", preset.label);
        btn.type = "button";
        btn.setAttribute("aria-pressed", String(allBlocked));
        btn.title = allBlocked
          ? `Unblock ${preset.label} for ${group.name}`
          : `Block ${preset.label} for ${group.name}`;
        btn.addEventListener("click", () => toggleServicePreset(group, preset, allBlocked));
        toggles.append(btn);
      }
      svcWrap.append(toggles);

      const extraCount = (group.blocked_services || []).length;
      if (extraCount > 0) {
        svcWrap.append(
          makeEl(
            "p",
            "muted",
            `Active blocks: ${group.blocked_services.join(", ")}`,
          ),
        );
      }
      card.append(svcWrap);
    }

    groupsGridEl.append(card);
  }
}

async function loadAll() {
  showAlert("");
  try {
    const [statusData, devicesData, groupsData] = await Promise.all([
      apiFetch("/api/v1/status"),
      apiFetch("/api/v1/devices"),
      apiFetch("/api/v1/groups"),
    ]);

    state.configuredGroups = statusData.groups || [];
    state.devices = devicesData.devices || [];
    state.groups = groupsData.groups || [];
    tokenBtn.hidden = !statusData.auth_enabled;

    const reach =
      statusData.adguard_reachable === true
        ? "AdGuard connected"
        : statusData.adguard_reachable === false
          ? "AdGuard unreachable"
          : "AdGuard status pending";
    const lastPoll = statusData.last_poll_at
      ? `Last scan ${formatTime(statusData.last_poll_at)}`
      : "No scan yet";
    statusSummaryEl.textContent = `${reach} · ${lastPoll}`;

    if (statusData.last_error) {
      showAlert(statusData.last_error);
    }

    renderDevices();
    renderGroups();
  } catch (err) {
    statusSummaryEl.textContent = "Disconnected";
    showAlert(err.message);
  }
}

async function classifyDevice(ip, action, group) {
  try {
    await apiFetch("/api/v1/actions/classify", {
      method: "POST",
      body: JSON.stringify({ ip, action, group }),
    });
    const label = action === "assign" ? `Assigned ${ip} to ${group}` : `Marked ${ip} as ${action}`;
    showToast(label);
    await loadAll();
  } catch (err) {
    showAlert(err.message);
  }
}

async function toggleServicePreset(group, preset, currentlyBlocked) {
  const next = new Set(group.blocked_services || []);
  for (const svc of preset.services) {
    if (currentlyBlocked) {
      next.delete(svc);
    } else {
      next.add(svc);
    }
  }
  const target = group.slug || group.name;
  try {
    await apiFetch(`/api/v1/groups/${encodeURIComponent(target)}/services`, {
      method: "POST",
      body: JSON.stringify({ services: [...next] }),
    });
    showToast(
      `${currentlyBlocked ? "Unblocked" : "Blocked"} ${preset.label} for ${group.name}`,
    );
    await loadAll();
  } catch (err) {
    showAlert(err.message);
  }
}

function requestRemoveIp(group, ip) {
  state.pendingConfirm = { group, ip };
  confirmMessageEl.textContent = `Remove ${ip} from "${group.name}"? If it appears on the network again, Guardian will surface it as a new device.`;
  confirmDialog.showModal();
}

confirmDialog.addEventListener("close", async () => {
  const choice = confirmDialog.returnValue;
  confirmDialog.returnValue = "";
  const pending = state.pendingConfirm;
  state.pendingConfirm = null;

  if (choice !== "confirm" || !pending) return;

  const target = pending.group.slug || pending.group.name;
  try {
    await apiFetch(
      `/api/v1/groups/${encodeURIComponent(target)}/ips/${encodeURIComponent(pending.ip)}`,
      { method: "DELETE" },
    );
    showToast(`Removed ${pending.ip} from ${pending.group.name}`);
    await loadAll();
  } catch (err) {
    showAlert(err.message);
  }
});

tokenBtn.addEventListener("click", () => {
  tokenInput.value = getToken();
  tokenDialog.showModal();
});

tokenDialog.addEventListener("close", async () => {
  const choice = tokenDialog.returnValue;
  tokenDialog.returnValue = "";
  if (choice === "save") {
    setToken(tokenInput.value.trim());
    await loadAll();
  } else if (choice === "clear") {
    setToken("");
    showToast("Cleared saved API token");
    await loadAll();
  }
});

scanBtn.addEventListener("click", async () => {
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning…";
  try {
    const res = await apiFetch("/api/v1/poll", { method: "POST" });
    if (res.error) {
      showAlert(res.error);
    } else {
      showToast(
        `Scan complete: ${res.unknown_found} unknown, ${res.notifications_sent} alert(s) sent`,
      );
    }
    await loadAll();
  } catch (err) {
    showAlert(err.message);
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan Now";
  }
});

refreshGroupsBtn.addEventListener("click", () => loadAll());

for (const btn of document.querySelectorAll("[data-filter]")) {
  btn.addEventListener("click", () => {
    state.filter = btn.dataset.filter;
    for (const other of document.querySelectorAll("[data-filter]")) {
      other.setAttribute("aria-pressed", String(other === btn));
    }
    renderDevices();
  });
}

loadAll();
