const ICON_PRESETS = [
  "👦", "👧", "🧒", "👤", "👥",
  "🛡️", "🏠", "📺", "💡", "🖥️",
  "📡", "🎮", "📱", "💻", "🖨️",
  "📷", "🚗", "🧳", "🔒", "⭐",
];

const DEFAULT_ICONS_BY_SLUG = {
  son: "👦",
  daughter: "👧",
  trusted: "🛡️",
  tvs: "📺",
  iot: "💡",
  "self-hosted": "🖥️",
  guests: "👥",
};

const SUGGESTED_GROUPS = [
  { slug: "iot", name: "IoT Devices", notify_action: false, icon: "💡" },
  { slug: "self-hosted", name: "Self-Hosted", notify_action: false, icon: "🖥️" },
  { slug: "tvs", name: "Smart TVs", notify_action: false, icon: "📺" },
  { slug: "guests", name: "Guest Devices", notify_action: false, icon: "👥" },
];

const state = {
  filter: "active",
  search: "",
  sort: "last_seen",
  groupBy: "none",
  groupFilter: "",
  groups: [],
  configuredGroups: [],
  ipHostnames: {},
  ipDetails: {},
  devices: [],
  wizardGroups: [],
  discoveredAdguardClients: [],
  editingGroupSlug: null,
  namingDeviceIp: null,
  namingAssignedGroup: null,
  namingSuggested: "",
  pendingConfirmAction: null,
  toastTimer: null,
};

const statusSummaryEl = document.getElementById("status-summary");
const topbarActionsEl = document.getElementById("topbar-actions");
const alertBannerEl = document.getElementById("alert-banner");
const toastEl = document.getElementById("toast");

const viewSetup = document.getElementById("view-setup");
const viewLogin = document.getElementById("view-login");
const viewApp = document.getElementById("view-app");

const devicesTbodyEl = document.getElementById("devices-tbody");
const groupsGridEl = document.getElementById("groups-grid");
const suggestedGroupsBarEl = document.getElementById("suggested-groups-bar");
const deviceSearchInput = document.getElementById("device-search");
const deviceSortEl = document.getElementById("device-sort");
const deviceGroupByEl = document.getElementById("device-group-by");
const deviceGroupFilterEl = document.getElementById("device-group-filter");
const countActiveEl = document.getElementById("count-active");
const countFlaggedEl = document.getElementById("count-flagged");
const countAssignedEl = document.getElementById("count-assigned");
const countIgnoredEl = document.getElementById("count-ignored");

const scanBtn = document.getElementById("scan-btn");
const logoutBtn = document.getElementById("logout-btn");

const groupDialog = document.getElementById("group-dialog");
const groupDialogTitle = document.getElementById("group-dialog-title");
const grpSlugInput = document.getElementById("grp-slug");
const grpNameInput = document.getElementById("grp-name");
const grpIconInput = document.getElementById("grp-icon");
const grpIconPickerEl = document.getElementById("grp-icon-picker");
const grpIpRangeInput = document.getElementById("grp-ip-range");
const grpNotifyInput = document.getElementById("grp-notify");
const settingsGroupIconsListEl = document.getElementById("settings-group-icons-list");

const confirmDialog = document.getElementById("confirm-dialog");
const confirmTitleEl = document.getElementById("confirm-dialog-title");
const confirmMessageEl = document.getElementById("confirm-dialog-message");
const confirmOkBtn = document.getElementById("confirm-dialog-ok");

const deviceNameDialog = document.getElementById("device-name-dialog");
const deviceNameTitleEl = document.getElementById("device-name-dialog-title");
const devDialogMetaEl = document.getElementById("dev-dialog-meta");
const devDisplayNameInput = document.getElementById("dev-display-name");
const devSuggestedWrap = document.getElementById("dev-suggested-wrap");
const devUseSuggestedBtn = document.getElementById("dev-use-suggested-btn");
const devClearNameBtn = document.getElementById("dev-clear-name-btn");

// Progressive light-dismiss fallback for browsers lacking <dialog closedby="any">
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

function makeEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function showToast(message) {
  toastEl.textContent = message;
  toastEl.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    toastEl.hidden = true;
  }, 3200);
}

function showAlert(el, message) {
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.hidden = false;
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

function slugify(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/'/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    showToast("Copied to clipboard");
  } catch {
    showToast("Select and copy manually");
  }
}

async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers,
  });
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 401 && !path.startsWith("/api/v1/auth/login") && !path.startsWith("/api/v1/auth/password")) {
    await boot();
    throw new Error(data.detail || "Please sign in again.");
  }
  if (!resp.ok) {
    throw new Error(data.detail || `Request failed (${resp.status})`);
  }
  return data;
}

function openConfirm({ title, message, confirmLabel = "Confirm", onConfirm }) {
  confirmTitleEl.textContent = title;
  confirmMessageEl.textContent = message;
  confirmOkBtn.textContent = confirmLabel;
  state.pendingConfirmAction = onConfirm;
  confirmDialog.showModal();
}

confirmDialog.addEventListener("close", async () => {
  const choice = confirmDialog.returnValue;
  confirmDialog.returnValue = "";
  const action = state.pendingConfirmAction;
  state.pendingConfirmAction = null;
  if (choice === "confirm" && typeof action === "function") {
    try {
      await action();
    } catch (err) {
      showAlert(alertBannerEl, err.message);
    }
  }
});

// Show / hide password buttons
for (const btn of document.querySelectorAll("[data-toggle-pw]")) {
  btn.addEventListener("click", () => {
    const input = document.getElementById(btn.dataset.togglePw);
    if (!input) return;
    const isHidden = input.type === "password";
    input.type = isHidden ? "text" : "password";
    btn.textContent = isHidden ? "Hide" : "Show";
  });
}

// ======================================================================
// View Switching & Boot
// ======================================================================
function showView(mode) {
  viewSetup.hidden = mode !== "setup";
  viewLogin.hidden = mode !== "login";
  viewApp.hidden = mode !== "app";
  topbarActionsEl.hidden = mode !== "app";
  showAlert(alertBannerEl, "");
}

async function boot() {
  try {
    const auth = await fetch("/api/v1/auth/status", { credentials: "same-origin" }).then((r) =>
      r.json(),
    );
    if (!auth.setup_complete) {
      statusSummaryEl.textContent = "First-run setup required";
      showView("setup");
      await initSetupWizard();
      return;
    }
    if (!auth.authenticated) {
      statusSummaryEl.textContent = "Signed out";
      showView("login");
      return;
    }
    showView("app");
    await Promise.all([loadDashboard(), loadSettings()]);
  } catch (err) {
    statusSummaryEl.textContent = "Disconnected";
    showAlert(alertBannerEl, err.message);
  }
}

// ======================================================================
// Tabs (accessible tablist + keyboard arrows + beforematch)
// ======================================================================
const tabs = [...document.querySelectorAll('[role="tab"]')];
const panels = [...document.querySelectorAll('[role="tabpanel"]')];

function selectTab(targetTab, { focus = false } = {}) {
  for (const tab of tabs) {
    const active = tab === targetTab;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  }
  for (const panel of panels) {
    const match = panel.getAttribute("aria-labelledby") === targetTab.id;
    if (match) {
      panel.hidden = false;
      panel.tabIndex = 0;
    } else {
      panel.hidden = "until-found";
      panel.removeAttribute("tabindex");
    }
  }
  targetTab.scrollIntoView({ block: "nearest", inline: "nearest" });
  if (focus) targetTab.focus();
}

tabs.forEach((tab, idx) => {
  tab.tabIndex = idx === 0 ? 0 : -1;
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (e) => {
    let nextIdx = -1;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      selectTab(tabs[nextIdx], { focus: true });
    }
  });
});

for (const panel of panels) {
  panel.addEventListener("beforematch", () => {
    const owner = document.getElementById(panel.getAttribute("aria-labelledby"));
    if (owner) selectTab(owner);
  });
}

// ======================================================================
// Setup Wizard
// ======================================================================
function setWizardStep(stepNum) {
  const errEl = document.getElementById("setup-error");
  showAlert(errEl, "");
  for (const el of document.querySelectorAll("[data-wizard-step]")) {
    el.hidden = Number(el.dataset.wizardStep) !== stepNum;
  }
  document.getElementById("setup-complete-view").hidden = stepNum !== 5;
  for (const li of document.querySelectorAll("[data-step-indicator]")) {
    const n = Number(li.dataset.stepIndicator);
    li.classList.toggle("done", n < stepNum);
    if (n === stepNum) {
      li.setAttribute("aria-current", "step");
    } else {
      li.removeAttribute("aria-current");
    }
  }
}

function renderWizardGroups() {
  const container = document.getElementById("setup-groups-list");
  container.textContent = "";
  state.wizardGroups.forEach((grp, idx) => {
    const row = makeEl("div", "wizard-group-row");

    const slugInput = document.createElement("input");
    slugInput.type = "text";
    slugInput.value = grp.slug;
    slugInput.placeholder = "slug";
    slugInput.setAttribute("aria-label", `Group ${idx + 1} slug`);
    slugInput.addEventListener("input", () => {
      state.wizardGroups[idx].slug = slugInput.value;
    });

    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.value = grp.name;
    nameInput.placeholder = "AdGuard client name";
    nameInput.setAttribute("aria-label", `Group ${idx + 1} AdGuard client name`);
    nameInput.addEventListener("input", () => {
      state.wizardGroups[idx].name = nameInput.value;
    });

    const iconInput = document.createElement("input");
    iconInput.type = "text";
    iconInput.maxLength = 16;
    iconInput.className = "wizard-icon-input";
    iconInput.value = grp.icon || DEFAULT_ICONS_BY_SLUG[String(grp.slug || "").toLowerCase()] || "📁";
    iconInput.placeholder = "📁";
    iconInput.setAttribute("aria-label", `Group ${idx + 1} icon`);
    iconInput.addEventListener("input", () => {
      state.wizardGroups[idx].icon = iconInput.value;
    });

    const notifyLabel = makeEl("label", "checkbox-row");
    const notifyCb = document.createElement("input");
    notifyCb.type = "checkbox";
    notifyCb.checked = Boolean(grp.notify_action);
    notifyCb.addEventListener("change", () => {
      state.wizardGroups[idx].notify_action = notifyCb.checked;
    });
    notifyLabel.append(notifyCb, document.createTextNode("Push"));

    const removeBtn = makeEl("button", "btn btn-sm", "Remove");
    removeBtn.type = "button";
    removeBtn.addEventListener("click", () => {
      state.wizardGroups.splice(idx, 1);
      renderWizardGroups();
    });

    row.append(slugInput, nameInput, iconInput, notifyLabel, removeBtn);
    container.append(row);
  });
}

async function initSetupWizard() {
  try {
    const defaults = await apiFetch("/api/v1/setup/defaults");
    document.getElementById("setup-ag-url").value = defaults.adguard_url || "";
    document.getElementById("setup-ag-user").value = defaults.adguard_username || "";
    document.getElementById("setup-ha-url").value = defaults.ha_url || "";
    document.getElementById("setup-ha-services").value = defaults.ha_notify_services || "";
    document.getElementById("setup-include-flag").checked = defaults.notify_include_flag !== false;
    state.wizardGroups = (defaults.groups || []).map((g) => ({
      slug: g.slug,
      name: g.name,
      notify_action: Boolean(g.notify_action),
      icon: g.icon || DEFAULT_ICONS_BY_SLUG[String(g.slug || "").toLowerCase()] || "📁",
    }));
    renderWizardGroups();
  } catch (err) {
    showAlert(document.getElementById("setup-error"), err.message);
  }
  setWizardStep(1);
}

document.getElementById("setup-step-1").addEventListener("submit", (e) => {
  e.preventDefault();
  setWizardStep(2);
});

document.getElementById("setup-step-2").addEventListener("submit", (e) => {
  e.preventDefault();
  setWizardStep(3);
});

document.getElementById("setup-step-3").addEventListener("submit", (e) => {
  e.preventDefault();
  setWizardStep(4);
});

for (const btn of document.querySelectorAll("[data-wizard-back]")) {
  btn.addEventListener("click", () => setWizardStep(Number(btn.dataset.wizardBack)));
}
for (const btn of document.querySelectorAll("[data-wizard-skip]")) {
  btn.addEventListener("click", () => setWizardStep(Number(btn.dataset.wizardSkip)));
}

document.getElementById("setup-test-ag-btn").addEventListener("click", async () => {
  const statusEl = document.getElementById("setup-ag-status");
  const importWrap = document.getElementById("setup-ag-import-wrap");
  const clientsEl = document.getElementById("setup-ag-clients");
  statusEl.textContent = "Testing…";
  importWrap.hidden = true;
  try {
    const res = await apiFetch("/api/v1/setup/test-adguard", {
      method: "POST",
      body: JSON.stringify({
        adguard_url: document.getElementById("setup-ag-url").value.trim(),
        adguard_username: document.getElementById("setup-ag-user").value.trim(),
        adguard_password: document.getElementById("setup-ag-pw").value,
      }),
    });
    if (res.ok) {
      statusEl.textContent = `Connected! Found ${res.client_count} persistent client(s).`;
      state.discoveredAdguardClients = res.existing_clients || [];
      if (state.discoveredAdguardClients.length > 0) {
        clientsEl.textContent = "";
        for (const name of state.discoveredAdguardClients) {
          clientsEl.append(makeEl("span", "chip", name));
        }
        importWrap.hidden = false;
      }
    } else {
      statusEl.textContent = `Failed: ${res.detail || "Check URL and credentials"}`;
    }
  } catch (err) {
    statusEl.textContent = `Failed: ${err.message}`;
  }
});

document.getElementById("setup-import-clients-btn").addEventListener("click", () => {
  const existingNames = new Set(state.wizardGroups.map((g) => g.name.toLowerCase()));
  const existingSlugs = new Set(state.wizardGroups.map((g) => g.slug.toLowerCase()));
  let added = 0;
  for (const name of state.discoveredAdguardClients) {
    if (existingNames.has(name.toLowerCase())) continue;
    let slug = slugify(name) || "group";
    while (existingSlugs.has(slug)) slug = `${slug}-2`;
    state.wizardGroups.push({ slug, name, notify_action: false });
    existingNames.add(name.toLowerCase());
    existingSlugs.add(slug);
    added += 1;
  }
  renderWizardGroups();
  showToast(added > 0 ? `Imported ${added} AdGuard client(s)` : "All clients already listed");
});

document.getElementById("setup-test-ha-btn").addEventListener("click", async () => {
  const statusEl = document.getElementById("setup-ha-status");
  statusEl.textContent = "Sending…";
  try {
    const res = await apiFetch("/api/v1/setup/test-ha", {
      method: "POST",
      body: JSON.stringify({
        ha_url: document.getElementById("setup-ha-url").value.trim(),
        ha_token: document.getElementById("setup-ha-token").value.trim(),
        ha_notify_services: document.getElementById("setup-ha-services").value.trim(),
      }),
    });
    if (res.ok) {
      statusEl.textContent = `Sent to ${(res.sent || []).join(", ")}!`;
    } else {
      statusEl.textContent = `Failed: ${(res.errors || []).join("; ") || res.detail || "Check URL/token"}`;
    }
  } catch (err) {
    statusEl.textContent = `Failed: ${err.message}`;
  }
});

document.getElementById("setup-add-group-btn").addEventListener("click", () => {
  state.wizardGroups.push({ slug: "", name: "", notify_action: false });
  renderWizardGroups();
});

document.getElementById("setup-step-4").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("setup-error");
  showAlert(errEl, "");
  const finishBtn = document.getElementById("setup-finish-btn");
  finishBtn.disabled = true;
  try {
    const cleanedGroups = state.wizardGroups
      .filter((g) => g.slug.trim() && g.name.trim())
      .map((g) => ({
        slug: g.slug.trim().toLowerCase(),
        name: g.name.trim(),
        notify_action: Boolean(g.notify_action),
        icon: (g.icon || "").trim(),
      }));
    const res = await apiFetch("/api/v1/setup/complete", {
      method: "POST",
      body: JSON.stringify({
        admin_username: document.getElementById("setup-username").value.trim(),
        admin_password: document.getElementById("setup-password").value,
        adguard_url: document.getElementById("setup-ag-url").value.trim(),
        adguard_username: document.getElementById("setup-ag-user").value.trim(),
        adguard_password: document.getElementById("setup-ag-pw").value,
        ha_url: document.getElementById("setup-ha-url").value.trim(),
        ha_token: document.getElementById("setup-ha-token").value.trim(),
        ha_notify_services: document.getElementById("setup-ha-services").value.trim(),
        notify_include_flag: document.getElementById("setup-include-flag").checked,
        groups: cleanedGroups,
      }),
    });
    document.getElementById("setup-ha-secret-line").textContent = res.ha_secret_line;
    setWizardStep(5);
    statusSummaryEl.textContent = "Setup complete";
  } catch (err) {
    showAlert(errEl, err.message);
  } finally {
    finishBtn.disabled = false;
  }
});

document.getElementById("setup-copy-secret-btn").addEventListener("click", () => {
  copyText(document.getElementById("setup-ha-secret-line").textContent);
});

document.getElementById("setup-open-dashboard-btn").addEventListener("click", async () => {
  showView("app");
  await Promise.all([loadDashboard(), loadSettings()]);
});

// ======================================================================
// Admin Login & Logout
// ======================================================================
document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  showAlert(errEl, "");
  try {
    await apiFetch("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("login-username").value.trim(),
        password: document.getElementById("login-password").value,
      }),
    });
    document.getElementById("login-password").value = "";
    showView("app");
    await Promise.all([loadDashboard(), loadSettings()]);
  } catch (err) {
    showAlert(errEl, err.message);
  }
});

logoutBtn.addEventListener("click", async () => {
  await fetch("/api/v1/auth/logout", { method: "POST", credentials: "same-origin" });
  showView("login");
  statusSummaryEl.textContent = "Signed out";
});

// ======================================================================
// Devices & Groups Dashboard
// ======================================================================
function groupIconFor(group) {
  if (group && group.icon) return group.icon;
  const slug = String(group?.slug || "").toLowerCase();
  if (DEFAULT_ICONS_BY_SLUG[slug]) return DEFAULT_ICONS_BY_SLUG[slug];
  return "📁";
}

function updateGroupFilterOptions() {
  const names = new Set(state.configuredGroups.map((g) => g.name));
  for (const d of state.devices) {
    if (d.status === "assigned" && d.assigned_group) {
      names.add(d.assigned_group);
    }
  }
  const previous = state.groupFilter;
  deviceGroupFilterEl.textContent = "";
  const allOpt = document.createElement("option");
  allOpt.value = "";
  allOpt.textContent = "All groups";
  deviceGroupFilterEl.append(allOpt);
  for (const name of [...names].sort((a, b) => a.localeCompare(b))) {
    const opt = document.createElement("option");
    opt.value = name;
    opt.textContent = name;
    deviceGroupFilterEl.append(opt);
  }
  state.groupFilter = names.has(previous) ? previous : "";
  deviceGroupFilterEl.value = state.groupFilter;
  deviceGroupFilterEl.hidden = state.filter !== "assigned";
}

function compareIps(a, b) {
  const pa = String(a || "").split(".").map((n) => Number.parseInt(n, 10));
  const pb = String(b || "").split(".").map((n) => Number.parseInt(n, 10));
  if (pa.length === 4 && pb.length === 4 && pa.every(Number.isFinite) && pb.every(Number.isFinite)) {
    for (let i = 0; i < 4; i += 1) {
      if (pa[i] !== pb[i]) return pa[i] - pb[i];
    }
    return 0;
  }
  return String(a || "").localeCompare(String(b || ""));
}

function categorySortKey(device) {
  if (device.assigned_group) return `0:${device.assigned_group.toLowerCase()}`;
  if (device.proposed_group) return `1:${device.proposed_group.toLowerCase()}`;
  return "2:zzz";
}

function categoryLabel(device) {
  if (device.assigned_group) {
    const grp = state.configuredGroups.find((g) => g.name === device.assigned_group);
    return `${grp ? groupIconFor(grp) : "📁"} ${device.assigned_group}`;
  }
  if (device.proposed_group) {
    return `${device.proposed_group_icon || "📁"} Suggested: ${device.proposed_group}`;
  }
  return "📁 Uncategorized";
}

function vendorGroupLabel(device) {
  if (device.is_randomized_mac) return "Private / Randomized MAC";
  if (device.vendor) return device.vendor;
  return "Unknown vendor";
}

function sortDevicesList(list) {
  const mode = state.sort || "last_seen";
  return [...list].sort((a, b) => {
    if (mode === "ip") return compareIps(a.ip, b.ip);
    if (mode === "name") {
      const na = (a.display_name || a.upnp_name || a.hostname || a.ip || "").toLowerCase();
      const nb = (b.display_name || b.upnp_name || b.hostname || b.ip || "").toLowerCase();
      return na.localeCompare(nb) || compareIps(a.ip, b.ip);
    }
    if (mode === "vendor") {
      const va = vendorGroupLabel(a).toLowerCase();
      const vb = vendorGroupLabel(b).toLowerCase();
      return va.localeCompare(vb) || compareIps(a.ip, b.ip);
    }
    if (mode === "category") {
      return categorySortKey(a).localeCompare(categorySortKey(b)) || compareIps(a.ip, b.ip);
    }
    return String(b.last_seen || "").localeCompare(String(a.last_seen || "")) || compareIps(a.ip, b.ip);
  });
}

function renderDevices() {
  const activeCount = state.devices.filter(
    (d) => d.status === "pending" || d.status === "flagged",
  ).length;
  const flaggedCount = state.devices.filter((d) => d.status === "flagged").length;
  const assignedCount = state.devices.filter((d) => d.status === "assigned").length;
  const ignoredCount = state.devices.filter((d) => d.status === "ignored").length;
  countActiveEl.textContent = String(activeCount);
  countFlaggedEl.textContent = String(flaggedCount);
  countAssignedEl.textContent = String(assignedCount);
  countIgnoredEl.textContent = String(ignoredCount);

  updateGroupFilterOptions();

  const query = state.search.trim().toLowerCase();
  const filtered = state.devices.filter((d) => {
    const statusMatch =
      state.filter === "active"
        ? d.status === "pending" || d.status === "flagged"
        : d.status === state.filter;
    if (!statusMatch) return false;
    if (state.filter === "assigned" && state.groupFilter && d.assigned_group !== state.groupFilter) {
      return false;
    }
    if (!query) return true;
    const haystack = [
      d.ip,
      d.display_name,
      d.upnp_name,
      d.hostname,
      d.vendor,
      d.mac,
      d.assigned_group,
      d.proposed_group,
      ...(Array.isArray(d.sample_domains) ? d.sample_domains : []),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });

  const sorted = sortDevicesList(filtered);

  devicesTbodyEl.textContent = "";
  if (sorted.length === 0) {
    const tr = document.createElement("tr");
    const msg = query ? "No devices match your search." : "No devices in this view.";
    const td = makeEl("td", "empty-cell", msg);
    td.colSpan = 5;
    tr.append(td);
    devicesTbodyEl.append(tr);
    return;
  }

  let sections;
  if (state.groupBy === "category") {
    const map = new Map();
    for (const dev of sorted) {
      const key = categoryLabel(dev);
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(dev);
    }
    sections = [...map.entries()];
  } else if (state.groupBy === "vendor") {
    const map = new Map();
    for (const dev of sorted) {
      const key = vendorGroupLabel(dev);
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(dev);
    }
    sections = [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  } else {
    sections = [[null, sorted]];
  }

  for (const [sectionTitle, items] of sections) {
    if (sectionTitle) {
      const hdrTr = makeEl("tr", "group-section-row");
      const hdrTd = document.createElement("td");
      hdrTd.colSpan = 5;
      hdrTd.textContent = `${sectionTitle} (${items.length})`;
      hdrTr.append(hdrTd);
      devicesTbodyEl.append(hdrTr);
    }
    for (const device of items) {
    const tr = document.createElement("tr");

    const th = document.createElement("th");
    th.scope = "row";

    const titleRow = makeEl("div", "device-title-row");
    const primaryLabel = device.display_name || device.ip;
    titleRow.append(makeEl("span", "device-primary", primaryLabel));
    const renameBtn = makeEl("button", "btn btn-sm btn-subtle", device.display_name ? "Rename" : "Name");
    renameBtn.type = "button";
    renameBtn.setAttribute("aria-label", `Name device ${device.ip}`);
    renameBtn.addEventListener("click", () =>
      openDeviceNameModal(device.ip, { assignedGroup: device.assigned_group }),
    );
    titleRow.append(renameBtn);
    th.append(titleRow);

    const autoName = device.upnp_name || device.hostname || "";
    const metaParts = [];
    if (device.display_name) metaParts.push(device.ip);
    if (autoName && autoName !== device.display_name) metaParts.push(autoName);
    if (device.assigned_group) metaParts.push(`→ ${device.assigned_group}`);
    if (metaParts.length > 0) {
      th.append(makeEl("span", "device-meta", metaParts.join(" · ")));
    }

    if (device.vendor || device.mac || device.is_randomized_mac || (device.proposed_group && device.assigned_group !== device.proposed_group)) {
      const hintsRow = makeEl("div", "device-hints");
      if (device.proposed_group && device.assigned_group !== device.proposed_group) {
        const sugBtn = makeEl(
          "button",
          "btn btn-sm btn-suggested",
          `Suggested: ${device.proposed_group_icon || "📁"} ${device.proposed_group}`,
        );
        sugBtn.type = "button";
        sugBtn.title = `IP matches ${device.proposed_group} range — click to assign`;
        sugBtn.addEventListener("click", () =>
          classifyDevice(device.ip, "assign", device.proposed_group_slug || device.proposed_group),
        );
        hintsRow.append(sugBtn);
      }
      if (device.is_randomized_mac) {
        hintsRow.append(makeEl("span", "badge badge-warn", "Private MAC"));
      }
      if (device.vendor && !device.is_randomized_mac) {
        hintsRow.append(makeEl("span", "chip chip-vendor", device.vendor));
      }
      if (device.mac) {
        hintsRow.append(makeEl("span", "chip chip-mac", device.mac));
      }
      th.append(hintsRow);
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

    const lastSeenTd = makeEl("td", "cell-nowrap", formatTime(device.last_seen));
    tr.append(lastSeenTd);

    const actionsTd = document.createElement("td");
    const actionRow = makeEl("div", "action-row");
    for (const grp of state.configuredGroups) {
      const icon = groupIconFor(grp);
      const isSuggested = device.proposed_group_slug && device.proposed_group_slug === grp.slug;
      const btn = makeEl("button", isSuggested ? "btn btn-icon btn-icon-suggested" : "btn btn-icon", icon);
      btn.type = "button";
      btn.title = isSuggested ? `Assign to ${grp.name} (matches IP range)` : `Assign to ${grp.name}`;
      btn.setAttribute("aria-label", `Assign ${device.ip} to ${grp.name}`);
      btn.addEventListener("click", () => classifyDevice(device.ip, "assign", grp.slug));
      actionRow.append(btn);
    }
    if (device.status !== "flagged" || device.status !== "ignored") {
      if (state.configuredGroups.length > 0) {
        const divider = makeEl("span", "action-divider");
        divider.setAttribute("aria-hidden", "true");
        actionRow.append(divider);
      }
    }
    if (device.status !== "flagged") {
      const flagBtn = makeEl("button", "btn btn-icon btn-subtle", "🚩");
      flagBtn.type = "button";
      flagBtn.title = "Flag for later";
      flagBtn.setAttribute("aria-label", `Flag ${device.ip} for later`);
      flagBtn.addEventListener("click", () => classifyDevice(device.ip, "flag"));
      actionRow.append(flagBtn);
    }
    if (device.status !== "ignored") {
      const ignoreBtn = makeEl("button", "btn btn-icon btn-subtle", "🚫");
      ignoreBtn.type = "button";
      ignoreBtn.title = "Ignore device";
      ignoreBtn.setAttribute("aria-label", `Ignore ${device.ip}`);
      ignoreBtn.addEventListener("click", () => classifyDevice(device.ip, "ignore"));
      actionRow.append(ignoreBtn);
    }
    actionsTd.append(actionRow);
    tr.append(actionsTd);
    devicesTbodyEl.append(tr);
    }
  }
}

function renderSuggestedGroups() {
  const existingSlugs = new Set(state.groups.map((g) => String(g.slug || "").toLowerCase()));
  const existingNames = new Set(state.groups.map((g) => String(g.name || "").toLowerCase()));
  const missing = SUGGESTED_GROUPS.filter(
    (item) =>
      !existingSlugs.has(item.slug.toLowerCase()) &&
      !existingNames.has(item.name.toLowerCase()),
  );

  suggestedGroupsBarEl.textContent = "";
  if (missing.length === 0) {
    suggestedGroupsBarEl.hidden = true;
    return;
  }

  suggestedGroupsBarEl.append(makeEl("span", "quick-add-label", "Quick-add categories:"));
  for (const item of missing) {
    const btn = makeEl("button", "btn btn-sm", `+ ${item.name}`);
    btn.type = "button";
    btn.addEventListener("click", async () => {
      try {
        await apiFetch("/api/v1/groups", {
          method: "POST",
          body: JSON.stringify(item),
        });
        showToast(`Added group ${item.name}`);
        await loadDashboard();
      } catch (err) {
        showAlert(alertBannerEl, err.message);
      }
    });
    suggestedGroupsBarEl.append(btn);
  }
  suggestedGroupsBarEl.hidden = false;
}

function resolveDeviceDetails(ip) {
  const detail = (state.ipDetails && state.ipDetails[ip]) || null;
  const tracked = state.devices.find((d) => d.ip === ip) || null;
  const fallbackHost = (state.ipHostnames && state.ipHostnames[ip]) || "";
  const displayName = detail?.display_name || tracked?.display_name || "";
  const upnpName = detail?.upnp_name || tracked?.upnp_name || "";
  const hostname = detail?.hostname || tracked?.hostname || fallbackHost || "";
  const mac = detail?.mac || tracked?.mac || "";
  const vendor = detail?.vendor || tracked?.vendor || "";
  const isRandomizedMac = Boolean(detail?.is_randomized_mac ?? tracked?.is_randomized_mac);
  const label = displayName || upnpName || hostname || "";
  return {
    ip,
    displayName,
    upnpName,
    hostname,
    mac,
    vendor,
    isRandomizedMac,
    label,
  };
}

function openDeviceNameModal(ip, { assignedGroup = null } = {}) {
  const info = resolveDeviceDetails(ip);
  state.namingDeviceIp = ip;
  state.namingAssignedGroup = assignedGroup;
  state.namingSuggested = info.upnpName || info.hostname || "";

  deviceNameTitleEl.textContent = `Name Device (${ip})`;
  devDisplayNameInput.value = info.displayName || "";
  devClearNameBtn.hidden = !info.displayName;

  devDialogMetaEl.textContent = "";
  const metaChips = [];
  if (info.mac) metaChips.push(makeEl("span", "chip chip-mac", info.mac));
  if (info.isRandomizedMac) {
    metaChips.push(makeEl("span", "badge badge-warn", "Private MAC"));
  } else if (info.vendor) {
    metaChips.push(makeEl("span", "chip chip-vendor", info.vendor));
  }
  if (info.upnpName) metaChips.push(makeEl("span", "chip", `UPnP: ${info.upnpName}`));
  else if (info.hostname) metaChips.push(makeEl("span", "chip", `Host: ${info.hostname}`));
  if (metaChips.length === 0) {
    devDialogMetaEl.append(makeEl("span", "muted", `IP: ${ip}`));
  } else {
    for (const c of metaChips) devDialogMetaEl.append(c);
  }

  if (state.namingSuggested && state.namingSuggested !== info.displayName) {
    devUseSuggestedBtn.textContent = `Use detected: ${state.namingSuggested}`;
    devSuggestedWrap.hidden = false;
  } else {
    devSuggestedWrap.hidden = true;
  }

  deviceNameDialog.showModal();
  devDisplayNameInput.focus();
}

devUseSuggestedBtn.addEventListener("click", () => {
  if (state.namingSuggested) {
    devDisplayNameInput.value = state.namingSuggested;
    devDisplayNameInput.focus();
  }
});

deviceNameDialog.addEventListener("close", async () => {
  const choice = deviceNameDialog.returnValue;
  deviceNameDialog.returnValue = "";
  const ip = state.namingDeviceIp;
  const assignedGroup = state.namingAssignedGroup;
  state.namingDeviceIp = null;
  state.namingAssignedGroup = null;
  if (!ip || (choice !== "save" && choice !== "clear")) return;

  const displayName = choice === "clear" ? "" : devDisplayNameInput.value.trim();
  try {
    await apiFetch(`/api/v1/devices/${encodeURIComponent(ip)}`, {
      method: "PUT",
      body: JSON.stringify({
        display_name: displayName,
        assigned_group: assignedGroup || null,
      }),
    });
    showToast(displayName ? `Named ${ip} as "${displayName}"` : `Cleared name for ${ip}`);
    await loadDashboard();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

function renderGroups() {
  renderSuggestedGroups();
  groupsGridEl.textContent = "";
  if (state.groups.length === 0) {
    groupsGridEl.append(makeEl("p", "empty-cell", "No groups yet. Click + Add Group to create one."));
    return;
  }

  for (const group of state.groups) {
    const card = makeEl("article", "group-card");

    const header = makeEl("div", "group-card-header");
    const titleWrap = document.createElement("div");
    const h3 = document.createElement("h3");
    h3.append(makeEl("span", "group-icon", groupIconFor(group)));
    h3.append(document.createTextNode(group.name));
    titleWrap.append(h3);
    if (group.slug) {
      titleWrap.append(makeEl("span", "group-slug", group.slug));
    } else {
      titleWrap.append(makeEl("span", "group-slug", "unmanaged AdGuard client"));
    }
    if (group.ip_range) {
      titleWrap.append(makeEl("span", "group-range-meta", `Range: ${group.ip_range}`));
    }
    header.append(titleWrap);
    if (group.notify_action) {
      header.append(makeEl("span", "badge badge-pending", "Push"));
    }
    card.append(header);

    const idsWrap = document.createElement("div");
    idsWrap.append(makeEl("p", "group-label", `Identifiers (${group.ids.length})`));
    if (!group.exists) {
      idsWrap.append(
        makeEl("p", "muted", "Not in AdGuard yet (auto-created on first device assign)."),
      );
    } else if (group.ids.length === 0) {
      idsWrap.append(makeEl("p", "muted", "No IPs assigned."));
    } else {
      const chipList = makeEl("div", "chip-list");
      for (const ip of group.ids) {
        const info = resolveDeviceDetails(ip);
        const chip = makeEl("span", "chip");
        const tooltipParts = [ip];
        if (info.vendor) tooltipParts.push(info.vendor);
        if (info.mac) tooltipParts.push(info.mac);
        if (info.upnpName && info.upnpName !== info.label) tooltipParts.push(info.upnpName);
        chip.title = tooltipParts.join(" · ");

        if (info.label) {
          chip.append(document.createTextNode(info.label));
          chip.append(makeEl("span", "chip-host", `(${ip})`));
        } else if (info.vendor && !info.isRandomizedMac) {
          chip.append(document.createTextNode(ip));
          chip.append(makeEl("span", "chip-host", `· ${info.vendor}`));
        } else {
          chip.textContent = ip;
        }

        const editBtn = makeEl("button", "chip-edit", "✎");
        editBtn.type = "button";
        editBtn.setAttribute("aria-label", `Name or rename ${ip}`);
        editBtn.title = "Name or rename device";
        editBtn.addEventListener("click", () =>
          openDeviceNameModal(ip, { assignedGroup: group.name }),
        );
        chip.append(editBtn);

        const removeBtn = makeEl("button", "chip-remove", "×");
        removeBtn.type = "button";
        removeBtn.setAttribute("aria-label", `Remove ${ip} from ${group.name}`);
        removeBtn.addEventListener("click", () => {
          const isLast = group.ids.length === 1;
          const devLabel = info.label ? `${info.label} (${ip})` : ip;
          openConfirm({
            title: "Remove IP from group?",
            message: isLast
              ? `Remove ${devLabel} from "${group.name}"? Since it is the last IP in this group, the empty AdGuard Home client will be removed until another device is assigned.`
              : `Remove ${devLabel} from "${group.name}"? If it appears again, Guardian will surface it as a new device.`,
            confirmLabel: "Remove IP",
            onConfirm: async () => {
              const target = group.slug || group.name;
              const res = await apiFetch(
                `/api/v1/groups/${encodeURIComponent(target)}/ips/${encodeURIComponent(ip)}`,
                { method: "DELETE" },
              );
              showToast(
                res.deleted_client
                  ? `Removed ${ip} and cleared empty AdGuard client "${group.name}"`
                  : `Removed ${ip} from ${group.name}`,
              );
              await loadDashboard();
            },
          });
        });
        chip.append(removeBtn);
        chipList.append(chip);
      }
      idsWrap.append(chipList);
    }
    card.append(idsWrap);

    if (group.exists) {
      const svcWrap = document.createElement("div");
      svcWrap.append(makeEl("p", "group-label", "Blocked Services (Managed by Home Assistant)"));
      const blocked = Array.isArray(group.blocked_services) ? group.blocked_services : [];
      if (group.use_global_blocked_services) {
        const list = makeEl("div", "chip-list");
        list.append(makeEl("span", "chip", "Using Global policy"));
        svcWrap.append(list);
      } else if (blocked.length > 0) {
        const list = makeEl("div", "chip-list");
        for (const svc of blocked) {
          list.append(makeEl("span", "chip chip-blocked", svc));
        }
        svcWrap.append(list);
      } else {
        svcWrap.append(makeEl("p", "muted", "None (unrestricted)"));
      }
      svcWrap.append(
        makeEl(
          "p",
          "muted",
          "Blocked services are controlled in Home Assistant so there is one source of truth.",
        ),
      );
      card.append(svcWrap);
    }

    const footer = makeEl("div", "group-card-footer");
    if (group.configured) {
      const editBtn = makeEl("button", "btn btn-sm", "Edit");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => openGroupModal(group));
      const delBtn = makeEl("button", "btn btn-sm", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => {
        openConfirm({
          title: `Delete "${group.name}" from Guardian?`,
          message:
            "This removes the group from Guardian only. Your existing AdGuard Home persistent client stays untouched.",
          confirmLabel: "Delete Group",
          onConfirm: async () => {
            await apiFetch(`/api/v1/groups/${encodeURIComponent(group.slug)}`, {
              method: "DELETE",
            });
            showToast(`Removed group ${group.name}`);
            await loadDashboard();
          },
        });
      });
      footer.append(editBtn, delBtn);
    } else {
      const importBtn = makeEl("button", "btn btn-sm btn-primary", "Manage in Guardian");
      importBtn.type = "button";
      importBtn.addEventListener("click", () =>
        openGroupModal({ slug: slugify(group.name), name: group.name, notify_action: false }, true),
      );
      footer.append(importBtn);
    }
    card.append(footer);

    groupsGridEl.append(card);
  }
}

function renderGroupIconPicker(selected) {
  grpIconPickerEl.textContent = "";
  for (const preset of ICON_PRESETS) {
    const btn = makeEl("button", "btn btn-icon icon-preset-btn", preset);
    btn.type = "button";
    btn.setAttribute("aria-pressed", String(preset === selected));
    btn.title = `Use ${preset}`;
    btn.addEventListener("click", () => {
      grpIconInput.value = preset;
      renderGroupIconPicker(preset);
    });
    grpIconPickerEl.append(btn);
  }
}

function openGroupModal(group = null, isNew = false) {
  const editing = Boolean(group && !isNew);
  state.editingGroupSlug = editing ? group.slug : null;
  groupDialogTitle.textContent = editing ? `Edit Group: ${group.name}` : "Add Group";
  grpSlugInput.value = group?.slug || "";
  grpSlugInput.disabled = editing;
  grpNameInput.value = group?.name || "";
  const currentIcon = groupIconFor(group || {});
  grpIconInput.value = currentIcon;
  renderGroupIconPicker(currentIcon);
  grpIpRangeInput.value = group?.ip_range || "";
  grpNotifyInput.checked = Boolean(group?.notify_action);
  groupDialog.showModal();
}

grpIconInput.addEventListener("input", () => {
  renderGroupIconPicker(grpIconInput.value.trim());
});

document.getElementById("add-group-btn").addEventListener("click", () => openGroupModal(null));

groupDialog.addEventListener("close", async () => {
  const choice = groupDialog.returnValue;
  groupDialog.returnValue = "";
  if (choice !== "save") return;
  try {
    if (state.editingGroupSlug) {
      await apiFetch(`/api/v1/groups/${encodeURIComponent(state.editingGroupSlug)}`, {
        method: "PUT",
        body: JSON.stringify({
          name: grpNameInput.value.trim(),
          notify_action: grpNotifyInput.checked,
          icon: grpIconInput.value.trim(),
          ip_range: grpIpRangeInput.value.trim(),
        }),
      });
      showToast("Group updated");
    } else {
      await apiFetch("/api/v1/groups", {
        method: "POST",
        body: JSON.stringify({
          slug: grpSlugInput.value.trim().toLowerCase(),
          name: grpNameInput.value.trim(),
          notify_action: grpNotifyInput.checked,
          icon: grpIconInput.value.trim(),
          ip_range: grpIpRangeInput.value.trim(),
        }),
      });
      showToast("Group added");
    }
    await loadDashboard();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

async function loadDashboard() {
  showAlert(alertBannerEl, "");
  try {
    const [statusData, devicesData] = await Promise.all([
      apiFetch("/api/v1/status"),
      apiFetch("/api/v1/devices"),
    ]);
    state.configuredGroups = statusData.groups || [];
    state.devices = devicesData.devices || [];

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
    if (statusData.last_error) showAlert(alertBannerEl, statusData.last_error);

    renderDevices();
    renderSettingsGroupIcons();

    try {
      const groupsData = await apiFetch("/api/v1/groups");
      state.groups = groupsData.groups || [];
      state.ipHostnames = groupsData.ip_hostnames || {};
      state.ipDetails = groupsData.ip_details || {};
      renderGroups();
    } catch (grpErr) {
      showAlert(alertBannerEl, grpErr.message);
    }
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
}

async function classifyDevice(ip, action, group) {
  try {
    await apiFetch("/api/v1/actions/classify", {
      method: "POST",
      body: JSON.stringify({ ip, action, group }),
    });
    showToast(action === "assign" ? `Assigned ${ip} to ${group}` : `Marked ${ip} as ${action}`);
    await loadDashboard();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
}

scanBtn.addEventListener("click", async () => {
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning…";
  try {
    const res = await apiFetch("/api/v1/poll", { method: "POST" });
    if (res.error) showAlert(alertBannerEl, res.error);
    else {
      showToast(
        `Scan complete: ${res.unknown_found} unknown, ${res.notifications_sent} alert(s) sent`,
      );
    }
    await loadDashboard();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan Now";
  }
});

document.getElementById("refresh-groups-btn").addEventListener("click", () => loadDashboard());

deviceSearchInput.addEventListener("input", () => {
  state.search = deviceSearchInput.value;
  renderDevices();
});

deviceSortEl.addEventListener("change", () => {
  state.sort = deviceSortEl.value;
  renderDevices();
});

deviceGroupByEl.addEventListener("change", () => {
  state.groupBy = deviceGroupByEl.value;
  renderDevices();
});

deviceGroupFilterEl.addEventListener("change", () => {
  state.groupFilter = deviceGroupFilterEl.value;
  renderDevices();
});

for (const btn of document.querySelectorAll("[data-filter]")) {
  btn.addEventListener("click", () => {
    state.filter = btn.dataset.filter;
    for (const other of document.querySelectorAll("[data-filter]")) {
      other.setAttribute("aria-pressed", String(other === btn));
    }
    renderDevices();
    renderSettingsGroupIcons();
  });
}

function detectLanPrefix() {
  for (const d of state.devices) {
    const m = String(d.ip || "").match(/^(\d+\.\d+\.\d+)\.\d+$/);
    if (m && !m[1].startsWith("127.") && !m[1].startsWith("172.")) {
      return `${m[1]}.`;
    }
  }
  return "192.168.0.";
}

function renderSettingsGroupIcons() {
  if (!settingsGroupIconsListEl) return;
  settingsGroupIconsListEl.textContent = "";
  if (state.configuredGroups.length === 0) {
    settingsGroupIconsListEl.append(makeEl("p", "muted", "No configured groups yet."));
    return;
  }
  for (const grp of state.configuredGroups) {
    const row = makeEl("div", "settings-icon-row");
    const label = document.createElement("label");
    const inputId = `set-grp-icon-${grp.slug}`;
    label.htmlFor = inputId;
    label.textContent = grp.name;

    const input = document.createElement("input");
    input.id = inputId;
    input.type = "text";
    input.maxLength = 16;
    input.value = groupIconFor(grp);
    input.dataset.groupSlug = grp.slug;
    input.className = "settings-icon-input";

    const select = document.createElement("select");
    select.setAttribute("aria-label", `Preset icon for ${grp.name}`);
    select.className = "settings-icon-preset";
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "Pick…";
    select.append(blank);
    for (const preset of ICON_PRESETS) {
      const opt = document.createElement("option");
      opt.value = preset;
      opt.textContent = preset;
      if (preset === input.value) opt.selected = true;
      select.append(opt);
    }
    select.addEventListener("change", () => {
      if (select.value) input.value = select.value;
    });

    const rangeInput = document.createElement("input");
    rangeInput.type = "text";
    rangeInput.maxLength = 255;
    rangeInput.value = grp.ip_range || "";
    rangeInput.placeholder = "e.g. 192.168.0.40-49";
    rangeInput.dataset.rangeSlug = grp.slug;
    rangeInput.className = "settings-range-input";
    rangeInput.setAttribute("aria-label", `IP range for ${grp.name}`);

    row.append(label, input, select, rangeInput);
    settingsGroupIconsListEl.append(row);
  }
}

document.getElementById("settings-suggest-ranges-btn").addEventListener("click", () => {
  const prefix = detectLanPrefix();
  const suggested = {
    "self-hosted": `${prefix}1-19, ${prefix}178, ${prefix}185`,
    trusted: `${prefix}20-39`,
    son: `${prefix}40-49`,
    daughter: `${prefix}50-59`,
    tvs: `${prefix}60-69`,
    iot: `${prefix}70-99`,
    guests: `${prefix}100-250`,
  };
  let filled = 0;
  for (const inp of settingsGroupIconsListEl.querySelectorAll("input[data-range-slug]")) {
    const slug = inp.dataset.rangeSlug;
    if (suggested[slug] && !inp.value.trim()) {
      inp.value = suggested[slug];
      filled += 1;
    }
  }
  showToast(
    filled > 0
      ? `Suggested ${filled} range(s) — click Save Icons & Ranges to apply`
      : "All matching groups already have ranges set",
  );
});

document.getElementById("settings-icons-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const iconInputs = settingsGroupIconsListEl.querySelectorAll("input[data-group-slug]");
    const rangeBySlug = new Map();
    for (const r of settingsGroupIconsListEl.querySelectorAll("input[data-range-slug]")) {
      rangeBySlug.set(r.dataset.rangeSlug, r.value.trim());
    }
    await Promise.all(
      [...iconInputs].map((inp) =>
        apiFetch(`/api/v1/groups/${encodeURIComponent(inp.dataset.groupSlug)}`, {
          method: "PUT",
          body: JSON.stringify({
            icon: inp.value.trim(),
            ip_range: rangeBySlug.get(inp.dataset.groupSlug) ?? "",
          }),
        }),
      ),
    );
    showToast("Group icons & IP ranges saved");
    await loadDashboard();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

// ======================================================================
// Settings Tab
// ======================================================================
async function loadSettings() {
  try {
    const s = await apiFetch("/api/v1/settings");
    document.getElementById("set-ag-url").value = s.adguard_url || "";
    document.getElementById("set-ag-user").value = s.adguard_username || "";
    document.getElementById("set-ag-pw").value = "";
    document.getElementById("set-ag-pw").placeholder = s.has_adguard_password
      ? "Leave blank to keep saved password"
      : "Enter AdGuard password";
    document.getElementById("set-ha-url").value = s.ha_url || "";
    document.getElementById("set-ha-token").value = "";
    document.getElementById("set-ha-token").placeholder = s.has_ha_token
      ? "Leave blank to keep saved token"
      : "Enter HA long-lived token";
    document.getElementById("set-ha-services").value = s.ha_notify_services || "";
    document.getElementById("set-include-flag").checked = Boolean(s.notify_include_flag);
    document.getElementById("set-poll-interval").value = String(s.poll_interval_seconds || 60);
    document.getElementById("set-ignore-ips").value = s.ignore_ips || "";
    document.getElementById("set-auto-create").checked = Boolean(s.auto_create_clients);
    document.getElementById("set-lan-discovery").checked = s.enable_lan_discovery !== false;
    document.getElementById("set-online-oui").checked = s.enable_online_oui !== false;
    document.getElementById("set-key-preview").textContent = s.api_key_preview || "Not set";
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
}

document.getElementById("settings-ag-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const payload = {
      adguard_url: document.getElementById("set-ag-url").value.trim(),
      adguard_username: document.getElementById("set-ag-user").value.trim(),
    };
    const pw = document.getElementById("set-ag-pw").value;
    if (pw) payload.adguard_password = pw;
    await apiFetch("/api/v1/settings", { method: "PUT", body: JSON.stringify(payload) });
    showToast("AdGuard settings saved");
    await Promise.all([loadSettings(), loadDashboard()]);
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

document.getElementById("set-test-ag-btn").addEventListener("click", async () => {
  const el = document.getElementById("set-ag-status");
  el.textContent = "Testing…";
  try {
    const res = await apiFetch("/api/v1/settings/test-adguard", {
      method: "POST",
      body: JSON.stringify({
        adguard_url: document.getElementById("set-ag-url").value.trim(),
        adguard_username: document.getElementById("set-ag-user").value.trim(),
        adguard_password: document.getElementById("set-ag-pw").value || undefined,
      }),
    });
    el.textContent = res.ok
      ? `Connected! ${res.client_count} persistent client(s).`
      : `Failed: ${res.detail || "Check credentials"}`;
  } catch (err) {
    el.textContent = `Failed: ${err.message}`;
  }
});

document.getElementById("settings-ha-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const payload = {
      ha_url: document.getElementById("set-ha-url").value.trim(),
      ha_notify_services: document.getElementById("set-ha-services").value.trim(),
      notify_include_flag: document.getElementById("set-include-flag").checked,
    };
    const tok = document.getElementById("set-ha-token").value.trim();
    if (tok) payload.ha_token = tok;
    await apiFetch("/api/v1/settings", { method: "PUT", body: JSON.stringify(payload) });
    showToast("Home Assistant settings saved");
    await loadSettings();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

document.getElementById("set-test-ha-btn").addEventListener("click", async () => {
  const el = document.getElementById("set-ha-status");
  el.textContent = "Sending…";
  try {
    const res = await apiFetch("/api/v1/settings/test-ha", {
      method: "POST",
      body: JSON.stringify({
        ha_url: document.getElementById("set-ha-url").value.trim(),
        ha_token: document.getElementById("set-ha-token").value.trim() || undefined,
        ha_notify_services: document.getElementById("set-ha-services").value.trim(),
      }),
    });
    el.textContent = res.ok
      ? `Sent to ${(res.sent || []).join(", ")}!`
      : `Failed: ${(res.errors || []).join("; ") || res.detail || "Check settings"}`;
  } catch (err) {
    el.textContent = `Failed: ${err.message}`;
  }
});

document.getElementById("settings-poller-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await apiFetch("/api/v1/settings", {
      method: "PUT",
      body: JSON.stringify({
        poll_interval_seconds: Number(document.getElementById("set-poll-interval").value),
        ignore_ips: document.getElementById("set-ignore-ips").value.trim(),
        auto_create_clients: document.getElementById("set-auto-create").checked,
        enable_lan_discovery: document.getElementById("set-lan-discovery").checked,
        enable_online_oui: document.getElementById("set-online-oui").checked,
      }),
    });
    showToast("Poller settings saved");
    await loadSettings();
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

document.getElementById("set-reveal-key-btn").addEventListener("click", async () => {
  try {
    const res = await apiFetch("/api/v1/settings/api-key");
    document.getElementById("set-ha-secret-line").textContent = res.ha_secret_line;
    document.getElementById("set-key-reveal-wrap").hidden = false;
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

document.getElementById("set-copy-key-btn").addEventListener("click", () => {
  copyText(document.getElementById("set-ha-secret-line").textContent);
});

document.getElementById("set-rotate-key-btn").addEventListener("click", () => {
  openConfirm({
    title: "Rotate Home Assistant API key?",
    message:
      "The current key will stop working immediately. You will need to update adguard_guardian_auth_header in Home Assistant's secrets.yaml.",
    confirmLabel: "Rotate Key",
    onConfirm: async () => {
      const res = await apiFetch("/api/v1/settings/rotate-api-key", { method: "POST" });
      document.getElementById("set-key-preview").textContent = res.api_key_preview;
      document.getElementById("set-ha-secret-line").textContent = res.ha_secret_line;
      document.getElementById("set-key-reveal-wrap").hidden = false;
      showToast("API key rotated");
    },
  });
});

document.getElementById("settings-pw-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await apiFetch("/api/v1/auth/password", {
      method: "POST",
      body: JSON.stringify({
        current_password: document.getElementById("pw-current").value,
        new_password: document.getElementById("pw-new").value,
      }),
    });
    document.getElementById("pw-current").value = "";
    document.getElementById("pw-new").value = "";
    showToast("Admin password updated");
  } catch (err) {
    showAlert(alertBannerEl, err.message);
  }
});

boot();
