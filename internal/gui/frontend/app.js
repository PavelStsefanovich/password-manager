(function () {
  "use strict";

  const state = {
    bootstrap: null,
    vault: null,
    secrets: [],
    selectedId: null,
    sortCol: "name",
    sortAsc: true,
    vaultModalMode: "open", // "open" | "create"
    secretModalMode: "view", // "view" | "add" | "edit"
    currentSecret: null,
    pendingConflictAction: null,
    lastActivitySent: 0,
  };

  const copyResetTimers = new WeakMap();
  let copyFeedbackTimer = null;

  function flashCopySuccess(btn) {
    if (!btn) return;
    const prev = copyResetTimers.get(btn);
    if (prev) {
      clearTimeout(prev);
    }
    btn.classList.add("copied");
    const timer = setTimeout(() => {
      btn.classList.remove("copied");
      copyResetTimers.delete(btn);
    }, 2000);
    copyResetTimers.set(btn, timer);
  }

  function resetCopyIndicators() {
    document.querySelectorAll(".btn-icon.copied").forEach((btn) => {
      const prev = copyResetTimers.get(btn);
      if (prev) {
        clearTimeout(prev);
        copyResetTimers.delete(btn);
      }
      btn.classList.remove("copied");
    });
    if (copyFeedbackTimer) {
      clearTimeout(copyFeedbackTimer);
      copyFeedbackTimer = null;
    }
    $("secretCopyFeedback").classList.add("hidden");
  }

  function api() {
    if (!window.go || !window.go.gui || !window.go.gui.Backend) {
      throw new Error("Wails backend bindings not available");
    }
    return window.go.gui.Backend;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function setStatus(msg) {
    $("statusMessage").textContent = msg || "Ready";
  }

  function showError(elId, msg) {
    const el = $(elId);
    if (!msg) {
      el.textContent = "";
      el.classList.add("hidden");
    } else {
      el.textContent = msg;
      el.classList.remove("hidden");
    }
  }

  function focusSearch() {
    const input = $("searchInput");
    if (input && isNoModalOpen()) {
      input.focus();
      input.select();
    }
  }

  function isNoModalOpen() {
    const modals = document.querySelectorAll(".modal-backdrop");
    for (const m of modals) {
      if (!m.classList.contains("hidden")) {
        return false;
      }
    }
    return true;
  }

  async function setVaultReadOnly(readOnly) {
    if (!state.vault || !state.vault.open) return;
    if (state.vault.read_only === readOnly) return;
    try {
      state.vault = await api().SetReadOnly(readOnly);
    } catch (err) {
      setStatus(`Failed to update vault mode: ${err}`);
    }
  }

  function closeAllModals() {
    document.querySelectorAll(".modal-backdrop").forEach((m) => {
      if (m.id !== "inactivityModal") {
        m.classList.add("hidden");
      }
    });
    resetCopyIndicators();
    if (state.vault && state.vault.open && !state.vault.read_only) {
      setVaultReadOnly(true);
    }
    focusSearch();
  }

  function applyThemeLocal(mode) {
    const valid = mode === "light" || mode === "dark" ? mode : "system";
    document.documentElement.setAttribute("data-theme", valid);
    $("setThemeSelect").value = valid;

    $("iconThemeSystem").classList.toggle("hidden", valid !== "system");
    $("iconThemeLight").classList.toggle("hidden", valid !== "light");
    $("iconThemeDark").classList.toggle("hidden", valid !== "dark");

    $("themeOptSystem").classList.toggle("active", valid === "system");
    $("themeOptLight").classList.toggle("active", valid === "light");
    $("themeOptDark").classList.toggle("active", valid === "dark");
  }

  function formatTimestamp(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function sortSecretsList(list) {
    const col = state.sortCol;
    const asc = state.sortAsc;
    return [...list].sort((a, b) => {
      let cmp = 0;
      if (col === "updated_at") {
        cmp = new Date(a.updated_at).getTime() - new Date(b.updated_at).getTime();
      } else {
        const va = String(a[col] || "").toLowerCase();
        const vb = String(b[col] || "").toLowerCase();
        cmp = va.localeCompare(vb);
      }
      if (cmp === 0) {
        cmp = a.id - b.id;
      }
      return asc ? cmp : -cmp;
    });
  }

  function updateControls() {
    const hasVault = !!(state.vault && state.vault.open);

    $("btnAdd").disabled = !hasVault;

    $("menuChangePassword").disabled = !hasVault;
    $("menuLockVault").disabled = !hasVault;
    $("menuDeleteVault").disabled = !hasVault;

    $("themeMenuWrap").classList.toggle("hidden", !hasVault);
    $("btnSettings").classList.toggle("hidden", !hasVault);
    if (!hasVault) {
      $("themeDropdown").classList.add("hidden");
    }

    if (!hasVault) {
      $("vaultSecretCount").textContent = "";
      $("vaultSecretCount").classList.add("hidden");
      $("vaultBadgeSep").classList.add("hidden");
      $("vaultBadge").textContent = "No vault open";
      $("vaultBadge").title = "";
    } else {
      const count = typeof state.vault.secret_count === "number" ? state.vault.secret_count : state.secrets.length;
      $("vaultSecretCount").textContent = `${count} ${count === 1 ? "secret" : "secrets"}`;
      $("vaultSecretCount").classList.remove("hidden");
      $("vaultBadgeSep").classList.remove("hidden");
      $("vaultBadge").textContent = state.vault.source_path;
      $("vaultBadge").title = state.vault.source_path;
    }
  }

  function renderTable() {
    const tbody = $("secretsBody");
    tbody.textContent = "";

    const cols = ["name", "identity", "url", "updated_at"];
    for (const c of cols) {
      const span = $(`sort-${c}`);
      if (span) {
        span.textContent = state.sortCol === c ? (state.sortAsc ? "↑" : "↓") : "";
      }
    }

    const empty = $("emptyState");
    const hasVault = !!(state.vault && state.vault.open);
    const query = $("searchInput").value.trim();

    if (!hasVault) {
      empty.classList.remove("hidden");
      $("emptyTitle").textContent = "No vault is open";
      $("emptySub").textContent = "Open an existing .spmv vault or create a new one to begin.";
      $("emptyActions").classList.remove("hidden");
      updateControls();
      return;
    }

    const sorted = sortSecretsList(state.secrets);
    if (sorted.length === 0) {
      empty.classList.remove("hidden");
      $("emptyActions").classList.add("hidden");
      if (query) {
        $("emptyTitle").textContent = "No matching secrets";
        $("emptySub").textContent = "Try clearing or adjusting your search filter.";
      } else {
        $("emptyTitle").textContent = "This vault is empty";
        $("emptySub").textContent = "Click the + button above to store your first credential.";
      }
      state.selectedId = null;
      updateControls();
      return;
    }

    empty.classList.add("hidden");

    let selectionStillVisible = false;
    for (const sec of sorted) {
      const tr = document.createElement("tr");
      tr.dataset.id = String(sec.id);
      if (sec.id === state.selectedId) {
        tr.classList.add("selected");
        selectionStillVisible = true;
      }

      const tdName = document.createElement("td");
      tdName.textContent = sec.name;
      const tdIdentity = document.createElement("td");
      tdIdentity.textContent = sec.identity;
      const tdUrl = document.createElement("td");
      tdUrl.textContent = sec.url;
      const tdUpdated = document.createElement("td");
      tdUpdated.textContent = formatTimestamp(sec.updated_at);

      tr.appendChild(tdName);
      tr.appendChild(tdIdentity);
      tr.appendChild(tdUrl);
      tr.appendChild(tdUpdated);

      tr.addEventListener("click", () => {
        state.selectedId = sec.id;
        tbody.querySelectorAll("tr.selected").forEach((r) => r.classList.remove("selected"));
        tr.classList.add("selected");
        updateControls();
      });

      tr.addEventListener("dblclick", () => {
        state.selectedId = sec.id;
        tbody.querySelectorAll("tr.selected").forEach((r) => r.classList.remove("selected"));
        tr.classList.add("selected");
        updateControls();
        openSecretView(sec.id);
      });

      tbody.appendChild(tr);
    }

    if (!selectionStillVisible) {
      state.selectedId = null;
    }
    updateControls();
  }

  async function refreshSecrets() {
    if (!state.vault || !state.vault.open) {
      state.secrets = [];
      renderTable();
      return;
    }
    const query = $("searchInput").value;
    try {
      state.secrets = (await api().ListSecrets(query)) || [];
      renderTable();
    } catch (err) {
      setStatus(`Error loading secrets: ${err}`);
    }
  }

  // Vault Open / Create Modal
  function openVaultModal(mode) {
    state.vaultModalMode = mode === "create" ? "create" : "open";
    const isCreate = state.vaultModalMode === "create";

    $("vaultModalTitle").textContent = isCreate ? "Create New Vault" : "Open Vault";
    $("tabOpenVault").classList.toggle("active", !isCreate);
    $("tabCreateVault").classList.toggle("active", isCreate);
    $("vaultConfirmGroup").classList.toggle("hidden", !isCreate);
    $("btnVaultModalSubmit").textContent = isCreate ? "Create Vault" : "Unlock";

    if (!isCreate && state.bootstrap && state.bootstrap.last_vault_exists) {
      $("vaultPathInput").value = state.bootstrap.last_vault_path;
    } else if (isCreate && $("vaultPathInput").value === (state.bootstrap && state.bootstrap.last_vault_path)) {
      $("vaultPathInput").value = "";
    }

    $("vaultPasswordInput").value = "";
    $("vaultConfirmInput").value = "";
    showError("vaultModalError", "");

    $("vaultModal").classList.remove("hidden");
    if ($("vaultPathInput").value.trim()) {
      $("vaultPasswordInput").focus();
    } else {
      $("vaultPathInput").focus();
    }
  }

  async function submitVaultModal() {
    const path = $("vaultPathInput").value.trim();
    const pw = $("vaultPasswordInput").value;
    const isCreate = state.vaultModalMode === "create";

    if (!path) {
      showError("vaultModalError", "Please choose a .spmv vault file path.");
      return;
    }
    if (!pw) {
      showError("vaultModalError", "Please enter a master password.");
      return;
    }
    if (isCreate && pw !== $("vaultConfirmInput").value) {
      showError("vaultModalError", "Passwords do not match.");
      return;
    }

    try {
      let snap;
      if (isCreate) {
        snap = await api().CreateVault(path, pw);
        snap = await api().SetReadOnly(true);
        setStatus("New vault created");
      } else {
        snap = await api().OpenVault(path, pw, true);
        setStatus("Vault unlocked");
      }
      state.vault = snap;
      state.selectedId = null;
      if (state.bootstrap) {
        state.bootstrap.last_vault_path = snap.source_path;
        state.bootstrap.last_vault_exists = true;
      }
      $("vaultPasswordInput").value = "";
      $("vaultConfirmInput").value = "";
      closeAllModals();
      await refreshSecrets();
      focusSearch();
    } catch (err) {
      showError("vaultModalError", String(err));
    }
  }

  // Secret View / Add / Edit Modal
  function configureSecretModal(mode, detail) {
    state.secretModalMode = mode;
    state.currentSecret = detail || null;
    const isView = mode === "view";
    const isEdit = mode === "edit";
    const hasVault = !!(state.vault && state.vault.open);

    $("secretModalTitle").textContent = isView ? "View Secret" : isEdit ? "Edit Secret" : "Add Secret";
    $("secretModalMeta").textContent = detail && detail.updated_at ? `Updated ${formatTimestamp(detail.updated_at)}` : "";

    const inputs = [$("secNameInput"), $("secIdentityInput"), $("secSecretInput"), $("secUrlInput"), $("secNotesInput")];
    for (const inp of inputs) {
      inp.readOnly = isView;
    }

    $("secNameInput").value = detail ? detail.name : "";
    $("secIdentityInput").value = detail ? detail.identity : "";
    $("secSecretInput").value = detail ? detail.secret : "";
    $("secSecretInput").type = "password";
    $("iconEyeShow").classList.remove("hidden");
    $("iconEyeHide").classList.add("hidden");
    $("secUrlInput").value = detail ? detail.url : "";
    $("secNotesInput").value = detail ? detail.notes : "";

    $("btnCopyName").classList.toggle("hidden", !isView);
    $("btnSecretModalSave").classList.toggle("hidden", isView);
    $("btnSecretModalCancel").textContent = isView ? "Close" : "Cancel";

    // Edit icon appears ONLY in View Mode (temporarily unlocks edits when clicked);
    // Delete icon appears ONLY in Edit Mode (never in View Mode or Add Mode).
    $("btnSwitchToEdit").classList.toggle("hidden", !(isView && hasVault));
    $("btnDeleteSecretInModal").classList.toggle("hidden", !(isEdit && hasVault));

    resetCopyIndicators();
    showError("secretModalError", "");
    $("secretModal").classList.remove("hidden");

    if (!isView) {
      $("secNameInput").focus();
    }
  }

  async function openSecretView(id) {
    try {
      const detail = await api().GetSecret(id);
      configureSecretModal("view", detail);
    } catch (err) {
      setStatus(`Failed to load secret: ${err}`);
    }
  }

  async function saveSecretModal(force) {
    const payload = {
      id: state.secretModalMode === "edit" && state.currentSecret ? state.currentSecret.id : 0,
      name: $("secNameInput").value,
      identity: $("secIdentityInput").value,
      secret: $("secSecretInput").value,
      url: $("secUrlInput").value,
      notes: $("secNotesInput").value,
    };

    try {
      const isEdit = state.secretModalMode === "edit";
      const outcome = isEdit
        ? await api().UpdateSecret(payload, !!force)
        : await api().AddSecret(payload, !!force);

      if (outcome.conflict) {
        showConflictModal(outcome.conflict_message, () => saveSecretModal(true));
        return;
      }

      state.vault = outcome.vault;
      if (outcome.secret_id) {
        state.selectedId = outcome.secret_id;
      }
      await setVaultReadOnly(true);
      closeAllModals();
      setStatus(isEdit ? "Secret updated" : "Secret added");
      await refreshSecrets();
      focusSearch();
    } catch (err) {
      showError("secretModalError", String(err));
    }
  }

  async function copyModalField(btn, val, label, isSensitive) {
    try {
      const value = val || "";
      if (isSensitive) {
        await api().CopySecretToClipboard(value);
      } else {
        await api().CopyToClipboard(value);
      }
      flashCopySuccess(btn);
      const clearSec = (state.bootstrap && state.bootstrap.clipboard_clear_seconds) || 30;
      const msg = isSensitive && value
        ? `Copied ${label} (clears in ${clearSec}s)`
        : `Copied ${label}`;
      const fb = $("secretCopyFeedback");
      fb.textContent = msg;
      fb.classList.remove("hidden");
      if (copyFeedbackTimer) {
        clearTimeout(copyFeedbackTimer);
      }
      copyFeedbackTimer = setTimeout(() => {
        fb.classList.add("hidden");
        copyFeedbackTimer = null;
      }, 2000);
      setStatus(isSensitive && value ? `Copied ${label} (clears in ${clearSec}s)` : `Copied ${label} to clipboard`);
    } catch (err) {
      setStatus(`Clipboard copy failed: ${err}`);
    }
  }

  // Conflict Modal
  function showConflictModal(message, retryForceFn) {
    state.pendingConflictAction = retryForceFn;
    $("conflictDesc").textContent = message || "Vault modified externally since it was opened.";
    $("conflictModal").classList.remove("hidden");
  }

  // Import SQLite Modal
  function openImportModal() {
    $("importSrcInput").value = "";
    $("importDstInput").value = "";
    $("importPwInput").value = "";
    showError("importModalError", "");
    $("importModal").classList.remove("hidden");
    $("importSrcInput").focus();
  }

  async function submitImportModal() {
    const src = $("importSrcInput").value.trim();
    const dst = $("importDstInput").value.trim();
    const pw = $("importPwInput").value;
    try {
      const res = await api().ImportLegacySQLite(src, dst, pw);
      state.vault = await api().SetReadOnly(true);
      state.selectedId = null;
      $("importPwInput").value = "";
      closeAllModals();
      setStatus(`Imported ${res.imported_count} secret(s) from v1 SQLite vault`);
      await refreshSecrets();
      focusSearch();
    } catch (err) {
      showError("importModalError", String(err));
    }
  }

  // Change Password Modal
  function openPasswdModal() {
    $("newPwInput").value = "";
    $("confirmPwInput").value = "";
    showError("passwdModalError", "");
    $("passwdModal").classList.remove("hidden");
    $("newPwInput").focus();
  }

  async function submitPasswdModal(force) {
    const p1 = $("newPwInput").value;
    const p2 = $("confirmPwInput").value;
    if (!p1) {
      showError("passwdModalError", "Master password cannot be empty.");
      return;
    }
    if (p1 !== p2) {
      showError("passwdModalError", "Passwords do not match.");
      return;
    }
    try {
      const outcome = await api().ChangeMasterPassword(p1, !!force);
      if (outcome.conflict) {
        showConflictModal(outcome.conflict_message, () => submitPasswdModal(true));
        return;
      }
      state.vault = outcome.vault;
      $("newPwInput").value = "";
      $("confirmPwInput").value = "";
      await setVaultReadOnly(true);
      closeAllModals();
      setStatus("Master password updated");
      updateControls();
    } catch (err) {
      showError("passwdModalError", String(err));
    }
  }

  // Delete Secret Modal (triggered from inside Edit Secret modal)
  function openDeleteSecretModal() {
    if (!state.currentSecret) return;
    $("deleteSecretDesc").textContent = `Are you sure you want to delete secret "${state.currentSecret.name}"?`;
    showError("deleteSecretError", "");
    $("deleteSecretModal").classList.remove("hidden");
  }

  async function confirmDeleteSecret(force) {
    if (!state.currentSecret) return;
    const targetId = state.currentSecret.id;
    try {
      const outcome = await api().DeleteSecret(targetId, !!force);
      if (outcome.conflict) {
        showConflictModal(outcome.conflict_message, () => confirmDeleteSecret(true));
        return;
      }
      state.vault = outcome.vault;
      state.currentSecret = null;
      state.selectedId = null;
      await setVaultReadOnly(true);
      closeAllModals();
      setStatus("Secret deleted");
      await refreshSecrets();
      focusSearch();
    } catch (err) {
      showError("deleteSecretError", String(err));
    }
  }

  // Delete Vault Modal
  function openDeleteVaultModal() {
    if (!state.vault || !state.vault.open) return;
    $("deleteVaultDesc").textContent = `This will permanently delete "${state.vault.source_path}" from disk.`;
    $("deleteConfirmInput").value = "";
    showError("deleteVaultError", "");
    $("deleteVaultModal").classList.remove("hidden");
    $("deleteConfirmInput").focus();
  }

  async function submitDeleteVault() {
    try {
      await api().DeleteVault($("deleteConfirmInput").value);
      state.vault = null;
      state.secrets = [];
      state.selectedId = null;
      if (state.bootstrap) {
        state.bootstrap.last_vault_path = "";
        state.bootstrap.last_vault_exists = false;
      }
      closeAllModals();
      setStatus("Vault deleted");
      renderTable();
    } catch (err) {
      showError("deleteVaultError", String(err));
    }
  }

  // Settings Modal
  async function openSettingsModal() {
    if (!state.vault || !state.vault.open) return;
    try {
      const boot = await api().Bootstrap();
      state.bootstrap = boot;
      $("setThemeSelect").value = boot.default_theme || "system";
      $("setTimeoutInput").value = String(boot.timeout_seconds || 300);
      $("setWarningInput").value = String(boot.warning_seconds || 60);
      $("setClipboardInput").value = String(boot.clipboard_clear_seconds || 30);
      $("setConfigPath").value = boot.config_path || "";
      showError("settingsError", "");
      $("settingsModal").classList.remove("hidden");
    } catch (err) {
      setStatus(`Failed to load settings: ${err}`);
    }
  }

  async function submitSettingsModal() {
    const tSec = Number.parseInt($("setTimeoutInput").value, 10);
    const wSec = Number.parseInt($("setWarningInput").value, 10);
    const cSec = Number.parseInt($("setClipboardInput").value, 10);
    const req = {
      default_theme: $("setThemeSelect").value,
      timeout_seconds: Number.isNaN(tSec) ? 0 : tSec,
      warning_seconds: Number.isNaN(wSec) ? 0 : wSec,
      clipboard_clear_seconds: Number.isNaN(cSec) ? -1 : cSec,
    };
    try {
      const boot = await api().SaveSettings(req);
      state.bootstrap = boot;
      applyThemeLocal(boot.default_theme);
      closeAllModals();
      setStatus("Settings saved");
    } catch (err) {
      showError("settingsError", String(err));
    }
  }

  function bindEvents() {
    const vaultDropdown = $("vaultDropdown");
    const themeDropdown = $("themeDropdown");

    $("btnVaultMenu").addEventListener("click", (e) => {
      e.stopPropagation();
      themeDropdown.classList.add("hidden");
      vaultDropdown.classList.toggle("hidden");
    });

    $("btnThemeMenu").addEventListener("click", (e) => {
      e.stopPropagation();
      vaultDropdown.classList.add("hidden");
      themeDropdown.classList.toggle("hidden");
    });

    document.addEventListener("click", () => {
      vaultDropdown.classList.add("hidden");
      themeDropdown.classList.add("hidden");
    });

    document.querySelectorAll("[data-theme-opt]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mode = btn.getAttribute("data-theme-opt");
        themeDropdown.classList.add("hidden");
        try {
          const applied = await api().SetTheme(mode);
          if (state.bootstrap) {
            state.bootstrap.default_theme = applied;
          }
          applyThemeLocal(applied);
          setStatus(`Theme: ${applied}`);
        } catch (err) {
          setStatus(`Theme switch failed: ${err}`);
        }
      });
    });

    $("menuOpenVault").addEventListener("click", () => openVaultModal("open"));
    $("menuNewVault").addEventListener("click", () => openVaultModal("create"));
    $("menuImportSQLite").addEventListener("click", openImportModal);
    $("menuChangePassword").addEventListener("click", async () => {
      await setVaultReadOnly(false);
      openPasswdModal();
    });
    $("menuLockVault").addEventListener("click", async () => {
      await api().LockVault();
      state.vault = null;
      state.secrets = [];
      state.selectedId = null;
      setStatus("Vault locked");
      renderTable();
      openVaultModal("open");
    });
    $("menuDeleteVault").addEventListener("click", openDeleteVaultModal);

    $("emptyBtnOpen").addEventListener("click", () => openVaultModal("open"));
    $("emptyBtnNew").addEventListener("click", () => openVaultModal("create"));

    $("btnSettings").addEventListener("click", openSettingsModal);
    $("btnAbout").addEventListener("click", () => {
      if (state.bootstrap) {
        $("aboutName").textContent = state.bootstrap.app_display_name;
        $("aboutVersion").textContent = `v${state.bootstrap.version}`;
        $("aboutHomePage").textContent = state.bootstrap.home_page;
      }
      $("aboutModal").classList.remove("hidden");
    });
    $("aboutHomePage").addEventListener("click", async () => {
      try {
        await api().OpenHomePage();
      } catch (err) {
        setStatus(`Failed to open homepage: ${err}`);
      }
    });
    $("btnAboutClose").addEventListener("click", closeAllModals);

    // Main Toolbar
    $("btnAdd").addEventListener("click", async () => {
      await setVaultReadOnly(false);
      configureSecretModal("add", null);
    });

    // Search & Sorting
    $("searchInput").addEventListener("input", () => {
      refreshSecrets();
    });
    $("searchInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        if (state.selectedId) {
          openSecretView(state.selectedId);
        } else if (state.secrets.length === 1) {
          state.selectedId = state.secrets[0].id;
          renderTable();
          openSecretView(state.selectedId);
        }
      }
    });

    document.querySelectorAll(".secrets-table thead th.sortable").forEach((th) => {
      th.addEventListener("click", () => {
        const col = th.dataset.col;
        if (state.sortCol === col) {
          state.sortAsc = !state.sortAsc;
        } else {
          state.sortCol = col;
          state.sortAsc = true;
        }
        renderTable();
      });
    });

    // Vault Modal controls
    $("tabOpenVault").addEventListener("click", () => openVaultModal("open"));
    $("tabCreateVault").addEventListener("click", () => openVaultModal("create"));
    $("btnBrowseVault").addEventListener("click", async () => {
      try {
        const chosen = state.vaultModalMode === "create"
          ? await api().BrowseSaveVault()
          : await api().BrowseOpenVault();
        if (chosen) {
          $("vaultPathInput").value = chosen;
          $("vaultPasswordInput").focus();
        }
      } catch (err) {
        showError("vaultModalError", String(err));
      }
    });
    $("btnVaultModalCancel").addEventListener("click", closeAllModals);
    $("btnVaultModalSubmit").addEventListener("click", submitVaultModal);
    $("vaultPasswordInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") submitVaultModal();
    });
    $("vaultConfirmInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") submitVaultModal();
    });

    // Secret Modal controls
    $("btnCopyName").addEventListener("click", () => copyModalField($("btnCopyName"), $("secNameInput").value, "name", false));
    $("btnCopyIdentity").addEventListener("click", () => copyModalField($("btnCopyIdentity"), $("secIdentityInput").value, "identity", false));
    $("btnCopySecret").addEventListener("click", () => copyModalField($("btnCopySecret"), $("secSecretInput").value, "secret", true));
    $("btnCopyUrl").addEventListener("click", () => copyModalField($("btnCopyUrl"), $("secUrlInput").value, "URL", false));
    $("btnToggleSecretVis").addEventListener("click", () => {
      const inp = $("secSecretInput");
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      $("iconEyeShow").classList.toggle("hidden", show);
      $("iconEyeHide").classList.toggle("hidden", !show);
    });
    $("btnSwitchToEdit").addEventListener("click", async () => {
      if (state.currentSecret) {
        await setVaultReadOnly(false);
        configureSecretModal("edit", state.currentSecret);
      }
    });
    $("btnDeleteSecretInModal").addEventListener("click", openDeleteSecretModal);
    $("btnSecretModalCancel").addEventListener("click", closeAllModals);
    $("btnSecretModalSave").addEventListener("click", () => saveSecretModal(false));

    // Import Modal controls
    $("btnBrowseImportSrc").addEventListener("click", async () => {
      try {
        const chosen = await api().BrowseOpenLegacyDB();
        if (chosen) {
          $("importSrcInput").value = chosen;
          if (!$("importDstInput").value.trim()) {
            $("importDstInput").value = chosen.replace(/\.[^/.]+$/, "") + ".spmv";
          }
        }
      } catch (err) {
        showError("importModalError", String(err));
      }
    });
    $("btnBrowseImportDst").addEventListener("click", async () => {
      try {
        const chosen = await api().BrowseSaveVault();
        if (chosen) {
          $("importDstInput").value = chosen;
        }
      } catch (err) {
        showError("importModalError", String(err));
      }
    });
    $("btnImportCancel").addEventListener("click", closeAllModals);
    $("btnImportSubmit").addEventListener("click", submitImportModal);

    // Change Password Modal controls
    $("btnPasswdCancel").addEventListener("click", closeAllModals);
    $("btnPasswdSubmit").addEventListener("click", () => submitPasswdModal(false));

    // Delete Secret Modal (if cancelled, return cleanly to the Edit Secret modal)
    $("btnDeleteSecretCancel").addEventListener("click", () => {
      $("deleteSecretModal").classList.add("hidden");
    });
    $("btnDeleteSecretSubmit").addEventListener("click", () => confirmDeleteSecret(false));

    // Delete Vault Modal
    $("btnDeleteVaultCancel").addEventListener("click", closeAllModals);
    $("btnDeleteVaultSubmit").addEventListener("click", submitDeleteVault);

    // Conflict Modal controls
    $("btnConflictCancel").addEventListener("click", () => {
      state.pendingConflictAction = null;
      closeAllModals();
      setStatus("Save cancelled to preserve external vault changes");
    });
    $("btnConflictForce").addEventListener("click", async () => {
      const fn = state.pendingConflictAction;
      state.pendingConflictAction = null;
      $("conflictModal").classList.add("hidden");
      if (fn) await fn();
    });

    // Settings Modal controls
    $("btnSettingsCancel").addEventListener("click", closeAllModals);
    $("btnSettingsSave").addEventListener("click", submitSettingsModal);
    $("btnCopyConfigPath").addEventListener("click", async () => {
      try {
        await api().CopyToClipboard($("setConfigPath").value);
        flashCopySuccess($("btnCopyConfigPath"));
        setStatus("Copied config path to clipboard");
      } catch (err) {
        setStatus(`Copy failed: ${err}`);
      }
    });

    // Inactivity Modal controls
    $("btnKeepOpen").addEventListener("click", async () => {
      $("inactivityModal").classList.add("hidden");
      try {
        await api().RegisterActivity();
      } catch (_) {
        // ignore if already closing
      }
      focusSearch();
    });

    // Global Keyboard Shortcuts & Throttled Activity Tracking
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        if (isNoModalOpen()) {
          e.preventDefault();
          focusSearch();
        }
      } else if (e.key === "Escape") {
        if (!$("inactivityModal").classList.contains("hidden")) {
          return;
        }
        if (!$("deleteSecretModal").classList.contains("hidden")) {
          $("deleteSecretModal").classList.add("hidden");
        } else if (!isNoModalOpen()) {
          closeAllModals();
        } else if ($("searchInput").value) {
          $("searchInput").value = "";
          refreshSecrets();
        }
      }
    });

    const bumpActivity = () => {
      if (!$("inactivityModal").classList.contains("hidden")) return;
      const now = Date.now();
      if (now - state.lastActivitySent < 3000) return;
      state.lastActivitySent = now;
      if (window.go && window.go.gui && window.go.gui.Backend) {
        window.go.gui.Backend.RegisterActivity().catch(() => {});
      }
    };
    ["pointerdown", "keydown", "wheel", "focus"].forEach((evt) => {
      window.addEventListener(evt, bumpActivity, { passive: true });
    });

    if (window.runtime && window.runtime.EventsOn) {
      window.runtime.EventsOn("inactivity:warning", (remaining) => {
        const modal = $("inactivityModal");
        const wasHidden = modal.classList.contains("hidden");
        $("inactivityMsg").textContent =
          `The application has been inactive and will lock and close in ${remaining} second(s).`;
        if (wasHidden && document.activeElement && typeof document.activeElement.blur === "function") {
          document.activeElement.blur();
        }
        modal.classList.remove("hidden");
      });
      window.runtime.EventsOn("inactivity:clear", () => {
        $("inactivityModal").classList.add("hidden");
      });
      window.runtime.EventsOn("inactivity:timeout", () => {
        state.vault = null;
        state.secrets = [];
      });
    }
  }

  async function init() {
    bindEvents();
    try {
      const boot = await api().Bootstrap();
      state.bootstrap = boot;
      applyThemeLocal(boot.default_theme || "system");
      state.vault = boot.vault || null;
      await refreshSecrets();
      if (!state.vault || !state.vault.open) {
        openVaultModal(boot.last_vault_exists ? "open" : "create");
      } else {
        focusSearch();
      }
    } catch (err) {
      setStatus(`Initialization error: ${err}`);
    }
  }

  window.addEventListener("DOMContentLoaded", init);
})();
