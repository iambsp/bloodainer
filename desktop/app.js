(function () {
  "use strict";

  let csrfToken = "";
  let pendingRemoveId = null;
  let lastTriggerEl = null;

  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
  const liveStatus = document.getElementById("live-status");
  const badge = document.getElementById("connection-badge");
  const staleBanner = document.getElementById("stale-banner");
  const staleDetail = document.getElementById("stale-detail");
  const dialog = document.getElementById("confirm-dialog");

  function announce(msg) {
    liveStatus.textContent = msg;
  }

  function openConfirmDialog(id, name, shortId, triggerEl) {
    pendingRemoveId = id;
    lastTriggerEl = triggerEl || document.activeElement;
    document.getElementById("confirm-text").textContent = "Remove container " + name + " (" + shortId + ")?";
    dialog.showModal();
    document.getElementById("confirm-cancel").focus();
  }

  function closeConfirmDialog(restoreFocus) {
    pendingRemoveId = null;
    if (dialog.open) {
      dialog.close();
    }
    if (restoreFocus !== false) {
      if (lastTriggerEl && lastTriggerEl.isConnected && typeof lastTriggerEl.focus === "function") {
        lastTriggerEl.focus();
      } else {
        const fallback = document.getElementById("tab-containers");
        if (fallback) fallback.focus();
      }
      lastTriggerEl = null;
    }
  }

  function activateTab(tab) {
    tabs.forEach((t) => {
      const selected = t === tab;
      t.setAttribute("aria-selected", selected ? "true" : "false");
      t.setAttribute("tabindex", selected ? "0" : "-1");
    });
    panels.forEach((p) => {
      p.hidden = p.id !== tab.getAttribute("aria-controls");
    });
    tab.focus();
    announce(tab.textContent + " view selected");
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (ev) => {
      let next = null;
      if (ev.key === "ArrowRight") next = (idx + 1) % tabs.length;
      else if (ev.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
      else if (ev.key === "Home") next = 0;
      else if (ev.key === "End") next = tabs.length - 1;
      if (next !== null) {
        ev.preventDefault();
        activateTab(tabs[next]);
      }
    });
  });

  async function apiGet(path) {
    const res = await fetch(path, { headers: { Accept: "application/json" } });
    const data = await res.json();
    return { status: res.status, ok: res.ok, data };
  }

  async function apiMutate(method, path, body) {
    const headers = { "X-Bloodainer-CSRF": csrfToken, Accept: "application/json" };
    const opts = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json();
    return { status: res.status, ok: res.ok, data };
  }

  function setStale(detail) {
    badge.textContent = "Unreachable";
    badge.className = "badge badge-stale";
    staleBanner.hidden = false;
    staleDetail.textContent = " " + detail;
    announce("Engine unreachable: " + detail);
  }

  function setConnected() {
    badge.textContent = "Connected";
    badge.className = "badge badge-ok";
    staleBanner.hidden = true;
    staleDetail.textContent = "";
  }

  function clearAndAppendTable(container, headers, rows, captionLabel) {
    container.textContent = "";
    if (!rows.length) {
      const p = document.createElement("p");
      p.className = "hint";
      p.style.padding = "12px";
      p.textContent = "No items reported.";
      container.appendChild(p);
      return;
    }
    const table = document.createElement("table");
    if (captionLabel) {
      const caption = document.createElement("caption");
      caption.className = "sr-only";
      caption.textContent = captionLabel;
      table.appendChild(caption);
    }
    const thead = document.createElement("thead");
    const trh = document.createElement("tr");
    headers.forEach((h) => {
      const th = document.createElement("th");
      th.scope = "col";
      th.textContent = h;
      trh.appendChild(th);
    });
    thead.appendChild(trh);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    rows.forEach((cells) => {
      const tr = document.createElement("tr");
      cells.forEach((cell) => {
        const td = document.createElement("td");
        if (cell instanceof Node) td.appendChild(cell);
        else td.textContent = String(cell ?? "");
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  }

  function mkBtn(label, cls, onClick, ariaLabel) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn " + cls;
    b.textContent = label;
    if (ariaLabel) b.setAttribute("aria-label", ariaLabel);
    b.addEventListener("click", onClick);
    return b;
  }

  async function refreshAll() {
    const meta = await apiGet("/api/meta");
    if (meta.ok) {
      csrfToken = meta.data.csrf_token || "";
      document.getElementById("ov-source").textContent = meta.data.socket_source + " (" + meta.data.socket + ")";
      document.getElementById("settings-source").textContent = meta.data.socket_source;
      document.getElementById("socket-input").value = meta.data.socket || "";
    }

    const ping = await apiGet("/api/ping");
    if (!ping.ok) {
      document.getElementById("ov-ping").textContent = "Unreachable";
      setStale((ping.data && ping.data.detail) || "socket unreachable");
      return;
    }
    setConnected();
    document.getElementById("ov-ping").textContent = (ping.data && ping.data.text) || "OK";

    const ver = await apiGet("/api/version");
    if (ver.ok && ver.data) {
      document.getElementById("ov-version").textContent = ver.data.Version || "unknown";
      document.getElementById("ov-dialect").textContent = "API " + (ver.data.ApiVersion || "—");
    }

    const containers = await apiGet("/api/containers");
    const cRows = (Array.isArray(containers.data) ? containers.data : []).map((c) => {
      const id = c.Id || "";
      const shortId = id.slice(0, 12);
      const name = (c.Names && c.Names[0]) || shortId;
      const state = c.State || c.Status || "unknown";
      const actions = document.createElement("div");
      actions.style.display = "flex";
      actions.style.gap = "6px";
      actions.appendChild(
        mkBtn("Inspect", "", async () => {
          const r = await apiGet("/api/containers/" + encodeURIComponent(id) + "/json");
          const box = document.getElementById("container-inspect");
          box.hidden = false;
          box.textContent = JSON.stringify(r.data, null, 2);
        }, "Inspect container " + name)
      );
      actions.appendChild(
        mkBtn("Start", "", async () => {
          await apiMutate("POST", "/api/containers/" + encodeURIComponent(id) + "/start");
          announce("Start requested for " + shortId);
          refreshAll();
        }, "Start container " + name)
      );
      actions.appendChild(
        mkBtn("Stop", "", async () => {
          await apiMutate("POST", "/api/containers/" + encodeURIComponent(id) + "/stop");
          announce("Stop requested for " + shortId);
          refreshAll();
        }, "Stop container " + name)
      );
      actions.appendChild(
        mkBtn("Remove", "btn-danger", (ev) => {
          openConfirmDialog(id, name, shortId, ev.currentTarget);
        }, "Remove container " + name)
      );
      return [shortId, name, c.Image || "—", state, actions];
    });
    clearAndAppendTable(
      document.getElementById("containers-body"),
      ["ID", "Name", "Image", "State", "Actions"],
      cRows,
      "Containers"
    );

    const pods = await apiGet("/api/pods");
    const podList = Array.isArray(pods.data) ? pods.data : [];
    const podsNote = document.getElementById("pods-mode-note");
    if (pods.ok) {
      const hostMetaCount = podList.filter((p) => p && p.ExecutionMode === "host-metadata").length;
      const emptyNs = podList.some((p) => p && Array.isArray(p.SharedNamespaces) && p.SharedNamespaces.length === 0);
      if (hostMetaCount > 0 || emptyNs) {
        podsNote.textContent = "Execution mode: host-metadata. SharedNamespaces is empty ([]): guest namespace sharing is not yet wired.";
      } else {
        podsNote.textContent = "Libpod pods report host metadata via GET /libpod/pods/json. Namespace sharing across guest containers is not yet wired (SharedNamespaces: []).";
      }
    } else {
      podsNote.textContent = "Pods endpoint unavailable (" + pods.status + ").";
    }
    const pRows = podList.map((p) => {
      const pid = p.Id || "";
      const shortId = pid.slice(0, 12);
      const pname = p.Name || shortId;
      const status = p.Status || p.State || "unknown";
      const count = Array.isArray(p.Containers) ? String(p.Containers.length) : "0";
      const mode = p.ExecutionMode || "host-metadata";
      const btn = mkBtn("Inspect", "", async () => {
        const r = await apiGet("/api/pods/" + encodeURIComponent(pid || pname) + "/json");
        const box = document.getElementById("pod-inspect");
        box.hidden = false;
        box.textContent = JSON.stringify(r.data, null, 2);
        if (r.ok && r.data) {
          const nsText = Array.isArray(r.data.SharedNamespaces) && r.data.SharedNamespaces.length === 0
            ? "SharedNamespaces: []"
            : "SharedNamespaces: " + JSON.stringify(r.data.SharedNamespaces || []);
          const extra = r.data.Notes ? " — " + r.data.Notes : "";
          podsNote.textContent = "Pod " + pname + " (" + (r.data.ExecutionMode || "host-metadata") + ", " + nsText + ")" + extra;
        }
      }, "Inspect pod " + pname);
      return [shortId, pname, status, count, mode, btn];
    });
    clearAndAppendTable(
      document.getElementById("pods-body"),
      ["ID", "Name", "Status", "Containers", "Mode", "Actions"],
      pRows,
      "Pods"
    );

    const images = await apiGet("/api/images");
    const iRows = (Array.isArray(images.data) ? images.data : []).map((img) => {
      const id = img.Id || "";
      const tag = (img.RepoTags && img.RepoTags[0]) || "<none>";
      const btn = mkBtn("Inspect", "", async () => {
        const r = await apiGet("/api/images/" + encodeURIComponent(id) + "/json");
        const box = document.getElementById("image-inspect");
        box.hidden = false;
        box.textContent = JSON.stringify(r.data, null, 2);
      }, "Inspect image " + tag);
      return [id.slice(0, 19), tag, String(img.Size ?? "—"), btn];
    });
    clearAndAppendTable(document.getElementById("images-body"), ["ID", "Tag", "Size", "Actions"], iRows, "Images");

    const vols = await apiGet("/api/volumes");
    const volList = (vols.data && Array.isArray(vols.data.Volumes)) ? vols.data.Volumes : [];
    clearAndAppendTable(
      document.getElementById("volumes-body"),
      ["Name", "Driver", "Mountpoint"],
      volList.map((v) => [v.Name || "—", v.Driver || "—", v.Mountpoint || "—"]),
      "Volumes"
    );

    const nets = await apiGet("/api/networks");
    const netList = Array.isArray(nets.data) ? nets.data : [];
    clearAndAppendTable(
      document.getElementById("networks-body"),
      ["ID", "Name", "Driver", "Scope"],
      netList.map((n) => [(n.Id || "").slice(0, 12), n.Name || "—", n.Driver || "—", n.Scope || "—"]),
      "Networks"
    );

    const res = await apiGet("/api/resources");
    if (res.ok && res.data) {
      document.getElementById("res-configured").textContent = String(res.data.MemTotal || "—");
      document.getElementById("res-effective").textContent = String(res.data.EffectiveMem || res.data.MemTotal || "—");
      document.getElementById("res-psi").textContent = String(res.data.PsiSomeAvg10 || "n/a");
    }
    announce("Dashboard refreshed");
  }

  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  document.getElementById("confirm-cancel").addEventListener("click", () => {
    closeConfirmDialog(true);
  });
  dialog.addEventListener("cancel", (ev) => {
    ev.preventDefault();
    closeConfirmDialog(true);
  });
  dialog.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeConfirmDialog(true);
    }
  });
  document.getElementById("confirm-ok").addEventListener("click", async () => {
    if (pendingRemoveId) {
      await apiMutate("DELETE", "/api/containers/" + encodeURIComponent(pendingRemoveId));
      announce("Container removed");
      closeConfirmDialog(false);
      await refreshAll();
      if (lastTriggerEl && lastTriggerEl.isConnected && typeof lastTriggerEl.focus === "function") {
        lastTriggerEl.focus();
      } else {
        const fallback = document.getElementById("tab-containers");
        if (fallback) fallback.focus();
      }
      lastTriggerEl = null;
    }
  });
  document.getElementById("socket-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const val = document.getElementById("socket-input").value.trim();
    const r = await apiMutate("POST", "/api/settings/socket", { socket: val });
    if (r.ok) {
      announce("Updated socket endpoint");
      refreshAll();
    } else {
      setStale((r.data && r.data.detail) || "failed to update endpoint");
    }
  });

  refreshAll();
})();
