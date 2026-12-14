(() => {
  "use strict";

  let accessToken = null;

  const azBadge = document.getElementById("az-badge");
  const nodeBadge = document.getElementById("node-badge");
  const healthStatusEl = document.getElementById("health-status");
  const healthAzEl = document.getElementById("health-az");
  const healthHostEl = document.getElementById("health-host");
  const btnRefreshHealth = document.getElementById("btn-refresh-health");

  const authSection = document.getElementById("auth-section");
  const loginForm = document.getElementById("login-form");
  const authFeedback = document.getElementById("auth-feedback");

  const liqSection = document.getElementById("liquidaciones-section");
  const liqMetaEl = document.getElementById("liq-meta");
  const liqTbody = document.getElementById("liq-tbody");
  const btnReloadLiq = document.getElementById("btn-reload-liq");
  const btnLogout = document.getElementById("btn-logout");

  function updateNodeTelemetry(az, hostname) {
    const safeAz = az || "desconocida";
    const safeHost = hostname || "desconocido";
    azBadge.textContent = `AZ: ${safeAz}`;
    nodeBadge.textContent = `Nodo: ${safeHost}`;
    healthAzEl.textContent = safeAz;
    healthHostEl.textContent = safeHost;
  }

  function setFeedback(message, isError) {
    authFeedback.textContent = message;
    authFeedback.className = isError ? "feedback error" : "feedback ok";
  }

  function formatClp(amount) {
    return new Intl.NumberFormat("es-CL", {
      style: "currency",
      currency: "CLP",
      maximumFractionDigits: 0,
    }).format(amount);
  }

  function clearTableBody(tbody) {
    while (tbody.firstChild) {
      tbody.removeChild(tbody.firstChild);
    }
  }

  function renderLiquidaciones(items) {
    clearTableBody(liqTbody);
    items.forEach((item) => {
      const tr = document.createElement("tr");

      const fields = [
        item.id,
        item.guia_despacho,
        item.ruta,
        item.transportista,
        formatClp(item.monto_clp),
      ];

      fields.forEach((val) => {
        const td = document.createElement("td");
        td.textContent = String(val ?? "");
        tr.appendChild(td);
      });

      const statusTd = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = "status-pill";
      pill.textContent = String(item.estado ?? "");
      statusTd.appendChild(pill);
      tr.appendChild(statusTd);

      const dateTd = document.createElement("td");
      dateTd.textContent = String(item.fecha ?? "");
      tr.appendChild(dateTd);

      liqTbody.appendChild(tr);
    });
  }

  async function fetchHealth() {
    healthStatusEl.textContent = "Consultando...";
    try {
      const resp = await fetch("/health", { cache: "no-store" });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || `HTTP ${resp.status}`);
      }
      healthStatusEl.textContent = `${data.status.toUpperCase()} (${data.service})`;
      updateNodeTelemetry(data.availability_zone, data.hostname);
    } catch (err) {
      healthStatusEl.textContent = `Error: ${err.message}`;
    }
  }

  async function fetchLiquidaciones() {
    if (!accessToken) {
      return;
    }
    try {
      const resp = await fetch("/api/v1/liquidaciones", {
        method: "GET",
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
        cache: "no-store",
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || `HTTP ${resp.status}`);
      }
      updateNodeTelemetry(data.availability_zone, data.hostname);
      liqMetaEl.textContent =
        `Operador: ${data.usuario} | AZ que respondió: ${data.availability_zone} | Nodo: ${data.hostname} | Total: ${data.total_registros}`;
      renderLiquidaciones(data.liquidaciones || []);
    } catch (err) {
      setFeedback(`Error al consultar liquidaciones: ${err.message}`, true);
    }
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setFeedback("Autenticando...", false);

    const formData = new FormData(loginForm);
    const username = String(formData.get("username") || "").trim();
    const password = String(formData.get("password") || "");

    try {
      const resp = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username, password }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || `HTTP ${resp.status}`);
      }

      accessToken = data.access_token;
      loginForm.reset();
      updateNodeTelemetry(data.availability_zone, data.hostname);
      setFeedback(`Sesión iniciada (${data.auth_source}) desde AZ ${data.availability_zone}`, false);
      authSection.classList.add("hidden");
      liqSection.classList.remove("hidden");
      await fetchLiquidaciones();
    } catch (err) {
      accessToken = null;
      setFeedback(`Autenticación fallida: ${err.message}`, true);
    }
  });

  btnRefreshHealth.addEventListener("click", fetchHealth);
  btnReloadLiq.addEventListener("click", fetchLiquidaciones);
  btnLogout.addEventListener("click", () => {
    accessToken = null;
    clearTableBody(liqTbody);
    liqSection.classList.add("hidden");
    authSection.classList.remove("hidden");
    setFeedback("Sesión cerrada.", false);
  });

  fetchHealth();
})();
