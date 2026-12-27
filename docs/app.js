/* Rassegna Privata — Client-side Web Crypto AES-256-GCM Decryption, iOS-native Touch Reader & Editorial Feed */

(function () {
  "use strict";

  const SESSION_KEY = "rassegna_pass_session";
  const PERSIST_KEY = "rassegna_pass_device";
  const THEME_KEY = "rassegna_theme";
  const READER_FONT_KEY = "rassegna_reader_large";

  const state = {
    passphrase: null,
    briefing: null,
    itemsById: new Map(),
    activeCategory: "all",
    openArticleId: null,
    savedScrollY: 0,
    readerLarge: localStorage.getItem(READER_FONT_KEY) === "1",
    refreshTimer: null,
    reloading: false,
    toastTimeout: null,
  };

  function ensureReaderDom() {
    let overlay = document.getElementById("article-reader");
    if (!overlay) {
      overlay = document.createElement("div");
      overlay.id = "article-reader";
      overlay.className = "reader-overlay hidden";
      overlay.setAttribute("role", "dialog");
      overlay.setAttribute("aria-modal", "true");
      overlay.setAttribute("aria-labelledby", "reader-title");
      overlay.innerHTML = `
        <div class="reader-topbar">
          <button id="reader-back-btn" type="button" class="reader-back-btn" aria-label="Torna alla rassegna">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="15 18 9 12 15 6"></polyline>
            </svg>
            <span>Indietro</span>
          </button>
          <div class="reader-topbar-actions">
            <button id="reader-font-btn" type="button" class="icon-btn" aria-label="Cambia dimensione testo">Aa</button>
            <a id="reader-top-original" class="icon-btn reader-orig-btn" href="#" target="_blank" rel="noopener noreferrer">
              <span>Originale ↗</span>
            </a>
          </div>
        </div>
        <div id="reader-scroll" class="reader-scroll">
          <article id="reader-body" class="reader-article"></article>
        </div>
      `;
      document.body.appendChild(overlay);
    }
    return {
      articleReader: overlay,
      readerBackBtn: document.getElementById("reader-back-btn"),
      readerFontBtn: document.getElementById("reader-font-btn"),
      readerTopOriginal: document.getElementById("reader-top-original"),
      readerScroll: document.getElementById("reader-scroll"),
      readerBody: document.getElementById("reader-body"),
    };
  }

  const readerEls = ensureReaderDom();

  const els = {
    lockScreen: document.getElementById("lock-screen"),
    loginForm: document.getElementById("login-form"),
    loginPassword: document.getElementById("login-password"),
    rememberDevice: document.getElementById("remember-device"),
    togglePwVis: document.getElementById("toggle-password-vis"),
    loginSubmit: document.getElementById("login-submit"),
    loginError: document.getElementById("login-error"),

    appShell: document.getElementById("app-shell"),
    mastheadDate: document.getElementById("masthead-date"),
    refreshBtn: document.getElementById("refresh-btn"),
    headerUpdatedTime: document.getElementById("header-updated-time"),
    settingsBtn: document.getElementById("settings-btn"),
    filterScroll: document.getElementById("filter-scroll"),
    cacheBanner: document.getElementById("cache-banner"),
    cacheBannerText: document.getElementById("cache-banner-text"),
    openSourcesBanner: document.getElementById("open-sources-from-banner"),
    feedMain: document.getElementById("feed-main"),
    footerUpdated: document.getElementById("footer-updated"),
    footerCadence: document.getElementById("footer-cadence"),
    footerSourcesSummary: document.getElementById("footer-sources-summary"),
    footerSourcesBtn: document.getElementById("footer-sources-btn"),

    ...readerEls,

    settingsSheet: document.getElementById("settings-sheet"),
    closeSheetBtn: document.getElementById("close-sheet-btn"),
    themeButtons: Array.from(document.querySelectorAll("[data-theme-choice]")),
    sourcesList: document.getElementById("sources-list"),
    hardReloadBtn: document.getElementById("hard-reload-btn"),
    lockNowBtn: document.getElementById("lock-now-btn"),
    toastBar: document.getElementById("toast-bar"),
  };

  const CATEGORY_META = {
    informatica: { name: "Informatica", short: "Informatica", accent: "blue" },
    ot_ics: { name: "Cybersecurity OT/ICS", short: "OT / ICS", accent: "red" },
    cybersecurity: { name: "Cybersecurity", short: "Cyber", accent: "cyan" },
    ia: { name: "Intelligenza artificiale", short: "IA", accent: "emerald" },
    finanza: { name: "Finanza", short: "Finanza", accent: "amber" },
    attualita: { name: "Attualità", short: "Attualità", accent: "slate" },
    xbox: { name: "Xbox", short: "Xbox", accent: "xbox" },
  };

  const SEVERITY_IT = {
    CRITICAL: { label: "Critica", cls: "cvss-critical" },
    HIGH: { label: "Alta", cls: "cvss-high" },
    MEDIUM: { label: "Media", cls: "cvss-medium" },
    LOW: { label: "Bassa", cls: "cvss-low" },
  };

  function isStandaloneIosPwa() {
    return Boolean(window.navigator.standalone) || window.matchMedia("(display-mode: standalone)").matches;
  }

  /* ---------------------------------------------------------
     WEB CRYPTO AES-256-GCM + PBKDF2-SHA256 DECRYPTION
     --------------------------------------------------------- */
  function base64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  async function decryptEnvelope(envelope, passphrase) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("Il browser richiede HTTPS per la decifratura locale AES-256.");
    }
    const enc = new TextEncoder();
    const salt = base64ToBytes(envelope.salt);
    const iv = base64ToBytes(envelope.iv);
    const ct = base64ToBytes(envelope.ct);
    const iterations = Number(envelope.iter || 310000);

    const keyMaterial = await window.crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    const aesKey = await window.crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    try {
      const plainBuf = await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        aesKey,
        ct
      );
      return JSON.parse(new TextDecoder().decode(plainBuf));
    } catch (_err) {
      throw new Error("Chiave di accesso non valida.");
    }
  }

  async function fetchAndDecryptBriefing(passphrase) {
    const res = await fetch(`./briefing.enc.json?t=${Date.now()}`, { cache: "no-store" });
    if (!res.ok) {
      throw new Error("Archivio cifrato non ancora disponibile. Riprova tra un minuto.");
    }
    const envelope = await res.json();
    return decryptEnvelope(envelope, passphrase);
  }

  /* ---------------------------------------------------------
     THEME, FONT SIZE & TOAST
     --------------------------------------------------------- */
  function applyTheme(choice) {
    const val = choice || localStorage.getItem(THEME_KEY) || "auto";
    if (val === "auto") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", val);
    }
    localStorage.setItem(THEME_KEY, val);
    els.themeButtons.forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.themeChoice === val);
    });
  }

  function applyReaderFont() {
    if (els.readerBody) els.readerBody.classList.toggle("reader-large", state.readerLarge);
    if (els.readerFontBtn) els.readerFontBtn.classList.toggle("active-toggle", state.readerLarge);
  }

  function showToast(msg) {
    if (!els.toastBar) return;
    els.toastBar.textContent = msg;
    els.toastBar.classList.remove("hidden");
    if (state.toastTimeout) clearTimeout(state.toastTimeout);
    state.toastTimeout = setTimeout(() => {
      els.toastBar.classList.add("hidden");
    }, 2800);
  }

  /* ---------------------------------------------------------
     FORMATTING (ITALIAN LOCALE)
     --------------------------------------------------------- */
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatMastheadDate() {
    return new Intl.DateTimeFormat("it-IT", {
      weekday: "long",
      day: "numeric",
      month: "long",
      year: "numeric",
    }).format(new Date());
  }

  function formatClock(iso) {
    if (!iso) return "--:--";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "--:--";
    return new Intl.DateTimeFormat("it-IT", { hour: "2-digit", minute: "2-digit" }).format(d);
  }

  function formatFullDateTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return new Intl.DateTimeFormat("it-IT", {
      day: "numeric",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(d);
  }

  function formatStoryDate(item) {
    const d = new Date(item.published_at);
    if (Number.isNaN(d.getTime())) return "";
    const ageH = Math.max(0, (Date.now() - d.getTime()) / 3600000);
    const timeStr = new Intl.DateTimeFormat("it-IT", { hour: "2-digit", minute: "2-digit" }).format(d);

    if (item.extended_72h || ageH > 24) {
      const dayStr = new Intl.DateTimeFormat("it-IT", { day: "numeric", month: "short" }).format(d);
      return `${dayStr} · ${timeStr}`;
    }
    if (ageH < 1) {
      return `${Math.max(1, Math.round(ageH * 60))} min fa · ${timeStr}`;
    }
    return `${Math.round(ageH)}h fa · ${timeStr}`;
  }

  /* ---------------------------------------------------------
     LOCK / UNLOCK
     --------------------------------------------------------- */
  function lockNow(clearSaved = true) {
    closeArticleReader(false);
    state.passphrase = null;
    state.briefing = null;
    state.itemsById.clear();
    if (state.refreshTimer) {
      clearInterval(state.refreshTimer);
      state.refreshTimer = null;
    }
    sessionStorage.removeItem(SESSION_KEY);
    if (clearSaved) {
      localStorage.removeItem(PERSIST_KEY);
    }
    els.feedMain.innerHTML = "";
    els.sourcesList.innerHTML = "";
    els.appShell.classList.add("hidden");
    els.settingsSheet.classList.add("hidden");
    els.lockScreen.classList.remove("hidden");
    els.loginPassword.value = "";
    els.loginError.textContent = "";
    setTimeout(() => els.loginPassword.focus(), 60);
  }

  function indexItems(briefing) {
    state.itemsById.clear();
    (briefing.top_stories || []).forEach((it) => {
      if (it && it.id) state.itemsById.set(String(it.id), it);
    });
    (briefing.categories || []).forEach((cat) => {
      (cat.items || []).forEach((it) => {
        if (it && it.id) state.itemsById.set(String(it.id), it);
      });
    });
  }

  function unlockView(passphrase, briefing, rememberOnDevice) {
    state.passphrase = passphrase;
    state.briefing = briefing;
    indexItems(briefing);
    sessionStorage.setItem(SESSION_KEY, passphrase);
    if (rememberOnDevice) {
      localStorage.setItem(PERSIST_KEY, passphrase);
    }
    els.lockScreen.classList.add("hidden");
    els.appShell.classList.remove("hidden");
    els.mastheadDate.textContent = formatMastheadDate();
    renderBriefing();
    startAutoPolling();
  }

  /* ---------------------------------------------------------
     FULL-SCREEN ITALIAN ARTICLE READER
     --------------------------------------------------------- */
  function renderReaderOtSection(ot, category) {
    if (!ot) return "";
    const heading = category === "ot_ics" ? "Scheda tecnica OT/ICS" : "Scheda tecnica vulnerabilità";
    const badges = [];
    if (ot.cvss_score !== null && ot.cvss_score !== undefined) {
      const sev = SEVERITY_IT[(ot.cvss_severity || "").toUpperCase()] || { label: "CVSS", cls: "cvss-medium" };
      badges.push(
        `<span class="cvss-pill ${sev.cls}">CVSS ${Number(ot.cvss_score).toFixed(1)} · ${sev.label}</span>`
      );
    }
    if (ot.kev) {
      badges.push(`<span class="kev-pill">CISA KEV · Sfruttata attivamente</span>`);
    }
    if (ot.ransomware_use === "Known") {
      badges.push(`<span class="kev-pill">Uso in campagne ransomware</span>`);
    }
    if (ot.advisory_id) {
      badges.push(`<span class="cve-chip">${escapeHtml(ot.advisory_id)}</span>`);
    }

    const metaRows = [];
    if (Array.isArray(ot.vendors) && ot.vendors.length) {
      metaRows.push(`<div class="ot-row"><span class="ot-key">Vendor:</span><span class="ot-val">${escapeHtml(ot.vendors.join(", "))}</span></div>`);
    }
    if (Array.isArray(ot.products) && ot.products.length) {
      metaRows.push(`<div class="ot-row"><span class="ot-key">Prodotti coinvolti:</span><span class="ot-val">${escapeHtml(ot.products.join(", "))}</span></div>`);
    }
    if (ot.kev_due_date) {
      metaRows.push(`<div class="ot-row"><span class="ot-key">Scadenza patch CISA:</span><span class="ot-val">${escapeHtml(ot.kev_due_date)}</span></div>`);
    }
    if (ot.cvss_summary_it) {
      metaRows.push(`<div class="ot-row"><span class="ot-key">Profilo attacco:</span><span class="ot-val">${escapeHtml(ot.cvss_summary_it)}</span></div>`);
    }
    if (ot.cvss_vector) {
      metaRows.push(`<div class="ot-row"><span class="ot-key">Vettore CVSS:</span><span class="ot-val mono-val">${escapeHtml(ot.cvss_vector)}</span></div>`);
    }

    let cvesHtml = "";
    if (Array.isArray(ot.cve_details) && ot.cve_details.length) {
      cvesHtml = `
        <div class="reader-cve-list">
          ${ot.cve_details
            .map((cd) => {
              const scoreTag =
                cd.cvss_score !== null && cd.cvss_score !== undefined
                  ? `<span class="tag-72h">CVSS ${Number(cd.cvss_score).toFixed(1)}</span>`
                  : "";
              return `
                <div class="reader-cve-card">
                  <div class="reader-cve-head">
                    <a class="cve-chip" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cd.cve)}" target="_blank" rel="noopener noreferrer">${escapeHtml(cd.cve)} ↗</a>
                    ${scoreTag}
                  </div>
                  ${cd.description ? `<p class="reader-cve-desc">${escapeHtml(cd.description)}</p>` : ""}
                </div>
              `;
            })
            .join("")}
        </div>
      `;
    } else if (Array.isArray(ot.cves) && ot.cves.length) {
      cvesHtml = `
        <div class="ot-badges">
          ${ot.cves
            .map(
              (cve) =>
                `<a class="cve-chip" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}" target="_blank" rel="noopener noreferrer">${escapeHtml(cve)} ↗</a>`
            )
            .join("")}
        </div>
      `;
    }

    const mitList = Array.isArray(ot.mitigations_list) && ot.mitigations_list.length
      ? ot.mitigations_list
      : ot.mitigations
        ? [ot.mitigations]
        : [];
    const mitHtml = mitList.length
      ? `
        <div class="reader-mitigations">
          <h4>Mitigazioni e azioni consigliate</h4>
          <ul>
            ${mitList.map((m) => `<li>${escapeHtml(m)}</li>`).join("")}
          </ul>
        </div>
      `
      : "";

    if (!badges.length && !metaRows.length && !cvesHtml && !mitHtml) return "";

    return `
      <section class="reader-ot-box" aria-label="${escapeHtml(heading)}">
        <h3 class="reader-subhead">${escapeHtml(heading)}</h3>
        ${badges.length ? `<div class="ot-badges">${badges.join("")}</div>` : ""}
        ${metaRows.length ? `<div class="ot-grid">${metaRows.join("")}</div>` : ""}
        ${cvesHtml}
        ${mitHtml}
      </section>
    `;
  }

  function openArticleReader(articleId) {
    const item = state.itemsById.get(String(articleId));
    if (!item) return;

    state.savedScrollY = window.scrollY || window.pageYOffset || 0;
    state.openArticleId = String(articleId);

    const meta = CATEGORY_META[item.category] || { name: item.category, accent: "slate" };
    if (els.readerTopOriginal) els.readerTopOriginal.href = item.url;

    const paragraphs = Array.isArray(item.detail_paragraphs) && item.detail_paragraphs.length
      ? item.detail_paragraphs
      : [item.summary];
    const keyPoints = Array.isArray(item.key_points) ? item.key_points : [];
    const readMin = Number(item.reading_minutes || 1);

    const bylineParts = [item.source_name];
    if (item.author && item.author.toLowerCase() !== item.source_name.toLowerCase()) {
      bylineParts.push(`di ${item.author}`);
    }
    bylineParts.push(formatFullDateTime(item.published_at));
    bylineParts.push(`~${readMin} min di lettura`);

    const keyPointsHtml = keyPoints.length
      ? `
        <section class="reader-keypoints" aria-label="Punti chiave">
          <h3 class="reader-subhead">Punti chiave</h3>
          <ul>
            ${keyPoints.map((pt) => `<li>${escapeHtml(pt)}</li>`).join("")}
          </ul>
        </section>
      `
      : "";

    const excerptNotice = item.is_excerpt_only
      ? `
        <div class="reader-excerpt-note">
          Questa fonte pubblica solo l'estratto iniziale nei feed pubblici. Usa il pulsante qui sotto per leggere l'articolo integrale su <strong>${escapeHtml(item.source_name)}</strong>.
        </div>
      `
      : "";

    els.readerBody.className = `reader-article accent-${meta.accent}${state.readerLarge ? " reader-large" : ""}`;
    els.readerBody.innerHTML = `
      <div class="reader-meta-top">
        <span class="cat-tag">${escapeHtml(meta.name)}</span>
        ${(item.extended_7d || item.age_hours > 72)
          ? `<span class="tag-72h">Finestra 7 giorni</span>`
          : item.extended_72h
            ? `<span class="tag-72h">Finestra 72h</span>`
            : ""}
        ${item.from_cache_fallback ? `<span class="tag-72h">Cache salvata</span>` : ""}
      </div>

      <h2 id="reader-title" class="reader-headline">${escapeHtml(item.title)}</h2>
      <p class="reader-byline">${escapeHtml(bylineParts.join(" · "))}</p>

      <div class="why-box reader-why">
        <span class="why-label">Perché è importante</span>
        ${escapeHtml(item.why_it_matters)}
      </div>

      ${keyPointsHtml}

      ${(item.category === "ot_ics" || item.category === "cybersecurity") ? renderReaderOtSection(item.ot, item.category) : ""}

      <section class="reader-content" aria-label="Approfondimento in italiano">
        <h3 class="reader-subhead">Approfondimento in italiano</h3>
        ${paragraphs.map((p) => `<p>${escapeHtml(p)}</p>`).join("")}
        ${excerptNotice}
      </section>

      <div class="reader-cta-block">
        <a class="btn-primary reader-cta-link" href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer">
          Apri l'articolo originale su ${escapeHtml(item.source_name)}
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M7 17 17 7"></path>
            <path d="M7 7h10v10"></path>
          </svg>
        </a>
        <button id="reader-bottom-back" type="button" class="reader-secondary-btn">Torna alla rassegna</button>
      </div>
    `;

    const bottomBack = document.getElementById("reader-bottom-back");
    if (bottomBack) {
      bottomBack.addEventListener("click", () => closeArticleReader(true));
    }

    els.articleReader.classList.remove("hidden");
    els.readerScroll.scrollTop = 0;
    document.body.classList.add("no-scroll");

    if (!isStandaloneIosPwa()) {
      try {
        if (window.location.hash !== `#art-${articleId}`) {
          history.pushState({ articleId }, "", `#art-${articleId}`);
        }
      } catch (_err) {
        // Ignore history restrictions.
      }
    }
  }

  function closeArticleReader(syncHistory = true) {
    if (!state.openArticleId && els.articleReader.classList.contains("hidden")) return;
    const scrollBack = state.savedScrollY;
    state.openArticleId = null;
    els.articleReader.classList.add("hidden");
    document.body.classList.remove("no-scroll");
    if (scrollBack > 0) {
      window.scrollTo(0, scrollBack);
    }
    if (syncHistory && !isStandaloneIosPwa()) {
      try {
        if (window.location.hash.startsWith("#art-")) {
          history.back();
        }
      } catch (_err) {
        // Ignore history restrictions.
      }
    }
  }

  /* ---------------------------------------------------------
     FEED RENDERING
     --------------------------------------------------------- */
  function renderFilters(briefing) {
    const cats = briefing.categories || [];
    const totalCount = cats.reduce((acc, c) => acc + (c.count || 0), 0);

    const pills = [
      `
      <button
        type="button"
        role="tab"
        aria-selected="${state.activeCategory === "all"}"
        class="filter-pill ${state.activeCategory === "all" ? "active" : ""}"
        data-filter="all"
      >
        <span>Tutte</span>
        <span class="pill-count">${totalCount}</span>
      </button>
      `,
    ];

    cats.forEach((cat) => {
      const isActive = state.activeCategory === cat.id;
      pills.push(`
        <button
          type="button"
          role="tab"
          aria-selected="${isActive}"
          class="filter-pill ${isActive ? "active" : ""}"
          data-filter="${escapeHtml(cat.id)}"
        >
          <span class="dot accent-${escapeHtml(cat.accent)}"></span>
          <span>${escapeHtml(cat.short_name || cat.name)}</span>
          <span class="pill-count">${cat.count}</span>
        </button>
      `);
    });

    els.filterScroll.innerHTML = pills.join("");
    els.filterScroll.querySelectorAll("[data-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeCategory = btn.dataset.filter;
        renderBriefing();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  }

  function renderOtPanel(ot, category) {
    if (!ot) return "";
    const ariaLabel = category === "ot_ics" ? "Dettagli tecnici Cybersecurity OT/ICS" : "Dettagli tecnici vulnerabilità";
    const badges = [];
    if (ot.cvss_score !== null && ot.cvss_score !== undefined) {
      const sev = SEVERITY_IT[(ot.cvss_severity || "").toUpperCase()] || { label: "CVSS", cls: "cvss-medium" };
      badges.push(`<span class="cvss-pill ${sev.cls}">CVSS ${Number(ot.cvss_score).toFixed(1)} · ${sev.label}</span>`);
    }
    if (ot.kev) {
      badges.push(`<span class="kev-pill">CISA KEV · Sfruttata</span>`);
    }
    if (ot.advisory_id) {
      badges.push(`<span class="cve-chip">${escapeHtml(ot.advisory_id)}</span>`);
    }
    if (Array.isArray(ot.cves) && ot.cves.length > 0) {
      ot.cves.forEach((cve) => {
        badges.push(
          `<a class="cve-chip" data-stop-card="1" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}" target="_blank" rel="noopener noreferrer">${escapeHtml(cve)} ↗</a>`
        );
      });
    }

    const rows = [];
    if (Array.isArray(ot.vendors) && ot.vendors.length > 0) {
      rows.push(`<div class="ot-row"><span class="ot-key">Vendor:</span><span class="ot-val">${escapeHtml(ot.vendors.join(", "))}</span></div>`);
    }
    if (Array.isArray(ot.products) && ot.products.length > 0) {
      rows.push(`<div class="ot-row"><span class="ot-key">Prodotti:</span><span class="ot-val">${escapeHtml(ot.products.join(", "))}</span></div>`);
    }
    const mitigationHtml = ot.mitigations
      ? `<div class="ot-mitigation"><strong>Mitigazioni:</strong> ${escapeHtml(ot.mitigations)}</div>`
      : "";

    if (!badges.length && !rows.length && !mitigationHtml) return "";

    return `
      <div class="ot-panel" aria-label="${escapeHtml(ariaLabel)}">
        ${badges.length ? `<div class="ot-badges">${badges.join("")}</div>` : ""}
        ${rows.length ? `<div class="ot-grid">${rows.join("")}</div>` : ""}
        ${mitigationHtml}
      </div>
    `;
  }

  function renderStoryCard(item, opts = {}) {
    const meta = CATEGORY_META[item.category] || { name: item.category, accent: "slate" };
    const isTop = Boolean(opts.topRank);
    const dateLabel = formatStoryDate(item);
    const extBadge =
      item.extended_7d || item.age_hours > 72
        ? `<span class="tag-72h">7g</span>`
        : item.extended_72h
          ? `<span class="tag-72h">72h</span>`
          : "";
    const cacheBadge = item.from_cache_fallback ? `<span class="tag-72h">Cache</span>` : "";
    const paraCount = Array.isArray(item.detail_paragraphs) ? item.detail_paragraphs.length : 1;
    const readCue = paraCount > 1 ? `Approfondisci · ${item.reading_minutes || 2} min` : "Approfondisci";

    return `
      <article class="story-card ${isTop ? "top-story" : ""} accent-${meta.accent}" data-article-id="${escapeHtml(item.id)}">
        <div class="story-meta-row">
          <div class="story-meta-left">
            ${isTop ? `<span class="rank-num">0${opts.topRank}</span>` : ""}
            <span class="cat-tag">${escapeHtml(meta.name)}</span>
            ${extBadge}
            ${cacheBadge}
          </div>
          <time class="story-time" datetime="${escapeHtml(item.published_at)}">${escapeHtml(dateLabel)}</time>
        </div>

        <h3 class="story-title">
          <button type="button" class="story-title-btn" data-open-article="${escapeHtml(item.id)}">${escapeHtml(item.title)}</button>
        </h3>

        <p class="story-summary">${escapeHtml(item.summary)}</p>

        <div class="why-box">
          <span class="why-label">Perché è importante</span>
          ${escapeHtml(item.why_it_matters)}
        </div>

        ${(item.category === "ot_ics" || item.category === "cybersecurity") ? renderOtPanel(item.ot, item.category) : ""}

        <div class="story-footer">
          <span class="story-source">${escapeHtml(item.source_name)}</span>
          <div class="story-footer-actions">
            <button type="button" class="story-read-btn" data-open-article="${escapeHtml(item.id)}">
              <span>${escapeHtml(readCue)}</span>
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <polyline points="9 18 15 12 9 6"></polyline>
              </svg>
            </button>
            <a class="story-orig-mini" data-stop-card="1" href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer" aria-label="Apri articolo originale su ${escapeHtml(item.source_name)}">
              Originale ↗
            </a>
          </div>
        </div>
      </article>
    `;
  }

  function renderSourceStatuses(statuses) {
    if (!statuses.length) {
      els.sourcesList.innerHTML = `<div class="helper-text">Nessun dato disponibile.</div>`;
      return;
    }
    const labelMap = {
      ok: "Attiva",
      cached_fallback: "Cache salvata",
      error: "Non raggiungibile",
    };
    els.sourcesList.innerHTML = statuses
      .map((s) => {
        const catName = (CATEGORY_META[s.category] || {}).short || s.category;
        const ts = s.last_success_at ? formatClock(s.last_success_at) : "—";
        const lbl = labelMap[s.status] || s.status;
        return `
          <div class="source-item">
            <div>
              <div class="source-item-name">${escapeHtml(s.source_name)}</div>
              <div class="source-item-sub">${escapeHtml(catName)} · Ultimo sync ${escapeHtml(ts)} · ${s.cached_count} elementi</div>
            </div>
            <span class="status-pill status-${escapeHtml(s.status)}">${escapeHtml(lbl)}</span>
          </div>
        `;
      })
      .join("");
  }

  function renderBriefing() {
    const b = state.briefing;
    if (!b) return;

    renderFilters(b);

    els.headerUpdatedTime.textContent = formatClock(b.updated_at);
    els.footerUpdated.textContent = `Ultimo aggiornamento: ${formatFullDateTime(b.updated_at)}`;
    els.footerCadence.textContent = `Aggiornamento automatico ogni ${b.refresh_interval_minutes || 30} min`;

    const stats = b.fetch_stats || {};
    const fallbackCount = Number(stats.fallback_sources || 0);
    const totalSources = Number(stats.total_sources || 0);
    const okSources = Number(stats.ok_sources || 0);

    if (fallbackCount > 0) {
      els.cacheBanner.classList.remove("hidden");
      els.cacheBannerText.textContent = `${fallbackCount} ${fallbackCount === 1 ? "fonte non ha risposto" : "fonti non hanno risposto"}: mostrati gli ultimi dati salvati in cache.`;
      els.footerSourcesSummary.textContent = `${okSources}/${totalSources} fonti attive · ${fallbackCount} da cache`;
    } else {
      els.cacheBanner.classList.add("hidden");
      els.footerSourcesSummary.textContent = `${okSources}/${totalSources} fonti attive${b.ai_enhanced ? " · Analisi AI attiva" : ""}`;
    }

    const sections = [];

    if (state.activeCategory === "all" && Array.isArray(b.top_stories) && b.top_stories.length > 0) {
      const topCards = b.top_stories.map((item, idx) => renderStoryCard(item, { topRank: idx + 1 })).join("");
      sections.push(`
        <section aria-labelledby="top-stories-heading">
          <div class="section-header">
            <h2 id="top-stories-heading" class="section-heading">Le 3 notizie principali</h2>
            <span class="section-meta">Per importanza</span>
          </div>
          <div class="story-list">${topCards}</div>
        </section>
      `);
    }

    const catsToShow =
      state.activeCategory === "all"
        ? b.categories || []
        : (b.categories || []).filter((c) => c.id === state.activeCategory);

    catsToShow.forEach((cat) => {
      const windowTag = cat.window_hours >= 168 ? "Esteso 7g" : cat.window_hours > 24 ? "Esteso 72h" : "Ultime 24h";
      const emptyWindow = cat.id === "ot_ics" ? "negli ultimi 7 giorni" : "nelle ultime 72 ore";
      const cardsHtml =
        cat.items && cat.items.length > 0
          ? `<div class="story-list">${cat.items.map((it) => renderStoryCard(it)).join("")}</div>`
          : `<div class="empty-note">Nessuna notizia verificata ${emptyWindow} dalle fonti preferite per ${escapeHtml(cat.name)}.</div>`;

      sections.push(`
        <section class="accent-${escapeHtml(cat.accent)}" aria-labelledby="cat-h-${escapeHtml(cat.id)}">
          <div class="section-header">
            <h2 id="cat-h-${escapeHtml(cat.id)}" class="section-heading">
              <span class="section-dot" aria-hidden="true"></span>
              ${escapeHtml(cat.name)}
            </h2>
            <span class="window-badge">${windowTag} · ${cat.count}</span>
          </div>
          ${cardsHtml}
        </section>
      `);
    });

    els.feedMain.innerHTML = sections.join("");
    renderSourceStatuses(b.source_statuses || []);
  }

  /* ---------------------------------------------------------
     RELOAD & AUTO-POLLING
     --------------------------------------------------------- */
  async function reloadLatest(showFeedback = false) {
    if (!state.passphrase || state.reloading) return;
    state.reloading = true;
    els.refreshBtn.classList.add("spinning");
    els.refreshBtn.disabled = true;
    try {
      const prevTs = state.briefing ? state.briefing.updated_at : null;
      const fresh = await fetchAndDecryptBriefing(state.passphrase);
      state.briefing = fresh;
      indexItems(fresh);
      els.mastheadDate.textContent = formatMastheadDate();
      renderBriefing();
      if (showFeedback) {
        showToast(prevTs && fresh.updated_at === prevTs ? "Già aggiornata all'ultima edizione" : "Rassegna aggiornata");
      }
    } catch (err) {
      if (showFeedback) showToast(err.message || "Errore durante il controllo");
      if (err.message === "Chiave di accesso non valida.") lockNow(true);
    } finally {
      state.reloading = false;
      els.refreshBtn.classList.remove("spinning");
      els.refreshBtn.disabled = false;
    }
  }

  function startAutoPolling() {
    if (state.refreshTimer) clearInterval(state.refreshTimer);
    state.refreshTimer = setInterval(() => {
      if (state.passphrase && document.visibilityState === "visible") {
        reloadLatest(false);
      }
    }, 10 * 60 * 1000);
  }

  /* ---------------------------------------------------------
     DELEGATED CARD CLICK HANDLER (ROCK-SOLID ON iOS SAFARI)
     --------------------------------------------------------- */
  els.feedMain.addEventListener("click", (e) => {
    // Allow direct external links (Originale ↗ and CVE chips) to work normally.
    if (e.target.closest("a[href]")) return;

    const btn = e.target.closest("[data-open-article]");
    if (btn) {
      e.preventDefault();
      openArticleReader(btn.dataset.openArticle);
      return;
    }

    const card = e.target.closest(".story-card[data-article-id]");
    if (card) {
      openArticleReader(card.dataset.articleId);
    }
  });

  /* ---------------------------------------------------------
     OTHER EVENTS
     --------------------------------------------------------- */
  els.togglePwVis.addEventListener("click", () => {
    els.loginPassword.type = els.loginPassword.type === "password" ? "text" : "password";
  });

  els.loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pass = els.loginPassword.value.trim();
    if (!pass) {
      els.loginError.textContent = "Inserisci la tua chiave di accesso.";
      return;
    }
    els.loginSubmit.disabled = true;
    els.loginSubmit.textContent = "Decifratura in corso…";
    els.loginError.textContent = "";
    try {
      const briefing = await fetchAndDecryptBriefing(pass);
      unlockView(pass, briefing, els.rememberDevice.checked);
    } catch (err) {
      els.loginError.textContent = err.message || "Chiave di accesso non valida.";
      els.loginPassword.select();
    } finally {
      els.loginSubmit.disabled = false;
      els.loginSubmit.textContent = "Decifra e apri";
    }
  });

  els.refreshBtn.addEventListener("click", () => reloadLatest(true));
  els.settingsBtn.addEventListener("click", () => els.settingsSheet.classList.remove("hidden"));
  els.footerSourcesBtn.addEventListener("click", () => els.settingsSheet.classList.remove("hidden"));
  els.openSourcesBanner.addEventListener("click", () => els.settingsSheet.classList.remove("hidden"));
  els.closeSheetBtn.addEventListener("click", () => els.settingsSheet.classList.add("hidden"));
  els.settingsSheet.addEventListener("click", (e) => {
    if (e.target === els.settingsSheet) els.settingsSheet.classList.add("hidden");
  });

  if (els.hardReloadBtn) {
    els.hardReloadBtn.addEventListener("click", () => {
      window.location.replace(`${window.location.pathname}?r=${Date.now()}`);
    });
  }

  els.readerBackBtn.addEventListener("click", () => closeArticleReader(true));
  els.readerFontBtn.addEventListener("click", () => {
    state.readerLarge = !state.readerLarge;
    localStorage.setItem(READER_FONT_KEY, state.readerLarge ? "1" : "0");
    applyReaderFont();
  });

  window.addEventListener("popstate", () => {
    if (state.openArticleId && !window.location.hash.startsWith("#art-")) {
      closeArticleReader(false);
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (state.openArticleId) closeArticleReader(true);
      else if (!els.settingsSheet.classList.contains("hidden")) els.settingsSheet.classList.add("hidden");
    }
  });

  els.themeButtons.forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
  });

  els.lockNowBtn.addEventListener("click", () => lockNow(true));

  document.addEventListener("visibilitychange", () => {
    if (state.passphrase && document.visibilityState === "visible") {
      reloadLatest(false);
    }
  });

  /* ---------------------------------------------------------
     BOOTSTRAP
     --------------------------------------------------------- */
  async function init() {
    applyTheme();
    applyReaderFont();
    const savedPass = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(PERSIST_KEY);
    if (!savedPass) {
      els.loginPassword.focus();
      return;
    }
    try {
      const briefing = await fetchAndDecryptBriefing(savedPass);
      unlockView(savedPass, briefing, Boolean(localStorage.getItem(PERSIST_KEY)));
    } catch (_err) {
      lockNow(true);
    }
  }

  init();
})();
