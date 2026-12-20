(() => {
  const MODES = ["system", "light", "dark", "scheduled"];
  const I18N = {
    en: {
      nav_home: "Overview",
      nav_guide: "Guide",
      nav_api: "API",
      nav_workbench: "Workbench",
      hero_eyebrow: "Sans-IO BitTorrent Stack",
      hero_title: "Deterministic swarm protocol for MoonBit.",
      hero_lead: "Strict Bencode, v1/v2 Merkle metadata, magnet URIs, HTTP/UDP trackers, Mainline DHT with BEP-42, Peer Wire/PEX, and uTP with LEDBAT congestion control across four build targets.",
      cta_start: "Read the guide",
      cta_try: "Open workbench",
      api_title: "API Reference",
      api_lead: "Generated directly from each package interface file.",
      guide_title: "Guide",
      guide_lead: "Embed moonbt inside any socket or storage host without pulling libp2p or async runtime coupling.",
      wb_title: "Live Protocol Workbench",
      wb_lead: "Every button below runs the compiled MoonBit JS engine directly in your browser.",
      btn_bencode: "Canonicalize Bencode",
      btn_meta: "Build v1 Torrent",
      btn_bep42: "Derive BEP-42 NodeId",
      btn_utp: "Simulate Handshake & LEDBAT",
    },
    zh: {
      nav_home: "概览",
      nav_guide: "指南",
      nav_api: "API",
      nav_workbench: "工作台",
      hero_eyebrow: "Sans-IO BitTorrent 协议栈",
      hero_title: "面向 MoonBit 的确定性分发协议底座。",
      hero_lead: "覆盖严格 Bencode、v1/v2 Merkle 元数据、magnet 链接、HTTP/UDP Tracker、带 BEP-42 的 Mainline DHT、Peer Wire/PEX 及 uTP/LEDBAT，四目标零 async 耦合。",
      cta_start: "阅读指南",
      cta_try: "打开工作台",
      api_title: "API 参考",
      api_lead: "由各子包接口文件直接生成。",
      guide_title: "使用指南",
      guide_lead: "可在任意套接字与存储宿主中嵌入，不绑定 libp2p 或特定异步运行时。",
      wb_title: "实时协议工作台",
      wb_lead: "以下每个操作都直接调用浏览器内编译后的真实 MoonBit JS 引擎。",
      btn_bencode: "规范化 Bencode",
      btn_meta: "构建 v1 种子",
      btn_bep42: "推导 BEP-42 节点 ID",
      btn_utp: "运行握手与 LEDBAT",
    },
  };

  function resolveTheme(mode) {
    if (mode === "light" || mode === "dark") return mode;
    if (mode === "scheduled") {
      const h = new Date().getHours();
      return h >= 7 && h < 19 ? "light" : "dark";
    }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function applyTheme(mode) {
    const html = document.documentElement;
    html.setAttribute("data-theme-mode", mode);
    html.setAttribute("data-theme", resolveTheme(mode));
    const btn = document.getElementById("theme-btn");
    if (btn) btn.textContent = "Theme: " + mode;
  }

  function applyLang(lang) {
    const table = I18N[lang] || I18N.en;
    document.documentElement.setAttribute("lang", lang);
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (table[key]) el.textContent = table[key];
    });
    const btn = document.getElementById("lang-btn");
    if (btn) btn.textContent = lang === "en" ? "ZH" : "EN";
  }

  function updateClock() {
    const el = document.getElementById("clock-readout");
    if (!el) return;
    const tz = sessionStorage.getItem("moonbt_tz") || "auto";
    try {
      const opts = tz === "auto" ? { hour12: false, timeStyle: "medium" } : { hour12: false, timeStyle: "medium", timeZone: tz };
      const label = tz === "auto" ? Intl.DateTimeFormat().resolvedOptions().timeZone : tz;
      el.textContent = new Intl.DateTimeFormat("en-GB", opts).format(new Date()) + " · " + label;
    } catch {
      el.textContent = new Date().toISOString().slice(11, 19) + " UTC";
    }
  }

  document.addEventListener("dragstart", (e) => {
    const t = e.target;
    if (t && ["IMG", "SVG", "CANVAS", "A"].includes(t.tagName)) e.preventDefault();
  });

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") {
      const active = document.activeElement;
      if (active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) return;
      const sel = window.getSelection();
      const pre = active && active.closest ? active.closest("pre") : null;
      if (pre && sel) {
        const range = document.createRange();
        range.selectNodeContents(pre);
        sel.removeAllRanges();
        sel.addRange(range);
      }
      e.preventDefault();
    }
  });

  const savedMode = sessionStorage.getItem("moonbt_theme") || "system";
  applyTheme(savedMode);
  const themeBtn = document.getElementById("theme-btn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = sessionStorage.getItem("moonbt_theme") || "system";
      const next = MODES[(MODES.indexOf(cur) + 1) % MODES.length];
      sessionStorage.setItem("moonbt_theme", next);
      applyTheme(next);
    });
  }

  const navLang = (navigator.language || "en").toLowerCase();
  const defaultLang = navLang.startsWith("zh") ? "zh" : "en";
  const savedLang = sessionStorage.getItem("moonbt_lang") || defaultLang;
  applyLang(savedLang);
  const langBtn = document.getElementById("lang-btn");
  if (langBtn) {
    langBtn.addEventListener("click", () => {
      const cur = sessionStorage.getItem("moonbt_lang") || defaultLang;
      const next = cur === "en" ? "zh" : "en";
      sessionStorage.setItem("moonbt_lang", next);
      applyLang(next);
    });
  }

  const tzSelect = document.getElementById("tz-select");
  if (tzSelect) {
    tzSelect.value = sessionStorage.getItem("moonbt_tz") || "auto";
    tzSelect.addEventListener("change", () => {
      sessionStorage.setItem("moonbt_tz", tzSelect.value);
      updateClock();
    });
  }

  updateClock();
  setInterval(updateClock, 1000);
})();
