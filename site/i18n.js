(function () {
  "use strict";

  var STORAGE_KEY = "roshi_locale";
  var SUPPORTED = ["en", "es", "fr", "de", "ja", "ko", "zh", "ar", "pt", "hi"];
  var RTL = { ar: true };
  var LABELS = {
    en: "English",
    es: "Español",
    fr: "Français",
    de: "Deutsch",
    ja: "日本語",
    ko: "한국어",
    zh: "中文",
    ar: "العربية",
    pt: "Português",
    hi: "हिन्दी"
  };

  var STRINGS = {
    en: {
      skip_to_content: "Skip to main content",
      nav_overview: "Overview",
      nav_modes: "Connection Modes",
      nav_tools: "MCP Tools & CLI",
      nav_security: "Privacy & Safety",
      lang_label: "Language",
      menu_toggle: "Toggle navigation menu",
      modes_title: "Hybrid Discord Connection Modes",
      tools_title: "MCP Tools & Standalone CLI Reference",
      security_title: "Privacy, Encryption & Safety Invariants",
      locale_announced: "Language switched to English"
    },
    es: {
      skip_to_content: "Saltar al contenido principal",
      nav_overview: "Resumen",
      nav_modes: "Modos de conexión",
      nav_tools: "Herramientas MCP y CLI",
      nav_security: "Privacidad y seguridad",
      lang_label: "Idioma",
      menu_toggle: "Alternar menú de navegación",
      modes_title: "Modos híbridos de conexión a Discord",
      tools_title: "Herramientas MCP y referencia CLI",
      security_title: "Invariantes de privacidad, cifrado y seguridad",
      locale_announced: "Idioma cambiado a Español"
    },
    fr: {
      skip_to_content: "Aller au contenu principal",
      nav_overview: "Aperçu",
      nav_modes: "Modes de connexion",
      nav_tools: "Outils MCP et CLI",
      nav_security: "Confidentialité et sécurité",
      lang_label: "Langue",
      menu_toggle: "Basculer le menu de navigation",
      modes_title: "Modes de connexion hybrides à Discord",
      tools_title: "Outils MCP et référence CLI autonome",
      security_title: "Invariants de confidentialité, chiffrement et sécurité",
      locale_announced: "Langue changée en Français"
    },
    de: {
      skip_to_content: "Zum Hauptinhalt springen",
      nav_overview: "Übersicht",
      nav_modes: "Verbindungsmodi",
      nav_tools: "MCP-Tools & CLI",
      nav_security: "Datenschutz & Sicherheit",
      lang_label: "Sprache",
      menu_toggle: "Navigationsmenü umschalten",
      modes_title: "Hybride Discord-Verbindungsmodi",
      tools_title: "MCP-Tools & eigenständige CLI-Referenz",
      security_title: "Datenschutz-, Verschlüsselungs- & Sicherheitsgarantien",
      locale_announced: "Sprache auf Deutsch umgestellt"
    },
    ja: {
      skip_to_content: "メインコンテンツへ移動",
      nav_overview: "概要",
      nav_modes: "接続モード",
      nav_tools: "MCP ツール & CLI",
      nav_security: "プライバシー＆安全性",
      lang_label: "言語",
      menu_toggle: "ナビゲーションメニューを切り替え",
      modes_title: "ハイブリッド Discord 接続モード",
      tools_title: "MCP ツール & スタンドアロン CLI リファレンス",
      security_title: "プライバシー・暗号化・安全性の不変条件",
      locale_announced: "言語を日本語に切り替えました"
    },
    ko: {
      skip_to_content: "본문으로 건너뛰기",
      nav_overview: "개요",
      nav_modes: "연결 모드",
      nav_tools: "MCP 도구 및 CLI",
      nav_security: "개인정보 및 보안",
      lang_label: "언어",
      menu_toggle: "탐색 메뉴 토글",
      modes_title: "하이브리드 Discord 연결 모드",
      tools_title: "MCP 도구 및 독립 실행형 CLI 참조",
      security_title: "개인정보, 암호화 및 안전 불변 조건",
      locale_announced: "언어가 한국어로 변경되었습니다"
    },
    zh: {
      skip_to_content: "跳到主要内容",
      nav_overview: "概览",
      nav_modes: "连接模式",
      nav_tools: "MCP 工具与 CLI",
      nav_security: "隐私与安全",
      lang_label: "语言",
      menu_toggle: "切换导航菜单",
      modes_title: "混合 Discord 连接模式",
      tools_title: "MCP 工具与独立 CLI 参考",
      security_title: "隐私、加密与安全不变量",
      locale_announced: "语言已切换为中文"
    },
    ar: {
      skip_to_content: "تخطي إلى المحتوى الرئيسي",
      nav_overview: "نظرة عامة",
      nav_modes: "أوضاع الاتصال",
      nav_tools: "أدوات MCP وسطر الأوامر",
      nav_security: "الخصوصية والأمان",
      lang_label: "اللغة",
      menu_toggle: "تبديل قائمة التنقل",
      modes_title: "أوضاع الاتصال الهجينة مع Discord",
      tools_title: "مرجع أدوات MCP وسطر الأوامر المستقل",
      security_title: "ثوابت الخصوصية والتشفير والأمان",
      locale_announced: "تم تغيير اللغة إلى العربية"
    },
    pt: {
      skip_to_content: "Ir para o conteúdo principal",
      nav_overview: "Visão geral",
      nav_modes: "Modos de conexão",
      nav_tools: "Ferramentas MCP e CLI",
      nav_security: "Privacidade e segurança",
      lang_label: "Idioma",
      menu_toggle: "Alternar menu de navegação",
      modes_title: "Modos híbridos de conexão com Discord",
      tools_title: "Ferramentas MCP e referência CLI",
      security_title: "Invariantes de privacidade, criptografia e segurança",
      locale_announced: "Idioma alterado para Português"
    },
    hi: {
      skip_to_content: "मुख्य सामग्री पर जाएं",
      nav_overview: "सारांश",
      nav_modes: "कनेक्शन मोड",
      nav_tools: "MCP टूल्स और CLI",
      nav_security: "गोपनीयता और सुरक्षा",
      lang_label: "भाषा",
      menu_toggle: "नेविगेशन मेनू टॉगल करें",
      modes_title: "हाइब्रिड Discord कनेक्शन मोड",
      tools_title: "MCP टूल्स और स्टैंडअलोन CLI संदर्भ",
      security_title: "गोपनीयता, एन्क्रिप्शन और सुरक्षा नियम",
      locale_announced: "भाषा हिन्दी में बदली गई"
    }
  };

  function normalizeLocale(tag) {
    if (!tag) return "";
    var raw = String(tag).trim().replace(/_/g, "-");
    if (!raw) return "";
    try {
      if (typeof Intl !== "undefined" && typeof Intl.Locale === "function") {
        var loc = new Intl.Locale(raw);
        if (loc.language && SUPPORTED.indexOf(loc.language.toLowerCase()) !== -1) {
          return loc.language.toLowerCase();
        }
      }
    } catch (_) {}
    var base = raw.split("-")[0].toLowerCase();
    return SUPPORTED.indexOf(base) !== -1 ? base : "";
  }

  function resolveInitialLocale() {
    try {
      var qLang = normalizeLocale(new URLSearchParams(window.location.search || "").get("lang"));
      if (qLang) return qLang;
    } catch (_) {}
    try {
      var saved = normalizeLocale(window.localStorage.getItem(STORAGE_KEY));
      if (saved) return saved;
    } catch (_) {}
    try {
      var navList = [];
      if (Array.isArray(navigator.languages)) navList = navList.concat(navigator.languages);
      if (navigator.language) navList.push(navigator.language);
      for (var i = 0; i < navList.length; i++) {
        var matched = normalizeLocale(navList[i]);
        if (matched) return matched;
      }
    } catch (_) {}
    return "en";
  }

  function applyLocale(code, announce) {
    var locale = normalizeLocale(code) || "en";
    var dict = STRINGS[locale] || STRINGS.en;
    document.documentElement.lang = locale;
    document.documentElement.dir = RTL[locale] ? "rtl" : "ltr";

    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute("data-i18n");
      if (key && dict[key]) nodes[i].textContent = dict[key];
    }

    var toggleBtn = document.getElementById("nav-toggle");
    if (toggleBtn && dict.menu_toggle) toggleBtn.setAttribute("aria-label", dict.menu_toggle);

    var sel = document.getElementById("site-lang-select");
    if (sel) {
      if (!sel.options.length) {
        SUPPORTED.forEach(function (c) {
          var opt = document.createElement("option");
          opt.value = c;
          opt.textContent = LABELS[c] || c;
          sel.appendChild(opt);
        });
      }
      sel.value = locale;
      sel.setAttribute("aria-label", dict.lang_label || "Language");
    }

    if (announce) {
      var status = document.getElementById("site-live-status");
      if (status) status.textContent = dict.locale_announced || ("Language: " + locale);
    }
    return locale;
  }

  function initNavDrawer() {
    var btn = document.getElementById("nav-toggle");
    var links = document.getElementById("nav-links");
    if (!btn || !links) return;
    function setOpen(open) {
      links.classList.toggle("open", !!open);
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    }
    btn.addEventListener("click", function () {
      setOpen(btn.getAttribute("aria-expanded") !== "true");
    });
    links.addEventListener("click", function (ev) {
      if (ev.target && ev.target.tagName === "A") setOpen(false);
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && btn.getAttribute("aria-expanded") === "true") {
        setOpen(false);
        btn.focus();
      }
    });
  }

  function boot() {
    applyLocale(resolveInitialLocale(), false);
    var sel = document.getElementById("site-lang-select");
    if (sel) {
      sel.addEventListener("change", function () {
        var next = applyLocale(sel.value, true);
        try { window.localStorage.setItem(STORAGE_KEY, next); } catch (_) {}
      });
    }
    initNavDrawer();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
