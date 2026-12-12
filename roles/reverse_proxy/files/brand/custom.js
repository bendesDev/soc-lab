// SOC LAB — rebrand injetado no Grafana pelo reverse_proxy (sub_filter).
// Fonte da verdade: roles/reverse_proxy/files/brand/custom.js (versionado).
//
// Grafana 13.2.0 é uma SPA: login, logo e título renderizam via JS DEPOIS
// do HTML. Por isso o CSS sozinho não alcança o logo/título — este script
// troca o <img> do logo, o favicon e o <title>, e reaplica a cada mudança
// de rota (MutationObserver). Nada depende de classes efêmeras do Emotion:
// os ganchos usados foram confirmados no bundle 13.2.0.
(function () {
  "use strict";

  var LOGO = "/brand/logo.svg";
  var FAV = "/brand/favicon.svg";
  var BRAND = "SOC LAB";

  function fixTitle() {
    try {
      if (/Grafana/.test(document.title)) {
        document.title = document.title.replace(/Grafana/g, BRAND);
      } else if (!document.title) {
        document.title = BRAND;
      }
    } catch (e) {}
  }

  function fixFavicons() {
    document
      .querySelectorAll(
        'link[rel~="icon"],link[rel="shortcut icon"],link[rel="apple-touch-icon"],link[rel="mask-icon"]'
      )
      .forEach(function (l) {
        if (l.href.indexOf("/brand/") === -1) l.href = FAV;
      });
  }

  function swapLogos() {
    // Logo do Grafana (login E menu) = img[src*=grafana_icon]; há variações.
    var onLogin = /Welcome|Log in|Sign in/i.test(document.body.innerText || "");
    document
      .querySelectorAll(
        'img[src*="grafana_icon"],img[src*="grafana_mask"],img[src*="img/grafana"]'
      )
      .forEach(function (img) {
        if ((img.getAttribute("src") || "").indexOf("/brand/") !== -1) return;
        img.src = LOGO;
        img.classList.add("lab-logo");
        if (onLogin) img.classList.add("lab-login");
      });
  }

  function fixHeading() {
    // "Welcome to Grafana" -> "Welcome to SOC LAB"
    document.querySelectorAll("h1,h2,h3").forEach(function (h) {
      if (/Welcome to Grafana/i.test(h.textContent)) {
        h.textContent = "Welcome to SOC LAB";
      }
    });
  }

  function run() {
    fixTitle();
    fixFavicons();
    swapLogos();
    fixHeading();
  }

  if (document.readyState !== "loading") run();
  document.addEventListener("DOMContentLoaded", run);

  // SPA: reaplica em mudanças de DOM/rota, com throttle leve.
  var t = null;
  new MutationObserver(function () {
    if (t) return;
    t = setTimeout(function () {
      t = null;
      run();
    }, 150);
  }).observe(document.documentElement, { childList: true, subtree: true });

  // Grafana reescreve o <title> ao navegar entre páginas.
  setInterval(fixTitle, 1000);
})();
