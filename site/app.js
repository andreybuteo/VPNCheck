/* VPN Check site: language (RU/EN), download button for the visitor's OS, copy buttons.
   Loaded in <head> without defer: the language is set before the first paint. */
(function () {
  'use strict';

  var KEY = 'vpncheck-site-lang';
  var BASE = 'https://github.com/andreybuteo/VPNCheck/releases/latest/download/';
  var RELEASES = 'https://github.com/andreybuteo/VPNCheck/releases/latest';
  var RU_LANGS = ['ru', 'uk', 'be', 'kk'];

  var T = {
    ru: {
      title: 'VPN Check — что открывается через ваш VPN и почему',
      nav: 'Разделы',
      copy: 'Копировать',
      copyAria: 'Копировать команду',
      copied: 'Скопировано',
      copyFail: 'Не получилось скопировать: выделите команду вручную',
      mine: 'ваша система'
    },
    en: {
      title: 'VPN Check: which services work through your VPN, and why not',
      nav: 'Sections',
      copy: 'Copy',
      copyAria: 'Copy the command',
      copied: 'Copied',
      copyFail: 'Could not copy: select the command by hand',
      mine: 'your system'
    }
  };

  // Main button per OS. Both languages go into the markup; CSS shows the active one.
  var OS = {
    windows: {
      file: 'VPNCheck-windows-amd64.zip',
      title: ['Скачать для Windows', 'Download for Windows'],
      sub: ['x64 · zip · без установки', 'x64 · zip · nothing to install']
    },
    macos: {
      file: 'VPNCheck-macos.tar.gz',
      title: ['Скачать для macOS', 'Download for macOS'],
      sub: ['Apple M1–M4 и Intel · tar.gz', 'Apple M1–M4 and Intel · tar.gz']
    },
    linux: {
      file: 'VPNCheck-linux-amd64.tar.gz',
      title: ['Скачать для Linux', 'Download for Linux'],
      sub: ['x64 (amd64) · tar.gz', 'x64 (amd64) · tar.gz'],
      extra: ['VPNCheck-linux-arm64.tar.gz', 'Процессор ARM? Версия для arm64', 'ARM CPU? Get the arm64 build']
    },
    'linux-arm': {
      file: 'VPNCheck-linux-arm64.tar.gz',
      title: ['Скачать для Linux', 'Download for Linux'],
      sub: ['ARM64 · tar.gz', 'ARM64 · tar.gz'],
      extra: ['VPNCheck-linux-amd64.tar.gz', 'Обычный ПК? Версия для x64 (amd64)', 'Regular PC? Get the x64 (amd64) build']
    }
  };

  function readSaved() {
    try {
      var v = window.localStorage.getItem(KEY);
      return v === 'ru' || v === 'en' ? v : null;
    } catch (e) { return null; }
  }

  function save(lang) {
    try { window.localStorage.setItem(KEY, lang); } catch (e) { /* private mode or blocked storage */ }
  }

  function detectLang() {
    var list = (navigator.languages && navigator.languages.length) ? navigator.languages : [navigator.language || 'en'];
    var first = String(list[0] || 'en').toLowerCase().split('-')[0];
    return RU_LANGS.indexOf(first) >= 0 ? 'ru' : 'en';
  }

  var lang = readSaved() || detectLang();
  document.documentElement.lang = lang;

  function detectOS() {
    var ua = navigator.userAgent || '';
    var uad = navigator.userAgentData;
    var platform = (uad && uad.platform) || '';
    var mobile = (uad && uad.mobile) || /Android|iPhone|iPad|iPod|Mobile/i.test(ua) ||
      (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1); // iPadOS asks for the desktop site
    if (mobile) return 'mobile';
    if (/CrOS/.test(ua) || /Chrome OS/i.test(platform)) return 'unknown';
    if (/^Windows/i.test(platform) || /Windows NT/i.test(ua)) return 'windows';
    if (/^mac/i.test(platform) || /Macintosh|Mac OS X/i.test(ua)) return 'macos';
    if (/^Linux/i.test(platform) || /Linux|X11/i.test(ua)) {
      return /aarch64|arm64|armv8/i.test(ua) ? 'linux-arm' : 'linux';
    }
    return 'unknown';
  }

  function pair(ru, en) {
    var s = document.createElement('span');
    var a = document.createElement('span');
    var b = document.createElement('span');
    a.lang = 'ru'; a.textContent = ru;
    b.lang = 'en'; b.textContent = en;
    s.appendChild(a); s.appendChild(b);
    return s;
  }

  function fill(el, ru, en) {
    if (!el) return;
    el.textContent = '';
    el.appendChild(pair(ru, en));
  }

  function setupDownload(os) {
    var btn = document.getElementById('dl-main');
    var title = document.getElementById('dl-title');
    var sub = document.getElementById('dl-sub');
    var extra = document.getElementById('dl-extra');
    var mobileNote = document.getElementById('dl-mobile');
    var conf = OS[os];

    if (!conf) {
      btn.href = RELEASES;
      if (os === 'mobile') mobileNote.hidden = false;
      return;
    }
    btn.href = BASE + conf.file;
    fill(title, conf.title[0], conf.title[1]);
    fill(sub, conf.sub[0], conf.sub[1]);
    if (conf.extra) {
      var a = document.createElement('a');
      a.href = BASE + conf.extra[0];
      a.appendChild(pair(conf.extra[1], conf.extra[2]));
      extra.textContent = '';
      extra.appendChild(a);
      extra.hidden = false;
    }

    var links = document.querySelectorAll('.dl-all a[data-os]');
    for (var i = 0; i < links.length; i++) {
      if (links[i].getAttribute('data-os') === os) links[i].setAttribute('aria-current', 'true');
    }
    var family = os === 'linux-arm' ? 'linux' : os;
    var cards = document.querySelectorAll('[data-os-card]');
    for (var j = 0; j < cards.length; j++) {
      var list = cards[j].getAttribute('data-os-card').split(' ');
      if (list.indexOf(family) >= 0) cards[j].classList.add('is-mine');
    }

    // Chromium on Linux may report the CPU only through client hints.
    if (os === 'linux' && navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
      navigator.userAgentData.getHighEntropyValues(['architecture']).then(function (v) {
        if (v && v.architecture === 'arm') {
          extra.hidden = true;
          setupDownload('linux-arm');
          var amd = document.querySelector('.dl-all a[data-os="linux"]');
          if (amd) amd.removeAttribute('aria-current');
        }
      }).catch(function () {});
    }
  }

  function applyLang(next) {
    lang = next;
    var t = T[lang];
    document.documentElement.lang = lang;
    document.title = t.title;

    var btns = document.querySelectorAll('[data-set-lang]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-pressed', btns[i].getAttribute('data-set-lang') === lang ? 'true' : 'false');
    }
    var copies = document.querySelectorAll('.copy');
    for (var j = 0; j < copies.length; j++) {
      if (!copies[j].classList.contains('done')) copies[j].textContent = t.copy;
      copies[j].setAttribute('aria-label', t.copyAria);
    }
    var mine = document.querySelectorAll('.os > h3');
    for (var k = 0; k < mine.length; k++) mine[k].setAttribute('data-mine', t.mine);

    var imgs = document.querySelectorAll('img[data-alt-en]');
    for (var m = 0; m < imgs.length; m++) {
      var img = imgs[m];
      if (!img.hasAttribute('data-alt-ru')) img.setAttribute('data-alt-ru', img.alt);
      img.alt = img.getAttribute(lang === 'en' ? 'data-alt-en' : 'data-alt-ru');
    }
    var nav = document.querySelector('.nav');
    if (nav) nav.setAttribute('aria-label', t.nav);
  }

  var toastTimer = 0;
  function toast(text) {
    var el = document.getElementById('toast');
    if (!el) return;
    el.textContent = text;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove('show'); }, 1800);
  }

  function legacyCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }

  function onCopy(e) {
    var btn = e.target.closest('.copy');
    if (!btn) return;
    var code = btn.parentNode.querySelector('code');
    if (!code) return;
    copyText(code.textContent.trim()).then(function (ok) {
      var t = T[lang];
      if (!ok) { toast(t.copyFail); return; }
      btn.classList.add('done');
      btn.textContent = t.copied;
      toast(t.copied + ': ' + code.textContent.trim());
      setTimeout(function () {
        btn.classList.remove('done');
        btn.textContent = T[lang].copy;
      }, 1600);
    });
  }

  function init() {
    applyLang(lang);
    setupDownload(detectOS());

    var btns = document.querySelectorAll('[data-set-lang]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].addEventListener('click', function () {
        var next = this.getAttribute('data-set-lang');
        save(next);
        applyLang(next);
      });
    }
    document.addEventListener('click', onCopy);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
