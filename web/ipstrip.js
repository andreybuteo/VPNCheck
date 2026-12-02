// Exit-IP strip: the last addresses seen at checks and speed tests. Each cell
// shows the result of that time (reachable / errors, the "home direct" verdict,
// or download / upload), so addresses can be compared at a glance. A click
// shows the full result above; only one cell is picked at a time, and a second
// click on it returns to the current result.
//
// Four hues only: on both themes no fifth one stays distinguishable from all
// the others (checked with the dataviz palette validator). A fifth and later
// distinct address is grey and labelled "other"; the address is always
// written, so colour never carries identity alone.
import { t, tp } from "./i18n.js";
import { $, el, ltr, S, fmtTime, fmtShort, routeLabel } from "./core.js";
import { numLocale } from "./i18n.js";
import { openHistory, returnToLatestRun } from "./history.js";
import { showSpeedResult, backToLatestSpeed, speedTier } from "./speed.js";
import { isStale } from "./stale.js";

const IP_SLOTS = 4;
const kindName = (k) => ({ run: t("проверка"), speed: t("скорость") })[k] || k;

// A cell is picked only when the user clicked it and its result is still shown.
function isSelected(e) {
  const p = S.ipPick;
  if (!p || p.kind !== e.kind || p.id !== e.id) return false;
  if (e.kind === "run") return !!(S.viewingHistory && S.view && S.view.run && S.view.run.id === e.id);
  return S.speedView === e.id && !(S.state.speed && S.state.speed.current);
}
async function openEntry(e) {
  if (isSelected(e)) { // second click: back to the current result
    if (e.kind === "run") await returnToLatestRun(); else { S.ipPick = null; backToLatestSpeed(); }
    return;
  }
  // one pick at a time: picking a check resets the speed tiles and the other way round
  if (S.speedView) { S.speedView = null; }
  if (S.ipPick && S.ipPick.kind === "run" && e.kind === "speed") { S.ipPick = null; await returnToLatestRun(); }
  S.ipPick = { kind: e.kind, id: e.id };
  if (e.kind === "run") await openHistory(e.id);
  else showSpeedResult(e.id);
}
const num = (v) => (v === null || v === undefined ? "—" : (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10).toLocaleString(numLocale()));
// resultLine is the third line of a cell: what that check or speed test showed.
function resultLine(e) {
  if (e.kind === "speed") {
    if (e.status && e.status !== "completed" && e.downMbps == null) return el("div", { class: "ip-res muted", text: t("замер не завершён") });
    const part = (arrow, v) => el("span", { class: "ip-sp " + speedTier(v || 0) }, arrow + " " + num(v));
    return el("div", { class: "ip-res", title: t("скачивание / отдача, Мбит/с") }, part("↓", e.downMbps), " ", part("↑", e.upMbps));
  }
  const c = e.counts;
  if (!c) return el("div", { class: "ip-res muted", text: " " });
  const ok = Math.max(0, (c.tlsOk || 0));
  const nodes = [el("span", { class: "ip-ok", text: "✓ " + ok }), " ", el("span", { class: c.errors ? "ip-err" : "ip-ok muted", text: "✗ " + (c.errors || 0) })];
  for (const sp of e.splits || []) {
    const good = sp.code === "split_ok", bad = ["all_vpn", "all_direct", "domestic_foreign", "domestic_vpn"].includes(sp.code);
    nodes.push(" ", el("span", { class: "ip-split " + (good ? "ip-ok" : bad ? "ip-err" : "muted"),
      title: good ? t("%s: местные сайты напрямую", sp.home) : bad ? t("%s: местные сайты не напрямую", sp.home) : t("%s: не определено", sp.home) },
      el("span", { class: "ip-flag mini", html: window.flagSVG ? window.flagSVG(sp.home) : "" }), good ? "✓" : bad ? "✗" : "?"));
  }
  return el("div", { class: "ip-res", title: t("доступно (TLS подтверждён) / ошибок; флаг — проверка «… напрямую»") }, ...nodes);
}

export function renderIPStrip() {
  const box = $("ipStrip");
  const log = S.state.ipLog;
  if (!log) { box.hidden = true; return; }
  box.hidden = false;
  // keep keyboard focus on the same cell across re-renders
  const focused = box.contains(document.activeElement) ? document.activeElement.dataset.idx : undefined;
  const entries = log.entries || [];
  const slot = new Map();
  for (const e of entries) if (!slot.has(e.ip)) slot.set(e.ip, slot.size < IP_SLOTS ? slot.size + 1 : 0);
  const distinct = slot.size;
  let switches = 0;
  for (let i = 1; i < entries.length; i++) if (entries[i].ip !== entries[i - 1].ip) switches++;
  const legend = !log.enabled ? t("журнал выключен в настройках")
    : !entries.length ? t("появится после первой проверки или замера скорости")
    : tp(distinct, "%d адрес", "%d адреса", "%d адресов") + " · " + (switches ? tp(switches, "%d смена", "%d смены", "%d смен") : t("без смен"))
      + (distinct > IP_SLOTS ? " · " + t("после %d-го серым", IP_SLOTS) : "");
  const head = el("div", { class: "ip-head" }, el("span", { class: "ip-title", text: t("IP выхода — последние %v", log.size) }), el("span", { class: "hint", text: legend }));
  const cells = [];
  const padN = log.size - entries.length;
  for (let i = 0; i < padN; i++) cells.push(el("div", { class: "ipcell empty" }, el("div", { class: "ip-addr", text: "—" }), el("div", { class: "ip-sub", text: " " }), el("div", { class: "ip-sub", text: " " })));
  entries.forEach((e, i) => {
    const k = slot.get(e.ip);
    const prev = entries[i - 1];
    const changed = prev && prev.ip !== e.ip;
    const last = i === entries.length - 1;
    const kind = kindName(e.kind);
    const other = k === 0 ? " · " + t("другой") : "";
    const clickable = !!e.id && (e.kind === "run" || e.kind === "speed");
    const title = [
      e.ip + (e.country ? " (" + e.country + ")" : ""),
      fmtTime(e.at),
      kind + (e.profile ? " · " + t("профиль %s", e.profile) : ""),
      t("маршрут: %s", routeLabel(e.route)),
      e.from ? t("во время проверки адрес сменился: %s → %s", e.from, e.ip) : "",
      changed ? t("до этого: %s", prev.ip) : "",
      k === 0 ? t("цвет: другой (больше четырёх разных адресов)") : "",
      clickable ? t("Нажмите, чтобы показать результаты") : "",
    ].filter(Boolean).join("\n");
    const flag = el("span", { class: "ip-flag", html: window.flagSVG ? window.flagSVG(e.country) : "" });
    // The newest cell is faded when it is older than 30 minutes: it may not be the current exit.
    const cls = `ipcell ip-c${k}` + (last ? " latest" : "") + (last && isStale(e.at) ? " stale" : "") + (changed ? " changed" : "") + (clickable && isSelected(e) ? " selected" : "");
    const attrs = { class: cls, title };
    if (clickable) {
      Object.assign(attrs, {
        role: "button", tabindex: "0", "aria-pressed": String(isSelected(e)), dataset: { idx: String(i) },
        onclick: () => openEntry(e),
        onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); openEntry(e); } },
      });
    }
    cells.push(el("div", attrs,
      el("div", { class: "ip-addr" }, flag, el("span", { class: "mono", dir: "ltr", text: e.ip })),
      el("div", { class: "ip-sub" }, ltr(fmtShort(e.at)), " · " + kind + (e.from ? " · " + t("менялся") : "") + other),
      resultLine(e),
      last ? el("span", { class: "ip-latest", text: t("последний") }) : ""));
  });
  box.replaceChildren(head, el("div", { class: "ip-cells" }, ...cells));
  if (focused !== undefined) { const c = box.querySelector(`[data-idx="${focused}"]`); if (c) c.focus(); }
}
