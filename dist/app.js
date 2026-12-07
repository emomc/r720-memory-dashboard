"use strict";

const byId = (id) => document.getElementById(id);
const make = (tag, className, text) => {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
};
const states = {
  online: { label: "正常", advice: "本次查询的 iDRAC 清单报告该槽位健康正常。" },
  warning: { label: "需检查", advice: "结合该槽位的 iDRAC 事件和新一轮开机自检，确认告警是否持续。" },
  failed: { label: "检测故障", advice: "关机断电后检查该槽位和内存条。重新插紧，必要时用已知正常的同规格内存交叉验证，区分是内存条还是槽位问题。" },
  disabled: { label: "已禁用 / 不可用", short: "已禁用 / 不可用", advice: "检查同一通道前面的槽位是否有空位，并按 Dell 指南核对两组内存的插装顺序。" },
  absent: { label: "未检测到", advice: "空槽也会显示未检测到。如果这里本应插有内存，关机断电后检查是否插紧，再开机复查。" },
  unknown: { label: "未知", advice: "先确认 iDRAC 在线且能返回这个槽位的读数，再判断是否为空槽或故障。" },
};
const summaries = { disabled: "禁用 / 不可用" };
const slots = ["A", "B"].flatMap((bank) => Array.from({ length: 12 }, (_, i) => `${bank}${i + 1}`));
const snapshot = window.R720_SNAPSHOT;
const unknown = { kind: "unknown", detail: "当前数据源没有提供此槽位的可靠状态。" };
const offline = { ...snapshot, mode: "snapshot", connection: "offline", message: "当前显示上次开机自检。未读取的槽位显示为未知。", events: [] };
const connectionStates = {
  offline: ["离线快照", "idle"], waiting: ["等待读取", "idle"],
  live: ["iDRAC 在线", "live"], partial: ["iDRAC 部分可读", "idle"],
  unreachable: ["iDRAC 未连接", "bad"], auth: ["iDRAC 登录失败", "bad"],
  certificate: ["证书不匹配", "bad"], unavailable: ["槽位读取失败", "bad"],
};
const timeFormat = new Intl.DateTimeFormat("zh-CN", {
  timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
});

let feed = offline;
let view = offline;
let filter = "all";
let selected = "A3";
let showSnapshot = false;
let currentSlots = {};
let prioritySlot = "A3";
let lastBody = "";

const formatTime = (value) => {
  const date = new Date(value);
  return value && !Number.isNaN(date.getTime()) ? timeFormat.format(date) : "";
};
const readSlot = (data, id) => {
  const row = data.slots?.[id];
  return row && Object.hasOwn(states, row.kind) ? row : unknown;
};
const capacity = (row) => Number.isFinite(row.capacityMiB) && row.capacityMiB > 0
  ? `${new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 }).format(row.capacityMiB / 1024)} GiB` : "";
const previous = (id) => view.mode !== "snapshot" ? snapshot.slots[id] : undefined;
const stateLabel = (kind) => view.inventoryOld && kind === "online" ? "清单报正常" : states[kind].short || states[kind].label;
const included = (kind, id) => filter === "all" || (filter === "unknown" ? kind === "unknown" :
  !["online", "unknown"].includes(kind) || (kind === "unknown" && Boolean(previous(id))));

function renderSummary() {
  const counts = Object.fromEntries(Object.keys(states).map((kind) => [kind, 0]));
  for (const row of Object.values(currentSlots)) counts[row.kind]++;
  byId("summary").replaceChildren(...Object.keys(states).map((kind) => {
    const card = make("div", "stat");
    card.dataset.state = kind;
    const label = make("div", "stat-label");
    label.append(make("i", "dot"), document.createTextNode(summaries[kind] || stateLabel(kind)));
    card.append(label, make("div", "stat-value", counts[kind]));
    return card;
  }));
}

function renderBanks() {
  const banks = [];
  for (const [index, bank] of ["A", "B"].entries()) {
    const panel = make("section", "bank");
    const header = make("div", "bank-head");
    const heading = make("h3", "", `CPU ${index + 1} · ${bank} 组`);
    heading.id = `bank-${bank}`;
    panel.setAttribute("aria-labelledby", heading.id);
    header.append(heading, make("span", "", `${bank}1–${bank}12`));
    panel.append(header);
    let visible = 0;
    for (let channel = 0; channel < 4; channel++) {
      const line = make("div", "channel");
      const label = make("span", "channel-label", `CH ${channel}`);
      label.title = `通道 ${channel}`;
      line.append(label);
      for (let position = 0; position < 3; position++) {
        const id = `${bank}${channel + 1 + position * 4}`;
        const row = currentSlots[id];
        if (!included(row.kind, id)) continue;
        const button = make("button", "slot");
        button.type = "button";
        button.dataset.slot = id;
        button.dataset.state = row.kind;
        button.dataset.position = position + 1;
        const prior = previous(id);
        button.setAttribute("aria-label", `DIMM ${id}，${stateLabel(row.kind)}${prior ? `，上次自检：${states[prior.kind].label}` : ""}`);
        button.setAttribute("aria-pressed", String(id === selected));
        button.setAttribute("aria-controls", "slot-detail");
        const identifier = make("span", "slot-id", id);
        const size = capacity(row);
        if (size) identifier.append(make("small", "", size));
        button.append(identifier, make("span", "slot-status", stateLabel(row.kind)));
        if (prior) {
          const history = make("span", "slot-history", prior.kind === "failed" ? "上次检测故障" : "上次 BIOS 禁用");
          history.dataset.prior = prior.kind;
          button.append(history);
        }
        line.append(button);
        visible++;
      }
      if (line.children.length > 1) panel.append(line);
    }
    if (visible) banks.push(panel);
  }
  const container = byId("banks");
  const focused = container.contains(document.activeElement) ? document.activeElement.dataset.slot : null;
  container.replaceChildren(...banks);
  if (focused) container.querySelector(`[data-slot="${focused}"]`)?.focus({ preventScroll: true });
  byId("empty-filter").hidden = banks.length > 0;
}

function renderDetail() {
  const row = currentSlots[selected];
  const state = states[row.kind];
  const index = Number(selected.slice(1)) - 1;
  const bank = selected[0];
  byId("detail-title").textContent = `DIMM ${selected}`;
  byId("detail-badge").dataset.state = row.kind;
  byId("detail-badge").textContent = stateLabel(row.kind);
  byId("detail-location").textContent = [`CPU ${bank === "A" ? 1 : 2}`, `${bank} 组`, `通道 ${index % 4}`, capacity(row)].filter(Boolean).join(" · ");
  byId("detail-reason").textContent = row.detail || unknown.detail;
  const evidence = byId("detail-evidence");
  const prior = previous(selected);
  const historical = prior ? [`上次自检（${formatTime(snapshot.observedAt)}）：${prior.detail}`, ...(prior.evidence || [])] : [];
  const inventory = row.inventoryAt ? [`上次硬件盘点：${formatTime(row.inventoryAt)}`] : [];
  evidence.replaceChildren(...[...inventory, ...(row.evidence || []), ...historical].map((entry) => make("li", "", entry)));
  evidence.hidden = !evidence.children.length;
  byId("detail-advice").textContent = row.kind === "unknown" && prior ? states[prior.kind].advice : state.advice;
}

function renderEvents() {
  const list = (feed.events || []).map((event) => {
    const item = make("li", "");
    const meta = [event.slots.join("、") || "整机", formatTime(event.at), event.code].filter(Boolean).join(" · ");
    item.append(make("span", "event-meta", meta), document.createTextNode(event.message));
    return item;
  });
  byId("events").replaceChildren(...list);
  byId("events-section").hidden = !list.length;
}

function render() {
  const data = showSnapshot ? offline : feed;
  view = data;
  currentSlots = Object.fromEntries(slots.map((id) => [id, readSlot(data, id)]));
  const [connection, tone] = showSnapshot ? ["查看上次自检", "idle"] : connectionStates[feed.connection] || connectionStates.unavailable;
  byId("connection").dataset.tone = tone;
  byId("connection-text").textContent = data.mode !== "snapshot" && data.inventoryOld ? "iDRAC 在线 · 清单待更新" : connection;
  const observed = formatTime(data.observedAt);
  const inventory = formatTime(data.inventoryAt);
  const checked = formatTime(!showSnapshot && data.observedAt !== feed.checkedAt && feed.checkedAt);
  byId("freshness").textContent = [inventory && `最早槽位盘点：${inventory}`, observed && `${inventory ? "读取清单" : data.source}：${observed}`,
    checked && `最近查询：${checked}`].filter(Boolean).join("　·　");
  byId("source-tag").textContent = data.inventoryOld ? "旧清单" : data.mode === "snapshot" ? "记录" : "本次查询";
  byId("source-message").textContent = data.message;
  const toggle = byId("snapshot-toggle");
  toggle.hidden = !showSnapshot && (data.mode === "snapshot" && data.source === snapshot.source);
  toggle.textContent = showSnapshot ? "返回当前看板" : "查看上次自检";
  const currentPriority = ["failed", "warning", "disabled"].map((kind) => slots.find((id) => currentSlots[id].kind === kind)).find(Boolean);
  const historicalPriority = !currentPriority && slots.find((id) => currentSlots[id].kind === "unknown" && previous(id)?.kind === "failed");
  prioritySlot = currentPriority || historicalPriority;
  const spotlight = byId("spotlight");
  spotlight.dataset.tone = prioritySlot ? "alert" : "neutral";
  spotlight.querySelector(".spot-icon").textContent = prioritySlot ? "!" : "i";
  byId("spot-kicker").textContent = historicalPriority ? "上次自检 · 待复查" : data.mode === "snapshot" ? "记录 · 排查线索" : "本次查询 · 排查线索";
  byId("spot-title").textContent = prioritySlot ? `DIMM ${prioritySlot}` : "暂无明确告警";
  byId("spot-note").textContent = historicalPriority ? "本次状态未知 · 上次检测故障" : prioritySlot ?
    states[currentSlots[prioritySlot].kind].label : "点击槽位可查看读数依据";
  renderSummary();
  renderBanks();
  renderDetail();
  renderEvents();
}

function select(id) {
  selected = id;
  for (const button of byId("banks").querySelectorAll("[data-slot]")) button.setAttribute("aria-pressed", String(button.dataset.slot === id));
  renderDetail();
  byId("slot-detail").focus({ preventScroll: true });
  byId("slot-detail").scrollIntoView({ block: "nearest", behavior: "instant" });
}

byId("banks").addEventListener("click", (event) => {
  const button = event.target.closest("[data-slot]");
  if (button) select(button.dataset.slot);
});
byId("spotlight").addEventListener("click", (event) => {
  event.preventDefault();
  select(prioritySlot || selected);
});
byId("filters").addEventListener("click", (event) => {
  const button = event.target.closest("[data-filter]");
  if (!button) return;
  filter = button.dataset.filter;
  for (const item of byId("filters").querySelectorAll("button")) item.setAttribute("aria-pressed", String(item === button));
  renderBanks();
});
byId("snapshot-toggle").addEventListener("click", () => {
  showSnapshot = !showSnapshot;
  render();
});

async function update() {
  try {
    const response = await fetch("/api/status", { cache: "no-store", signal: AbortSignal.timeout(4000) });
    if (!response.ok) throw new Error("status unavailable");
    const body = await response.text();
    if (body === lastBody) return;
    const next = JSON.parse(body);
    if (!next.slots || !Object.hasOwn(connectionStates, next.connection)) throw new Error("invalid status");
    feed = next;
    lastBody = body;
    render();
  } catch {
    if (feed.connection === "unavailable" && !lastBody) return;
    feed = { ...offline, connection: "unavailable", message: "看板服务暂未响应，已切回上次开机自检。" };
    lastBody = "";
    render();
  } finally {
    setTimeout(update, 5000);
  }
}

render();
if (location.protocol === "http:" || location.protocol === "https:") update();
