import { icon, mountIcons } from './icons.js';
import { revealSections } from './motion.js';
import { mountSidebar } from './sidebar.js';
import {
  ApiClient,
  ApiError,
  escapeHTML as e,
  duration as fmt,
  dateRange,
  reportCSV,
  initialPolicy,
  startCodeCountdown
} from './core.js';
import {
  drawUsage,
  groupUsageByWeek,
  usagePeriodLabel
} from './charts.js';

const $ = selector => document.querySelector(selector);
const api = new ApiClient();
const demo = document.body.dataset.mode === 'demo';
const titles = {
  overview: ['Tổng quan sử dụng', ''],
  reports: ['Báo cáo hoạt động', ''],
  policies: ['Thời gian & quy tắc', ''],
  requests: ['Yêu cầu của con', ''],
  devices: ['Thiết bị của con', ''],
  audit: ['Lịch sử thay đổi', ''],
  privacy: ['Quyền riêng tư', ''],
  child: ['Góc của con', ''],
  login: ['Đăng nhập', ''],
};
const pages = {
  '/': 'overview',
  '/parent': 'overview',
  '/reports': 'reports',
  '/policies': 'policies',
  '/requests': 'requests',
  '/devices': 'devices',
  '/audit': 'audit',
  '/privacy': 'privacy',
  '/child': 'child',
  '/login': 'login'
};
const state = {
  page: pages[location.pathname] || 'overview',
  loginKind: 'parent',
  children: [],
  child: null,
  devices: [],
  report: null,
  todayReport: null,
  requests: [],
  audit: [],
  policy: null,
  policyMissing: false,
  draft: null,
  dirty: false,
  range: 7,
  chartMode: 'combined',
  chartInterval: 'day',
  today: new Date().toLocaleDateString('en-CA'),
  requestTab: 'pending',
  bonuses: {},
  warnings: [],
  customRange: null
};
let chartDisposers = [],
  generation = 0,
  toastTimer;
const childName = () => state.children.find(child => child.child_id === state.child)?.display_name || 'Con';
const childURL = path => `/children/${state.child}${path}`;
const period = () => state.customRange || dateRange(state.today, state.range);
const sumUsed = () => state.report?.days.reduce((total, day) => total + day.active_sec, 0) || 0;
const pending = () => state.requests.filter(row => row.status === 'pending');
const friendlyApp = name => ({
  'chrome.exe': 'Google Chrome',
  'code.exe': 'Visual Studio Code',
  'powerpnt.exe': 'PowerPoint',
  'notepad.exe': 'Ghi chú'
})[name] || name;
const appClass = name => ({
  'code.exe': 'code',
  'powerpnt.exe': 'slides',
  'notepad.exe': 'notes'
})[name] || '';

function toast(message, error = false) {
  clearTimeout(toastTimer);
  $('#toast').textContent = message;
  $('#toast').classList.toggle('error', error);
  $('#toast').hidden = false;
  toastTimer = setTimeout(() => {
    $('#toast').hidden = true;
  }, 5500);
}

function fail(error) {
  toast(error.message || 'Có lỗi xảy ra. Vui lòng thử lại.', true);
}

function mutationMessage(message) {
  return demo ? `${message} trong bản mô phỏng.` : message;
}

function notice(message) {
  return `<div class="notice">${e(message)}</div>`;
}

function empty(title, message) {
  return `<div class="empty-state"><h3>${e(title)}</h3>${message ? `<p>${e(message)}</p>` : ""}</div>`;
}

function metric(label, value, meta, icon, featured = false) {
  return `<article class="metric ${featured?'featured':''}"><div class="metric-label">${e(label)}</div><div class="metric-value">${value}</div><span class="metric-meta">${e(meta)}</span></article>`;
}

function statsHTML() {
  const count = state.report?.days.length || state.range;
  const blocked = state.report?.days.reduce((total, day) => total + day.blocked_count, 0) || 0;
  return `<div class="metrics">${metric('Thời gian sử dụng',e(fmt(sumUsed())),`${count} ngày trong khoảng đã chọn`,'◷',true)}
    ${metric('Trung bình mỗi ngày',e(fmt(sumUsed()/count)),'Tính cả ngày chưa phát sinh hoạt động','▥')}
    ${metric('Lượt ngăn chặn',`${blocked}<span class="unit"> lượt</span>`,'Theo quy tắc đã thiết lập','◇')}
    ${metric('Yêu cầu chờ duyệt',`${pending().length}<span class="unit"> yêu cầu</span>`,'','♡')}</div>`;
}

function usagePoints() {
  const days = state.report?.days || [];
  return state.chartInterval === 'week' ? groupUsageByWeek(days) : days;
}

function chartHTML() {
  const points = usagePoints();
  const weekly = state.chartInterval === 'week';
  const interval = weekly ? 'tuần' : 'ngày';
  return `<section class="panel usage-panel">
    <div class="panel-heading chart-heading">
      <div><h2>Thời gian sử dụng theo ${interval}</h2>
        <p>${weekly ? 'Tuần tính từ thứ Hai đến Chủ nhật trong khoảng đã chọn' : 'Thời gian dùng ứng dụng thực tế'}</p>
        <strong class="chart-total">${e(fmt(sumUsed()))}<small>trong ${state.report?.days.length ?? 0} ngày đã chọn</small></strong>
      </div>
      <div class="chart-tools">
        <div class="chart-mode" role="group" aria-label="Gộp số liệu">
          ${[['day','Theo ngày'],['week','Theo tuần']].map(([key,label]) => `<button type="button" data-chart-interval="${key}" aria-pressed="${state.chartInterval === key}" class="${state.chartInterval === key ? 'selected' : ''}">${label}</button>`).join('')}
        </div>
        <div class="chart-mode" role="group" aria-label="Kiểu biểu đồ">
          ${[['combined','Kết hợp'],['bars','Cột'],['line','Đường']].map(([mode,label])=>`<button type="button" data-chart-mode="${mode}" aria-pressed="${state.chartMode===mode}" class="${state.chartMode===mode?'selected':''}">${label}</button>`).join('')}
        </div>
        <span class="chart-legend"><i class="legend-dot"></i>Thời lượng mỗi ${interval}</span>
      </div>
    </div>
    <div class="chart-container"><canvas data-chart="usage" role="img" aria-label="Biểu đồ thời lượng theo ${interval}. Mở bảng bên dưới để xem số liệu chi tiết."></canvas></div>
    <details class="chart-details"><summary>Xem số liệu dạng bảng</summary>
      <table class="data-table"><thead><tr><th>${weekly ? 'Khoảng ngày' : 'Ngày'}</th><th>Thời gian</th><th>Bị chặn</th></tr></thead><tbody>
        ${points.map(point => `<tr><td>${e(usagePeriodLabel(point))}</td><td>${e(fmt(point.active_sec))}</td><td>${point.blocked_count}</td></tr>`).join('')}
      </tbody></table>
    </details>
  </section>`;
}

function todayUsed() {
  return state.todayReport?.days[0]?.active_sec || 0;
}

function todayQuota() {
  const quota = state.policy?.policy.quota;
  if (!quota) return null;
  const weekend = [0, 6].includes(new Date(`${state.today}T12:00:00Z`).getUTCDay());
  return (weekend ? quota.weekend_sec : quota.weekday_sec) + (state.bonuses[state.child] || 0);
}

function quotaHTML() {
  if (!state.todayReport) return `<section class="panel">${empty('Chưa tải được hạn mức','Thử làm mới sau khi máy chủ kết nối trở lại.')}</section>`;
  const quota = todayQuota(),
    used = todayUsed(),
    remaining = quota === null ? null : Math.max(0, quota - used);
  const percent = quota ? Math.min(100, Math.round(used / quota * 100)) : quota === 0 ? 100 : 0;
  return `<section class="panel quota-card"><div class="panel-heading"><div><h2>Hạn mức hôm nay</h2></div></div>
    <div class="ring" style="--progress:${percent}" role="progressbar" aria-label="Tỷ lệ hạn mức đã dùng" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${percent}"><div class="ring-content"><strong>${remaining===null?'—':e(fmt(remaining))}</strong><span>còn lại hôm nay</span></div></div>
    <p class="quota-caption">Đã dùng <strong>${e(fmt(used))}</strong>${quota===null?'':` trên ${e(fmt(quota))}`}</p>
    <button class="button secondary" data-action="${state.page==='child'?'ask-time':'go-policy'}">${state.page==='child'?'Xin thêm thời gian':'Điều chỉnh hạn mức'}</button>
    <p class="balanced-note">${demo?'Số liệu mô phỏng · chưa có bộ đếm trực tiếp':'Số liệu từ báo cáo · bộ đếm trực tiếp ở tray'}</p></section>`;
}

function appsHTML(report = state.report) {
  const apps = report?.top_apps || [],
    total = apps.reduce((sum, row) => sum + row.duration_sec, 0);
  return `<section class="panel"><div class="panel-heading"><h2>Ứng dụng thường dùng</h2><span class="panel-subtitle">Theo thời lượng</span></div>${apps.length?apps.map(app => `<div class="app-row"><span class="app-icon ${appClass(app.subject)}">${e(friendlyApp(app.subject).slice(0,1))}</span><div class="app-detail"><div class="app-name"><strong>${e(friendlyApp(app.subject))}</strong><span>${e(fmt(app.duration_sec))}</span></div><div class="mini-track"><i style="width:${Math.round(app.duration_sec/Math.max(total,1)*100)}%"></i></div></div></div>`).join(''):empty('Chưa có hoạt động','Ứng dụng đã dùng sẽ xuất hiện tại đây.')}</section>`;
}

function domainsHTML(report = state.report) {
  const rows = report?.top_domains || [];
  return `<section class="panel"><div class="panel-heading"><h2>Top 10 tên miền</h2></div>${rows.length?rows.map(row => `<div class="domain-row"><span class="domain-name">${icon('globe')}${e(row.subject)}</span><small>${row.query_count} truy vấn</small></div>`).join(''):empty('Chưa có truy vấn','Tên miền sẽ xuất hiện khi có dữ liệu DNS.')}<p class="panel-subtitle">Số truy vấn DNS, không suy ra thời gian ở trên trang.</p></section>`;
}
const badge = status => `<span class="badge ${e(status)}">${({pending:'Chờ phản hồi',approved:'Đã đồng ý',denied:'Đã từ chối'})[status] || e(status)}</span>`;

function requestTitle(row) {
  return row.kind === 'more_time' ? `Xin thêm ${Math.round(row.requested_sec/60)} phút` : 'Báo trang bị chặn nhầm';
}

function miniRequestsHTML() {
  return `<section class="panel"><div class="panel-heading"><h2>Yêu cầu chờ duyệt</h2><button class="text-button" data-action="go-requests">Xem tất cả</button></div>${pending().length?pending().slice(0,2).map(row => `<div class="request-mini"><div class="request-mini-title">${e(requestTitle(row))}</div><p>${row.domain?`${e(row.domain)} · `:''}${e(row.reason || 'Chưa có lý do trong yêu cầu cũ.')}</p><div class="mini-request-actions"><button class="button primary" data-action="approve" data-id="${e(row.request_id)}">Đồng ý</button><button class="button secondary" data-action="deny" data-id="${e(row.request_id)}">Từ chối</button></div></div>`).join(''):empty('Không có yêu cầu chờ duyệt','')}</section>`;
}

function overviewHTML() {
  return `${statsHTML()}<div class="overview-main">${chartHTML()}<aside class="overview-rail" aria-label="Hôm nay và yêu cầu cần xem">${quotaHTML()}${miniRequestsHTML()}</aside></div><div class="overview-detail">${appsHTML()}${domainsHTML()}</div>`;
}

function reportsHTML() {
  const range = period();
  return `<form class="date-controls" id="date-form"><label class="date-field">Từ ngày<input type="date" name="start" required value="${range.start_day}"></label><label class="date-field">Đến ngày<input type="date" name="end" required value="${range.end_day}"></label><button class="button secondary" type="submit">Áp dụng</button><button class="text-button" type="button" data-action="print">In / Lưu PDF</button></form>${statsHTML()}${chartHTML()}<div class="settings-grid" style="margin-top:22px">${appsHTML()}${domainsHTML()}</div>`;
}
const categories = {
  education: 'Giáo dục',
  entertainment: 'Giải trí',
  social: 'Mạng xã hội',
  games: 'Trò chơi',
  age_inappropriate: 'Chưa phù hợp lứa tuổi',
  unclassified: 'Chưa phân loại'
};

function scheduleHTML() {
  const schedule = state.draft.schedule.allowed;
  const hours = Array.from({ length: 12 }, (_, index) =>
    `<span class="hour">${String(index * 2).padStart(2, '0')}:00</span>`).join('');
  const rows = schedule.map((day, index) => {
    const label = index === 6 ? 'Chủ nhật' : `Thứ ${index + 2}`;
    const slots = day.map((allowed, slot) => {
      const time = `${String(Math.floor(slot / 2)).padStart(2, '0')}:${slot % 2 ? '30' : '00'}`;
      return `<button type="button" class="slot ${allowed ? 'allowed' : ''}" data-day="${index}" data-slot="${slot}" role="checkbox" aria-checked="${allowed}" tabindex="${index === 0 && slot === 0 ? 0 : -1}" aria-label="${label} ${time}, ${allowed ? 'cho phép' : 'khóa'}"></button>`;
    }).join('');
    return `<span class="schedule-day">${label}</span>${slots}`;
  }).join('');
  return `<div class="schedule-scroll"><div class="schedule-grid" role="group" aria-label="Lịch sử dụng tuần, mỗi ô 30 phút"><span></span>${hours}${rows}</div></div>
    <div class="schedule-tools"><span><i class="legend-dot"></i>Cho phép &nbsp; <i class="legend-dot off"></i>Khóa</span>
    <div class="schedule-shortcuts"><button type="button" data-schedule="daytime">Mẫu 07:00–21:00</button><button type="button" data-schedule="allow">Cho phép cả tuần</button><button type="button" data-schedule="block">Khóa cả tuần</button></div></div>`;
}

function rulesTable(kind) {
  const rows = state.draft[kind === 'domain' ? 'domain_rules' : 'app_rules'];
  if (!rows.length) return empty('Chưa có quy tắc riêng', 'Các nhóm nội dung vẫn áp dụng theo cấu hình bên dưới.');
  const body = rows.map((row, index) => {
    const subject = kind === 'domain' ? row.domain : row.process_name;
    const detail = kind === 'app'
      ? `<small class="hash-cell" title="${e(row.executable_sha256)}">SHA-256 ${e(row.executable_sha256)}</small>`
      : `<small>${row.include_subdomains ? 'Gồm tên miền con' : 'Chỉ tên miền này'}</small>`;
    return `<tr><td class="subject-cell">${e(subject)}${detail}</td><td><span class="badge ${row.action === 'allow' ? 'approved' : 'denied'}">${row.action === 'allow' ? 'Cho phép' : 'Chặn'}</span></td><td>${e(row.reason)}</td><td><button type="button" class="icon-button" data-action="remove-rule" data-kind="${kind}" data-index="${index}" aria-label="Xóa quy tắc ${e(subject)}">${icon('close')}</button></td></tr>`;
  }).join('');
  return `<div class="table-wrap"><table class="data-table"><thead><tr><th>${kind === 'domain' ? 'Tên miền' : 'Ứng dụng'}</th><th>Thao tác</th><th>Lý do</th><th></th></tr></thead><tbody>${body}</tbody></table></div>`;
}

function policiesHTML() {
  if (!state.policy && !state.policyMissing) return empty('Chưa đọc được chính sách', 'Bấm Làm mới để tải lại chính sách.');
  state.draft ||= state.policy ? structuredClone(state.policy.policy) : initialPolicy();
  const policy = state.draft;
  return `<form id="policy-form" class="stack"><div class="settings-grid"><section class="panel"><div class="panel-heading"><div><h2>Hạn mức mỗi ngày</h2><p>Thời gian hoạt động thực tế, đơn vị phút</p></div></div><div class="inline-fields"><label class="field">Ngày thường<input type="number" name="weekday" min="0" max="1440" step="1" required value="${policy.quota.weekday_sec/60}"><small>Thứ Hai đến thứ Sáu</small></label><label class="field">Cuối tuần<input type="number" name="weekend" min="0" max="1440" step="1" required value="${policy.quota.weekend_sec/60}"><small>Thứ Bảy và Chủ nhật</small></label></div></section>
    <section class="panel"><div class="panel-heading"><div><h2>Tìm kiếm an toàn</h2></div></div><label class="toggle-row"><span>Bật SafeSearch<p>Agent sẽ áp dụng khi nhận chính sách mới.</p></span><input type="checkbox" name="safesearch" class="toggle" aria-label="Bật SafeSearch" ${policy.safesearch?'checked':''}></label></section></div>
    <section class="panel"><div class="panel-heading"><div><h2>Lịch sử dụng trong tuần</h2><p>Chọn từng ô 30 phút · Múi giờ ${e(policy.schedule.timezone)}</p></div></div>${scheduleHTML()}</section>
    <section class="panel"><div class="panel-heading"><div><h2>Nhóm nội dung</h2></div></div><div class="category-grid">${policy.category_rules.map(rule=>`<label class="category-row">${e(categories[rule.category])}<select data-category="${e(rule.category)}" aria-label="Quy tắc ${e(categories[rule.category])}"><option value="allow" ${rule.action==='allow'?'selected':''}>Cho phép</option><option value="block" ${rule.action==='block'?'selected':''}>Chặn</option></select></label>`).join('')}</div></section>
    <section class="panel"><div class="panel-heading"><div><h2>Quy tắc tên miền</h2><p>Tên miền thuần, gồm cả tên miền con nếu được chọn</p></div><button type="button" class="button secondary small" data-action="add-domain">+ Thêm tên miền</button></div>${rulesTable('domain')}</section>
    <section class="panel"><div class="panel-heading"><div><h2>Quy tắc ứng dụng</h2><p>Đối chiếu tên tiến trình và SHA-256 của tệp</p></div><button type="button" class="button secondary small" data-action="add-app">+ Thêm ứng dụng</button></div>${rulesTable('app')}</section>
    <div class="save-bar"><span id="save-status">${state.dirty?'Có thay đổi chưa lưu':state.policyMissing?'Chưa có chính sách':'Chính sách hiện tại'}${state.policy ? `<small>Phiên bản ${state.policy.version}</small>` : ''}</span><button class="button" type="submit" id="save-policy">${state.policyMissing?'Tạo chính sách':'Lưu thay đổi'}</button></div></form>`;
}

function requestsHTML() {
  const rows = state.requests.filter(row => state.requestTab === 'all' || row.status === state.requestTab);
  return `<div class="tabs" role="group" aria-label="Lọc yêu cầu">${[['pending','Chờ duyệt'],['approved','Đã đồng ý'],['denied','Đã từ chối'],['all','Tất cả']].map(([key,label])=>`<button class="${state.requestTab===key?'active':''}" data-tab="${key}" aria-pressed="${state.requestTab===key}">${label}</button>`).join('')}</div>${rows.length?rows.map(row=>`<article class="request-card"><span class="request-type">${icon('heart')}</span><div class="request-info"><h3>${e(requestTitle(row))}${badge(row.status)}</h3><p>${row.domain?`${e(row.domain)}<br>`:''}Lý do: ${e(row.reason || 'Chưa có lý do trong yêu cầu cũ.')}${row.response_reason?`<br>Phản hồi: ${e(row.response_reason)}`:''}</p></div>${row.status==='pending'?`<div class="mini-request-actions"><button class="button primary" data-action="approve" data-id="${e(row.request_id)}">Đồng ý</button><button class="button secondary" data-action="deny" data-id="${e(row.request_id)}">Từ chối</button></div>`:''}</article>`).join(''):empty('Chưa có yêu cầu trong mục này','')}`;
}

const deviceCommands = {
  lock: {label: 'Khóa ngay', title: 'Gửi lệnh khóa máy?', kind: 'lock'},
  unlock: {
    label: 'Gỡ khóa',
    title: 'Gỡ khóa do phụ huynh đặt?',
    kind: 'unlock',
    detail: 'Hạn mức và lịch sử dụng vẫn áp dụng. Con tự đăng nhập lại vào Windows nếu máy đang ở màn hình khóa.'
  },
  'add-time': {label: 'Thêm 15 phút', title: 'Thêm 15 phút?', kind: 'add_time', additional_sec: 900}
};

function devicesHTML() {
  const cards = state.devices.map(row => {
    const actions = Object.entries(deviceCommands).map(([action, command]) =>
      `<button class="button secondary small" data-action="${action}" data-device="${e(row.device_id)}">${e(command.label)}</button>`
    ).join('');
    return `<section class="panel device-card">
      <div class="device-symbol">${icon('monitor')}</div><h3>${e(row.display_name)}</h3>
      <div class="device-meta"><span class="badge ${row.revoked ? 'denied' : 'approved'}">${row.revoked ? 'Đã thu hồi' : 'Đã ghép'}</span><span>Policy v${row.policy_version}</span></div>
      <p class="mono">${e(row.device_id)}</p>
      ${row.revoked ? '' : `<div class="device-actions"><div class="device-command-buttons">${actions}</div>
        <button class="text-button" data-action="revoke" data-device="${e(row.device_id)}">Thu hồi</button></div>`}
      <p class="panel-subtitle">${demo ? 'Thiết bị mô phỏng.' : 'Agent sẽ gửi xác nhận khi xử lý lệnh.'}</p>
    </section>`;
  }).join('');
  return `<div class="section-title"><div><h2>Các máy tính đã ghép</h2><p>${state.devices.length} thiết bị thuộc hồ sơ ${e(childName())}</p></div>
    <button class="button primary" data-action="enroll">+ Ghép thiết bị</button></div>
    ${cards ? `<div class="device-grid">${cards}</div>` : empty('Chưa có thiết bị','Tạo mã ghép rồi nhập mã trên máy tính của con.')}`;
}

function changeSummary(row) {
  const before = row.policy_before,
    after = row.policy_after;
  if (!before) return 'Khởi tạo quy tắc cho hồ sơ';
  if (!after) return 'Xóa chính sách';
  const changes = [];
  if (before.quota.weekday_sec !== after.quota.weekday_sec) changes.push(`Ngày thường ${fmt(before.quota.weekday_sec)} → ${fmt(after.quota.weekday_sec)}`);
  if (before.quota.weekend_sec !== after.quota.weekend_sec) changes.push(`Cuối tuần ${fmt(before.quota.weekend_sec)} → ${fmt(after.quota.weekend_sec)}`);
  if (before.safesearch !== after.safesearch) changes.push(`SafeSearch ${after.safesearch?'bật':'tắt'}`);
  if (JSON.stringify(before.schedule) !== JSON.stringify(after.schedule)) changes.push('Cập nhật lịch tuần');
  if (JSON.stringify(before.domain_rules) !== JSON.stringify(after.domain_rules)) changes.push('Cập nhật quy tắc tên miền');
  if (JSON.stringify(before.app_rules) !== JSON.stringify(after.app_rules)) changes.push('Cập nhật quy tắc ứng dụng');
  if (JSON.stringify(before.category_rules) !== JSON.stringify(after.category_rules)) changes.push('Cập nhật nhóm nội dung');
  return changes.join(' · ') || 'Giữ nguyên cấu hình quy tắc';
}

function allowedHours(slots) {
  const time = slot => `${String(Math.floor(slot / 2)).padStart(2, '0')}:${slot % 2 ? '30' : '00'}`;
  const spans = [];
  let start = null;
  for (let slot = 0; slot <= slots.length; slot++) {
    if (slots[slot] && start === null) start = slot;
    if (!slots[slot] && start !== null) {
      spans.push(`${time(start)}–${time(slot)}`);
      start = null;
    }
  }
  return spans.join(', ') || 'Không có giờ được phép';
}

function auditPolicyValues(policy) {
  if (!policy) return {};
  const ruleAction = rule => rule.action === 'block' ? 'Chặn' : 'Cho phép';
  const list = (items, describe) => items.map(describe).join('\n') || 'Không có quy tắc riêng';
  const weekdays = ['Thứ Hai', 'Thứ Ba', 'Thứ Tư', 'Thứ Năm', 'Thứ Sáu', 'Thứ Bảy', 'Chủ nhật'];
  const values = {
    'Hạn mức ngày thường': fmt(policy.quota.weekday_sec),
    'Hạn mức cuối tuần': fmt(policy.quota.weekend_sec),
    'SafeSearch': policy.safesearch ? 'Bật' : 'Tắt',
    'Múi giờ của lịch': policy.schedule.timezone,
    'Quy tắc ứng dụng': list(policy.app_rules, rule => `${ruleAction(rule)} ${rule.process_name} · ${rule.reason} (SHA-256: ${rule.executable_sha256})`),
    'Quy tắc tên miền': list(policy.domain_rules, rule => `${ruleAction(rule)} ${rule.domain}${rule.include_subdomains ? ' và tên miền con' : ''} · ${rule.reason}`),
    'Nhóm nội dung': list(policy.category_rules, rule => `${ruleAction(rule)} ${categories[rule.category] || rule.category}`),
  };
  policy.schedule.allowed.forEach((slots, index) => {
    values[`Giờ được phép · ${weekdays[index]}`] = allowedHours(slots);
  });
  return values;
}

function auditDetailsHTML(row) {
  const before = auditPolicyValues(row.policy_before);
  const after = auditPolicyValues(row.policy_after);
  const fields = [...new Set([...Object.keys(before), ...Object.keys(after)])];
  const changed = fields.filter(field => before[field] !== after[field]);
  if (!changed.length) return '';
  return `<details class="audit-details"><summary>Xem quy tắc trước và sau</summary>
    <table class="data-table"><thead><tr><th>Quy tắc</th><th>Trước</th><th>Sau</th></tr></thead><tbody>
      ${changed.map(field => `<tr><th scope="row">${e(field)}</th><td>${e(before[field] ?? '—')}</td><td>${e(after[field] ?? '—')}</td></tr>`).join('')}
    </tbody></table>
  </details>`;
}

function auditHTML(child = false) {
  child ||= state.principal?.role === 'child-view';
  return `<section class="panel"><div class="panel-heading"><div><h2>Lịch sử thay đổi</h2></div></div>${state.audit.length?state.audit.map(row=>`<article class="timeline-item"><time>${e(new Date(row.ts).toLocaleString('vi-VN'))}</time><h3>Phụ huynh cập nhật quy tắc</h3><span class="change-chip">${e(changeSummary(row))}</span>${child?'':`<p>Người thực hiện <span class="mono">${e(row.actor_id)}</span> · IP ${e(row.source_ip)}</p>`}${auditDetailsHTML(row)}</article>`).join(''):empty('Chưa có thay đổi nào','Khi quy tắc được cập nhật, lịch sử sẽ xuất hiện ở đây.')}${state.auditCursor?'<button class="button secondary" data-action="more-audit">Xem thêm</button>':''}</section>`;
}

function privacyHTML() {
  return `<div class="privacy-cards"><article class="panel"><h3>Dữ liệu thu thập</h3><p>Tên ứng dụng, tên miền, thời điểm và thời lượng. Trẻ xem được báo cáo của chính mình.</p></article><article class="panel"><h3>Yêu cầu của con</h3><p>Xin thêm giờ, báo trang bị chặn nhầm và nhận phản hồi có lý do từ phụ huynh.</p></article><article class="panel"><h3>Quy tắc và lịch sử</h3><p>Hiển thị lý do chặn và người đặt luật. Lịch sử thay đổi được chia sẻ với con.</p></article></div><section class="panel prose"><h2>Ứng dụng ghi nhận những gì?</h2><p>Dữ liệu hoạt động gồm thời điểm, thiết bị, hồ sơ trẻ, loại sự kiện, tên ứng dụng hoặc tên miền, thời lượng và chính sách liên quan. Báo cáo tên miền dùng tên đã chuẩn hóa, không hiển thị đường dẫn trang.</p><h2>Thời hạn lưu trữ</h2><p>Thiết kế yêu cầu tự xóa dữ liệu sau 90 ngày và hỗ trợ xóa sớm. Khi thiết bị ngoại tuyến, yêu cầu xóa phải hiện trạng thái chờ cho đến khi thiết bị xác nhận.</p><h2>Điều con cần biết</h2><p>Con được xem hôm nay mình đã dùng gì, còn bao nhiêu thời gian và vì sao một ứng dụng hoặc trang bị chặn. Con có thể gửi yêu cầu và cùng phụ huynh trao đổi về các quy tắc.</p><h2>Phạm vi bản hiện tại</h2><p>${demo?'Đây là bản xem thử với hồ sơ, sự kiện và thiết bị hư cấu. Các thao tác được lưu cục bộ trong dữ liệu mô phỏng.':'Giao diện phụ thuộc API xác thực, lưu trữ và agent của nhóm. Chức năng máy chủ chưa hoàn thành sẽ hiện thông báo rõ ràng.'}</p></section>${state.page==='privacy'&&state.principal?.role==='parent'?`<section class="panel" style="margin-top:22px"><div class="section-title"><div><h2>Xóa dữ liệu hoạt động</h2><p>Áp dụng cho hồ sơ ${e(childName())}, giữ cấu hình hồ sơ.</p></div><button class="button danger" data-action="delete-data">Yêu cầu xóa dữ liệu</button></div></section>`:''}`;
}

function childHTML() {
  const remaining = !state.todayReport || todayQuota() === null ? null : Math.max(0, todayQuota() - todayUsed());
  const used = state.todayReport ? fmt(todayUsed()) : '—';
  return `<section class="child-hero"><div><h2>Hôm nay của ${e(childName())}</h2>
    <div class="child-balances"><div><span>Đã dùng</span><strong>${e(used)}</strong></div><div><span>Còn lại</span><strong>${remaining === null ? '—' : e(fmt(remaining))}</strong></div></div>
    <div class="child-actions"><button class="button primary" data-action="ask-time">Con muốn xin thêm giờ</button><button class="button secondary" data-action="wrong-block">Báo trang bị chặn nhầm</button></div></div></section>
    <div class="settings-grid child-section">${appsHTML(state.todayReport)}${domainsHTML(state.todayReport)}</div>
    <div class="section-grid child-section">${chartHTML()}<section class="panel"><div class="panel-heading"><h2>Phản hồi dành cho con</h2></div>${state.requests.slice(0,4).map(row=>`<div class="request-mini"><div class="request-mini-title">${e(requestTitle(row))}${badge(row.status)}</div><p>Lý do con gửi: ${e(row.reason || 'Chưa có lý do trong yêu cầu cũ.')}<br>Phản hồi: ${e(row.response_reason||'Đang chờ phụ huynh phản hồi.')}</p></div>`).join('')||'<p class="panel-subtitle">Con chưa gửi yêu cầu nào.</p>'}</section></div>
    <div class="child-section">${auditHTML(true)}</div>`;
}

function loginHTML() {
  const child = state.loginKind === 'child';
  const credentials = '<label class="field">Tên đăng nhập<input name="username" required maxlength="100" autocomplete="username"></label><label class="field">Mật khẩu<input name="password" type="password" minlength="10" maxlength="1024" required autocomplete="current-password"></label>';
  const code = '<label class="field">Mã vào Góc của con<input name="code" required minlength="8" maxlength="8" pattern="[A-Za-z0-9]{8}" autocapitalize="characters" autocomplete="one-time-code"></label>';
  return `<div class="login-layout">
    <div class="login-intro"><span class="brand-mark" aria-hidden="true">og</span><strong>OpenGuard Kids</strong><h2>Thời gian dùng máy của con</h2></div>
    <section class="panel login-panel"><h2>Đăng nhập</h2>
      ${demo ? '<p class="panel-subtitle">Bản xem thử dùng hồ sơ và dữ liệu mô phỏng.</p>' : `<div class="tabs login-tabs" role="group" aria-label="Chọn lối vào"><button type="button" data-action="login-parent" aria-pressed="${!child}" class="${!child ? 'active' : ''}">Phụ huynh</button><button type="button" data-action="login-child" aria-pressed="${child}" class="${child ? 'active' : ''}">Góc của con</button></div>`}
      <form id="login-form">${!demo && child ? code : credentials}<p id="login-error" class="login-error" role="alert" hidden></p><button class="button primary" type="submit">${!demo && child ? 'Vào Góc của con' : 'Đăng nhập'}</button></form>
      ${demo ? '<div class="demo-accounts"><span>Dùng tài khoản mẫu</span><button type="button" class="button secondary small" data-action="fill-parent">Phụ huynh</button><button type="button" class="button secondary small" data-action="fill-child">Con</button></div>' : ''}
    </section>
  </div>`;
}

function render() {
  const childRole = state.principal?.role === 'child-view';
  if (childRole && !['child', 'reports', 'audit', 'privacy', 'login'].includes(state.page)) {
    state.page = 'child';
    history.replaceState({}, '', '/child');
  }
  if (state.principal?.role === 'parent' && state.page === 'child') {
    state.page = 'overview';
    history.replaceState({}, '', '/parent');
  }
  chartDisposers.forEach(dispose => dispose());
  chartDisposers = [];
  const [title, description] = titles[state.page];
  $('#page-title').textContent = title;
  $('#page-description').textContent = description;
  $('#page-description').hidden = !description;
  $('#breadcrumb-current').textContent = title;
  document.title = `${title} · OpenGuard Kids`;
  document.body.classList.toggle('login-page', state.page === 'login');
  document.body.classList.toggle('child-mode', childRole);
  $('#filters').hidden = ['login'].includes(state.page) || !state.child;
  $('#range-picker').hidden = !['overview', 'reports', 'child'].includes(state.page);
  $('#export-button').hidden = !['overview', 'reports', 'child'].includes(state.page);
  $('#pdf-button').hidden = $('#export-button').hidden;
  document.querySelectorAll('#main-nav a').forEach(link => link.classList.toggle('active', link.dataset.page === state.page));
  $('#request-count').textContent = pending().length;
  $('#request-count').hidden = !pending().length;
  document.querySelectorAll('#main-nav a').forEach(link => {
    link.hidden = childRole ? !['child', 'reports', 'audit'].includes(link.dataset.page) : link.dataset.page === 'child';
  });
  const pagesHTML = {
    overview: overviewHTML,
    reports: reportsHTML,
    policies: policiesHTML,
    requests: requestsHTML,
    devices: devicesHTML,
    audit: auditHTML,
    privacy: privacyHTML,
    child: childHTML,
    login: loginHTML
  };
  const needsReport = ['overview', 'reports', 'child'].includes(state.page);
  const content = needsReport && !state.report ? empty('Báo cáo chưa sẵn sàng', 'Máy chủ chưa trả dữ liệu hoạt động. Thử làm mới sau một chút.') : pagesHTML[state.page]();
  $('#view').innerHTML = (state.warnings.length ? notice(state.warnings.join(' ')) : '') + content;
  if (state.page === 'devices' && !demo) {
    $('#view .section-title')?.insertAdjacentHTML('afterend',
      '<p><button type="button" class="button secondary" data-action="view-code">Tạo mã vào Góc của con</button></p>');
  }
  $('#child-select').disabled = childRole;
  $('#view').hidden = false;
  $('#loading').hidden = true;
  document.querySelectorAll('[data-chart="usage"]').forEach(canvas => chartDisposers.push(drawUsage(canvas, usagePoints(), state.chartMode)));
  revealSections($('#view'));
}

async function load() {
  if (!state.child) {
    render();
    return;
  }
  const current = ++generation;
  $('#loading').hidden = false;
  $('#view').hidden = true;
  const query = new URLSearchParams(period());
  const todayQuery = new URLSearchParams({
    start_day: state.today,
    end_day: state.today
  });
  const operations = [
    ['report', childURL(`/reports?${query}`)],
    ['todayReport', childURL(`/reports?${todayQuery}`)],
    ['policy', childURL('/policy')],
    ['requests', childURL('/requests')],
    ['audit', childURL('/audit')],
    ['devices', childURL('/devices')]
  ];
  if (demo) operations.push(['context', '/preview/context']);
  const results = await Promise.allSettled(operations.map(([, url]) => api.request(url)));
  if (current !== generation) return;
  state.warnings = [];
  state.policyMissing = false;
  for (let index = 0; index < results.length; index++) {
    const [key] = operations[index], result = results[index];
    if (key === 'context') {
      if (result.status === 'fulfilled') state.bonuses = result.value.bonuses;
    } else if (result.status === 'fulfilled') {
      state[key] = ['requests', 'audit', 'devices'].includes(key) ? result.value.items : result.value;
      if (key === 'audit') state.auditCursor = result.value.next_cursor;
    } else if (key === 'policy' && result.reason instanceof ApiError &&
               result.reason.status === 404) {
      state.policy = null;
      state.policyMissing = state.principal?.role === 'parent';
    } else {
      state[key] = ['requests', 'audit', 'devices'].includes(key) ? [] : null;
      state.warnings.push(`${({report:'Báo cáo',todayReport:'Báo cáo hôm nay',policy:'Chính sách',requests:'Yêu cầu',audit:'Nhật ký',devices:'Thiết bị'})[key]} chưa tải được.`);
    }
  }
  if (!state.dirty) state.draft = null;
  $('#timezone-label').textContent = state.report?.timezone || state.policy?.policy.schedule.timezone || 'Chưa có múi giờ';
  $('#child-avatar').textContent = childName().slice(0, 1);
  render();
}
async function navigate(path) {
  if (state.dirty && !confirm('Bạn có thay đổi chưa lưu. Rời trang và bỏ các thay đổi này?')) return;
  state.dirty = false;
  state.draft = null;
  const url = new URL(path, location.origin);
  history.pushState({}, '', url.pathname + url.search);
  state.page = pages[url.pathname] || 'overview';
  closeMenu();
  render();
  window.scrollTo({
    top: 0,
    behavior: 'instant'
  });
}

function closeMenu() {
  $('#sidebar').classList.remove('open');
  $('#scrim').classList.remove('visible');
  $('#menu-toggle').setAttribute('aria-expanded', 'false');
}

function dirty() {
  state.dirty = true;
  const label = $('#save-status');
  if (label) label.textContent = 'Có thay đổi chưa lưu';
}

function syncPolicyInputs() {
  if (!state.draft || !$('#policy-form')) return;
  state.draft.quota.weekday_sec = Number($('#policy-form [name="weekday"]').value) * 60;
  state.draft.quota.weekend_sec = Number($('#policy-form [name="weekend"]').value) * 60;
  state.draft.safesearch = $('#policy-form [name="safesearch"]').checked;
}

let stopCodeCountdown = () => {};
function dialog(title, body, onSubmit, label = 'Xác nhận') {
  stopCodeCountdown();
  $('#dialog-title').textContent = title;
  $('#dialog-body').innerHTML = body;
  $('#dialog-submit').textContent = label;
  $('#dialog-submit').hidden = !onSubmit;
  $('#dialog-cancel').textContent = onSubmit ? 'Hủy' : 'Đóng';
  $('#dialog-form').onsubmit = async event => {
    event.preventDefault();
    const button = $('#dialog-submit');
    button.disabled = true;
    try {
      await onSubmit(new FormData(event.currentTarget));
      $('#dialog').close();
    } catch (error) {
      fail(error);
    } finally {
      button.disabled = false;
    }
  };
  $('#dialog').showModal();
}

function codeDialog(title, result, instructions) {
  dialog(title, `<p class="dialog-copy">${e(instructions)}</p>
    <div class="code-display" id="pairing-code">${e(result.code)}</div>
    <p class="dialog-copy">Còn lại <strong id="code-countdown" role="timer" aria-label="Thời gian còn lại của mã" style="font-size:24px;font-variant-numeric:tabular-nums"></strong></p>
    <p class="panel-subtitle">Hết hạn lúc ${e(new Date(result.expires_at).toLocaleTimeString('vi-VN'))}</p>
    <p class="panel-subtitle" id="code-status" role="status">Mã dùng một lần. Hết hạn mã không ngắt thiết bị đã ghép hoặc phiên đã đăng nhập.</p>`, null);
  const code = $('#pairing-code'), countdown = $('#code-countdown'), status = $('#code-status');
  stopCodeCountdown = startCodeCountdown(result.expires_at,
    text => { countdown.textContent = text; },
    () => {
      code.textContent = 'Mã đã hết hạn';
      status.textContent = 'Đóng hộp thoại và tạo mã mới nếu chưa sử dụng.';
    });
}
async function decide(id, approved) {
  const row = state.requests.find(row => row.request_id === id);
  if (!row) return;
  dialog(approved ? 'Đồng ý yêu cầu của con' : 'Phản hồi yêu cầu của con',
    `<p class="dialog-copy">${e(requestTitle(row))}${row.domain?` · ${e(row.domain)}`:''}</p><label class="field">Lý do phản hồi<textarea name="reason" required maxlength="240">${approved?'Đồng ý theo yêu cầu của con.':'Hôm nay mình cùng giữ thời gian đã thống nhất nhé.'}</textarea></label>`,
    async form => {
      await api.request(childURL(`/requests/${id}/decision`), {
        method: 'POST',
        body: {
          decision: approved ? 'approved' : 'denied',
          reason: form.get('reason').trim()
        }
      });
      if (demo) state.bonuses = (await api.request('/preview/context')).bonuses;
      await load();
      toast(mutationMessage('Đã ghi nhận phản hồi'));
    }, approved ? 'Đồng ý' : 'Gửi phản hồi');
}

function addRule(kind) {
  syncPolicyInputs();
  const app = kind === 'app';
  dialog(app ? 'Thêm quy tắc ứng dụng' : 'Thêm quy tắc tên miền',
    `<div class="stack"><label class="field">${app?'Tên tiến trình':'Tên miền'}<input name="subject" required maxlength="253" placeholder="${app?'notepad.exe':'example.com'}"></label>${app?'<label class="field">SHA-256 của tệp<input name="hash" required minlength="64" maxlength="64" pattern="[a-fA-F0-9]{64}" placeholder="64 ký tự hex"><small>Dùng Get-FileHash trên tệp trong máy lab.</small></label>':'<label class="toggle-row">Gồm tên miền con<input class="toggle" type="checkbox" name="subdomains" checked></label>'}<label class="field">Quy tắc<select name="action"><option value="block">Chặn</option><option value="allow">Cho phép</option></select></label><label class="field">Lý do hiển thị cho con<input name="reason" required maxlength="240"></label></div>`,
    async form => {
      const subject = String(form.get('subject')).trim().toLowerCase();
      if (app && !/^[^/\\:]+\.exe$/.test(subject)) throw new Error('Nhập tên tiến trình có đuôi .exe, không kèm đường dẫn.');
      if (!app && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(subject)) throw new Error('Nhập tên miền thuần, ví dụ example.com.');
      const rule = {
        action: form.get('action'),
        reason: form.get('reason').trim(),
        set_by: state.principal.actor_id
      };
      if (app) Object.assign(rule, {
        process_name: subject,
        executable_sha256: String(form.get('hash')).toLowerCase()
      });
      else Object.assign(rule, {
        domain: subject,
        include_subdomains: form.has('subdomains')
      });
      state.draft[app ? 'app_rules' : 'domain_rules'].push(rule);
      dirty();
      render();
    }, 'Thêm quy tắc');
}

function ask(kind) {
  const activeDevices = state.devices.filter(row => !row.revoked);
  if (!activeDevices.length) {
    toast('Cần ghép thiết bị cho hồ sơ của con trước khi gửi yêu cầu.', true);
    return;
  }
  const preferredId = new URLSearchParams(location.search).get('device');
  const selectedDevice = activeDevices.find(row => row.device_id === preferredId) ?? activeDevices[0];
  const deviceField = activeDevices.length > 1
    ? `<label class="field">Thiết bị<select name="device">${activeDevices.map(row =>
      `<option value="${e(row.device_id)}"${row === selectedDevice ? ' selected' : ''}>${e(row.display_name)}</option>`
    ).join('')}</select></label>`
    : '';
  const more = kind === 'more_time';
  dialog(more ? 'Con muốn xin thêm giờ' : 'Con nghĩ trang này bị chặn nhầm',
    `<p class="dialog-copy">Phụ huynh sẽ nhận được yêu cầu và có thể gửi phản hồi cho con.</p>${deviceField}${more?'<label class="field">Thêm bao nhiêu phút?<select name="minutes"><option value="15">15 phút</option><option value="30">30 phút</option><option value="45">45 phút</option></select></label>':'<label class="field">Tên miền của trang<input name="domain" placeholder="library.example.com" required><small>Chỉ nhập tên miền, bỏ phần https:// và đường dẫn.</small></label>'}<label class="field request-reason-field">${more?'Con cần thêm thời gian để làm gì?':'Vì sao con nghĩ trang này bị chặn nhầm?'}<textarea name="reason" required maxlength="500" rows="3" placeholder="Ví dụ: Con cần làm xong bài tập Toán."></textarea><small>Tối đa 500 ký tự, phụ huynh sẽ đọc được lý do này.</small></label>`,
    async form => {
      const body = {
        request_id: crypto.randomUUID(),
        reason: String(form.get('reason')).trim(),
        kind,
        requested_sec: more ? Number(form.get('minutes')) * 60 : null,
        domain: more ? null : String(form.get('domain')).trim().toLowerCase()
      };
      if (!body.reason) throw new ApiError(422, 'Con hãy nhập lý do trước khi gửi nhé.');
      await api.request(childURL('/requests'), {
        method: 'POST',
        body: {
          ...body,
          device_id: form.get('device') ?? selectedDevice.device_id
        }
      });
      await load();
      toast(mutationMessage('Đã gửi yêu cầu, đang chờ phản hồi'));
    }, 'Gửi yêu cầu');
}

document.addEventListener('click', async event => {
  const link = event.target.closest('a');
  if (link && link.origin === location.origin && pages[link.pathname] && !event.ctrlKey && !event.metaKey) {
    event.preventDefault();
    await navigate(link.href);
    return;
  }
  const intervalButton = event.target.closest('[data-chart-interval]');
  if (intervalButton) {
    state.chartInterval = intervalButton.dataset.chartInterval;
    render();
    $("[data-chart-interval][aria-pressed='true']")?.focus();
    return;
  }
  const chartButton = event.target.closest('[data-chart-mode]');
  if (chartButton) {
    state.chartMode = chartButton.dataset.chartMode;
    render();
    return;
  }
  const rangeButton = event.target.closest('[data-range]');
  if (rangeButton) {
    state.range = Number(rangeButton.dataset.range);
    state.customRange = null;
    document.querySelectorAll('[data-range]').forEach(button => {
      button.classList.toggle('selected', button === rangeButton);
      button.setAttribute('aria-pressed', String(button === rangeButton));
    });
    await load();
    return;
  }
  const tab = event.target.closest('[data-tab]');
  if (tab) {
    state.requestTab = tab.dataset.tab;
    render();
    return;
  }
  const slot = event.target.closest('.slot');
  if (slot) {
    const day = Number(slot.dataset.day),
      index = Number(slot.dataset.slot);
    state.draft.schedule.allowed[day][index] = !state.draft.schedule.allowed[day][index];
    slot.classList.toggle('allowed');
    slot.setAttribute('aria-checked', String(state.draft.schedule.allowed[day][index]));
    slot.setAttribute('aria-label', `${day===6?'Chủ nhật':`Thứ ${day+2}`} ${String(Math.floor(index/2)).padStart(2,'0')}:${index%2?'30':'00'}, ${state.draft.schedule.allowed[day][index]?'cho phép':'khóa'}`);
    dirty();
    return;
  }
  const shortcut = event.target.closest('[data-schedule]');
  if (shortcut) {
    syncPolicyInputs();
    state.draft.schedule.allowed = Array.from({
      length: 7
    }, () => Array.from({
      length: 48
    }, (_, i) => shortcut.dataset.schedule === 'allow' || (shortcut.dataset.schedule === 'daytime' && i >= 14 && i < 42)));
    dirty();
    render();
    return;
  }
  const button = event.target.closest('[data-action]');
  if (!button) return;
  const action = button.dataset.action;
  try {
    if (action === 'go-policy') return await navigate('/policies');
    if (action === 'go-requests') return await navigate('/requests');
    if (action === 'approve' || action === 'deny') return await decide(button.dataset.id, action === 'approve');
    if (action === 'add-domain' || action === 'add-app') return addRule(action === 'add-app' ? 'app' : 'domain');
    if (action === 'remove-rule') {
      syncPolicyInputs();
      state.draft[button.dataset.kind === 'app' ? 'app_rules' : 'domain_rules'].splice(Number(button.dataset.index), 1);
      dirty();
      render();
      return;
    }
    if (action === 'print') return $('#pdf-button').click();
    if (action === 'login-parent' || action === 'login-child') {
      state.loginKind = action === 'login-child' ? 'child' : 'parent';
      render();
      document.querySelector('[aria-pressed="true"]')?.focus();
      return;
    }
    if (action === 'fill-parent' || action === 'fill-child') {
      const login = $('#login-form');
      const child = action === 'fill-child';
      login.elements.username.value = child ? 'con' : 'phuhuynh';
      login.elements.password.value = child ? 'OpenGuardChild' : 'OpenGuardParent';
      $('#login-error').hidden = true;
      login.querySelector('[type="submit"]').focus();
      return;
    }
    if (action === 'view-code') {
      const result = await api.request(childURL('/view-codes'), {method: 'POST'});
      codeDialog('Mã vào Góc của con', result, 'Con nhập mã này ở trang đăng nhập.');
      return;
    }
    if (action === 'ask-time' || action === 'wrong-block') return ask(action === 'ask-time' ? 'more_time' : 'wrong_block');
    if (action === 'more-audit') {
      const result = await api.request(childURL(`/audit?cursor=${encodeURIComponent(state.auditCursor)}`));
      state.audit.push(...result.items);
      state.auditCursor = result.next_cursor;
      render();
      return;
    }
    if (action === 'enroll') {
      const result = await api.request(childURL('/enrollment-codes'), {
        method: 'POST'
      });
      codeDialog('Mã ghép thiết bị', result, `Nhập mã trên Agent ở máy tính của con.${demo?' Mã này chỉ thuộc bản mô phỏng.':''}`);
      return;
    }
    if (Object.hasOwn(deviceCommands, action)) {
      const command = deviceCommands[action];
      const status = demo ? 'Lệnh được lưu để xem thử.' : 'Lệnh sẽ chờ agent xác nhận.';
      dialog(command.title, `<p class="dialog-copy">${e([command.detail, status].filter(Boolean).join(' '))}</p>`, async () => {
        await api.request(`/devices/${button.dataset.device}/commands`, {
          method: 'POST',
          body: {
            kind: command.kind,
            additional_sec: command.additional_sec ?? null
          }
        });
        toast(mutationMessage('Đã tạo lệnh, đang chờ agent xác nhận'));
      }, 'Gửi lệnh');
      return;
    }
    if (action === 'revoke') {
      dialog('Thu hồi thiết bị?', `<p class="dialog-copy">Thiết bị sẽ mất quyền kết nối với hồ sơ. ${demo?'Đây là thay đổi trong dữ liệu mô phỏng.':''}</p>`, async () => {
        await api.request(`/devices/${button.dataset.device}/revoke`, {
          method: 'POST'
        });
        await load();
        toast(mutationMessage('Đã thu hồi thiết bị'));
      }, 'Thu hồi');
      return;
    }
    if (action === 'delete-data') {
      dialog('Yêu cầu xóa dữ liệu hoạt động', `<p class="dialog-copy">Dữ liệu hoạt động của ${e(childName())} sẽ được yêu cầu xóa trên server và thiết bị. Khi thiết bị mất mạng, trạng thái vẫn là đang chờ.</p><label class="field">Nhập XÓA để xác nhận<input name="confirm" required pattern="XÓA" autocomplete="off"></label>`, async () => {
        const result = await api.request(childURL('/data'), {
          method: 'DELETE'
        });
        await load();
        toast(mutationMessage(result.status === 'completed' ? 'Đã hoàn tất xóa dữ liệu' : 'Đã tạo yêu cầu xóa. Đang chờ thiết bị xác nhận'));
      }, 'Yêu cầu xóa');
      return;
    }
  } catch (error) {
    fail(error);
  }
});

document.addEventListener('input', event => {
  if (event.target.closest('#policy-form')) {
    syncPolicyInputs();
    dirty();
  }
});
document.addEventListener('change', event => {
  if (event.target.dataset.category) {
    state.draft.category_rules.find(row => row.category === event.target.dataset.category).action = event.target.value;
    dirty();
  }
});
document.addEventListener('keydown', event => {
  if (!event.target.classList.contains('slot')) return;
  const shifts = {
    ArrowLeft: -1,
    ArrowRight: 1,
    ArrowUp: -48,
    ArrowDown: 48,
    Home: -Number(event.target.dataset.slot),
    End: 47 - Number(event.target.dataset.slot)
  };
  if (!(event.key in shifts)) return;
  event.preventDefault();
  const buttons = [...document.querySelectorAll('.slot')],
    index = buttons.indexOf(event.target);
  const target = buttons[Math.max(0, Math.min(335, index + shifts[event.key]))];
  event.target.tabIndex = -1;
  target.tabIndex = 0;
  target.focus();
});
document.addEventListener('submit', async event => {
  if (event.target.id === 'dialog-form') return;
  if (!['policy-form', 'date-form', 'login-form'].includes(event.target.id)) return;
  event.preventDefault();
  const form = new FormData(event.target),
    button = event.target.querySelector('[type="submit"]');
  button.disabled = true;
  try {
    if (event.target.id === 'policy-form') {
      syncPolicyInputs();
      await api.request(childURL('/policy'), {
        method: 'PUT',
        body: state.draft,
        headers: {
          'If-Match': `"${state.policy?.version ?? 0}"`
        }
      });
      state.dirty = false;
      state.draft = null;
      await load();
      toast(mutationMessage('Đã lưu chính sách. Thiết bị sẽ cập nhật khi nhận luật mới'));
    } else if (event.target.id === 'date-form') {
      const start = form.get('start'),
        end = form.get('end'),
        difference = (new Date(end) - new Date(start)) / 86400000;
      if (difference < 0 || difference > 30) throw new Error('Chọn khoảng từ 1 đến 31 ngày, ngày kết thúc từ ngày bắt đầu trở đi.');
      state.customRange = {
        start_day: start,
        end_day: end
      };
      await load();
    } else {
      const childCode = !demo && state.loginKind === 'child';
      const session = await api.request(childCode ? '/auth/child-session' : '/auth/login', {
        method: 'POST',
        body: childCode ? {code: String(form.get('code')).toUpperCase()} : {
          username: form.get('username'),
          password: form.get('password')
        }
      });
      api.csrf = session.csrf_token;
      location.replace(session.principal.role === 'child-view' ? '/child' : '/parent');
    }
  } catch (error) {
    if (event.target.id === 'login-form') {
      const notice = $('#login-error');
      notice.textContent = error.status === 401 ? 'Thông tin đăng nhập chưa đúng. Kiểm tra rồi thử lại.' : error.message;
      notice.hidden = false;
    } else fail(error);
  } finally {
    button.disabled = false;
  }
});
$('#child-select').addEventListener('change', async event => {
  if (state.dirty && !confirm('Bỏ thay đổi chưa lưu và chuyển hồ sơ?')) {
    event.target.value = state.child;
    return;
  }
  state.child = event.target.value;
  state.draft = null;
  state.dirty = false;
  const url = new URL(location);
  url.searchParams.set('child', state.child);
  history.replaceState({}, '', url);
  await load();
});
$('#refresh-button').onclick = () => {
  if (state.dirty && !confirm('Làm mới sẽ bỏ các thay đổi chưa lưu. Tiếp tục?')) return;
  state.dirty = false;
  state.draft = null;
  load().catch(fail);
};
$('#export-button').onclick = () => {
  if (!state.report?.days.length) {
    toast('Chưa có dữ liệu để xuất.', true);
    return;
  }
  const blob = new Blob([reportCSV(state.report)], {
      type: 'text/csv;charset=utf-8'
    }),
    url = URL.createObjectURL(blob),
    link = document.createElement('a');
  link.href = url;
  link.download = `openguard-${period().start_day}-${period().end_day}.csv`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$('#dialog-close').onclick = $('#dialog-cancel').onclick = () => $('#dialog').close();
$('#dialog').addEventListener('close', () => stopCodeCountdown());
$('#menu-toggle').onclick = () => {
  const open = $('#sidebar').classList.toggle('open');
  $('#scrim').classList.toggle('visible', open);
  $('#menu-toggle').setAttribute('aria-expanded', String(open));
};
$('#scrim').onclick = closeMenu;
$('#pdf-button').onclick = async event => {
  const button = event.currentTarget;
  if (!state.report?.days.length) return toast('Chưa có dữ liệu để xuất.', true);
  const start_day = state.report.days[0].day;
  const end_day = state.report.days.at(-1).day;
  button.disabled = true;
  try {
    const query = new URLSearchParams({start_day, end_day});
    const response = await fetch('/api/v1' + childURL('/reports/pdf?' + query));
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(typeof body.detail === 'string' && response.status !== 401
        ? body.detail : 'Chưa tải được PDF. Kiểm tra phiên đăng nhập rồi thử lại.');
    }
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = `openguard-${start_day}-${end_day}.pdf`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    fail(error);
  } finally {
    button.disabled = false;
  }
};
$('#logout').onclick = async () => {
  try {
    await api.request('/auth/logout', {
      method: 'POST'
    });
    location.assign('/login');
  } catch (error) {
    fail(error);
  }
};
window.addEventListener('popstate', () => {
  state.page = pages[location.pathname] || 'overview';
  state.dirty = false;
  state.draft = null;
  render();
});
window.addEventListener('beforeunload', event => {
  if (state.dirty) {
    event.preventDefault();
    event.returnValue = '';
  }
});

async function start() {
  mountIcons();
  mountSidebar();
  if (state.page === 'login') {
    render();
    return;
  }
  try {
    const session = await api.request('/auth/session');
    api.csrf = session.csrf_token;
    state.principal = session.principal;
    const childRole = session.principal.role === 'child-view';
    $('#account-role').textContent = childRole ? 'Góc của con' : 'Phụ huynh';
    $('#session-label').textContent = demo ? 'Phiên xem thử' : 'Đã đăng nhập';
    $('.brand').href = childRole ? '/child' : '/parent';
    document.querySelectorAll('.sidebar-person .avatar, .topbar .avatar')
      .forEach(avatar => { avatar.textContent = childRole ? 'C' : 'PH'; });
    if (demo) {
      const context = await api.request('/preview/context');
      state.today = context.today;
      state.bonuses = context.bonuses;
    }
    $('#page-date').textContent = new Date(`${state.today}T12:00:00Z`).toLocaleDateString('vi-VN', {
      weekday: 'long',
      day: 'numeric',
      month: 'long',
      year: 'numeric'
    });
    const chosen = new URLSearchParams(location.search).get('child');
    if (state.principal.role === 'child-view') {
      state.child = state.principal.child_ids.includes(chosen) ? chosen : state.principal.child_ids[0];
      const child = await api.request(`/children/${state.child}`);
      state.children = [child];
      if (!['child', 'reports', 'audit', 'privacy'].includes(state.page)) {
        state.page = 'child';
        history.replaceState({}, '', '/child');
      }
    } else state.children = (await api.request('/children')).items;
    state.child ||= state.children.some(child => child.child_id === chosen) ? chosen : state.children[0]?.child_id;
    $('#child-select').innerHTML = state.children.map(child => `<option value="${e(child.child_id)}">${e(child.display_name)}</option>`).join('');
    $('#child-select').value = state.child;
    if (!state.child) {
      $('#view').hidden = false;
      $('#loading').hidden = true;
      $('#view').innerHTML = empty('Bắt đầu với hồ sơ đầu tiên', 'Tạo biệt danh cho con để cấu hình thời gian và ghép thiết bị.') + '<button class="button primary" id="add-first-child">+ Tạo hồ sơ</button>';
      $('#add-first-child').onclick = () => dialog('Tạo hồ sơ cho con', '<label class="field">Biệt danh<input name="name" required maxlength="80" placeholder="Ví dụ: An"></label>', async form => {
        await api.request('/children', {
          method: 'POST',
          body: {
            display_name: form.get('name').trim()
          }
        });
        location.reload();
      }, 'Tạo hồ sơ');
      return;
    }
    await load();
  } catch (error) {
    $('#loading').hidden = true;
    if (state.page === 'privacy') {
      render();
      return;
    }
    if (error.status === 401) {
      location.replace('/login');
      return;
    }
    $('#connection-error').hidden = false;
    $('#connection-error').innerHTML = `<h2>Chưa tải được dữ liệu</h2><p>${e(error.message)}</p>`;
  }
}
start();
