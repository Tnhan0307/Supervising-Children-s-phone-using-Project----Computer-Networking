/* Các hàm thuần và HTTP client. Không phụ thuộc DOM, kiểm thử bằng Node được. */
export function escapeHTML(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  } [char]));
}

export function duration(seconds) {
  const minutes = Math.max(0, Math.round(Number(seconds || 0) / 60));
  const hours = Math.floor(minutes / 60);
  return hours ? `${hours}h ${String(minutes % 60).padStart(2, '0')}p` : `${minutes} phút`;
}

export function startCodeCountdown(expiresAt, onTick, onExpire, {
  now = Date.now, schedule = setInterval, cancel = clearInterval
} = {}) {
  const deadline = Date.parse(expiresAt);
  let timer;
  const stop = () => {
    if (timer !== undefined) cancel(timer);
    timer = undefined;
  };
  const update = () => {
    // Recompute from the deadline so background tabs do not slow the countdown.
    const seconds = Number.isFinite(deadline)
      ? Math.max(0, Math.ceil((deadline - now()) / 1000)) : 0;
    onTick(`${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`);
    if (!seconds) {
      stop();
      onExpire();
    }
    return seconds;
  };
  if (update()) timer = schedule(update, 1000);
  return stop;
}

export function dateRange(today, count) {
  const end = new Date(`${today}T12:00:00Z`);
  const start = new Date(end);
  start.setUTCDate(start.getUTCDate() - count + 1);
  return {
    start_day: start.toISOString().slice(0, 10),
    end_day: today
  };
}

export function reportCSV(report) {
  const cell = value => {
    let text = String(value ?? '');
    if (/^[\s]*[=+@-]/.test(text)) text = `'${text}`;
    return `"${text.replaceAll('"', '""')}"`;
  };
  const rows = [
    ['Báo cáo OpenGuard Kids', report.child_id],
    ['Múi giờ', report.timezone],
    ['Ngày', 'Thời gian sử dụng (giây)', 'Số lần bị chặn'],
    ...report.days.map(day => [day.day, day.active_sec, day.blocked_count]), [],
    ['Ứng dụng', 'Thời lượng (giây)'], ...report.top_apps.map(app => [app.subject, app.duration_sec]), [],
    ['Tên miền', 'Số truy vấn DNS'], ...report.top_domains.map(domain => [domain.subject, domain.query_count])
  ];
  return '\ufeff' + rows.map(row => row.map(cell).join(',')).join('\r\n');
}

export function initialPolicy() {
  return {
    schema_version: '1.0',
    quota: {weekday_sec: 7200, weekend_sec: 9000},
    schedule: {
      timezone: 'Asia/Ho_Chi_Minh',
      allowed: Array.from({length: 7}, () =>
        Array.from({length: 48}, (_, slot) => slot >= 14 && slot < 42))
    },
    app_rules: [],
    domain_rules: [],
    category_rules: [
      {category: 'education', action: 'allow'},
      {category: 'entertainment', action: 'allow'},
      {category: 'social', action: 'block'},
      {category: 'games', action: 'block'},
      {category: 'age_inappropriate', action: 'block'},
      {category: 'unclassified', action: 'block'}
    ],
    safesearch: true
  };
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export class ApiClient {
  constructor(fetcher = (...args) => globalThis.fetch(...args)) {
    this.fetcher = fetcher;
    this.csrf = '';
  }
  async request(path, {
    method = 'GET',
    body,
    headers = {},
    key = crypto.randomUUID()
  } = {}) {
    const writing = !['GET', 'HEAD'].includes(method);
    const requestHeaders = {
      ...headers
    };
    if (writing) {
      requestHeaders['Idempotency-Key'] = key;
      requestHeaders['X-CSRF-Token'] = this.csrf;
    }
    if (body !== undefined) requestHeaders['Content-Type'] = 'application/json';
    for (let attempt = 0; attempt < 2; attempt++) {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const response = await this.fetcher(`/api/v1${path}`, {
          method,
          headers: requestHeaders,
          body: body === undefined ? undefined : JSON.stringify(body),
          credentials: 'same-origin',
          signal: controller.signal
        });
        const content = await response.json();
        if (!response.ok) {
          const messages = {
            401: 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.',
            403: 'Bạn chưa có quyền thực hiện thao tác này.',
            404: 'Không tìm thấy dữ liệu thuộc hồ sơ này.',
            409: 'Dữ liệu đã thay đổi. Hãy tải lại trước khi thử tiếp.',
            422: 'Dữ liệu chưa hợp lệ. Kiểm tra các trường vừa nhập.',
            429: 'Bạn thao tác quá nhanh. Vui lòng đợi một chút.',
            501: 'API này đang chờ người phụ trách server hiện thực.',
            503: 'Máy chủ đang bận. Vui lòng thử lại.'
          };
          throw new ApiError(response.status, messages[response.status] || content.error?.message || 'Máy chủ chưa xử lý được thao tác.');
        }
        return content;
      } catch (error) {
        if (error instanceof ApiError || attempt === 1) {
          if (!(error instanceof ApiError)) throw new ApiError(0, 'Chưa kết nối được máy chủ. Kiểm tra mạng rồi thử lại.');
          throw error;
        }
        await new Promise(resolve => setTimeout(resolve, 500));
      } finally {
        clearTimeout(timeout);
      }
    }
  }
}
