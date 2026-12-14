// Chỉ lưu tùy chọn hiển thị cục bộ; không lưu token hoặc dữ liệu trẻ.
export function mountSidebar() {
  const button = document.querySelector('#sidebar-toggle');
  const body = document.body;
  const media = window.matchMedia('(max-width:760px)');
  let collapsed = false;
  try { collapsed = localStorage.getItem('ogk.sidebar.collapsed') === 'true'; } catch { /* Storage có thể bị chặn. */ }
  function apply() {
    body.classList.toggle('sidebar-collapsed', collapsed && !media.matches);
    button.setAttribute('aria-expanded', String(!collapsed));
    const label = collapsed ? 'Mở rộng thanh điều hướng' : 'Thu gọn thanh điều hướng';
    button.setAttribute('aria-label', label);
    button.title = label;
  }
  button.addEventListener('click', () => {
    collapsed = !collapsed;
    try { localStorage.setItem('ogk.sidebar.collapsed', String(collapsed)); } catch { /* UI vẫn hoạt động. */ }
    apply();
  });
  media.addEventListener('change', apply);
  apply();
}
