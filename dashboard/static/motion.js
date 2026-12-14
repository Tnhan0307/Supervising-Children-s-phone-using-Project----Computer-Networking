// Hiện khi cuộn bằng IntersectionObserver; không can thiệp bánh xe hoặc vị trí cuộn.
let observer;
const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');

export function revealSections(root) {
  observer?.disconnect();
  root.querySelectorAll('.reveal-wait').forEach(node => node.classList.remove('reveal-wait'));
  if (reduced.matches || !('IntersectionObserver' in window)) return;
  observer = new IntersectionObserver(entries => {
    entries.forEach(entry => {
      if (!entry.isIntersecting) return;
      entry.target.classList.remove('reveal-wait');
      observer.unobserve(entry.target);
    });
  }, { threshold: 0.06, rootMargin: '0px 0px 24px 0px' });
  root.querySelectorAll('.panel, .metric, .request-card, .child-hero').forEach(node => {
    // Nội dung ở màn hình đầu hiển thị ngay, chỉ reveal các khối phía dưới.
    if (node.getBoundingClientRect().top < window.innerHeight - 24) return;
    node.classList.add('reveal-wait');
    observer.observe(node);
  });
}

reduced.addEventListener('change', () => {
  if (reduced.matches) {
    observer?.disconnect();
    document.querySelectorAll('.reveal-wait').forEach(node => node.classList.remove('reveal-wait'));
  }
});
