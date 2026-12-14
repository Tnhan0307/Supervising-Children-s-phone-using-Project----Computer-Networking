/* Canvas chỉ vẽ dữ liệu report. Bảng HTML bên cạnh cung cấp bản đọc bằng screen reader. */
import {
  duration
} from './core.js';

export function drawUsage(canvas, days, mode = 'combined') {
  const context = canvas.getContext('2d');
  const parent = canvas.parentElement;
  let points = [];
  const tooltip = document.createElement('div');
  tooltip.className = 'chart-tooltip';
  tooltip.hidden = true;
  parent.append(tooltip);

  function render() {
    const width = parent.clientWidth;
    const height = parent.clientHeight;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);
    const left = 37,
      bottom = 32,
      top = 12,
      right = 16;
    const chartWidth = width - left - right,
      chartHeight = height - top - bottom;
    const maxMinutes = Math.max(60, Math.ceil(Math.max(0, ...days.map(day => day.active_sec / 60)) / 60) * 60);
    const printMode = window.matchMedia('print').matches;
    context.font = '600 12px Segoe UI, sans-serif';
    context.textAlign = 'right';
    for (let index = 0; index <= 3; index++) {
      const y = top + chartHeight * index / 3;
      context.strokeStyle = printMode ? '#ddd' : '#e0d5ca';
      context.setLineDash([3, 4]);
      context.beginPath();
      context.moveTo(left, y);
      context.lineTo(width - right, y);
      context.stroke();
      context.fillStyle = printMode ? '#555' : '#756c67';
      context.fillText(`${Math.round(maxMinutes * (1 - index / 3))}p`, left - 9, y + 4);
    }
    context.setLineDash([]);
    const step = chartWidth / Math.max(days.length, 1);
    points = days.map((day, index) => {
      const x = left + step * (index + .5);
      const y = top + chartHeight - day.active_sec / 60 / maxMinutes * chartHeight;
      const labelEvery = days.length > 14 ? 5 : 1;
      if (index % labelEvery === 0 || index === days.length - 1) {
        context.fillStyle = printMode ? '#555' : '#756c67';
        context.textAlign = 'center';
        const date = new Date(`${day.day}T12:00:00Z`);
        const label = days.length <= 7 ? ['CN', 'T2', 'T3', 'T4', 'T5', 'T6', 'T7'][date.getUTCDay()] : `${date.getUTCDate()}/${date.getUTCMonth() + 1}`;
        context.fillText(label, x, height - 10);
      }
      return {
        x,
        y,
        day
      };
    });
    if (mode !== 'line') {
      const barWidth = Math.max(2, Math.min(48, step * .64));
      for (const point of points) {
        const baseline = top + chartHeight;
        const shade = context.createLinearGradient(0, point.y, 0, baseline);
        shade.addColorStop(0, mode === 'bars' ? '#800020' : 'rgba(128,0,32,.24)');
        shade.addColorStop(1, mode === 'bars' ? 'rgba(128,0,32,.48)' : 'rgba(128,0,32,.035)');
        context.fillStyle = shade;
        context.beginPath();
        context.roundRect(point.x-barWidth/2, point.y, barWidth, Math.max(0,baseline-point.y), [4,4,0,0]);
        context.fill();
      }
    }
    if(points.length && mode !== 'bars') {
      // Control points giữ nguyên y của hai đầu để đường cong không tạo đỉnh giả.
      const line = new Path2D();
      line.moveTo(points[0].x, points[0].y);
      for(let index=1;index<points.length;index++) {
        const previous=points[index-1], point=points[index];
        const middle=(previous.x+point.x)/2;
        line.bezierCurveTo(middle,previous.y,middle,point.y,point.x,point.y);
      }
      const area=new Path2D(line);
      area.lineTo(points.at(-1).x,top+chartHeight);
      area.lineTo(points[0].x,top+chartHeight);
      area.closePath();
      const shade=context.createLinearGradient(0,top,0,top+chartHeight);
      shade.addColorStop(0,'rgba(128,0,32,.18)');
      shade.addColorStop(1,'rgba(128,0,32,0)');
      context.fillStyle=shade;
      context.fill(area);
      context.strokeStyle='#800020';
      context.lineWidth=2.5;
      context.stroke(line);
      for(const point of points) {
        context.beginPath();context.arc(point.x,point.y,3.5,0,Math.PI*2);
        context.fillStyle=printMode?'white':'#fffaf3';context.fill();
        context.lineWidth=2;context.stroke();
      }
    }
  }
  const observer = new ResizeObserver(render);
  observer.observe(parent);
  render();
  canvas.addEventListener('pointermove', event => {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const bar = points.reduce((nearest,point)=>Math.abs(point.x-x)<Math.abs((nearest?.x ?? Infinity)-x)?point:nearest,null);
    tooltip.hidden = !bar;
    if (bar) {
      tooltip.replaceChildren(document.createTextNode(new Date(`${bar.day.day}T12:00:00Z`).toLocaleDateString('vi-VN')));
      const value = document.createElement('strong');
      value.textContent = duration(bar.day.active_sec);
      tooltip.append(value);
      tooltip.style.left = `${Math.min(parent.clientWidth - 145, Math.max(0, x - 50))}px`;
      tooltip.style.top = `${Math.max(0, bar.y - 58)}px`;
    }
  });
  canvas.addEventListener('pointerleave', () => {
    tooltip.hidden = true;
  });
  window.addEventListener('beforeprint', render);
  window.addEventListener('afterprint', render);
  return () => {
    observer.disconnect();
    window.removeEventListener('beforeprint', render);
    window.removeEventListener('afterprint', render);
    tooltip.remove();
  };
}
