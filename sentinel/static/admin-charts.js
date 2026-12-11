const adminCharts = document.getElementById('admin-charts');
if (adminCharts && window.Chart) {
  const { activity, breakdown } = JSON.parse(adminCharts.dataset.charts);
  const theme = getComputedStyle(adminCharts);
  const color = name => theme.getPropertyValue(name).trim();
  Chart.defaults.color = color('--muted');

  function draw(id, labels, label, values, fills) {
    const canvas = document.getElementById(id);
    if (!canvas) return;
    canvas.parentElement.hidden = false;
    new Chart(canvas, {
      type: 'bar',
      data: { labels, datasets: [{ label, data: values, backgroundColor: fills, borderRadius: 4 }] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { maxRotation: 0, maxTicksLimit: 6 } },
          y: { beginAtZero: true, grid: { color: color('--line') }, ticks: { precision: 0 } },
        },
      },
    });
  }

  draw('admin-activity', activity.map(point => point.day), 'Accepted uploads',
    activity.map(point => point.total), color('--chart-success'));
  draw('admin-detections', ['Rules only', 'ML only', 'Rules + ML'], 'Flagged events',
    [breakdown.rule_only, breakdown.ml_only, breakdown.combined],
    ['--chart-failure', '--chart-line', '--chart-flagged'].map(color));
}
