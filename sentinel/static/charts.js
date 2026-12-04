const chartData = document.getElementById('chart-data');
if (chartData && window.Chart) {
  const { activity, outcomes, ips } = JSON.parse(chartData.dataset.charts);
  const cyan = '#45d6eb';
  const orange = '#f6a76c';
  const grid = '#24364d';
  const text = '#afc0d2';
  const font = { family: 'system-ui, sans-serif', size: 12 };
  Chart.defaults.color = text;
  Chart.defaults.font = font;
  const animation = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const axis = { grid: { color: grid }, ticks: { precision: 0 } };
  const base = { responsive: true, maintainAspectRatio: false, animation };

  new Chart(document.getElementById('activity-chart'), {
    type: 'line',
    data: {
      labels: activity.map(bucket => bucket.label),
      datasets: [{ label: 'Login events', data: activity.map(bucket => bucket.total),
        borderColor: cyan, backgroundColor: '#45d6eb33', fill: true, pointRadius: 3 }],
    },
    options: {
      ...base, plugins: { legend: { display: false } },
      scales: { x: { ticks: { maxTicksLimit: 6, maxRotation: 0 }, grid: { display: false } },
        y: { ...axis, beginAtZero: true } },
    },
  });
  new Chart(document.getElementById('outcome-chart'), {
    type: 'doughnut',
    data: { labels: ['Successful', 'Failed'], datasets: [{ data: outcomes, backgroundColor: [cyan, orange], borderWidth: 0 }] },
    options: { ...base, cutout: '72%', plugins: { legend: { display: false } } },
  });
  if (ips.length) {
    new Chart(document.getElementById('ip-chart'), {
      type: 'bar',
      data: { labels: ips.map(ip => ip.ip_address), datasets: [{ label: 'Flagged events', data: ips.map(ip => ip.total), backgroundColor: cyan, borderRadius: 3 }] },
      options: {
        ...base, indexAxis: 'y', plugins: { legend: { display: false } },
        scales: { x: { ...axis, beginAtZero: true }, y: { grid: { display: false } } },
      },
    });
  }
}
