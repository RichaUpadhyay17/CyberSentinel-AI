const chartData = document.getElementById('chart-data');
if (chartData && window.Chart) {
  const { activity, outcomes, ips } = JSON.parse(chartData.dataset.charts);
  const theme = getComputedStyle(chartData);
  const color = name => theme.getPropertyValue(name).trim();
  const grid = color('--line');
  Chart.defaults.color = color('--muted');
  Chart.defaults.font = { family: 'system-ui, sans-serif', size: 12 };
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: color('--ink'),
    titleColor: color('--panel'),
    bodyColor: color('--panel'),
    padding: 10,
  });
  const base = {
    responsive: true,
    maintainAspectRatio: false,
    animation: false,
    layout: { padding: 4 },
    plugins: { legend: { display: false } },
  };
  const countAxis = title => ({
    beginAtZero: true, grid: { color: grid }, ticks: { precision: 0, maxTicksLimit: 5 },
    title: { display: true, text: title },
  });
  const count = new Intl.NumberFormat();
  const createChart = (id, config) => {
    const canvas = document.getElementById(id);
    canvas.parentElement.hidden = false;
    new Chart(canvas, config);
  };

  if (activity.length) {
    const multipleDates = activity[0].label.slice(0, 10) !== activity.at(-1).label.slice(0, 10);
    createChart('activity-chart', {
      type: 'line',
      data: {
        labels: activity.map(bucket => bucket.label),
        datasets: [{ label: 'Login attempts', data: activity.map(bucket => bucket.total),
          borderColor: color('--chart-line'), backgroundColor: color('--chart-fill'), fill: true,
          pointRadius: activity.length > 18 ? 0 : 3, pointHoverRadius: 5 }],
      },
      options: {
        ...base,
        interaction: { intersect: false, mode: 'index' },
        plugins: {
          ...base.plugins,
          tooltip: {
            callbacks: {
              title: items => `Interval start: ${items[0].label} UTC`,
              label: item => `${count.format(item.parsed.y)} ${item.parsed.y === 1 ? 'login attempt' : 'login attempts'}`,
            },
          },
        },
        scales: {
          x: {
            title: { display: true, text: 'UTC' },
            grid: { display: false },
            ticks: {
              maxTicksLimit: 5, maxRotation: 0, autoSkipPadding: 14,
              callback(value) {
                const [date, time] = this.getLabelForValue(value).split(' ');
                return multipleDates ? [date, time] : time;
              },
            },
          },
          y: countAxis('Login attempts'),
        },
      },
    });
  }
  if (outcomes.some(Boolean)) {
    createChart('outcome-chart', {
      type: 'doughnut',
      data: {
        labels: ['Successful', 'Failed'],
        datasets: [{ data: outcomes, backgroundColor: [color('--chart-success'), color('--chart-failure')],
          borderColor: color('--panel'), borderWidth: 2 }],
      },
      options: {
        ...base, cutout: '68%',
        plugins: { ...base.plugins, tooltip: { callbacks: {
          label: item => `${item.label}: ${count.format(item.parsed)} ${item.parsed === 1 ? 'login' : 'logins'}`,
        } } },
      },
    });
  }
  if (ips.length) {
    createChart('ip-chart', {
      type: 'bar',
      data: {
        labels: ips.map(ip => ip.ip_address),
        datasets: [{ label: 'Flagged events', data: ips.map(ip => ip.total),
          backgroundColor: color('--chart-flagged'), borderRadius: 4 }],
      },
      options: {
        ...base, indexAxis: 'y',
        plugins: { ...base.plugins, tooltip: { callbacks: {
          label: item => `${count.format(item.parsed.x)} flagged events`,
        } } },
        scales: {
          x: countAxis('Flagged events'),
          y: {
            title: { display: true, text: 'IP address' },
            grid: { display: false },
            ticks: { callback(value) {
              const ip = this.getLabelForValue(value);
              return ip.length > 18 ? `${ip.slice(0, 15)}…` : ip;
            } },
          },
        },
      },
    });
  }
}
