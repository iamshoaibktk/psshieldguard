(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    var selectAll = document.getElementById('pssg-select-all');
    if (selectAll) {
      selectAll.addEventListener('change', function () {
        var checkboxes = document.querySelectorAll('input[name="selected_ips[]"]');
        checkboxes.forEach(function (checkbox) {
          checkbox.checked = !!selectAll.checked;
        });
      });
    }

    var chartCanvas = document.getElementById('pssgTrafficChart');
    if (!chartCanvas || typeof window.pssgChartData === 'undefined') {
      return;
    }

    if (typeof window.Chart === 'undefined') {
      return;
    }

    var data = window.pssgChartData;

    var majorVersion = 2;
    if (typeof window.Chart.version === 'string') {
      majorVersion = parseInt(window.Chart.version.split('.')[0], 10) || 2;
    }

    var chartConfig = {
      type: 'line',
      data: {
        labels: data.labels || [],
        datasets: [
          {
            label: 'Requests',
            data: data.requests || [],
            borderColor: '#2980b9',
            backgroundColor: 'rgba(41, 128, 185, 0.1)',
            fill: true,
            tension: 0.2,
            pointRadius: 0,
            borderWidth: 2
          },
          {
            label: 'Blocked',
            data: data.blocked || [],
            borderColor: '#c0392b',
            backgroundColor: 'rgba(192, 57, 43, 0.05)',
            fill: false,
            tension: 0.2,
            pointRadius: 0,
            borderWidth: 2
          },
          {
            label: 'Bots',
            data: data.bots || [],
            borderColor: '#f39c12',
            backgroundColor: 'rgba(243, 156, 18, 0.05)',
            fill: false,
            tension: 0.2,
            pointRadius: 0,
            borderWidth: 2
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false
      }
    };

    if (majorVersion >= 3) {
      chartConfig.options.plugins = {
        legend: {
          display: true,
          position: 'bottom'
        }
      };
      chartConfig.options.scales = {
        x: {
          ticks: { maxTicksLimit: 8 }
        },
        y: {
          beginAtZero: true
        }
      };
    } else {
      chartConfig.options.legend = {
        display: true,
        position: 'bottom'
      };
      chartConfig.options.scales = {
        xAxes: [{
          ticks: { maxTicksLimit: 8 }
        }],
        yAxes: [{
          ticks: { beginAtZero: true }
        }]
      };
    }

    new window.Chart(chartCanvas.getContext('2d'), chartConfig);
  });
})();
