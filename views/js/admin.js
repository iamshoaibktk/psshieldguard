/**
 * PS Shield Guard admin JavaScript.
 *
 * @author    Prestashopai
 * @copyright 2026 Prestashopai
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
 */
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
    if (!chartCanvas) {
      return;
    }

    if (typeof window.Chart === 'undefined') {
      return;
    }

    var parseDataset = function (value) {
      if (!value) {
        return [];
      }

      try {
        var decoded = JSON.parse(value);
        return Array.isArray(decoded) ? decoded : [];
      } catch (e) {
        return [];
      }
    };

    var data = {
      labels: parseDataset(chartCanvas.getAttribute('data-chart-labels')),
      requests: parseDataset(chartCanvas.getAttribute('data-chart-requests')),
      blocked: parseDataset(chartCanvas.getAttribute('data-chart-blocked')),
      bots: parseDataset(chartCanvas.getAttribute('data-chart-bots'))
    };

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
