// Site-wide JavaScript utilities

(function() {
  'use strict';

  // Bootstrap alert auto-dismiss
  document.addEventListener('DOMContentLoaded', function() {
    const alerts = document.querySelectorAll('.alert');
    alerts.forEach(alert => {
      setTimeout(() => {
        if (alert.classList.contains('show')) {
          alert.classList.remove('show');
        }
      }, 5000);
    });
  });

  // Simple helper for JSON fetch with error handling
  window.apiFetch = async function(url, options = {}) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const message = data && data.error ? data.error : `HTTP ${res.status}`;
      throw new Error(message);
    }
    return data;
  };
})();

