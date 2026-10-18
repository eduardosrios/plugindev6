(function () {
    'use strict';
    function vwvReset() {
        document.querySelectorAll('.vwv-operator-form').forEach(function (form) {
            form.removeAttribute('aria-busy');
            form.querySelectorAll('button[type="submit"]').forEach(function (button) {
                button.disabled = false;
            });
        });
    }
    function vwvStart() {
        var feedback = document.querySelector('.vwv-operator-feedback');
        if (feedback) {
            feedback.focus();
        }
        document.querySelectorAll('.vwv-operator-form').forEach(function (form) {
            if (form.getAttribute('data-vwv-bound') === '1') {
                return;
            }
            form.setAttribute('data-vwv-bound', '1');
            form.addEventListener('submit', function (event) {
                if (form.getAttribute('aria-busy') === 'true') {
                    event.preventDefault();
                    return;
                }
                form.setAttribute('aria-busy', 'true');
                form.querySelectorAll('button[type="submit"]').forEach(function (button) {
                    button.disabled = true;
                });
            });
        });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', vwvStart);
    } else {
        vwvStart();
    }
    window.addEventListener('pageshow', vwvReset);
}());
