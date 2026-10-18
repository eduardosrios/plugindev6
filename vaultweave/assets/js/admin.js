(function () {
    'use strict';

    var root = document.querySelector('.vwv-admin');
    var settings = window.vwvAdmin || {};
    var pendingForm = null;
    var pendingButton = null;
    var priorFocus = null;
    var priorOverflow = '';
    var closeTimer = null;
    var modal;
    var dialog;
    var modalLabels;

    if (!root || root.getAttribute('data-vwv-ready') === '1') {
        return;
    }
    root.setAttribute('data-vwv-ready', '1');
    modal = root.querySelector('[data-vwv-modal]');
    dialog = modal ? modal.querySelector('[role="dialog"]') : null;
    modalLabels = modal ? {title: modal.querySelector('#vwv-modal-title').textContent, confirm: modal.querySelector('[data-vwv-modal-confirm]').textContent} : null;

    Array.prototype.forEach.call(root.querySelectorAll('.vwv-switch input'), function (input) {
        input.addEventListener('change', function () {
            input.parentNode.querySelector('[data-vwv-switch-state]').textContent = input.checked ? settings.on : settings.off;
        });
    });

    function finishClose() {
        if (!modal || !modal.hasAttribute('data-vwv-closing')) {
            return;
        }
        window.clearTimeout(closeTimer);
        closeTimer = null;
        modal.removeAttribute('data-vwv-closing');
        modal.hidden = true;
        document.body.style.overflow = priorOverflow;
        if (pendingForm) { pendingForm.removeAttribute('data-vwv-confirmed'); }
        pendingForm = null;
        pendingButton = null;
        if (priorFocus && document.contains(priorFocus)) {
            priorFocus.focus();
        }
        priorFocus = null;
    }

    function closeModal() {
        if (!modal || modal.hidden || modal.hasAttribute('data-vwv-closing')) {
            return;
        }
        modal.setAttribute('data-vwv-closing', '1');
        if (!dialog || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) || window.getComputedStyle(dialog).animationName !== 'vwv-modal-exit') {
            finishClose();
            return;
        }
        closeTimer = window.setTimeout(finishClose, 200);
    }

    function openModal(form, button) {
        var action = form.querySelector('[name="action"]');
        var operation = form.querySelector('[name="vwv_operation"]');
        var demoRemove = action && operation && action.value === 'vwv_demos' && operation.value === 'remove';
        if (!modal || !dialog) {
            return false;
        }
        window.clearTimeout(closeTimer);
        closeTimer = null;
        modal.removeAttribute('data-vwv-closing');
        pendingForm = form;
        pendingButton = button;
        if (modal.hidden) {
            priorFocus = document.activeElement;
            priorOverflow = document.body.style.overflow;
        }
        modal.querySelector('#vwv-modal-title').textContent = demoRemove ? button.textContent : modalLabels.title;
        modal.querySelector('[data-vwv-modal-confirm]').textContent = demoRemove ? button.textContent : modalLabels.confirm;
        modal.querySelector('[data-vwv-modal-message]').textContent = button.getAttribute('data-vwv-confirm');
        modal.querySelector('[data-vwv-modal-result]').hidden = true;
        modal.hidden = false;
        document.body.style.overflow = 'hidden';
        modal.querySelector('[data-vwv-close]').focus();
        return true;
    }

    function revokeLink(form, button) {
        var data = new window.FormData(form);
        var result = modal.querySelector('[data-vwv-modal-result]');
        var confirm = modal.querySelector('[data-vwv-modal-confirm]');
        data.set('vwv_response', 'json');
        form.setAttribute('data-vwv-submitting', '1');
        form.setAttribute('aria-busy', 'true');
        confirm.disabled = true;
        result.removeAttribute('data-state');
        result.setAttribute('role', 'status');
        result.textContent = settings.submitting || '';
        result.hidden = false;
        window.fetch(form.getAttribute('action'), {method: 'POST', body: data, credentials: 'same-origin', headers: {Accept: 'application/json'}}).then(function (response) {
            return response.json().then(function (payload) {
                var failure;
                if (!response.ok || !payload || payload.success !== true) {
                    failure = new Error(settings.failed);
                    if (payload && payload.data && typeof payload.data.message === 'string') { failure.vwvMessage = payload.data.message; }
                    throw failure;
                }
                window.location.reload();
            });
        }).catch(function (error) {
            form.removeAttribute('data-vwv-submitting');
            form.setAttribute('aria-busy', 'false');
            confirm.disabled = false;
            if (modal.hidden || modal.hasAttribute('data-vwv-closing') || pendingForm !== form) {
                openModal(form, button);
                priorFocus = button;
            }
            result.textContent = error && typeof error.vwvMessage === 'string' && error.vwvMessage ? error.vwvMessage : settings.failed;
            result.setAttribute('role', 'alert');
            result.setAttribute('data-state', 'error');
            result.hidden = false;
            confirm.focus();
        });
    }

    function saveConnection(form) {
        var input = form.querySelector('[data-vwv-connection]');
        var status = form.querySelector('.vwv-form-status');
        var label = form.querySelector('[data-vwv-connection-state]');
        var data = new window.FormData(form);
        var desired = input.checked;
        data.set('vwv_response', 'json');
        form.setAttribute('data-vwv-submitting', '1');
        form.setAttribute('aria-busy', 'true');
        input.disabled = true;
        Array.prototype.forEach.call(form.querySelectorAll('[type="submit"]'), function (button) { button.disabled = true; });
        status.setAttribute('role', 'status');
        status.textContent = settings.submitting;
        window.fetch(form.getAttribute('action'), {method: 'POST', body: data, credentials: 'same-origin', headers: {Accept: 'application/json'}}).then(function (response) {
            return response.json().then(function (payload) {
                var failure;
                if (!response.ok || !payload || payload.success !== true) {
                    failure = new Error(settings.connectionFailed);
                    if (payload && payload.data && typeof payload.data.message === 'string') { failure.vwvMessage = payload.data.message; }
                    throw failure;
                }
                input.setAttribute('aria-checked', desired ? 'true' : 'false');
                label.textContent = desired ? settings.on : settings.off;
                status.textContent = payload.data.message;
            });
        }).catch(function (error) {
            status.setAttribute('role', 'alert');
            status.textContent = error && error.vwvMessage ? error.vwvMessage : settings.connectionFailed;
        }).then(function () {
            form.removeAttribute('data-vwv-submitting');
            form.setAttribute('aria-busy', 'false');
            input.disabled = false;
            Array.prototype.forEach.call(form.querySelectorAll('[type="submit"]'), function (button) { button.disabled = false; });
        });
    }

    Array.prototype.forEach.call(root.querySelectorAll('[data-vwv-connection]'), function (input) {
        input.addEventListener('change', function () {
            input.setAttribute('aria-checked', input.checked ? 'true' : 'false');
            if (typeof window.fetch === 'function' && typeof input.form.requestSubmit === 'function') {
                input.form.requestSubmit();
            }
        });
    });

    Array.prototype.forEach.call(root.querySelectorAll('[data-vwv-tabs]'), function (group) {
        var list = group.querySelector('.vwv-tab-list');
        var tabs = group.querySelectorAll('[data-vwv-tab]');
        var panels = group.querySelectorAll('[data-vwv-panel]');
        list.setAttribute('role', 'tablist');

        function activate(index, moveFocus) {
            Array.prototype.forEach.call(tabs, function (tab, position) {
                tab.setAttribute('role', 'tab');
                tab.setAttribute('aria-controls', 'vwv-panel-' + tab.getAttribute('data-vwv-tab'));
                tab.setAttribute('aria-selected', position === index ? 'true' : 'false');
                tab.tabIndex = position === index ? 0 : -1;
            });
            Array.prototype.forEach.call(panels, function (panel, position) {
                panel.setAttribute('role', 'tabpanel');
                panel.setAttribute('aria-labelledby', 'vwv-tab-' + panel.getAttribute('data-vwv-panel'));
                panel.hidden = position !== index;
            });
            if (moveFocus) {
                tabs[index].focus();
            }
        }

        Array.prototype.forEach.call(tabs, function (tab, index) {
            tab.addEventListener('click', function () { activate(index, false); });
            tab.addEventListener('keydown', function (event) {
                var next = index;
                if (event.key === 'ArrowRight') { next = (index + 1) % tabs.length; }
                else if (event.key === 'ArrowLeft') { next = (index + tabs.length - 1) % tabs.length; }
                else if (event.key === 'Home') { next = 0; }
                else if (event.key === 'End') { next = tabs.length - 1; }
                else { return; }
                event.preventDefault();
                activate(next, true);
            });
        });
        function reveal(control, focus) {
            var panel = control.closest('[data-vwv-panel]');
            var index = Array.prototype.indexOf.call(panels, panel);
            if (index !== -1) {
                activate(index, false);
                if (focus) { control.focus(); }
            }
        }
        var invalidControl = null;
        group.addEventListener('invalid', function (event) {
            if (!invalidControl) {
                invalidControl = event.target;
                reveal(invalidControl, false);
                window.setTimeout(function () { invalidControl = null; }, 0);
            }
        }, true);
        var category = group.getAttribute('data-vwv-error-category');
        var initial = 0;
        Array.prototype.forEach.call(tabs, function (tab, index) {
            if (tab.getAttribute('data-vwv-tab') === category) { initial = index; }
        });
        activate(initial, false);
        var fieldName = group.getAttribute('data-vwv-error-field');
        if (category && fieldName) {
            Array.prototype.some.call(group.querySelectorAll('[name]'), function (control) {
                if (control.name === fieldName && control.type !== 'hidden') {
                    reveal(control, true);
                    return true;
                }
                return false;
            });
        }
    });

    Array.prototype.forEach.call(root.querySelectorAll('.vwv-form'), function (form) {
        if (!form.querySelector('[name="vwv_operation"]')) {
            return;
        }
        form.addEventListener('submit', function (event) {
            var button = event.submitter || form.querySelector('[type="submit"]');
            var status = form.querySelector('.vwv-form-status');
            var operation = form.querySelector('[name="vwv_operation"]').value;
            var extra;
            if (form.getAttribute('data-vwv-submitting') === '1') {
                event.preventDefault();
                return;
            }
            if (operation === 'enable_entitlement' && typeof window.fetch === 'function') {
                event.preventDefault();
                saveConnection(form);
                return;
            }
            if (button && button.hasAttribute('data-vwv-confirm') && form.getAttribute('data-vwv-confirmed') !== '1') {
                event.preventDefault();
                openModal(form, button);
                return;
            }
            if (operation === 'revoke_link' && modal && typeof window.fetch === 'function') {
                event.preventDefault();
                revokeLink(form, button);
                return;
            }
            if (button && button.name) {
                extra = document.createElement('input');
                extra.type = 'hidden';
                extra.name = button.name;
                extra.value = button.value;
                form.appendChild(extra);
            }
            if (operation === 'export_settings' || operation === 'export_report') {
                if (status) { status.textContent = settings.download || ''; }
                return;
            }
            form.setAttribute('data-vwv-submitting', '1');
            form.setAttribute('aria-busy', 'true');
            Array.prototype.forEach.call(form.querySelectorAll('[type="submit"]'), function (submit) { submit.disabled = true; });
            if (status) { status.textContent = settings.submitting || ''; }
        });
    });

    if (modal) {
        if (dialog) {
            dialog.addEventListener('animationend', function (event) {
                if (event.target === dialog && event.animationName === 'vwv-modal-exit') { finishClose(); }
            });
        }
        Array.prototype.forEach.call(modal.querySelectorAll('[data-vwv-close]'), function (button) { button.addEventListener('click', closeModal); });
        modal.querySelector('[data-vwv-modal-confirm]').addEventListener('click', function () {
            var form = pendingForm;
            var button = pendingButton;
            if (!form || modal.hasAttribute('data-vwv-closing')) { return; }
            form.setAttribute('data-vwv-confirmed', '1');
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(button);
            } else {
                button.click();
            }
        });
        modal.addEventListener('keydown', function (event) {
            var focusable = modal.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), [tabindex="0"]');
            var first = focusable[0];
            var last = focusable[focusable.length - 1];
            if (event.key === 'Escape') { event.preventDefault(); closeModal(); }
            if (event.key === 'Tab' && event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
            else if (event.key === 'Tab' && !event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
        });
    }

    Array.prototype.forEach.call(document.querySelectorAll('#toplevel_page_vwv-files a[href="https://codecanyon.net/user/webdesigntrade"]'), function (link) {
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
    });
}());
