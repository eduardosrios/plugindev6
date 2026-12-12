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

    function attachLinkCopy() {
        var button = root.querySelector('[data-vwv-copy-link]');
        var field = root.querySelector('#vwv-issued-url');
        var status = root.querySelector('[data-vwv-copy-status]');

        if (!button || !field || !status) {
            return;
        }

        function selectLink() {
            field.focus();
            field.select();
            status.textContent = button.getAttribute('data-selected');
        }

        button.addEventListener('click', function () {
            var clipboard = window.navigator.clipboard;
            if (!clipboard || typeof clipboard.writeText !== 'function') {
                selectLink();
                return;
            }
            clipboard.writeText(field.value).then(function () {
                status.textContent = button.getAttribute('data-copied');
            }, selectLink);
        });
    }

    attachLinkCopy();

    function attachPasswordGenerator() {
        var tools = root.querySelector('[data-vwv-password-tools]');
        var crypto = window.crypto;
        var form;
        var field;
        var generate;
        var reveal;
        var status;
        var showLabel;
        var generated = false;

        if (!tools || !crypto || typeof crypto.getRandomValues !== 'function') {
            return;
        }
        form = tools.closest('form');
        if (!form || !form.querySelector('input[name="vwv_operation"][value="save_policy"]')) { return; }
        field = form.querySelector('input[name="vwv_password"]');
        generate = tools.querySelector('[data-vwv-password-generate]');
        reveal = tools.querySelector('[data-vwv-password-reveal]');
        status = tools.querySelector('[data-vwv-password-status]');
        if (!field || field.type !== 'password' || !generate || !reveal || !status ||
            generate.getAttribute('aria-controls') !== field.id || reveal.getAttribute('aria-controls') !== field.id) {
            return;
        }
        showLabel = reveal.textContent;

        function showPassword(show) {
            field.type = show ? 'text' : 'password';
            reveal.textContent = show ? reveal.getAttribute('data-hide-label') : showLabel;
        }

        function updateReveal() {
            reveal.disabled = field.value === '';
            if (reveal.disabled) { showPassword(false); }
        }

        generate.addEventListener('click', function () {
            var bytes;
            var password = '';
            var index;
            if (field.value !== '') {
                status.textContent = status.getAttribute('data-filled');
                return;
            }
            try {
                bytes = crypto.getRandomValues(new Uint8Array(18));
            } catch (error) {
                status.textContent = status.getAttribute('data-failed');
                return;
            }
            for (index = 0; index < bytes.length; index += 1) {
                password += ('0' + bytes[index].toString(16)).slice(-2);
            }
            field.value = password;
            generated = true;
            showPassword(false);
            updateReveal();
            status.textContent = status.getAttribute('data-generated');
        });
        reveal.addEventListener('click', function () {
            if (field.value !== '') { showPassword(field.type === 'password'); }
        });
        field.addEventListener('input', function () {
            updateReveal();
            status.textContent = '';
        });
        window.addEventListener('pagehide', function () {
            if (generated) { field.value = ''; }
            generated = false;
            showPassword(false);
            updateReveal();
            status.textContent = '';
        });
        updateReveal();
        tools.hidden = false;
    }

    attachPasswordGenerator();

    function attachBulkLinks() {
        var add = root.querySelector('[data-vwv-bulk-add]');
        if (!add) {
            return;
        }
        var form = add.closest('form');
        var rows = form.querySelector('[data-vwv-bulk-rows]');
        var template = form.querySelector('[data-vwv-bulk-template]');
        var nextIndex = 1;

        function syncButtons() {
            add.hidden = rows.children.length >= 10;
            Array.prototype.forEach.call(rows.querySelectorAll('[data-vwv-bulk-remove]'), function (button) {
                button.hidden = rows.children.length === 1;
            });
        }

        add.addEventListener('click', function () {
            if (rows.children.length >= 10) {
                return;
            }
            var row = template.content.firstElementChild.cloneNode(true);
            Array.prototype.forEach.call(row.querySelectorAll('[name], [id], [for], [aria-describedby]'), function (element) {
                ['name', 'id', 'for', 'aria-describedby'].forEach(function (attribute) {
                    if (element.hasAttribute(attribute)) {
                        var value = element.getAttribute(attribute);
                        element.setAttribute(attribute, value.replace(/__index__/g, String(nextIndex)));
                    }
                });
            });
            nextIndex += 1;
            rows.appendChild(row);
            syncButtons();
            row.querySelector('select').focus();
        });

        rows.addEventListener('click', function (event) {
            var button = event.target.closest('[data-vwv-bulk-remove]');
            if (button && rows.children.length > 1) {
                button.closest('[data-vwv-bulk-row]').remove();
                syncButtons();
                add.focus();
            }
        });
        syncButtons();
    }

    attachBulkLinks();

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
        var isRevoke = action && operation && action.value === 'vwv_action' && operation.value === 'revoke_link';
        var label = button.textContent.trim();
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
        modal.querySelector('#vwv-modal-title').textContent = isRevoke ? modalLabels.title : label;
        modal.querySelector('[data-vwv-modal-confirm]').textContent = isRevoke ? modalLabels.confirm : label;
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
