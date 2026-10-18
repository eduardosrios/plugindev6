/* jshint strict: true, undef: true, unused: true, browser: true */
(function () {
    'use strict';
    var scripts = {};
    function provider(widget, done, failed) {
        var key = widget.provider === 'turnstile' ? 'turnstile' : (widget.mode === 'enterprise' ? 'enterprise' : 'classic');
        var score = key === 'enterprise' && widget.key_type === 'score';
        if (score) { key += ':' + widget.site_key; }
        var url = key === 'turnstile' ? 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit' : ((widget.mode === 'enterprise') ? 'https://www.google.com/recaptcha/enterprise.js?render=' + (score ? encodeURIComponent(widget.site_key) : 'explicit') : 'https://www.google.com/recaptcha/api.js?render=explicit');
        var script, item = scripts[key];
        if (item) {
            if (item.ready) { done(); } else if (item.failed) { failed(); } else { item.wait.push([done, failed]); }
            return;
        }
        item = {ready: false, failed: false, wait: [[done, failed]]};
        scripts[key] = item;
        script = document.createElement('script');
        script.src = url;
        script.async = true;
        script.defer = true;
        script.onload = function () {
            item.ready = true;
            item.wait.forEach(function (callbacks) { callbacks[0](); });
            item.wait = [];
        };
        script.onerror = function () {
            item.failed = true;
            item.wait.forEach(function (callbacks) { callbacks[1](); });
            item.wait = [];
        };
        document.head.appendChild(script);
    }
    function initialize(node) {
        var data, form = node.closest('form'), status = node.querySelector('[data-vwv-gate-status]'), target = node.querySelector('[data-vwv-gate-widget]');
        var challenge = node.querySelector('[name=vwv_gate_challenge]'), token = node.querySelector('[name=vwv_gate_token]');
        var busy = false, verified = false, submitter = null, currentWidget = null, candidate = '', cleanup = null;
        if (node.getAttribute('data-vwv-gate-ready') === '1' || !form) { return; }
        node.setAttribute('data-vwv-gate-ready', '1');
        try { data = JSON.parse(node.getAttribute('data-vwv-gate')); } catch (ignore) { status.textContent = 'Verification is unavailable.'; return; }
        function fields() {
            var login = form.querySelector('[name=log],[name=user_login]'), email = form.querySelector('[name=user_email]');
            var upload = form.querySelector('[data-vwv-upload-gate]'), file = form.querySelector('input[type=file]'), values = {};
            if (upload) {
                ['vwv_id', 'vwv_expected', 'vwv_title', 'vwv_description', 'vwv_notes'].forEach(function (name) {
                    var field = form.querySelector('[name=' + name + ']');
                    values[name] = field ? field.value : '';
                });
                values.file = file && file.files && file.files[0] ? [file.files[0].name, file.files[0].size, file.files[0].lastModified] : [];
                return values;
            }
            return {login: login ? login.value : '', email: email && data.surface === 'registration' ? email.value : ''};
        }
        function fingerprint() { return JSON.stringify(fields()); }
        function fail() {
            busy = false;
            verified = false;
            token.value = '';
            status.textContent = data.failed;
        }
        function success(value) {
            if (typeof value !== 'string' || value.length === 0 || value.length > 16384 || candidate !== fingerprint()) { fail(); return; }
            token.value = value;
            busy = false;
            verified = true;
            status.textContent = '';
            if (submitter && typeof form.requestSubmit === 'function') { form.requestSubmit(submitter); }
        }
        function render(widget) {
            if (cleanup) { cleanup(); cleanup = null; }
            currentWidget = widget;
            if (!widget || (widget.provider !== 'turnstile' && widget.provider !== 'recaptcha') || !/^[a-f0-9]{64}$/.test(widget.challenge) || typeof widget.site_key !== 'string') { fail(); return; }
            challenge.value = widget.challenge;
            target.textContent = '';
            provider(widget, function () {
                var api, options, widgetId;
                if (currentWidget !== widget || candidate !== fingerprint()) { fail(); return; }
                options = {sitekey: widget.site_key, callback: function (value) { if (currentWidget === widget) { success(value); } }, 'expired-callback': function () { if (currentWidget === widget) { fail(); } }, 'error-callback': function () { if (currentWidget === widget) { fail(); } }};
                if (widget.provider === 'turnstile') {
                    if (!window.turnstile || typeof window.turnstile.render !== 'function') { fail(); return; }
                    options.action = widget.action;
                    options.cData = widget.cdata;
                    widgetId = window.turnstile.render(target, options);
                    cleanup = function () { if (typeof window.turnstile.remove === 'function') { window.turnstile.remove(widgetId); } };
                } else {
                    api = widget.mode === 'enterprise' && window.grecaptcha ? window.grecaptcha.enterprise : window.grecaptcha;
                    if (!api) { fail(); return; }
                    if (widget.mode === 'enterprise' && widget.key_type === 'score') {
                        if (typeof api.ready !== 'function' || typeof api.execute !== 'function') { fail(); return; }
                        api.ready(function () { api.execute(widget.site_key, {action: widget.action}).then(function (value) { if (currentWidget === widget) { success(value); } }, fail); });
                    } else if (typeof api.render === 'function') {
                        widgetId = api.render(target, options);
                        cleanup = function () { if (typeof api.reset === 'function') { api.reset(widgetId); } };
                    } else { fail(); }
                }
            }, fail);
        }
        function begin() {
            var request, values = fields(), body;
            busy = true;
            verified = false;
            token.value = '';
            candidate = fingerprint();
            status.textContent = data.checking;
            if (data.widget) { render(data.widget); return; }
            request = new XMLHttpRequest();
            body = 'action=vwv_gate_begin&surface=' + encodeURIComponent(data.surface) + '&nonce=' + encodeURIComponent(data.nonce);
            if (data.surface === 'private_page') { body += '&page=' + encodeURIComponent(data.page); }
            else {
                body += '&login=' + encodeURIComponent(values.login);
                if (data.surface === 'registration') { body += '&email=' + encodeURIComponent(values.email); }
            }
            request.open('POST', data.endpoint, true);
            request.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded; charset=UTF-8');
            request.timeout = 20000;
            request.onerror = fail;
            request.ontimeout = fail;
            request.onload = function () {
                var result;
                if (request.status !== 200 || candidate !== fingerprint()) { fail(); return; }
                try { result = JSON.parse(request.responseText); } catch (ignore) { fail(); return; }
                if (!result || result.success !== true) { fail(); return; }
                render(result.data);
            };
            request.send(body);
        }
        form.addEventListener('submit', function (event) {
            if (!form.contains(node)) { return; }
            if (verified && token.value && candidate === fingerprint()) { verified = false; return; }
            event.preventDefault();
            submitter = event.submitter || form.querySelector('[type=submit]');
            if (!busy) { begin(); }
        });
        form.addEventListener('input', function () {
            if (!form.contains(node)) { return; }
            if (candidate !== fingerprint()) {
                verified = false;
                token.value = '';
                if (form.querySelector('[data-vwv-upload-gate]')) {
                    currentWidget = null;
                    if (cleanup) { cleanup(); cleanup = null; }
                    node.parentNode.removeChild(node);
                }
            }
        });
    }
    function initializeAll() { Array.prototype.forEach.call(document.querySelectorAll('[data-vwv-gate]'), initialize); }
    document.addEventListener('vwv-gate-mount', initializeAll);
    if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', initializeAll); }
    else { initializeAll(); }
}());
