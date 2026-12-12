/* global document, window */
(function () {
    'use strict';

    var shell = document.querySelector('[data-vwv-account-widget]');
    var frameBody = document.querySelector('[data-vwv-account-frame]');

    function proof(value) {
        return typeof value === 'string' && value.length > 0 && value.length <= 16384;
    }

    function connectShell(form) {
        var frame = form.querySelector('iframe');
        var button = form.querySelector('button');
        var response = form.elements.vwv_provider_response;
        var feedback = form.querySelector('[data-vwv-account-status]');
        var failure = form.querySelector('[data-vwv-account-error]');
        var publicWidget = JSON.parse(form.getAttribute('data-vwv-account-widget'));

        function initialize() {
            button.disabled = true;
            response.value = '';
            frame.contentWindow.postMessage({type: 'vwv-account-start', widget: publicWidget}, '*');
        }

        window.addEventListener('message', function (event) {
            if (event.source !== frame.contentWindow || event.origin !== 'null' || !event.data) {
                return;
            }
            if (event.data.type === 'vwv-account-ready') {
                initialize();
            } else if (event.data.type === 'vwv-account-response' && proof(event.data.value)) {
                response.value = event.data.value;
                button.disabled = false;
                feedback.hidden = true;
                failure.hidden = true;
            } else if (event.data.type === 'vwv-account-error') {
                response.value = '';
                button.disabled = true;
                feedback.hidden = true;
                failure.hidden = false;
            }
        });
        form.addEventListener('submit', function (event) {
            if (!proof(response.value)) {
                event.preventDefault();
            }
        });
        frame.addEventListener('load', initialize);
        initialize();
    }

    function connectFrame(container) {
        var parent = window.parent;
        var expectedOrigin = container.getAttribute('data-vwv-account-origin');
        var expectedProvider = container.getAttribute('data-vwv-account-frame');
        var started = false;

        function send(type, value) {
            parent.postMessage({type: type, value: value}, expectedOrigin);
        }

        function failed() {
            send('vwv-account-error', '');
        }

        function response(value) {
            if (proof(value)) {
                send('vwv-account-response', value);
            } else {
                failed();
            }
        }

        function load(widget) {
            var turnstile = widget.provider === 'turnstile';
            var enterprise = widget.mode === 'enterprise';
            var score = enterprise && widget.key_type === 'score';
            var script = document.createElement('script');
            if (turnstile) {
                script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
            } else if (enterprise) {
                script.src = 'https://www.google.com/recaptcha/enterprise.js?render=' + (score ? encodeURIComponent(widget.site_key) : 'explicit');
            } else {
                script.src = 'https://www.google.com/recaptcha/api.js?render=explicit';
            }
            script.onerror = failed;
            script.onload = function () {
                var api = turnstile ? window.turnstile : (enterprise && window.grecaptcha ? window.grecaptcha.enterprise : window.grecaptcha);
                var options = {sitekey: widget.site_key, callback: response, 'expired-callback': failed, 'error-callback': failed};
                if (!api) {
                    failed();
                    return;
                }
                if (turnstile) {
                    options.action = widget.action;
                    options.cData = widget.cdata;
                }
                try {
                    if (score) {
                        api.ready(function () {
                            api.execute(widget.site_key, {action: widget.action}).then(response, failed);
                        });
                    } else {
                        api.render(container, options);
                    }
                } catch (error) {
                    failed();
                }
            };
            document.head.appendChild(script);
        }

        window.addEventListener('message', function (event) {
            if (started || event.source !== parent || event.origin !== expectedOrigin || !event.data || event.data.type !== 'vwv-account-start') {
                return;
            }
            var widget = event.data.widget;
            if (!widget || widget.provider !== expectedProvider || typeof widget.site_key !== 'string') {
                return;
            }
            started = true;
            load(widget);
        });
        send('vwv-account-ready', '');
    }

    if (shell) {
        connectShell(shell);
    } else if (frameBody) {
        connectFrame(frameBody);
    }
}());
