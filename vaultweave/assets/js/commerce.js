/* global paypal, vwvCommerce, Promise */
(function () {
    'use strict';
    function vwvStart(root) {
        if (root.getAttribute('data-initialized') === 'true') {
            return;
        }
        root.setAttribute('data-initialized', 'true');
        var status = root.querySelector('[data-status]');
        var output = root.querySelector('form[data-result]');
        var result = output.querySelector('input[data-receipt]');
        var open = output.querySelector('button');
        var receipt = '';
        function vwvMessage(message) {
            status.textContent = message;
        }
        function vwvRequest(operation, input) {
            return fetch(root.getAttribute('data-endpoint') + operation, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {'Content-Type': 'application/json', 'X-WP-Nonce': root.getAttribute('data-nonce')},
                body: JSON.stringify(input)
            }).then(function (response) {
                if (!response.ok) {
                    throw new Error(vwvCommerce.unavailable);
                }
                return response.json();
            });
        }
        function vwvComplete(data) {
            if (!data || typeof data.receipt !== 'string' || !/^[a-f0-9]{64}$/.test(data.receipt)) {
                throw new Error(vwvCommerce.unavailable);
            }
            receipt = data.receipt;
            result.value = receipt;
            open.disabled = data.fulfilled !== true;
            vwvMessage(data.fulfilled === true ? vwvCommerce.paid : vwvCommerce.pending);
        }
        open.disabled = true;
        output.addEventListener('submit', function (event) {
            if (open.disabled || !/^[a-f0-9]{64}$/.test(result.value)) {
                event.preventDefault();
                vwvMessage(vwvCommerce.pending);
            }
        });
        Array.prototype.forEach.call(root.querySelectorAll('button[data-recover]'), function (button) {
            button.addEventListener('click', function () {
                button.disabled = true;
                vwvRequest('reconcile', {receipt: button.getAttribute('data-receipt')}).then(vwvComplete).catch(function () {
                    vwvMessage(vwvCommerce.unavailable);
                }).then(function () {
                    button.disabled = false;
                });
            });
        });
        if (typeof paypal === 'undefined' || typeof paypal.Buttons !== 'function') {
            vwvMessage(vwvCommerce.unavailable);
            return;
        }
        var buttons = paypal.Buttons({
            fundingSource: paypal.FUNDING.PAYPAL,
            createOrder: function () {
                var another = root.querySelector('input[name="another"]');
                return vwvRequest('create', {
                    file: Number(root.getAttribute('data-file')),
                    request_id: root.getAttribute('data-request'),
                    another: another.checked
                }).then(function (data) {
                    if (!data || typeof data.order !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(data.order) || typeof data.receipt !== 'string' || !/^[a-f0-9]{64}$/.test(data.receipt)) {
                        throw new Error(vwvCommerce.unavailable);
                    }
                    receipt = data.receipt;
                    result.value = receipt;
                    return data.order;
                }).catch(function () {
                    vwvMessage(vwvCommerce.unavailable);
                    throw new Error(vwvCommerce.unavailable);
                });
            },
            onApprove: function (data) {
                if (!/^[a-f0-9]{64}$/.test(receipt)) {
                    vwvMessage(vwvCommerce.unavailable);
                    return Promise.reject(new Error(vwvCommerce.unavailable));
                }
                return vwvRequest('capture', {receipt: receipt, order: data.orderID}).then(vwvComplete).catch(function () {
                    vwvMessage(vwvCommerce.unavailable);
                });
            },
            onCancel: function () {
                vwvMessage(vwvCommerce.cancelled);
            },
            onError: function () {
                vwvMessage(vwvCommerce.unavailable);
            }
        });
        if (buttons.isEligible()) {
            buttons.render(root.querySelector('[data-buttons]')).catch(function () {
                vwvMessage(vwvCommerce.unavailable);
            });
        } else {
            vwvMessage(vwvCommerce.unavailable);
        }
    }
    function vwvInit() {
        Array.prototype.forEach.call(document.querySelectorAll('[data-vwv-checkout]'), vwvStart);
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', vwvInit);
    } else {
        vwvInit();
    }
}());
