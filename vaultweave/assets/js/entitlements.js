/* global window, document, FormData, DOMParser, vwvEntitlements */
(function () {
	'use strict';
	function initialize(root) {
		if (root.dataset.vwvEntitlementReady === '1') {
			return;
		}
		root.dataset.vwvEntitlementReady = '1';
		root.addEventListener('submit', function (event) {
			var form = event.target, button, feedback, action, data;
			if (!form.matches('form[data-vwv-entitlement-form]') || !window.fetch || !window.FormData) {
				return;
			}
			event.preventDefault();
			if (form.dataset.vwvPending === '1') {
				return;
			}
			action = new window.URL(form.getAttribute('action'), window.location.href);
			feedback = form.querySelector('.vwv-entitlement-feedback');
			if (action.origin !== window.location.origin) {
				feedback.textContent = vwvEntitlements.unavailable;
				return;
			}
			data = new FormData(form);
			data.set('vwv_async', '1');
			data.set('vwv_view', root.getAttribute('data-vwv-entitlement-view'));
			data.set('vwv_render_files', root.getAttribute('data-vwv-entitlement-files'));
			data.set('vwv_render_size', root.getAttribute('data-vwv-entitlement-size'));
			button = form.querySelector('button[type="submit"]');
			button.disabled = true;
			form.dataset.vwvPending = '1';
			feedback.textContent = '';
			feedback.classList.remove('vwv-entitlement-error');
			window.fetch(action.href, { method: 'POST', credentials: 'same-origin', body: data })
				.then(function (response) { return response.json(); })
				.then(function (response) {
					var parsed, replacement, message, list;
					if (!response || !response.success || !response.data || typeof response.data.html !== 'string') {
						throw new Error(response && response.data && response.data.message ? response.data.message : vwvEntitlements.unavailable);
					}
					parsed = new DOMParser().parseFromString(response.data.html, 'text/html');
					replacement = parsed.querySelector('.vwv-entitlement-ui');
					if (!replacement) {
						throw new Error(vwvEntitlements.result);
					}
					message = document.createElement('div');
					message.setAttribute('role', 'status');
					message.textContent = response.data.message;
					replacement.insertBefore(message, replacement.firstChild);
					list = document.createElement('ul');
					(response.data.checks || []).forEach(function (check) {
						var item = document.createElement('li');
						item.textContent = check.label + ': ' + check.message;
						list.appendChild(item);
					});
					message.appendChild(list);
					if (typeof response.data.file_access === 'boolean') {
						list = document.createElement('p');
						list.textContent = response.data.file_access ? vwvEntitlements.permitted : vwvEntitlements.denied;
						message.appendChild(list);
					}
					root.parentNode.replaceChild(replacement, root);
					initialize(replacement);
					message.setAttribute('tabindex', '-1');
					message.focus();
				})
				.catch(function (error) {
					feedback.textContent = error.message;
					feedback.classList.add('vwv-entitlement-error');
				})
				.then(function () {
					form.dataset.vwvPending = '0';
					button.disabled = false;
				});
		});
	}
	function start() {
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-entitlement-ui'), initialize);
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', start);
	} else {
		start();
	}
}());
