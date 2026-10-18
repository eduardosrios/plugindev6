/* global window, document, FormData, DOMParser, vwvSources */
(function () {
	'use strict';
	function initialize(root) {
		if (root.dataset.vwvSourcesReady === '1') {
			return;
		}
		root.dataset.vwvSourcesReady = '1';
		root.addEventListener('submit', function (event) {
			var form = event.target, operation, button, feedback, data, action;
			if (!form.matches('form[data-vwv-source-form]') || !window.fetch || !window.FormData) {
				return;
			}
			operation = form.querySelector('[name="vwv_operation"]').value;
			if (operation === 'sample' || operation === 'export') {
				return;
			}
			event.preventDefault();
			if (form.dataset.vwvPending === '1') {
				return;
			}
			action = new window.URL(form.getAttribute('action'), window.location.href);
			feedback = form.querySelector('.vwv-source-feedback');
			if (action.origin !== window.location.origin) {
				feedback.textContent = vwvSources.unavailable;
				return;
			}
			data = new FormData(form);
			data.set('vwv_async', '1');
			data.set('vwv_view', root.getAttribute('data-vwv-source-view'));
			button = form.querySelector('button[type="submit"]');
			form.dataset.vwvPending = '1';
			button.disabled = true;
			feedback.classList.remove('vwv-source-error');
			feedback.textContent = '';
			window.fetch(action.href, { method: 'POST', credentials: 'same-origin', body: data })
				.then(function (response) { return response.json(); })
				.then(function (response) {
					var parsed, replacement, message;
					if (!response || !response.success || !response.data || typeof response.data.html !== 'string') {
						throw new Error(response && response.data && response.data.message ? response.data.message : vwvSources.unavailable);
					}
					parsed = new DOMParser().parseFromString(response.data.html, 'text/html');
					replacement = parsed.querySelector('.vwv-sources');
					if (!replacement) {
						throw new Error(vwvSources.progress);
					}
					message = document.createElement('p');
					message.setAttribute('role', 'status');
					message.textContent = response.data.message;
					replacement.insertBefore(message, replacement.firstChild);
					root.parentNode.replaceChild(replacement, root);
					initialize(replacement);
					message.setAttribute('tabindex', '-1');
					message.focus();
				})
				.catch(function (error) {
					feedback.textContent = error.message;
					feedback.classList.add('vwv-source-error');
				})
				.then(function () {
					form.dataset.vwvPending = '0';
					button.disabled = false;
				});
		});
	}
	function start() {
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-sources'), initialize);
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', start);
	} else {
		start();
	}
}());
