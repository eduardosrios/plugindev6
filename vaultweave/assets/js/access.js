(function () {
	'use strict';
	function vwvIntakeDigest(file, current) {
		var chunkSize = 1048576;
		var leaves = new Uint8Array(Math.ceil(file.size / chunkSize) * 32);
		var offset = 0;
		var index = 0;

		function vwvNext() {
			if (!current()) {
				return null;
			}
			if (offset === file.size) {
				return window.crypto.subtle.digest('SHA-256', leaves);
			}
			var end = Math.min(offset + chunkSize, file.size);
			return file.slice(offset, end).arrayBuffer().then(function (bytes) {
				return window.crypto.subtle.digest('SHA-256', bytes);
			}).then(function (leaf) {
				leaves.set(new Uint8Array(leaf), index);
				index += 32;
				offset = end;
				return vwvNext();
			});
		}

		return window.Promise.resolve(vwvNext()).then(function (digest) {
			if (!digest) {
				return '';
			}
			var bytes = new Uint8Array(digest);
			var hex = '';
			var i;
			for (i = 0; i < bytes.length; i += 1) {
				hex += ('0' + bytes[i].toString(16)).slice(-2);
			}
			return hex;
		});
	}

	function vwvIntake(form) {
		var input = form.elements.namedItem('vwv_upload');
		var challenge = form.elements.namedItem('vwv_intake_challenge');
		var response = form.elements.namedItem('vwv_intake_response');
		var start = form.querySelector('[data-vwv-intake-verify]');
		var host = form.querySelector('[data-vwv-intake-frame]');
		var status = form.querySelector('[data-vwv-intake-status]');
		var submit = form.querySelector('button[type="submit"]');
		var idle = status.textContent;
		var selected;
		var frame;
		var widget;
		var attempt = 0;
		var expires = 0;
		var timer = 0;
		var bodyRequest;

		function vwvReset(message) {
			attempt += 1;
			if (bodyRequest) {
				bodyRequest.abort();
				bodyRequest = null;
			}
			if (frame) {
				host.removeChild(frame);
				frame = null;
			}
			window.clearTimeout(timer);
			selected = null;
			widget = null;
			expires = 0;
			challenge.value = '';
			response.value = '';
			submit.disabled = true;
			start.disabled = false;
			status.textContent = message || idle;
		}

		function vwvCurrent(ownAttempt) {
			return ownAttempt === attempt && selected && input.files.length === 1 && input.files[0] === selected;
		}

		function vwvFail() {
			vwvReset(status.getAttribute('data-vwv-intake-error'));
		}

		function vwvWidget(value, provider) {
			if (!value || !value.challenge || !/^[a-f0-9]{64}$/.test(value.challenge) ||
				!Number.isInteger(value.expires) || value.expires * 1000 <= Date.now() ||
				value.expires * 1000 > Date.now() + 300000 || !value.widget || value.widget.provider !== provider) {
				throw new Error('Intake verification unavailable');
			}
			var result = {};
			['provider', 'site_key', 'mode', 'key_type', 'action', 'cdata'].forEach(function (key) {
				if (typeof value.widget[key] !== 'string' || value.widget[key].length > 256) {
					throw new Error('Invalid verification input');
				}
				result[key] = value.widget[key];
			});
			return result;
		}

		input.addEventListener('change', function () {
			vwvReset();
		});
		window.addEventListener('pageshow', function () {
			vwvReset();
		});
		form.addEventListener('submit', function (event) {
			if (!vwvCurrent(attempt) || !response.value || !challenge.value || Date.now() >= expires) {
				event.preventDefault();
				vwvFail();
			}
		});
		window.addEventListener('message', function (event) {
			if (!frame || event.source !== frame.contentWindow || event.origin !== 'null' || !event.data ||
				!vwvCurrent(attempt) || Date.now() >= expires) {
				return;
			}
			if (event.data.type === 'vwv-account-ready') {
				frame.contentWindow.postMessage({type: 'vwv-account-start', widget: widget}, '*');
			} else if (event.data.type === 'vwv-account-response' && typeof event.data.value === 'string' &&
				/^[!-~]{1,16384}$/.test(event.data.value) && (widget.provider !== 'turnstile' || event.data.value.length <= 2048)) {
				response.value = event.data.value;
				submit.disabled = false;
				status.textContent = status.getAttribute('data-vwv-intake-ready');
			} else if (event.data.type === 'vwv-account-error') {
				vwvFail();
			}
		});

		start.addEventListener('click', function () {
			vwvReset();
			if (!window.crypto || !window.crypto.subtle || !window.fetch || !window.URLSearchParams || !window.AbortController ||
				!input.files || input.files.length !== 1 || input.files[0].size < 1 || input.files[0].size > 2147483648 ||
				typeof input.files[0].arrayBuffer !== 'function') {
				vwvFail();
				return;
			}
			// The hidden action input shadows the form's action property.
			var action = form.getAttribute('action');
			var target = new window.URL(action || '', window.location.href);
			var frameUrl = new window.URL(host.getAttribute('data-vwv-intake-frame'), window.location.href);
			var provider = frameUrl.searchParams.get('provider');
			if (!action || target.protocol !== 'https:' || target.origin !== window.location.origin || frameUrl.origin !== target.origin ||
				(provider !== 'turnstile' && provider !== 'recaptcha')) {
				vwvFail();
				return;
			}
			selected = input.files[0];
			var file = selected;
			var ownAttempt = attempt;
			var body = new window.URLSearchParams();
			start.disabled = true;
			['action', 'request', 'token', 'effect', '_wpnonce'].forEach(function (key) {
				body.set(key, form.elements.namedItem(key).value);
			});
			body.set('operation', 'intake_prepare');
			body.set('mode', 'instant');
			body.set('name', file.name);
			body.set('size', String(file.size));
			vwvIntakeDigest(file, function () {
				return vwvCurrent(ownAttempt);
			}).then(function (digest) {
				if (!digest || !vwvCurrent(ownAttempt)) {
					return null;
				}
				body.set('digest', digest);
				bodyRequest = new window.AbortController();
				return window.fetch(target.href, {
					method: 'POST',
					mode: 'cors',
					credentials: 'same-origin',
					redirect: 'error',
					cache: 'no-store',
					referrerPolicy: 'origin',
					signal: bodyRequest.signal,
					body: body
				}).then(function (reply) {
					if (!reply.ok) {
						throw new Error('Intake verification unavailable');
					}
					return reply.json();
				});
			}).then(function (reply) {
				if (!vwvCurrent(ownAttempt)) {
					return;
				}
				bodyRequest = null;
				if (!reply || reply.success !== true) {
					throw new Error('Intake verification unavailable');
				}
				widget = vwvWidget(reply.data, provider);
				challenge.value = reply.data.challenge;
				expires = reply.data.expires * 1000;
				timer = window.setTimeout(vwvFail, expires - Date.now());
				frame = document.createElement('iframe');
				frame.setAttribute('sandbox', 'allow-scripts');
				frame.setAttribute('referrerpolicy', 'no-referrer');
				frame.title = host.getAttribute('data-vwv-intake-title');
				frame.width = '360';
				frame.height = '460';
				frame.src = frameUrl.href;
				host.appendChild(frame);
			}).catch(function () {
				if (vwvCurrent(ownAttempt)) {
					vwvFail();
				}
			});
		});
	}

	function vwvReady() {
		var feedback = document.querySelector('[data-vwv-access-feedback]');
		var forms = document.querySelectorAll('.vwv-access-form');
		var i;
		if (feedback) {
			feedback.focus();
		}
		for (i = 0; i < forms.length; i += 1) {
			if (forms[i].hasAttribute('data-vwv-intake')) {
				vwvIntake(forms[i]);
			}
			forms[i].addEventListener('submit', function (event) {
				var buttons;
				var j;
				if (this.hasAttribute('data-vwv-intake') && event.defaultPrevented) {
					return;
				}
				if (this.getAttribute('data-vwv-submitting') === 'true') {
					event.preventDefault();
					return;
				}
				this.setAttribute('data-vwv-submitting', 'true');
				this.setAttribute('aria-busy', 'true');
				buttons = this.querySelectorAll('button[type="submit"]');
				for (j = 0; j < buttons.length; j += 1) {
					buttons[j].disabled = true;
				}
			});
		}
	}
	window.addEventListener('pageshow', function () {
		var forms = document.querySelectorAll('.vwv-access-form');
		var buttons;
		var i;
		var j;
		for (i = 0; i < forms.length; i += 1) {
			forms[i].removeAttribute('data-vwv-submitting');
			forms[i].removeAttribute('aria-busy');
			if (forms[i].hasAttribute('data-vwv-intake')) {
				continue;
			}
			buttons = forms[i].querySelectorAll('button[type="submit"]');
			for (j = 0; j < buttons.length; j += 1) {
				buttons[j].disabled = false;
			}
		}
	});
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', vwvReady);
	} else {
		vwvReady();
	}
}());
