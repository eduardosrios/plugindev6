(function () {
	'use strict';
	if (document.documentElement.getAttribute('data-vwv-reader-ready')) {
		return;
	}
	document.documentElement.setAttribute('data-vwv-reader-ready', '1');
	document.addEventListener('submit', function (event) {
		var form = event.target;
		var root;
		var output;
		var buttons;
		var data;
		var pending;
		if (!form.matches || !form.matches('form[data-vwv-reader]') ||
			!window.fetch || !window.FormData || !window.DOMParser || !window.Promise) {
			return;
		}
		root = form.closest('.vwv-reader');
		if (!root) {
			return;
		}
		event.preventDefault();
		if (root.getAttribute('data-vwv-reader-busy') === '1') {
			return;
		}
		root.setAttribute('data-vwv-reader-busy', '1');
		output = root.querySelector('output');
		buttons = Array.prototype.slice.call(root.querySelectorAll('button'));
		pending = buttons.map(function (button) { return button.disabled; });
		buttons.forEach(function (button) { button.disabled = true; });
		output.textContent = root.getAttribute('data-vwv-reader-pending');
		data = new FormData(form);
		data.append('vwv_async', '1');
		data.append('vwv_view', root.getAttribute('data-vwv-reader-view'));
		data.append('vwv_view_id', root.getAttribute('data-vwv-reader-id'));
		data.append('vwv_view_size', root.getAttribute('data-vwv-reader-size'));
		window.fetch(form.getAttribute('action'), {
			method: 'POST',
			body: data,
			credentials: 'same-origin',
			headers: { 'Accept': 'application/json' }
		}).then(function (response) {
			return response.json().then(function (result) {
				var parsed;
				var replacement;
				var nodes;
				var unsafe;
				if (!response.ok || !result || result.success !== true ||
					!result.data || typeof result.data.message !== 'string') {
					throw new Error(result && result.data && typeof result.data.message === 'string' ?
						result.data.message : root.getAttribute('data-vwv-reader-error'));
				}
				if (typeof result.data.html !== 'string' || result.data.html.length > 1048576) {
					throw new Error(root.getAttribute('data-vwv-reader-error'));
				}
				parsed = new DOMParser().parseFromString(result.data.html, 'text/html');
				replacement = parsed.querySelector('.vwv-reader');
				unsafe = parsed.querySelector('script,style,iframe,object,embed');
				nodes = parsed.querySelectorAll('*');
				Array.prototype.forEach.call(nodes, function (node) {
					Array.prototype.forEach.call(node.attributes, function (attribute) {
						if (/^on/i.test(attribute.name)) {
							unsafe = true;
						}
					});
				});
				if (!replacement || unsafe) {
					throw new Error(root.getAttribute('data-vwv-reader-error'));
				}
				output = replacement.querySelector('output');
				if (output) {
					output.textContent = result.data.message;
				}
				root.parentNode.replaceChild(replacement, root);
				if (output) {
					output.focus();
				}
			});
		}).catch(function (error) {
			output = root.querySelector('output');
			if (output) {
				output.textContent = error && error.message ?
					error.message : root.getAttribute('data-vwv-reader-error');
			}
			root.removeAttribute('data-vwv-reader-busy');
			buttons.forEach(function (button, index) { button.disabled = pending[index]; });
		});
	});
	window.addEventListener('pageshow', function () {
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-reader[data-vwv-reader-busy]'),
			function (root) {
				root.removeAttribute('data-vwv-reader-busy');
				Array.prototype.forEach.call(root.querySelectorAll('button'), function (button) {
					button.disabled = false;
				});
			});
	});
}());
