(function () {
	'use strict';
	var settings = window.vwvAIUI || {}, sequence = 0;
	function text(node, value) {
		node.textContent = value;
	}
	function field(form, name, fallback) {
		var control = form.querySelector('[name="' + name + '"]');
		return control ? control.value : fallback;
	}
	function flag(form, name, fallback) {
		var control = form.querySelector('[name="' + name + '"]');
		return control ? control.checked : fallback;
	}
	function payload(form, operation) {
		var value = {}, scope;
		if (operation === 'save') {
			return {provider: Number(form.getAttribute('data-vwv-ai-provider')), revision: Number(form.getAttribute('data-vwv-ai-revision')), configuration: {drafts: flag(form, 'drafts', false), embeddings: flag(form, 'embeddings', false), answers: flag(form, 'answers', false), model: field(form, 'model', ''), embedding_model: field(form, 'embedding_model', ''), dimension: Number(field(form, 'dimension', '0')), mask: flag(form, 'mask', true), confidential: flag(form, 'confidential', false), workspace: field(form, 'workspace', ''), max_tokens: Number(field(form, 'max_tokens', '2048'))}};
		}
		if (operation === 'prune') { return {revision: Number(form.getAttribute('data-vwv-ai-revision'))}; }
		if (operation === 'draft') {
			return {provider: Number(field(form, 'provider', '0')), operation: field(form, 'operation', ''), file: Number(field(form, 'file', form.getAttribute('data-vwv-ai-file'))), template: Number(field(form, 'template', '0')), instruction: field(form, 'instruction', '')};
		}
		if (operation === 'status' || operation === 'rebuild') {
			return {file: Number(form.getAttribute('data-vwv-ai-file'))};
		}
		if (operation === 'collections') {
			return value;
		}
		scope = Array.prototype.filter.call(form.querySelector('[name="ids"]').options, function (option) { return option.selected; }).map(function (option) { return Number(option.value); });
		return {ids: scope, question: field(form, 'question', ''), provider: Number(field(form, 'provider', '51')), key: '', name: field(form, 'name', ''), threshold: Number(field(form, 'threshold', '0'))};
	}
	function request(operation, value) {
		var body = new window.FormData();
		body.set('action', 'vwv_ai_ui');
		body.set('vwv_nonce', settings.nonce);
		body.set('vwv_operation', operation);
		body.set('vwv_payload', JSON.stringify(value));
		return window.fetch(settings.url, {method: 'POST', credentials: 'same-origin', body: body}).then(function (response) {
			return response.json();
		}).then(function (response) {
			if (!response.success) {
				throw new Error(response.data && response.data.message ? response.data.message : settings.failed);
			}
			return response.data;
		});
	}
	function busy(form, active) {
		form.setAttribute('aria-busy', active ? 'true' : 'false');
		Array.prototype.forEach.call(form.querySelectorAll('button'), function (button) { button.disabled = active; });
		if (active) {
			form.setAttribute('data-vwv-ai-pending', '1');
		} else {
			form.removeAttribute('data-vwv-ai-pending');
		}
	}
	function feedback(form, message, failed) {
		var output = form.querySelector('.vwv-ai-feedback');
		if (output) {
			text(output, message);
			output.setAttribute('data-vwv-error', failed ? 'true' : 'false');
		}
	}
	function node(tag, value) {
		var item = document.createElement(tag);
		if (value !== undefined) {
			text(item, value);
		}
		return item;
	}
	function result(form, data) {
		var container = form.querySelector('.vwv-ai-results'), rows;
		if (!container) { return; }
		text(container, '');
		if (data && Object.prototype.hasOwnProperty.call(data, 'answer')) {
			container.appendChild(node('p', data.insufficient ? settings.empty : data.answer));
			rows = data.citations || [];
		} else {
			rows = Array.isArray(data) ? data : [];
		}
		if (!rows.length && !data.answer) {
			container.appendChild(node('p', settings.empty));
		}
		rows.forEach(function (hit) {
			var card = node('div'), link;
			card.className = 'vwv-ai-result';
			card.appendChild(node('strong', hit.title || ''));
			card.appendChild(node('p', hit.snippet || hit.text || ''));
			if (hit.url) {
				link = node('a', settings.source);
				link.href = hit.url;
				card.appendChild(link);
			}
			container.appendChild(card);
		});
	}
	function collections(form, data) {
		var container = form.querySelector('.vwv-ai-results');
		if (!container) { return; }
		text(container, '');
		Object.keys(data).forEach(function (key) {
			var row = node('div'), run = node('button', settings.run), remove = node('button', settings['delete']);
			row.className = 'vwv-ai-result';
			row.appendChild(node('strong', data[key].name));
			row.appendChild(node('p', data[key].question));
			[run, remove].forEach(function (button) { button.type = 'button'; button.className = 'button'; row.appendChild(button); });
			run.addEventListener('click', function () { send(form, 'collection_run', {key: key}); });
			remove.addEventListener('click', function () {
				if (!remove.hasAttribute('data-vwv-reviewed')) {
					remove.setAttribute('data-vwv-reviewed', '1');
					text(remove, settings['delete'] + ': ' + data[key].name + '?');
					return;
				}
				send(form, 'collection_delete', {key: key});
			});
			container.appendChild(row);
		});
		if (!Object.keys(data).length) { container.appendChild(node('p', settings.empty)); }
	}
	function review(form, data) {
		var area = form.querySelector('.vwv-ai-review'), label, preview, check, apply;
		if (!area) { return; }
		text(area, '');
		label = node('label', settings.review);
		preview = node('textarea');
		preview.className = 'vwv-ai-preview';
		preview.readOnly = true;
		preview.value = typeof data.value === 'string' ? data.value : (Array.isArray(data.value) ? data.value.join('\n') : data.value.content);
		label.appendChild(preview);
		area.appendChild(label);
		label = node('label');
		label.className = 'vwv-ai-switch';
		check = node('input');
		check.type = 'checkbox';
		check.id = 'vwv-ai-review-' + (++sequence);
		label.appendChild(check);
		label.appendChild(node('span', settings.confirm));
		area.appendChild(label);
		apply = node('button', settings.apply);
		apply.type = 'button';
		apply.className = 'button vwv-ai-apply';
		area.appendChild(apply);
		apply.addEventListener('click', function () {
			if (!check.checked) { check.focus(); return; }
			send(form, 'apply', {envelope: data.envelope, signature: data.signature, reviewed: true});
		});
		preview.focus();
	}
	function send(form, operation, value) {
		if (form.hasAttribute('data-vwv-ai-pending')) { return; }
		busy(form, true);
		feedback(form, settings.working, false);
		request(operation, value).then(function (data) {
			var message = settings.complete;
			if (operation === 'save' || operation === 'prune') {
				message = operation === 'prune' ? settings.pruned : settings.saved;
				if (form.querySelector('.vwv-ai-setup-state')) { text(form.querySelector('.vwv-ai-setup-state'), data.status); }
				Array.prototype.forEach.call(document.querySelectorAll('.vwv-ai-form[data-vwv-ai-revision]'), function (item) { item.setAttribute('data-vwv-ai-revision', data.revision); });
			} else if (operation === 'draft') {
				message = settings.review;
				review(form, data);
			} else if (operation === 'apply') {
				message = settings.applied;
				text(form.querySelector('.vwv-ai-review'), '');
			} else if (operation === 'status' || operation === 'rebuild') {
				message = data.state + (data.total ? ' (' + data.completed + '/' + data.total + ')' : '');
			} else if (operation === 'collections') {
				collections(form, data);
			} else if (operation === 'query' || operation === 'answer' || operation === 'collection_run') {
				result(form, data);
			} else if (operation === 'collection_delete') {
				text(form.querySelector('.vwv-ai-results'), '');
			}
			feedback(form, message, false);
			busy(form, false);
		}).catch(function (error) {
			feedback(form, error.message || settings.failed, true);
			busy(form, false);
		});
	}
	function initialize() {
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-ai-form'), function (form) {
			if (form.hasAttribute('data-vwv-ai-ready')) { return; }
			form.setAttribute('data-vwv-ai-ready', '1');
			form.addEventListener('submit', function (event) {
				var operation = event.submitter && event.submitter.value ? event.submitter.value : form.getAttribute('data-vwv-ai-action');
				event.preventDefault();
				send(form, operation, payload(form, operation));
			});
		});
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', initialize);
	} else { initialize(); }
}());
