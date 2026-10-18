(function () {
	'use strict';
	var settings = window.vwvFileServices || {};
	function control(form, name) { return form.querySelector('[name="' + name + '"]'); }
	function payload(form, operation) {
		var file = Number(form.getAttribute('data-vwv-fs-file')), revision = Number(form.getAttribute('data-vwv-fs-revision'));
		if (operation === 'save_global') { return {revision: revision, encryption: control(form, 'encryption').checked, auto_encrypt: control(form, 'auto_encrypt').checked}; }
		if (operation === 'save_file') { return {file: file, configuration: {revision: revision, view_only: control(form, 'view_only').checked, preview_seconds: Number(control(form, 'preview_seconds').value), stamp: control(form, 'stamp').checked, image: Number(control(form, 'image').value), watermark: control(form, 'watermark').value}}; }
		return {file: file, version: form.getAttribute('data-vwv-fs-version'), member: form.getAttribute('data-vwv-fs-member')};
	}
	function feedback(form, value, error) {
		var output = form.querySelector('output');
		output.textContent = value;
		output.setAttribute('data-vwv-error', error ? 'true' : 'false');
	}
	function send(form, operation) {
		var body;
		if (form.getAttribute('aria-busy') === 'true') { return; }
		form.setAttribute('aria-busy', 'true');
		Array.prototype.forEach.call(form.querySelectorAll('button'), function (button) { button.disabled = true; });
		feedback(form, settings.working, false);
		body = new window.FormData();
		body.set('action', 'vwv_file_services');
		body.set('vwv_nonce', settings.nonce);
		body.set('vwv_operation', operation);
		body.set('vwv_payload', JSON.stringify(payload(form, operation)));
		window.fetch(settings.url, {method: 'POST', credentials: 'same-origin', body: body}).then(function (response) { return response.json(); }).then(function (response) {
			if (!response.success) { throw new Error(response.data && response.data.message ? response.data.message : settings.failed); }
			if (response.data.revision) { form.setAttribute('data-vwv-fs-revision', response.data.revision); }
			feedback(form, settings.complete, false);
			form.setAttribute('aria-busy', 'false');
			if (operation === 'save_global' || operation === 'save_file') { Array.prototype.forEach.call(form.querySelectorAll('button'), function (button) { button.disabled = false; }); }
		}).catch(function (error) {
			feedback(form, error.message || settings.failed, true);
			form.setAttribute('aria-busy', 'false');
			Array.prototype.forEach.call(form.querySelectorAll('button'), function (button) { button.disabled = false; });
		});
	}
	function media(form) {
		var choose = form.querySelector('.vwv-fs-image'), clear = form.querySelector('.vwv-fs-image-clear');
		if (!choose) { return; }
		choose.addEventListener('click', function () {
			var picker;
			if (!window.wp || !window.wp.media) { feedback(form, settings.failed, true); return; }
			picker = window.wp.media({title: settings.image, button: {text: settings.choose}, library: {type: ['image/png', 'image/jpeg']}, multiple: false});
			picker.on('select', function () { var image = picker.state().get('selection').first().toJSON(); control(form, 'image').value = image.id; form.querySelector('.vwv-fs-image-status').textContent = image.title || image.filename; });
			picker.open();
		});
		clear.addEventListener('click', function () { control(form, 'image').value = '0'; form.querySelector('.vwv-fs-image-status').textContent = ''; });
	}
	function initialize() {
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-fs-form'), function (form) {
			if (form.hasAttribute('data-vwv-fs-ready')) { return; }
			form.setAttribute('data-vwv-fs-ready', '1');
			form.addEventListener('submit', function (event) { event.preventDefault(); send(form, event.submitter && event.submitter.value ? event.submitter.value : form.getAttribute('data-vwv-fs-action')); });
			media(form);
		});
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-file-services audio, .vwv-file-services video'), function (player) {
			var seconds = Number(player.getAttribute('data-vwv-preview'));
			if (player.hasAttribute('data-vwv-fs-ready')) { return; }
			player.setAttribute('data-vwv-fs-ready', '1');
			function boundary() {
				if (seconds > 0 && player.currentTime >= seconds) {
					player.pause();
					if (player.currentTime > seconds) { player.currentTime = seconds; }
					player.parentNode.querySelector('.vwv-fs-preview-status').textContent = settings.preview;
				}
			}
			player.addEventListener('timeupdate', boundary);
			player.addEventListener('seeking', boundary);
			player.addEventListener('play', boundary);
			player.addEventListener('ended', function () {
				var list = Array.prototype.slice.call(player.closest('.vwv-fs-playlist').querySelectorAll('audio,video')), next = list[list.indexOf(player) + 1], result;
				if (next) { result = next.play(); if (result && result.catch) { result.catch(function () { next.focus(); }); } }
			});
		});
	}
	if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', initialize); } else { initialize(); }
}());
