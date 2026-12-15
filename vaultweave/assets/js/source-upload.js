/* global jQuery, wp, uploader, uploader_init, vwvSourceUpload */
(function ($) {
	'use strict';
	function control(browser, dropzone) {
		var button = $(browser), scope = button.closest('.media-frame, form'), controls;
		if (!scope.length) { scope = $(dropzone).closest('.media-frame, form'); }
		if (!scope.length) { return $(); }
		controls = scope.find('.vwv-source-upload:visible');
		return controls.length > 1 ? null : controls;
	}
	function bind(instance, browser, dropzone) {
		if (!instance || instance.vwvSourceBound) { return; }
		instance.vwvSourceBound = true;
		instance.bind('BeforeUpload', function (up, file) {
			var box = control(browser, dropzone), params = up.getOption('multipart_params') || {}, keys = ['choice', 'nonce', 'revision', 'configuration'];
			if (box === null) {
				$(browser).closest('.media-frame, form').add($(dropzone).closest('.media-frame, form')).find('.vwv-source-upload-progress').text(vwvSourceUpload.failed);
				up.stop();
				return false;
			}
			keys.forEach(function (key) {
				var name = 'vwv_source_' + key;
				delete params[name];
				if (box.length) { params[name] = box.find('[name="' + name + '"]').val(); }
			});
			file.vwvSourceBox = box;
			up.setOption('multipart_params', params);
		});
		instance.bind('FileUploaded', function (ignored, file, response) {
			var box = file.vwvSourceBox, parsed, id;
			if (!box || !box.length) { return; }
			try { parsed = JSON.parse(response.response); } catch (error) { parsed = null; }
			if (typeof parsed === 'number') {
				id = parsed > 0 && parsed % 1 === 0 ? parsed : 0;
			} else {
				id = parsed && parsed.success && parsed.data ? parseInt(parsed.data.id, 10) : 0;
			}
			if (!id) { box.find('.vwv-source-upload-progress').text(vwvSourceUpload.failed); return; }
			$.post(vwvSourceUpload.url, {action: 'vwv_source_upload_status', nonce: vwvSourceUpload.nonce, attachment: id}).done(function (result) {
				var text = vwvSourceUpload.pending;
				if (!result || !result.success || !result.data || ['review', 'queue_failed'].indexOf(result.data.phase) !== -1) { text = vwvSourceUpload.failed; }
				else if (result.data.phase === 'ordinary') { text = vwvSourceUpload.ordinary; }
				else if (result.data.phase === 'complete') { text = vwvSourceUpload.complete; }
				box.find('.vwv-source-upload-progress').text(text);
			}).fail(function () { box.find('.vwv-source-upload-progress').text(vwvSourceUpload.failed); });
		});
	}
	if (typeof wp !== 'undefined' && wp.Uploader && !wp.Uploader.prototype.vwvSourceWrapped) {
		var nativeInit = wp.Uploader.prototype.init;
		wp.Uploader.prototype.vwvSourceWrapped = true;
		wp.Uploader.prototype.init = function () {
			var result = nativeInit.apply(this, arguments);
			bind(this.uploader, this.browser, this.dropzone);
			return result;
		};
	}
	function classic() {
		if (typeof uploader_init === 'function' && !window.uploader_init.vwvSourceWrapped) {
			var nativeClassic = window.uploader_init;
			window.uploader_init = function () {
				var result = nativeClassic.apply(this, arguments);
				if (typeof uploader !== 'undefined') { bind(uploader, '#plupload-browse-button'); }
				return result;
			};
			window.uploader_init.vwvSourceWrapped = true;
		}
		if (typeof uploader !== 'undefined') { bind(uploader, '#plupload-browse-button'); }
	}
	classic();
	$(classic);
}(jQuery));
