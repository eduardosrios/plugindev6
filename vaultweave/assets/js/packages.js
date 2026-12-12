/* global vwvPackages: false */
/* jshint strict: true, undef: true, unused: true, browser: true */
(function () {
	'use strict';
	var vwvSequence = 0;
	function vwvInteger(value, maximum) {
		return typeof value === 'number' && isFinite(value) && value >= 0 && value % 1 === 0 && value <= maximum;
	}
	function vwvURL(value) {
		var url = new window.URL(value, window.location.href);
		if (url.origin !== window.location.origin || url.protocol !== 'https:' || url.username || url.password || url.hash) {
			throw new Error('origin');
		}
		return url;
	}
	function vwvUTF8(value) {
		var i, code, next;
		for (i = 0; i < value.length; i += 1) {
			code = value.charCodeAt(i);
			if (code >= 55296 && code <= 56319) {
				next = value.charCodeAt(i + 1);
				if (!(next >= 56320 && next <= 57343)) { throw new Error('unicode'); }
				i += 1;
			} else if (code >= 56320 && code <= 57343) { throw new Error('unicode'); }
		}
		return new window.TextEncoder().encode(value).length;
	}
	function vwvHeader(rows) {
		var json = JSON.stringify({schema: 1, files: rows}).replace(/[^\x20-\x7e]/g, function (character) {
			return '\\u' + ('0000' + character.charCodeAt(0).toString(16)).slice(-4);
		});
		if (json.length > 65536) { throw new Error('header'); }
		return json;
	}
	function vwvLength(response, maximum) {
		var raw = response.headers.get('Content-Length'), length, encoding = response.headers.get('Content-Encoding');
		if (response.status !== 200 || response.redirected || response.type !== 'basic' || !raw || !/^(0|[1-9][0-9]*)$/.test(raw) || (encoding && encoding !== 'identity')) {
			throw new Error('response');
		}
		length = Number(raw);
		if (!vwvInteger(length, maximum)) { throw new Error('size'); }
		return length;
	}
	function vwvRead(response, maximum, consume) {
		var reader, count = 0;
		if (!response.body || typeof response.body.getReader !== 'function') { return window.Promise.reject(new Error('reader')); }
		reader = response.body.getReader();
		function step() {
			return reader.read().then(function (part) {
				if (part.done) { return count; }
				if (!part.value || !vwvInteger(part.value.byteLength, maximum) || count + part.value.byteLength > maximum) { throw new Error('size'); }
				count += part.value.byteLength;
				return window.Promise.resolve(consume(part.value)).then(step);
			});
		}
		return step().then(function (total) {
			reader.releaseLock();
			return total;
		}, function (error) {
			return reader.cancel().then(function () { reader.releaseLock(); throw error; }, function () { reader.releaseLock(); throw error; });
		});
	}
	function vwvDownloadVerification(value, members) {
		var post, index = {}, entries = {}, previous = -1, i, entry;
		if (!value || Object.keys(value).length !== 4 || typeof value.post !== 'string' || typeof value.nonce !== 'string' || !/^[a-f0-9]{10}$/.test(value.nonce) || typeof value.parent !== 'boolean' || !Array.isArray(value.entries) || value.entries.length > members.length) { throw new Error('verification'); }
		post = vwvURL(value.post);
		if (post.href !== value.post || /[?#]/.test(value.post) || !/\/wp-admin\/admin-post\.php$/.test(post.pathname)) { throw new Error('verification'); }
		members.forEach(function (row, position) { index[row.entry] = position; });
		for (i = 0; i < value.entries.length; i += 1) {
			entry = value.entries[i];
			if (typeof entry !== 'string' || !/^[a-f0-9]{24}$/.test(entry) || typeof index[entry] !== 'number' || index[entry] <= previous) { throw new Error('verification'); }
			previous = index[entry];
			entries[entry] = true;
		}
		return {post: post.href, nonce: value.nonce, parent: value.parent, entries: entries};
	}
	function vwvManifest(root) {
		var value = root.getAttribute('data-vwv-package'), manifest, entries = {}, files = {}, i, row;
		if (!value || vwvUTF8(value) > 131072) { throw new Error('manifest'); }
		manifest = JSON.parse(value);
		if (manifest.schema !== 1 || !vwvInteger(manifest.id, 9999999999) || !manifest.id || !/^[a-f0-9]{32}$/.test(manifest.revision) || !Array.isArray(manifest.members) || manifest.members.length > 100 || typeof manifest.full !== 'boolean') { throw new Error('manifest'); }
		function subject(item) {
			var scopes = {}, j, scope;
			if (!item || !vwvInteger(item.file, 9999999999) || !item.file || typeof item.title !== 'string' || typeof item.nonce !== 'string' || !item.nonce || !Array.isArray(item.scopes) || item.scopes.length > 16) { throw new Error('subject'); }
			for (j = 0; j < item.scopes.length; j += 1) {
				scope = item.scopes[j];
				if (typeof scope !== 'string' || !/^(global|(file|category|folder):[1-9][0-9]*)$/.test(scope) || scopes[scope]) { throw new Error('scope'); }
				scopes[scope] = true;
			}
			if (files[item.file] && JSON.stringify(files[item.file]) !== JSON.stringify({scopes: item.scopes, nonce: item.nonce})) { throw new Error('subject'); }
			files[item.file] = {scopes: item.scopes, nonce: item.nonce};
		}
		subject(manifest.parent);
		if (manifest.parent.file !== manifest.id) { throw new Error('parent'); }
		for (i = 0; i < manifest.members.length; i += 1) {
			row = manifest.members[i];
			if (typeof row.entry !== 'string' || !/^[a-f0-9]{24}$/.test(row.entry) || entries[row.entry]) { throw new Error('entry'); }
			entries[row.entry] = true;
			subject(row);
		}
		vwvURL(manifest.url);
		vwvURL(manifest.access);
		if (Object.prototype.hasOwnProperty.call(manifest, 'downloadVerification')) {
			try { manifest.downloadVerification = vwvDownloadVerification(manifest.downloadVerification, manifest.members); }
			catch (error) { manifest.downloadVerification = false; }
		}
		return manifest;
	}
	function vwvComponent(root) {
		var manifest, groups = {}, busy = false, serial = 0, controller = null, writer = null, objectURL = '', output = root.querySelector('[data-vwv-package-status]'), save = root.querySelector('[data-vwv-package-save]'), holder = root.querySelector('[data-vwv-package-credentials]'), instance = root.id + '-client-' + (++vwvSequence), texts = vwvPackages;
		var verification = null, verifyingTransfer = false;
		function status(message, focus) { output.textContent = message; if (focus !== false) { output.focus(); } }
		function clearVerification() {
			var prior = verification;
			verification = null;
			if (!prior) { return; }
			if (prior.request) { prior.request.abort(); }
			window.clearTimeout(prior.expiryTimer);
			if (prior.link) { prior.link.remove(); }
		}
		function revoke() {
			if (objectURL) { window.URL.revokeObjectURL(objectURL); objectURL = ''; }
			save.removeAttribute('href'); save.hidden = true;
		}
		function controls() {
			var buttons = root.querySelectorAll('button'), i, all;
			for (i = 0; i < buttons.length; i += 1) { buttons[i].disabled = busy; }
			all = root.querySelectorAll('[data-vwv-package-all]');
			for (i = 0; i < all.length; i += 1) { all[i].disabled = busy || !manifest.full || !manifest.members.length; }
			root.querySelector('[data-vwv-package-cancel]').disabled = !busy && !Object.keys(groups).length && !objectURL;
			root.setAttribute('aria-busy', busy ? 'true' : 'false');
		}
		function clearSecrets() {
			Object.keys(groups).forEach(function (key) {
				var group = groups[key];
				group.values = {};
				group.node.querySelectorAll('input').forEach(function (input) { input.value = ''; });
				group.gates.textContent = '';
				group.generation += 1;
			});
		}
		function cancel() {
			var canceled;
			serial += 1; canceled = serial; clearVerification(); verifyingTransfer = false;
			if (controller) { controller.abort(); controller = null; }
			if (writer) { writer.abort().catch(function () { if (canceled === serial) { status(texts.failed); } }); writer = null; }
			busy = false; clearSecrets(); revoke(); controls(); status(texts.canceled);
		}
		function selected() {
			var result = [];
			manifest.members.forEach(function (row) {
				var check = root.querySelector('input[name="vwv_package_entry"][value="' + row.entry + '"]');
				if (check && check.checked) { result.push(row); }
			});
			return result;
		}
		function field(group, name, label, type) {
			var wrapper = document.createElement('div'), input = document.createElement('input'), caption = document.createElement('label'), id = instance + '-' + group.row.file + '-' + group.inputs.length;
			input.type = type; input.id = id; input.name = name; input.autocomplete = 'off'; input.maxLength = name === 'token' ? 64 : (type === 'password' ? 4096 : 15);
			caption.htmlFor = id; caption.textContent = label;
			input.addEventListener('input', function () {
				if (verifyingTransfer) { cancel(); }
				if (verification) { clearVerification(); status(texts.ready, false); }
				group.values[name] = input.value;
				if (name === 'grant' || name === 'token') { group.generation += 1; group.gates.textContent = ''; }
			});
			wrapper.appendChild(caption); wrapper.appendChild(input); group.inputs.push(input); group.node.appendChild(wrapper);
		}
		function capture(group, passwords) {
			var result = {file: group.row.file}, grant, token, rows = [];
			group.inputs.forEach(function (input) {
				if (input.value !== '') { group.values[input.name] = input.value; }
				input.value = '';
			});
			grant = group.values.grant || ''; token = group.values.token || '';
			if (grant || token) {
				if (!/^[1-9][0-9]{0,14}$/.test(grant) || !/^[a-f0-9]{64}$/.test(token)) { throw new Error('grant'); }
				result.grant = Number(grant); result.token = token;
			}
			if (passwords) {
				group.row.scopes.forEach(function (scope) {
					var value = group.values['password:' + scope] || '';
					if (!value || vwvUTF8(value) > 4096) { throw new Error('password'); }
					rows.push({scope: scope, password: value});
				});
				if (rows.length) { result.passwords = rows; }
			}
			return result;
		}
		function options(method, header, request) {
			return {method: method, headers: {'X-VaultWeave-Package-Access': header}, credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer', signal: (request || controller).signal};
		}
		function gate(group, form) {
			var body, credentials, generation, ticket, responseFile = group.row.file;
			if (busy) { return; }
			clearVerification();
			try {
				credentials = capture(group, false); generation = group.generation;
				body = form ? new window.FormData(form) : new window.FormData();
				body.set('action', 'vwv_access'); body.set('vwv_client', '1'); body.set('file', String(responseFile));
				body.set('grant', credentials.grant ? String(credentials.grant) : ''); body.set('token', credentials.token || '');
				if (!form) { body.set('operation', 'open_gates'); body.set('_wpnonce', group.row.nonce); }
			} catch (error) { clearSecrets(); status(texts.failed); return; }
			busy = true; controller = new window.AbortController(); ticket = ++serial; controls(); status(texts.working);
			window.fetch(vwvURL(manifest.access).href, {method: 'POST', body: body, credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer', signal: controller.signal}).then(function (response) {
				var bytes = new window.Uint8Array(524288), size = 0;
				if (response.status !== 200 || response.type !== 'basic' || response.redirected) { throw new Error('gate'); }
				return vwvRead(response, 524288, function (chunk) { bytes.set(chunk, size); size += chunk.byteLength; }).then(function () {
					return JSON.parse(new window.TextDecoder('utf-8', {fatal: true}).decode(bytes.subarray(0, size)));
				});
			}).then(function (response) {
				if (ticket !== serial || group !== groups[responseFile] || generation !== group.generation) { return; }
				if (!response || response.success !== true || !response.data || response.data.file !== responseFile || response.data.grant !== (credentials.grant ? String(credentials.grant) : '') || typeof response.data.html !== 'string' || vwvUTF8(response.data.html) > 524288) { throw new Error('gate'); }
				group.gates.innerHTML = response.data.html;
				if (group.gates.querySelector('input[name="token"],script,iframe,[onclick],[onerror]')) { group.gates.textContent = ''; throw new Error('gate'); }
				status(texts.ready);
			}).catch(function () { if (ticket === serial) { clearSecrets(); status(texts.failed); } }).then(function () {
				if (ticket === serial) { busy = false; controller = null; controls(); }
			});
		}
		function groupFor(row) {
			var group = {row: row, node: document.createElement('fieldset'), legend: document.createElement('legend'), inputs: [], values: {}, gates: document.createElement('div'), generation: 0}, button = document.createElement('button');
			group.node.appendChild(group.legend);
			field(group, 'grant', texts.link, 'text'); field(group, 'token', texts.token, 'password');
			row.scopes.forEach(function (scope) { field(group, 'password:' + scope, texts.password + ' ' + scope, 'password'); });
			button.type = 'button'; button.textContent = texts.checks; button.addEventListener('click', function () { gate(group, null); });
			group.node.appendChild(button); group.node.appendChild(group.gates);
			group.gates.addEventListener('submit', function (event) {
				var form = event.target;
				event.preventDefault(); event.stopImmediatePropagation();
				if (form.tagName !== 'FORM' || form.getAttribute('data-vwv-access-client') !== '1') { status(texts.failed); return; }
				gate(group, form);
			}, true);
			return group;
		}
		function refresh() {
			var files = {}, rows = [manifest.parent];
			selected().forEach(function (row) { if (!files[row.file] && row.file !== manifest.id) { files[row.file] = true; rows.push(row); } });
			files[manifest.id] = true;
			Object.keys(groups).forEach(function (key) { if (!files[key]) { groups[key].values = {}; groups[key].node.remove(); delete groups[key]; } });
			rows.forEach(function (row) {
				var group = groups[row.file];
				if (!group) {
					group = groupFor(row);
					groups[row.file] = group;
					holder.appendChild(group.node);
				}
				group.legend.textContent = (row.file === manifest.id ? texts.parent : texts.file) + ': ' + row.title;
			});
			controls();
		}
		function expiry(flow, seconds) {
			var now = Date.now(), deadline = now + seconds * 1000;
			if (!vwvInteger(seconds, 120) || seconds < 1 || (flow.deadline && now >= flow.deadline)) { throw new Error('verification'); }
			window.clearTimeout(flow.expiryTimer);
			flow.deadline = flow.deadline ? Math.min(flow.deadline, deadline) : deadline;
			flow.expiryTimer = window.setTimeout(function () {
				if (verification === flow) { clearVerification(); clearSecrets(); status(texts.failed, false); }
			}, flow.deadline - now);
		}
		function exchangeVerification(flow, operation, focus) {
			var hint = manifest.downloadVerification, url, request, settings, timeout;
			if (verification !== flow || flow.request || (flow.deadline && Date.now() >= flow.deadline)) { return; }
			url = vwvURL(hint.post);
			url.searchParams.set('action', 'vwv_download_package_intent');
			request = new window.AbortController();
			flow.request = request;
			settings = options('POST', flow.header, request);
			settings.headers['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8';
			settings.body = new window.URLSearchParams();
			settings.body.set('operation', operation);
			settings.body.set('package', String(manifest.id));
			settings.body.set('revision', manifest.revision);
			settings.body.set('mode', flow.mode === 'raw' ? 'raw' : (flow.mode === 'all' ? 'full_zip' : 'subset_zip'));
			settings.body.set('entries', flow.mode === 'all' ? '' : flow.entries);
			settings.body.set('_wpnonce', hint.nonce);
			if (focus) { status(texts.working); }
			timeout = window.setTimeout(function () {
				if (verification === flow) { clearVerification(); clearSecrets(); controls(); status(texts.failed, false); }
			}, 10000);
			window.fetch(url.href, settings).then(function (response) {
				var bytes = new window.Uint8Array(4096), size = 0;
				if (response.status !== 200 || response.type !== 'basic' || response.redirected || !/^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') || '')) { throw new Error('verification'); }
				return vwvRead(response, bytes.length, function (chunk) { bytes.set(chunk, size); size += chunk.byteLength; }).then(function () {
					return JSON.parse(new window.TextDecoder('utf-8', {fatal: true}).decode(bytes.subarray(0, size)));
				});
			}).then(function (response) {
				var state, challenge;
				if (verification !== flow || request.signal.aborted) { return; }
				if (!response || typeof response !== 'object' || Object.keys(response).length !== 2 || response.success !== true || !response.data || typeof response.data !== 'object' || Object.keys(response.data).length !== 2) { throw new Error('verification'); }
				state = response.data.state;
				if (state !== 'pending' && (operation === 'start' || state !== 'ready')) { throw new Error('verification'); }
				expiry(flow, response.data.ttl);
				if (state === 'ready') {
					flow.ready = true; flow.checkOnReturn = false;
					flow.link.remove(); flow.link = null;
					status(texts.downloadVerified, focus);
				} else {
					if (!flow.link) {
						challenge = vwvURL(hint.post);
						challenge.searchParams.set('action', 'vwv_download_gate_challenge');
						verificationLink(flow, challenge.href);
					}
					status('', false);
					if (focus) { flow.link.focus(); }
				}
			}).catch(function () {
				if (verification === flow) { clearVerification(); clearSecrets(); controls(); status(texts.failed, focus); }
			}).then(function () {
				window.clearTimeout(timeout);
				if (verification === flow) { flow.request = null; }
			});
		}
		function verificationLink(flow, url) {
			var link = document.createElement('a');
			link.href = url;
			link.target = '_blank';
			link.rel = 'noopener noreferrer';
			link.textContent = texts.downloadVerify;
			link.addEventListener('click', function () {
				if (verification === flow) { flow.checkOnReturn = true; }
			});
			output.insertAdjacentElement('afterend', link);
			flow.link = link;
		}
		function verificationOnReturn() {
			if (verification && verification.link && verification.checkOnReturn && !verification.request && document.visibilityState !== 'hidden') {
				verification.checkOnReturn = false;
				exchangeVerification(verification, 'status', false);
			}
		}
		function downloadVerification(mode, rows, header) {
			var entries = rows.map(function (row) { return row.entry; }).join(','), flow = verification;
			if (flow && flow.mode === mode && flow.entries === entries && flow.header === header) {
				if (flow.deadline && Date.now() >= flow.deadline) {
					clearVerification(); status(texts.failed); return null;
				}
				if (flow.ready) { clearVerification(); return flow.deadline; }
				if (flow.link) { exchangeVerification(flow, 'status', true); }
				return null;
			}
			clearVerification();
			flow = {mode: mode, entries: entries, header: header, ready: false};
			verification = flow;
			exchangeVerification(flow, 'start', true);
			return null;
		}
		function download(mode, entry) {
			var rows, url, header, credentials = [], files = {}, ticket, picker, requestController, transferWriter = null, verificationDeadline = 0, hint = manifest.downloadVerification, requiresVerification, maximum = mode === 'raw' ? 67108864 : 269484032, nativeSave = typeof window.showSaveFilePicker === 'function', filename = mode === 'raw' ? 'vaultweave-file' : 'vaultweave-package.zip';
			if (busy) { return; }
			if (verification && verification.mode !== mode) { clearVerification(); }
			try {
				if (mode === 'all' && !manifest.full) { throw new Error('selection'); }
				if (mode === 'all' || mode === 'raw') {
					root.querySelectorAll('input[name="vwv_package_entry"]').forEach(function (check) { check.checked = mode === 'all' || check.value === entry; });
					refresh();
				}
				rows = selected(); if (!rows.length || (mode === 'raw' && (rows.length !== 1 || rows[0].entry !== entry))) { throw new Error('selection'); }
				if (hint === false) { clearVerification(); revoke(); controls(); status(texts.failed); return; }
				requiresVerification = hint && (hint.parent || rows.some(function (row) { return hint.entries[row.entry] === true; }));
				if (requiresVerification && mode !== 'raw' && !nativeSave) { clearVerification(); revoke(); controls(); status(texts.downloadUnsupported); return; }
				if (!requiresVerification) { clearVerification(); }
				credentials.push(capture(groups[manifest.id], true)); files[manifest.id] = true;
				rows.forEach(function (row) { if (!files[row.file]) { credentials.push(capture(groups[row.file], true)); files[row.file] = true; } });
				header = vwvHeader(credentials); url = vwvURL(manifest.url);
				if (mode === 'raw') { url.searchParams.set('vwv_entry', entry); }
				else if (mode !== 'all') { url.searchParams.set('vwv_entries', rows.map(function (row) { return row.entry; }).join(',')); }
				if (requiresVerification) {
					revoke(); controls();
					verificationDeadline = downloadVerification(mode, rows, header);
					if (!verificationDeadline) { return; }
					verifyingTransfer = true;
				}
				revoke(); controller = new window.AbortController(); requestController = controller; ticket = ++serial; busy = true; controls(); status(texts.working);
				picker = nativeSave ? window.showSaveFilePicker({suggestedName: filename}) : window.Promise.resolve(null);
			} catch (error) { if (controller) { controller.abort(); controller = null; } busy = false; verifyingTransfer = false; clearVerification(); clearSecrets(); controls(); status(texts.failed); return; }
			window.Promise.resolve(picker).then(function (handle) {
				if (ticket !== serial) { throw new Error('canceled'); }
				if (verificationDeadline && ((nativeSave && !handle) || Date.now() >= verificationDeadline)) { throw new Error('verification'); }
				if (verificationDeadline && !handle) { return null; }
				return handle ? handle.createWritable() : window.fetch(url.href, options('HEAD', header)).then(function (response) { if (vwvLength(response, 269484032) > 67108864) { throw new Error('unsupported'); } return null; });
			}).then(function (writable) {
				if (ticket !== serial) { if (writable) { return writable.abort().then(function () { throw new Error('canceled'); }); } throw new Error('canceled'); }
				transferWriter = writable; writer = writable;
				if (verificationDeadline && ((nativeSave && !writable) || Date.now() >= verificationDeadline)) { throw new Error('verification'); }
				return window.fetch(url.href, options('GET', header));
			}).then(function (response) {
				if (ticket !== serial) { throw new Error('canceled'); }
				var size = vwvLength(response, writer ? maximum : Math.min(maximum, 67108864)), buffer = writer ? null : new window.Uint8Array(size), offset = 0, activeWriter = writer;
				return vwvRead(response, size, function (chunk) {
					if (ticket !== serial) { throw new Error('canceled'); }
					if (activeWriter) { return activeWriter.write(chunk); }
					buffer.set(chunk, offset); offset += chunk.byteLength;
				}).then(function (count) {
					if (count !== size || ticket !== serial) { throw new Error('length'); }
					if (activeWriter) { return activeWriter.close().then(function () { if (writer === activeWriter) { writer = null; } if (ticket === serial) { status(texts.saved); } }); }
					objectURL = window.URL.createObjectURL(new window.Blob([buffer], {type: 'application/octet-stream'}));
					save.href = objectURL; save.download = filename; save.hidden = false; status(texts.buffered);
				});
			}).catch(function (error) {
				var activeWriter = transferWriter;
				if (writer === activeWriter) { writer = null; }
				requestController.abort();
				if (ticket === serial) { status(error.message === 'unsupported' ? texts.unsupported : (error.name === 'AbortError' ? texts.canceled : texts.failed)); }
				return activeWriter ? activeWriter.abort().catch(function () { if (ticket === serial) { status(texts.failed); } }) : null;
			}).then(function () { if (ticket === serial) { busy = false; controller = null; verifyingTransfer = false; clearSecrets(); controls(); } });
		}
		try {
			if (window.isSecureContext !== true || !window.fetch || !window.Promise || !window.URL || !window.AbortController || !window.TextEncoder || !window.TextDecoder || !window.Blob || !window.URL.createObjectURL || window.location.protocol !== 'https:') { throw new Error('support'); }
			manifest = vwvManifest(root); refresh();
		} catch (error) { status(texts.unsupported); return; }
		root.querySelectorAll('[data-vwv-package-all]').forEach(function (button) { button.addEventListener('click', function () { download('all', ''); }); });
		root.querySelector('[data-vwv-package-selected]').addEventListener('click', function () { download('selected', ''); });
		root.querySelector('[data-vwv-package-cancel]').addEventListener('click', cancel);
		root.querySelectorAll('[data-vwv-package-raw]').forEach(function (button) { button.addEventListener('click', function () { download('raw', button.getAttribute('data-vwv-package-raw')); }); });
		root.querySelectorAll('input[name="vwv_package_entry"]').forEach(function (input) { input.addEventListener('change', function () { if (busy) { cancel(); } if (verification) { clearVerification(); status(texts.ready, false); } refresh(); }); });
		save.addEventListener('click', function () { var previous = objectURL; window.setTimeout(function () { if (previous === objectURL) { revoke(); controls(); } }, 1000); });
		if (manifest.downloadVerification) {
			window.addEventListener('focus', verificationOnReturn);
			document.addEventListener('visibilitychange', verificationOnReturn);
		}
		window.addEventListener('pagehide', cancel); status(texts.ready);
	}
	function vwvReady() {
		document.querySelectorAll('[data-vwv-package]').forEach(function (root) {
			if (root.getAttribute('data-vwv-package-ready') !== '1') { root.setAttribute('data-vwv-package-ready', '1'); vwvComponent(root); }
		});
	}
	if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', vwvReady); } else { vwvReady(); }
}());
