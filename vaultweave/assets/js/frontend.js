(function () {
    'use strict';

    function vwvReset(form) {
        form.removeAttribute('aria-busy');
        form.removeAttribute('data-vwv-pending');
        form.querySelectorAll('button[data-vwv-disabled]').forEach(function (button) {
            button.disabled = false;
            button.removeAttribute('data-vwv-disabled');
        });
    }

    function vwvStored(key, value) {
        try {
            if (arguments.length > 1) {
                if (null === value) {
                    window.sessionStorage.removeItem(key);
                } else {
                    window.sessionStorage.setItem(key, JSON.stringify(value));
                }
                return value;
            }
            return JSON.parse(window.sessionStorage.getItem(key) || 'null');
        } catch (error) {
            return null;
        }
    }

    function vwvClearExpired(key, handle, code) {
        if (code !== 'vwv_upload_expired' || !handle || !handle.session || !handle.secret) {
            return;
        }
        var current = vwvStored(key);
        if (current && current.session === handle.session && current.secret === handle.secret) {
            vwvStored(key, null);
        }
    }

    function vwvRequest(form, phase, handle, extra, blob) {
        var data = new FormData(form);
        data.delete('vwv_upload');
        data.set('vwv_phase', phase);
        if (['start', 'reverify'].indexOf(phase) < 0) {
            data.delete('vwv_gate_challenge');
            data.delete('vwv_gate_token');
        }
        if (handle) {
            data.set('vwv_session', handle.session);
            data.set('vwv_secret', handle.secret);
        }
        Object.keys(extra || {}).forEach(function (key) {
            data.set(key, extra[key]);
        });
        if (blob) {
            data.set('vwv_upload', blob, 'part.bin');
        }
        return window.fetch(form.getAttribute('action'), {
            method: 'POST', credentials: 'same-origin', body: data,
            headers: {'Accept': 'application/json'}
        }).then(function (response) {
            return response.json();
        }).then(function (body) {
            if (!body || true !== body.success || !body.data) {
                var error = new Error(body && body.data && body.data.message ? body.data.message : form.querySelector('[data-vwv-status]').getAttribute('data-vwv-error'));
                error.code = body && body.data ? body.data.code : '';
                throw error;
            }
            return body.data;
        });
    }

    function vwvUpload(form, file, status) {
        var key = 'vwv-upload:' + window.location.pathname + ':' + form.querySelector('input[type="file"]').id;
        var saved = vwvStored(key);
        var fingerprint = [file.name, file.size, file.lastModified, form.querySelector('[name=vwv_title]') ? form.querySelector('[name=vwv_title]').value : '', form.querySelector('[name=vwv_description]') ? form.querySelector('[name=vwv_description]').value : ''].join(':');
        var handle;
        var initial;
        if (saved && saved.fingerprint !== fingerprint) {
            throw new Error(status.getAttribute('data-vwv-different'));
        }
        initial = saved ? window.Promise.resolve(saved) : vwvRequest(form, 'start', null, {vwv_name: file.name, vwv_size: file.size}).then(function (receipt) {
            receipt.fingerprint = fingerprint;
            vwvStored(key, receipt);
            return receipt;
        });
        return initial.then(function (receipt) {
            handle = receipt;
            var token = form.querySelector('[name=vwv_gate_token]');
            var renewal = saved && token && token.value ? vwvRequest(form, 'reverify', handle) : window.Promise.resolve();
            return renewal.then(function () {
                var gate = form.querySelector('[data-vwv-upload-gate]');
                if (gate) { gate.textContent = ''; }
                return vwvRequest(form, 'status', handle);
            });
        }).then(function vwvParts(progress) {
            var index;
            var next;
            if ('complete' === progress.status) {
                return progress;
            }
            if ('receiving' !== progress.status) {
                return vwvRequest(form, 'finish', handle);
            }
            for (index = 0; index < progress.parts; index += 1) {
                if (progress.complete_parts.indexOf(index) < 0) {
                    next = index;
                    break;
                }
            }
            status.textContent = status.getAttribute('data-vwv-received').replace('%1$s', String(progress.received)).replace('%2$s', String(progress.size));
            if (typeof next === 'number') {
                return vwvRequest(form, 'part', handle, {vwv_part: next}, file.slice(next * progress.part_bytes, Math.min(file.size, (next + 1) * progress.part_bytes))).then(vwvParts);
            }
            return vwvRequest(form, 'finish', handle);
        }).then(function (progress) {
            if ('complete' !== progress.status || progress.file <= 0) {
                throw new Error(status.getAttribute('data-vwv-error'));
            }
            status.textContent = status.getAttribute('data-vwv-complete');
            return vwvRequest(form, 'forget', handle).then(function () {
                vwvStored(key, null);
                form.reset();
            }, function () {
                status.textContent += ' ' + status.getAttribute('data-vwv-release');
            });
        }).catch(function (error) {
            vwvClearExpired(key, saved, error.code);
            throw error;
        });
    }

    function vwvChallenge(form, file, operation, status) {
        var gate = form.querySelector('[data-vwv-upload-gate]');
        var key = 'vwv-upload:' + window.location.pathname + ':' + form.querySelector('input[type="file"]').id;
        var saved = operation === 'upload' ? vwvStored(key) : null;
        if (!gate || gate.querySelector('[data-vwv-gate]')) { return false; }
        if (gate.hasAttribute('data-vwv-gate-loading')) { return true; }
        gate.setAttribute('data-vwv-gate-loading', 'true');
        vwvRequest(form, saved ? 'renew_challenge' : 'challenge', saved, {vwv_name: file.name, vwv_size: file.size}).then(function (result) {
            if (typeof result.html !== 'string' || typeof result.required !== 'boolean') { throw new Error(status.getAttribute('data-vwv-error')); }
            gate.removeAttribute('data-vwv-gate-loading');
            if (!result.required) {
                gate.remove();
            } else {
                gate.innerHTML = result.html;
                document.dispatchEvent(new Event('vwv-gate-mount'));
            }
            if (typeof form.requestSubmit === 'function') { form.requestSubmit(); }
            else { status.textContent = status.getAttribute('data-vwv-error'); }
        }).catch(function (error) {
            vwvClearExpired(key, saved, error.code);
            gate.removeAttribute('data-vwv-gate-loading');
            status.textContent = error.message || status.getAttribute('data-vwv-error');
        });
        return true;
    }

    document.addEventListener('click', function (event) {
        var link = event.target instanceof window.Element && event.target.closest('.vwv-public [data-vwv-denial-help]');
        var dialog = link && link.nextElementSibling;
        var close = dialog && dialog.querySelector('[data-vwv-denial-close]');
        if (!close || !dialog.hasAttribute('data-vwv-denial-dialog') || typeof dialog.showModal !== 'function' ||
                event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.altKey || event.shiftKey || event.metaKey) {
            return;
        }
        try {
            dialog.showModal();
        } catch (error) {
            return;
        }
        event.preventDefault();
        close.onclick = function () { dialog.close(); };
        dialog.addEventListener('close', function () { link.focus(); }, {once: true});
    });

    document.addEventListener('submit', function (event) {
        var form = event.target;
        var status;
        var file;
        var operation;
        var task;
        if (event.defaultPrevented || !form.matches('.vwv-public form[data-vwv-submit]')) {
            return;
        }
        if (form.hasAttribute('data-vwv-pending')) {
            event.preventDefault();
            return;
        }
        status = form.querySelector('[data-vwv-status]');
        operation = form.querySelector('[name="vwv_operation"]');
        file = form.querySelector('input[type="file"]');
        if (operation && ['upload', 'replace'].indexOf(operation.value) >= 0 && file && file.files.length && form.querySelector('[data-vwv-upload-gate]')) {
            if (vwvChallenge(form, file.files[0], operation.value, status)) { event.preventDefault(); return; }
        }
        if (operation && 'upload' === operation.value && file && file.files.length && window.fetch && window.FormData && window.Promise && file.files[0].slice) {
            event.preventDefault();
            try {
                task = vwvUpload(form, file.files[0], status);
            } catch (error) {
                status.textContent = error.message;
                return;
            }
        }
        form.setAttribute('data-vwv-pending', 'true');
        form.setAttribute('aria-busy', 'true');
        form.querySelectorAll('button[type="submit"]').forEach(function (button) {
            if (!button.disabled) {
                button.setAttribute('data-vwv-disabled', 'true');
                button.disabled = true;
            }
        });
        if (status) {
            status.textContent = status.getAttribute('data-vwv-uploading');
        }
        if (task) {
            task.then(function () { vwvReset(form); }, function (error) {
                var gate = form.querySelector('[data-vwv-upload-gate]');
                if (gate) { gate.textContent = ''; }
                status.textContent = error.message || status.getAttribute('data-vwv-error');
                vwvReset(form);
            });
        }
    });

    window.addEventListener('pageshow', function () {
        document.querySelectorAll('.vwv-public form[data-vwv-submit]').forEach(vwvReset);
    });
}());
