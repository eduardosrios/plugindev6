/* jshint strict: true, undef: true, unused: true, browser: true */
/** Inserts only a rendered field-token choice into the private template editor. */
(function () {
    'use strict';

    function vwvInitTokenPicker() {
        var editor = document.getElementById('vwv_content');
        var picker = document.getElementById('vwv-template-token');
        var insert = document.getElementById('vwv-template-token-insert');
        var status = document.getElementById('vwv-template-token-status');

        if (!editor || !picker || !insert || !status || editor.getAttribute('data-vwv-token-ready')) {
            return;
        }
        editor.setAttribute('data-vwv-token-ready', 'true');

        function vwvHasToken() {
            var choice = picker.options[picker.selectedIndex];
            return choice && !choice.disabled && /^\{\{[a-z]+(?:\.[a-z]+)*\}\}$/.test(choice.value);
        }

        picker.addEventListener('change', function () {
            insert.disabled = !vwvHasToken();
            status.textContent = '';
        });
        insert.disabled = !vwvHasToken();

        insert.addEventListener('click', function () {
            var token = picker.value;
            var start = editor.selectionStart;
            var end = editor.selectionEnd;
            var input;

            if (!vwvHasToken()) {
                return;
            }
            if (editor.maxLength >= 0 && editor.value.length - (end - start) + token.length > editor.maxLength) {
                status.textContent = status.getAttribute('data-vwv-token-limit');
                return;
            }
            editor.focus();
            editor.setRangeText(token, start, end, 'end');
            input = document.createEvent('Event');
            input.initEvent('input', true, false);
            editor.dispatchEvent(input);
            status.textContent = status.getAttribute('data-vwv-token-inserted');
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', vwvInitTokenPicker);
    } else {
        vwvInitTokenPicker();
    }
}());
