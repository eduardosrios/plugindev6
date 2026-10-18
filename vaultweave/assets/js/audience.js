/* jshint strict: true, undef: true, unused: true, browser: true */
(function () {
    'use strict';
    document.addEventListener('click', function (event) {
        var button = event.target.closest('[data-vwv-audience-download]');
        var field = document.querySelector('textarea[name="vwv_audience_csv"]');
        var status = document.querySelector('[data-vwv-audience-download-status]');
        var link = null;
        var url = '';
        if (!button || !field || !status) {
            return;
        }
        if (!window.Blob || !window.URL || !window.URL.createObjectURL) {
            field.focus();
            field.select();
            return;
        }
        url = window.URL.createObjectURL(new window.Blob([field.value], {type: 'text/csv;charset=utf-8'}));
        link = document.createElement('a');
        link.href = url;
        link.download = 'vaultweave-consented-contacts.csv';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        window.setTimeout(function () { window.URL.revokeObjectURL(url); }, 1000);
        field.focus();
    });
}());
