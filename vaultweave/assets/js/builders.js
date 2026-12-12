(function (wp) {
    'use strict';

    if (!wp || !wp.blocks || !wp.element || !wp.components || !wp.blockEditor || !wp.i18n || !wp.serverSideRender) {
        return;
    }

    var el = wp.element.createElement;
    var translate = wp.i18n.__;
    var preview = wp.serverSideRender.ServerSideRender || wp.serverSideRender;
    var views = [
        ['library', translate('Library', 'vaultweave')],
        ['portal', translate('Client portal', 'vaultweave')],
        ['file', translate('File', 'vaultweave')],
        ['upload', translate('Upload', 'vaultweave')],
        ['my-files', translate('My files', 'vaultweave')],
        ['search', translate('Search files', 'vaultweave')]
    ];

    function number(value, fallback, minimum, maximum) {
        if (!/^\d+$/.test(String(value))) {
            return fallback;
        }
        return Math.max(minimum, Math.min(maximum, Number(value)));
    }

    function title(value) {
        var characters = typeof value === 'string' ? value.match(/[\uD800-\uDBFF][\uDC00-\uDFFF]|[\s\S]/g) : [];
        return (characters || []).slice(0, 160).join('');
    }

    views.forEach(function (view) {
        var name = 'vaultweave/' + view[0];
        var search = view[0] === 'search';
        var schema = {
            id: {type: 'integer', default: 0},
            title: {type: 'string', default: ''},
            per_page: {type: 'integer', default: 20},
            presentation: {type: 'string', enum: ['list', 'grid', 'tree', 'table'], default: 'list'}
        };
        if (search) {
            schema.category = {type: 'string', default: '0'};
        }
        if (wp.blocks.getBlockType(name)) {
            return;
        }
        wp.blocks.registerBlockType(name, {
            apiVersion: 3,
            title: 'VaultWeave: ' + view[1],
            icon: 'lock',
            category: 'widgets',
            attributes: schema,
            supports: {html: false, customClassName: false},
            edit: function (props) {
                var attributes = props.attributes;
                var display = {
                    id: number(attributes.id, 0, 0, 999999999999999),
                    title: title(attributes.title),
                    per_page: number(attributes.per_page, 20, 1, 100),
                    presentation: ['list', 'grid', 'tree', 'table'].indexOf(attributes.presentation) >= 0 ? attributes.presentation : 'list'
                };
                var controls = [el(wp.components.TextControl, {
                    key: 'title',
                    label: translate('Title', 'vaultweave'),
                    value: attributes.title,
                    onChange: function (value) { props.setAttributes({title: title(value)}); }
                })];

                if (view[0] === 'file') {
                    controls.push(el(wp.components.TextControl, {
                        key: 'id', type: 'number', min: 1, step: 1,
                        label: translate('File ID', 'vaultweave'),
                        value: attributes.id,
                        help: translate('Access rules still apply to every visitor and editor.', 'vaultweave'),
                        onChange: function (value) { props.setAttributes({id: number(value, 0, 0, 999999999999999)}); }
                    }));
                }
                if (search) {
                    display.category = typeof attributes.category === 'string' ? attributes.category : '0';
                    controls.push(el(wp.components.TextControl, {
                        key: 'category', inputMode: 'numeric', maxLength: 19,
                        label: translate('Category ID', 'vaultweave'),
                        value: display.category === '0' ? '' : display.category,
                        help: translate('Leave blank to search all permitted categories.', 'vaultweave'),
                        onChange: function (value) { props.setAttributes({category: value === '' ? '0' : value}); }
                    }));
                }
                if (search || view[0] === 'library' || view[0] === 'portal' || view[0] === 'my-files') {
                    controls.push(el(wp.components.TextControl, {
                        key: 'per_page', type: 'number', min: 1, max: 100, step: 1,
                        label: translate('Files per page', 'vaultweave'),
                        value: attributes.per_page,
                        onChange: function (value) { props.setAttributes({per_page: number(value, 20, 1, 100)}); }
                    }));
                    controls.push(el(wp.components.SelectControl, {
                        key: 'presentation',
                        label: translate('Presentation', 'vaultweave'),
                        value: attributes.presentation,
                        options: [
                            {value: 'list', label: translate('List', 'vaultweave')},
                            {value: 'grid', label: translate('Grid', 'vaultweave')},
                            {value: 'tree', label: translate('Tree', 'vaultweave')},
                            {value: 'table', label: translate('Table', 'vaultweave')}
                        ],
                        onChange: function (value) { props.setAttributes({presentation: value}); }
                    }));
                }
                return el('div', wp.blockEditor.useBlockProps(),
                    el(wp.blockEditor.InspectorControls, null,
                        el(wp.components.PanelBody, {title: translate('Display', 'vaultweave'), initialOpen: true}, controls)),
                    el(preview, {
                        block: name,
                        attributes: display,
                        httpMethod: 'POST',
                        skipBlockSupportAttributes: true
                    })
                );
            },
            save: function () { return null; }
        });
    });
}(window.wp));
