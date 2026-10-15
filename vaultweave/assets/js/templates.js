(function () {
	'use strict';

	function vwvInit() {
		var regions = document.querySelectorAll('.vwv-template-preview');
		Array.prototype.forEach.call(regions, function (region) {
			var fallback;
			var scroller;
			var children;
			var originalStyle;
			var originalSimplebar;
			if (region.getAttribute('data-vwv-preview-ready') === 'true') {
				return;
			}
			region.setAttribute('data-vwv-preview-ready', 'true');
			region.setAttribute('role', 'region');
			if (!region.hasAttribute('tabindex')) {
				region.setAttribute('tabindex', '0');
			}
			if (!region.hasAttribute('aria-label') && !region.hasAttribute('aria-labelledby') && region.hasAttribute('data-vwv-preview-label')) {
				region.setAttribute('aria-label', region.getAttribute('data-vwv-preview-label'));
			}
			fallback = region.querySelector('[data-vwv-scroll-status]');
			if (typeof window.SimpleBar === 'function') {
				children = Array.prototype.slice.call(region.childNodes);
				originalStyle = region.getAttribute('style');
				originalSimplebar = region.getAttribute('data-simplebar');
				try {
					scroller = new window.SimpleBar(region, {autoHide: false});
					if (!scroller || typeof scroller.getScrollElement !== 'function') {
						throw new Error('Unavailable scroll element');
					}
					scroller.getScrollElement().setAttribute('tabindex', '0');
					region.setAttribute('data-vwv-scroll', 'simplebar');
					if (fallback) {
						fallback.textContent = region.getAttribute('data-vwv-scroll-enhanced') || '';
					}
				} catch (error) {
					if (scroller && typeof scroller.unMount === 'function') {
						try {
							scroller.unMount();
						} catch (cleanupError) {
							region.setAttribute('data-vwv-scroll-cleanup-error', 'true');
						}
					}
					while (region.firstChild) {
						region.removeChild(region.firstChild);
					}
					children.forEach(function (child) {
						region.appendChild(child);
					});
					if (originalStyle === null) {
						region.removeAttribute('style');
					} else {
						region.setAttribute('style', originalStyle);
					}
					if (originalSimplebar === null) {
						region.removeAttribute('data-simplebar');
					} else {
						region.setAttribute('data-simplebar', originalSimplebar);
					}
					region.setAttribute('data-vwv-scroll-error', 'true');
					region.setAttribute('data-vwv-scroll', 'native');
					region.style.overflow = 'auto';
					if (fallback) {
						fallback.textContent = region.getAttribute('data-vwv-scroll-native') || '';
					}
				}
			} else {
				region.setAttribute('data-vwv-scroll', 'native');
				if (fallback) {
					fallback.textContent = region.getAttribute('data-vwv-scroll-native') || '';
				}
			}
		});
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', vwvInit);
	} else {
		vwvInit();
	}
	document.addEventListener('vwv:template-preview', vwvInit);
}());
