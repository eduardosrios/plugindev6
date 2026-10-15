(function () {
	'use strict';
	var active = [];
	var observer;

	function vwvNative(record, failed) {
		var region = record.region;
		if (record.cleanup) {
			record.cleanup();
		}
		if (record.scroller && typeof record.scroller.unMount === 'function') {
			try {
				record.scroller.unMount();
			} catch (error) {
				region.setAttribute('data-vwv-scroll-cleanup-error', 'true');
			}
		}
		while (region.firstChild) {
			region.removeChild(region.firstChild);
		}
		record.children.forEach(function (child) {
			region.appendChild(child);
		});
		['style', 'class', 'data-simplebar'].forEach(function (attribute) {
			if (record.attributes[attribute] === null) {
				region.removeAttribute(attribute);
			} else {
				region.setAttribute(attribute, record.attributes[attribute]);
			}
		});
		region.style.overflow = 'auto';
		region.setAttribute('data-vwv-scroll', 'native');
		if (record.status) {
			record.status.textContent = region.getAttribute('data-vwv-scroll-native') || '';
		}
		if (failed) {
			region.setAttribute('data-vwv-scroll-error', 'true');
		} else {
			region.removeAttribute('data-vwv-preview-ready');
		}
	}

	function vwvWatch() {
		if (observer) {
			return;
		}
		observer = new window.MutationObserver(function () {
			active = active.filter(function (record) {
				if (!document.documentElement.contains(record.region)) {
					vwvNative(record, false);
					return false;
				}
				return true;
			});
		});
		observer.observe(document.body, {childList: true, subtree: true});
	}

	function vwvRailInput(region, scroll) {
		var touch;
		function vwvIsRail(target) {
			var rail = target && target.closest ? target.closest('.simplebar-track') : null;
			return rail && rail.parentNode === region;
		}
		function vwvMove(x, y) {
			var beforeX = scroll.scrollLeft;
			var beforeY = scroll.scrollTop;
			scroll.scrollLeft += x;
			scroll.scrollTop += y;
			return scroll.scrollLeft !== beforeX || scroll.scrollTop !== beforeY;
		}
		function vwvWheel(event) {
			var factor;
			var x;
			var y;
			if (!vwvIsRail(event.target) || event.ctrlKey) {
				return;
			}
			factor = event.deltaMode === 1 ? 16 : (event.deltaMode === 2 ? scroll.clientHeight : 1);
			x = event.deltaX * factor;
			y = event.deltaY * factor;
			if (event.shiftKey && x === 0) {
				x = y;
				y = 0;
			}
			if (vwvMove(x, y)) {
				event.preventDefault();
			}
		}
		function vwvStart(event) {
			if (event.touches.length === 1 && vwvIsRail(event.target)) {
				touch = {x: event.touches[0].clientX, y: event.touches[0].clientY};
			} else {
				touch = null;
			}
		}
		function vwvTouch(event) {
			var current;
			if (!touch || event.touches.length !== 1) {
				touch = null;
				return;
			}
			current = event.touches[0];
			if (vwvMove(touch.x - current.clientX, touch.y - current.clientY)) {
				event.preventDefault();
			}
			touch = {x: current.clientX, y: current.clientY};
		}
		function vwvEnd() {
			touch = null;
		}
		region.addEventListener('wheel', vwvWheel, {passive: false});
		region.addEventListener('touchstart', vwvStart, {passive: true});
		region.addEventListener('touchmove', vwvTouch, {passive: false});
		region.addEventListener('touchend', vwvEnd);
		region.addEventListener('touchcancel', vwvEnd);
		return function () {
			region.removeEventListener('wheel', vwvWheel);
			region.removeEventListener('touchstart', vwvStart);
			region.removeEventListener('touchmove', vwvTouch);
			region.removeEventListener('touchend', vwvEnd);
			region.removeEventListener('touchcancel', vwvEnd);
		};
	}

	function vwvInit() {
		Array.prototype.forEach.call(document.querySelectorAll('.vwv-template-preview'), function (region) {
			var record;
			var scroll;
			if (region.getAttribute('data-vwv-preview-ready') === 'true') {
				return;
			}
			region.setAttribute('data-vwv-preview-ready', 'true');
			region.setAttribute('role', 'region');
			if (!region.hasAttribute('tabindex')) {
				region.setAttribute('tabindex', '0');
			}
			record = {region: region, children: Array.prototype.slice.call(region.childNodes), attributes: {}, status: region.querySelector('[data-vwv-scroll-status]')};
			['style', 'class', 'data-simplebar'].forEach(function (attribute) {
				record.attributes[attribute] = region.getAttribute(attribute);
			});
			if (typeof window.VWVSimpleBar !== 'function' || !window.ResizeObserver || !window.MutationObserver || !window.CSS || !window.CSS.supports('scrollbar-width', 'none')) {
				region.setAttribute('data-vwv-scroll', 'native');
				return;
			}
			try {
				record.scroller = new window.VWVSimpleBar(region, {autoHide: false, ariaLabel: region.getAttribute('aria-label') || ''});
				scroll = record.scroller.getScrollElement();
				if (!scroll || typeof scroll.setAttribute !== 'function') {
					throw new Error('Unavailable scroll element');
				}
				scroll.setAttribute('tabindex', '0');
				record.cleanup = vwvRailInput(region, scroll);
				region.setAttribute('data-vwv-scroll', 'simplebar');
				if (record.status) {
					record.status.textContent = region.getAttribute('data-vwv-scroll-enhanced') || '';
				}
				active.push(record);
				vwvWatch();
			} catch (error) {
				vwvNative(record, true);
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
