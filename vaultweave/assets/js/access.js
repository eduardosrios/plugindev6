(function () {
	'use strict';
	function vwvReady() {
		var feedback = document.querySelector('[data-vwv-access-feedback]');
		var forms = document.querySelectorAll('.vwv-access-form');
		var i;
		if (feedback) {
			feedback.focus();
		}
		for (i = 0; i < forms.length; i += 1) {
			forms[i].addEventListener('submit', function (event) {
				var buttons;
				var j;
				if (this.getAttribute('data-vwv-submitting') === 'true') {
					event.preventDefault();
					return;
				}
				this.setAttribute('data-vwv-submitting', 'true');
				this.setAttribute('aria-busy', 'true');
				buttons = this.querySelectorAll('button[type="submit"]');
				for (j = 0; j < buttons.length; j += 1) {
					buttons[j].disabled = true;
				}
			});
		}
	}
	window.addEventListener('pageshow', function () {
		var forms = document.querySelectorAll('.vwv-access-form');
		var buttons;
		var i;
		var j;
		for (i = 0; i < forms.length; i += 1) {
			forms[i].removeAttribute('data-vwv-submitting');
			forms[i].removeAttribute('aria-busy');
			buttons = forms[i].querySelectorAll('button[type="submit"]');
			for (j = 0; j < buttons.length; j += 1) {
				buttons[j].disabled = false;
			}
		}
	});
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', vwvReady);
	} else {
		vwvReady();
	}
}());
