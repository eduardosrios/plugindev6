/* global vwvGates */
( function () {
	'use strict';

	function vwvInitialize( root ) {
		if ( root.getAttribute( 'data-vwv-ready' ) === '1' ) {
			return;
		}
		root.setAttribute( 'data-vwv-ready', '1' );
		root.addEventListener( 'click', function ( event ) {
			var button = event.target.closest( '[data-vwv-gate-next]' ), catalog, status, data, request;
			if ( ! button || ! root.contains( button ) || button.disabled ) {
				return;
			}
			catalog = button.closest( '[data-vwv-gate-catalog]' );
			status = catalog.querySelector( '[role="status"]' );
			data = new FormData();
			data.append( 'action', 'vwv_gates' );
			data.append( 'operation', catalog.getAttribute( 'data-vwv-gate-catalog' ) );
			data.append( '_wpnonce', vwvGates.nonce );
			data.append( 'revision', String( vwvGates.revision ) );
			data.append( 'page', button.getAttribute( 'data-vwv-gate-next' ) );
			button.disabled = true;
			request = new XMLHttpRequest();
			request.open( 'POST', vwvGates.url, true );
			request.timeout = 30000;
			function vwvFailed() {
				button.disabled = false;
				status.textContent = vwvGates.failed;
			}
			request.onerror = vwvFailed;
			request.ontimeout = vwvFailed;
			request.onload = function () {
				var response, seen = {}, choices = catalog.querySelector( '.vwv-gate-choices' );
				try {
					response = JSON.parse( request.responseText );
					if ( request.status !== 200 || response.success !== true || ! response.data || ! Array.isArray( response.data.items ) || response.data.items.length > 50 || typeof response.data.next !== 'number' || response.data.next < 0 || response.data.next > 100000 || Math.floor( response.data.next ) !== response.data.next ) {
						throw new Error( 'Invalid native catalog response' );
					}
					Array.prototype.forEach.call( choices.querySelectorAll( 'input' ), function ( input ) {
						seen[ input.value ] = true;
					} );
					response.data.items.forEach( function ( item ) {
						var label, input;
						if ( typeof item.id !== 'number' || item.id < 1 || Math.floor( item.id ) !== item.id || typeof item.title !== 'string' ) {
							throw new Error( 'Invalid native catalog item' );
						}
						if ( seen[ String( item.id ) ] ) {
							return;
						}
						seen[ String( item.id ) ] = true;
						label = document.createElement( 'label' );
						input = document.createElement( 'input' );
						input.type = 'checkbox';
						input.name = catalog.getAttribute( 'data-vwv-gate-catalog' ) === 'pages' ? 'private_pages[]' : 'files[]';
						input.value = String( item.id );
						label.appendChild( input );
						label.appendChild( document.createTextNode( ' ' + item.title ) );
						choices.appendChild( label );
					} );
					status.textContent = '';
					if ( response.data.next > 0 ) {
						button.setAttribute( 'data-vwv-gate-next', String( response.data.next ) );
						button.disabled = false;
					} else {
						button.remove();
					}
				} catch ( error ) {
					vwvFailed();
				}
			};
			request.send( data );
		} );
		Array.prototype.forEach.call( root.querySelectorAll( 'select[name="mode"]' ), function ( mode ) {
			function vwvProtocol() {
				var form = mode.closest( 'form' ), enterprise = mode.value === 'enterprise', help = root.querySelector( '[data-vwv-protocol-status]' );
				if ( help ) {
					help.textContent = enterprise ? vwvGates.enterprise : vwvGates.classic;
				}
				Array.prototype.forEach.call( form.querySelectorAll( '[name="project_id"], [name="expires_at"], [name="min_score"], [name="key_type"]' ), function ( input ) {
					input.setAttribute( 'aria-describedby', 'vwv-gate-protocol-help' );
					input.readOnly = ! enterprise;
					if ( input.name === 'key_type' && ! enterprise ) {
						input.value = 'checkbox';
					}
				} );
			}
			mode.addEventListener( 'change', vwvProtocol );
			vwvProtocol();
		} );
	}

	function vwvStart() {
		Array.prototype.forEach.call( document.querySelectorAll( '.vwv-gates' ), vwvInitialize );
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', vwvStart );
	} else {
		vwvStart();
	}
}() );
