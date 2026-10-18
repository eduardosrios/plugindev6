<?php
/**
 * Authorized private template editing and saved-definition previews.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes the existing template engine without changing file access.
 *
 * @since 1.0.0
 */
final class VWV_Template_UI {

	/**
	 * Current request preparation, bound to the actual actor and native session.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_prepared = null;

	/**
	 * Registers only authenticated native POST handlers.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'admin_post_vwv_template_clone', array( __CLASS__, 'vwv_clone' ) );
		add_action( 'admin_post_vwv_template_save', array( __CLASS__, 'vwv_save' ) );
		add_action( 'admin_post_vwv_template_preview', array( __CLASS__, 'vwv_preview' ) );
	}

	/**
	 * Returns a safe customer error without disclosing private template text.
	 *
	 * @since 1.0.0
	 * @param string $code Error suffix.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_template_ui_' . $code, __( 'The template operation could not be completed. Check your permission and current values, then try again.', 'vaultweave' ) );
	}

	/**
	 * Binds private feedback to an authorized actual native account session.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Private transient key or unavailable session.
	 */
	private static function vwv_key() {
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		if ( $actor < 1 || '' === $session || ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) ) ) {
			return self::vwv_error( 'permission' );
		}
		return 'vwv_template_ui_' . $actor . '_' . hash( 'sha256', $session );
	}

	/**
	 * Parses a canonical positive browser integer without coercing arrays.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native or submitted value.
	 * @return int Zero on invalid input.
	 */
	private static function vwv_number( $value ) {
		if ( is_int( $value ) ) {
			return $value > 0 ? $value : 0;
		}
		if ( ! is_string( $value ) || ! preg_match( '/^[1-9][0-9]{0,14}$/D', $value ) ) {
			return 0;
		}
		return (int) $value;
	}

	/**
	 * Resolves an exact default or currently managed saved reference.
	 *
	 * @since 1.0.0
	 * @param mixed $value Submitted reference.
	 * @return array|WP_Error Safe reference, title and definition.
	 */
	private static function vwv_reference( $value ) {
		$defaults = VWV_Templates::vwv_defaults();
		if ( is_string( $value ) && isset( $defaults[ $value ] ) ) {
			return array(
				'reference'  => $value,
				'title'      => ucfirst( $defaults[ $value ]['kind'] ),
				'definition' => $defaults[ $value ],
			);
		}
		$id   = self::vwv_number( $value );
		$item = $id > 0 ? VWV_Templates::vwv_get( $id ) : self::vwv_error( 'reference' );
		return is_wp_error( $item ) ? $item : array(
			'reference'  => $id,
			'title'      => $item['title'],
			'definition' => $item['definition'],
		);
	}

	/**
	 * Applies the same nonce, identity and domain checks used by native POSTs.
	 *
	 * @since 1.0.0
	 * @param string $operation Clone, save or preview, selected by the server handler.
	 * @param array  $input Unslashed browser fields, never an authority context.
	 * @return array|WP_Error Actual safe outcome without rendered private content.
	 */
	public static function vwv_process( $operation, array $input ) {
		$key = self::vwv_key();
		if ( is_wp_error( $key ) || ! in_array( $operation, array( 'clone', 'save', 'preview' ), true ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( ! is_string( $input['_wpnonce'] ?? null ) || ! wp_verify_nonce( $input['_wpnonce'], 'vwv_template_' . $operation ) ) {
			return self::vwv_error( 'nonce' );
		}
		$fields = array( 'action', '_wpnonce', '_wp_http_referer', 'vwv_template' );
		$extras = array(
			'clone'   => array( 'vwv_title' ),
			'save'    => array( 'vwv_revision', 'vwv_content', 'vwv_accent', 'vwv_button_color', 'vwv_button_label', 'vwv_theme_override' ),
			'preview' => array( 'vwv_file' ),
		);
		if ( array_diff( array_keys( $input ), array_merge( $fields, $extras[ $operation ] ) ) ) {
			return self::vwv_error( 'input' );
		}
		$item = self::vwv_reference( $input['vwv_template'] ?? null );
		if ( is_wp_error( $item ) ) {
			return $item;
		}
		if ( 'clone' === $operation ) {
			$title  = $input['vwv_title'] ?? null;
			$result = is_string( $title ) && strlen( $title ) <= 160 ? VWV_Templates::vwv_clone( $item['reference'], $title ) : self::vwv_error( 'input' );
			return is_wp_error( $result ) ? $result : array(
				'message'  => __( 'Private template created.', 'vaultweave' ),
				'selected' => $result['id'],
			);
		}
		if ( 'preview' === $operation ) {
			$file = self::vwv_number( $input['vwv_file'] ?? null );
			if ( $file < 1 || 'vwv_file' !== get_post_type( $file ) ) {
				return self::vwv_error( 'file' );
			}
			$html = VWV_Templates::vwv_preview( $item['reference'], $file, array( __CLASS__, 'vwv_resolve' ) );
			return is_wp_error( $html ) ? $html : array(
				'message'  => __( 'Saved template preview prepared for your current access.', 'vaultweave' ),
				'selected' => $item['reference'],
				'preview'  => array(
					'reference' => $item['reference'],
					'file'      => $file,
				),
			);
		}
		$revision = self::vwv_number( $input['vwv_revision'] ?? null );
		$patch    = array();
		if ( ! is_int( $item['reference'] ) || $revision < 1 ) {
			return self::vwv_error( 'input' );
		}
		foreach ( array( 'content', 'accent', 'button_color', 'button_label' ) as $field ) {
			$value = $input[ 'vwv_' . $field ] ?? null;
			$limit = 'content' === $field ? 65536 : 160;
			if ( ! is_string( $value ) || strlen( $value ) > $limit ) {
				return self::vwv_error( 'input' );
			}
			$patch[ $field ] = $value;
		}
		if ( array_key_exists( 'vwv_theme_override', $input ) ) {
			if ( ! current_user_can( 'manage_vwv' ) || ! in_array( $input['vwv_theme_override'], array( '0', '1' ), true ) ) {
				return self::vwv_error( 'permission' );
			}
			$patch['theme_override'] = '1' === $input['vwv_theme_override'];
		}
		$result = VWV_Templates::vwv_update( $item['reference'], $patch, $revision );
		return is_wp_error( $result ) ? $result : array(
			'message'  => __( 'Template saved.', 'vaultweave' ),
			'selected' => $item['reference'],
		);
	}

	/**
	 * Supplies only actual current-viewer values and the controlled file route.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact preview file.
	 * @param int    $user Actual current viewer.
	 * @param string $kind Validated template surface.
	 * @return array|WP_Error Trusted engine resolver data, never request flags.
	 */
	public static function vwv_resolve( $file, $user, $kind ) {
		if ( get_current_user_id() !== $user || is_wp_error( self::vwv_key() ) || ! isset( VWV_Templates::vwv_defaults()[ 'builtin:' . $kind ] ) ) {
			return self::vwv_error( 'permission' );
		}
		$viewer = wp_get_current_user();
		return array(
			'url'            => VWV_Delivery::vwv_url( $file ),
			'recipient_name' => $viewer->display_name,
			'message'        => '',
		);
	}

	/**
	 * Handles the native clone action.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_clone() {
		self::vwv_handle( 'clone' );
	}

	/**
	 * Handles the native save action.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_save() {
		self::vwv_handle( 'save' );
	}

	/**
	 * Handles the native saved-preview action.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_preview() {
		self::vwv_handle( 'preview' );
	}

	/**
	 * Returns only bounded nonsecret recoverable editor fields.
	 *
	 * @since 1.0.0
	 * @param array $input Unslashed submitted values.
	 * @return array Safe bounded form state, escaped when rendered.
	 */
	private static function vwv_values( array $input ) {
		$values = array();
		foreach ( array( 'vwv_template', 'vwv_revision', 'vwv_title', 'vwv_content', 'vwv_accent', 'vwv_button_color', 'vwv_button_label', 'vwv_theme_override', 'vwv_file' ) as $field ) {
			$value = $input[ $field ] ?? null;
			if ( is_string( $value ) && strlen( $value ) <= ( 'vwv_content' === $field ? 65536 : 160 ) ) {
				$values[ $field ] = $value;
			}
		}
		return $values;
	}

	/**
	 * Performs authenticated POST/redirect/GET without caller-selected returns.
	 *
	 * @since 1.0.0
	 * @param string $operation Server-selected operation.
	 * @return void
	 */
	private static function vwv_handle( $operation ) {
		$key = self::vwv_key();
		if ( is_wp_error( $key ) || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'You cannot manage this template.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'vwv_template_' . $operation );
		$input    = wp_unslash( $_POST );
		$result   = self::vwv_process( $operation, $input );
		$feedback = is_wp_error( $result ) ? array(
			'error'   => true,
			'message' => $result->get_error_message(),
			'values'  => self::vwv_values( $input ),
		) : $result;
		set_transient( $key, $feedback, 120 );
		wp_safe_redirect( VWV_Admin::vwv_url( 'templates' ), 303 );
		exit;
	}

	/**
	 * Prepares one actor/session-scoped editor and genuine saved preview.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current request state or management denial.
	 */
	private static function vwv_prepare() {
		$key = self::vwv_key();
		if ( is_wp_error( $key ) ) {
			return $key;
		}
		if ( null !== self::$vwv_prepared ) {
			$current = self::vwv_reference( self::$vwv_prepared['item']['reference'] );
			return self::$vwv_prepared['key'] === $key && ! is_wp_error( $current ) && $current === self::$vwv_prepared['item'] ? self::$vwv_prepared : self::vwv_error( 'changed' );
		}
		$feedback = get_transient( $key );
		delete_transient( $key );
		$feedback = is_array( $feedback ) ? $feedback : array();
		$kind     = filter_input( INPUT_GET, 'vwv_kind', FILTER_UNSAFE_RAW );
		$kind     = is_string( $kind ) && isset( VWV_Templates::vwv_defaults()[ 'builtin:' . $kind ] ) ? $kind : 'page';
		$selected = $feedback['selected'] ?? ( $feedback['values']['vwv_template'] ?? null );
		if ( null === $selected ) {
			$selected = filter_input( INPUT_GET, 'vwv_template', FILTER_UNSAFE_RAW );
		}
		$item = null !== $selected ? self::vwv_reference( $selected ) : self::vwv_reference( 'builtin:' . $kind );
		if ( is_wp_error( $item ) ) {
			return $item;
		}
		$kind = $item['definition']['kind'];
		$page = self::vwv_number( filter_input( INPUT_GET, 'vwv_template_page', FILTER_UNSAFE_RAW ) );
		$list = VWV_Templates::vwv_list( $kind, $page > 0 && $page <= 10000 ? $page : 1 );
		if ( is_wp_error( $list ) ) {
			return $list;
		}
		$preview = '';
		if ( isset( $feedback['preview'] ) && is_array( $feedback['preview'] ) ) {
			$choice  = $feedback['preview'];
			$file    = self::vwv_number( $choice['file'] ?? null );
			$ref     = self::vwv_reference( $choice['reference'] ?? null );
			$preview = $file > 0 && ! is_wp_error( $ref ) && $ref['reference'] === $item['reference'] && 'vwv_file' === get_post_type( $file ) ? VWV_Templates::vwv_preview( $ref['reference'], $file, array( __CLASS__, 'vwv_resolve' ) ) : self::vwv_error( 'preview' );
		}
		self::$vwv_prepared = array(
			'key'      => $key,
			'item'     => $item,
			'list'     => $list,
			'feedback' => $feedback,
			'preview'  => $preview,
		);
		return self::$vwv_prepared;
	}

	/**
	 * Enqueues existing assets before the actual Templates screen body.
	 *
	 * Main calls this only on the actual Templates admin screen. The scroll
	 * dependency/controller are queued only for a genuine prepared preview.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_assets() {
		$state = self::vwv_prepare();
		if ( is_wp_error( $state ) ) {
			return;
		}
		wp_enqueue_style( 'vwv-templates', VWV_URL . 'assets/css/templates.css', array(), VWV_VERSION );
		if ( is_string( $state['preview'] ) && '' !== $state['preview'] ) {
			wp_enqueue_style( 'vwv-simplebar', VWV_URL . 'assets/vendor/simplebar/vwv-simplebar.css', array(), VWV_VERSION );
			wp_enqueue_script( 'vwv-simplebar', VWV_URL . 'assets/vendor/simplebar/vwv-simplebar.js', array( 'lodash' ), VWV_VERSION, true );
			wp_enqueue_script( 'vwv-templates', VWV_URL . 'assets/js/templates.js', array( 'vwv-simplebar' ), VWV_VERSION, true );
		}
	}

	/**
	 * Returns an exact native form with an operation-bound nonce.
	 *
	 * @since 1.0.0
	 * @param string     $operation Server-defined clone, save or preview.
	 * @param int|string $reference Exact authorized template reference.
	 * @return string Safe opening form and fields.
	 */
	private static function vwv_form( $operation, $reference ) {
		return '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_template_' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_template" value="' . esc_attr( $reference ) . '">' . wp_nonce_field( 'vwv_template_' . $operation, '_wpnonce', true, false );
	}

	/**
	 * Builds a labeled text control using native HTML semantics.
	 *
	 * @since 1.0.0
	 * @param string $name Exact fixed field name.
	 * @param string $label Translated visible label.
	 * @param string $value Current escaped-at-output value.
	 * @param string $type Native text, color or number type.
	 * @return string Safe connected control.
	 */
	private static function vwv_field( $name, $label, $value, $type = 'text' ) {
		return '<div class="vwv-field"><label class="vwv-label" for="' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label><input class="vwv-control" id="' . esc_attr( $name ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '"' . ( 'number' === $type ? ' min="1" step="1"' : ' maxlength="160"' ) . ' required></div>';
	}

	/**
	 * Allows only the actual editor controls and safe engine preview markup.
	 *
	 * @since 1.0.0
	 * @return array Per-tag attributes for the main shell KSES boundary.
	 */
	public static function vwv_allowed_html() {
		$allowed             = wp_kses_allowed_html( 'post' );
		$allowed['form']     = array(
			'class'  => true,
			'method' => true,
			'action' => true,
		);
		$allowed['input']    = array_fill_keys( array( 'id', 'class', 'name', 'type', 'value', 'min', 'step', 'maxlength', 'required', 'aria-describedby' ), true );
		$allowed['textarea'] = array_fill_keys( array( 'id', 'class', 'name', 'rows', 'maxlength', 'required' ), true );
		$allowed['label']    = array(
			'class' => true,
			'for'   => true,
		);
		$allowed['select']   = array_fill_keys( array( 'id', 'class', 'name', 'aria-describedby' ), true );
		$allowed['option']   = array(
			'value'    => true,
			'selected' => true,
		);
		$allowed['button']   = array(
			'type'          => true,
			'class'         => true,
			'id'            => true,
			'disabled'      => true,
			'aria-controls' => true,
		);
		$allowed['div']      = array_merge( $allowed['div'] ?? array(), array_fill_keys( array( 'role', 'tabindex', 'aria-label', 'data-vwv-scroll-native', 'data-vwv-scroll-enhanced' ), true ) );
		$allowed['p']        = array_merge( $allowed['p'] ?? array(), array_fill_keys( array( 'data-vwv-scroll-status', 'data-vwv-token-inserted', 'data-vwv-token-limit' ), true ) );
		return $allowed;
	}

	/**
	 * Renders useful owned editing controls inside the main's existing shell.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Escaped safe fragment or nondisclosing denial.
	 */
	public static function vwv_render() {
		$state = self::vwv_prepare();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$item       = $state['item'];
		$definition = $item['definition'];
		$values     = $state['feedback']['values'] ?? array();
		if ( is_string( $state['preview'] ) && '' !== $state['preview'] ) {
			$choice           = $state['feedback']['preview'];
			$state['preview'] = VWV_Templates::vwv_preview( $item['reference'], $choice['file'], array( __CLASS__, 'vwv_resolve' ) );
		}
		$html = '<section class="vwv-panel"><h3>' . esc_html__( 'Reusable templates', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Clone a default or your authorized saved template. Edit the private copy, then preview its saved content using your current access to a real file.', 'vaultweave' ) . '</p>';
		if ( is_string( $state['feedback']['message'] ?? null ) ) {
			$html .= '<div class="vwv-notice ' . ( ! empty( $state['feedback']['error'] ) ? 'vwv-notice-error' : 'vwv-notice-success' ) . '" role="status"><p>' . esc_html( $state['feedback']['message'] ) . '</p></div>';
		}
		$html .= '<nav aria-label="' . esc_attr__( 'Template surfaces', 'vaultweave' ) . '">';
		foreach ( VWV_Templates::vwv_defaults() as $reference => $default ) {
			$html .= '<a class="vwv-button vwv-button-secondary" href="' . esc_url( VWV_Admin::vwv_url( 'templates', array( 'vwv_kind' => $default['kind'] ) ) ) . '">' . esc_html( ucfirst( $default['kind'] ) ) . '</a> ';
		}
		$html .= '</nav><h4>' . esc_html__( 'Clone this template', 'vaultweave' ) . ': ' . esc_html( $item['title'] ) . '</h4>' . self::vwv_form( 'clone', $item['reference'] ) . self::vwv_field( 'vwv_title', __( 'New private template name', 'vaultweave' ), $values['vwv_title'] ?? '' ) . '<p><button class="vwv-button" type="submit">' . esc_html__( 'Create private copy', 'vaultweave' ) . '</button></p></form>';
		if ( is_int( $item['reference'] ) ) {
			$html .= '<h4>' . esc_html__( 'Edit private template', 'vaultweave' ) . '</h4>' . self::vwv_form( 'save', $item['reference'] ) . '<input type="hidden" name="vwv_revision" value="' . esc_attr( $definition['revision'] ) . '"><p class="vwv-help">' . esc_html__( 'Save before previewing. If another edit won, review the current content before saving again.', 'vaultweave' ) . '</p><div class="vwv-field"><label class="vwv-label" for="vwv_content">' . esc_html__( 'Template content', 'vaultweave' ) . '</label><textarea class="vwv-control" id="vwv_content" name="vwv_content" rows="12" maxlength="65536" required>' . esc_textarea( $values['vwv_content'] ?? $definition['content'] ) . '</textarea></div>';
			$html .= '<div class="vwv-field"><label class="vwv-label" for="vwv-template-token">' . esc_html__( 'Field token', 'vaultweave' ) . '</label><select class="vwv-control" id="vwv-template-token" aria-describedby="vwv-template-token-help"><option value="">' . esc_html__( 'Choose a field token', 'vaultweave' ) . '</option>';
			foreach ( VWV_Templates::vwv_tokens( $definition['kind'] ) as $token => $description ) {
				$html .= '<option value="' . esc_attr( '{{' . $token . '}}' ) . '">' . esc_html( '{{' . $token . '}} — ' . $description ) . '</option>';
			}
			$html .= '</select><p class="vwv-help" id="vwv-template-token-help">' . esc_html__( 'Place the cursor or select text in Template content, choose a field token, then insert it. You can also type the documented tokens below.', 'vaultweave' ) . '</p><button class="vwv-button vwv-button-secondary" id="vwv-template-token-insert" type="button" aria-controls="vwv_content" disabled>' . esc_html__( 'Insert token', 'vaultweave' ) . '</button><p class="vwv-help" id="vwv-template-token-status" role="status" data-vwv-token-inserted="' . esc_attr__( 'Token inserted. Save the template to keep this change.', 'vaultweave' ) . '" data-vwv-token-limit="' . esc_attr__( 'The token would exceed the content limit. Shorten the content or select text to replace.', 'vaultweave' ) . '"></p></div>';
			foreach ( array(
				'accent'       => __( 'Accent color', 'vaultweave' ),
				'button_color' => __( 'Button color', 'vaultweave' ),
				'button_label' => __( 'Button label', 'vaultweave' ),
			) as $field => $label ) {
				if ( 'button_label' === $field ) {
					$html .= self::vwv_field( 'vwv_' . $field, $label, $values[ 'vwv_' . $field ] ?? $definition[ $field ] );
				} else {
					$html .= '<div class="vwv-field"><label class="vwv-label" for="vwv_' . esc_attr( $field ) . '">' . esc_html( $label ) . '</label><input class="vwv-control" id="vwv_' . esc_attr( $field ) . '" name="vwv_' . esc_attr( $field ) . '" type="text" maxlength="7" aria-describedby="vwv-template-color-help" value="' . esc_attr( $values[ 'vwv_' . $field ] ?? $definition[ $field ] ) . '"></div>';
				}
			}
			$html .= '<p class="vwv-help" id="vwv-template-color-help">' . esc_html__( 'Use a six-digit hex color such as #1047DC. Leave either color blank to use #1047DC.', 'vaultweave' ) . '</p>';
			if ( current_user_can( 'manage_vwv' ) ) {
				$override = isset( $values['vwv_theme_override'] ) && in_array( $values['vwv_theme_override'], array( '0', '1' ), true ) ? '1' === $values['vwv_theme_override'] : $definition['theme_override'];
				$html    .= '<div class="vwv-field"><label class="vwv-label" for="vwv_theme_override">' . esc_html__( 'Active theme HTML override', 'vaultweave' ) . '</label><select class="vwv-control" id="vwv_theme_override" name="vwv_theme_override"><option value="0"' . selected( $override, false, false ) . '>' . esc_html__( 'Use saved content', 'vaultweave' ) . '</option><option value="1"' . selected( $override, true, false ) . '>' . esc_html__( 'Use the reviewed active-theme override', 'vaultweave' ) . '</option></select><p class="vwv-help">' . esc_html__( 'The active theme must provide a valid vaultweave/templates/{surface}.html file. Missing or unsafe overrides fail closed.', 'vaultweave' ) . '</p></div>';
			} elseif ( $definition['theme_override'] ) {
				$html .= '<p class="vwv-help">' . esc_html__( 'This template uses the active theme override. A manager must change that setting before saved content controls the preview.', 'vaultweave' ) . '</p>';
			}
			if ( ! empty( $state['feedback']['error'] ) ) {
				$html .= '<details><summary>' . esc_html__( 'Review current saved content before replacing it', 'vaultweave' ) . '</summary><pre>' . esc_html( $definition['content'] ) . '</pre></details>';
			}
			$html .= '<p><button class="vwv-button" type="submit">' . esc_html__( 'Save template', 'vaultweave' ) . '</button></p></form>';
		} else {
			$html .= '<p class="vwv-help">' . esc_html__( 'Defaults are immutable. Create a private copy to edit content, colors or the button label.', 'vaultweave' ) . '</p>';
		}
		$html .= '<h4>' . esc_html__( 'Allowed field tokens', 'vaultweave' ) . '</h4><ul>';
		foreach ( VWV_Templates::vwv_tokens( $definition['kind'] ) as $token => $description ) {
			$html .= '<li><code>' . esc_html( '{{' . $token . '}}' ) . '</code> — ' . esc_html( $description ) . '</li>';
		}
		$html .= '</ul><h4>' . esc_html__( 'Preview saved template', 'vaultweave' ) . '</h4>' . self::vwv_form( 'preview', $item['reference'] ) . self::vwv_field( 'vwv_file', __( 'Current file ID', 'vaultweave' ), $values['vwv_file'] ?? '', 'number' ) . '<p class="vwv-help">' . esc_html__( 'The preview uses your current account and current file permissions. It does not issue a link or bypass a password, payment or other access requirement.', 'vaultweave' ) . '</p><p><button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Preview saved template', 'vaultweave' ) . '</button></p></form>';
		if ( is_wp_error( $state['preview'] ) ) {
			$html .= '<div class="vwv-notice vwv-notice-error" role="status"><p>' . esc_html( $state['preview']->get_error_message() ) . '</p></div>';
		} else {
			$html .= $state['preview'];
		}
		$html .= '<h4>' . esc_html__( 'Saved private templates', 'vaultweave' ) . '</h4><ul>';
		foreach ( $state['list']['items'] as $saved ) {
			$html .= '<li><a href="' . esc_url( VWV_Admin::vwv_url( 'templates', array( 'vwv_template' => $saved['id'] ) ) ) . '">' . esc_html( $saved['title'] ) . '</a></li>';
		}
		$html .= '</ul>';
		if ( $state['list']['page'] > 1 ) {
			$html .= '<a class="vwv-button vwv-button-secondary" href="' . esc_url(
				VWV_Admin::vwv_url(
					'templates',
					array(
						'vwv_kind'          => $definition['kind'],
						'vwv_template_page' => $state['list']['page'] - 1,
					)
				)
			) . '">' . esc_html__( 'Previous templates', 'vaultweave' ) . '</a> ';
		}
		if ( $state['list']['page'] < $state['list']['pages'] ) {
			$html .= '<a class="vwv-button vwv-button-secondary" href="' . esc_url(
				VWV_Admin::vwv_url(
					'templates',
					array(
						'vwv_kind'          => $definition['kind'],
						'vwv_template_page' => $state['list']['page'] + 1,
					)
				)
			) . '">' . esc_html__( 'Next templates', 'vaultweave' ) . '</a>';
		}
		$html .= '<p class="vwv-help">' . esc_html__( 'Templates change presentation only. File access and actual workflow assignments are managed separately.', 'vaultweave' ) . '</p></section>';
		return wp_kses( $html, self::vwv_allowed_html() );
	}
}
