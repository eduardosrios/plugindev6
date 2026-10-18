<?php
/**
 * Native purchase/payment setup and private server-priced checkout controls.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Uses native domains and main-owned authority bridges without a new store.
 *
 * @since 1.0.0
 */
final class VWV_Commerce_UI {

	/**
	 * Detached native forms avoid nesting inside the existing file editor.
	 *
	 * @var array
	 */
	private static $vwv_forms = array();

	/**
	 * Unique instance identifiers, including hidden fields without repeated IDs.
	 *
	 * @var int
	 */
	private static $vwv_instance = 0;

	/**
	 * Registers inert native hooks/assets/routes; never enables or charges.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		wp_register_style( 'vwv-commerce', VWV_URL . 'assets/css/commerce.css', array(), VWV_VERSION );
		wp_register_script( 'vwv-commerce', VWV_URL . 'assets/js/commerce.js', array(), VWV_VERSION, true );
		wp_localize_script(
			'vwv-commerce',
			'vwvCommerce',
			array(
				'unavailable' => __( 'Payment could not be completed. Recover the existing payment before starting another.', 'vaultweave' ),
				'cancelled'   => __( 'Checkout was cancelled. No browser event grants access; check an existing payment before retrying.', 'vaultweave' ),
				'paid'        => __( 'The server verified the payment and protected access result. Open protected access below; other file requirements still apply.', 'vaultweave' ),
				'pending'     => __( 'The outcome is not complete. Use Recover payment with the same receipt.', 'vaultweave' ),
			)
		);
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_admin' ) );
		add_action( 'vwv_admin_file_integrations', array( __CLASS__, 'vwv_file' ) );
		add_action( 'admin_footer', array( __CLASS__, 'vwv_footer' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_warning' ) );
		add_action( 'admin_post_vwv_commerce', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_vwv_commerce_checkout', array( __CLASS__, 'vwv_host' ) );
		add_action( 'admin_post_nopriv_vwv_commerce_checkout', array( __CLASS__, 'vwv_host' ) );
		add_shortcode( 'vaultweave_checkout', array( __CLASS__, 'vwv_shortcode' ) );
		add_action( 'rest_api_init', array( __CLASS__, 'vwv_routes' ) );
	}

	/**
	 * Returns a safe control failure without request/provider/private contents.
	 *
	 * @since 1.0.0
	 * @param string $code Error identity.
	 * @return WP_Error Safe error.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_commerce_ui_' . $code, __( 'This payment action is unavailable. Reload and check the current account, permissions, setup and payment outcome.', 'vaultweave' ) );
	}

	/**
	 * Uses actual native signed-in identity, never a submitted user ID.
	 *
	 * @since 1.0.0
	 * @return int|WP_Error Actual account or denial.
	 */
	private static function vwv_actor() {
		$subject = VWV_Commerce_Runtime::vwv_subject();
		return is_wp_error( $subject ) ? $subject : $subject['user'];
	}

	/**
	 * Checks actual current file-management capabilities and typed ownership.
	 *
	 * @since 1.0.0
	 * @param int $file Protected native file ID.
	 * @return true|WP_Error Current management or denial.
	 */
	private static function vwv_owned( $file ) {
		$actor  = self::vwv_actor();
		$record = is_int( $file ) && $file > 0 ? VWV_Store::vwv_record( $file ) : null;
		return ! is_wp_error( $actor ) && is_array( $record ) && 'protected' === ( $record['status'] ?? null ) && ( current_user_can( 'manage_vwv' ) || ( current_user_can( 'manage_own_vwv' ) && ( $record['owner'] ?? null ) === $actor ) ) ? true : self::vwv_error( 'owner' );
	}

	/**
	 * Returns the explicit renderer HTML contract for core sanitization.
	 *
	 * @since 1.0.0
	 * @return array Exact authored elements and attributes.
	 */
	public static function vwv_allowed_html() {
		return array(
			'section' => array(
				'class'      => true,
				'aria-label' => true,
			),
			'div'     => array(
				'class'             => true,
				'id'                => true,
				'data-vwv-checkout' => true,
				'data-file'         => true,
				'data-request'      => true,
				'data-endpoint'     => true,
				'data-nonce'        => true,
				'data-result'       => true,
				'data-status'       => true,
				'data-recover'      => true,
				'data-buttons'      => true,
				'data-receipt'      => true,
			),
			'h2'      => array(),
			'h3'      => array(),
			'p'       => array(
				'class'       => true,
				'role'        => true,
				'aria-live'   => true,
				'data-status' => true,
			),
			'label'   => array( 'for' => true ),
			'span'    => array( 'class' => true ),
			'strong'  => array(),
			'code'    => array(),
			'a'       => array(
				'href'  => true,
				'class' => true,
				'rel'   => true,
			),
			'form'    => array(
				'id'          => true,
				'method'      => true,
				'action'      => true,
				'class'       => true,
				'data-result' => true,
			),
			'input'   => array(
				'id'           => true,
				'name'         => true,
				'value'        => true,
				'type'         => true,
				'form'         => true,
				'checked'      => true,
				'min'          => true,
				'max'          => true,
				'maxlength'    => true,
				'required'     => true,
				'autocomplete' => true,
				'data-receipt' => true,
			),
			'select'  => array(
				'id'   => true,
				'name' => true,
				'form' => true,
			),
			'option'  => array(
				'value'    => true,
				'selected' => true,
			),
			'button'  => array(
				'type'         => true,
				'form'         => true,
				'class'        => true,
				'data-recover' => true,
				'data-receipt' => true,
			),
		);
	}

	/**
	 * Creates form-associated controls backed by a detached footer form.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact native operation.
	 * @param int    $revision Current Admission revision.
	 * @return string Unique native form ID.
	 */
	private static function vwv_form( $operation, $revision ) {
		$id                     = 'vwv-commerce-form-' . ( ++self::$vwv_instance );
		self::$vwv_forms[ $id ] = array(
			'operation' => $operation,
			'revision'  => $revision,
		);
		return $id;
	}

	/**
	 * Renders a labeled exact input bound to a scoped detached native form.
	 *
	 * @since 1.0.0
	 * @param string $form Scoped form ID.
	 * @param string $name Exact input key.
	 * @param string $label Localized customer label.
	 * @param string $value Current nonsecret value; secrets always empty.
	 * @param string $type Native field type.
	 * @return string Escaped form-associated input.
	 */
	private static function vwv_input( $form, $name, $label, $value = '', $type = 'text' ) {
		$id = $form . '-' . $name;
		if ( 'hidden' === $type ) {
			return '<input type="hidden" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		return '<div class="vwv-commerce-field"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><input form="' . esc_attr( $form ) . '" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '"' . ( 'checkbox' === $type ? ' checked="checked"' : '' ) . ( 'password' === $type ? ' autocomplete="new-password"' : '' ) . '></div>';
	}

	/**
	 * Produces a labeled switch with an explicit unchecked Off value.
	 *
	 * @since 1.0.0
	 * @param string $form Form ID.
	 * @param string $name Exact field.
	 * @param string $label Customer label.
	 * @param bool   $on Current switch.
	 * @return string Safe native checkbox.
	 */
	private static function vwv_switch( $form, $name, $label, $on ) {
		$id = $form . '-' . $name;
		return '<div class="vwv-commerce-field"><input type="hidden" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name ) . '" value="0"><label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name ) . '" value="1"' . checked( $on, true, false ) . '> ' . esc_html( $label ) . '</label></div>';
	}

	/**
	 * Shows setup on the existing Integrations screen without a new menu.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_admin() {
		echo wp_kses( self::vwv_render(), self::vwv_allowed_html() );
	}

	/**
	 * Renders safe current setup and actual native configuration actions.
	 *
	 * @since 1.0.0
	 * @return string Escaped functional forms or explicit current failure.
	 */
	public static function vwv_render() {
		if ( is_wp_error( self::vwv_actor() ) || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return '';
		}
		$state  = VWV_Admission::vwv_read();
		$wc     = is_wp_error( $state ) ? $state : VWV_Commerce::vwv_config_state( $state );
		$pp     = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_config_state( $state );
		$status = VWV_Commerce_Runtime::vwv_status();
		if ( is_wp_error( $wc ) || is_wp_error( $pp ) || is_wp_error( $status ) ) {
			return '<p class="vwv-commerce-error">' . esc_html__( 'Current payment setup could not be read. Existing paid restrictions remain in force.', 'vaultweave' ) . '</p>';
		}
		wp_enqueue_style( 'vwv-commerce' );
		$wc_form   = self::vwv_form( 'wc_enable', $state['revision'] );
		$pp_form   = self::vwv_form( 'pp_save', $state['revision'] );
		$pp_switch = self::vwv_form( 'pp_enable', $state['revision'] );
		$html      = '<section class="vwv-commerce" aria-label="' . esc_attr__( 'Purchase and payment access', 'vaultweave' ) . '"><h2>' . esc_html__( 'Purchase and payment access', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Paid access keeps every other file rule, password, terms and verification requirement. Turning an integration Off does not remove its file assignments.', 'vaultweave' ) . '</p><h3>' . esc_html__( 'WooCommerce purchases', 'vaultweave' ) . '</h3>';
		$html     .= self::vwv_switch( $wc_form, 'enabled', __( 'Enable current WooCommerce purchase checks', 'vaultweave' ), $wc['enabled'] );
		$html     .= '<button type="submit" form="' . esc_attr( $wc_form ) . '">' . esc_html__( 'Save purchase switch', 'vaultweave' ) . '</button><p>' . esc_html__( 'A compatible active WooCommerce installation and genuine paid customer orders are required. No order is created here.', 'vaultweave' ) . '</p><h3>' . esc_html__( 'PayPal', 'vaultweave' ) . '</h3><p>' . esc_html( self::vwv_status_label( $status['status'] ) ) . '</p>';
		$html     .= self::vwv_switch( $pp_switch, 'enabled', __( 'Enable PayPal paid-file access', 'vaultweave' ), $pp['enabled'] ) . '<button type="submit" form="' . esc_attr( $pp_switch ) . '">' . esc_html__( 'Save PayPal switch', 'vaultweave' ) . '</button>' . self::vwv_input( $pp_form, 'enabled', '', $pp['enabled'] ? '1' : '0', 'hidden' );
		$html     .= '<label for="' . esc_attr( $pp_form . '-environment' ) . '">' . esc_html__( 'Environment', 'vaultweave' ) . '</label><select form="' . esc_attr( $pp_form ) . '" id="' . esc_attr( $pp_form . '-environment' ) . '" name="environment"><option value="sandbox"' . selected( $pp['environment'], 'sandbox', false ) . '>' . esc_html__( 'Sandbox', 'vaultweave' ) . '</option><option value="live"' . selected( $pp['environment'], 'live', false ) . '>' . esc_html__( 'Live', 'vaultweave' ) . '</option></select>';
		$html     .= self::vwv_input( $pp_form, 'merchant', __( 'Merchant ID', 'vaultweave' ), $pp['merchant'] );
		$html     .= self::vwv_input( $pp_form, 'webhook', __( 'Webhook ID', 'vaultweave' ), $pp['webhook'] );
		$html     .= self::vwv_input( $pp_form, 'client_id', __( 'Client ID — enter only to replace credentials', 'vaultweave' ) );
		$html     .= self::vwv_input( $pp_form, 'secret', __( 'Secret — blank keeps current credentials', 'vaultweave' ), '', 'password' );
		$html     .= '<p>' . esc_html__( 'Replacing credentials requires both fields. Secrets are never refilled. Losing the WordPress authentication salts requires reconfiguration. Historical and uncertain payment references prevent credential removal.', 'vaultweave' ) . '</p><button type="submit" form="' . esc_attr( $pp_form ) . '">' . esc_html__( 'Save PayPal setup', 'vaultweave' ) . '</button>';
		$html     .= self::vwv_input( $pp_form, 'expected', '', $pp['revision'], 'hidden' );
		$remove    = self::vwv_form( 'credentials_remove', $state['revision'] );
		$catalog   = VWV_Commerce_Runtime::vwv_credential_catalog();
		$html     .= '<label for="' . esc_attr( $remove . '-generation' ) . '">' . esc_html__( 'Unreferenced credential generation to remove', 'vaultweave' ) . '</label><select id="' . esc_attr( $remove . '-generation' ) . '" form="' . esc_attr( $remove ) . '" name="generation">';
		foreach ( is_array( $catalog ) ? $catalog : array() as $generation ) {
			$html .= '<option value="' . esc_attr( $generation['generation'] ) . '">' . esc_html( $generation['environment'] . ' ' . $generation['generation'] . ( $generation['current'] ? ' ' . __( '(current — retained)', 'vaultweave' ) : '' ) ) . '</option>';
		}
		$html .= '</select><button type="submit" form="' . esc_attr( $remove ) . '">' . esc_html__( 'Remove unreferenced credentials', 'vaultweave' ) . '</button><p>' . esc_html__( 'The currently selected generation cannot be removed. Configure a replacement first; referenced or uncertain historical credentials are retained.', 'vaultweave' ) . '</p>';
		$html .= '<h3>' . esc_html__( 'Assign several protected files', 'vaultweave' ) . '</h3>' . self::vwv_assignment( 0, $state ) . '</section>';
		return $html;
	}

	/**
	 * Renders actual per-file controls on the existing integration hook.
	 *
	 * @since 1.0.0
	 * @param int $file Native editor file.
	 * @return void
	 */
	public static function vwv_file( $file ) {
		if ( true !== self::vwv_owned( $file ) ) {
			return;
		}
		$state = VWV_Admission::vwv_read();
		if ( ! is_wp_error( $state ) ) {
			wp_enqueue_style( 'vwv-commerce' );
			echo wp_kses( '<section class="vwv-commerce"><h3>' . esc_html__( 'Purchase and payment access', 'vaultweave' ) . '</h3>' . self::vwv_assignment( $file, $state ) . '</section>', self::vwv_allowed_html() );
		}
	}

	/**
	 * Builds bounded current single/bulk mapping forms using native rule schemas.
	 *
	 * @since 1.0.0
	 * @param int   $file Current file, zero for explicit bulk IDs.
	 * @param array $state Exact current state.
	 * @return string Functional native controls without nested forms.
	 */
	private static function vwv_assignment( $file, array $state ) {
		$wc = $file ? VWV_Commerce::vwv_assignments( $state, $file ) : array();
		$pp = $file ? VWV_PayPal::vwv_offer_state( $state, $file ) : array();
		if ( is_wp_error( $wc ) || is_wp_error( $pp ) ) {
			return '<p>' . esc_html__( 'Existing assignments are malformed; no mapping was changed.', 'vaultweave' ) . '</p>';
		}
		$wf    = self::vwv_form( 'wc_assign', $state['revision'] );
		$pf    = self::vwv_form( 'pp_assign', $state['revision'] );
		$rule  = $wc['rule'] ?? array(
			'products'       => array(),
			'variations'     => array(),
			'expires_after'  => 0,
			'count'          => 0,
			'reset_later'    => false,
			'saved_order_ip' => false,
		);
		$offer = $pp['offer'] ?? array(
			'currency'      => 'USD',
			'value'         => '',
			'item'          => '',
			'expires_after' => 0,
			'count'         => 0,
			'revoke_refund' => true,
		);
		$html  = '<p>' . esc_html__( 'The existing audience and inherited access rules remain authoritative. Clearing fields does not remove an assignment; use its explicit removal switch.', 'vaultweave' ) . '</p>';
		foreach ( array( $wf, $pf ) as $form ) {
			$html .= self::vwv_input( $form, 'files', __( 'Protected file IDs, comma separated; at most 100', 'vaultweave' ), $file ? (string) $file : '' );
		}
		$html .= self::vwv_input( $wf, 'products', __( 'WooCommerce parent product IDs', 'vaultweave' ), implode( ',', $rule['products'] ) );
		$html .= self::vwv_input( $wf, 'variations', __( 'Exact variation IDs', 'vaultweave' ), implode( ',', $rule['variations'] ) );
		$html .= self::vwv_input( $wf, 'expires_after', __( 'Purchase expiry in seconds; 0 means unlimited', 'vaultweave' ), (string) $rule['expires_after'], 'number' );
		$html .= self::vwv_input( $wf, 'count', __( 'Purchase download count; 0 means unlimited', 'vaultweave' ), (string) $rule['count'], 'number' );
		$html .= self::vwv_switch( $wf, 'reset_later', __( 'Reset allowance after a later qualifying purchase', 'vaultweave' ), $rule['reset_later'] );
		$html .= self::vwv_switch( $wf, 'saved_order_ip', __( 'Require the saved native order IP', 'vaultweave' ), $rule['saved_order_ip'] );
		$html .= self::vwv_switch( $wf, 'remove', __( 'Explicitly remove WooCommerce assignment', 'vaultweave' ), false );
		$html .= '<button type="submit" form="' . esc_attr( $wf ) . '">' . esc_html__( 'Save purchase assignments', 'vaultweave' ) . '</button>';
		foreach ( array(
			'currency'      => __( 'PayPal currency', 'vaultweave' ),
			'value'         => __( 'Exact decimal price', 'vaultweave' ),
			'item'          => __( 'PayPal item reference', 'vaultweave' ),
			'expires_after' => __( 'Payment expiry in seconds; 0 means unlimited', 'vaultweave' ),
			'count'         => __( 'Payment download count; 0 means unlimited', 'vaultweave' ),
		) as $key => $label ) {
			$html .= self::vwv_input( $pf, $key, $label, (string) $offer[ $key ] );
		}
		$html .= self::vwv_switch( $pf, 'revoke_refund', __( 'Revoke access after a refund', 'vaultweave' ), $offer['revoke_refund'] );
		$html .= self::vwv_switch( $pf, 'remove', __( 'Explicitly remove PayPal offer', 'vaultweave' ), false );
		return $html . '<button type="submit" form="' . esc_attr( $pf ) . '">' . esc_html__( 'Save payment offers', 'vaultweave' ) . '</button>';
	}

	/**
	 * Outputs only the queued detached forms, with no repeated nonce/referer IDs.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_footer() {
		foreach ( self::$vwv_forms as $id => $form ) {
			$html = '<form id="' . esc_attr( $id ) . '" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_commerce"><input type="hidden" name="operation" value="' . esc_attr( $form['operation'] ) . '"><input type="hidden" name="revision" value="' . esc_attr( (string) $form['revision'] ) . '"><input type="hidden" name="nonce" value="' . esc_attr( wp_create_nonce( 'vwv_commerce_' . $form['operation'] ) ) . '"></form>';
			echo wp_kses( $html, self::vwv_allowed_html() );
		}
		self::$vwv_forms = array();
	}

	/**
	 * Parses bounded native nonnegative integer input without coercion/overflow.
	 *
	 * @since 1.0.0
	 * @param mixed $value Exact native scalar string.
	 * @return int|WP_Error Valid integer or denial.
	 */
	private static function vwv_integer( $value ) {
		if ( ! is_string( $value ) || 1 !== preg_match( '/^(0|[1-9][0-9]{0,9})$/D', $value ) || (float) $value > 2147483647 ) {
			return self::vwv_error( 'integer' );
		}
		return (int) $value;
	}

	/**
	 * Parses explicit positive identifier lists with no silent truncation.
	 *
	 * @since 1.0.0
	 * @param string $value Comma-separated native IDs.
	 * @param int    $maximum Bound.
	 * @return array|WP_Error Typed list or denial.
	 */
	private static function vwv_ids( $value, $maximum ) {
		if ( ! is_string( $value ) || strlen( $value ) > 2048 ) {
			return self::vwv_error( 'ids' );
		}
		if ( '' === trim( $value ) ) {
			return array();
		}
		$parts = explode( ',', $value );
		$ids   = array();
		if ( count( $parts ) > $maximum ) {
			return self::vwv_error( 'ids' );
		}
		foreach ( $parts as $part ) {
			$id = self::vwv_integer( trim( $part ) );
			if ( is_wp_error( $id ) || $id < 1 || in_array( $id, $ids, true ) ) {
				return self::vwv_error( 'ids' );
			}
			$ids[] = $id;
		}
		return $ids;
	}

	/**
	 * Executes exact operation fields after a genuine native nonce and revision.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact native management operation.
	 * @param array  $input Unslashed scalar native values, secret bytes preserved.
	 * @return array|WP_Error Safe saved status or denial.
	 */
	public static function vwv_submit( $operation, array $input ) {
		$fields = array(
			'wc_enable'          => array( 'enabled' ),
			'pp_enable'          => array( 'enabled' ),
			'pp_save'            => array( 'enabled', 'environment', 'merchant', 'webhook', 'client_id', 'secret', 'expected' ),
			'credentials_remove' => array( 'generation' ),
			'wc_assign'          => array( 'files', 'products', 'variations', 'expires_after', 'count', 'reset_later', 'saved_order_ip', 'remove' ),
			'pp_assign'          => array( 'files', 'currency', 'value', 'item', 'expires_after', 'count', 'revoke_refund', 'remove' ),
		);
		if ( is_wp_error( self::vwv_actor() ) || ! is_string( $operation ) || ! isset( $fields[ $operation ] ) || array_diff( array_keys( $input ), array_merge( $fields[ $operation ], array( 'nonce', 'revision' ) ) ) || ! is_string( $input['nonce'] ?? null ) || ! wp_verify_nonce( $input['nonce'], 'vwv_commerce_' . $operation ) ) {
			return self::vwv_error( 'request' );
		}
		foreach ( $input as $value ) {
			if ( ! is_string( $value ) || strlen( $value ) > 4096 ) {
				return self::vwv_error( 'input' );
			}
		}
		$revision = self::vwv_integer( $input['revision'] ?? null );
		$state    = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || is_wp_error( $revision ) || $state['revision'] !== $revision ) {
			return self::vwv_error( 'stale' );
		}
		if ( in_array( $operation, array( 'wc_enable', 'pp_enable' ), true ) ) {
			if ( ! in_array( $input['enabled'] ?? null, array( '0', '1' ), true ) ) {
				return self::vwv_error( 'switch' );
			}
			$result = 'wc_enable' === $operation ? VWV_Commerce::vwv_enable( '1' === $input['enabled'], $revision ) : VWV_PayPal::vwv_enable( '1' === $input['enabled'], $revision );
		} elseif ( 'pp_save' === $operation ) {
			if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) || ! in_array( $input['enabled'] ?? null, array( '0', '1' ), true ) ) {
				return self::vwv_error( 'permission' );
			}
			$config     = VWV_PayPal::vwv_config_state( $state );
			$generation = is_wp_error( $config ) ? $config : $config['credential_revision'];
			if ( '' !== ( $input['secret'] ?? '' ) || '' !== ( $input['client_id'] ?? '' ) ) {
				$generation = VWV_Commerce_Runtime::vwv_store_credentials( $input['environment'] ?? '', $input['client_id'] ?? '', $input['secret'] ?? '', $input['expected'] ?? null );
			}
			$result = is_wp_error( $generation ) ? $generation : VWV_Commerce_Runtime::vwv_configure(
				array(
					'enabled'             => '1' === $input['enabled'],
					'environment'         => $input['environment'] ?? '',
					'merchant'            => $input['merchant'] ?? '',
					'webhook'             => $input['webhook'] ?? '',
					'credential_revision' => $generation,
				),
				$input['expected'] ?? null
			);
		} elseif ( 'credentials_remove' === $operation ) {
			$result = VWV_Commerce_Runtime::vwv_remove_credentials( $input['generation'] ?? '', $revision );
		} else {
			$files = self::vwv_ids( $input['files'] ?? '', 100 );
			if ( is_wp_error( $files ) || ! $files || ! in_array( $input['remove'] ?? null, array( '0', '1' ), true ) ) {
				return self::vwv_error( 'files' );
			}
			$remove = '1' === $input['remove'];
			$rule   = array();
			if ( ! $remove ) {
				$rule = 'wc_assign' === $operation ? array(
					'products'       => self::vwv_ids( $input['products'] ?? '', 50 ),
					'variations'     => self::vwv_ids( $input['variations'] ?? '', 50 ),
					'reset_later'    => '1' === ( $input['reset_later'] ?? null ),
					'saved_order_ip' => '1' === ( $input['saved_order_ip'] ?? null ),
				) : array(
					'currency'      => $input['currency'] ?? '',
					'value'         => $input['value'] ?? '',
					'item'          => $input['item'] ?? '',
					'revoke_refund' => '1' === ( $input['revoke_refund'] ?? null ),
				);
				foreach ( array( 'expires_after', 'count' ) as $key ) {
					$rule[ $key ] = self::vwv_integer( $input[ $key ] ?? null );
				}
				foreach ( $rule as $value ) {
					if ( is_wp_error( $value ) ) {
						return $value;
					}
				}
				foreach ( 'wc_assign' === $operation ? array( 'reset_later', 'saved_order_ip' ) : array( 'revoke_refund' ) as $key ) {
					if ( ! in_array( $input[ $key ] ?? null, array( '0', '1' ), true ) ) {
						return self::vwv_error( 'switch' );
					}
				}
			}
			$changes = array();
			foreach ( $files as $file ) {
				if ( true !== self::vwv_owned( $file ) ) {
					return self::vwv_error( 'owner' );
				}
				$mapping = 'wc_assign' === $operation ? VWV_Commerce::vwv_assignments( $state, $file ) : VWV_PayPal::vwv_offer_state( $state, $file );
				if ( is_wp_error( $mapping ) ) {
					return $mapping;
				}
				$changes[] = array(
					'file'     => $file,
					'expected' => $mapping['revision'] ?? '',
					( 'wc_assign' === $operation ? 'rule' : 'offer' ) => $remove ? null : $rule,
				);
			}
			$result = 'wc_assign' === $operation ? VWV_Commerce::vwv_bulk( $changes ) : VWV_PayPal::vwv_bulk_offers( $changes );
		}
		return is_wp_error( $result ) ? $result : array( 'status' => 'saved' );
	}

	/**
	 * Handles the native POST with typed unslashed values and no secret redirect.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		if ( 'post' !== ( isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) {
			wp_die( esc_html__( 'Invalid payment request.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		if ( ! isset( $_POST['nonce'], $_POST['operation'] ) || ! is_string( $_POST['nonce'] ) || ! is_string( $_POST['operation'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['nonce'] ) ), 'vwv_commerce_' . sanitize_key( wp_unslash( $_POST['operation'] ) ) ) ) {
			wp_die( esc_html__( 'Invalid payment request.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$input = array();
		foreach ( $_POST as $key => $value ) {
			if ( ! is_string( $key ) || ! is_string( $value ) ) {
				wp_die( esc_html__( 'Invalid payment field.', 'vaultweave' ), '', array( 'response' => 400 ) );
			}
			$input[ $key ] = wp_unslash( $value );
		}
		$operation = $input['operation'];
		unset( $input['action'], $input['operation'] );
		$result = self::vwv_submit( $operation, $input );
		if ( is_wp_error( $result ) ) {
			wp_die( esc_html( $result->get_error_message() ), '', array( 'response' => 400 ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=vwv-integrations' ) );
		exit;
	}

	/**
	 * Registers four exact native provider/customer routes.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_routes() {
		foreach ( array( 'create', 'capture', 'reconcile', 'webhook' ) as $operation ) {
			register_rest_route(
				'vaultweave/v1',
				'/paypal/' . $operation,
				array(
					'methods'             => 'POST',
					'permission_callback' => 'webhook' === $operation ? array( __CLASS__, 'vwv_webhook_permission' ) : array( __CLASS__, 'vwv_permission' ),
					'callback'            => static function ( $request ) use ( $operation ) {
						return self::vwv_rest( $operation, $request );
					},
				)
			);
		}
	}

	/**
	 * Permits reaching signature verification only; it grants no file authority.
	 *
	 * @since 1.0.0
	 * @return bool Public provider ingress is checked by the real domain verifier.
	 */
	public static function vwv_webhook_permission() {
		return true;
	}

	/**
	 * Requires the actual native cookie account and current REST nonce.
	 *
	 * @since 1.0.0
	 * @param WP_REST_Request $request Native REST request.
	 * @return true|WP_Error Current authenticated request or denial.
	 */
	public static function vwv_permission( $request ) {
		$nonce = $request->get_header( 'x-wp-nonce' );
		return ! is_wp_error( self::vwv_actor() ) && is_string( $nonce ) && wp_verify_nonce( $nonce, 'wp_rest' ) ? true : self::vwv_error( 'nonce' );
	}

	/**
	 * Executes native customer Orders routes or actual provider signature ingress.
	 *
	 * @since 1.0.0
	 * @param string          $operation Trusted fixed route registration.
	 * @param WP_REST_Request $request Actual request; raw flags are never authority.
	 * @return array|WP_Error Safe domain status or actual error.
	 */
	public static function vwv_rest( $operation, $request ) {
		if ( 'webhook' === $operation ) {
			$headers = array();
			foreach ( array( 'paypal-auth-algo', 'paypal-cert-url', 'paypal-transmission-id', 'paypal-transmission-sig', 'paypal-transmission-time' ) as $key ) {
				$headers[ $key ] = $request->get_header( $key );
			}
			return VWV_Commerce_Runtime::vwv_webhook( $request->get_body(), $headers );
		}
		$permission = self::vwv_permission( $request );
		$input      = $request->get_json_params();
		$fields     = array(
			'create'    => array( 'file', 'request_id', 'another' ),
			'capture'   => array( 'receipt', 'order' ),
			'reconcile' => array( 'receipt' ),
		);
		if ( is_wp_error( $permission ) || ! isset( $fields[ $operation ] ) || ! is_array( $input ) || array_diff( array_keys( $input ), $fields[ $operation ] ) ) {
			return self::vwv_error( 'request' );
		}
		if ( 'create' === $operation ) {
			return VWV_Commerce_Runtime::vwv_create( $input['file'] ?? null, $input['request_id'] ?? null, $input['another'] ?? false );
		}
		return 'capture' === $operation ? VWV_Commerce_Runtime::vwv_capture( $input['receipt'] ?? null, $input['order'] ?? null ) : VWV_Commerce_Runtime::vwv_reconcile( $input['receipt'] ?? null );
	}

	/**
	 * Emits only a generic secret-free host link on potentially cached pages.
	 *
	 * @since 1.0.0
	 * @param array $attributes Only the explicit selected file ID.
	 * @return string Escaped native private-host entry, no buyer state or SDK.
	 */
	public static function vwv_shortcode( $attributes ) {
		if ( ! is_array( $attributes ) || array_diff( array_keys( $attributes ), array( 'id' ) ) ) {
			return '';
		}
		$id = self::vwv_integer( isset( $attributes['id'] ) && is_scalar( $attributes['id'] ) ? (string) $attributes['id'] : null );
		return is_wp_error( $id ) || $id < 1 ? '' : '<a class="vwv-commerce-entry" href="' . esc_url(
			add_query_arg(
				array(
					'action' => 'vwv_commerce_checkout',
					'file'   => $id,
				),
				admin_url( 'admin-post.php' )
			)
		) . '">' . esc_html__( 'Open private checkout', 'vaultweave' ) . '</a>';
	}

	/**
	 * Sends private headers before any personalized native-host output.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_private_headers() {
		nocache_headers();
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );
	}

	/**
	 * Renders only the authenticated pre-head native host, never a public cache.
	 *
	 * GET is observational. The result secret is transported only by POST.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_host() {
		self::vwv_private_headers();
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		$html   = '';
		if ( 'get' === $method && isset( $_GET['file'] ) && is_string( $_GET['file'] ) ) {
			$file = self::vwv_integer( sanitize_text_field( wp_unslash( $_GET['file'] ) ) );
			$html = is_wp_error( $file ) ? $file : self::vwv_checkout( $file );
		} elseif ( 'post' === $method && isset( $_POST['receipt'], $_POST['nonce'] ) && is_string( $_POST['receipt'] ) && is_string( $_POST['nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['nonce'] ) ), 'vwv_commerce_result' ) ) {
			$result = VWV_Commerce_Runtime::vwv_result( sanitize_text_field( wp_unslash( $_POST['receipt'] ) ) );
			$html   = is_wp_error( $result ) ? $result : $result['html'];
		} else {
			$html = self::vwv_error( 'request' );
		}
		if ( is_wp_error( $html ) ) {
			status_header( 403 );
			$html = '<p role="alert">' . esc_html( $html->get_error_message() ) . '</p>';
		}
		echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html__( 'Private checkout', 'vaultweave' ) . '</title>';
		wp_print_styles( array( 'vwv-commerce' ) );
		echo '</head><body><main class="vwv-commerce-host">';
		echo wp_kses( $html, self::vwv_allowed_html() );
		echo '</main>';
		wp_print_scripts( array( 'vwv-paypal-sdk', 'vwv-commerce' ) );
		echo '</body></html>';
		exit;
	}

	/**
	 * Builds the supported v5 Buttons component only after actual server checks.
	 *
	 * @since 1.0.0
	 * @param int $file Exact native target, never audience authority.
	 * @return string|WP_Error Private safe payment controls or actual unavailable state.
	 */
	public static function vwv_checkout( $file ) {
		$data = VWV_Commerce_Runtime::vwv_checkout( $file );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		wp_enqueue_style( 'vwv-commerce' );
		$sdk = add_query_arg(
			array(
				'client-id'  => $data['client_id'],
				'components' => 'buttons',
				'intent'     => 'capture',
				'currency'   => $data['offer']['currency'],
				'commit'     => 'true',
				'vault'      => 'false',
			),
			'https://www.paypal.com/sdk/js'
		);
		wp_register_script( 'vwv-paypal-sdk', $sdk, array(), VWV_VERSION, true );
		wp_enqueue_script( 'vwv-paypal-sdk' );
		wp_enqueue_script( 'vwv-commerce' );
		$html = '<section class="vwv-commerce"><h2>' . esc_html__( 'Private file checkout', 'vaultweave' ) . '</h2><p>' . esc_html( $data['offer']['currency'] . ' ' . $data['offer']['value'] ) . '</p><p>' . esc_html__( 'Payment keeps the file’s current audience, password, terms, second factor and all other access requirements.', 'vaultweave' ) . '</p><div data-vwv-checkout="1" data-file="' . esc_attr( (string) $file ) . '" data-request="' . esc_attr( $data['request_id'] ) . '" data-endpoint="' . esc_url( rest_url( 'vaultweave/v1/paypal/' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'wp_rest' ) ) . '"><div data-buttons="1"></div><p role="status" aria-live="polite" data-status="1"></p>';
		foreach ( $data['receipts'] as $row ) {
			$html .= '<div class="vwv-commerce-recovery"><span>' . esc_html( $row['status'] ) . '</span> <button type="button" data-recover="1" data-receipt="' . esc_attr( $row['receipt'] ) . '">' . esc_html__( 'Recover payment', 'vaultweave' ) . '</button></div>';
		}
		$html .= '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-result="1"><input type="hidden" name="action" value="vwv_commerce_checkout"><input type="hidden" name="nonce" value="' . esc_attr( wp_create_nonce( 'vwv_commerce_result' ) ) . '"><input type="hidden" name="receipt" value="" data-receipt="1"><button type="submit">' . esc_html__( 'Open protected access', 'vaultweave' ) . '</button></form>';
		$html .= '<label><input type="checkbox" name="another" value="1"> ' . esc_html__( 'Reload checkout before deliberately starting another purchase after a completed payment', 'vaultweave' ) . '</label></div></section>';
		return $html;
	}

	/**
	 * Shows an actionable manager warning while retaining Off silence.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_warning() {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$status = VWV_Commerce_Runtime::vwv_status();
		if ( ! is_wp_error( $status ) && $status['enabled'] && ! $status['live_verified'] ) {
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html__( 'PayPal paid access is enabled but has not been verified against a live account. Missing credentials or native fulfillment prevents checkout. Configure the connection and complete a real test before relying on it.', 'vaultweave' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Open Integrations', 'vaultweave' ) . '</a></p></div>';
		}
	}
	/**
	 * Converts safe machine status into familiar customer wording.
	 *
	 * @since 1.0.0
	 * @param string $status Safe private setup status.
	 * @return string Localized setup feedback.
	 */
	private static function vwv_status_label( $status ) {
		$labels = array(
			'disabled'                => __( 'Off', 'vaultweave' ),
			'configuration_required'  => __( 'Setup required', 'vaultweave' ),
			'integration_unavailable' => __( 'Protected access connection unavailable', 'vaultweave' ),
			'configured_unverified'   => __( 'Configured — live test required', 'vaultweave' ),
		);
		return $labels[ $status ] ?? __( 'Setup unavailable', 'vaultweave' );
	}
}
