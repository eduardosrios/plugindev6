<?php
/**
 * Forms settings and native prefill composition.
 *
 * @package VaultWeave
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Uses native Forms authority and existing Admin extension hooks only. */
final class VWV_Forms_UI {
	/**
	 * Current private render fence and one issued context.
	 *
	 * @var array
	 */
	private static $vwv_render = array();
	/**
	 * Actual POST-authorized entry evidence for this request only.
	 *
	 * @var array
	 */
	private static $vwv_entries = array();
	/**
	 * Native early initialization actually called this request.
	 *
	 * @var array
	 */
	private static $vwv_heads = array();
	/**
	 * Private headers were set by actual entry before output.
	 *
	 * @var bool
	 */
	private static $vwv_private = false;
	/**
	 * Exact currently opening native mapping, never a browser claim.
	 *
	 * @var string
	 */
	private static $vwv_opening = '';

	/**
	 * Structural hooks; main owns loader and native private host.
	 *
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'admin_notices', array( __CLASS__, 'vwv_repeater_setup_notice' ) );
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_admin' ) );
		add_action( 'admin_post_vwv_forms_settings', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_vwv_forms_entry', array( __CLASS__, 'vwv_host' ) );
		add_action( 'admin_post_nopriv_vwv_forms_entry', array( __CLASS__, 'vwv_host' ) );
		add_action( 'wp', array( __CLASS__, 'vwv_wpforms_submit' ), 0 );
		add_shortcode( 'vaultweave_form', array( __CLASS__, 'vwv_shortcode' ) );
	}

	/**
	 * Executes one exact native-manager form settings action.
	 *
	 * @param array $raw Browser values; never upload sources or provider success.
	 * @return array|WP_Error Actual existing Forms result.
	 */
	public static function vwv_execute( array $raw ) {
		if ( get_current_user_id() < 1 || '' === wp_get_session_token() || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		foreach ( $raw as $value ) {
			if ( ! is_string( $value ) || strlen( $value ) > 16384 ) {
				return self::vwv_error( 'input' );
			}
		}
		$adapter   = $raw['adapter'] ?? '';
		$operation = $raw['operation'] ?? '';
		$form      = self::vwv_int( $raw['form'] ?? '0', 0, PHP_INT_MAX );
		if ( ! isset( VWV_Forms::vwv_hooks()[ $adapter ] ) || null === $form || ! in_array( $operation, array( 'enable', 'mapping' ), true ) || ! wp_verify_nonce( $raw['_vwv_nonce'] ?? '', 'vwv_forms:' . $operation . ':' . $adapter . ':' . $form ) ) {
			return self::vwv_error( 'nonce' );
		}
		if ( 'enable' === $operation ) {
			$enabled = $raw['enabled'] ?? '';
			return VWV_Forms::vwv_enable( $adapter, '1' === $enabled, $raw['expected'] ?? '' );
		}
		$owner   = self::vwv_int( $raw['upload_owner'] ?? '0', 0, PHP_INT_MAX );
		$seconds = self::vwv_int( $raw['expires_seconds'] ?? '86400', 60, 2592000 );
		$uses    = self::vwv_int( $raw['max_uses'] ?? '1', 0, 1000000 );
		if ( $form < 1 || null === $owner || null === $seconds || null === $uses ) {
			return self::vwv_error( 'input' );
		}
		$uploads = self::vwv_lines( $raw['uploads'] ?? '', 30 );
		$lines   = self::vwv_lines( $raw['targets'] ?? '', 100 );
		if ( is_wp_error( $uploads ) || is_wp_error( $lines ) ) {
			return self::vwv_error( 'input' );
		}
		$targets = array();
		foreach ( $lines as $line ) {
			if ( ! preg_match( '/^([1-9][0-9]*)\|([a-z0-9][a-z0-9_-]{0,127})$/D', $line, $match ) ) {
				return self::vwv_error( 'target' );
			}
			$id     = self::vwv_int( $match[1], 1, PHP_INT_MAX );
			$record = null === $id ? self::vwv_error( 'target' ) : VWV_Store::vwv_record( $id );
			if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && get_current_user_id() !== $record['owner'] ) ) {
				return self::vwv_error( 'target' );
			}
			$targets[] = array(
				'file'     => $id,
				'required' => $match[2],
			);
		}
		$mapping = array(
			'enabled'      => '1' === ( $raw['mapping_enabled'] ?? '' ),
			'token_field'  => $raw['token_field'] ?? '',
			'uploads'      => $uploads,
			'scope'        => $raw['scope'] ?? 'requested',
			'targets'      => $targets,
			'upload_owner' => $owner,
			'email'        => array(
				'enabled'         => '1' === ( $raw['email_enabled'] ?? '' ),
				'field'           => $raw['email_field'] ?? '',
				'access'          => $raw['access'] ?? 'account',
				'expires_seconds' => $seconds,
				'max_uses'        => $uses,
			),
		);
		// Enabled saves additionally require current installed native definitions.
		if ( $mapping['enabled'] ) {
			$native = self::vwv_validate_native_fields( $adapter, $form, $mapping );
			if ( is_wp_error( $native ) ) {
				return $native;
			}
		}
		return VWV_Forms::vwv_configure( $adapter, $form, $mapping, $raw['expected'] ?? '' );
	}

	/**
	 * Actual controller uses fixed local return and no secret notice.
	 *
	 * @return void
	 */
	public static function vwv_handle() {
		$raw = array();
		foreach ( array( 'adapter', 'operation', 'form', 'enabled', 'expected', '_vwv_nonce', 'mapping_enabled', 'token_field', 'uploads', 'scope', 'targets', 'upload_owner', 'email_enabled', 'email_field', 'access', 'expires_seconds', 'max_uses' ) as $key ) {
			if ( isset( $_POST[ $key ] ) ) {
				if ( ! is_string( $_POST[ $key ] ) ) {
					wp_die( esc_html__( 'Choose valid form settings.', 'vaultweave' ), '', array( 'response' => 400 ) );
				}
				$raw[ $key ] = filter_var( wp_unslash( $_POST[ $key ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) );
				if ( ! is_string( $raw[ $key ] ) || strlen( $raw[ $key ] ) > 16384 ) {
					wp_die( esc_html__( 'Choose valid form settings.', 'vaultweave' ), '', array( 'response' => 400 ) );
				}
			}
		}
		if ( ! wp_verify_nonce( $raw['_vwv_nonce'] ?? '', 'vwv_forms:' . ( $raw['operation'] ?? '' ) . ':' . ( $raw['adapter'] ?? '' ) . ':' . ( $raw['form'] ?? '0' ) ) ) {
			wp_die( esc_html__( 'Choose valid form settings.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$result = self::vwv_execute( $raw );
		nocache_headers();
		wp_safe_redirect( VWV_Admin::vwv_url( 'integrations', array( 'vwv_forms_status' => is_wp_error( $result ) ? 'review' : 'saved' ) ) );
		exit;
	}

	/**
	 * Shows pending paid-provider checks only on the two relevant admin screens.
	 *
	 * Provider availability does not prove a completed native workflow. Retains
	 * the existing Repeater setup guidance inside this single combined warning.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_repeater_setup_notice(): void {
		$screen = get_current_screen();
		if ( ! $screen || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( 'dashboard' !== $screen->id && get_plugin_page_hookname( 'vwv-integrations', 'vwv-files' ) !== $screen->id ) {
			return;
		}
		echo '<div class="notice notice-warning" data-vwv-premium-host-review><p><strong>' . esc_html__( 'Manual verification is pending for these optional paid integrations:', 'vaultweave' ) . '</strong></p><ul>';
		foreach ( array(
			__( 'Gravity Forms native completion and File Upload', 'vaultweave' ),
			__( 'Ninja Forms File Uploads add-on', 'vaultweave' ),
			__( 'WPForms paid File Upload', 'vaultweave' ),
			__( 'ACF PRO Repeater', 'vaultweave' ),
		) as $label ) {
			echo '<li>' . esc_html( $label ) . '</li>';
		}
		echo '</ul><p>' . esc_html__( 'Premium plugin and theme integrations require manual review before use. Other working integrations remain available.', 'vaultweave' ) . '</p>';
		echo '<p data-vwv-premium-deferred>' . esc_html__( 'Ninja Forms File Upload imports are unavailable in this build. Existing Ninja Forms access-grant mappings remain available.', 'vaultweave' ) . '</p>';
		$config = VWV_Forms::vwv_configuration( 'acf' );
		if ( ! is_wp_error( $config ) && ( $config['enabled'] || $config['installed_active'] ) && ! ( $config['installed_active'] && VWV_Forms::vwv_acf_repeater_available() ) ) {
			echo '<p>' . esc_html( self::vwv_repeater_setup_message() ) . '</p>';
		}
		echo '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations#vwv-forms' ) ) . '">' . esc_html__( 'Open Forms settings', 'vaultweave' ) . '</a></p></div>';
	}

	/**
	 * Describes the ACF Pro prerequisite for protected Repeater uploads.
	 *
	 * @since 1.0.0
	 * @return string Translated setup guidance.
	 */
	private static function vwv_repeater_setup_message(): string {
		return __( 'VaultWeave needs ACF Pro active with its Repeater field to protect nested File and Image uploads. After setup, test an upload through your saved mapping and verify the protected download.', 'vaultweave' );
	}

	/**
	 * Actual five-adapter controls in existing Integrations section.
	 *
	 * @return void
	 */
	public static function vwv_admin() {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) || '' === wp_get_session_token() ) {
			return;
		}
		$missing = self::vwv_missing();
		if ( $missing ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Protected form setup is unavailable:', 'vaultweave' ) . ' ' . esc_html( implode( ', ', $missing ) ) . '.</p>';
		}
		echo '<section id="vwv-forms" class="vwv-panel"><h3>' . esc_html__( 'Forms and protected uploads', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Each connection starts Off. Native success, protected originals, scoped access and privacy setup must all be verified. A submitted email is a delivery destination, not verified identity.', 'vaultweave' ) . '</p>';
		foreach ( array(
			'gravity_forms' => 'Gravity Forms',
			'cf7'           => 'Contact Form 7',
			'ninja_forms'   => 'Ninja Forms',
			'wpforms'       => 'WPForms',
			'acf'           => 'Advanced Custom Fields',
		) as $adapter => $label ) {
			$config = VWV_Forms::vwv_configuration( $adapter );
			if ( is_wp_error( $config ) ) {
				echo '<p class="vwv-notice">' . esc_html( $config->get_error_message() ) . '</p>';
				continue;
			}
			echo '<h4>' . esc_html( $label ) . '</h4><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			self::vwv_hidden(
				array(
					'action'     => 'vwv_forms_settings',
					'operation'  => 'enable',
					'adapter'    => $adapter,
					'form'       => '0',
					'expected'   => $config['digest'],
					'_vwv_nonce' => wp_create_nonce( 'vwv_forms:enable:' . $adapter . ':0' ),
				)
			);
			$id = wp_unique_id( 'vwv-form-enable-' );
			echo '<label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" name="enabled" value="1" ' . checked( $config['enabled'], true, false ) . '> ' . esc_html__( 'Enable this form connection', 'vaultweave' ) . '</label> <button class="button" type="submit">' . esc_html__( 'Save connection', 'vaultweave' ) . '</button></form>';
			echo '<p>' . esc_html( $config['installed_active'] ? __( 'Native API detected; installed-provider acceptance remains required.', 'vaultweave' ) : __( 'The native provider is not active. Its protected workflow is unavailable.', 'vaultweave' ) ) . '</p>';
			if ( 'acf' === $adapter ) {
				$repeater_status = $config['installed_active'] && VWV_Forms::vwv_acf_repeater_available()
					? __( 'ACF Pro Repeater fields are available. Test a File or Image upload through your saved mapping and verify the protected download.', 'vaultweave' )
					: self::vwv_repeater_setup_message();
				echo '<p data-vwv-forms-repeater-status>' . esc_html( $repeater_status ) . '</p>';
			}
			if ( $missing || ! $config['privacy_configured'] || ! $config['runtime_configured'] ) {
				echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Protected publication, private link delivery or registered privacy integration still needs setup. Enabled does not mean verified.', 'vaultweave' ) . '</p>';
			}
		}
		$selection_nonce  = isset( $_GET['_vwv_forms_select'] ) && is_string( $_GET['_vwv_forms_select'] ) ? filter_var( wp_unslash( $_GET['_vwv_forms_select'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
		$selection_valid  = wp_verify_nonce( $selection_nonce, 'vwv_forms_select' );
		$selected_adapter = $selection_valid && isset( $_GET['vwv_forms_adapter'] ) && is_string( $_GET['vwv_forms_adapter'] ) ? filter_var( wp_unslash( $_GET['vwv_forms_adapter'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : 'cf7';
		$selected_form    = $selection_valid && isset( $_GET['vwv_forms_form'] ) && is_string( $_GET['vwv_forms_form'] ) ? self::vwv_int( filter_var( wp_unslash( $_GET['vwv_forms_form'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ), 1, PHP_INT_MAX ) : null;
		if ( ! is_string( $selected_adapter ) || ! isset( VWV_Forms::vwv_hooks()[ $selected_adapter ] ) ) {
			$selected_adapter = 'cf7';
			$selected_form    = null;
		}
		echo '<form method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '">';
		self::vwv_hidden(
			array(
				'page'              => 'vwv-integrations',
				'_vwv_forms_select' => wp_create_nonce( 'vwv_forms_select' ),
			)
		);
		self::vwv_control(
			'vwv_forms_adapter',
			__( 'Form provider', 'vaultweave' ),
			$selected_adapter,
			'select',
			array(
				'gravity_forms' => 'Gravity Forms',
				'cf7'           => 'Contact Form 7',
				'ninja_forms'   => 'Ninja Forms',
				'wpforms'       => 'WPForms',
				'acf'           => 'Advanced Custom Fields',
			)
		);
		self::vwv_control( 'vwv_forms_form', __( 'Native form ID or existing ACF post ID', 'vaultweave' ), $selected_form ?? '', 'number' );
		echo '<button type="submit" class="button">' . esc_html__( 'Open mapping', 'vaultweave' ) . '</button></form>';
		if ( null !== $selected_form && isset( VWV_Forms::vwv_hooks()[ $selected_adapter ] ) ) {
			self::vwv_mapping_form( $selected_adapter, $selected_form );
		}
		echo '<p>' . esc_html__( 'Gravity Forms requires its licensed plugin. Ninja Forms file uploads require the File Uploads add-on. WPForms file uploads require a plan with that feature. Contact Form 7 supports uploads in its free plugin.', 'vaultweave' ) . '</p></section>';
	}

	/**
	 * Issues context only after actual native POST entry; never from GET rendering.
	 *
	 * @param string $adapter Fixed configured adapter.
	 * @param int    $form Fixed native form or editable ACF post.
	 * @param int    $file Requested mapped file or zero for upload-only.
	 * @param string $grant Exact incoming scoped grant.
	 * @param string $token Incoming private secret, never URL/cache/log data.
	 * @param string $nonce Native nonce from actual entry POST.
	 * @return array|WP_Error Context for one private native render.
	 */
	public static function vwv_open( $adapter, $form, $file, $grant, $token, $nonce ) {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? filter_var( wp_unslash( $_SERVER['REQUEST_METHOD'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
		if ( ! is_string( $adapter ) || ! isset( VWV_Forms::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 || ! is_int( $file ) || $file < 0 || ! is_string( $grant ) || ! is_string( $token ) || 'POST' !== $method || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_form_entry:' . $adapter . ':' . $form . ':' . $file ) || headers_sent() || ( $file && ! is_callable( array( 'VWV_Access_UI', 'vwv_entry_subject' ) ) ) ) {
			return self::vwv_error( 'entry' );
		}
		if ( $file && true !== VWV_Access_UI::vwv_entry_subject( $file, $grant, $token ) ) {
			return self::vwv_error( 'entry' );
		}
		if ( ! $file && ( '' !== $grant || '' !== $token ) ) {
			return self::vwv_error( 'entry' );
		}
		if ( ! get_current_user_id() ) {
			$name  = self::vwv_cookie_name( $adapter, $form );
			$value = isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ? filter_var( wp_unslash( $_COOKIE[ $name ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
			if ( ! is_string( $value ) || ! preg_match( '/^[a-f0-9]{64}$/D', $value ) ) {
				$value = bin2hex( random_bytes( 32 ) );
				$path  = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
				if ( ! setcookie(
					$name,
					$value,
					array(
						'expires'  => time() + 900,
						'path'     => is_string( $path ) ? $path : '/',
						'secure'   => is_ssl(),
						'httponly' => true,
						'samesite' => 'Lax',
					)
				) ) {
					return self::vwv_error( 'cookie' );
				}
				$_COOKIE[ $name ] = $value;
			}
		}
		self::$vwv_entries[ $adapter . ':' . $form ] = array(
			'file'         => $file,
			'grant'        => $grant,
			'user'         => get_current_user_id(),
			'session'      => wp_get_session_token(),
			'token_digest' => '' === $grant ? '' : hash( 'sha256', $token ),
		);
		nocache_headers();
		header( 'Referrer-Policy: no-referrer' );
		self::$vwv_private = true;
		self::$vwv_opening = $adapter . ':' . $form;
		try {
			$context = VWV_Forms::vwv_context( $adapter, $form, $file, $grant );
		} finally {
			self::$vwv_opening = '';
		}
		if ( ! is_wp_error( $context ) ) {
			self::$vwv_entries[ $adapter . ':' . $form ]['context'] = $context;
		}
		return $context;
	}

	/**
	 * Reads only the actual current form-scoped cookie and mapping revision.
	 *
	 * @param string $adapter Native adapter.
	 * @param int    $form Native form.
	 * @return string|WP_Error Continuity digest, never verified identity.
	 */
	public static function vwv_continuity( $adapter, $form ) {
		$name     = self::vwv_cookie_name( $adapter, $form );
		$value    = isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ? filter_var( wp_unslash( $_COOKIE[ $name ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : null;
		$state    = VWV_Admission::vwv_read();
		$revision = is_wp_error( $state ) ? null : ( $state['forms']['mappings'][ $adapter ][ $form ]['revision'] ?? null );
		return is_string( $value ) && preg_match( '/^[a-f0-9]{64}$/D', $value ) && is_string( $revision ) && preg_match( '/^[a-f0-9]{32}$/D', $revision ) ? hash( 'sha256', $adapter . ':' . $form . ':' . $revision . ':' . $value ) : self::vwv_error( 'cookie' );
	}

	/**
	 * Attests only the already validated same-request entry and live grant binding.
	 *
	 * @param array  $state Current Admission candidate.
	 * @param int    $file Exact requested file.
	 * @param string $grant Exact incoming grant.
	 * @param array  $identity Actual Forms-derived account/session/continuity.
	 * @return array|WP_Error Exact Forms entry evidence.
	 */
	public static function vwv_entry_evidence( array $state, $file, $grant, array $identity ) {
		foreach ( self::$vwv_entries as $key => $entry ) {
			if ( self::$vwv_opening !== $key ) {
				continue;
			}
			if ( $file !== $entry['file'] || $grant !== $entry['grant'] || get_current_user_id() !== $entry['user'] || wp_get_session_token() !== $entry['session'] || get_current_user_id() !== $identity['user'] ) {
				continue;
			}
			$data = '' === $grant ? null : ( $state['grants'][ $grant ] ?? null );
			if ( '' !== $grant && ( ! is_array( $data ) || ! hash_equals( $entry['token_digest'], $data['token_digest'] ?? '' ) ) ) {
				return self::vwv_error( 'entry' );
			}
			$stable = is_array( $data ) ? array_intersect_key( $data, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) ) : null;
			return array_merge(
				array(
					'schema'      => 1,
					'file'        => $file,
					'grant'       => $grant,
					'fingerprint' => null === $stable ? '' : hash( 'sha256', wp_json_encode( $stable ) ),
				),
				$identity
			);
		}
		return self::vwv_error( 'entry' );
	}

	/**
	 * Calls native head APIs before output, never from a late shortcode fallback.
	 *
	 * @param string $adapter Exact selected provider.
	 * @param int    $form Native form/post ID.
	 * @return true|WP_Error Actual head call or unavailable host.
	 */
	public static function vwv_prepare_form( $adapter, $form ) {
		if ( headers_sent() || did_action( 'wp_head' ) ) {
			return self::vwv_error( 'early_host' );
		}
		if ( 'cf7' === $adapter ) {
			if ( ! function_exists( 'wpcf7_enqueue_scripts' ) && ! function_exists( 'wpcf7_enqueue_styles' ) ) {
				if ( ! function_exists( 'wpcf7_plugin_path' ) ) {
					return self::vwv_error( 'provider' );
				}
				$controller = wpcf7_plugin_path( 'includes/controller.php' );
				if ( ! is_string( $controller ) || ! is_readable( $controller ) ) {
					return self::vwv_error( 'provider' );
				}
				require_once $controller;
			}
			if ( ! function_exists( 'wpcf7_enqueue_scripts' ) || ! function_exists( 'wpcf7_enqueue_styles' ) ) {
				return self::vwv_error( 'provider' );
			}
			if ( did_action( 'wp_enqueue_scripts' ) ) {
				if ( ! wp_script_is( 'contact-form-7', 'registered' ) || ! wp_style_is( 'contact-form-7', 'registered' ) ) {
					return self::vwv_error( 'provider' );
				}
				self::vwv_cf7_assets();
			} else {
				add_action( 'wp_enqueue_scripts', array( __CLASS__, 'vwv_cf7_assets' ), 11 );
			}
		} elseif ( 'gravity_forms' === $adapter ) {
			if ( ! function_exists( 'gravity_form_enqueue_scripts' ) ) {
				return self::vwv_error( 'provider' );
			}
			gravity_form_enqueue_scripts( $form, false );
		} elseif ( 'acf' === $adapter ) {
			if ( ! function_exists( 'acf_form_head' ) || ! current_user_can( 'edit_post', $form ) ) {
				return self::vwv_error( 'provider' );
			}
			acf_form_head();
		}
		self::$vwv_heads[ $adapter . ':' . $form ] = true;
		return true;
	}

	/**
	 * Queues the selected private CF7 host assets after native registration.
	 *
	 * @since 1.0.0
	 * @return void The native controller owns scripts, dependencies and localization.
	 */
	public static function vwv_cf7_assets() {
		remove_action( 'wp_enqueue_scripts', array( __CLASS__, 'vwv_cf7_assets' ), 11 );
		if ( ! wp_script_is( 'contact-form-7' ) ) {
			wpcf7_enqueue_scripts();
		}
		if ( ! wp_style_is( 'contact-form-7' ) ) {
			wpcf7_enqueue_styles();
		}
	}

	/**
	 * Returns actual native provider HTML with narrowly scoped one-context filters.
	 *
	 * @param string $adapter Configured native provider.
	 * @param int    $form Configured native form/post.
	 * @param int    $file Exact entered file or zero.
	 * @param string $grant Exact entered grant.
	 * @return string Escaped error or provider-owned native rendered markup.
	 */
	public static function vwv_render_form( $adapter, $form, $file = 0, $grant = '' ) {
		if ( self::$vwv_render ) {
			return '<p role="status">' . esc_html__( 'Finish the current private form before opening another.', 'vaultweave' ) . '</p>';
		}
		$entry = self::$vwv_entries[ $adapter . ':' . $form ] ?? null;
		if ( ! is_array( $entry ) || $entry['file'] !== $file || $entry['grant'] !== $grant || ! isset( $entry['context'] ) || ! self::$vwv_private || ! isset( self::$vwv_heads[ $adapter . ':' . $form ] ) ) {
			return '<p role="status">' . esc_html__( 'Open the configured private form through its native entry before continuing. Its host, access and upload prerequisites must be ready.', 'vaultweave' ) . '</p>';
		}
		$state   = VWV_Admission::vwv_read();
		$mapping = is_wp_error( $state ) ? null : ( $state['forms']['mappings'][ $adapter ][ $form ] ?? null );
		if ( ! is_array( $mapping ) || empty( $mapping['enabled'] ) || empty( $state['forms']['enabled'][ $adapter ] ) ) {
			return '<p role="status">' . esc_html__( 'This form connection is disabled.', 'vaultweave' ) . '</p>';
		}
		if ( 'gravity_forms' === $adapter && ! function_exists( 'rgobj' ) ) {
			return '<p role="status">' . esc_html__( 'The selected native provider is unavailable.', 'vaultweave' ) . '</p>';
		}
		self::$vwv_render = array(
			'adapter' => $adapter,
			'form'    => $form,
			'field'   => $mapping['token_field'],
			'token'   => $entry['context']['token'],
		);
		$filters          = array( array( 'wpcf7_form_tag', 'vwv_cf7_value', 2 ), array( 'ninja_forms_render_default_value', 'vwv_ninja_value', 3 ), array( 'wpforms_field_properties', 'vwv_wpforms_value', 3 ), array( 'acf/prepare_field', 'vwv_acf_value', 1 ) );
		if ( 'gravity_forms' === $adapter ) {
			$native = GFAPI::get_form( $form );
			foreach ( $native['fields'] ?? array() as $native_field ) {
				$input_name = is_object( $native_field ) ? rgobj( $native_field, 'inputName' ) : null;
				if ( is_object( $native_field ) && (string) $native_field->id === $mapping['token_field'] && is_string( $input_name ) && preg_match( '/^[a-zA-Z0-9_-]{1,128}$/D', $input_name ) ) {
					$filters[] = array( 'gform_field_value_' . $input_name, 'vwv_gravity_value', 3 );
				}
			}
		}
		foreach ( $filters as $filter ) {
			add_filter( $filter[0], array( __CLASS__, $filter[1] ), 30, $filter[2] );
		}
		ob_start();
		try {
			if ( 'cf7' === $adapter && function_exists( 'wpcf7_contact_form_tag_func' ) && function_exists( 'wpcf7_contact_form' ) && function_exists( 'wpcf7_get_contact_form_by_hash' ) && class_exists( 'WPCF7_ContactForm' ) ) {
				if ( is_feed() ) {
					return '[contact-form-7]';
				}
				$actor   = get_current_user_id();
				$session = wp_get_session_token();
				$native  = is_int( $form ) && $form > 0 ? wpcf7_contact_form( $form ) : null;
				if ( ! $native instanceof WPCF7_ContactForm || $native->id() !== $form ) {
					return sprintf( '<p class="wpcf7-contact-form-not-found"><strong>%1$s</strong> %2$s</p>', esc_html__( 'Error:', 'vaultweave' ), esc_html__( 'Contact form not found.', 'vaultweave' ) );
				}
				$routing = $native->hash( 65 );
				if ( ! is_string( $routing ) || ! preg_match( '/^[0-9a-f]{64}$/D', $routing ) ) {
					return '<p role="status">' . esc_html__( 'The native form identity is invalid.', 'vaultweave' ) . '</p>';
				}
				$resolved = wpcf7_get_contact_form_by_hash( $routing );
				if ( 1 !== WPCF7_ContactForm::count() || ! $resolved instanceof WPCF7_ContactForm || $resolved->id() !== $form || $resolved->hash( 65 ) !== $routing ) {
					return '<p role="status">' . esc_html__( 'The native form identity is invalid.', 'vaultweave' ) . '</p>';
				}
				$defaults = array(
					'id'         => '',
					'title'      => '',
					'html_id'    => '',
					'html_name'  => '',
					'html_title' => '',
					'html_class' => '',
					'output'     => 'form',
				);
				$valid    = true;
				$validate = static function ( $atts ) use ( $routing, $defaults, &$valid ) {
					if ( ! is_array( $atts ) || array_diff( array_keys( $defaults ), array_keys( $atts ) ) ) {
						$valid = false;
					} else {
						foreach ( $atts as $key => $value ) {
							if ( ! is_string( $key ) || ! is_string( $value ) ) {
								$valid = false;
							}
						}
						if ( $atts['id'] !== $routing || '' !== $atts['title'] ) {
							$valid = false;
						}
					}
					return $valid ? $atts : $defaults;
				};
				$nonce    = static function ( $active, $candidate ) use ( $form, $routing, $actor, $session, &$valid ) {
					if ( ! $candidate instanceof WPCF7_ContactForm || $candidate->id() !== $form || $candidate->hash( 65 ) !== $routing || WPCF7_ContactForm::get_current() !== $candidate ) {
						return $active;
					}
					if ( get_current_user_id() !== $actor || wp_get_session_token() !== $session ) {
						$valid = false;
						return $active;
					}
					return $actor > 0 && is_string( $session ) && '' !== $session && is_user_logged_in() ? true : $active;
				};
				add_filter( 'shortcode_atts_wpcf7', $validate, PHP_INT_MAX );
				add_filter( 'wpcf7_verify_nonce', $nonce, PHP_INT_MAX, 2 );
				try {
					$html = wpcf7_contact_form_tag_func( array( 'id' => $routing ), null, 'contact-form-7' );
				} finally {
					remove_filter( 'wpcf7_verify_nonce', $nonce, PHP_INT_MAX );
					remove_filter( 'shortcode_atts_wpcf7', $validate, PHP_INT_MAX );
				}
				$current = WPCF7_ContactForm::get_current();
				if ( ! $valid || ! $current instanceof WPCF7_ContactForm || $current->id() !== $form || $current->hash( 65 ) !== $routing ) {
					return '<p role="status">' . esc_html__( 'The native form identity or attributes changed.', 'vaultweave' ) . '</p>';
				}
			} elseif ( 'ninja_forms' === $adapter && function_exists( 'Ninja_Forms' ) ) {
				$html = self::vwv_render_ninja( $form );
			} elseif ( 'wpforms' === $adapter && function_exists( 'wpforms_display' ) ) {
				self::vwv_wpforms_display( $form, $file );
				$html = ob_get_contents();
			} elseif ( 'gravity_forms' === $adapter && function_exists( 'gravity_form' ) ) {
				$html = gravity_form( $form, false, false, false, null, false, 0, false );
			} elseif ( 'acf' === $adapter && function_exists( 'acf_form' ) && current_user_can( 'edit_post', $form ) ) {
				if ( ! empty( $mapping['uploads'] ) && is_wp_error( VWV_Source_Host::vwv_readiness() ) ) {
					echo '<p role="status">' . esc_html__( 'Selected files cannot be protected right now. Leave optional file fields empty, or contact the site administrator if the form requires a file.', 'vaultweave' ) . '</p>';
				}
				$fields = array_unique(
					array_merge(
						array( $mapping['token_field'] ),
						array_map(
							static function ( $selector ) {
								return explode( '.', $selector )[0];
							},
							$mapping['uploads']
						),
						$mapping['email']['enabled'] ? array( $mapping['email']['field'] ) : array(),
						self::vwv_acf_required_text_fields( $form, $mapping['token_field'] )
					)
				);
				acf_form(
					array(
						'post_id' => $form,
						'fields'  => $fields,
					)
				);
				self::vwv_acf_host_assets();
				$html = ob_get_contents();
			} else {
				$html = '<p role="status">' . esc_html__( 'The selected native provider is unavailable.', 'vaultweave' ) . '</p>';
			}
			return is_string( $html ) ? $html : '';
		} finally {
			ob_end_clean();
			foreach ( $filters as $filter ) {
				remove_filter( $filter[0], array( __CLASS__, $filter[1] ), 30 );
			}
			self::$vwv_render = array();
		}
	}

	/**
	 * Finds required top-level Text fields in the mapped token's current visible ACF group.
	 *
	 * @since 1.0.0
	 * @param int    $post_id   The authorized native form post.
	 * @param string $token_key The approved ACF token field key.
	 * @return array Selected native Text field keys.
	 */
	private static function vwv_acf_required_text_fields( int $post_id, string $token_key ): array {
		if ( ! function_exists( 'acf_get_field' ) || ! function_exists( 'acf_get_field_group' ) || ! function_exists( 'acf_get_field_group_visibility' ) || ! function_exists( 'acf_get_fields' ) || ! function_exists( 'acf_is_field_key' ) ) {
			return array();
		}

		$token  = acf_get_field( $token_key );
		$parent = is_array( $token ) ? ( $token['parent'] ?? null ) : null;
		if ( ! is_array( $token ) || ( $token['key'] ?? null ) !== $token_key || ! in_array( $token['type'] ?? null, array( 'text', 'hidden' ), true ) || ( ! is_int( $parent ) && ! is_string( $parent ) ) || ! $parent ) {
			return array();
		}
		$group = acf_get_field_group( $parent );
		if ( ! is_array( $group ) || ! acf_get_field_group_visibility( $group, array( 'post_id' => $post_id ) ) ) {
			return array();
		}
		$fields = acf_get_fields( $group );
		if ( ! is_array( $fields ) ) {
			return array();
		}

		$required = array();
		foreach ( $fields as $field ) {
			$key = is_array( $field ) ? ( $field['key'] ?? null ) : null;
			if ( is_string( $key ) && ( $field['parent'] ?? null ) === $parent && 'text' === ( $field['type'] ?? null ) && ! empty( $field['required'] ) && acf_is_field_key( $key ) ) {
				$required[] = $key;
			}
		}
		return $required;
	}

	/**
	 * Carries ACF's scheduled admin assets to the hooks printed by the private host.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_acf_host_assets(): void {
		if ( ! is_admin() || ! function_exists( 'acf_get_instance' ) || ! class_exists( 'ACF_Assets', false ) ) {
			return;
		}

		$assets = acf_get_instance( 'ACF_Assets' );
		$hooks  = array(
			'enqueue_scripts'        => array( 'admin_enqueue_scripts', 'wp_enqueue_scripts' ),
			'print_scripts'          => array( 'admin_print_scripts', 'wp_print_scripts' ),
			'print_footer_scripts'   => array( 'admin_print_footer_scripts', 'wp_print_footer_scripts' ),
			'print_uploader_scripts' => array( 'admin_footer', 'wp_footer' ),
		);
		foreach ( $hooks as $method => list( $admin, $frontend ) ) {
			$callback = array( $assets, $method );
			$priority = has_action( $admin, $callback );
			if ( false === $priority ) {
				continue;
			}
			remove_action( $admin, $callback, $priority );
			if ( false === has_action( $frontend, $callback ) ) {
				add_action( $frontend, $callback, $priority, 0 );
			}
		}
	}

	/**
	 * Renders one private Ninja form with provider data queued separately from its HTML.
	 *
	 * @since 1.0.0
	 * @param int $form Configured native form ID.
	 * @return string Native controls or escaped setup feedback.
	 */
	private static function vwv_render_ninja( $form ) {
		$fields   = null;
		$settings = null;
		$observed = false;

		$matches = static function ( $id ) use ( $form ) {
			return ( is_int( $id ) || is_string( $id ) ) && (string) $id === (string) $form;
		};

		$capture_fields   = static function ( $value, $id ) use ( &$fields, &$observed, $matches ) {
			$observed = true;
			if ( $matches( $id ) && is_array( $value ) ) {
				$fields = $value;
			}
			return $value;
		};
		$capture_settings = static function ( $id, $value ) use ( &$settings, &$observed, $matches ) {
			$observed = true;
			if ( $matches( $id ) && is_array( $value ) ) {
				$settings = $value;
			}
		};
		add_filter( 'ninja_forms_display_fields', $capture_fields, PHP_INT_MAX, 2 );
		add_action( 'ninja_forms_before_container', $capture_settings, PHP_INT_MAX, 2 );
		try {
			Ninja_Forms()->display( $form, false );
			$html = ob_get_contents();
		} finally {
			remove_filter( 'ninja_forms_display_fields', $capture_fields, PHP_INT_MAX );
			remove_action( 'ninja_forms_before_container', $capture_settings, PHP_INT_MAX );
		}
		// Keep executable provider markup out of KSES. WordPress prints the typed payload before its registered script.
		$markup = is_string( $html ) ? preg_replace( '@<script\b[^>]*>.*?</script\s*>@is', '', $html ) : null;
		// The native provider may return its own notice before producing form data.
		if ( ! $observed && is_string( $markup ) && '' !== trim( $markup ) ) {
			return $markup;
		}
		$data = is_array( $settings ) && is_array( $fields ) ? wp_json_encode(
			array(
				'id'       => (string) $form,
				'settings' => $settings,
				'fields'   => $fields,
			),
			JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
		) : false;
		if ( null === $markup || false === $data || ! wp_add_inline_script( 'nf-front-end', 'window.formDisplay = 1; window.nfForms = window.nfForms || []; window.nfForms.push(' . $data . ');', 'before' ) ) {
			return '<p role="status">' . esc_html__( 'The configured native form could not be loaded.', 'vaultweave' ) . '</p>';
		}
		return $markup;
	}

	/**
	 * Prefills only the configured native Contact Form 7 context field.
	 *
	 * @param mixed $tag Native scanned form tag.
	 * @param bool  $replace Whether native replacement is enabled.
	 * @return mixed Native tag with only its scoped context value changed.
	 */
	public static function vwv_cf7_value( $tag, $replace ) {
		if ( self::vwv_match( 'cf7' ) && true === $replace && is_array( $tag ) && ( $tag['name'] ?? null ) === self::$vwv_render['field'] && in_array( $tag['basetype'] ?? null, array( 'hidden', 'text' ), true ) ) {
			$tag['values'] = array( self::$vwv_render['token'] );
		}
		return $tag;
	}

	/**
	 * Prefills only the configured native Ninja Forms context field.
	 *
	 * @param mixed  $value Original native field value.
	 * @param string $type Native field type.
	 * @param array  $settings Native field settings.
	 * @return mixed Original value or scoped context token.
	 */
	public static function vwv_ninja_value( $value, $type, $settings ) {
		return self::vwv_match( 'ninja_forms' ) && is_array( $settings ) && (string) ( $settings['id'] ?? '' ) === self::$vwv_render['field'] && in_array( $type, array( 'hidden', 'textbox' ), true ) ? self::$vwv_render['token'] : $value;
	}

	/**
	 * Prefills only the configured native WPForms context field.
	 *
	 * @param array $properties Native field output properties.
	 * @param array $field Native field definition.
	 * @param array $form Native form definition.
	 * @return array Native properties with only scoped context changed.
	 */
	public static function vwv_wpforms_value( $properties, $field, $form ) {
		if ( self::vwv_match( 'wpforms' ) && (int) ( $form['id'] ?? 0 ) === self::$vwv_render['form'] && (string) ( $field['id'] ?? '' ) === self::$vwv_render['field'] && 'text' === ( $field['type'] ?? null ) && isset( $properties['inputs']['primary']['attr'] ) ) {
			$properties['inputs']['primary']['attr']['value'] = self::$vwv_render['token'];
		}
		return $properties;
	}

	/**
	 * Prefills only the configured native ACF context field.
	 *
	 * @param array $field Native field definition.
	 * @return array Native field with only scoped context changed.
	 */
	public static function vwv_acf_value( $field ) {
		if ( self::vwv_match( 'acf' ) && is_array( $field ) && ( $field['key'] ?? null ) === self::$vwv_render['field'] && in_array( $field['type'] ?? null, array( 'text', 'hidden' ), true ) ) {
			$field['value'] = self::$vwv_render['token'];
		}
		return $field;
	}

	/**
	 * Prefills only the configured native Gravity Forms context field.
	 *
	 * @param mixed  $value Original native value.
	 * @param object $field Native Gravity Forms field object.
	 * @param string $parameter Native dynamic population parameter.
	 * @return mixed Original value or scoped context token.
	 */
	public static function vwv_gravity_value( $value, $field, $parameter ) {
		return self::vwv_match( 'gravity_forms' ) && is_object( $field ) && function_exists( 'rgobj' ) && (int) rgobj( $field, 'formId' ) === self::$vwv_render['form'] && (string) ( $field->id ?? '' ) === self::$vwv_render['field'] && in_array( $field->type ?? null, array( 'hidden', 'text' ), true ) && rgobj( $field, 'allowsPrepopulate' ) && rgobj( $field, 'inputName' ) === $parameter ? self::$vwv_render['token'] : $value;
	}

	/**
	 * Tests the current request-local native render adapter.
	 *
	 * @param string $adapter Fixed native adapter.
	 * @return bool Whether the native render fence matches.
	 */
	private static function vwv_match( $adapter ) {
		return ( self::$vwv_render['adapter'] ?? null ) === $adapter;
	}

	/**
	 * Derives the scoped private continuity cookie name.
	 *
	 * @param string $adapter Fixed native adapter.
	 * @param int    $form Configured native form ID.
	 * @return string Fixed prefixed cookie name.
	 */
	private static function vwv_cookie_name( $adapter, $form ) {
		return 'vwv_form_' . substr( hash( 'sha256', $adapter . ':' . $form ), 0, 24 );
	}

	/**
	 * Prints escaped hidden controls without duplicate IDs.
	 *
	 * @param array $values Typed scalar control values.
	 * @return void
	 */
	private static function vwv_hidden( array $values ) {
		foreach ( $values as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
	}

	/**
	 * Parses a bounded canonical decimal integer without coercion.
	 *
	 * @param mixed $value Candidate decimal string.
	 * @param int   $minimum Inclusive lower bound.
	 * @param int   $maximum Inclusive upper bound.
	 * @return int|null Canonical integer or invalid input.
	 */
	private static function vwv_int( $value, $minimum, $maximum ) {
		if ( ! is_string( $value ) || ! preg_match( '/^(0|[1-9][0-9]*)$/D', $value ) || strlen( $value ) > strlen( (string) $maximum ) ) {
			return null;
		}
		$integer = (int) $value;
		return (string) $integer === $value && $integer >= $minimum && $integer <= $maximum ? $integer : null;
	}

	/**
	 * Validates bounded distinct native selectors without changing their bytes.
	 *
	 * @param string $value Newline-separated selectors.
	 * @param int    $limit Maximum distinct entries.
	 * @return array|WP_Error Validated selectors or input error.
	 */
	private static function vwv_lines( $value, $limit ) {
		$lines = '' === trim( $value ) ? array() : array_map( 'trim', preg_split( '/\r\n|\r|\n/', $value ) );
		return count( $lines ) <= $limit && ! in_array( '', $lines, true ) && count( array_unique( $lines ) ) === count( $lines ) ? $lines : self::vwv_error( 'input' );
	}

	/**
	 * Requires a verified native catalog bridge, not browser field definitions.
	 *
	 * @param string $adapter Configured provider.
	 * @param int    $form Native form or post.
	 * @param array  $mapping Exact typed fixed mapping.
	 * @return true|WP_Error Actual native definition validation.
	 */
	private static function vwv_validate_native_fields( $adapter, $form, array $mapping ) {
		$config = VWV_Forms::vwv_configuration( $adapter, $form );
		if ( is_wp_error( $config ) || ! $config['installed_active'] ) {
			return self::vwv_error( 'native_catalog' );
		}
		$definitions = array();
		if ( 'cf7' === $adapter && is_callable( array( 'WPCF7_ContactForm', 'get_instance' ) ) ) {
			$native = WPCF7_ContactForm::get_instance( $form );
			if ( ! $native instanceof WPCF7_ContactForm ) {
				return self::vwv_error( 'native_catalog' );
			}
			foreach ( $native->scan_form_tags() as $tag ) {
				$definitions[ $tag->name ] = $tag->basetype;
			}
		} elseif ( 'ninja_forms' === $adapter && function_exists( 'Ninja_Forms' ) ) {
			$model = Ninja_Forms()->form( $form );
			if ( (int) $model->get()->get_id() !== $form ) {
				return self::vwv_error( 'native_catalog' );
			}
			foreach ( $model->get_fields() as $field ) {
				$definitions[ (string) $field->get_id() ] = $field->get_setting( 'type' );
			}
		} elseif ( 'wpforms' === $adapter ) {
			$post  = get_post( $form );
			$saved = $post && 'wpforms' === $post->post_type && 'publish' === $post->post_status ? json_decode( $post->post_content, true ) : null;
			if ( ! is_array( $saved['fields'] ?? null ) ) {
				return self::vwv_error( 'native_catalog' );
			}
			foreach ( $saved['fields'] as $id => $field ) {
				$definitions[ (string) $id ] = $field['type'] ?? '';
			}
		} elseif ( 'gravity_forms' === $adapter && is_callable( array( 'GFAPI', 'get_form' ) ) && function_exists( 'rgobj' ) ) {
			$native = GFAPI::get_form( $form );
			if ( ! is_array( $native ) || empty( $native['is_active'] ) || ! empty( $native['is_trash'] ) ) {
				return self::vwv_error( 'native_catalog' );
			}
			foreach ( $native['fields'] ?? array() as $field ) {
				if ( is_object( $field ) ) {
					$definitions[ (string) $field->id ] = $field->type;
					if ( (string) $field->id === $mapping['token_field'] && ( ! rgobj( $field, 'allowsPrepopulate' ) || ! rgobj( $field, 'inputName' ) ) ) {
						return self::vwv_error( 'native_population' );
					}
				}
			}
		} elseif ( 'acf' === $adapter && function_exists( 'get_field_object' ) && current_user_can( 'edit_post', $form ) ) {
			foreach ( array_merge( array( $mapping['token_field'] ), $mapping['uploads'], $mapping['email']['enabled'] ? array( $mapping['email']['field'] ) : array() ) as $selector ) {
				$field = str_contains( $selector, '.' ) ? VWV_Forms::vwv_acf_field( $selector, $form ) : get_field_object( $selector, $form, false, true );
				if ( is_wp_error( $field ) ) {
					return self::vwv_error( 'vwv_forms_repeater_tool' === $field->get_error_code() ? 'repeater_tool' : 'native_catalog' );
				}
				$keys = explode( '.', $selector );
				if ( ! is_array( $field ) || ( $field['key'] ?? null ) !== $keys[ count( $keys ) - 1 ] ) {
					return self::vwv_error( 'native_catalog' );
				}
				$definitions[ $selector ] = $field['type'];
			}
		} else {
			return self::vwv_error( 'native_catalog' );
		}
		if ( ! in_array( $definitions[ $mapping['token_field'] ] ?? null, array( 'hidden', 'text', 'textbox' ), true ) || ( $mapping['email']['enabled'] && 'email' !== ( $definitions[ $mapping['email']['field'] ] ?? null ) ) ) {
			return self::vwv_error( 'native_field' );
		}
		if ( 'wpforms' === $adapter && 'text' !== ( $definitions[ $mapping['token_field'] ] ?? null ) ) {
			return self::vwv_error( 'native_field' );
		}
		foreach ( $mapping['uploads'] as $selector ) {
			if ( ! in_array( $definitions[ $selector ] ?? null, array( 'file', 'fileupload', 'file_upload', 'file-upload', 'image' ), true ) ) {
				return self::vwv_error( 'native_field' );
			}
		}
		return true;
	}

	/**
	 * Builds a generic error without reflecting secrets.
	 *
	 * @param string $code Fixed error suffix.
	 * @return WP_Error Safe operation error.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_forms_ui_' . $code, __( 'Review the selected native form, private entry and protected-upload setup before continuing.', 'vaultweave' ) );
	}
	/**
	 * Renders the fixed selected native mapping without inventing an entity mapper.
	 *
	 * @param string $adapter Existing provider ID.
	 * @param int    $form Actual selected native form/post ID.
	 * @return void
	 */
	private static function vwv_mapping_form( $adapter, $form ) {
		$config = VWV_Forms::vwv_configuration( $adapter, $form );
		if ( is_wp_error( $config ) ) {
			echo '<p>' . esc_html( $config->get_error_message() ) . '</p>';
			return;
		}
		$mapping = $config['mapping'] ?? array(
			'enabled'      => false,
			'token_field'  => '',
			'uploads'      => array(),
			'scope'        => 'requested',
			'targets'      => array(),
			'upload_owner' => 0,
			'email'        => array(
				'enabled'         => false,
				'field'           => '',
				'access'          => 'account',
				'expires_seconds' => 86400,
				'max_uses'        => 1,
			),
		);
		$targets = array_map(
			static function ( $row ) {
				return $row['file'] . '|' . $row['required'];
			},
			$mapping['targets']
		);
		echo '<section class="vwv-panel"><h4>' . esc_html__( 'Native form mapping', 'vaultweave' ) . '</h4><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		self::vwv_hidden(
			array(
				'action'     => 'vwv_forms_settings',
				'operation'  => 'mapping',
				'adapter'    => $adapter,
				'form'       => (string) $form,
				'expected'   => $mapping['revision'] ?? '',
				'_vwv_nonce' => wp_create_nonce( 'vwv_forms:mapping:' . $adapter . ':' . $form ),
			)
		);
		self::vwv_control( 'mapping_enabled', __( 'Enable this mapping', 'vaultweave' ), $mapping['enabled'], 'checkbox' );
		self::vwv_control( 'token_field', __( 'Native context field', 'vaultweave' ), $mapping['token_field'] );
		self::vwv_control( 'uploads', __( 'Native upload fields: one selector per line, up to 30', 'vaultweave' ), implode( "\n", $mapping['uploads'] ), 'textarea' );
		echo '<p class="description">' . esc_html__( 'Choose upload fields dedicated to VaultWeave. Once protection succeeds, VaultWeave moves these files into private storage. Links to the originals stop working.', 'vaultweave' ) . '</p>';
		if ( 'gravity_forms' === $adapter ) {
			echo '<p class="description">' . esc_html__( 'Gravity Forms uploads require version 2.9.18 or later and classic single-file fields submitted directly to standard local storage on the same filesystem. Asynchronous Multi-File Upload fields are not supported, even when limited to one file.', 'vaultweave' ) . '</p>';
		}
		if ( 'wpforms' === $adapter ) {
			echo '<p class="description">' . esc_html__( 'WPForms protected uploads require saved entries and standard local WPForms upload storage. Media Library and remote storage modes are not supported for this workflow.', 'vaultweave' ) . '</p>';
		}
		self::vwv_control( 'upload_owner', __( 'Protected upload owner: existing user ID', 'vaultweave' ), $mapping['upload_owner'], 'number' );
		self::vwv_control(
			'scope',
			__( 'Configured file access scope', 'vaultweave' ),
			$mapping['scope'],
			'select',
			array(
				'requested' => __( 'Requested file', 'vaultweave' ),
				'same_form' => __( 'Files assigned to this form', 'vaultweave' ),
				'all_forms' => __( 'Files assigned to enabled forms', 'vaultweave' ),
			)
		);
		self::vwv_control( 'targets', __( 'Configured targets: file ID|required ID, one per line', 'vaultweave' ), implode( "\n", $targets ), 'textarea' );
		self::vwv_control( 'email_enabled', __( 'Email scoped private links after actual protection', 'vaultweave' ), $mapping['email']['enabled'], 'checkbox' );
		self::vwv_control( 'email_field', __( 'Native scalar email field', 'vaultweave' ), $mapping['email']['field'] );
		self::vwv_control(
			'access',
			__( 'Emailed link access', 'vaultweave' ),
			$mapping['email']['access'],
			'select',
			array(
				'account' => __( 'Require the submitting account', 'vaultweave' ),
				'bearer'  => __( 'Private possession link', 'vaultweave' ),
			)
		);
		self::vwv_control( 'expires_seconds', __( 'Link lifetime in seconds: 60 to 2592000', 'vaultweave' ), $mapping['email']['expires_seconds'], 'number' );
		self::vwv_control( 'max_uses', __( 'Download limit: 0 means no link-specific limit', 'vaultweave' ), $mapping['email']['max_uses'], 'number' );
		echo '<p>' . esc_html__( 'Email Off leaves uploaded outputs owner-only. Existing-file access still uses its exact scoped grant and all other access checks. A possession link authorizes only its configured scope; keep it private. The destination does not verify identity. Native provider messages containing raw upload links must be addressed before private protection can be advertised.', 'vaultweave' ) . '</p><button type="submit" class="button button-primary">' . esc_html__( 'Save native mapping', 'vaultweave' ) . '</button></form></section>';
	}

	/**
	 * Prints one labeled native control with a unique ID.
	 *
	 * @param string $name Fixed input name.
	 * @param string $label Translated label.
	 * @param mixed  $value Current fixed-schema value.
	 * @param string $type Native control kind.
	 * @param array  $options Fixed select options.
	 * @return void
	 */
	private static function vwv_control( $name, $label, $value, $type = 'text', array $options = array() ) {
		$id = wp_unique_id( 'vwv-forms-field-' );
		echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label> ';
		if ( 'select' === $type ) {
			echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '">';
			foreach ( $options as $key => $text ) {
				echo '<option value="' . esc_attr( $key ) . '" ' . selected( $value, $key, false ) . '>' . esc_html( $text ) . '</option>';
			}
			echo '</select>';
		} elseif ( 'textarea' === $type ) {
			echo '<textarea id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" rows="4" cols="50" maxlength="16384">' . esc_textarea( $value ) . '</textarea>';
		} elseif ( 'checkbox' === $type ) {
			echo '<input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="checkbox" value="1" ' . checked( $value, true, false ) . '>';
		} else {
			echo '<input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( 'number' === $type ? 'number' : 'text' ) . '" value="' . esc_attr( $value ) . '" maxlength="254">';
		}
		echo '</p>';
	}

	/**
	 * Returns a secret-free local native host URL for one enabled fixed mapping.
	 *
	 * @since 1.0.0
	 * @param string $adapter Selected provider.
	 * @param int    $form Native form.
	 * @param int    $file Requested configured target, or zero for upload-only.
	 * @return string|WP_Error Fixed same-origin entry URL.
	 */
	public static function vwv_url( $adapter, $form, $file = 0 ) {
		$scope = self::vwv_host_scope( $adapter, $form, $file );
		return is_wp_error( $scope ) ? $scope : add_query_arg(
			array(
				'action'  => 'vwv_forms_entry',
				'adapter' => $adapter,
				'form'    => $form,
				'file'    => $file,
			),
			admin_url( 'admin-post.php' )
		);
	}

	/**
	 * Validates selectors against the existing server-owned enabled mapping.
	 *
	 * @since 1.0.0
	 * @param string $adapter Exact provider.
	 * @param int    $form Exact native form.
	 * @param int    $file Exact configured requested file.
	 * @return array|WP_Error Private mapping, never browser-created configuration.
	 */
	private static function vwv_host_scope( $adapter, $form, $file ) {
		if ( ! is_string( $adapter ) || ! isset( VWV_Forms::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 || ! is_int( $file ) || $file < 0 ) {
			return self::vwv_error( 'scope' );
		}
		$state = VWV_Admission::vwv_read();
		$map   = is_wp_error( $state ) ? null : ( $state['forms']['mappings'][ $adapter ][ $form ] ?? null );
		if ( ! is_array( $map ) || ! is_array( $map['targets'] ?? null ) || ! is_array( $map['uploads'] ?? null ) || count( $map['targets'] ) > 100 || count( $map['uploads'] ) > 30 || ! is_string( $map['revision'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $map['revision'] ) || true !== ( $state['forms']['enabled'][ $adapter ] ?? false ) || true !== ( $map['enabled'] ?? false ) || ( $file ? ! in_array( $file, array_column( $map['targets'], 'file' ), true ) : ( $map['targets'] || ! $map['uploads'] ) ) ) {
			return self::vwv_error( 'scope' );
		}
		return $map;
	}

	/**
	 * Supplies only a blank private-entry form; rendering never consumes context.
	 *
	 * @since 1.0.0
	 * @param array $attributes Fixed adapter/form/id selectors.
	 * @return string Escaped entry controls with no secret from URLs.
	 */
	public static function vwv_shortcode( $attributes = array() ) {
		if ( ! is_array( $attributes ) || array_diff( array_keys( $attributes ), array( 'adapter', 'form', 'id' ) ) ) {
			return '<p>' . esc_html__( 'Choose a configured protected form.', 'vaultweave' ) . '</p>';
		}
		foreach ( $attributes as $value ) {
			if ( ! is_string( $value ) && ! is_int( $value ) ) {
				return '<p>' . esc_html__( 'Choose a configured protected form.', 'vaultweave' ) . '</p>';
			}
		}
		$adapter = $attributes['adapter'] ?? '';
		$form    = self::vwv_int( (string) ( $attributes['form'] ?? '0' ), 1, PHP_INT_MAX );
		$file    = self::vwv_int( (string) ( $attributes['id'] ?? '0' ), 0, PHP_INT_MAX );
		$map     = null === $form || null === $file ? self::vwv_error( 'scope' ) : self::vwv_host_scope( $adapter, $form, $file );
		return is_wp_error( $map ) ? '<p role="status">' . esc_html__( 'This protected form connection is unavailable. Ask the site manager to review its setup.', 'vaultweave' ) . '</p>' : self::vwv_entry_form( $adapter, $form, $file );
	}

	/**
	 * Renders WPForms with a scoped action only for native non-AJAX submission.
	 *
	 * @since 1.0.0
	 * @param int $form Native form ID.
	 * @param int $file Requested file, or zero for an upload-only mapping.
	 * @return void
	 */
	private static function vwv_wpforms_display( int $form, int $file ) {
		$standard = static function ( array $data ) use ( $form ): bool {
			return (int) ( $data['id'] ?? 0 ) === $form && empty( $data['settings']['ajax_submit'] );
		};
		$action   = static function ( $url, array $data ) use ( $form, $file, $standard ) {
			return $standard( $data ) ? add_query_arg( 'vwv_wpforms', $form . ':' . $file, home_url( '/' ) ) : $url;
		};
		$nonce    = static function ( array $data ) use ( $form, $file, $standard ): void {
			if ( $standard( $data ) ) {
				wp_nonce_field( 'vwv_wpforms_submit:' . $form . ':' . $file, '_vwv_wpforms_submit', false );
			}
		};
		add_filter( 'wpforms_frontend_form_action', $action, 30, 2 );
		add_action( 'wpforms_frontend_output', $nonce, 30 );
		try {
			wpforms_display( $form, false, false );
		} finally {
			remove_filter( 'wpforms_frontend_form_action', $action, 30 );
			remove_action( 'wpforms_frontend_output', $nonce, 30 );
		}
	}

	/**
	 * Accepts the scoped WPForms POST before its standard frontend listener runs.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_wpforms_submit() {
		if ( ! isset( $_GET['vwv_wpforms'] ) ) {
			return;
		}
		if ( headers_sent() ) {
			exit;
		}
		self::vwv_host_headers();
		$request = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$method  = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		$query   = wp_parse_url( $request, PHP_URL_QUERY );
		if ( 'POST' !== $method || ! is_string( $query ) || wp_parse_url( home_url( '/' ), PHP_URL_PATH ) !== wp_parse_url( $request, PHP_URL_PATH ) || ! preg_match( '/^vwv_wpforms=([1-9][0-9]{0,18})(?::|%3[aA])(0|[1-9][0-9]{0,18})$/D', $query, $match ) ) {
			self::vwv_page( self::vwv_error( 'scope' ) );
			exit;
		}
		$form  = self::vwv_int( $match[1], 1, PHP_INT_MAX );
		$file  = self::vwv_int( $match[2], 0, PHP_INT_MAX );
		$nonce = isset( $_POST['_vwv_wpforms_submit'] ) && is_string( $_POST['_vwv_wpforms_submit'] ) ? sanitize_text_field( wp_unslash( $_POST['_vwv_wpforms_submit'] ) ) : '';
		if ( null === $form || null === $file || ! wp_verify_nonce( $nonce, 'vwv_wpforms_submit:' . $form . ':' . $file ) || ! function_exists( 'wpforms_display' ) ) {
			self::vwv_page( self::vwv_error( 'entry' ) );
			exit;
		}
		$post   = get_post( $form );
		$data   = $post instanceof WP_Post && 'wpforms' === $post->post_type && 'publish' === $post->post_status ? json_decode( $post->post_content, true ) : null;
		$scope  = self::vwv_host_scope( 'wpforms', $form, $file );
		$field  = is_wp_error( $scope ) ? '' : ( $scope['token_field'] ?? '' );
		$native = isset( $_POST['wpforms']['id'] ) && is_string( $_POST['wpforms']['id'] ) ? sanitize_text_field( wp_unslash( $_POST['wpforms']['id'] ) ) : '';
		$secret = isset( $_POST['wpforms']['fields'][ $field ] ) && is_string( $_POST['wpforms']['fields'][ $field ] ) ? filter_var( wp_unslash( $_POST['wpforms']['fields'][ $field ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/^[a-f0-9]{64}$/D' ) ) ) : false;
		if ( ! is_array( $data ) || ! empty( $data['settings']['ajax_submit'] ) || (string) $form !== $native || ! is_string( $secret ) || ! VWV_Forms::vwv_wpforms_submission_current( $form, $file, $secret ) ) {
			self::vwv_page( self::vwv_error( 'entry' ) );
			exit;
		}

		// Native WPForms handles this request on wp and retains its own validation or confirmation.
		add_action(
			'template_redirect',
			static function () use ( $form, $file, $field, $secret ) {
				self::vwv_wpforms_response( $form, $file, $field, $secret );
			},
			0
		);
	}

	/**
	 * Prints the provider's actual result with the separate protected status action.
	 *
	 * @since 1.0.0
	 * @param int    $form Native form ID.
	 * @param int    $file Requested file or zero.
	 * @param string $field Configured continuation field.
	 * @param string $secret Already verified live continuation submitted to the provider.
	 * @return never
	 */
	private static function vwv_wpforms_response( int $form, int $file, string $field, string $secret ): never {
		$head = self::vwv_prepare_form( 'wpforms', $form );
		if ( is_wp_error( $head ) ) {
			self::vwv_page( $head );
			exit;
		}
		self::$vwv_render = array(
			'adapter' => 'wpforms',
			'form'    => $form,
			'field'   => $field,
			'token'   => $secret,
		);
		add_filter( 'wpforms_field_properties', array( __CLASS__, 'vwv_wpforms_value' ), 30, 3 );
		ob_start();
		try {
			self::vwv_wpforms_display( $form, $file );
			$html = ob_get_contents();
		} finally {
			ob_end_clean();
			remove_filter( 'wpforms_field_properties', array( __CLASS__, 'vwv_wpforms_value' ), 30 );
			self::$vwv_render = array();
		}
		self::vwv_page( $html . self::vwv_entry_form( 'wpforms', $form, $file ), true );
		exit;
	}

	/**
	 * Builds initial POST entry and a separate nonce-protected result lookup.
	 *
	 * @since 1.0.0
	 * @param string $adapter Fixed provider.
	 * @param int    $form Fixed native form.
	 * @param int    $file Fixed requested target.
	 * @return string Escaped native controls with unique IDs and no nested forms.
	 */
	private static function vwv_entry_form( $adapter, $form, $file ) {
		$url = self::vwv_url( $adapter, $form, $file );
		if ( is_wp_error( $url ) ) {
			return '<p>' . esc_html__( 'The private form entry is unavailable.', 'vaultweave' ) . '</p>';
		}
		ob_start();
		echo '<section class="vwv-forms-entry"><h3>' . esc_html__( 'Open the private form', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Sign in when the file requires an account. A private link recipient can enter its grant number and secret below. They are submitted privately and never copied into this entry URL.', 'vaultweave' ) . '</p><form method="post" action="' . esc_url( $url ) . '">';
		self::vwv_hidden(
			array(
				'operation'  => 'entry',
				'adapter'    => $adapter,
				'form'       => $form,
				'file'       => $file,
				'_vwv_nonce' => wp_create_nonce( 'vwv_form_entry:' . $adapter . ':' . $form . ':' . $file ),
			)
		);
		if ( $file ) {
			self::vwv_control( 'grant', __( 'Private link grant number, when required', 'vaultweave' ), '' );
			$id = wp_unique_id( 'vwv-form-secret-' );
			echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Private link secret, when required', 'vaultweave' ) . '</label> <input id="' . esc_attr( $id ) . '" name="token" type="password" maxlength="64" autocomplete="off" value=""></p>';
		}
		echo '<button type="submit">' . esc_html__( 'Continue to native form', 'vaultweave' ) . '</button></form>';
		echo '<form method="post" action="' . esc_url( $url ) . '">';
		self::vwv_hidden(
			array(
				'operation'  => 'status',
				'adapter'    => $adapter,
				'form'       => $form,
				'file'       => $file,
				'_vwv_nonce' => wp_create_nonce( 'vwv_form_status:' . $adapter . ':' . $form . ':' . $file ),
			)
		);
		echo '<p>' . esc_html__( 'After the native form reports its result, check only receipts from this same private session. A browser success message alone grants no access.', 'vaultweave' ) . '</p><button type="submit">' . esc_html__( 'Check protected submission result', 'vaultweave' ) . '</button></form></section>';
		return ob_get_clean();
	}

	/**
	 * Prevents caching on the private native form response.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_host_headers() {
		nocache_headers();
		header( 'Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
		self::$vwv_private = true;
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true );
		}
	}

	/**
	 * Handles the actual native private host before any provider head output.
	 *
	 * @since 1.0.0
	 * @return void Emits a private page; no mutation from GET.
	 */
	public static function vwv_host() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? filter_var( wp_unslash( $_SERVER['REQUEST_METHOD'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
		if ( ! in_array( $method, array( 'GET', 'POST' ), true ) ) {
			status_header( 405 );
			return;
		}
		foreach ( array( 'token', 'grant', 'vwv_token', 'vwv_grant', '_vwv_nonce', 'context' ) as $secret ) {
			if ( isset( $_GET[ $secret ] ) ) {
				self::vwv_page( self::vwv_error( 'query_secret' ) );
				return;
			}
		}
		$source = array();
		foreach ( array( 'adapter', 'form', 'file' ) as $key ) {
			if ( 'POST' === $method && isset( $_POST['operation'] ) ) {
				$source[ $key ] = isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? filter_var( wp_unslash( $_POST[ $key ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : false;
			} else {
				$source[ $key ] = isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ? filter_var( wp_unslash( $_GET[ $key ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : false;
			}
		}
		$adapter = is_string( $source['adapter'] ) && strlen( $source['adapter'] ) <= 32 ? $source['adapter'] : '';
		$form    = self::vwv_int( $source['form'], 1, PHP_INT_MAX );
		$file    = self::vwv_int( $source['file'], 0, PHP_INT_MAX );
		$scope   = null === $form || null === $file ? self::vwv_error( 'scope' ) : self::vwv_host_scope( $adapter, $form, $file );
		if ( is_wp_error( $scope ) ) {
			self::vwv_page( $scope );
			return;
		}
		if ( headers_sent() ) {
			return;
		}
		self::vwv_host_headers();
		$operation = isset( $_POST['operation'] ) && is_string( $_POST['operation'] ) ? filter_var( wp_unslash( $_POST['operation'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
		if ( isset( $_POST['operation'] ) && ( ! is_string( $operation ) || strlen( $operation ) > 16 ) ) {
			self::vwv_page( self::vwv_error( 'operation' ) );
			return;
		}
		if ( 'GET' === $method ) {
			self::vwv_page( self::vwv_entry_form( $adapter, $form, $file ) );
			return;
		}
		if ( 'status' === $operation ) {
			$nonce = isset( $_POST['_vwv_nonce'] ) && is_string( $_POST['_vwv_nonce'] ) ? filter_var( wp_unslash( $_POST['_vwv_nonce'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
			if ( ! wp_verify_nonce( $nonce, 'vwv_form_status:' . $adapter . ':' . $form . ':' . $file ) ) {
				self::vwv_page( self::vwv_error( 'nonce' ) );
				return;
			}
			$result = VWV_Forms_Runtime::vwv_recent( $adapter, $form );
			self::vwv_page( is_wp_error( $result ) ? $result : self::vwv_results( $result ) );
			return;
		}
		if ( 'entry' === $operation ) {
			$values = array();
			foreach ( array( 'grant', 'token', '_vwv_nonce' ) as $key ) {
				if ( isset( $_POST[ $key ] ) && ( ! is_string( $_POST[ $key ] ) ) ) {
					self::vwv_page( self::vwv_error( 'entry' ) );
					return;
				}
				$values[ $key ] = isset( $_POST[ $key ] ) ? filter_var( wp_unslash( $_POST[ $key ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/\A[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*\z/uD' ) ) ) : '';
				if ( ! is_string( $values[ $key ] ) || strlen( $values[ $key ] ) > 128 ) {
					self::vwv_page( self::vwv_error( 'entry' ) );
					return;
				}
			}
			$opened = self::vwv_open( $adapter, $form, $file, $values['grant'], $values['token'], $values['_vwv_nonce'] );
			if ( is_wp_error( $opened ) ) {
				self::vwv_page( $opened );
				return;
			}
			$head = self::vwv_prepare_form( $adapter, $form );
			if ( is_wp_error( $head ) ) {
				self::vwv_page( $head );
				return;
			}
			self::vwv_page(
				self::vwv_render_form( $adapter, $form, $file, $values['grant'] ) . self::vwv_entry_form( $adapter, $form, $file ),
				'ninja_forms' !== $adapter
			);
			return;
		}
		if ( '' !== $operation ) {
			self::vwv_page( self::vwv_error( 'operation' ) );
			return;
		}
		// Native provider POST is not an entry certificate. Only its validated
		// success hook may consume the previously issued Forms context.
		$head = self::vwv_prepare_form( $adapter, $form );
		if ( is_wp_error( $head ) ) {
			self::vwv_page( $head );
			return;
		}
		$result = VWV_Forms_Runtime::vwv_recent( $adapter, $form );
		self::vwv_page( is_wp_error( $result ) ? $result : self::vwv_results( $result ) . self::vwv_entry_form( $adapter, $form, $file ) );
	}

	/**
	 * Renders observed receipt states with no fabricated send or provider success.
	 *
	 * @since 1.0.0
	 * @param array $results Current original-subject receipt DTOs.
	 * @return string Escaped private result markup.
	 */
	private static function vwv_results( array $results ) {
		if ( ! $results ) {
			return '<p role="status">' . esc_html__( 'No completed or reviewable protected receipt is available for this native session. Native form success and protected publication are separate checks.', 'vaultweave' ) . '</p>';
		}
		$mail = array(
			'off'        => __( 'Link email is Off.', 'vaultweave' ),
			'pending'    => __( 'Link email has not been queued.', 'vaultweave' ),
			'queued'     => __( 'Link email is queued; transport acceptance is unverified.', 'vaultweave' ),
			'accepted'   => __( 'The mail transport accepted the link message; inbox delivery is unverified.', 'vaultweave' ),
			'failed'     => __( 'The link mail failed and needs review.', 'vaultweave' ),
			'uncertain'  => __( 'The link mail result is uncertain and must not be replayed automatically.', 'vaultweave' ),
			'suppressed' => __( 'Link email is suppressed by current privacy rules.', 'vaultweave' ),
		);
		$html = '<section class="vwv-forms-results"><h3>' . esc_html__( 'Protected submission results', 'vaultweave' ) . '</h3>';
		foreach ( $results as $result ) {
			$html .= '<article><p role="status">' . esc_html( 'complete' === $result['status'] ? __( 'Configured protection and access completed.', 'vaultweave' ) : __( 'Protection needs review. No new access is confirmed by this receipt.', 'vaultweave' ) ) . '</p><p>' . esc_html( $mail[ $result['mail'] ] ?? __( 'Mail status is unavailable.', 'vaultweave' ) ) . '</p>';
			foreach ( $result['links'] as $link ) {
				$html .= '<p><a rel="noreferrer" href="' . esc_url( $link['url'] ) . '">' . esc_html( $link['label'] ) . '</a></p>';
			}
			$html .= '</article>';
		}
		return $html . '</section>';
	}

	/**
	 * Emits the private host after early native head preparation.
	 *
	 * Native markup is accepted only from the installed provider renderer. This
	 * allowlist is not a sanitizer for arbitrary browser HTML or script values.
	 *
	 * @since 1.0.0
	 * @param string|WP_Error $content Escaped plugin markup or genuine native output.
	 * @param bool            $native Whether actual provider script/form tags may be retained.
	 * @return void
	 */
	private static function vwv_page( $content, $native = false ) {
		if ( ! headers_sent() ) {
			nocache_headers();
			header( 'Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0' );
			header( 'Referrer-Policy: no-referrer' );
			header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
			header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset', 'UTF-8' ) );
		}
		if ( is_wp_error( $content ) ) {
			status_header( 409 );
			$content = '<p role="alert">' . esc_html__( 'This protected form action is unavailable. Review its native access, upload and privacy setup.', 'vaultweave' ) . ' <code>' . esc_html( $content->get_error_code() ) . '</code></p>';
		}
		if ( wp_style_is( 'vwv-frontend', 'registered' ) ) {
			wp_enqueue_style( 'vwv-frontend' );
		}
		$callbacks = array();
		if ( is_admin() ) {
			// Modern enqueue callbacks already replace these styles on the admin side.
			$callbacks = array( array( 'wp_print_styles', 'print_emoji_styles' ), array( 'wp_head', 'wp_admin_bar_header' ) );
			if ( function_exists( 'get_current_screen' ) && ! get_current_screen() ) {
				// This endpoint has no screen object for the toolbar's screen-specific link.
				$callbacks[] = array( 'admin_bar_menu', 'wp_admin_bar_edit_menu' );
			}
		}
		$removed = array();
		foreach ( $callbacks as $callback ) {
			$priority = has_action( $callback[0], $callback[1] );
			if ( false !== $priority && remove_action( $callback[0], $callback[1], $priority ) ) {
				$removed[] = array( $callback[0], $callback[1], $priority );
			}
		}
		try {
			echo '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="' . esc_attr( get_option( 'blog_charset', 'UTF-8' ) ) . '"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>' . esc_html__( 'Private form — VaultWeave', 'vaultweave' ) . '</title>';
			wp_head();
			echo '</head><body><main class="vwv-frontend"><h1>' . esc_html__( 'Private form', 'vaultweave' ) . '</h1>';
			echo wp_kses( $content, self::vwv_allowed_html( $native ) );
			echo '</main>';
			wp_footer();
			echo '</body></html>';
		} finally {
			foreach ( $removed as $callback ) {
				add_action( $callback[0], $callback[1], $callback[2] );
			}
		}
	}

	/**
	 * Preserves native form controls without generic post KSES stripping.
	 *
	 * @since 1.0.0
	 * @param bool $native Preserve scripts only from actual trusted native renderer.
	 * @return array Explicit per-tag attributes.
	 */
	public static function vwv_allowed_html( $native = false ) {
		$allowed = wp_kses_allowed_html( 'post' );
		$common  = array(
			'id'     => true,
			'class'  => true,
			'role'   => true,
			'aria-*' => true,
			'data-*' => true,
		);
		$tags    = array(
			'form'     => array( 'action', 'method', 'enctype', 'novalidate', 'target', 'accept-charset', 'name' ),
			'input'    => array( 'type', 'name', 'value', 'disabled', 'checked', 'required', 'readonly', 'multiple', 'min', 'max', 'step', 'maxlength', 'minlength', 'pattern', 'placeholder', 'accept', 'autocomplete', 'tabindex' ),
			'button'   => array( 'type', 'name', 'value', 'disabled', 'form', 'tabindex' ),
			'label'    => array( 'for' ),
			'select'   => array( 'name', 'multiple', 'required', 'disabled', 'size', 'tabindex' ),
			'option'   => array( 'value', 'selected', 'disabled' ),
			'optgroup' => array( 'label', 'disabled' ),
			'textarea' => array( 'name', 'rows', 'cols', 'maxlength', 'required', 'disabled', 'readonly', 'placeholder', 'tabindex' ),
			'fieldset' => array( 'disabled' ),
			'legend'   => array(),
		);
		foreach ( $tags as $tag => $attributes ) {
			$allowed[ $tag ] = array_merge( $common, array_fill_keys( $attributes, true ) );
		}
		if ( $native ) {
			$allowed['script'] = array(
				'id'    => true,
				'type'  => true,
				'src'   => true,
				'nonce' => true,
				'defer' => true,
				'async' => true,
			);
		}
		return $allowed;
	}

	/**
	 * Lists missing trusted composition without claiming runtime readiness.
	 *
	 * @since 1.0.0
	 * @return array Customer-facing missing setup labels.
	 */
	private static function vwv_missing() {
		$checks  = array(
			array( 'VWV_Source_Runtime', 'vwv_with_form_fence', __( 'Protected source publication', 'vaultweave' ) ),
			array( 'VWV_Vault', 'vwv_import_form', __( 'Protected source publication', 'vaultweave' ) ),
			array( 'VWV_Vault', 'vwv_form_publication', __( 'Protected publication receipts', 'vaultweave' ) ),
			array( 'VWV_Vault', 'vwv_form_evidence', __( 'Protected publication receipts', 'vaultweave' ) ),
			array( 'VWV_Delivery', 'vwv_issue_form', __( 'Scoped private link delivery', 'vaultweave' ) ),
			array( 'VWV_Delivery', 'vwv_form_activation', __( 'Scoped private link delivery', 'vaultweave' ) ),
			array( 'VWV_Delivery', 'vwv_form_evidence', __( 'Scoped private link delivery', 'vaultweave' ) ),
			array( 'VWV_Access_UI', 'vwv_entry_subject', __( 'Private existing-file entry', 'vaultweave' ) ),
			array( 'VWV_Reports', 'vwv_forms_privacy', __( 'Registered privacy export and erase', 'vaultweave' ) ),
		);
		$missing = array();
		foreach ( $checks as $check ) {
			if ( ! is_callable( array( $check[0], $check[1] ) ) ) {
				$missing[] = $check[2];
			}
		}
		return array_values( array_unique( $missing ) );
	}
}
