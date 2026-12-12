<?php
/**
 * Native bot widgets and request-local conjunction with existing gate domains.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Keeps bot evidence separate from native account and protected file authority.
 *
 * @since 1.0.0
 */
final class VWV_Gate_Runtime {

	/**
	 * Request-local prepared operations.
	 *
	 * @var array<string,array>
	 */
	private static array $vwv_prepared = array();

	/**
	 * Native core scopes, never accepted by object shape.
	 *
	 * @var array<int,array>
	 */
	private static array $vwv_native = array();

	/**
	 * Holds the exact raw transfer permission only for its synchronous consumer.
	 *
	 * @var array|null
	 */
	private static ?array $vwv_raw_permission = null;

	/**
	 * Installs only native handlers; disabled selections make no provider requests.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register(): void {
		add_action( 'init', array( __CLASS__, 'vwv_assets' ) );
		add_action( 'login_form', array( __CLASS__, 'vwv_login_form' ) );
		add_action( 'register_form', array( __CLASS__, 'vwv_register_form' ) );
		add_filter( 'authenticate', array( __CLASS__, 'vwv_authenticate' ), 99, 3 );
		add_filter( 'registration_errors', array( __CLASS__, 'vwv_registration_errors' ), 99, 3 );
		add_action( 'template_redirect', array( __CLASS__, 'vwv_page' ), 1 );
		add_action( 'admin_post_vwv_gate_begin', array( __CLASS__, 'vwv_begin_controller' ) );
		add_action( 'admin_post_nopriv_vwv_gate_begin', array( __CLASS__, 'vwv_begin_controller' ) );
	}

	/**
	 * Registers the scoped public controller script without loading a provider.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_assets(): void {
		wp_register_script( 'vwv-gate-runtime', plugins_url( 'assets/js/gate-runtime.js', VWV_FILE ), array(), VWV_VERSION, true );
	}

	/**
	 * Creates hook-free errors; translation is deferred to the rendering boundary.
	 *
	 * @since 1.0.0
	 * @param string $reason Nonsecret fixed reason.
	 * @return WP_Error Denial without native error or translation callbacks.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		$error = new WP_Error();
		$error->errors[ 'vwv_gate_runtime_' . $reason ] = array( '' );
		return $error;
	}

	/**
	 * Tests exact native hook wiring, never customer operation acceptance.
	 *
	 * @since 1.0.0
	 * @param string $surface Native selected surface.
	 * @return bool Whether this module's exact native callbacks are installed.
	 */
	public static function vwv_native_ready( string $surface ): bool {
		$controller = false !== has_action( 'admin_post_vwv_gate_begin', array( __CLASS__, 'vwv_begin_controller' ) ) && false !== has_action( 'admin_post_nopriv_vwv_gate_begin', array( __CLASS__, 'vwv_begin_controller' ) );
		if ( ! $controller ) {
			return false;
		}
		if ( 'upload' === $surface ) {
			return is_callable( array( 'VWV_Uploads', 'vwv_reverify' ) ) && is_callable( array( 'VWV_Frontend', 'vwv_upload_gate' ) ) && false !== has_action( 'admin_post_vwv_frontend', array( 'VWV_Frontend', 'vwv_handle' ) );
		}
		if ( 'login' === $surface ) {
			return ( ! defined( 'VWV_DISABLE_LOGIN_BOT_GATE' ) || is_bool( VWV_DISABLE_LOGIN_BOT_GATE ) ) && 10 === has_action( 'login_form', array( __CLASS__, 'vwv_login_form' ) ) && 99 === has_filter( 'authenticate', array( __CLASS__, 'vwv_authenticate' ) );
		}
		if ( 'registration' === $surface ) {
			return 10 === has_action( 'register_form', array( __CLASS__, 'vwv_register_form' ) ) && 99 === has_filter( 'registration_errors', array( __CLASS__, 'vwv_registration_errors' ) );
		}
		if ( 'download' === $surface ) {
			return 0 === has_action( 'template_redirect', array( 'VWV_Delivery', 'vwv_route' ) )
				&& 10 === has_action( 'admin_post_vwv_download_gate_challenge', array( 'VWV_Access_UI', 'vwv_download_challenge' ) )
				&& 10 === has_action( 'admin_post_nopriv_vwv_download_gate_challenge', array( 'VWV_Access_UI', 'vwv_download_challenge' ) )
				&& 10 === has_action( 'admin_post_vwv_download_gate_widget', array( 'VWV_Access_UI', 'vwv_download_widget' ) )
				&& 10 === has_action( 'admin_post_nopriv_vwv_download_gate_widget', array( 'VWV_Access_UI', 'vwv_download_widget' ) )
				&& 10 === has_action( 'admin_post_vwv_download_package_intent', array( 'VWV_Access_UI', 'vwv_download_package_intent' ) );
		}
		if ( 'account' === $surface ) {
			$detail = array( 'VWV_Frontend', 'vwv_shortcode' );
			return is_callable( $detail ) && ( $GLOBALS['shortcode_tags']['vaultweave_file'] ?? null ) === $detail
				&& ( $GLOBALS['shortcode_tags']['vaultweave_library'] ?? null ) === $detail
				&& is_callable( array( 'VWV_Access_UI', 'vwv_render_detail' ) )
				&& is_callable( array( 'VWV_Gate_Configuration', 'vwv_account_provider' ) )
				&& 10 === has_action( 'admin_post_vwv_access', array( 'VWV_Access_UI', 'vwv_handle' ) )
				&& 10 === has_action( 'admin_post_vwv_access_totp_challenge', array( 'VWV_Access_UI', 'vwv_account_challenge' ) )
				&& 10 === has_action( 'admin_post_vwv_access_totp_widget', array( 'VWV_Access_UI', 'vwv_account_widget' ) );
		}
		if ( 'intake' === $surface ) {
			$portal = array( 'VWV_Frontend', 'vwv_shortcode' );
			return is_callable( $portal ) && ( $GLOBALS['shortcode_tags']['vaultweave_portal'] ?? null ) === $portal
				&& 2 === has_action( 'template_redirect', array( 'VWV_Frontend', 'vwv_portal_private_headers' ) )
				&& 10 === has_action( 'init', array( 'VWV_Access_UI', 'vwv_register_request_index' ) )
				&& 10 === has_filter( 'vwv_request_index_ready', array( 'VWV_Request_Index', 'vwv_ready' ) )
				&& 10 === has_filter( 'vwv_access_ingress', array( 'VWV_Access_Runtime', 'vwv_ingress_callback' ) )
				&& 10 === has_action( 'admin_post_vwv_access_entry', array( 'VWV_Access_UI', 'vwv_entry' ) )
				&& 10 === has_action( 'admin_post_nopriv_vwv_access_entry', array( 'VWV_Access_UI', 'vwv_entry' ) )
				&& 10 === has_action( 'admin_post_vwv_access', array( 'VWV_Access_UI', 'vwv_handle' ) )
				&& 10 === has_action( 'admin_post_nopriv_vwv_access', array( 'VWV_Access_UI', 'vwv_handle' ) )
				&& 10 === has_action( 'admin_post_vwv_access_intake_widget', array( 'VWV_Access_UI', 'vwv_intake_widget' ) )
				&& 10 === has_action( 'admin_post_nopriv_vwv_access_intake_widget', array( 'VWV_Access_UI', 'vwv_intake_widget' ) );
		}
		return 'private_page' === $surface && 1 === has_action( 'template_redirect', array( __CLASS__, 'vwv_page' ) );
	}

	/**
	 * Reports requested wiring separately from enforcement and external validation.
	 *
	 * @since 1.0.0
	 * @param array $selection Current validated selection projection.
	 * @return array Safe runtime states without credentials or authority.
	 */
	public static function vwv_status( array $selection ): array {
		$states = array();
		foreach ( $selection['surfaces'] ?? array() as $surface => $provider ) {
			$states[ $surface ] = 'none' === $provider ? 'disabled' : ( self::vwv_native_ready( $surface ) ? 'ready_unverified' : 'adapter_unavailable' );
			if ( 'login' === $surface && 'none' !== $provider && defined( 'VWV_DISABLE_LOGIN_BOT_GATE' ) && true === VWV_DISABLE_LOGIN_BOT_GATE ) {
				$states[ $surface ] = 'server_disabled';
			}
		}
		return array(
			'enforced'          => false,
			'wiring'            => $states,
			'native_acceptance' => 'NOT_VERIFIED',
		);
	}

	/**
	 * Resolves a fixed genuine native scope against supplied current state.
	 *
	 * @since 1.0.0
	 * @param array  $state Supplied Admission candidate.
	 * @param string $surface Fixed selected surface.
	 * @param object $scope Genuine native issuer object, never browser data.
	 * @return array|WP_Error Pathless current native binding or unavailable issuer.
	 */
	private static function vwv_scope( array $state, string $surface, object $scope ): array|WP_Error {
		$id = spl_object_id( $scope );
		if ( isset( self::$vwv_native[ $id ] ) && self::$vwv_native[ $id ]['object'] === $scope ) {
			$row = self::$vwv_native[ $id ];
			if ( $surface !== $row['dto']['surface'] || ( $GLOBALS['current_user'] ?? null ) !== $row['user'] || $row['user']->ID !== $row['actor'] || self::vwv_cookie() !== $row['cookie'] || time() > $row['expires'] || self::vwv_attempt( false ) !== $row['attempt'] ) {
				return self::vwv_error( 'native_changed' );
			}
			return $row['dto'];
		}
		$issuer = array(
			'download' => 'VWV_Policy',
			'intake'   => 'VWV_Access_UI',
			'account'  => 'VWV_Access_UI',
			'upload'   => 'VWV_Uploads',
		)[ $surface ] ?? '';
		if ( '' === $issuer || ! class_exists( $issuer, false ) || ! is_callable( array( $issuer, 'vwv_bot_candidate' ) ) ) {
			return self::vwv_error( 'adapter_unavailable' );
		}
		$dto = $issuer::vwv_bot_candidate( $state, $scope );
		return $dto instanceof WP_Error || ! self::vwv_dto( $dto, $surface ) ? self::vwv_error( 'native_scope' ) : $dto;
	}

	/**
	 * Validates only the fixed internal DTO, without treating shape as authority.
	 *
	 * @since 1.0.0
	 * @param mixed  $dto Result from a fixed genuine native validator.
	 * @param string $surface Expected surface.
	 * @return bool Whether the bounded internal projection is unambiguous.
	 */
	private static function vwv_dto( mixed $dto, string $surface ): bool {
		$expected_action = array(
			'download' => 'download',
			'intake'   => 'intake',
			'upload'   => 'intake',
			'account'  => 'account',
		)[ $surface ] ?? '';
		if ( ! is_array( $dto ) || ! self::vwv_unreferenced( $dto ) || array_keys( $dto ) !== array( 'surface', 'action', 'subject', 'binding', 'guest', 'files', 'file' ) || $surface !== $dto['surface'] || $expected_action !== $dto['action'] || ! self::vwv_hex( $dto['subject'], 64 ) || ! is_array( $dto['binding'] ) || ! self::vwv_unreferenced( $dto['binding'] ) || array_keys( $dto['binding'] ) !== array( 'scope', 'source', 'selection' ) || ! is_string( $dto['guest'] ) || ( '' !== $dto['guest'] && ( 32 > strlen( $dto['guest'] ) || 512 < strlen( $dto['guest'] ) ) ) || ! is_array( $dto['files'] ) || ! self::vwv_unreferenced( $dto['files'] ) || ! array_is_list( $dto['files'] ) || 1000 < count( $dto['files'] ) || ! is_int( $dto['file'] ) || 0 > $dto['file'] || ( 'download' === $surface && 1 > $dto['file'] ) ) {
			return false;
		}
		foreach ( $dto['binding'] as $value ) {
			if ( ! self::vwv_hex( $value, 64 ) ) {
				return false;
			}
		}
		$seen = array();
		foreach ( $dto['files'] as $file ) {
			if ( ! is_int( $file ) || 1 > $file || isset( $seen[ $file ] ) ) {
				return false;
			}
			$seen[ $file ] = true;
		}
		return true;
	}

	/**
	 * Resolves current provider without granting any operation.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied current state.
	 * @param array $resolved Decrypted prepared Configuration projection.
	 * @param array $dto Actual native operation projection.
	 * @return string|WP_Error Requested provider, none or unavailable setup.
	 */
	private static function vwv_provider( array $state, array $resolved, array $dto ): string|WP_Error {
		if ( 'download' === $dto['surface'] ) {
			return VWV_Gate_Configuration::vwv_selection( $state, $dto['file'], $dto['files'] );
		}
		if ( 'private_page' === $dto['surface'] && ! in_array( $dto['file'], $resolved['selection']['private_pages'], true ) ) {
			return 'none';
		}
		return $resolved['selection']['surfaces'][ $dto['surface'] ] ?? self::vwv_error( 'surface' );
	}

	/**
	 * Prepares real native binding and decrypted configuration outside CAS.
	 *
	 * @since 1.0.0
	 * @param string $surface Selected native surface.
	 * @param object $native_scope Genuine native issuer object.
	 * @return array|WP_Error Internal prepared values, never public output.
	 */
	private static function vwv_open( string $surface, object $native_scope ): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( $state instanceof WP_Error ) {
			return $state;
		}
		$dto = self::vwv_scope( $state, $surface, $native_scope );
		if ( $dto instanceof WP_Error ) {
			return $dto;
		}
		$config = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $config instanceof WP_Error ) {
			return $config;
		}
		$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $config['handle'] );
		$provider = $resolved instanceof WP_Error ? $resolved : self::vwv_provider( $state, $resolved, $dto );
		if ( $provider instanceof WP_Error ) {
			VWV_Gate_Configuration::vwv_forget( $config['handle'] );
			return $provider;
		}
		$domain = 'none' === $provider ? array() : $resolved['configs'][ $provider ];
		if ( $domain instanceof WP_Error || ( 'none' !== $provider && 'configured_unverified' !== VWV_Bots::vwv_status( $provider, $domain )['status'] ) ) {
			VWV_Gate_Configuration::vwv_forget( $config['handle'] );
			return self::vwv_error( 'setup_required' );
		}
		return array(
			'state'         => $state,
			'dto'           => $dto,
			'configuration' => $config,
			'resolved'      => $resolved,
			'provider'      => $provider,
			'domain'        => $domain,
		);
	}

	/**
	 * Prepares an actual verified native operation without publishing continuity.
	 *
	 * @since 1.0.0
	 * @param string $surface Native operation surface.
	 * @param object $native_scope Opaque native authority object.
	 * @param array  $evidence Exact challenge, token and optional continuation fields.
	 * @return array|WP_Error Private preparation or safe denial.
	 */
	public static function vwv_prepare( string $surface, object $native_scope, array $evidence ): array|WP_Error {
		if ( 16 <= count( self::$vwv_prepared ) || array_keys( $evidence ) !== array( 'challenge', 'token', 'continuation' ) || ! self::vwv_hex( $evidence['challenge'], 64 ) || ! is_string( $evidence['token'] ) || 16384 < strlen( $evidence['token'] ) || ! is_string( $evidence['continuation'] ) || ( '' !== $evidence['continuation'] && ! self::vwv_hex( $evidence['continuation'], 64 ) ) ) {
			return self::vwv_error( 'evidence' );
		}
		$opened = self::vwv_open( $surface, $native_scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		$config_handle = $opened['configuration']['handle'];
		$bot_handle    = '';
		try {
			if ( 'none' === $opened['provider'] ) {
				return self::vwv_error( 'not_selected' );
			}
			$dto = $opened['dto'];
			if ( 'intake' === $surface && '' !== $evidence['continuation'] ) {
				return self::vwv_error( 'evidence' );
			}
			if ( '' === $evidence['continuation'] ) {
				$expected = 'intake' === $surface ? array(
					'action'  => $dto['action'],
					'subject' => $dto['subject'],
				) : array();
				$verified = VWV_Bots::vwv_verify( $opened['provider'], $evidence['challenge'], $evidence['token'], $opened['domain'], $dto['guest'], $expected );
				if ( $verified instanceof WP_Error ) {
					return $verified;
				}
			} elseif ( '' !== $evidence['token'] ) {
				return self::vwv_error( 'evidence' );
			}
			$current = VWV_Admission::vwv_read();
			if ( $current instanceof WP_Error || VWV_Gate_Configuration::vwv_candidate( $current, $config_handle ) instanceof WP_Error || self::vwv_scope( $current, $surface, $native_scope ) !== $dto ) {
				return self::vwv_error( 'changed' );
			}
			$bot = VWV_Bots::vwv_prepare( $opened['provider'], $evidence['challenge'], $dto['action'], $dto['subject'], $opened['domain'], $dto['binding'], $dto['guest'], $evidence['continuation'] );
			if ( $bot instanceof WP_Error ) {
				return $bot;
			}
			$bot_handle                    = $bot['handle'];
			$handle                        = bin2hex( random_bytes( 16 ) );
			self::$vwv_prepared[ $handle ] = array(
				'scope'         => $native_scope,
				'surface'       => $surface,
				'dto'           => $dto,
				'configuration' => $config_handle,
				'bot'           => $bot_handle,
				'continuing'    => '' !== $evidence['continuation'],
				'namespace'     => $current['gate_configuration'] ?? null,
				'present'       => array_key_exists( 'gate_configuration', $current ),
			);
			$config_handle                 = '';
			$bot_handle                    = '';
			return array(
				'handle'       => $handle,
				'continuation' => $bot['continuation'],
				'expires'      => $bot['expires'],
			);
		} finally {
			if ( '' !== $config_handle ) {
				VWV_Gate_Configuration::vwv_forget( $config_handle );
			}
			if ( '' !== $bot_handle ) {
				VWV_Bots::vwv_forget( $bot_handle );
			}
		}
	}

	/**
	 * Proposes bot consumption only within a caller's actual final Admission CAS.
	 *
	 * @since 1.0.0
	 * @param array  $state Current supplied Admission candidate.
	 * @param string $handle Genuine request-local preparation.
	 * @return array|WP_Error Proposed whole candidate or unchanged-state denial.
	 */
	public static function vwv_candidate( array $state, string $handle ): array|WP_Error {
		$row = self::$vwv_prepared[ $handle ] ?? null;
		if ( ! is_array( $row ) || array_key_exists( 'gate_configuration', $state ) !== $row['present'] || ( $state['gate_configuration'] ?? null ) !== $row['namespace'] ) {
			return self::vwv_error( 'changed' );
		}
		$dto      = self::vwv_scope( $state, $row['surface'], $row['scope'] );
		$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $row['configuration'] );
		if ( $dto instanceof WP_Error || $dto !== $row['dto'] || $resolved instanceof WP_Error ) {
			return self::vwv_error( 'changed' );
		}
		$provider = self::vwv_provider( $state, $resolved, $dto );
		if ( $provider instanceof WP_Error || 'none' === $provider || $resolved['configs'][ $provider ] instanceof WP_Error ) {
			return self::vwv_error( 'setup_required' );
		}
		if ( $row['continuing'] ) {
			$valid = VWV_Bots::vwv_continuation_state( $state, $row['bot'], $resolved['configs'][ $provider ], $dto['binding'], $dto['guest'] );
			return $valid instanceof WP_Error ? $valid : $state;
		}
		return VWV_Bots::vwv_consume_state( $state, $row['bot'], $resolved['configs'][ $provider ], $dto['binding'], $dto['guest'] );
	}

	/**
	 * Releases only this request's prepared internal domain handles.
	 *
	 * @since 1.0.0
	 * @param string $handle Exact preparation.
	 */
	public static function vwv_forget( string $handle ): void {
		$row = self::$vwv_prepared[ $handle ] ?? null;
		if ( is_array( $row ) ) {
			VWV_Gate_Configuration::vwv_forget( $row['configuration'] );
			VWV_Bots::vwv_forget( $row['bot'] );
			unset( self::$vwv_prepared[ $handle ] );
		}
	}

	/**
	 * Begins a genuine shared scope and renders only public widget information.
	 *
	 * @since 1.0.0
	 * @param string $surface Actual selected surface.
	 * @param object $native_scope Genuine native issuer object.
	 * @return string|WP_Error Escaped widget markup or unavailable adapter.
	 */
	public static function vwv_widget( string $surface, object $native_scope ): string|WP_Error {
		$opened = self::vwv_open( $surface, $native_scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		try {
			if ( 'none' === $opened['provider'] ) {
				return '';
			}
			$dto       = $opened['dto'];
			$challenge = VWV_Bots::vwv_begin( $opened['provider'], $dto['action'], $dto['subject'], $opened['domain'], $dto['guest'] );
			return $challenge instanceof WP_Error ? $challenge : self::vwv_markup( array( 'widget' => $challenge ) );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $opened['configuration']['handle'] );
		}
	}

	/**
	 * Provides scoped escaped fields and localized nonsecret widget feedback.
	 *
	 * @since 1.0.0
	 * @param array $data Public widget or native begin fields.
	 * @return string Escaped component with no credential or native proof.
	 */
	private static function vwv_markup( array $data ): string {
		wp_enqueue_script( 'vwv-gate-runtime' );
		$data['failed']   = __( 'Verification is unavailable. Refresh the form and try again. No protected operation has been approved.', 'vaultweave' );
		$data['checking'] = __( 'Complete the verification to continue.', 'vaultweave' );
		return '<div class="vwv-gate-runtime" data-vwv-gate="' . esc_attr( wp_json_encode( $data ) ) . '"><div data-vwv-gate-widget></div><p data-vwv-gate-status role="status" aria-live="polite"></p><input type="hidden" name="vwv_gate_challenge" value=""><input type="hidden" name="vwv_gate_token" value=""><input type="hidden" name="vwv_gate_nonce" value="' . esc_attr( $data['nonce'] ?? '' ) . '"><noscript>' . esc_html__( 'JavaScript and the configured verification service are required for this selected operation.', 'vaultweave' ) . '</noscript></div>';
	}

	/**
	 * Reads native cookie bytes without invoking identity or salt callbacks.
	 *
	 * @since 1.0.0
	 * @return string Exact native logged-in-cookie identity.
	 */
	private static function vwv_cookie(): string {
		if ( ! defined( 'LOGGED_IN_COOKIE' ) || ! isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return hash( 'sha256', '' );
		}
		if ( ! is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return 'invalid';
		}
		$value = filter_var( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ), FILTER_SANITIZE_ENCODED );
		return is_string( $value ) && 8192 >= strlen( $value ) ? hash( 'sha256', $value ) : 'invalid';
	}

	/**
	 * Reads or creates anti-replay continuity, never a named account identity.
	 *
	 * @since 1.0.0
	 * @param bool $create Whether an actual selected native render may issue it.
	 * @return string|WP_Error Current exact private attempt or cookie failure.
	 */
	private static function vwv_attempt( bool $create ): string|WP_Error {
		$value = isset( $_COOKIE['vwv_gate_attempt'] ) && is_string( $_COOKIE['vwv_gate_attempt'] ) ? filter_var( wp_unslash( $_COOKIE['vwv_gate_attempt'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/^[a-f0-9]{64}$/D' ) ) ) : '';
		if ( is_string( $value ) && self::vwv_hex( $value, 64 ) ) {
			return $value;
		}
		if ( ! $create || headers_sent() || ! is_ssl() ) {
			return self::vwv_error( 'attempt' );
		}
		$value = bin2hex( random_bytes( 32 ) );
		$path  = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		if ( ! setcookie(
			'vwv_gate_attempt',
			$value,
			array(
				'expires'  => time() + 600,
				'path'     => is_string( $path ) ? $path : '/',
				'secure'   => true,
				'httponly' => true,
				'samesite' => 'Lax',
			)
		) ) {
			return self::vwv_error( 'attempt' );
		}
		$_COOKIE['vwv_gate_attempt'] = $value;
		return $value;
	}

	/**
	 * Recognizes the actual native account script and core action.
	 *
	 * @since 1.0.0
	 * @param string $surface Login or registration.
	 * @param bool   $post Whether a real POST is required.
	 * @return bool Exact native route match, never a posted identity flag.
	 */
	private static function vwv_login_route( string $surface, bool $post ): bool {
		$path   = wp_parse_url( site_url( 'wp-login.php', 'login' ), PHP_URL_PATH );
		$script = isset( $_SERVER['SCRIPT_NAME'] ) && is_string( $_SERVER['SCRIPT_NAME'] ) ? filter_var( wp_unslash( $_SERVER['SCRIPT_NAME'] ), FILTER_SANITIZE_URL ) : '';
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		$action = $GLOBALS['action'] ?? 'login';
		return is_ssl() && $script === $path && ( ! $post || 'post' === $method ) && ( 'registration' === $surface ? 'register' === $action : 'login' === $action );
	}

	/**
	 * Selects current native provider without changing configuration.
	 *
	 * @since 1.0.0
	 * @param string $surface Real native selected surface.
	 * @param int    $page Optional actual page ID, default0.
	 * @return string|WP_Error Requested provider or off/unavailable.
	 */
	private static function vwv_selected( string $surface, int $page = 0 ): string|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( $state instanceof WP_Error ) {
			return $state;
		}
		$prepared = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $prepared instanceof WP_Error ) {
			return $prepared;
		}
		try {
			$current = VWV_Gate_Configuration::vwv_candidate( $state, $prepared['handle'] );
			if ( $current instanceof WP_Error ) {
				return $current;
			}
			if ( 'private_page' === $surface && ! in_array( $page, $current['selection']['private_pages'], true ) ) {
				return 'none';
			}
			return $current['selection']['surfaces'][ $surface ] ?? self::vwv_error( 'surface' );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $prepared['handle'] );
		}
	}

	/**
	 * Creates one genuine request-local native attempt scope.
	 *
	 * @since 1.0.0
	 * @param string $surface Native login, registration or selected page.
	 * @param string $login Actual canonical candidate login, empty for pages.
	 * @param string $email Actual registration candidate, empty otherwise.
	 * @param int    $page Actual native page, default0.
	 * @return object|WP_Error Unforgeable request-local scope, not account authority.
	 */
	private static function vwv_native_scope( string $surface, string $login, string $email, int $page = 0 ): object {
		$attempt = self::vwv_attempt( false );
		if ( $attempt instanceof WP_Error || 16 <= count( self::$vwv_native ) || 256 < strlen( $login ) || 254 < strlen( $email ) || preg_match( '/[\x00-\x1f\x7f]/', $login . $email ) ) {
			return self::vwv_error( 'native_scope' );
		}
		$user = wp_get_current_user();
		if ( ! $user instanceof WP_User || ( $GLOBALS['current_user'] ?? null ) !== $user ) {
			return self::vwv_error( 'native_scope' );
		}
		$projection                                   = array( $surface, $login, $email, $page, home_url( '/' ) );
		$subject                                      = hash( 'sha256', wp_json_encode( $projection ) );
		$object                                       = new stdClass();
		self::$vwv_native[ spl_object_id( $object ) ] = array(
			'object'  => $object,
			'user'    => $user,
			'actor'   => $user->ID,
			'cookie'  => self::vwv_cookie(),
			'attempt' => $attempt,
			'expires' => time() + 60,
			'dto'     => array(
				'surface' => $surface,
				'action'  => 'account',
				'subject' => $subject,
				'binding' => array(
					'scope'     => $subject,
					'source'    => hash( 'sha256', wp_json_encode( $projection ) ),
					'selection' => hash( 'sha256', $surface . ':' . $page ),
				),
				'guest'   => $user->ID ? '' : $attempt,
				'files'   => array(),
				'file'    => $page,
			),
		);
		return $object;
	}

	/**
	 * Renders an actual native core form's deferred candidate-bound widget.
	 *
	 * @since 1.0.0
	 * @param string $surface Login or registration.
	 */
	private static function vwv_core_form( string $surface ): void {
		if ( ! self::vwv_login_route( $surface, false ) || ( 'login' === $surface && defined( 'VWV_DISABLE_LOGIN_BOT_GATE' ) && true === VWV_DISABLE_LOGIN_BOT_GATE ) ) {
			return;
		}
		$provider = self::vwv_selected( $surface );
		if ( 'none' === $provider ) {
			return;
		}
		$attempt = self::vwv_attempt( isset( $_SERVER['REQUEST_METHOD'] ) && 'GET' === $_SERVER['REQUEST_METHOD'] );
		if ( $provider instanceof WP_Error || $attempt instanceof WP_Error ) {
			echo '<p role="alert">' . esc_html__( 'Verification is unavailable. Contact the site administrator.', 'vaultweave' ) . '</p>';
			return;
		}
		echo wp_kses(
			self::vwv_markup(
				array(
					'surface'  => $surface,
					'endpoint' => admin_url( 'admin-post.php' ),
					'nonce'    => wp_create_nonce( 'vwv_gate:' . $surface . ':' . hash( 'sha256', $attempt ) ),
				)
			),
			self::vwv_html()
		);
	}

	/**
	 * Adds the selected widget to the real core login form.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_login_form(): void {
		self::vwv_core_form( 'login' );
	}

	/**
	 * Adds the selected widget to the real core registration form.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register_form(): void {
		self::vwv_core_form( 'registration' );
	}

	/**
	 * Reads bounded native request fields, unslashing once at this boundary.
	 *
	 * @since 1.0.0
	 * @param string $key Exact POST field.
	 * @param int    $limit Maximum bytes.
	 * @param string $action Actual native nonce action.
	 * @return string|WP_Error Scalar field or invalid request.
	 */
	private static function vwv_post( string $key, int $limit, string $action ): string|WP_Error {
		if ( ! isset( $_POST['vwv_gate_nonce'] ) || ! is_string( $_POST['vwv_gate_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['vwv_gate_nonce'] ) ), $action ) ) {
			return self::vwv_error( 'nonce' );
		}
		$value = isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? filter_var( wp_unslash( $_POST[ $key ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/^[^\x00-\x1f\x7f]*$/D' ) ) ) : false;
		return is_string( $value ) && strlen( $value ) <= $limit ? $value : self::vwv_error( 'input' );
	}

	/**
	 * Verifies and consumes one actual core operation before its native effect.
	 *
	 * @since 1.0.0
	 * @param string $surface Real native surface.
	 * @param string $login Canonical native candidate.
	 * @param string $email Canonical native email, empty for login.
	 * @param int    $page Actual selected page, default0.
	 * @return true|WP_Error One consumed scoped bot proof or denial.
	 */
	private static function vwv_core_consume( string $surface, string $login, string $email, int $page = 0 ): true|WP_Error {
		$attempt   = self::vwv_attempt( false );
		$action    = $attempt instanceof WP_Error ? '' : 'vwv_gate:' . $surface . ':' . hash( 'sha256', $attempt );
		$nonce     = self::vwv_post( 'vwv_gate_nonce', 128, $action );
		$challenge = self::vwv_post( 'vwv_gate_challenge', 64, $action );
		$token     = self::vwv_post( 'vwv_gate_token', 16384, $action );
		if ( $attempt instanceof WP_Error || $nonce instanceof WP_Error || $challenge instanceof WP_Error || $token instanceof WP_Error || ! wp_verify_nonce( $nonce, 'vwv_gate:' . $surface . ':' . hash( 'sha256', $attempt ) ) ) {
			return self::vwv_error( 'verification' );
		}
		$scope = self::vwv_native_scope( $surface, $login, $email, $page );
		if ( $scope instanceof WP_Error ) {
			return $scope;
		}
		$prepared = self::vwv_prepare(
			$surface,
			$scope,
			array(
				'challenge'    => $challenge,
				'token'        => $token,
				'continuation' => '',
			)
		);
		if ( $prepared instanceof WP_Error ) {
			unset( self::$vwv_native[ spl_object_id( $scope ) ] );
			return $prepared;
		}
		try {
			$changed = VWV_Admission::vwv_change(
				static function ( $state ) use ( $prepared ) {
					return self::vwv_candidate( $state, $prepared['handle'] );
				}
			);
			return $changed instanceof WP_Error ? $changed : true;
		} finally {
			self::vwv_forget( $prepared['handle'] );
			unset( self::$vwv_native[ spl_object_id( $scope ) ] );
		}
	}

	/**
	 * Rejects selected native login before core creates an authentication cookie.
	 *
	 * @since 1.0.0
	 * @param mixed  $user Existing core authentication result.
	 * @param string $username Actual core candidate name.
	 * @param string $password Unused mandatory core hook argument; never retained.
	 * @return mixed Original native result or bot denial.
	 */
	public static function vwv_authenticate( mixed $user, string $username, string $password ): mixed {
		unset( $password );
		if ( ! self::vwv_login_route( 'login', true ) || ! $user instanceof WP_User ) {
			return $user;
		}
		if ( defined( 'VWV_DISABLE_LOGIN_BOT_GATE' ) ) {
			if ( true === VWV_DISABLE_LOGIN_BOT_GATE ) {
				return $user;
			}
			if ( ! is_bool( VWV_DISABLE_LOGIN_BOT_GATE ) ) {
				return self::vwv_customer_error();
			}
		}
		$provider = self::vwv_selected( 'login' );
		if ( 'none' === $provider ) {
			return $user;
		}
		$verified = $provider instanceof WP_Error ? $provider : self::vwv_core_consume( 'login', trim( $username ), '' );
		return $verified instanceof WP_Error ? self::vwv_customer_error() : $user;
	}

	/**
	 * Preserves native registration errors and denies before core user creation.
	 *
	 * @since 1.0.0
	 * @param WP_Error $errors Core's current registration errors.
	 * @param string   $login Actual sanitized core username.
	 * @param string   $email Actual filtered core email.
	 * @return WP_Error Existing errors or an added bot verification denial.
	 */
	public static function vwv_registration_errors( WP_Error $errors, string $login, string $email ): WP_Error {
		if ( ! self::vwv_login_route( 'registration', true ) || $errors->has_errors() ) {
			return $errors;
		}
		$provider = self::vwv_selected( 'registration' );
		if ( 'none' === $provider ) {
			return $errors;
		}
		if ( $provider instanceof WP_Error || true !== self::vwv_core_consume( 'registration', $login, $email ) ) {
			$failure = self::vwv_customer_error();
			$errors->add( $failure->get_error_code(), $failure->get_error_message() );
		}
		return $errors;
	}

	/**
	 * Returns useful localized customer feedback outside a pure candidate.
	 *
	 * @since 1.0.0
	 * @return WP_Error Safe selected-operation failure.
	 */
	private static function vwv_customer_error(): WP_Error {
		return new WP_Error( 'vwv_gate_verification', __( 'Verification could not be completed. Refresh the form and try again, or contact the site administrator. Normal account and protected access rules still apply.', 'vaultweave' ) );
	}

	/**
	 * Resolves a selected page through native readability without changing access.
	 *
	 * @since 1.0.0
	 * @param int $page Exact native page.
	 * @return true|WP_Error Current native readability and password approval.
	 */
	private static function vwv_page_allowed( int $page ): true|WP_Error {
		$post = get_post( $page );
		if ( ! $post || 'page' !== $post->post_type || ( 'publish' !== $post->post_status && ! current_user_can( 'read_post', $page ) ) || post_password_required( $post ) || ! in_array( $post->post_status, array( 'publish', 'private' ), true ) ) {
			return self::vwv_error( 'page' );
		}
		return true;
	}

	/**
	 * Gates an exact selected native page before its template emits content.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_page(): void {
		if ( ! is_page() ) {
			return;
		}
		$page     = get_queried_object_id();
		$provider = self::vwv_selected( 'private_page', $page );
		if ( 'none' === $provider ) {
			return;
		}
		if ( $provider instanceof WP_Error || self::vwv_page_allowed( $page ) instanceof WP_Error ) {
			wp_die( esc_html__( 'This page is unavailable.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		nocache_headers();
		if ( isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'] ) {
			$result = self::vwv_core_consume( 'private_page', '', '', $page );
			if ( true === $result && true === self::vwv_page_allowed( $page ) ) {
				return;
			}
			wp_die( esc_html__( 'Verification failed. Reload this page for a fresh challenge.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$attempt = self::vwv_attempt( true );
		if ( $attempt instanceof WP_Error ) {
			wp_die( esc_html__( 'Verification requires secure cookies.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$markup = self::vwv_markup(
			array(
				'surface'  => 'private_page',
				'page'     => $page,
				'endpoint' => admin_url( 'admin-post.php' ),
				'nonce'    => wp_create_nonce( 'vwv_gate:private_page:' . hash( 'sha256', $attempt ) ),
			)
		);
		status_header( 403 );
		header( 'Referrer-Policy: no-referrer' );
		echo '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="' . esc_attr( get_bloginfo( 'charset' ) ) . '"><title>' . esc_html__( 'Verification required', 'vaultweave' ) . '</title>';
		wp_head();
		echo '</head><body><main><h1>' . esc_html__( 'Verification required', 'vaultweave' ) . '</h1><form method="post" action="' . esc_url( get_permalink( $page ) ) . '">' . wp_kses( $markup, self::vwv_html() ) . '<button type="submit">' . esc_html__( 'Continue to page', 'vaultweave' ) . '</button></form></main>';
		wp_footer();
		echo '</body></html>';
		exit;
	}

	/**
	 * Begins candidate-bound public widgets using a real native render nonce.
	 *
	 * @since 1.0.0
	 * @param array $input Already-unslashed bounded begin fields.
	 * @return array|WP_Error Public domain widget fields, never account authority.
	 */
	public static function vwv_begin( array $input ): array|WP_Error {
		if ( array_diff( array_keys( $input ), array( 'surface', 'nonce', 'login', 'email', 'page' ) ) || ! is_string( $input['surface'] ?? null ) || ! in_array( $input['surface'], array( 'login', 'registration', 'private_page' ), true ) || ! is_string( $input['nonce'] ?? null ) || 128 < strlen( $input['nonce'] ) || ! is_ssl() ) {
			return self::vwv_error( 'input' );
		}
		$surface = $input['surface'];
		$attempt = self::vwv_attempt( false );
		if ( $attempt instanceof WP_Error || ! wp_verify_nonce( $input['nonce'], 'vwv_gate:' . $surface . ':' . hash( 'sha256', $attempt ) ) || ! self::vwv_native_ready( $surface ) || ( 'login' === $surface && defined( 'VWV_DISABLE_LOGIN_BOT_GATE' ) && true === VWV_DISABLE_LOGIN_BOT_GATE ) ) {
			return self::vwv_error( 'nonce' );
		}
		$login = $input['login'] ?? '';
		$email = $input['email'] ?? '';
		$page  = $input['page'] ?? 0;
		if ( ! is_string( $login ) || ! is_string( $email ) || ! is_int( $page ) || ( 'private_page' === $surface ? ( '' !== $login || '' !== $email || 1 > $page || self::vwv_page_allowed( $page ) instanceof WP_Error ) : ( 0 !== $page || ( 'login' === $surface && '' !== $email ) ) ) || ( 'registration' === $surface && ! get_option( 'users_can_register' ) ) ) {
			return self::vwv_error( 'input' );
		}
		$login = sanitize_user( $login );
		$scope = self::vwv_native_scope( $surface, $login, $email, $page );
		if ( $scope instanceof WP_Error ) {
			return $scope;
		}
		$opened = self::vwv_open( $surface, $scope );
		try {
			if ( $opened instanceof WP_Error || 'none' === $opened['provider'] ) {
				return self::vwv_error( 'setup_required' );
			}
			return VWV_Bots::vwv_begin( $opened['provider'], 'account', $opened['dto']['subject'], $opened['domain'], $opened['dto']['guest'] );
		} finally {
			if ( is_array( $opened ) ) {
				VWV_Gate_Configuration::vwv_forget( $opened['configuration']['handle'] );
			}
			unset( self::$vwv_native[ spl_object_id( $scope ) ] );
		}
	}

	/**
	 * Serves only native public widget preparation, never a protected effect.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_begin_controller(): void {
		$raw = filter_input_array( INPUT_POST, FILTER_UNSAFE_RAW );
		$raw = is_array( $raw ) ? wp_unslash( $raw ) : array();
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] || array_diff( array_keys( $raw ), array( 'action', 'surface', 'nonce', 'login', 'email', 'page' ) ) || 'vwv_gate_begin' !== ( $raw['action'] ?? null ) ) {
			wp_send_json_error( array( 'message' => self::vwv_customer_error()->get_error_message() ), 400 );
		}
		unset( $raw['action'] );
		if ( isset( $raw['page'] ) ) {
			if ( ! is_string( $raw['page'] ) || ! preg_match( '/^[1-9][0-9]{0,9}$/D', $raw['page'] ) ) {
				wp_send_json_error( array( 'message' => self::vwv_customer_error()->get_error_message() ), 400 );
			}
			$raw['page'] = (int) $raw['page'];
		}
		$result = self::vwv_begin( $raw );
		nocache_headers();
		if ( $result instanceof WP_Error ) {
			wp_send_json_error( array( 'message' => self::vwv_customer_error()->get_error_message() ), 400 );
		}
		wp_send_json_success( $result );
	}

	/**
	 * Checks exact lowercase hexadecimal machine values without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Supplied value.
	 * @param int   $length Exact byte length.
	 * @return bool Whether the value has the required shape.
	 */
	private static function vwv_hex( mixed $value, int $length ): bool {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Allows only this module's escaped widget controls at the final echo boundary.
	 *
	 * @since 1.0.0
	 * @return array<string,array<string,bool>> Exact scoped markup attributes.
	 */
	private static function vwv_html(): array {
		return array(
			'div'      => array(
				'class'                => true,
				'data-vwv-gate'        => true,
				'data-vwv-gate-widget' => true,
			),
			'p'        => array(
				'data-vwv-gate-status' => true,
				'role'                 => true,
				'aria-live'            => true,
			),
			'input'    => array(
				'type'  => true,
				'name'  => true,
				'value' => true,
			),
			'noscript' => array(),
		);
	}

	/**
	 * Rejects references in one fixed internal DTO container without callbacks.
	 *
	 * @since 1.0.0
	 * @param array $value Flat owned container.
	 * @return bool Whether no element has a mutable reference alias.
	 */
	private static function vwv_unreferenced( array $value ): bool {
		foreach ( array_keys( $value ) as $key ) {
			if ( null !== ReflectionReference::fromArrayElement( $value, $key ) ) {
				return false;
			}
		}
		return true;
	}
	/**
	 * Prepares actual upload verification using the existing private operation map.
	 *
	 * @since 1.0.0
	 * @param object $native_scope Genuine Uploads scope.
	 * @param array  $evidence Actual challenge and provider token.
	 * @return array|WP_Error Existing opaque preparation or denial.
	 */
	public static function vwv_prepare_upload( object $native_scope, array $evidence ): array|WP_Error {
		if ( '' !== ( $evidence['continuation'] ?? null ) ) {
			return self::vwv_error( 'evidence' );
		}
		$prepared = self::vwv_prepare( 'upload', $native_scope, $evidence );
		if ( $prepared instanceof WP_Error ) {
			return $prepared;
		}
		$key   = hash( 'sha256', $evidence['challenge'] );
		$state = VWV_Admission::vwv_read();
		$entry = $state instanceof WP_Error ? null : ( $state['bots']['challenges'][ $key ] ?? null );
		if ( ! is_array( $entry ) || 'verified' !== ( $entry['phase'] ?? null ) || 'intake' !== ( $entry['action'] ?? null ) ) {
			self::vwv_forget( $prepared['handle'] );
			return self::vwv_error( 'evidence' );
		}
		self::$vwv_prepared[ $prepared['handle'] ]['upload'] = array(
			'challenge' => $key,
			'actor'     => $entry['actor'],
			'session'   => $entry['session'],
			'provider'  => $entry['provider'],
			'subject'   => $entry['subject'],
			'config'    => $entry['config'],
			'created'   => $entry['created'],
			'expires'   => $entry['expires'],
		);
		return $prepared;
	}

	/**
	 * Consumes intake evidence in the caller's original current-state transaction.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual candidate, never a cached allow decision.
	 * @param string $handle Existing private preparation.
	 * @param object $current_native_scope Independently derived actual domain scope.
	 * @return array|WP_Error Exact state and typed spent evidence.
	 */
	public static function vwv_upload_consume_state( array $state, string $handle, object $current_native_scope ): array|WP_Error {
		$row = self::$vwv_prepared[ $handle ] ?? null;
		$dto = self::vwv_scope( $state, 'upload', $current_native_scope );
		if ( ! is_array( $row ) || ! isset( $row['upload'] ) || $row['continuing'] || 'upload' !== $row['surface'] || $dto instanceof WP_Error || $dto !== $row['dto'] ) {
			return self::vwv_error( 'upload' );
		}
		$next  = self::vwv_candidate( $state, $handle );
		$entry = $next instanceof WP_Error ? $next : VWV_Bots::vwv_consumed_receipt_state( $next, $row['upload'] );
		if ( $entry instanceof WP_Error ) {
			return $entry;
		}
		return array(
			'state'    => $next,
			'evidence' => array(
				'challenge' => $row['upload']['challenge'],
				'provider'  => $entry['provider'],
				'actor'     => $entry['actor'],
				'session'   => $entry['session'],
				'subject'   => $entry['subject'],
				'config'    => $entry['config'],
				'created'   => $entry['created'],
				'expires'   => $entry['expires'],
				'gate'      => hash( 'sha256', maybe_serialize( array( $row['present'], $row['namespace'] ) ) ),
				'binding'   => $dto['binding'],
			),
		);
	}

	/**
	 * Rechecks a consumed replacement immediately before its native effect.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual candidate or freshly read current state.
	 * @param string $handle Original genuine upload preparation.
	 * @return true|WP_Error Live exact operation or denial, never a second consume.
	 */
	public static function vwv_upload_effect_state( array $state, string $handle ): true|WP_Error {
		$row = self::$vwv_prepared[ $handle ] ?? null;
		if ( ! is_array( $row ) || ! isset( $row['upload'] ) || $row['continuing'] || 'upload' !== $row['surface'] || array_key_exists( 'gate_configuration', $state ) !== $row['present'] || ( $state['gate_configuration'] ?? null ) !== $row['namespace'] ) {
			return self::vwv_error( 'upload' );
		}
		$dto    = self::vwv_scope( $state, 'upload', $row['scope'] );
		$config = VWV_Gate_Configuration::vwv_candidate( $state, $row['configuration'] );
		$entry  = VWV_Bots::vwv_consumed_receipt_state( $state, $row['upload'] );
		return $dto instanceof WP_Error || $dto !== $row['dto'] || $config instanceof WP_Error || $entry instanceof WP_Error ? self::vwv_error( 'changed' ) : true;
	}

	/**
	 * Starts a short hold after an ordinary native download permits this request.
	 *
	 * @since 1.0.0
	 * @param object $scope Genuine ordinary-file Policy scope.
	 * @param string $browser Fresh server-issued first-party browser attempt.
	 * @return array|WP_Error Public provider widget fields or refusal.
	 */
	public static function vwv_download_hold_begin( object $scope, string $browser ): array|WP_Error {
		if ( ! is_ssl() ) {
			return self::vwv_error( 'download_hold' );
		}
		$opened = self::vwv_open( 'download', $scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		$config = $opened['configuration']['handle'];
		try {
			$state  = $opened['state'];
			$intent = VWV_Policy::vwv_download_intent( $state, $scope );
			$owner  = VWV_Policy::vwv_download_browser( $browser );
			if ( 'none' === $opened['provider'] || $intent instanceof WP_Error || $owner instanceof WP_Error || $owner['key'] !== $intent['browser'] ) {
				return self::vwv_error( 'download_hold' );
			}
			$key = 'vwv_download_' . $owner['key'];
			if ( false !== get_transient( $key ) ) {
				return self::vwv_error( 'download_hold' );
			}
			$subject = $opened['dto']['subject'];
			$widget  = VWV_Bots::vwv_begin( $opened['provider'], 'download', $subject, $opened['domain'], $owner['guest'] );
			if ( $widget instanceof WP_Error ) {
				return $widget;
			}
			$public   = array_intersect_key( $widget, array_flip( array( 'provider', 'site_key', 'mode', 'key_type', 'action', 'cdata' ) ) );
			$expires  = min( time() + 120, $widget['expires'], 0 < $intent['deadline'] ? $intent['deadline'] : PHP_INT_MAX );
			$current  = VWV_Admission::vwv_read();
			$payload  = wp_json_encode(
				array(
					'intent'    => $intent,
					'provider'  => $opened['provider'],
					'action'    => 'download',
					'subject'   => $subject,
					'challenge' => $widget['challenge'],
					'config'    => self::vwv_download_config_stamp( $state ),
					'expires'   => $expires,
					'widget'    => $public,
				)
			);
			$lifetime = $expires - time();
			if ( ! is_string( $payload ) || 4096 < strlen( $payload ) || $lifetime <= 0 || $current instanceof WP_Error || VWV_Policy::vwv_download_intent( $current, $scope ) !== $intent || VWV_Gate_Configuration::vwv_candidate( $current, $config ) instanceof WP_Error ) {
				return self::vwv_error( 'download_hold' );
			}
			$row = array(
				'payload' => $payload,
				'seal'    => self::vwv_download_hold_seal( $owner['key'], $payload ),
			);
			return set_transient( $key, $row, $lifetime ) ? $public : self::vwv_error( 'download_hold' );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $config );
		}
	}

	/**
	 * Returns the public provider widget from the current private browser hold.
	 *
	 * @since 1.0.0
	 * @param string $browser Opaque attempt from the private first-party cookie.
	 * @return array|WP_Error Exact public widget fields or refusal.
	 */
	public static function vwv_download_hold_view( string $browser ): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		$held  = $state instanceof WP_Error ? $state : self::vwv_download_hold_current( $state, $browser );
		if ( $held instanceof WP_Error ) {
			return $held;
		}
		if ( ! isset( $held['zip'] ) && ! isset( $held['raw'] ) ) {
			return $held['widget'];
		}
		$observed = self::vwv_download_package_observe( $state, $held );
		return is_array( $observed ) && is_array( $observed['widget'] ) ? $observed['widget'] : self::vwv_error( 'changed' );
	}

	/**
	 * Verifies the exact held Download action before the original native retry.
	 *
	 * @since 1.0.0
	 * @param string $browser Opaque attempt from the private first-party cookie.
	 * @param string $proof Bounded provider response from the first-party form.
	 * @return true|WP_Error Exact verified receipt or refusal.
	 */
	public static function vwv_download_hold_verify( string $browser, string $proof ): true|WP_Error {
		if ( '' === $proof || 16384 < strlen( $proof ) ) {
			return self::vwv_error( 'evidence' );
		}
		$state = VWV_Admission::vwv_read();
		$held  = $state instanceof WP_Error ? $state : self::vwv_download_hold_current( $state, $browser );
		if ( $held instanceof WP_Error ) {
			return $held;
		}
		$config = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $config instanceof WP_Error ) {
			return $config;
		}
		try {
			$provider = $held['provider'];
			$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $config['handle'] );
			$domain   = $resolved instanceof WP_Error ? $resolved : ( $resolved['configs'][ $provider ] ?? null );
			if ( ! is_array( $domain ) ) {
				return self::vwv_error( 'setup_required' );
			}
			$verified = VWV_Bots::vwv_verify(
				$provider,
				$held['challenge'],
				$proof,
				$domain,
				$held['guest'],
				array(
					'action'  => $held['action'],
					'subject' => $held['subject'],
				)
			);
			if ( $verified instanceof WP_Error ) {
				return $verified;
			}
			$current = VWV_Admission::vwv_read();
			return true === $verified['verified'] && $provider === $verified['provider'] && $held['challenge'] === $verified['challenge'] && ! $current instanceof WP_Error && self::vwv_download_hold_current( $current, $browser ) === $held ? true : self::vwv_error( 'changed' );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $config['handle'] );
		}
	}

	/**
	 * Prepares already verified evidence for one ordinary byte reservation.
	 *
	 * No provider call or continuation publication occurs here.
	 *
	 * @since 1.0.0
	 * @param object $scope Fresh genuine Policy scope for this ordinary request.
	 * @param string $browser Private first-party browser attempt.
	 * @param array  $context Same sealed native context used to issue the scope.
	 * @param array  $representation Resolved version and member of the planned native stream.
	 * @param int    $bytes Planned response byte count.
	 * @param string $request Exact internal transfer ID.
	 * @return object|WP_Error Private typed reservation proof or denial.
	 */
	public static function vwv_download_hold_reservation( object $scope, string $browser, array $context, array $representation, int $bytes, string $request ): object {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( ! in_array( $method, array( 'GET', 'POST' ), true ) || 0 > $bytes || ! self::vwv_hex( $request, 32 ) || 16 <= count( self::$vwv_prepared ) ) {
			return self::vwv_error( 'evidence' );
		}
		$opened = self::vwv_open( 'download', $scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		$config = $opened['configuration']['handle'];
		try {
			$state  = $opened['state'];
			$held   = self::vwv_download_hold_current( $state, $browser );
			$intent = VWV_Policy::vwv_download_intent( $state, $scope );
			$native = VWV_Policy::vwv_download_reservation( $state, $scope, $context, $representation );
			$dto    = $opened['dto'];
			if ( $held instanceof WP_Error || ( $held['intent'] ?? null ) !== $intent || $native instanceof WP_Error || $dto['subject'] !== $held['subject'] || $opened['provider'] !== $held['provider'] ) {
				return self::vwv_error( 'changed' );
			}
			$bot = VWV_Bots::vwv_prepare( $held['provider'], $held['challenge'], $held['action'], $held['subject'], $opened['domain'], $dto['binding'], $dto['guest'] );
			if ( $bot instanceof WP_Error ) {
				return $bot;
			}
			$proof = new stdClass();
			self::$vwv_prepared[ 'download:' . spl_object_id( $proof ) ] = array(
				'scope'         => $scope,
				'surface'       => 'download',
				'dto'           => $dto,
				'configuration' => $config,
				'bot'           => $bot['handle'],
				'namespace'     => $state['gate_configuration'] ?? null,
				'present'       => array_key_exists( 'gate_configuration', $state ),
				'reservation'   => $proof,
				'operation'     => array( $dto['file'], $native['actor'], $bytes, $native['grant'], $native['seal'], $request ),
				'expires'       => min( $held['expires'], $bot['expires'] ),
			);
			$config = '';
			return $proof;
		} finally {
			if ( '' !== $config ) {
				VWV_Gate_Configuration::vwv_forget( $config );
			}
		}
	}

	/**
	 * Proposes proof consumption for only the exact ordinary Admission operation.
	 *
	 * @since 1.0.0
	 * @param array  $state Current authoritative Admission candidate.
	 * @param object $proof Genuine private Download reservation proof.
	 * @param int    $file Exact native file.
	 * @param int    $actor Exact native actor.
	 * @param int    $bytes Exact planned response byte count.
	 * @param string $grant Exact validated grant or empty.
	 * @param array  $context Original sealed native Policy context.
	 * @param string $request Exact internally generated transfer ID.
	 * @return array|WP_Error Proposed state for the existing byte reservation, or denial.
	 */
	public static function vwv_download_reservation_state( array $state, object $proof, int $file, int $actor, int $bytes, string $grant, array $context, string $request ): array|WP_Error {
		$current = self::vwv_prepared_state( $state, 'download:' . spl_object_id( $proof ), false, true );
		if ( $current instanceof WP_Error ) {
			return $current;
		}
		$row = $current['row'];
		if ( $row['reservation'] !== $proof || time() >= $row['expires'] || array( $file, $actor, $bytes, $grant, $context['seal'] ?? null, $request ) !== $row['operation'] ) {
			return self::vwv_error( 'changed' );
		}
		return VWV_Bots::vwv_consume_state( $state, $row['bot'], $current['config'], $current['dto']['binding'], $current['dto']['guest'] );
	}

	/**
	 * Releases one private Download reservation preparation.
	 *
	 * @since 1.0.0
	 * @param object $proof Exact private preparation.
	 * @return void
	 */
	public static function vwv_forget_download_reservation( object $proof ): void {
		$handle = 'download:' . spl_object_id( $proof );
		if ( ( self::$vwv_prepared[ $handle ]['reservation'] ?? null ) === $proof ) {
			self::vwv_forget( $handle );
		}
	}

	/**
	 * Matches the hold to a freshly authorized ordinary HEAD.
	 *
	 * @since 1.0.0
	 * @param object $scope New native scope derived using the actual HEAD request.
	 * @param string $browser Opaque attempt from the private first-party cookie.
	 * @return string|WP_Error Read-only preparation for the final current-state check.
	 */
	public static function vwv_download_hold_head( object $scope, string $browser ): string|WP_Error {
		$state = VWV_Admission::vwv_read();
		$held  = $state instanceof WP_Error ? $state : self::vwv_download_hold_current( $state, $browser );
		if ( $held instanceof WP_Error ) {
			return $held;
		}
		$scope_intent = VWV_Policy::vwv_download_intent( $state, $scope );
		$dto          = self::vwv_scope( $state, 'download', $scope );
		if ( ( $held['intent'] ?? null ) !== $scope_intent || $dto instanceof WP_Error || $dto['subject'] !== $held['subject'] ) {
			return self::vwv_error( 'changed' );
		}
		return self::vwv_prepare_download_head( $scope, $held['challenge'] );
	}

	/**
	 * Starts the server-owned hold for an eligible full or ordered subset ZIP.
	 *
	 * @since 1.0.0
	 * @param int    $package Current native package ID.
	 * @param string $revision Exact package revision from the picker.
	 * @param string $mode Native full_zip or subset_zip operation.
	 * @param string $entries Empty for full ZIP or the exact ordered subset.
	 * @param string $browser Fresh first-party browser attempt.
	 * @return true|WP_Error Held challenge or refusal, without widget data.
	 */
	public static function vwv_package_zip_hold_begin( int $package, string $revision, string $mode, string $entries, string $browser ): true|WP_Error {
		$intent = VWV_Delivery::vwv_package_zip_intent( $package, $revision, $mode, $entries, $browser );
		if ( $intent instanceof WP_Error ) {
			return $intent;
		}
		$zip = array(
			'package'  => $package,
			'revision' => $revision,
			'mode'     => $mode,
			'entries'  => $entries,
			'binding'  => $intent['binding'],
		);
		return self::vwv_package_download_hold_begin(
			array( 'zip' => $zip ),
			$intent,
			self::vwv_download_zip_subject( $zip ),
			$browser,
			static fn() => VWV_Delivery::vwv_package_zip_intent( $package, $revision, $mode, $entries, $browser )
		);
	}

	/**
	 * Starts the fixed first-party Download hold for an eligible raw package member.
	 *
	 * @since 1.0.0
	 * @param int    $package Current native package ID.
	 * @param string $revision Exact package definition revision.
	 * @param string $entry Exact selected native raw entry.
	 * @param string $browser Fresh first-party browser attempt.
	 * @param bool   $grant_free Whether the fixed controller cannot carry a native grant.
	 * @return true|WP_Error Held challenge or refusal, without widget or grant data.
	 */
	public static function vwv_package_raw_hold_begin( int $package, string $revision, string $entry, string $browser, bool $grant_free = false ): true|WP_Error {
		$intent  = VWV_Delivery::vwv_package_raw_intent( $package, $revision, $entry, $browser, $grant_free );
		$subject = $intent instanceof WP_Error ? $intent : self::vwv_package_raw_subject( $intent );
		if ( $subject instanceof WP_Error ) {
			return $subject;
		}
		return self::vwv_package_download_hold_begin(
			array(
				'raw' => array(
					'package'  => $package,
					'revision' => $revision,
					'entry'    => $entry,
					'binding'  => $intent['binding'],
				),
			),
			$intent,
			$subject,
			$browser,
			static fn() => VWV_Delivery::vwv_package_raw_intent( $package, $revision, $entry, $browser, $grant_free )
		);
	}

	/**
	 * Runs the existing native raw transfer using the matched ready first-party hold.
	 *
	 * @since 1.0.0
	 * @param int    $package Current native package ID.
	 * @param string $revision Exact package definition revision.
	 * @param string $entry Exact selected native raw entry.
	 * @param string $browser Bound first-party browser attempt.
	 * @param bool   $started Whether the native attachment response has started.
	 * @return mixed Native transfer result or safe refusal.
	 */
	public static function vwv_package_raw_hold_transfer( int $package, string $revision, string $entry, string $browser, bool &$started ): mixed {
		$state = VWV_Admission::vwv_read();
		$held  = $state instanceof WP_Error ? $state : self::vwv_download_hold_current( $state, $browser );
		if ( $held instanceof WP_Error ) {
			return $held;
		}
		$raw = $held['raw'] ?? null;
		if ( ! is_array( $raw ) || array( $package, $revision, $entry ) !== array( $raw['package'], $raw['revision'], $raw['entry'] ) ) {
			return self::vwv_error( 'changed' );
		}
		$observed = self::vwv_download_package_observe( $state, $held );
		if ( $observed instanceof WP_Error || 'ready' !== $observed['status'] ) {
			return self::vwv_error( 'changed' );
		}
		return VWV_Delivery::vwv_package_raw_transfer( $package, $revision, $entry, $browser, $held['challenge'], $started, min( $held['expires'], $observed['expires'] ) );
	}

	/**
	 * Starts the same existing Download verifier for a private typed package selection.
	 *
	 * @since 1.0.0
	 * @param array    $selection Canonical raw member or ZIP identity.
	 * @param array    $intent Authoritative current logical intent.
	 * @param string   $subject Private representation-specific verifier subject.
	 * @param string   $browser Fresh first-party browser attempt.
	 * @param callable $current_intent Reads the same current logical intent.
	 * @return true|WP_Error Held challenge or safe refusal.
	 */
	private static function vwv_package_download_hold_begin( array $selection, array $intent, string $subject, string $browser, callable $current_intent ): true|WP_Error {
		$owner = VWV_Policy::vwv_download_browser( $browser );
		$state = VWV_Admission::vwv_read();
		if ( $owner instanceof WP_Error || $state instanceof WP_Error || '' !== $owner['guest'] ) {
			return self::vwv_error( 'download_hold' );
		}
		$key = 'vwv_download_' . $owner['key'];
		if ( false !== self::vwv_download_hold_row( $key ) || $current_intent() !== $intent ) {
			return self::vwv_error( 'download_hold' );
		}
		$config = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $config instanceof WP_Error ) {
			return $config;
		}
		try {
			$provider = $intent['provider'];
			$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $config['handle'] );
			$domain   = $resolved instanceof WP_Error ? $resolved : ( $resolved['configs'][ $provider ] ?? null );
			if ( ! is_array( $domain ) || 'configured_unverified' !== VWV_Bots::vwv_status( $provider, $domain )['status'] ) {
				return self::vwv_error( 'setup_required' );
			}
			$widget = VWV_Bots::vwv_begin( $provider, 'download', $subject, $domain );
			if ( $widget instanceof WP_Error ) {
				return $widget;
			}
			$expires  = min( time() + 120, $widget['expires'], 0 < $intent['deadline'] ? $intent['deadline'] : PHP_INT_MAX );
			$lifetime = $expires - time();
			$current  = VWV_Admission::vwv_read();
			if ( 0 >= $lifetime || $current instanceof WP_Error || VWV_Gate_Configuration::vwv_candidate( $current, $config['handle'] ) instanceof WP_Error || VWV_Policy::vwv_download_browser( $browser ) !== $owner || $current_intent() !== $intent || false !== self::vwv_download_hold_row( $key ) ) {
				return self::vwv_error( 'changed' );
			}
			$payload = wp_json_encode(
				array_merge(
					$selection,
					array(
						'provider'  => $provider,
						'action'    => 'download',
						'subject'   => $subject,
						'challenge' => $widget['challenge'],
						'config'    => self::vwv_download_config_stamp( $state ),
						'expires'   => $expires,
					)
				)
			);
			if ( ! is_string( $payload ) || 4096 < strlen( $payload ) ) {
				return self::vwv_error( 'download_hold' );
			}
			$row = array(
				'payload' => $payload,
				'seal'    => self::vwv_download_hold_seal( $owner['key'], $payload ),
			);
			return set_transient( $key, $row, $lifetime ) ? true : self::vwv_error( 'download_hold' );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $config['handle'] );
		}
	}

	/**
	 * Prepares verified ZIP evidence before entering the native archive lifetime.
	 *
	 * @since 1.0.0
	 * @param int    $package Current native package ID.
	 * @param string $revision Exact current package revision.
	 * @param string $mode Native full_zip or subset_zip operation.
	 * @param string $entries Empty for full ZIP or exact ordered subset.
	 * @param string $browser Bound first-party attempt from the native controller.
	 * @return object|WP_Error Private proof for one native archive reservation.
	 */
	public static function vwv_package_zip_hold_reservation( int $package, string $revision, string $mode, string $entries, string $browser ): object {
		if ( ! self::vwv_package_zip_request() || 16 <= count( self::$vwv_prepared ) ) {
			return self::vwv_error( 'evidence' );
		}
		$state = VWV_Admission::vwv_read();
		$owner = VWV_Policy::vwv_download_browser( $browser );
		if ( $state instanceof WP_Error || $owner instanceof WP_Error || '' !== $owner['guest'] ) {
			return self::vwv_error( 'changed' );
		}
		$key  = 'vwv_download_' . $owner['key'];
		$row  = self::vwv_download_hold_row( $key );
		$held = self::vwv_download_hold_current( $state, $browser );
		$zip  = $held instanceof WP_Error ? null : ( $held['zip'] ?? null );
		if ( ! is_array( $zip ) || array( $package, $revision, $mode, $entries ) !== array( $zip['package'], $zip['revision'], $zip['mode'], $zip['entries'] ) || ! is_array( $row ) || self::vwv_download_hold_row( $key ) !== $row ) {
			return self::vwv_error( 'changed' );
		}
		$config = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $config instanceof WP_Error ) {
			return $config;
		}
		$handle = $config['handle'];
		try {
			$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $handle );
			$domain   = $resolved instanceof WP_Error ? null : ( $resolved['configs'][ $held['provider'] ] ?? null );
			if ( ! is_array( $domain ) ) {
				return self::vwv_error( 'setup_required' );
			}
			$binding = array(
				'scope'     => $zip['binding'],
				'source'    => hash( 'sha256', 'vwv_package_zip_source:' . $zip['binding'] ),
				'selection' => hash( 'sha256', 'vwv_package_zip_selection:' . $mode . ':' . $entries ),
			);
			$bot     = VWV_Bots::vwv_prepare( $held['provider'], $held['challenge'], 'download', $held['subject'], $domain, $binding );
			if ( $bot instanceof WP_Error ) {
				return $bot;
			}
			$proof = new stdClass();
			self::$vwv_prepared[ 'package_zip:' . spl_object_id( $proof ) ] = array(
				'reservation'   => $proof,
				'zip'           => $zip,
				'browser'       => $browser,
				'key'           => $key,
				'row'           => $row,
				'provider'      => $held['provider'],
				'configuration' => $handle,
				'bot'           => $bot['handle'],
				'binding'       => $binding,
				'expires'       => min( $held['expires'], $bot['expires'] ),
			);
			$handle = '';
			return $proof;
		} finally {
			if ( '' !== $handle ) {
				VWV_Gate_Configuration::vwv_forget( $handle );
			}
		}
	}

	/**
	 * Shares the exact private ZIP scope only within a synchronous native callback.
	 *
	 * @since 1.0.0
	 * @param object   $proof Original private ZIP preparation.
	 * @param callable $consume Native package callback.
	 * @return mixed Callback result or safe refusal.
	 */
	public static function vwv_with_package_zip_scope( object $proof, callable $consume ): mixed {
		$row = self::vwv_package_zip_preparation( $proof );
		return $row instanceof WP_Error ? $row : $consume( $row['zip'], $row['browser'] );
	}

	/**
	 * Proposes consumption of the exact verified ZIP proof in the native package CAS.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact current Admission candidate.
	 * @param object $proof Original private ZIP preparation.
	 * @param array  $intent Exact logical intent checked within the native archive frame.
	 * @return array|WP_Error Candidate with only the matching bot proof consumed.
	 */
	public static function vwv_package_zip_reservation_state( array $state, object $proof, array $intent ): array|WP_Error {
		$row = self::vwv_package_zip_preparation( $proof );
		if ( $row instanceof WP_Error || ( $intent['binding'] ?? null ) !== $row['zip']['binding'] || ( $intent['provider'] ?? null ) !== $row['provider'] ) {
			return self::vwv_error( 'changed' );
		}
		$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $row['configuration'] );
		$domain   = $resolved instanceof WP_Error ? null : ( $resolved['configs'][ $row['provider'] ] ?? null );
		return is_array( $domain ) ? VWV_Bots::vwv_consume_state( $state, $row['bot'], $domain, $row['binding'] ) : self::vwv_error( 'changed' );
	}

	/**
	 * Releases the exact request-local ZIP preparation after its native callback.
	 *
	 * @since 1.0.0
	 * @param object $proof Original private ZIP preparation.
	 * @return void
	 */
	public static function vwv_forget_package_zip_reservation( object $proof ): void {
		$handle = 'package_zip:' . spl_object_id( $proof );
		if ( ( self::$vwv_prepared[ $handle ]['reservation'] ?? null ) === $proof ) {
			self::vwv_forget( $handle );
		}
	}

	/**
	 * Rechecks the exact attempt and lifetime using the read-only hold accessor.
	 *
	 * @since 1.0.0
	 * @param object $proof Original private ZIP preparation.
	 * @return array|WP_Error Exact private preparation or safe refusal.
	 */
	private static function vwv_package_zip_preparation( object $proof ): array|WP_Error {
		$row = self::$vwv_prepared[ 'package_zip:' . spl_object_id( $proof ) ] ?? null;
		if ( ! is_array( $row ) || $row['reservation'] !== $proof || time() >= $row['expires'] || ! self::vwv_package_zip_request() || self::vwv_download_hold_row( $row['key'] ) !== $row['row'] ) {
			return self::vwv_error( 'changed' );
		}
		return $row;
	}

	/**
	 * Identifies the supported native ZIP request with its actual Referrer boundary.
	 *
	 * @since 1.0.0
	 * @return bool Whether the request is a supported native ZIP GET.
	 */
	private static function vwv_package_zip_request(): bool {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		return 'GET' === $method && is_ssl() && ! isset( $_SERVER['HTTP_REFERER'] );
	}

	/**
	 * Reports only current proof status and remaining lifetime for this exact ZIP.
	 *
	 * @since 1.0.0
	 * @param int    $package Current native package ID.
	 * @param string $revision Exact package revision from the picker.
	 * @param string $mode Native full_zip or subset_zip operation.
	 * @param string $entries Empty for full ZIP or the exact ordered subset.
	 * @param string $browser Bound first-party browser attempt.
	 * @return array|WP_Error Pending or ready with positive seconds of validity, or refusal.
	 */
	public static function vwv_package_zip_hold_status( int $package, string $revision, string $mode, string $entries, string $browser ): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		$held  = $state instanceof WP_Error ? $state : self::vwv_download_hold_current( $state, $browser );
		if ( $held instanceof WP_Error ) {
			return $held;
		}
		$zip = $held['zip'] ?? null;
		if ( ! is_array( $zip ) || array( $package, $revision, $mode, $entries ) !== array( $zip['package'], $zip['revision'], $zip['mode'], $zip['entries'] ) ) {
			return self::vwv_error( 'changed' );
		}
		return self::vwv_download_package_hold_status( $state, $held );
	}

	/**
	 * Reports only current proof status for this exact unlinked raw member.
	 *
	 * @since 1.0.0
	 * @param int    $package Current native package ID.
	 * @param string $revision Exact package definition revision.
	 * @param string $entry Exact selected native raw entry.
	 * @param string $browser Bound first-party browser attempt.
	 * @return array|WP_Error Pending or ready with positive seconds of validity, or refusal.
	 */
	public static function vwv_package_raw_hold_status( int $package, string $revision, string $entry, string $browser ): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		$held  = $state instanceof WP_Error ? $state : self::vwv_download_hold_current( $state, $browser, true );
		if ( $held instanceof WP_Error ) {
			return $held;
		}
		$raw = $held['raw'] ?? null;
		if ( ! is_array( $raw ) || array( $package, $revision, $entry ) !== array( $raw['package'], $raw['revision'], $raw['entry'] ) ) {
			return self::vwv_error( 'changed' );
		}
		return self::vwv_download_package_hold_status( $state, $held );
	}

	/**
	 * Projects the existing verifier phase and remaining private hold lifetime.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission snapshot.
	 * @param array $held Exact current typed package hold.
	 * @return array|WP_Error Status with positive lifetime or refusal.
	 */
	private static function vwv_download_package_hold_status( array $state, array $held ): array|WP_Error {
		$observed = self::vwv_download_package_observe( $state, $held );
		if ( $observed instanceof WP_Error ) {
			return $observed;
		}
		$ttl = min( $held['expires'], $observed['expires'] ) - time();
		return 0 < $ttl ? array(
			'status' => $observed['status'],
			'ttl'    => $ttl,
		) : self::vwv_error( 'changed' );
	}

	/**
	 * Matches an authenticated ZIP hold to fresh native logical authorization.
	 *
	 * @since 1.0.0
	 * @param array  $held Authenticated first-party hold.
	 * @param string $browser Bound first-party browser attempt.
	 * @return bool Whether the exact chosen operation remains eligible.
	 */
	private static function vwv_download_zip_current( array $held, string $browser ): bool {
		$zip = $held['zip'];
		if ( array_keys( $held ) !== array( 'zip', 'provider', 'action', 'subject', 'challenge', 'config', 'expires' ) || ! is_array( $zip ) || array_keys( $zip ) !== array( 'package', 'revision', 'mode', 'entries', 'binding' ) || ! is_int( $zip['package'] ) || ! is_string( $zip['revision'] ) || ! is_string( $zip['mode'] ) || ! is_string( $zip['entries'] ) || ! self::vwv_hex( $zip['binding'], 64 ) || ! self::vwv_hex( $held['challenge'], 64 ) || 'download' !== $held['action'] || self::vwv_download_zip_subject( $zip ) !== $held['subject'] ) {
			return false;
		}
		$intent = VWV_Delivery::vwv_package_zip_intent( $zip['package'], $zip['revision'], $zip['mode'], $zip['entries'], $browser );
		return ! $intent instanceof WP_Error && $intent['binding'] === $zip['binding'] && $intent['provider'] === $held['provider'];
	}

	/**
	 * Uses the original verifier to observe the exact held native challenge.
	 *
	 * @since 1.0.0
	 * @param array $state Current authoritative Admission snapshot.
	 * @param array $held Freshly rechecked browser hold.
	 * @return array|WP_Error Current native challenge phase and optional public widget.
	 */
	private static function vwv_download_package_observe( array $state, array $held ): array|WP_Error {
		$config = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $config instanceof WP_Error ) {
			return $config;
		}
		try {
			$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $config['handle'] );
			$domain   = $resolved instanceof WP_Error ? $resolved : ( $resolved['configs'][ $held['provider'] ] ?? null );
			return is_array( $domain ) ? VWV_Bots::vwv_download_observe_state( $state, $held['provider'], $held['challenge'], $held['subject'], $domain ) : self::vwv_error( 'setup_required' );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $config['handle'] );
		}
	}

	/**
	 * Keys the native proof subject to this exact archive without sending its scope.
	 *
	 * @since 1.0.0
	 * @param array $zip Exact server-owned ZIP selection.
	 * @return string Domain-separated opaque subject for the existing Download verifier.
	 */
	private static function vwv_download_zip_subject( array $zip ): string {
		return hash_hmac( 'sha256', 'vwv_package_zip_download:' . $zip['mode'] . ':' . $zip['binding'], wp_salt( 'nonce' ) );
	}

	/**
	 * Reads a retained Download hold without expiring or refreshing its row.
	 *
	 * @since 1.0.0
	 * @param string $key Exact server-derived Download hold key.
	 * @return mixed Raw stored value, or false when no live option row exists.
	 */
	private static function vwv_download_hold_row( string $key ): mixed {
		if ( wp_using_ext_object_cache() || wp_installing() ) {
			return wp_cache_get( $key, 'transient' );
		}

		$timeout = get_option( '_transient_timeout_' . $key, false );
		if ( is_string( $timeout ) && (string) (int) $timeout === $timeout ) {
			$timeout = (int) $timeout;
		}
		if ( ! is_int( $timeout ) || $timeout <= time() ) {
			return false;
		}

		return get_option( '_transient_' . $key, false );
	}

	/**
	 * Matches a sealed raw hold to current native authorization and representation.
	 *
	 * A grant-bound hold still requires the genuine package credential header.
	 *
	 * @since 1.0.0
	 * @param array  $held Authenticated first-party hold.
	 * @param string $browser Bound first-party browser attempt.
	 * @param bool   $grant_free Whether the current browser picker permits only an unlinked member.
	 * @return bool Whether the exact raw selection remains eligible.
	 */
	private static function vwv_download_raw_current( array $held, string $browser, bool $grant_free ): bool {
		$raw = $held['raw'];
		if ( array_keys( $held ) !== array( 'raw', 'provider', 'action', 'subject', 'challenge', 'config', 'expires' ) || ! is_array( $raw ) || array_keys( $raw ) !== array( 'package', 'revision', 'entry', 'binding' ) || ! is_int( $raw['package'] ) || 0 >= $raw['package'] || ! self::vwv_hex( $raw['revision'], 32 ) || ! self::vwv_hex( $raw['entry'], 24 ) || ! self::vwv_hex( $raw['binding'], 64 ) || ! self::vwv_hex( $held['challenge'], 64 ) || 'download' !== $held['action'] ) {
			return false;
		}
		$intent = VWV_Delivery::vwv_package_raw_intent( $raw['package'], $raw['revision'], $raw['entry'], $browser, $grant_free );
		return ! $intent instanceof WP_Error && $intent['binding'] === $raw['binding'] && $intent['provider'] === $held['provider'] && self::vwv_package_raw_subject( $intent ) === $held['subject'];
	}

	/**
	 * Reopens the live browser hold and checks its current target and provider.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot.
	 * @param string $browser Opaque attempt from the private first-party cookie.
	 * @param bool   $grant_free_raw Whether raw picker status requires an unlinked member.
	 * @return array|WP_Error Server-issued hold or refusal.
	 */
	private static function vwv_download_hold_current( array $state, string $browser, bool $grant_free_raw = false ): array|WP_Error {
		$owner = is_ssl() ? VWV_Policy::vwv_download_browser( $browser ) : self::vwv_error( 'download_hold' );
		if ( $owner instanceof WP_Error ) {
			return $owner;
		}
		$row = self::vwv_download_hold_row( 'vwv_download_' . $owner['key'] );
		if ( ! is_array( $row ) || array_keys( $row ) !== array( 'payload', 'seal' ) || ! is_string( $row['payload'] ) || 4096 < strlen( $row['payload'] ) || ! self::vwv_hex( $row['seal'], 64 ) || ! hash_equals( self::vwv_download_hold_seal( $owner['key'], $row['payload'] ), $row['seal'] ) ) {
			return self::vwv_error( 'download_hold' );
		}
		$held = json_decode( $row['payload'], true, 12 );
		if ( ! is_array( $held ) || ! is_int( $held['expires'] ?? null ) || time() >= $held['expires'] || self::vwv_download_config_stamp( $state ) !== ( $held['config'] ?? null ) ) {
			return self::vwv_error( 'changed' );
		}
		if ( isset( $held['raw'] ) ) {
			if ( '' !== $owner['guest'] || ! self::vwv_download_raw_current( $held, $browser, $grant_free_raw ) || VWV_Admission::vwv_read() !== $state ) {
				return self::vwv_error( 'changed' );
			}
			$held['guest'] = '';
			return $held;
		}
		if ( isset( $held['zip'] ) ) {
			if ( '' !== $owner['guest'] || ! self::vwv_download_zip_current( $held, $browser ) ) {
				return self::vwv_error( 'changed' );
			}
			$held['guest'] = '';
			return $held;
		}
		if ( ( $held['intent']['browser'] ?? null ) !== $owner['key'] ) {
			return self::vwv_error( 'changed' );
		}
		$target   = $held['intent']['target'];
		$provider = VWV_Gate_Configuration::vwv_selection( $state, $target['file'] );
		if ( $provider !== $held['provider'] || VWV_Policy::vwv_download_target( $state, $target['file'], $target['requested_version'], $target['requested_member'] ) !== $target ) {
			return self::vwv_error( 'changed' );
		}
		$held['guest'] = $owner['guest'];
		return $held;
	}

	/**
	 * Keys current provider configuration for the life of a Download attempt.
	 *
	 * @since 1.0.0
	 * @param array $state Actual Admission state.
	 * @return string Keyed configuration identity.
	 */
	private static function vwv_download_config_stamp( array $state ): string {
		return hash_hmac( 'sha256', maybe_serialize( $state['gate_configuration'] ?? null ), wp_salt( 'nonce' ) );
	}

	/**
	 * Authenticates the bounded hold payload to its native browser key.
	 *
	 * @since 1.0.0
	 * @param string $browser_key Keyed private browser and session identity.
	 * @param string $payload Exact internally serialized hold.
	 * @return string Hold seal.
	 */
	private static function vwv_download_hold_seal( string $browser_key, string $payload ): string {
		return hash_hmac( 'sha256', 'vwv_download_hold:' . $browser_key . ':' . $payload, wp_salt( 'nonce' ) );
	}

	/**
	 * Prepares existing verified evidence for selected download HEAD.
	 *
	 * @since 1.0.0
	 * @param object $native_scope Genuine current native download scope.
	 * @param string $challenge Verified challenge obtained from the private hold.
	 * @return string|WP_Error Private read-only preparation or denial.
	 */
	public static function vwv_prepare_download_head( object $native_scope, string $challenge ): string|WP_Error {
		if ( 16 <= count( self::$vwv_prepared ) || ! self::vwv_hex( $challenge, 64 ) ) {
			return self::vwv_error( 'evidence' );
		}
		$opened = self::vwv_open( 'download', $native_scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		$config = $opened['configuration']['handle'];
		$bot    = '';
		try {
			if ( 'none' === $opened['provider'] ) {
				return self::vwv_error( 'not_selected' );
			}
			$dto      = $opened['dto'];
			$prepared = VWV_Bots::vwv_prepare_head( $opened['provider'], $challenge, $dto['subject'], $opened['domain'], $dto['binding'], $dto['guest'] );
			if ( $prepared instanceof WP_Error ) {
				return $prepared;
			}
			$bot                           = $prepared;
			$handle                        = bin2hex( random_bytes( 16 ) );
			self::$vwv_prepared[ $handle ] = array(
				'scope'         => $native_scope,
				'surface'       => 'download',
				'dto'           => $dto,
				'configuration' => $config,
				'bot'           => $bot,
				'head'          => true,
				'namespace'     => $opened['state']['gate_configuration'] ?? null,
				'present'       => array_key_exists( 'gate_configuration', $opened['state'] ),
			);
			$config                        = '';
			$bot                           = '';
			return $handle;
		} finally {
			if ( '' !== $config ) {
				VWV_Gate_Configuration::vwv_forget( $config );
			}
			if ( '' !== $bot ) {
				VWV_Bots::vwv_forget( $bot );
			}
		}
	}

	/**
	 * Derives the package-only challenge subject from a current internal receipt.
	 *
	 * @since 1.0.0
	 * @param array $intent Current native raw intent.
	 * @return string|WP_Error Private bot subject or refusal.
	 */
	public static function vwv_package_raw_subject( array $intent ): string|WP_Error {
		if ( 'package_raw' !== ( $intent['kind'] ?? null ) || ! self::vwv_hex( $intent['binding'] ?? null, 64 ) ) {
			return self::vwv_error( 'evidence' );
		}
		return hash_hmac( 'sha256', 'vwv_package_raw_download:' . $intent['binding'], wp_salt( 'nonce' ) );
	}

	/**
	 * Checks provider verification using a fresh logical intent and no transfer.
	 *
	 * @since 1.0.0
	 * @param int    $package Protected package parent.
	 * @param string $revision Exact definition revision.
	 * @param string $entry Exact raw-member selection.
	 * @param string $browser Private first-party attempt.
	 * @param string $challenge Exact challenge issued for this raw intent.
	 * @return true|WP_Error Current verified evidence or safe refusal.
	 */
	public static function vwv_package_raw_verified( int $package, string $revision, string $entry, string $browser, string $challenge ): true|WP_Error {
		if ( ! self::vwv_hex( $challenge, 64 ) ) {
			return self::vwv_error( 'evidence' );
		}
		$state  = VWV_Admission::vwv_read();
		$intent = is_wp_error( $state ) ? $state : VWV_Delivery::vwv_package_raw_intent( $package, $revision, $entry, $browser );
		if ( is_wp_error( $intent ) ) {
			return self::vwv_error( 'changed' );
		}
		return self::vwv_package_raw_check( $state, $intent, $challenge );
	}

	/**
	 * Checks exact verified raw evidence against one stable Admission snapshot.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot.
	 * @param array  $intent Actual current raw member intent.
	 * @param string $challenge Exact private raw challenge.
	 * @return true|WP_Error Current verified evidence or safe refusal.
	 */
	private static function vwv_package_raw_check( array $state, array $intent, string $challenge ): true|WP_Error {
		$opened = self::vwv_package_raw_config( $state, $intent );
		if ( is_wp_error( $opened ) ) {
			return $opened;
		}
		$bot = '';
		try {
			$prepared = VWV_Bots::vwv_prepare_head( $intent['provider'], $challenge, $opened['subject'], $opened['config'], $opened['binding'] );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
			$bot     = $prepared;
			$current = VWV_Admission::vwv_read();
			if ( $current !== $state || is_wp_error( VWV_Gate_Configuration::vwv_candidate( $current, $opened['handle'] ) ) ) {
				return self::vwv_error( 'changed' );
			}
			return VWV_Bots::vwv_verified_state( $current, $bot, $opened['config'], $opened['binding'] );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $opened['handle'] );
			if ( '' !== $bot ) {
				VWV_Bots::vwv_forget( $bot );
			}
		}
	}

	/**
	 * Runs one internal raw transfer after observing a verified native challenge.
	 *
	 * @since 1.0.0
	 * @param array    $intent Exact raw intent from the current Package Host frame.
	 * @param string   $browser Private first-party attempt.
	 * @param string   $challenge Exact verified challenge from the caller's raw hold.
	 * @param callable $consume Synchronous native transfer consumer.
	 * @param int|null $hold_expires Outer first-party hold deadline, when applicable.
	 * @return mixed Native transfer result or safe refusal.
	 */
	public static function vwv_with_package_raw_permission( array $intent, string $browser, string $challenge, callable $consume, ?int $hold_expires = null ): mixed {
		if ( null !== self::$vwv_raw_permission || 'package_raw' !== ( $intent['kind'] ?? null ) || ! is_int( $intent['package'] ?? null ) || ! is_string( $intent['revision'] ?? null ) || ! is_string( $intent['entry'] ?? null ) || ! self::vwv_hex( $challenge, 64 ) || ( null !== $hold_expires && time() >= $hold_expires ) ) {
			return self::vwv_error( 'evidence' );
		}
		$state   = VWV_Admission::vwv_read();
		$current = VWV_Packages::vwv_raw_download_intent( $intent['package'], $intent['revision'], $intent['entry'], $browser );
		if ( is_wp_error( $state ) || $current !== $intent ) {
			return self::vwv_error( 'changed' );
		}
		$verified = self::vwv_package_raw_check( $state, $intent, $challenge );
		if ( true !== $verified ) {
			return $verified;
		}
		if ( null !== $hold_expires && time() >= $hold_expires ) {
			return self::vwv_error( 'changed' );
		}
		$permission               = new stdClass();
		self::$vwv_raw_permission = array(
			'permission' => $permission,
			'browser'    => $browser,
			'challenge'  => $challenge,
			'expires'    => $hold_expires,
		);
		try {
			return $consume( $permission );
		} finally {
			self::$vwv_raw_permission = null;
		}
	}

	/**
	 * Prepares only the native package hold from the callback's verified permission.
	 *
	 * @since 1.0.0
	 * @param object $permission Exact callback-owned raw permission.
	 * @param array  $delivery Callback-owned native member delivery proof.
	 * @param array  $range Exact full attachment range.
	 * @param string $request Exact native transfer ID.
	 * @return object|WP_Error Native reservation preparation or refusal.
	 */
	public static function vwv_prepare_permitted_package_raw( object $permission, array $delivery, array $range, string $request ): object {
		$raw = self::$vwv_raw_permission;
		return ( $raw['permission'] ?? null ) === $permission
			? self::vwv_prepare_package_raw( $delivery, $range, $request, $raw['browser'], $raw['challenge'], $raw['expires'] )
			: self::vwv_error( 'evidence' );
	}

	/**
	 * Prepares verified evidence for one exact native member GET reservation.
	 *
	 * @since 1.0.0
	 * @param array    $delivery Callback-owned native member delivery proof.
	 * @param array    $range Exact full attachment range.
	 * @param string   $request Exact server-created transfer ID.
	 * @param string   $browser Private first-party attempt.
	 * @param string   $challenge Exact challenge issued for this raw intent.
	 * @param int|null $hold_expires Outer first-party hold deadline, when applicable.
	 * @return object|WP_Error Opaque package reservation preparation.
	 */
	public static function vwv_prepare_package_raw( array $delivery, array $range, string $request, string $browser, string $challenge, ?int $hold_expires = null ): object {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'GET' !== $method || ! self::vwv_hex( $request, 32 ) || ! self::vwv_hex( $challenge, 64 ) || 16 <= count( self::$vwv_prepared ) || ( null !== $hold_expires && time() >= $hold_expires ) ) {
			return self::vwv_error( 'evidence' );
		}
		$native = VWV_Packages::vwv_raw_reservation_observation( $delivery, $range, $browser );
		$state  = VWV_Admission::vwv_read();
		if ( is_wp_error( $native ) || is_wp_error( $state ) || is_wp_error( VWV_Package_Host::vwv_bot_candidate( $state, $native['frame'] ) ) ) {
			return self::vwv_error( 'changed' );
		}

		$intent = $native['intent'];
		$opened = self::vwv_package_raw_config( $state, $intent );
		if ( is_wp_error( $opened ) ) {
			return $opened;
		}
		$bot = VWV_Bots::vwv_prepare( $intent['provider'], $challenge, 'download', $opened['subject'], $opened['config'], $opened['binding'] );
		if ( is_wp_error( $bot ) ) {
			VWV_Gate_Configuration::vwv_forget( $opened['handle'] );
			return $bot;
		}
		$proof                         = new stdClass();
		$handle                        = 'package_raw:' . spl_object_id( $proof );
		self::$vwv_prepared[ $handle ] = array(
			'reservation'   => $proof,
			'frame'         => $native['frame'],
			'operation'     => array( $intent['package'], $native['actor'], $delivery, $range, $request ),
			'configuration' => $opened['handle'],
			'bot'           => $bot['handle'],
			'provider'      => $intent['provider'],
			'binding'       => $opened['binding'],
			'expires'       => min( $bot['expires'], 0 < $intent['deadline'] ? $intent['deadline'] : PHP_INT_MAX, $hold_expires ?? PHP_INT_MAX ),
		);
		return $proof;
	}

	/**
	 * Proposes proof consumption for the matching package operation in Admission.
	 *
	 * @since 1.0.0
	 * @param array  $state Current exact Admission candidate.
	 * @param object $raw Genuine private raw package proof.
	 * @param int    $package Actual native package.
	 * @param int    $actor Actual native reader.
	 * @param array  $delivery Exact callback-owned delivery proof.
	 * @param array  $range Exact full normalized response.
	 * @param string $request Exact internal transfer ID.
	 * @return array|WP_Error Proposed state or unchanged-state refusal.
	 */
	public static function vwv_package_raw_reservation_state( array $state, object $raw, int $package, int $actor, array $delivery, array $range, string $request ): array|WP_Error {
		$row = self::$vwv_prepared[ 'package_raw:' . spl_object_id( $raw ) ] ?? null;
		if ( ! is_array( $row ) || $row['reservation'] !== $raw || time() >= $row['expires'] || array( $package, $actor, $delivery, $range, $request ) !== $row['operation'] || is_wp_error( VWV_Package_Host::vwv_bot_candidate( $state, $row['frame'] ) ) ) {
			return self::vwv_error( 'changed' );
		}
		$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $row['configuration'] );
		$config   = is_wp_error( $resolved ) ? $resolved : ( $resolved['configs'][ $row['provider'] ] ?? null );
		return is_array( $config ) ? VWV_Bots::vwv_consume_state( $state, $row['bot'], $config, $row['binding'] ) : self::vwv_error( 'changed' );
	}

	/**
	 * Releases this request's exact raw package preparation.
	 *
	 * @since 1.0.0
	 * @param object $proof Exact private preparation object.
	 * @return void
	 */
	public static function vwv_forget_package_raw( object $proof ): void {
		$handle = 'package_raw:' . spl_object_id( $proof );
		if ( ( self::$vwv_prepared[ $handle ]['reservation'] ?? null ) === $proof ) {
			self::vwv_forget( $handle );
		}
	}

	/**
	 * Resolves current provider evidence for the fresh native raw intent.
	 *
	 * @since 1.0.0
	 * @param array $state Fresh current Admission state.
	 * @param array $intent Actual package-only intent.
	 * @return array|WP_Error Scoped internal configuration or failure.
	 */
	private static function vwv_package_raw_config( array $state, array $intent ): array|WP_Error {
		$provider = $intent['provider'];
		$subject  = self::vwv_package_raw_subject( $intent );
		if ( is_wp_error( $subject ) || VWV_Gate_Configuration::vwv_selection( $state, $intent['package'], array( $intent['file'] ) ) !== $provider ) {
			return self::vwv_error( 'changed' );
		}
		$prepared = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$handle   = $prepared['handle'];
		$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $handle );
		$config   = is_wp_error( $resolved ) ? $resolved : ( $resolved['configs'][ $provider ] ?? null );
		if ( ! is_array( $config ) ) {
			VWV_Gate_Configuration::vwv_forget( $handle );
			return self::vwv_error( 'setup_required' );
		}
		return array(
			'handle'  => $handle,
			'config'  => $config,
			'subject' => $subject,
			'binding' => array(
				'scope'     => hash( 'sha256', 'package_raw:scope:' . $intent['binding'] ),
				'source'    => hash( 'sha256', 'package_raw:source:' . $intent['binding'] ),
				'selection' => hash( 'sha256', 'package_raw:selection:' . $intent['binding'] ),
			),
		);
	}

	/**
	 * Checks selected HEAD in the same current state used by native Policy.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot from the native caller.
	 * @param string $handle Genuine request-local HEAD preparation.
	 * @return true|WP_Error Verified evidence or safe denial. No state is proposed.
	 */
	public static function vwv_download_head_state( array $state, string $handle ): true|WP_Error {
		$current = self::vwv_prepared_state( $state, $handle, true );
		if ( $current instanceof WP_Error ) {
			return $current;
		}
		return VWV_Bots::vwv_verified_state( $state, $current['row']['bot'], $current['config'], $current['dto']['binding'], $current['dto']['guest'] );
	}

	/**
	 * Confirms the exact operation-bound scope and provider in supplied state.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param string $handle Genuine request-local preparation.
	 * @param bool   $head Whether only a read-only HEAD handle may qualify.
	 * @param bool   $reservation Whether only a typed ordinary Download reservation may qualify.
	 * @return array|WP_Error Exact internal row and current configuration or denial.
	 */
	private static function vwv_prepared_state( array $state, string $handle, bool $head, bool $reservation = false ): array|WP_Error {
		$row = self::$vwv_prepared[ $handle ] ?? null;
		if ( ! is_array( $row ) || isset( $row['reservation'] ) !== $reservation || ( $row['head'] ?? false ) !== $head || array_key_exists( 'gate_configuration', $state ) !== $row['present'] || ( $state['gate_configuration'] ?? null ) !== $row['namespace'] ) {
			return self::vwv_error( 'changed' );
		}
		$dto      = self::vwv_scope( $state, $row['surface'], $row['scope'] );
		$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $row['configuration'] );
		if ( $dto instanceof WP_Error || $dto !== $row['dto'] || $resolved instanceof WP_Error ) {
			return self::vwv_error( 'changed' );
		}
		$provider = self::vwv_provider( $state, $resolved, $dto );
		if ( $provider instanceof WP_Error || 'none' === $provider || $resolved['configs'][ $provider ] instanceof WP_Error ) {
			return self::vwv_error( 'setup_required' );
		}
		return array(
			'row'    => $row,
			'dto'    => $dto,
			'config' => $resolved['configs'][ $provider ],
		);
	}

	/**
	 * Reads the saved account selection against the supplied Admission snapshot.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission state.
	 * @return string|WP_Error Selected provider, none, or unavailable configuration.
	 */
	public static function vwv_account_selection( array $state ): string|WP_Error {
		$config = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $config instanceof WP_Error ) {
			return $config;
		}
		try {
			$resolved = VWV_Gate_Configuration::vwv_candidate( $state, $config['handle'] );
			return $resolved instanceof WP_Error ? $resolved : ( $resolved['selection']['surfaces']['account'] ?? self::vwv_error( 'surface' ) );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $config['handle'] );
		}
	}

	/**
	 * Issues the selected provider challenge for the exact native Account action.
	 *
	 * @since 1.0.0
	 * @param object $scope Issuer-owned Account scope.
	 * @param string $operation Expected native Account action.
	 * @return array|WP_Error Internal issue result or private failure.
	 */
	public static function vwv_account_issue( object $scope, string $operation = 'totp_begin' ): array|WP_Error {
		$opened = self::vwv_open( 'account', $scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		try {
			if ( 'none' === $opened['provider'] || ! VWV_Access_UI::vwv_bot_account_current( $opened['state'], $scope, '', $operation ) ) {
				return self::vwv_error( 'account_setup' );
			}
			$dto    = $opened['dto'];
			$widget = VWV_Bots::vwv_begin( $opened['provider'], $dto['action'], $dto['subject'], $opened['domain'] );
			return $widget instanceof WP_Error ? $widget : array(
				'widget'  => $widget,
				'subject' => $dto['subject'],
			);
		} finally {
			VWV_Gate_Configuration::vwv_forget( $opened['configuration']['handle'] );
		}
	}

	/**
	 * Proposes consumption for the exact held ordinary Account action.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission candidate.
	 * @param string $handle Exact request-local provider preparation.
	 * @param string $operation Expected native Account action.
	 * @param array  $target Exact factor file, requirement and grant when applicable.
	 * @return array|WP_Error Proposed state, or unchanged-state denial.
	 */
	public static function vwv_account_candidate( array $state, string $handle, string $operation = 'totp_begin', array $target = array() ): array|WP_Error {
		$row = self::$vwv_prepared[ $handle ] ?? null;
		if ( ( 'factor' === $operation ? 3 !== count( $target ) : array() !== $target ) || ! is_array( $row ) || 'account' !== $row['surface'] || $row['continuing'] || ! VWV_Access_UI::vwv_bot_account_current( $state, $row['scope'], '', $operation, $target ) ) {
			return self::vwv_error( 'account_setup' );
		}
		return self::vwv_candidate( $state, $handle );
	}

	/**
	 * Issues an existing provider challenge for the exact pending Intake submit.
	 *
	 * @since 1.0.0
	 * @param object $scope Genuine native Intake preparation.
	 * @return array|WP_Error Typed widget fields or safe denial.
	 */
	public static function vwv_intake_issue( object $scope ): array|WP_Error {
		$opened = self::vwv_open( 'intake', $scope );
		if ( $opened instanceof WP_Error ) {
			return $opened;
		}
		try {
			$dto = $opened['dto'];
			return 'none' === $opened['provider'] ? self::vwv_error( 'not_selected' ) : VWV_Bots::vwv_begin( $opened['provider'], $dto['action'], $dto['subject'], $opened['domain'], $dto['guest'] );
		} finally {
			VWV_Gate_Configuration::vwv_forget( $opened['configuration']['handle'] );
		}
	}
}
