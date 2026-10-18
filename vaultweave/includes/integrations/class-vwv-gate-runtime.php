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
			if ( '' === $evidence['continuation'] ) {
				$verified = VWV_Bots::vwv_verify( $opened['provider'], $evidence['challenge'], $evidence['token'], $opened['domain'], $dto['guest'] );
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
}
