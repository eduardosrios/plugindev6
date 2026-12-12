<?php
/**
 * Private operator setup and native REST boundary.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Composes existing operator, notification and durable job domains. */
final class VWV_Operator_UI {

	/**
	 * Approved outbound provider labels.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private const VWV_WEBHOOK_NAMES = array(
		13  => 'Slack',
		202 => 'Zapier',
		203 => 'Make',
	);

	/**
	 * Request-local verified key principal.
	 *
	 * @var array|null
	 */
	private static $vwv_principal = null;

	/**
	 * Request-local Authorization digest, never the credential.
	 *
	 * @var string
	 */
	private static $vwv_header = '';

	/**
	 * Whether this request attempted this module's key scheme.
	 *
	 * @var bool
	 */
	private static $vwv_attempted = false;

	/**
	 * Request-local safe authentication failure.
	 *
	 * @var WP_Error|null
	 */
	private static $vwv_failure = null;

	/**
	 * Keeps the private transfer plan outside the REST response data.
	 *
	 * @var WeakMap|null
	 */
	private static $vwv_downloads = null;

	/**
	 * Registers exact native boundaries and private configuration readers.
	 *
	 * @return void
	 */
	public static function vwv_register() {
		add_filter( 'vwv_api_configuration', array( __CLASS__, 'vwv_api_configuration' ), 10, 2 );
		add_filter( 'vwv_webhook_configuration', array( __CLASS__, 'vwv_webhook_configuration' ), 10, 2 );
		add_filter( 'vwv_webhook_credentials', array( __CLASS__, 'vwv_credentials' ), 10, 2 );
		add_filter( 'determine_current_user', array( __CLASS__, 'vwv_determine_user' ), 30 );
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'vwv_authentication' ), 110 );
		add_action( 'rest_api_init', array( __CLASS__, 'vwv_routes' ) );
		add_filter( 'rest_pre_serve_request', array( __CLASS__, 'vwv_serve_download' ), 100, 4 );
		add_action( 'admin_post_vwv_operator', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_vwv_operator_keys', array( __CLASS__, 'vwv_keys_page' ) );
		add_action( 'show_user_profile', array( __CLASS__, 'vwv_profile' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'vwv_admin_assets' ) );
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_panel' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_webhook_notice' ) );
		if ( class_exists( 'VWV_Jobs' ) ) {
			VWV_Jobs::vwv_register_handler( 'operator_webhook', array( __CLASS__, 'vwv_prepare' ), array( __CLASS__, 'vwv_send' ), false );
		}
	}

	/**
	 * Shows setup requirements for enabled outgoing webhooks on the Dashboard.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_webhook_notice(): void {
		$screen = get_current_screen();
		if ( ! $screen || 'dashboard' !== $screen->base || ! current_user_can( 'manage_vwv' ) ) {
			return;
		}

		foreach ( self::VWV_WEBHOOK_NAMES as $provider => $label ) {
			$status = VWV_Webhooks::vwv_status( $provider );
			if ( is_wp_error( $status ) || ! $status['enabled'] || $status['ready'] ) {
				continue;
			}

			/* translators: %s: Webhook provider name. */
			$heading = sprintf( __( '%s webhook needs setup.', 'vaultweave' ), $label );
			echo '<div class="notice notice-warning"><p><strong>' . esc_html( $heading ) . '</strong> ' . esc_html( $status['warning'] ) . ' <a href="' . esc_url( VWV_Admin::vwv_url( 'integrations' ) . '#vwv-operator-webhooks' ) . '">' . esc_html__( 'Open webhook settings', 'vaultweave' ) . '</a></p></div>';
		}
	}

	/**
	 * Returns a fixed secret-free error.
	 *
	 * @param string $code Safe suffix.
	 * @param int    $status HTTP status.
	 * @return WP_Error Error.
	 */
	private static function vwv_error( $code = 'forbidden', $status = 403 ) {
		return new WP_Error( 'vwv_operator_' . $code, __( 'This operator action is unavailable or no longer permitted. Check your session, scope and configuration.', 'vaultweave' ), array( 'status' => $status ) );
	}

	/**
	 * Returns only the fixed selected operations.
	 *
	 * @return array Names.
	 */
	public static function vwv_operations() {
		return array( 'list', 'read', 'search', 'hits', 'stats', 'download', 'zip', 'export', 'index', 'metadata', 'fields', 'policy', 'issue', 'revoke', 'import', 'email' );
	}

	/**
	 * Validates the complete typed API configuration.
	 *
	 * @param mixed $config Candidate.
	 * @return bool Whether structurally valid.
	 */
	private static function vwv_api_valid( $config ) {
		$defaults = VWV_API::vwv_defaults();
		if ( ! is_array( $config ) || count( $config ) !== count( $defaults ) || array_diff( array_keys( $config ), array_keys( $defaults ) ) ) {
			return false;
		}
		foreach ( $defaults as $key => $value ) {
			if ( is_bool( $value ) ? ! is_bool( $config[ $key ] ) : ( ! is_int( $config[ $key ] ) || $config[ $key ] < 1 || $config[ $key ] > 1000000 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Validates bounded provider settings without inferring authority.
	 *
	 * @param mixed $config Candidate.
	 * @return bool Whether structurally valid.
	 */
	private static function vwv_webhook_valid( $config ) {
		if ( ! is_array( $config ) || count( $config ) !== 5 || array_diff( array_keys( $config ), array( 'enabled', 'events', 'files', 'subject', 'revision' ) ) || ! is_bool( $config['enabled'] ?? null ) || ! is_int( $config['subject'] ?? null ) || $config['subject'] < 0 || ! is_int( $config['revision'] ?? null ) || $config['revision'] < 1 || $config['revision'] > 1000000 ) {
			return false;
		}
		foreach ( array( 'events', 'files' ) as $key ) {
			if ( ! is_array( $config[ $key ] ?? null ) || ! array_is_list( $config[ $key ] ) || count( $config[ $key ] ) > ( 'events' === $key ? 3 : 100 ) ) {
				return false;
			}
			foreach ( $config[ $key ] as $value ) {
				if ( 'events' === $key ? ( ! is_string( $value ) || ! in_array( $value, array( 'download', 'lead', 'test' ), true ) ) : ( ! is_int( $value ) || $value < 1 ) ) {
					return false;
				}
			}
			if ( count( array_unique( $config[ $key ] ) ) !== count( $config[ $key ] ) ) {
				return false;
			}
		}
		return ! $config['enabled'] || ( $config['subject'] > 0 && $config['files'] && $config['events'] );
	}

	/**
	 * Reads only this typed namespace, preserving other authoritative state.
	 *
	 * @param array $state Admission candidate.
	 * @return array|WP_Error Owned state.
	 */
	private static function vwv_state( array $state ) {
		$default = array(
			'schema'   => 1,
			'revision' => 1,
			'api'      => VWV_API::vwv_defaults(),
			'webhooks' => array(),
		);
		foreach ( array( 13, 202, 203 ) as $provider ) {
			$default['webhooks'][ $provider ] = array(
				'config' => VWV_Webhooks::vwv_defaults(),
				'sealed' => '',
			);
		}
		$owned = $state['operator_ui'] ?? $default;
		if ( ! is_array( $owned ) || count( $owned ) !== 4 || array_diff( array_keys( $owned ), array_keys( $default ) ) || 1 !== ( $owned['schema'] ?? null ) || ! is_int( $owned['revision'] ?? null ) || $owned['revision'] < 1 || $owned['revision'] > 1000000 || ! self::vwv_api_valid( $owned['api'] ?? null ) || ! is_array( $owned['webhooks'] ?? null ) || count( $owned['webhooks'] ) !== 3 || array_diff( array_keys( $owned['webhooks'] ), array( 13, 202, 203 ) ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $owned['webhooks'] as $entry ) {
			if ( ! is_array( $entry ) || count( $entry ) !== 2 || array_diff( array_keys( $entry ), array( 'config', 'sealed' ) ) || ! self::vwv_webhook_valid( $entry['config'] ?? null ) || ! is_string( $entry['sealed'] ?? null ) || strlen( $entry['sealed'] ) > 4096 || ( '' !== $entry['sealed'] && ! preg_match( '/^vwv1:[A-Za-z0-9_-]+$/D', $entry['sealed'] ) ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $owned;
	}

	/**
	 * Returns safe actual setup without endpoint, ciphertext or credentials.
	 *
	 * @return array|WP_Error Safe setup.
	 */
	public static function vwv_read() {
		if ( ! get_current_user_id() || ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error();
		}
		$state = VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $owned ) ) {
			return $owned;
		}
		foreach ( $owned['webhooks'] as &$entry ) {
			$entry['configured'] = '' !== $entry['sealed'];
			unset( $entry['sealed'] );
		}
		unset( $entry );
		return $owned;
	}

	/**
	 * Supplies the domain's complete current configuration, failing closed.
	 *
	 * @param array      $defaults Native filter default.
	 * @param array|null $state Exact Admission candidate, when available.
	 * @return array Typed settings or invalid empty configuration.
	 */
	public static function vwv_api_configuration( $defaults, ?array $state = null ) {
		if ( ! self::vwv_api_valid( $defaults ) ) {
			return array();
		}
		$state = $state ?? VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		return is_wp_error( $owned ) ? array() : $owned['api'];
	}

	/**
	 * Supplies one approved provider's complete current settings.
	 *
	 * @param array $defaults Native default.
	 * @param int   $provider Approved provider.
	 * @return array Current settings or invalid empty configuration.
	 */
	public static function vwv_webhook_configuration( $defaults, $provider ) {
		$state = VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		return is_wp_error( $owned ) || ! in_array( $provider, array( 13, 202, 203 ), true ) ? array() : $owned['webhooks'][ $provider ]['config'];
	}

	/**
	 * Opens provider-bound credentials only for the existing trusted domain.
	 *
	 * @param array $defaults Native default.
	 * @param int   $provider Approved provider.
	 * @return array Private credentials or empty unavailable state.
	 */
	public static function vwv_credentials( $defaults, $provider ) {
		if ( ! in_array( $provider, array( 13, 202, 203 ), true ) || ! extension_loaded( 'sodium' ) ) {
			return array();
		}
		$state = VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $owned ) || '' === $owned['webhooks'][ $provider ]['sealed'] ) {
			return array();
		}
		try {
			$bytes = sodium_base642bin( substr( $owned['webhooks'][ $provider ]['sealed'], 5 ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
			$key   = hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, 'vaultweave-operator-webhook:' . $provider );
			$plain = strlen( $bytes ) >= 40 ? sodium_crypto_secretbox_open( substr( $bytes, 24 ), substr( $bytes, 0, 24 ), $key ) : false;
			sodium_memzero( $key );
			$result = is_string( $plain ) ? json_decode( $plain, true, 8 ) : null;
			if ( is_string( $plain ) ) {
				sodium_memzero( $plain );
			}
			return is_array( $result ) ? $result : array();
		} catch ( Throwable $exception ) {
			return array();
		}
	}

	/**
	 * Validates fixed approved credential endpoints before private persistence.
	 *
	 * @param int   $provider Approved provider.
	 * @param array $credentials Private replacement values.
	 * @return bool Whether the exact contract is valid.
	 */
	private static function vwv_credential_valid( $provider, array $credentials ) {
		if ( count( $credentials ) !== 3 || array_diff( array_keys( $credentials ), array( 'url', 'signing_secret', 'api_key' ) ) ) {
			return false;
		}
		foreach ( $credentials as $value ) {
			if ( ! is_string( $value ) ) {
				return false;
			}
		}
		if ( strlen( $credentials['url'] ) > 512 || preg_match( '/[\x00-\x20\\\\]/', $credentials['url'] ) || strlen( $credentials['signing_secret'] ) < 32 || strlen( $credentials['signing_secret'] ) > 256 || strlen( $credentials['api_key'] ) > 512 || ( '' !== $credentials['api_key'] && ( 203 !== $provider || preg_match( '/[^\x21-\x7e]/', $credentials['api_key'] ) ) ) ) {
			return false;
		}
		$parts = wp_parse_url( $credentials['url'] );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || array_intersect( array_keys( $parts ), array( 'user', 'pass', 'port', 'query', 'fragment' ) ) ) {
			return false;
		}
		$host = $parts['host'] ?? '';
		$path = $parts['path'] ?? '';
		if ( 13 === $provider ) {
			return 'hooks.slack.com' === $host && 1 === preg_match( '#^/services/T[A-Z0-9]{2,64}/B[A-Z0-9]{2,64}/[A-Za-z0-9_-]{16,128}$#D', $path );
		}
		if ( 202 === $provider ) {
			return 'hooks.zapier.com' === $host && 1 === preg_match( '#^/hooks/catch/[0-9]{1,20}/[A-Za-z0-9_-]{3,128}/?$#D', $path );
		}
		return 203 === $provider && 1 === preg_match( '/^hook(?:\.(?:eu[12]|us[12]))?\.make\.com$/D', $host ) && 1 === preg_match( '#^/[a-z0-9]{16,128}$#D', $path );
	}

	/**
	 * Captures a real current manager session for a configuration transition.
	 *
	 * @return array|WP_Error Actual subject and session digest.
	 */
	private static function vwv_manager() {
		$session = wp_get_session_token();
		return get_current_user_id() > 0 && current_user_can( 'manage_vwv' ) && is_string( $session ) && '' !== $session && ! ( defined( 'WP_CLI' ) && WP_CLI ) ? array( get_current_user_id(), hash( 'sha256', $session ) ) : self::vwv_error();
	}

	/**
	 * Persists an exact typed API configuration under fresh session-bound CAS.
	 *
	 * @param array $config Complete settings, revision must match current config.
	 * @param int   $revision Expected owned-state revision.
	 * @return array|WP_Error Safe committed setup.
	 */
	public static function vwv_save( array $config, $revision ) {
		$actor = self::vwv_manager();
		if ( is_wp_error( $actor ) || ! is_int( $revision ) || $revision < 1 || ! self::vwv_api_valid( $config ) ) {
			return self::vwv_error( 'input' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $config, $revision, $actor ) {
				$owned = self::vwv_state( $state );
				if ( is_wp_error( $owned ) || self::vwv_manager() !== $actor || $owned['revision'] !== $revision || $config['revision'] !== $owned['api']['revision'] || $owned['revision'] >= 1000000 || $config['revision'] >= 1000000 ) {
					return self::vwv_error( 'stale' );
				}
				$owned['api'] = $config;
				++$owned['api']['revision'];
				++$owned['revision'];
				$state['operator_ui'] = $owned;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_read();
	}

	/**
	 * Saves provider setup with provider-bound encrypted replacement credentials.
	 *
	 * @param int        $provider Approved provider.
	 * @param array      $config Complete typed current-revision settings.
	 * @param array|null $credentials Null preserves, empty clears, otherwise replaces.
	 * @param int        $revision Expected owned-state revision.
	 * @return array|WP_Error Safe committed setup.
	 */
	public static function vwv_save_webhook( $provider, array $config, ?array $credentials, $revision ) {
		$actor = self::vwv_manager();
		if ( is_wp_error( $actor ) || ! in_array( $provider, array( 13, 202, 203 ), true ) || ! is_int( $revision ) || $revision < 1 || ! self::vwv_webhook_valid( $config ) ) {
			return self::vwv_error( 'input' );
		}
		$sealed = null;
		if ( null !== $credentials ) {
			$sealed = '';
			if ( $credentials ) {
				if ( ! extension_loaded( 'sodium' ) || ! self::vwv_credential_valid( $provider, $credentials ) ) {
					return self::vwv_error( 'credentials' );
				}
				try {
					$nonce  = random_bytes( 24 );
					$key    = hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, 'vaultweave-operator-webhook:' . $provider );
					$plain  = wp_json_encode( $credentials );
					$sealed = 'vwv1:' . sodium_bin2base64( $nonce . sodium_crypto_secretbox( $plain, $nonce, $key ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
					sodium_memzero( $key );
					sodium_memzero( $plain );
				} catch ( Throwable $exception ) {
					return self::vwv_error( 'credentials' );
				}
			}
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $provider, $config, $revision, $actor, $sealed ) {
				$owned = self::vwv_state( $state );
				if ( is_wp_error( $owned ) || self::vwv_manager() !== $actor || $owned['revision'] !== $revision || $config['revision'] !== $owned['webhooks'][ $provider ]['config']['revision'] || $owned['revision'] >= 1000000 || $config['revision'] >= 1000000 ) {
					return self::vwv_error( 'stale' );
				}
				if ( $config['enabled'] ) {
					if ( ! get_userdata( $config['subject'] ) || ! user_can( $config['subject'], 'manage_vwv' ) ) {
						return self::vwv_error();
					}
					foreach ( $config['files'] as $file ) {
						if ( is_wp_error( VWV_Policy::vwv_public_record( $file, $config['subject'] ) ) ) {
							return self::vwv_error();
						}
					}
				}
				$owned['webhooks'][ $provider ]['config'] = $config;
				++$owned['webhooks'][ $provider ]['config']['revision'];
				if ( null !== $sealed ) {
					$owned['webhooks'][ $provider ]['sealed'] = $sealed;
				}
				++$owned['revision'];
				$state['operator_ui'] = $owned;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_read();
	}

	/**
	 * Reads this scheme only, with bounded native sanitized server headers.
	 *
	 * @return string Header or empty when another scheme is in use.
	 */
	private static function vwv_authorization() {
		$header   = isset( $_SERVER['HTTP_AUTHORIZATION'] ) && is_string( $_SERVER['HTTP_AUTHORIZATION'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) ) : '';
		$redirect = isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) && is_string( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) : '';
		if ( ( isset( $_SERVER['HTTP_AUTHORIZATION'] ) && ( ! is_string( $_SERVER['HTTP_AUTHORIZATION'] ) || ! hash_equals( $header, wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) ) ) ) || ( isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) && ( ! is_string( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) || ! hash_equals( $redirect, wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) ) ) ) {
			return 'Bearer vwv_invalid';
		}
		$native = '';
		$count  = 0;
		if ( function_exists( 'getallheaders' ) ) {
			foreach ( (array) getallheaders() as $name => $value ) {
				if ( ! is_string( $name ) || 0 !== strcasecmp( $name, 'Authorization' ) ) {
					continue;
				}
				++$count;
				// Native request headers have not received WordPress magic quotes.
				if ( $count > 1 || ! is_string( $value ) || sanitize_text_field( $value ) !== $value ) {
					return 'Bearer vwv_invalid';
				}
				$native = $value;
			}
		}
		if ( '' !== $native ) {
			if ( ( '' !== $header && ! hash_equals( $header, $native ) ) || ( '' !== $redirect && ! hash_equals( $redirect, $native ) ) ) {
				return 'Bearer vwv_invalid';
			}
			$header = $native;
		}
		if ( '' !== $header && '' !== $redirect && $header !== $redirect ) {
			return 'Bearer vwv_invalid';
		}
		$header = '' !== $header ? $header : $redirect;
		if ( strlen( $header ) > 128 ) {
			return str_starts_with( $header, 'Bearer vwv_' ) ? 'Bearer vwv_invalid' : '';
		}
		return str_starts_with( $header, 'Bearer vwv_' ) ? $header : '';
	}

	/**
	 * Resolves an exact early route without enabling authentication elsewhere.
	 *
	 * @return string Operation or empty.
	 */
	private static function vwv_route() {
		if ( ! isset( $_SERVER['REQUEST_URI'] ) || ! is_string( $_SERVER['REQUEST_URI'] ) ) {
			return '';
		}

		// Preserve the original URL encoding until the single route value is identified.
		$uri = sanitize_url( wp_unslash( $_SERVER['REQUEST_URI'] ) );
		if ( ! is_string( $uri ) || ! hash_equals( $uri, wp_unslash( $_SERVER['REQUEST_URI'] ) ) || ! str_starts_with( $uri, '/' ) || str_starts_with( $uri, '//' ) || str_contains( $uri, '#' ) ) {
			return '';
		}

		$parts = wp_parse_url( $uri );
		$path  = $parts['path'] ?? '';
		$query = $parts['query'] ?? '';
		$base  = wp_parse_url( rest_url( 'vaultweave/v1/operator/' ) );
		$mount = $base['path'] ?? '';
		$route = '';
		if ( '' !== $query ) {
			$query_paths = array( wp_parse_url( home_url( '/' ), PHP_URL_PATH ), wp_parse_url( home_url( 'index.php' ), PHP_URL_PATH ) );
			if ( 'rest_route=/vaultweave/v1/operator/' === rawurldecode( $base['query'] ?? '' ) ) {
				$query_paths[] = $mount;
			}
			if ( ! in_array( $path, $query_paths, true ) || ! preg_match( '/^rest_route=([^&;]+)$/D', $query, $value ) ) {
				return '';
			}
			$route = rawurldecode( $value[1] );
		} elseif ( ! isset( $base['query'] ) && '' !== $mount && str_starts_with( $path, $mount ) ) {
			$route = '/vaultweave/v1/operator/' . substr( $path, strlen( $mount ) );
		}

		return preg_match( '#^/vaultweave/v1/operator/([a-z]+)$#D', $route, $operation ) && in_array( $operation[1], self::vwv_operations(), true ) ? $operation[1] : '';
	}

	/**
	 * Establishes a genuinely verified key subject at WordPress's native boundary.
	 *
	 * @param int|false $user Native previous result.
	 * @return int|false Preserved or authenticated actual key subject.
	 */
	public static function vwv_determine_user( $user ) {
		$header = self::vwv_authorization();
		if ( '' === $header ) {
			return $user;
		}
		self::$vwv_attempted = true;
		self::$vwv_header    = hash( 'sha256', $header );
		self::$vwv_principal = null;
		if ( ! is_ssl() || '' === self::vwv_route() || isset( $_SERVER['PHP_AUTH_USER'] ) || isset( $_SERVER['PHP_AUTH_PW'] ) || ! preg_match( '/^Bearer (vwv_[a-f0-9]{32}\.[a-f0-9]{64})$/D', $header, $parts ) ) {
			self::$vwv_failure = self::vwv_error( 'authentication', 401 );
			return $user;
		}
		$principal = VWV_API::vwv_authenticate( $parts[1] );
		if ( is_wp_error( $principal ) || ( $user && $user !== $principal['user'] ) ) {
			self::$vwv_failure = self::vwv_error( 'authentication', 401 );
			return $user;
		}
		self::$vwv_principal = $principal;
		self::$vwv_failure   = null;
		return $principal['user'];
	}

	/**
	 * Checks native browser nonce or nonbrowser HTTPS bearer use after core auth.
	 *
	 * @param WP_Error|null|bool $result Previous native result.
	 * @return WP_Error|null|bool Authentication result.
	 */
	public static function vwv_authentication( $result ) {
		if ( is_wp_error( $result ) || '' === self::vwv_authorization() ) {
			return $result;
		}
		if ( ! self::$vwv_attempted || self::$vwv_failure || ! self::$vwv_principal || ! is_ssl() || '' === self::vwv_route() || ! hash_equals( self::$vwv_header, hash( 'sha256', self::vwv_authorization() ) ) ) {
			return self::vwv_error( 'authentication', 401 );
		}
		$cookie = false;
		foreach ( array( 'LOGGED_IN_COOKIE', 'AUTH_COOKIE', 'SECURE_AUTH_COOKIE' ) as $name ) {
			if ( defined( $name ) && isset( $_COOKIE[ constant( $name ) ] ) ) {
				$cookie = true;
			}
		}
		$origin = isset( $_SERVER['HTTP_ORIGIN'] ) && is_string( $_SERVER['HTTP_ORIGIN'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : '';
		$nonce  = isset( $_SERVER['HTTP_X_WP_NONCE'] ) && is_string( $_SERVER['HTTP_X_WP_NONCE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_WP_NONCE'] ) ) : '';
		if ( $cookie ? ! wp_verify_nonce( $nonce, 'wp_rest' ) : '' !== $origin ) {
			return self::vwv_error( 'nonce' );
		}
		$verified = VWV_API::vwv_verify_principal( self::$vwv_principal, self::vwv_route() );
		return is_wp_error( $verified ) ? self::vwv_error( 'authentication', 403 ) : $verified;
	}

	/**
	 * Registers explicit fixed operations accepting JSON requests.
	 *
	 * @return void
	 */
	public static function vwv_routes() {
		register_rest_route(
			'vaultweave/v1',
			'/operator/(?P<operation>' . implode( '|', self::vwv_operations() ) . ')',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( __CLASS__, 'vwv_rest' ),
				'permission_callback' => array( __CLASS__, 'vwv_permission' ),
			)
		);
	}

	/**
	 * Rechecks exact native identity/key/config before dispatch.
	 *
	 * @param WP_REST_Request $request Native request.
	 * @return true|WP_Error Permission result.
	 */
	public static function vwv_permission( WP_REST_Request $request ) {
		$operation         = $request->get_url_params()['operation'] ?? '';
		$route             = is_string( $operation ) ? '/vaultweave/v1/operator/' . $operation : '';
		$current_operation = self::vwv_route();
		$query             = $request->get_query_params();
		if ( isset( $query['rest_route'] ) && $query['rest_route'] === $request->get_route() ) {
			unset( $query['rest_route'] );
		}
		if ( ! is_string( $operation ) || $route !== $request->get_route() || $operation !== $current_operation || 'POST' !== $request->get_method() || 'application/json' !== strtolower( trim( explode( ';', $request->get_header( 'content-type' ) )[0] ) ) || strlen( $request->get_body() ) > 32768 || ! self::$vwv_principal || $query ) {
			return self::vwv_error( 'request', 400 );
		}
		$auth = self::vwv_authentication( null );
		return is_wp_error( $auth ) ? $auth : VWV_API::vwv_verify_principal( self::$vwv_principal, $operation );
	}

	/**
	 * Handles safe JSON operations and stages the private download response.
	 *
	 * @param WP_REST_Request $request Native request.
	 * @return WP_REST_Response|WP_Error Safe response.
	 */
	public static function vwv_rest( WP_REST_Request $request ) {
		$check = self::vwv_permission( $request );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$operation = $request->get_url_params()['operation'];
		$input     = json_decode( $request->get_body(), true, 32 );
		if ( ! is_array( $input ) || ! str_starts_with( ltrim( $request->get_body() ), '{' ) ) {
			return self::vwv_error( 'input', 400 );
		}
		if ( in_array( $operation, array( 'download', 'zip' ), true ) ) {
			if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST || ! self::vwv_download_post() ) {
				return self::vwv_error( 'transport_unavailable', 503 );
			}
			$plan = 'zip' === $operation ? VWV_API::vwv_zip_request( self::$vwv_principal, $input ) : VWV_API::vwv_download_request( self::$vwv_principal, $input );
			if ( is_wp_error( $plan ) ) {
				return 'vwv_api_input' === $plan->get_error_code() ? self::vwv_error( 'input', 400 ) : self::vwv_error( 'operation', 403 );
			}
			$response = new WP_REST_Response( null, 503 );
			$response->header( 'Cache-Control', 'private, no-store, max-age=0' );
			$response->header( 'Referrer-Policy', 'no-referrer' );
			self::$vwv_downloads           ??= new WeakMap();
			self::$vwv_downloads[ $request ] = array( $response, $plan, $operation );
			return $response;
		}
		$result = VWV_API::vwv_execute( self::$vwv_principal, $operation, $input );
		if ( is_wp_error( $result ) ) {
			return self::vwv_error( 'operation', 403 );
		}
		$response = new WP_REST_Response( $result, 200 );
		$response->header( 'Cache-Control', 'private, no-store, max-age=0' );
		$response->header( 'Referrer-Policy', 'no-referrer' );
		return $response;
	}

	/**
	 * Accepts the actual HTTP method before any REST method override.
	 *
	 * @since 1.0.0
	 * @return bool Whether the incoming request is a native POST.
	 */
	private static function vwv_download_post(): bool {
		return isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) && 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) );
	}

	/**
	 * Serves solely the exact native request and its callback-owned response.
	 *
	 * @since 1.0.0
	 * @param bool             $served Whether another handler already sent the response.
	 * @param WP_HTTP_Response $response Final native REST response.
	 * @param WP_REST_Request  $request Exact REST request.
	 * @param WP_REST_Server   $server Native response server.
	 * @return bool Whether REST must skip its standard JSON body.
	 */
	public static function vwv_serve_download( bool $served, WP_HTTP_Response $response, WP_REST_Request $request, WP_REST_Server $server ): bool {
		$pending = self::$vwv_downloads[ $request ] ?? null;
		if ( null === $pending || $pending[0] !== $response ) {
			return $served;
		}
		unset( self::$vwv_downloads[ $request ] );
		if ( $served || headers_sent() || '/vaultweave/v1/operator/' . $pending[2] !== $request->get_route() || 'POST' !== $request->get_method() || ! self::vwv_download_post() ) {
			return $served;
		}
		$started = false;
		if ( true === self::vwv_permission( $request ) ) {
			if ( 'zip' === $pending[2] ) {
				VWV_Delivery::vwv_operator_zip( $pending[1], $started );
			} else {
				VWV_Delivery::vwv_operator_download( $pending[1], $started );
			}
		}
		if ( ! $started ) {
			$error = rest_convert_error_to_response( self::vwv_error( 'operation', 403 ) );
			status_header( $error->get_status() );
			$server->send_header( 'Content-Type', 'application/json; charset=' . get_option( 'blog_charset' ) );
			$server->send_header( 'Cache-Control', 'private, no-store, max-age=0' );
			$server->send_header( 'Referrer-Policy', 'no-referrer' );
			echo wp_json_encode( $server->response_to_data( $error, false ) );
		}
		return true;
	}

	/**
	 * Queues one immutable configured test without repeating uncertain delivery.
	 *
	 * @param int    $provider Approved provider.
	 * @param int    $file Explicit configured file.
	 * @param string $delivery Immutable 64-character hex test identity.
	 * @return array|WP_Error Exact durable job receipt.
	 */
	public static function vwv_test( $provider, $file, $delivery ) {
		$actor  = self::vwv_manager();
		$config = VWV_Webhooks::vwv_configuration( $provider );
		if ( is_wp_error( $actor ) || is_wp_error( $config ) || ! is_int( $file ) || ! is_string( $delivery ) || ! preg_match( '/^[a-f0-9]{64}$/D', $delivery ) || ! $config['enabled'] || ! in_array( 'test', $config['events'], true ) || ! in_array( $file, $config['files'], true ) || is_wp_error( VWV_Policy::vwv_public_record( $file, $actor[0] ) ) ) {
			return self::vwv_error();
		}
		$status = VWV_Webhooks::vwv_status( $provider );
		if ( is_wp_error( $status ) || ! $status['ready'] || self::vwv_manager() !== $actor || is_wp_error( VWV_Policy::vwv_public_record( $file, $config['subject'] ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$payload = array(
			'provider' => $provider,
			'file'     => $file,
			'revision' => $config['revision'],
			'delivery' => $delivery,
			'actor'    => $actor[0],
		);
		$id      = VWV_Store::vwv_job( 'operator_webhook', $payload, $provider . ':' . $delivery );
		$job     = is_wp_error( $id ) ? $id : VWV_Jobs::vwv_status( $id, 'operator_webhook', $payload );
		return is_wp_error( $job ) ? self::vwv_error( 'job' ) : array(
			'job'             => $id,
			'status'          => $job['status'],
			'provider'        => $provider,
			'file'            => $file,
			'config_revision' => $config['revision'],
			'delivery'        => $delivery,
		);
	}

	/**
	 * Schedules best-effort notifications for one settled ordinary event.
	 *
	 * @since 1.0.0
	 * @param string $kind Trusted download or lead event.
	 * @param int    $file Exact configured native file.
	 * @param string $delivery Opaque event identity from the settled producer.
	 * @param array  $metadata Safe event facts.
	 * @param string $lead_receipt Optional private lead receipt for current consent checks.
	 * @return void
	 */
	public static function vwv_queue_event( string $kind, int $file, string $delivery, array $metadata, string $lead_receipt = '' ): void {
		if ( $file < 1 || ! preg_match( '/^[a-f0-9]{64}$/D', $delivery ) || ! self::vwv_event_input( $kind, $metadata, $lead_receipt ) ) {
			return;
		}
		foreach ( array( 13, 202, 203 ) as $provider ) {
			try {
				$config = self::vwv_event_configuration( $provider, $file, $kind );
				if ( null === $config || ! self::vwv_event_current( $kind, $file, $lead_receipt ) ) {
					continue;
				}
				$payload = array(
					'provider'     => $provider,
					'file'         => $file,
					'revision'     => $config['revision'],
					'delivery'     => $delivery,
					'actor'        => $config['subject'],
					'kind'         => $kind,
					'metadata'     => $metadata,
					'lead_receipt' => $lead_receipt,
				);
				VWV_Store::vwv_job( 'operator_webhook', $payload, $provider . ':' . $delivery );
			} catch ( Throwable $exception ) {
				// Keep this notification failure independent of the settled customer action.
				continue;
			}
		}
	}

	/**
	 * Validates the entire per-event payload without admitting extra fields.
	 *
	 * @since 1.0.0
	 * @param string $kind Ordinary event kind.
	 * @param array  $metadata Exact safe payload.
	 * @param string $lead_receipt Private lead receipt or empty for downloads.
	 * @return bool Whether the event input is complete and safe.
	 */
	private static function vwv_event_input( string $kind, array $metadata, string $lead_receipt ): bool {
		if ( 2 !== count( $metadata ) ) {
			return false;
		}
		if ( 'download' === $kind ) {
			return '' === $lead_receipt && 'completed' === ( $metadata['outcome'] ?? null ) && is_int( $metadata['bytes'] ?? null ) && $metadata['bytes'] >= 0;
		}
		return 'lead' === $kind && 'verified' === ( $metadata['outcome'] ?? null ) && true === ( $metadata['consented'] ?? null ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $lead_receipt );
	}

	/**
	 * Resolves one ready provider whose current manager may see the protected record.
	 *
	 * @since 1.0.0
	 * @param int    $provider Approved provider.
	 * @param int    $file Exact native file.
	 * @param string $kind Ordinary event kind.
	 * @return array|null Current configuration or unavailable.
	 */
	private static function vwv_event_configuration( int $provider, int $file, string $kind ): ?array {
		$config = VWV_Webhooks::vwv_configuration( $provider );
		if ( is_wp_error( $config ) || ! $config['enabled'] || ! in_array( $kind, $config['events'], true ) || ! in_array( $file, $config['files'], true ) ) {
			return null;
		}
		$status  = VWV_Webhooks::vwv_status( $provider );
		$subject = $config['subject'];
		if ( is_wp_error( $status ) || ! $status['ready'] || ! get_userdata( $subject ) || ! user_can( $subject, 'manage_vwv' ) ) {
			return null;
		}
		$record = VWV_Policy::vwv_public_record( $file, $subject );
		return is_array( $record ) && 'protected' === ( $record['status'] ?? null ) ? $config : null;
	}

	/**
	 * Rechecks current privacy or consent for one previously settled event.
	 *
	 * @since 1.0.0
	 * @param string $kind Ordinary event kind.
	 * @param int    $file Exact native file.
	 * @param string $lead_receipt Private saved lead receipt.
	 * @return bool Whether the event remains eligible.
	 */
	private static function vwv_event_current( string $kind, int $file, string $lead_receipt ): bool {
		if ( 'lead' === $kind ) {
			return is_callable( array( 'VWV_Audience', 'vwv_webhook_lead_current' ) ) && VWV_Audience::vwv_webhook_lead_current( $lead_receipt, $file );
		}
		return is_array( VWV_Reports::vwv_prepare_event( array( 'outcome' => 'success' ) ) );
	}

	/**
	 * Prepares a saved ordinary event exclusively under its configured service manager.
	 *
	 * @since 1.0.0
	 * @param array $payload Immutable native job input.
	 * @param int   $id Actual native job ID.
	 * @return array|WP_Error Current safe facts.
	 */
	private static function vwv_prepare_event_job( array $payload, $id ) {
		$keys = array( 'provider', 'file', 'revision', 'delivery', 'actor', 'kind', 'metadata', 'lead_receipt' );
		if ( count( $keys ) !== count( $payload ) || array_diff( array_keys( $payload ), $keys )
			|| ! is_int( $payload['provider'] ) || ! in_array( $payload['provider'], array( 13, 202, 203 ), true )
			|| ! is_int( $payload['file'] ) || $payload['file'] < 1 || ! is_int( $payload['revision'] ) || $payload['revision'] < 1
			|| ! is_int( $payload['actor'] ) || $payload['actor'] < 1 || ! is_string( $payload['delivery'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $payload['delivery'] )
			|| ! is_string( $payload['kind'] ) || ! is_array( $payload['metadata'] ) || ! is_string( $payload['lead_receipt'] )
			|| ! self::vwv_event_input( $payload['kind'], $payload['metadata'], $payload['lead_receipt'] )
		) {
			return self::vwv_error( 'job' );
		}
		$job = VWV_Jobs::vwv_status( $id, 'operator_webhook', $payload );
		if ( is_wp_error( $job ) || 'running' !== $job['status'] ) {
			return self::vwv_error( 'job' );
		}
		$config = self::vwv_event_configuration( $payload['provider'], $payload['file'], $payload['kind'] );
		return null === $config || $config['revision'] !== $payload['revision'] || $config['subject'] !== $payload['actor']
			|| ! self::vwv_event_current( $payload['kind'], $payload['file'], $payload['lead_receipt'] ) ? self::vwv_error( 'job' ) : $payload;
	}

	/**
	 * Prepares an exact durable event or legacy manager test under current actor/config/file authority.
	 *
	 * @param array $payload Immutable native job input.
	 * @param int   $id Actual native job ID.
	 * @return array|WP_Error Current safe facts.
	 */
	public static function vwv_prepare( array $payload, $id ) {
		if ( 5 !== count( $payload ) ) {
			return self::vwv_prepare_event_job( $payload, $id );
		}
		if ( array_diff( array_keys( $payload ), array( 'provider', 'file', 'revision', 'delivery', 'actor' ) ) || ! is_int( $payload['provider'] ?? null ) || ! in_array( $payload['provider'], array( 13, 202, 203 ), true ) || ! is_int( $payload['file'] ?? null ) || $payload['file'] < 1 || ! is_int( $payload['actor'] ?? null ) || $payload['actor'] < 1 || ! is_int( $payload['revision'] ?? null ) || ! is_string( $payload['delivery'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $payload['delivery'] ) || ! get_userdata( $payload['actor'] ) || ! user_can( $payload['actor'], 'manage_vwv' ) || is_wp_error( VWV_Policy::vwv_public_record( $payload['file'], $payload['actor'] ) ) ) {
			return self::vwv_error( 'job' );
		}
		$job    = VWV_Jobs::vwv_status( $id, 'operator_webhook', $payload );
		$config = VWV_Webhooks::vwv_configuration( $payload['provider'] );
		$status = VWV_Webhooks::vwv_status( $payload['provider'] );
		return is_wp_error( $job ) || 'running' !== $job['status'] || is_wp_error( $config ) || $config['revision'] !== $payload['revision'] || ! in_array( $payload['file'], $config['files'], true ) || ! in_array( 'test', $config['events'], true ) || is_wp_error( $status ) || ! $status['ready'] || is_wp_error( VWV_Policy::vwv_public_record( $payload['file'], $config['subject'] ) ) ? self::vwv_error( 'job' ) : $payload;
	}

	/**
	 * Sends only inside the actual claimed native job; receipt is transport only.
	 *
	 * @param array $prepared Current safe facts.
	 * @param array $payload Exact immutable input.
	 * @param int   $id Native job ID.
	 * @return bool Whether the provider actually received the event transport.
	 */
	public static function vwv_send( array $prepared, array $payload, $id ) {
		if ( $prepared !== $payload || ! VWV_Jobs::vwv_is_executing_identity( 'operator_webhook', $id, $payload ) || is_wp_error( self::vwv_prepare( $payload, $id ) ) || ! VWV_Jobs::vwv_is_executing_identity( 'operator_webhook', $id, $payload ) ) {
			return false;
		}
		$result = isset( $payload['kind'] )
			? VWV_Webhooks::vwv_send_job( $id, $payload )
			: VWV_Webhooks::vwv_send( $payload['provider'], 'test', $payload['file'], array( 'outcome' => 'test' ), $payload['delivery'] );
		return ! is_wp_error( $result ) && 'received' === $result['outcome'];
	}

	/**
	 * Supplies a bounded native nonce scope for setup/key/test actions.
	 *
	 * @param string $operation Action.
	 * @param array  $input Typed hidden scope.
	 * @return string Nonce action.
	 */
	public static function vwv_nonce_action( $operation, array $input = array() ) {
		$scope = array_intersect_key( $input, array_flip( array( 'revision', 'provider', 'key', 'delivery', 'job', 'config_revision', 'file' ) ) );
		ksort( $scope );
		return 'vwv_operator_' . $operation . '_' . hash( 'sha256', wp_json_encode( $scope ) );
	}

	/**
	 * Parses a bounded explicit CSV of positive IDs without coercion.
	 *
	 * @param string $text Native field.
	 * @param bool   $allow_empty Whether an empty list is allowed.
	 * @return array|WP_Error IDs.
	 */
	private static function vwv_ids( $text, $allow_empty = false ) {
		if ( ! is_string( $text ) || strlen( $text ) > 1600 || ( '' === trim( $text ) && ! $allow_empty ) ) {
			return self::vwv_error( 'input', 400 );
		}
		if ( '' === trim( $text ) ) {
			return array();
		}
		$parts = explode( ',', $text );
		$ids   = array();
		foreach ( $parts as $part ) {
			$part = trim( $part );
			if ( ! preg_match( '/^[1-9][0-9]{0,14}$/D', $part ) || count( $ids ) >= 100 ) {
				return self::vwv_error( 'input', 400 );
			}
			$ids[] = (int) $part;
		}
		return count( array_unique( $ids ) ) === count( $ids ) ? $ids : self::vwv_error( 'input', 400 );
	}

	/**
	 * Applies the explicitly nonced browser action to existing native domains.
	 *
	 * @param string $operation Fixed browser action.
	 * @param array  $input Sanitized native values.
	 * @return array|true|WP_Error Actual result.
	 */
	public static function vwv_execute( $operation, array $input ) {
		if ( ! is_string( $operation ) || ! in_array( $operation, array( 'save_api', 'save_webhook', 'issue_key', 'revoke_key', 'test_webhook', 'job_status' ), true ) || ! get_current_user_id() || '' === wp_get_session_token() || ! isset( $input['_wpnonce'] ) || ! is_string( $input['_wpnonce'] ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) ) {
			return self::vwv_error( 'nonce' );
		}
		if ( 'revoke_key' === $operation ) {
			return VWV_API::vwv_revoke_key( $input['key'] ?? '' );
		}
		if ( 'issue_key' === $operation ) {
			$files = self::vwv_ids( $input['files'] ?? '' );
			$days  = $input['days'] ?? '';
			if ( is_wp_error( $files ) || ! is_string( $days ) || ! preg_match( '/^(?:[1-9]|[1-8][0-9]|90)$/D', $days ) || ! is_array( $input['scopes'] ?? null ) || ! array_is_list( $input['scopes'] ) || count( $input['scopes'] ) > 16 ) {
				return self::vwv_error( 'input', 400 );
			}
			foreach ( $input['scopes'] as $scope ) {
				if ( ! is_string( $scope ) || ! in_array( $scope, self::vwv_operations(), true ) ) {
					return self::vwv_error( 'input', 400 );
				}
			}
			return VWV_API::vwv_issue_key( $input['label'] ?? '', $input['scopes'], $files, time() + (int) $days * DAY_IN_SECONDS );
		}
		if ( is_wp_error( self::vwv_manager() ) ) {
			return self::vwv_error();
		}
		if ( 'job_status' === $operation ) {
			foreach ( array( 'job', 'provider', 'file', 'config_revision' ) as $key ) {
				if ( ! is_string( $input[ $key ] ?? null ) || ! preg_match( '/^[1-9][0-9]{0,14}$/D', $input[ $key ] ) ) {
					return self::vwv_error( 'input', 400 );
				}
			}
			$payload = array(
				'provider' => (int) $input['provider'],
				'file'     => (int) $input['file'],
				'revision' => (int) $input['config_revision'],
				'delivery' => $input['delivery'] ?? '',
				'actor'    => get_current_user_id(),
			);
			return VWV_Jobs::vwv_status( (int) $input['job'], 'operator_webhook', $payload );
		}
		$setup = self::vwv_read();
		if ( is_wp_error( $setup ) || ! isset( $input['revision'] ) || ! is_string( $input['revision'] ) || ! preg_match( '/^[1-9][0-9]{0,6}$/D', $input['revision'] ) ) {
			return self::vwv_error( 'input', 400 );
		}
		if ( 'save_api' === $operation ) {
			$config = $setup['api'];
			foreach ( VWV_API::vwv_defaults() as $key => $default ) {
				if ( 'revision' === $key ) {
					continue;
				}
				$value = $input[ $key ] ?? '';
				if ( is_bool( $default ) ) {
					if ( ! in_array( $value, array( '', '1' ), true ) ) {
						return self::vwv_error( 'input', 400 );
					}
					$config[ $key ] = '1' === $value;
				} elseif ( is_string( $value ) && preg_match( '/^[1-9][0-9]{0,6}$/D', $value ) && (int) $value <= 1000000 ) {
					$config[ $key ] = (int) $value;
				} else {
					return self::vwv_error( 'input', 400 );
				}
			}
			return self::vwv_save( $config, (int) $input['revision'] );
		}
		$provider = $input['provider'] ?? '';
		if ( ! is_string( $provider ) || ! in_array( $provider, array( '13', '202', '203' ), true ) ) {
			return self::vwv_error( 'input', 400 );
		}
		$provider = (int) $provider;
		if ( 'test_webhook' === $operation ) {
			$files = self::vwv_ids( $input['files'] ?? '' );
			return is_wp_error( $files ) || count( $files ) !== 1 || (int) $input['revision'] !== $setup['revision'] ? self::vwv_error( 'input', 400 ) : self::vwv_test( $provider, $files[0], $input['delivery'] ?? '' );
		}
		$config  = $setup['webhooks'][ $provider ]['config'];
		$files   = self::vwv_ids( $input['files'] ?? '', true );
		$subject = $input['subject'] ?? '';
		if ( is_wp_error( $files ) || ! is_string( $subject ) || ! preg_match( '/^(?:0|[1-9][0-9]{0,14})$/D', $subject ) || ! in_array( $input['enabled'] ?? '', array( '', '1' ), true ) || ! is_array( $input['events'] ?? array() ) ) {
			return self::vwv_error( 'input', 400 );
		}
		$config['enabled'] = '1' === ( $input['enabled'] ?? '' );
		$config['subject'] = (int) $subject;
		$config['events']  = $input['events'] ?? array();
		$config['files']   = $files;
		$credentials       = null;
		if ( '1' === ( $input['clear'] ?? '' ) ) {
			$credentials = array();
		} elseif ( '' !== ( $input['url'] ?? '' ) || '' !== ( $input['signing_secret'] ?? '' ) || '' !== ( $input['api_key'] ?? '' ) ) {
			$credentials = array(
				'url'            => $input['url'] ?? '',
				'signing_secret' => $input['signing_secret'] ?? '',
				'api_key'        => $input['api_key'] ?? '',
			);
		}
		return self::vwv_save_webhook( $provider, $config, $credentials, (int) $input['revision'] );
	}

	/**
	 * Enqueues assets only for this rendered module.
	 *
	 * @return void
	 */
	private static function vwv_assets() {
		$url = VWV_URL;
		wp_enqueue_style( 'vwv-operator', $url . 'assets/css/operator.css', array(), '1.0.0' );
		wp_enqueue_script( 'vwv-operator', $url . 'assets/js/operator.js', array(), '1.0.0', true );
	}

	/**
	 * Loads integration assets before the native admin head, only on that page.
	 *
	 * @param string $hook Actual native admin page hook.
	 * @return void
	 */
	public static function vwv_admin_assets( $hook ) {
		if ( is_string( $hook ) && str_ends_with( $hook, '_page_vwv-integrations' ) && current_user_can( 'manage_vwv' ) ) {
			self::vwv_assets();
		}
	}

	/**
	 * Starts a scoped browser form with actual native nonce and local target.
	 *
	 * @param string $operation Fixed action.
	 * @param array  $scope Hidden exact scope.
	 * @return string Safe form opening.
	 */
	private static function vwv_form( $operation, array $scope = array() ) {
		$html = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="vwv-operator-form"><input type="hidden" name="action" value="vwv_operator"><input type="hidden" name="operation" value="' . esc_attr( $operation ) . '">';
		foreach ( $scope as $key => $value ) {
			$html .= '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '">';
		}
		return $html . wp_nonce_field( self::vwv_nonce_action( $operation, $scope ), '_wpnonce', false, false );
	}

	/**
	 * Creates a labeled native field; private credentials always stay empty.
	 *
	 * @param string $name Field name.
	 * @param string $label Customer label.
	 * @param string $value Ordinary value.
	 * @param string $type Native type.
	 * @return string Safe control.
	 */
	private static function vwv_field( $name, $label, $value = '', $type = 'text' ) {
		return '<label class="vwv-operator-field">' . esc_html( $label ) . '<input name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( 'password' === $type ? '' : $value ) . '" autocomplete="' . ( 'password' === $type ? 'new-password' : 'off' ) . '"></label>';
	}

	/**
	 * Produces native selectable choices.
	 *
	 * @param string $name Field name.
	 * @param string $value Exact value.
	 * @param string $label Label.
	 * @param bool   $selected Actual state.
	 * @return string Safe labeled checkbox.
	 */
	private static function vwv_choice( $name, $value, $label, $selected = false ) {
		return '<label class="vwv-operator-choice"><input type="checkbox" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" ' . checked( $selected, true, false ) . '> ' . esc_html( $label ) . '</label>';
	}

	/**
	 * Renders real configuration, own keys and provider setup.
	 *
	 * @param bool $keys_only Whether to omit manager configuration.
	 * @return string Safe HTML.
	 */
	public static function vwv_render( $keys_only = false ) {
		if ( ! get_current_user_id() ) {
			return '<p>' . esc_html__( 'Sign in to manage your operator keys.', 'vaultweave' ) . '</p>';
		}
		self::vwv_assets();
		$html = '<section id="vwv-operator-webhooks" class="vwv-operator"><h3>' . esc_html__( 'Operator access and webhooks', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Keep every channel disabled until you need it. Keys use the current account’s permissions and explicit files; they cannot bypass file access rules.', 'vaultweave' ) . '</p>';
		if ( ! $keys_only && current_user_can( 'manage_vwv' ) ) {
			$setup = self::vwv_read();
			if ( is_wp_error( $setup ) ) {
				return $html . '<p role="alert">' . esc_html( $setup->get_error_message() ) . '</p></section>';
			}
			$html  .= '<section class="vwv-operator-card"><h4>' . esc_html__( 'Local operator channels', 'vaultweave' ) . '</h4>' . self::vwv_form( 'save_api', array( 'revision' => (string) $setup['revision'] ) );
			$labels = array(
				'rest'  => __( 'Scoped REST keys', 'vaultweave' ),
				'tools' => __( 'Local WordPress abilities', 'vaultweave' ),
				'cli'   => __( 'Authenticated operator CLI', 'vaultweave' ),
				'mcp'   => __( 'MCP adapter channel', 'vaultweave' ),
				'read'  => __( 'Read operations', 'vaultweave' ),
				'write' => __( 'Write operations', 'vaultweave' ),
				'email' => __( 'Recipient email operations', 'vaultweave' ),
			);
			foreach ( $labels as $key => $label ) {
				$html .= self::vwv_choice( $key, '1', $label, $setup['api'][ $key ] );
			}
			foreach ( array(
				'period'      => __( 'Quota window in seconds', 'vaultweave' ),
				'read_limit'  => __( 'Read attempts per account', 'vaultweave' ),
				'write_limit' => __( 'Write attempts per account', 'vaultweave' ),
				'email_limit' => __( 'Email attempts per account', 'vaultweave' ),
			) as $key => $label ) {
				$html .= self::vwv_field( $key, $label, (string) $setup['api'][ $key ], 'number' );
			}
			$html  .= '<button type="submit">' . esc_html__( 'Save operator settings', 'vaultweave' ) . '</button></form><p>' . esc_html__( 'Attempts share one account allowance across keys. Uncertain write or email effects remain charged; do not retry blindly.', 'vaultweave' ) . '</p>';
			$status = VWV_API::vwv_status();
			$html  .= '<p>' . esc_html( $status['abilities'] ? __( 'WordPress Abilities API is available.', 'vaultweave' ) : __( 'WordPress Abilities API is unavailable on this installation.', 'vaultweave' ) ) . '</p><p>' . esc_html( $status['mcp_adapter'] ? __( 'The MCP adapter class is present. External client exposure still requires an approved configured transport.', 'vaultweave' ) : __( 'The MCP adapter is unavailable. This switch does not install or expose a client.', 'vaultweave' ) ) . '</p><p>' . esc_html__( 'Native CLI: wp vaultweave operator <operation> --user=<your-account> --input=<bounded-json>. WP-CLI can export private JSON manifests. Import and non-CLI export require a delivery bridge. Local recipient email uses WordPress mail.', 'vaultweave' ) . '</p><p>' . esc_html__( 'REST can download one current protected file or export authorized current files in one ZIP attachment.', 'vaultweave' ) . '</p></section>';
			foreach ( self::VWV_WEBHOOK_NAMES as $provider => $label ) {
				$entry  = $setup['webhooks'][ $provider ];
				$config = $entry['config'];
				$html  .= '<section class="vwv-operator-card"><h4>' . esc_html( $label ) . '</h4>' . self::vwv_form(
					'save_webhook',
					array(
						'revision' => (string) $setup['revision'],
						'provider' => (string) $provider,
					)
				);
				$html  .= self::vwv_choice( 'enabled', '1', __( 'Enable this webhook', 'vaultweave' ), $config['enabled'] );
				foreach ( array(
					'download' => __( 'Download events', 'vaultweave' ),
					'lead'     => __( 'Verified lead events', 'vaultweave' ),
					'test'     => __( 'Explicit test notifications', 'vaultweave' ),
				) as $event => $event_label ) {
					$html .= self::vwv_choice( 'events[]', $event, $event_label, in_array( $event, $config['events'], true ) );
				}
				$html .= self::vwv_field( 'files', __( 'Permitted file IDs, separated by commas', 'vaultweave' ), implode( ',', $config['files'] ) );
				$html .= self::vwv_field( 'subject', __( 'Authorized manager account ID', 'vaultweave' ), (string) $config['subject'], 'number' );
				$html .= '<p>' . esc_html( $entry['configured'] ? __( 'Private credentials are stored encrypted. Leave replacement fields empty to preserve them.', 'vaultweave' ) : __( 'Private credentials are not configured. Supply the exact approved provider endpoint and signing secret.', 'vaultweave' ) ) . '</p>';
				$html .= self::vwv_field( 'url', __( 'Replace private HTTPS webhook URL', 'vaultweave' ), '', 'password' ) . self::vwv_field( 'signing_secret', __( 'Replace signing secret, 32–256 characters', 'vaultweave' ), '', 'password' );
				if ( 203 === $provider ) {
					$html .= self::vwv_field( 'api_key', __( 'Replace optional Make API key', 'vaultweave' ), '', 'password' );
				}
				$html  .= self::vwv_choice( 'clear', '1', __( 'Remove stored credentials', 'vaultweave' ) ) . '<button type="submit">' . esc_html__( 'Save webhook settings', 'vaultweave' ) . '</button></form>';
				$status = VWV_Webhooks::vwv_status( $provider );
				$html  .= '<p class="vwv-operator-warning">' . esc_html( is_wp_error( $status ) ? $status->get_error_message() : ( '' !== $status['warning'] ? $status['warning'] : __( 'Disabled. No notification will be sent.', 'vaultweave' ) ) ) . '</p>';
				if ( ! extension_loaded( 'sodium' ) ) {
					$html .= '<p role="alert">' . esc_html__( 'Sodium is unavailable. Private credentials cannot be saved or opened; webhook delivery remains unavailable.', 'vaultweave' ) . '</p>';
				}
				try {
					$delivery = bin2hex( random_bytes( 32 ) );
				} catch ( Throwable $exception ) {
					$delivery = '';
				}
				if ( '' !== $delivery && ! is_wp_error( $status ) && $status['ready'] && in_array( 'test', $config['events'], true ) ) {
					$html .= self::vwv_form(
						'test_webhook',
						array(
							'revision' => (string) $setup['revision'],
							'provider' => (string) $provider,
							'delivery' => $delivery,
						)
					) . self::vwv_field( 'files', __( 'One configured file ID for this test', 'vaultweave' ), (string) $config['files'][0], 'number' ) . '<button type="submit">' . esc_html__( 'Queue one test notification', 'vaultweave' ) . '</button></form>';
				}
				$html .= '<p>' . esc_html( 13 === $provider ? __( 'Slack incoming webhooks do not verify this custom outbound signature. A received response confirms transport only.', 'vaultweave' ) : __( 'Your receiving workflow must validate the exact raw-body HMAC, timestamp and durable delivery ID before effects. Live receiving-workflow verification remains deferred until configured.', 'vaultweave' ) ) . '</p></section>';
			}
		}
		$html .= '<section class="vwv-operator-card"><h4>' . esc_html__( 'Your scoped keys', 'vaultweave' ) . '</h4><p>' . esc_html__( 'The complete key is displayed once. Store it privately and send it only in an Authorization: Bearer header over HTTPS, never a URL, document or browser storage.', 'vaultweave' ) . '</p>';
		$html .= '<p><code>' . esc_html( rest_url( 'vaultweave/v1/operator/read' ) ) . '</code></p>';
		if ( ! is_ssl() ) {
			$html .= '<p class="vwv-operator-warning">' . esc_html__( 'This request is not using HTTPS. Bearer REST authentication is unavailable until real TLS is configured; forwarded headers do not enable it.', 'vaultweave' ) . '</p>';
		}
		$keys = VWV_API::vwv_keys();
		if ( is_wp_error( $keys ) ) {
			$html .= '<p role="alert">' . esc_html( $keys->get_error_message() ) . '</p>';
		} else {
			foreach ( $keys as $key ) {
				$html .= '<div class="vwv-operator-key"><strong>' . esc_html( $key['label'] ) . '</strong><p>' . esc_html( implode( ', ', $key['scopes'] ) ) . ' · ' . esc_html( implode( ', ', $key['files'] ) ) . '</p><p>' . esc_html( $key['revoked'] ? __( 'Revoked', 'vaultweave' ) : ( $key['expires'] <= time() ? __( 'Expired', 'vaultweave' ) : __( 'Active', 'vaultweave' ) ) ) . ' · ' . esc_html( gmdate( 'Y-m-d H:i', $key['expires'] ) ) . ' UTC</p>';
				if ( ! $key['revoked'] ) {
					$html .= self::vwv_form( 'revoke_key', array( 'key' => $key['id'] ) ) . '<button type="submit">' . esc_html__( 'Revoke this key', 'vaultweave' ) . '</button></form>';
				}
				$html .= '</div>';
			}
			if ( ! $keys ) {
				$html .= '<p>' . esc_html__( 'You have no scoped operator keys.', 'vaultweave' ) . '</p>';
			}
		}
		$html .= self::vwv_form( 'issue_key' ) . self::vwv_field( 'label', __( 'Key label', 'vaultweave' ) ) . self::vwv_field( 'files', __( 'Explicit file IDs, separated by commas', 'vaultweave' ) ) . self::vwv_field( 'days', __( 'Expires after days, 1–90', 'vaultweave' ), '7', 'number' ) . '<fieldset><legend>' . esc_html__( 'Allowed operations', 'vaultweave' ) . '</legend>';
		foreach ( self::vwv_operations() as $operation ) {
			$html .= self::vwv_choice( 'scopes[]', $operation, $operation );
		}
		return $html . '</fieldset><button type="submit">' . esc_html__( 'Create one-time key', 'vaultweave' ) . '</button></form></section></section>';
	}

	/**
	 * Returns the exact safe native form vocabulary; no executable attributes.
	 *
	 * @return array Allowed HTML.
	 */
	private static function vwv_allowed_html() {
		$allowed = wp_kses_allowed_html( 'post' );
		foreach ( array( 'section', 'div', 'p', 'h3', 'h4', 'strong', 'code', 'label', 'fieldset', 'legend', 'output' ) as $tag ) {
			$allowed[ $tag ] = array(
				'class'    => true,
				'role'     => true,
				'tabindex' => true,
			);
		}
		$allowed['section']['id'] = true;

		$allowed['form']   = array(
			'method' => true,
			'action' => true,
			'class'  => true,
		);
		$allowed['input']  = array(
			'type'         => true,
			'name'         => true,
			'value'        => true,
			'checked'      => true,
			'autocomplete' => true,
		);
		$allowed['button'] = array( 'type' => true );
		return $allowed;
	}

	/**
	 * Attaches the module to the existing integration surface.
	 *
	 * @return void
	 */
	public static function vwv_panel() {
		echo wp_kses( self::vwv_render(), self::vwv_allowed_html() );
	}

	/**
	 * Links only the current account to its private key page, without nested forms.
	 *
	 * @param WP_User $profile Native profile subject.
	 * @return void
	 */
	public static function vwv_profile( $profile ) {
		if ( ! get_current_user_id() || ! ( $profile instanceof WP_User ) || get_current_user_id() !== $profile->ID ) {
			return;
		}
		echo '<h2>' . esc_html__( 'Operator access', 'vaultweave' ) . '</h2><p><a href="' . esc_url( admin_url( 'admin-post.php?action=vwv_operator_keys' ) ) . '">' . esc_html__( 'Manage your scoped operator keys', 'vaultweave' ) . '</a></p>';
	}

	/**
	 * Displays only the actual authenticated account's keys without changing state.
	 *
	 * @return void
	 */
	public static function vwv_keys_page() {
		self::vwv_page( get_current_user_id() ? true : self::vwv_error(), 'keys', true );
	}

	/**
	 * Handles a real same-session POST and displays once-only results privately.
	 *
	 * @return void
	 */
	public static function vwv_handle() {
		$method    = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		$operation = isset( $_POST['operation'] ) && is_string( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : '';
		$input     = map_deep( wp_unslash( $_POST ), 'sanitize_text_field' );
		$valid     = strlen( (string) wp_json_encode( $input ) ) <= 65536;
		foreach ( array( 'url', 'signing_secret', 'api_key' ) as $key ) {
			if ( isset( $_POST[ $key ] ) && ( ! is_string( $_POST[ $key ] ) || ! hash_equals( $input[ $key ], wp_unslash( $_POST[ $key ] ) ) ) ) {
				$valid = false;
			}
		}
		if ( ! $valid || ! isset( $input['_wpnonce'] ) || ! is_string( $input['_wpnonce'] ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) ) {
			$valid = false;
		}
		$result = 'POST' === $method && $valid ? self::vwv_execute( $operation, $input ) : self::vwv_error( 'request', 400 );
		self::vwv_page( $result, $operation, in_array( $operation, array( 'issue_key', 'revoke_key' ), true ) );
	}

	/**
	 * Displays private same-request results; credentials are never redirected.
	 *
	 * @param mixed  $result Domain result.
	 * @param string $operation Exact operation.
	 * @param bool   $keys_only Whether to omit manager configuration.
	 * @return void
	 */
	private static function vwv_page( $result, $operation, $keys_only ) {
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Referrer-Policy: no-referrer' );
			header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset', 'UTF-8' ) );
		}
		self::vwv_assets();
		echo '<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html__( 'Operator access', 'vaultweave' ) . '</title>';
		wp_head();
		echo '</head><body><main class="vwv-operator vwv-operator-response"><h1>' . esc_html__( 'Operator access', 'vaultweave' ) . '</h1>';
		if ( 'keys' !== $operation || is_wp_error( $result ) ) {
			echo '<p role="' . ( is_wp_error( $result ) ? 'alert' : 'status' ) . '" tabindex="-1" class="vwv-operator-feedback">' . esc_html( is_wp_error( $result ) ? $result->get_error_message() : __( 'The action was recorded. Review the actual result below.', 'vaultweave' ) ) . '</p>';
		}
		if ( ! is_wp_error( $result ) && 'issue_key' === $operation && is_array( $result ) && isset( $result['secret'] ) ) {
			echo '<p>' . esc_html__( 'Copy this key now. It will not be shown again.', 'vaultweave' ) . '</p><output class="vwv-operator-secret">' . esc_html( $result['secret'] ) . '</output>';
		}
		if ( ! is_wp_error( $result ) && 'test_webhook' === $operation && is_array( $result ) ) {
			echo '<p>' . esc_html__( 'Queued transport test. This is not confirmation of delivery or workflow completion.', 'vaultweave' ) . '</p><p>' . esc_html( (string) $result['job'] . ': ' . $result['status'] ) . '</p>';
			$scope = array();
			foreach ( array( 'job', 'provider', 'file', 'config_revision', 'delivery' ) as $key ) {
				$scope[ $key ] = (string) $result[ $key ];
			}
			echo wp_kses( self::vwv_form( 'job_status', $scope ) . '<button type="submit">' . esc_html__( 'Check this test status', 'vaultweave' ) . '</button></form>', self::vwv_allowed_html() );
		}
		if ( ! is_wp_error( $result ) && 'job_status' === $operation && is_array( $result ) ) {
			echo '<p>' . esc_html( $result['status'] ) . '</p><p>' . esc_html__( 'A complete test means the provider accepted transport, not that the receiving workflow finished.', 'vaultweave' ) . '</p>';
		}
		echo wp_kses( self::vwv_render( $keys_only ), self::vwv_allowed_html() );
		if ( current_user_can( 'manage_vwv' ) ) {
			echo '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Back to Integrations', 'vaultweave' ) . '</a></p>';
		}
		echo '</main>';
		wp_footer();
		echo '</body></html>';
	}
}
