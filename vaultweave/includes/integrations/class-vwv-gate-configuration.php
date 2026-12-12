<?php
/**
 * Private optional gate configuration and pure candidate selection.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Stores encrypted setup without granting any operation or activating a runtime.
 *
 * @since 1.0.0
 */
final class VWV_Gate_Configuration {

	/**
	 * Private request-local prepared configurations.
	 *
	 * @var array<string,array>
	 */
	private static $vwv_prepared = array();

	/**
	 * Returns the exact disabled initial namespace.
	 *
	 * @since 1.0.0
	 * @return array Disabled configuration without credentials.
	 */
	public static function vwv_defaults(): array {
		return array(
			'schema'    => 1,
			'revision'  => 1,
			'providers' => array(
				'turnstile'  => array(
					'options'  => array(
						'enabled'  => false,
						'site_key' => '',
					),
					'envelope' => array(),
				),
				'recaptcha'  => array(
					'options'  => array(
						'enabled'    => false,
						'site_key'   => '',
						'mode'       => 'v2',
						'key_type'   => 'checkbox',
						'project_id' => '',
						'expires_at' => 0,
						'min_score'  => 0.5,
					),
					'envelope' => array(),
				),
				'cloudflare' => array(
					'options'  => array(
						'enabled' => false,
						'zone_id' => '',
					),
					'envelope' => array(),
				),
			),
			'selection' => array(
				'downloads'     => 'off',
				'files'         => array(),
				'private_pages' => array(),
				'surfaces'      => array(
					'login'        => 'none',
					'registration' => 'none',
					'intake'       => 'none',
					'upload'       => 'none',
					'account'      => 'none',
					'download'     => 'none',
					'private_page' => 'none',
				),
			),
		);
	}

	/**
	 * Creates an error without executing native error or translation hooks in CAS.
	 *
	 * @since 1.0.0
	 * @param string $reason Fixed nonsecret reason.
	 * @return WP_Error Hook-free denial; customer text is rendered outside CAS.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		$error                                  = new WP_Error();
		$error->errors[ 'vwv_gate_' . $reason ] = array( '' );
		return $error;
	}

	/**
	 * Checks only the small owned tree before comparisons, never the entire state.
	 *
	 * @since 1.0.0
	 * @param array $value Owned namespace or typed input.
	 * @return bool Whether its values are bounded immutable native scalars/arrays.
	 */
	private static function vwv_tree( array $value ): bool {
		$stack = array( $value );
		$count = 0;
		while ( $stack ) {
			$row = array_pop( $stack );
			foreach ( array_keys( $row ) as $key ) {
				++$count;
				if ( 2000 < $count || null !== ReflectionReference::fromArrayElement( $row, $key ) ) {
					return false;
				}
				$item = $row[ $key ];
				if ( is_array( $item ) ) {
					$stack[] = $item;
				} elseif ( ! is_bool( $item ) && ! is_int( $item ) && ! ( is_string( $item ) && 131072 >= strlen( $item ) ) && ! ( is_float( $item ) && is_finite( $item ) ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Validates an exact unique positive native-ID list.
	 *
	 * @since 1.0.0
	 * @param mixed $ids Candidate list.
	 * @param int   $limit Existing customer bound.
	 * @return bool Whether every item is an unambiguous integer.
	 */
	private static function vwv_ids( mixed $ids, int $limit ): bool {
		if ( ! is_array( $ids ) || ! array_is_list( $ids ) || count( $ids ) > $limit || count( array_unique( $ids, SORT_REGULAR ) ) !== count( $ids ) ) {
			return false;
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || 1 > $id ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Validates one exact provider's nonsecret options.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved fixed provider.
	 * @param array  $options Complete options.
	 * @return bool Whether all options have supported types and ranges.
	 */
	private static function vwv_options( string $provider, array $options ): bool {
		$defaults = self::vwv_defaults();
		$expected = $defaults['providers'][ $provider ]['options'] ?? null;
		if ( ! is_array( $expected ) || array_keys( $options ) !== array_keys( $expected ) || ! is_bool( $options['enabled'] ) ) {
			return false;
		}
		if ( 'cloudflare' === $provider ) {
			return is_string( $options['zone_id'] ) && ( '' === $options['zone_id'] || 1 === preg_match( '/^[a-f0-9]{32}$/D', $options['zone_id'] ) );
		}
		if ( ! is_string( $options['site_key'] ) || ! preg_match( '/^[A-Za-z0-9_-]{0,256}$/D', $options['site_key'] ) ) {
			return false;
		}
		return 'turnstile' === $provider || ( in_array( $options['mode'], array( 'v2', 'enterprise' ), true ) && in_array( $options['key_type'], array( 'checkbox', 'score' ), true ) && ( 'enterprise' === $options['mode'] || 'checkbox' === $options['key_type'] ) && is_string( $options['project_id'] ) && ( '' === $options['project_id'] || preg_match( '/^[a-z][a-z0-9-]{4,62}$/D', $options['project_id'] ) ) && is_int( $options['expires_at'] ) && 0 <= $options['expires_at'] && ( is_int( $options['min_score'] ) || is_float( $options['min_score'] ) ) && is_finite( (float) $options['min_score'] ) && 0 <= $options['min_score'] && 1 >= $options['min_score'] );
	}

	/**
	 * Reads only supplied current candidate data without callbacks or decryption.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission input.
	 * @return array|WP_Error Strict owned namespace or denial.
	 */
	private static function vwv_state( array $state ): array|WP_Error {
		if ( ! array_key_exists( 'gate_configuration', $state ) ) {
			return self::vwv_defaults();
		}
		$value = $state['gate_configuration'];
		if ( null !== ReflectionReference::fromArrayElement( $state, 'gate_configuration' ) || ! is_array( $value ) || ! self::vwv_tree( $value ) || array_keys( $value ) !== array( 'schema', 'revision', 'providers', 'selection' ) || 1 !== $value['schema'] || ! is_int( $value['revision'] ) || 1 > $value['revision'] || PHP_INT_MAX <= $value['revision'] || ! is_array( $value['providers'] ) || array_keys( $value['providers'] ) !== array( 'turnstile', 'recaptcha', 'cloudflare' ) ) {
			return self::vwv_error( 'configuration' );
		}
		foreach ( $value['providers'] as $provider => $row ) {
			if ( ! is_array( $row ) || array_keys( $row ) !== array( 'options', 'envelope' ) || ! is_array( $row['options'] ) || ! self::vwv_options( $provider, $row['options'] ) || ! is_array( $row['envelope'] ) ) {
				return self::vwv_error( 'configuration' );
			}
			$box = $row['envelope'];
			if ( $box && ( array_keys( $box ) !== array( 'schema', 'generation', 'nonce', 'ciphertext' ) || 1 !== $box['schema'] || ! is_int( $box['generation'] ) || 1 > $box['generation'] || $box['generation'] > $value['revision'] || ! is_string( $box['nonce'] ) || ! preg_match( '/^[a-f0-9]{48}$/D', $box['nonce'] ) || ! is_string( $box['ciphertext'] ) || 32 > strlen( $box['ciphertext'] ) || 131072 < strlen( $box['ciphertext'] ) || 0 !== strlen( $box['ciphertext'] ) % 2 || ! ctype_xdigit( $box['ciphertext'] ) ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		$selection = $value['selection'];
		$legacy    = array( 'login', 'registration', 'intake', 'upload', 'account', 'download' );
		if ( is_array( $selection ) && is_array( $selection['surfaces'] ?? null ) && array_keys( $selection['surfaces'] ) === $legacy ) {
			$selection['surfaces']['private_page'] = 'none';
			$value['selection']                    = $selection;
		}
		if ( ! is_array( $selection ) || array_keys( $selection ) !== array( 'downloads', 'files', 'private_pages', 'surfaces' ) || ! in_array( $selection['downloads'], array( 'off', 'all', 'selected' ), true ) || ! self::vwv_ids( $selection['files'], 100 ) || ! self::vwv_ids( $selection['private_pages'], 20 ) || ! is_array( $selection['surfaces'] ) || array_keys( $selection['surfaces'] ) !== array_keys( self::vwv_defaults()['selection']['surfaces'] ) ) {
			return self::vwv_error( 'selection' );
		}
		foreach ( $selection['surfaces'] as $provider ) {
			if ( ! in_array( $provider, array( 'none', 'turnstile', 'recaptcha' ), true ) ) {
				return self::vwv_error( 'selection' );
			}
		}
		return $value;
	}

	/**
	 * Returns fixed secret names without accepting arbitrary credential fields.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @return array Secret names.
	 */
	private static function vwv_names( string $provider ): array {
		return array(
			'turnstile'  => array( 'secret' ),
			'recaptcha'  => array( 'secret', 'api_key', 'access_token' ),
			'cloudflare' => array( 'api_token' ),
		)[ $provider ] ?? array();
	}

	/**
	 * Creates site/provider/generation-bound native AEAD material outside CAS.
	 *
	 * @since 1.0.0
	 * @param string $provider Fixed provider.
	 * @param int    $generation Immutable envelope generation.
	 * @return array|WP_Error Key and associated data, never persisted.
	 */
	private static function vwv_material( string $provider, int $generation ): array|WP_Error {
		if ( ! function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) ) {
			return self::vwv_error( 'dependency' );
		}
		$site = home_url( '/' );
		return array(
			'key' => hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, 'vaultweave:gates:1:' . $provider, $site ),
			'aad' => wp_json_encode( array( 1, $provider, $site, $generation ) ),
		);
	}

	/**
	 * Opens authenticated private credentials outside any mutation candidate.
	 *
	 * @since 1.0.0
	 * @param string $provider Fixed provider.
	 * @param array  $box Existing envelope.
	 * @return array|WP_Error Plaintext internal credentials or unavailable.
	 */
	private static function vwv_open( string $provider, array $box ): array|WP_Error {
		if ( ! $box ) {
			return array();
		}
		$material = self::vwv_material( $provider, $box['generation'] );
		if ( $material instanceof WP_Error ) {
			return $material;
		}
		try {
			$plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt( hex2bin( $box['ciphertext'] ), $material['aad'], hex2bin( $box['nonce'] ), $material['key'] );
			$value = is_string( $plain ) ? json_decode( $plain, true ) : null;
		} catch ( Throwable $error ) {
			$value = null;
		} finally {
			sodium_memzero( $material['key'] );
		}
		if ( ! is_array( $value ) || ! self::vwv_tree( $value ) || array_diff( array_keys( $value ), self::vwv_names( $provider ) ) ) {
			return self::vwv_error( 'credentials_unreadable' );
		}
		foreach ( $value as $secret ) {
			if ( ! is_string( $secret ) || 8192 < strlen( $secret ) || preg_match( '/[\x00-\x20\x7f]/', $secret ) ) {
				return self::vwv_error( 'credentials_unreadable' );
			}
		}
		return $value;
	}

	/**
	 * Encrypts one exact private credential payload before CAS.
	 *
	 * @since 1.0.0
	 * @param string $provider Fixed provider.
	 * @param int    $generation New envelope generation.
	 * @param array  $secrets Validated private fields.
	 * @return array|WP_Error Authenticated envelope or dependency failure.
	 */
	private static function vwv_seal( string $provider, int $generation, array $secrets ): array|WP_Error {
		if ( ! $secrets ) {
			return array();
		}
		$material = self::vwv_material( $provider, $generation );
		if ( $material instanceof WP_Error ) {
			return $material;
		}
		try {
			$nonce  = random_bytes( 24 );
			$cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt( wp_json_encode( $secrets ), $material['aad'], $nonce, $material['key'] );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'dependency' );
		} finally {
			sodium_memzero( $material['key'] );
		}
		return array(
			'schema'     => 1,
			'generation' => $generation,
			'nonce'      => bin2hex( $nonce ),
			'ciphertext' => bin2hex( $cipher ),
		);
	}

	/**
	 * Resolves actual native host and credentials outside CAS.
	 *
	 * @since 1.0.0
	 * @param array  $value Strict namespace.
	 * @param string $provider Approved provider.
	 * @return array|WP_Error Internal domain configuration, never a public DTO.
	 */
	private static function vwv_resolve( array $value, string $provider ): array|WP_Error {
		$row     = $value['providers'][ $provider ];
		$secrets = self::vwv_open( $provider, $row['envelope'] );
		if ( $secrets instanceof WP_Error ) {
			return $secrets;
		}
		$config = array_merge( $row['options'], $secrets );
		if ( 'cloudflare' === $provider ) {
			$config['revision'] = $value['revision'];
		} else {
			$config['hostname'] = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		}
		return $config;
	}

	/**
	 * Requires a genuine current manager session and mutation nonce.
	 *
	 * @since 1.0.0
	 * @param string $nonce Native gate settings nonce.
	 * @return bool Whether the manager can mutate current setup.
	 */
	public static function vwv_admin( string $nonce ): bool {
		if ( 1 > get_current_user_id() || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return false;
		}
		if ( ! wp_verify_nonce( $nonce, 'vwv_gates' ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Saves exact current setup, preserving omitted secrets and unrelated namespaces.
	 *
	 * @since 1.0.0
	 * @param array  $patch One exact provider patch or selection patch.
	 * @param int    $revision Expected displayed revision.
	 * @param string $nonce Genuine current manager nonce.
	 * @return array|WP_Error Safe saved status or unchanged-state denial.
	 */
	public static function vwv_save( array $patch, int $revision, string $nonce ): array|WP_Error {
		if ( ! self::vwv_admin( $nonce ) || ! self::vwv_tree( $patch ) ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		$prior = $state instanceof WP_Error ? $state : self::vwv_state( $state );
		if ( $prior instanceof WP_Error || $revision !== $prior['revision'] || PHP_INT_MAX - 1 <= $revision ) {
			return self::vwv_error( 'stale' );
		}
		$present   = array_key_exists( 'gate_configuration', $state );
		$raw_prior = $state['gate_configuration'] ?? null;
		$next      = $prior;
		++$next['revision'];
		if ( array_keys( $patch ) === array( 'selection' ) ) {
			$next['selection'] = $patch['selection'];
			$checked           = self::vwv_state( array( 'gate_configuration' => $next ) );
			if ( $checked instanceof WP_Error || ( 'none' !== $next['selection']['surfaces']['login'] && ( ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_native_ready' ) ) || ! VWV_Gate_Runtime::vwv_native_ready( 'login' ) ) ) ) {
				return self::vwv_error( 'runtime_unavailable' );
			}
			$next = $checked;
			foreach ( $next['selection']['files'] as $id ) {
				if ( VWV_Policy::vwv_check( $id, get_current_user_id() ) instanceof WP_Error ) {
					return self::vwv_error( 'selection' );
				}
			}
			foreach ( $next['selection']['private_pages'] as $id ) {
				$post = get_post( $id );
				if ( ! $post || 'page' !== $post->post_type || ! current_user_can( 'edit_post', $id ) || ! current_user_can( 'read_post', $id ) ) {
					return self::vwv_error( 'selection' );
				}
			}
		} elseif ( array_keys( $patch ) === array( 'provider', 'options', 'secrets', 'clear_secrets' ) && is_string( $patch['provider'] ) && isset( $next['providers'][ $patch['provider'] ] ) && is_array( $patch['options'] ) && is_array( $patch['secrets'] ) && is_array( $patch['clear_secrets'] ) && array_is_list( $patch['clear_secrets'] ) ) {
			$provider = $patch['provider'];
			if ( ! self::vwv_options( $provider, $patch['options'] ) || array_diff( array_keys( $patch['secrets'] ), self::vwv_names( $provider ) ) ) {
				return self::vwv_error( 'input' );
			}
			foreach ( $patch['clear_secrets'] as $name ) {
				if ( ! is_string( $name ) || ! in_array( $name, self::vwv_names( $provider ), true ) ) {
					return self::vwv_error( 'input' );
				}
			}
			$updates = array();
			foreach ( $patch['secrets'] as $key => $secret ) {
				if ( ! is_string( $secret ) || 8192 < strlen( $secret ) || preg_match( '/[\x00-\x20\x7f]/', $secret ) ) {
					return self::vwv_error( 'input' );
				}
				if ( '' !== $secret ) {
					$updates[ $key ] = $secret;
				}
			}
			$next['providers'][ $provider ]['options'] = $patch['options'];
			if ( $updates || $patch['clear_secrets'] ) {
				$secrets = self::vwv_open( $provider, $prior['providers'][ $provider ]['envelope'] );
				if ( $secrets instanceof WP_Error ) {
					if ( array_diff( self::vwv_names( $provider ), array_merge( array_keys( $updates ), $patch['clear_secrets'] ) ) ) {
						return $secrets;
					}
					$secrets = array();
				}
				foreach ( $patch['clear_secrets'] as $key ) {
					unset( $secrets[ $key ] );
				}
				$secrets = array_merge( $secrets, $updates );
				$box     = self::vwv_seal( $provider, $next['revision'], $secrets );
				if ( $box instanceof WP_Error ) {
					return $box;
				}
				$next['providers'][ $provider ]['envelope'] = $box;
			}
			if ( $patch['options']['enabled'] ) {
				if ( ! is_callable( array( 'VWV_Bots', 'vwv_status' ) ) || ! is_callable( array( 'VWV_Cloudflare', 'vwv_status' ) ) ) {
					return self::vwv_error( 'dependency' );
				}
				$config = self::vwv_resolve( $next, $provider );
				if ( $config instanceof WP_Error ) {
					return $config;
				}
				$status = 'cloudflare' === $provider ? VWV_Cloudflare::vwv_status( $config ) : VWV_Bots::vwv_status( $provider, $config );
				if ( 'configured_unverified' !== $status['status'] ) {
					return self::vwv_error( 'setup_required' );
				}
			}
		} else {
			return self::vwv_error( 'input' );
		}
		$checked = self::vwv_state( array( 'gate_configuration' => $next ) );
		if ( $checked instanceof WP_Error ) {
			return $checked;
		}
		$user   = wp_get_current_user();
		$actor  = $user->ID;
		$cookie = self::vwv_cookie();
		$result = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $prior, $next, $user, $actor, $cookie, $present, $raw_prior ) {
				$current = self::vwv_state( $candidate );
				if ( $current instanceof WP_Error || $current !== $prior || ( $candidate['gate_configuration'] ?? null ) !== $raw_prior || array_key_exists( 'gate_configuration', $candidate ) !== $present || ( $GLOBALS['current_user'] ?? null ) !== $user || $user->ID !== $actor || self::vwv_cookie() !== $cookie ) {
					return self::vwv_error( 'stale' );
				}
				if ( ! is_callable( array( 'VWV_Cloudflare', 'vwv_configuration_state' ) ) ) {
					return self::vwv_error( 'dependency' );
				}
				$held = VWV_Cloudflare::vwv_configuration_state( $candidate );
				if ( $held instanceof WP_Error ) {
					return self::vwv_error( 'remote_busy' );
				}
				$candidate['gate_configuration'] = $next;
				return $candidate;
			}
		);
		return $result instanceof WP_Error ? $result : self::vwv_status();
	}

	/**
	 * Reads a once-unslashed native cookie digest without authentication hooks.
	 *
	 * @since 1.0.0
	 * @return string Native cookie identity or a malformed sentinel.
	 */
	private static function vwv_cookie(): string {
		if ( ! defined( 'LOGGED_IN_COOKIE' ) || ! isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return hash( 'sha256', '' );
		}
		if ( ! is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return 'invalid';
		}
		return hash( 'sha256', filter_var( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ), FILTER_SANITIZE_ENCODED ) );
	}

	/**
	 * Returns manager-safe setup without secrets, ciphertext or network discovery.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe current setup and honest unavailable runtime status.
	 */
	public static function vwv_status(): array|WP_Error {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		$value = $state instanceof WP_Error ? $state : self::vwv_state( $state );
		if ( $value instanceof WP_Error ) {
			return $value;
		}
		$safe = array(
			'schema'          => 1,
			'revision'        => $value['revision'],
			'providers'       => array(),
			'selection'       => $value['selection'],
			'enforced'        => false,
			'runtime'         => 'unavailable',
			'live_validation' => 'DEFERRED-EXTERNAL-VALIDATION',
		);
		if ( is_callable( array( 'VWV_Gate_Runtime', 'vwv_status' ) ) ) {
			$safe['runtime_status'] = VWV_Gate_Runtime::vwv_status( $value['selection'] );
		}
		foreach ( $value['providers'] as $provider => $row ) {
			$config                         = self::vwv_resolve( $value, $provider );
			$status                         = $config instanceof WP_Error ? 'credentials_unreadable' : ( 'cloudflare' === $provider ? VWV_Cloudflare::vwv_status( $config )['status'] : VWV_Bots::vwv_status( $provider, $config )['status'] );
			$safe['providers'][ $provider ] = array(
				'options'            => $row['options'],
				'credentials_stored' => (bool) $row['envelope'],
				'state'              => $status,
			);
		}
		return $safe;
	}

	/**
	 * Prepares decrypted domain configurations outside any candidate callback.
	 *
	 * @since 1.0.0
	 * @param array $state Actual current Admission input.
	 * @return array|WP_Error Private handle/revision or unavailable setup.
	 */
	public static function vwv_prepare( array $state ): array|WP_Error {
		$value = self::vwv_state( $state );
		if ( $value instanceof WP_Error || 16 <= count( self::$vwv_prepared ) ) {
			return self::vwv_error( 'configuration' );
		}
		$configs = array();
		foreach ( $value['providers'] as $provider => $row ) {
			$configs[ $provider ] = self::vwv_resolve( $value, $provider );
		}
		$handle                        = bin2hex( random_bytes( 16 ) );
		self::$vwv_prepared[ $handle ] = array(
			'namespace' => $value,
			'present'   => array_key_exists( 'gate_configuration', $state ),
			'configs'   => $configs,
		);
		return array(
			'handle'   => $handle,
			'revision' => $value['revision'],
		);
	}

	/**
	 * Resolves exact prepared internal config from supplied candidate only.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual candidate, never reread here.
	 * @param string $handle Genuine private preparation.
	 * @return array|WP_Error Private configurations/selection, never authorization.
	 */
	public static function vwv_candidate( array $state, string $handle ): array|WP_Error {
		$value    = self::vwv_state( $state );
		$prepared = self::$vwv_prepared[ $handle ] ?? null;
		if ( $value instanceof WP_Error || ! is_array( $prepared ) || $value !== $prepared['namespace'] || array_key_exists( 'gate_configuration', $state ) !== $prepared['present'] ) {
			return self::vwv_error( 'stale' );
		}
		return array(
			'revision'  => $value['revision'],
			'configs'   => $prepared['configs'],
			'selection' => $value['selection'],
		);
	}

	/**
	 * Selects current requested download provider without granting permission.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied current candidate.
	 * @param int   $file Actual native file/package selector.
	 * @param array $children Actual selected child IDs, never browser authority.
	 * @return string|WP_Error Requested provider or none; malformed setup denies.
	 */
	public static function vwv_selection( array $state, int $file, array $children = array() ): string|WP_Error {
		$value = self::vwv_state( $state );
		if ( $value instanceof WP_Error || 1 > $file || ! self::vwv_tree( $children ) || ! self::vwv_ids( $children, 1000 ) ) {
			return self::vwv_error( 'selection' );
		}
		$selection = $value['selection'];
		if ( 'off' === $selection['downloads'] || ( 'selected' === $selection['downloads'] && ! array_intersect( array_merge( array( $file ), $children ), $selection['files'] ) ) ) {
			return 'none';
		}
		$provider = $selection['surfaces']['download'];
		return 'none' === $provider || ! $value['providers'][ $provider ]['options']['enabled'] ? self::vwv_error( 'runtime_unavailable' ) : $provider;
	}

	/**
	 * Reads the selected account provider without resolving any credentials.
	 *
	 * @since 1.0.0
	 * @param array $state Current authoritative Admission state.
	 * @return string|WP_Error Validated account provider or unavailable configuration.
	 */
	public static function vwv_account_provider( array $state ): string|WP_Error {
		$value = self::vwv_state( $state );
		return $value instanceof WP_Error ? $value : $value['selection']['surfaces']['account'];
	}

	/**
	 * Releases only one request-local decrypted preparation.
	 *
	 * @since 1.0.0
	 * @param string $handle Exact request-local handle.
	 * @return void
	 */
	public static function vwv_forget( string $handle ): void {
		unset( self::$vwv_prepared[ $handle ] );
	}

	/**
	 * Lists authorized current native files with bounded real pagination.
	 *
	 * @since 1.0.0
	 * @param int $page Positive native query page.
	 * @return array|WP_Error Safe options and next page, never private paths.
	 */
	public static function vwv_files( int $page ): array|WP_Error {
		return self::vwv_catalog( $page, false );
	}

	/**
	 * Lists current native pages without accepting arbitrary paths.
	 *
	 * @since 1.0.0
	 * @param int $page Positive native query page.
	 * @return array|WP_Error Safe page choices and real next page.
	 */
	public static function vwv_pages( int $page ): array|WP_Error {
		return self::vwv_catalog( $page, true );
	}

	/**
	 * Performs one bounded native catalog query outside CAS.
	 *
	 * @since 1.0.0
	 * @param int  $page Positive page.
	 * @param bool $pages Whether native pages rather than protected files are listed.
	 * @return array|WP_Error Safe catalog.
	 */
	private static function vwv_catalog( int $page, bool $pages ): array|WP_Error {
		if ( ! current_user_can( 'manage_vwv' ) || 1 > $page || 100000 < $page ) {
			return self::vwv_error( 'permission' );
		}
		$query = new WP_Query(
			array(
				'post_type'      => $pages ? 'page' : 'vwv_file',
				'post_status'    => $pages ? array( 'publish', 'private', 'draft' ) : 'private',
				'posts_per_page' => 50,
				'paged'          => $page,
				'fields'         => 'ids',
				'orderby'        => 'ID',
				'order'          => 'ASC',
			)
		);
		$items = array();
		foreach ( $query->posts as $id ) {
			$id = (int) $id;
			if ( $pages ? ( ! current_user_can( 'edit_post', $id ) || ! current_user_can( 'read_post', $id ) ) : ( VWV_Policy::vwv_check( $id, get_current_user_id() ) instanceof WP_Error ) ) {
				continue;
			}
			$items[] = array(
				'id'    => $id,
				'title' => get_the_title( $id ),
			);
		}
		return array(
			'page'  => $page,
			'items' => $items,
			'next'  => $page < (int) $query->max_num_pages ? $page + 1 : 0,
		);
	}

	/**
	 * Reads the native Intake selection without decrypting unrelated providers.
	 *
	 * @since 1.0.0
	 * @param array $state Actual Admission state.
	 * @return string|WP_Error Selected provider, none, or malformed configuration.
	 */
	public static function vwv_intake_selection( array $state ): string|WP_Error {
		$config = self::vwv_state( $state );
		return $config instanceof WP_Error ? $config : $config['selection']['surfaces']['intake'];
	}
}
