<?php
/**
 * Authenticated, explicitly scoped local operator boundary.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Local principals never change the WordPress current user. */
final class VWV_API {

	/**
	 * Request-local proof key.
	 *
	 * @var string
	 */
	private static $vwv_secret = '';

	/**
	 * Returns independently disabled defaults.
	 *
	 * @since 1.0.0
	 * @return array Configuration.
	 */
	public static function vwv_defaults() {
		return array(
			'rest'        => false,
			'tools'       => false,
			'cli'         => false,
			'mcp'         => false,
			'read'        => false,
			'write'       => false,
			'email'       => false,
			'revision'    => 1,
			'period'      => 3600,
			'read_limit'  => 120,
			'write_limit' => 10,
			'email_limit' => 5,
		);
	}

	/**
	 * Reads strictly typed server configuration.
	 *
	 * @since 1.0.0
	 * @param array|null $state Exact Admission candidate, when available.
	 * @return array|WP_Error Configuration.
	 */
	public static function vwv_configuration( ?array $state = null ) {
		$defaults = self::vwv_defaults();
		$config   = null === $state ? apply_filters( 'vwv_api_configuration', $defaults ) : apply_filters( 'vwv_api_configuration', $defaults, $state );
		if ( ! is_array( $config ) || count( $config ) !== count( self::vwv_defaults() ) || array_diff( array_keys( $config ), array_keys( self::vwv_defaults() ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		foreach ( $config as $key => $value ) {
			if ( is_bool( self::vwv_defaults()[ $key ] ) ? ! is_bool( $value ) : ( ! is_int( $value ) || $value < 1 || $value > 1000000 ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		return $config;
	}

	/**
	 * Returns secret-free actual availability.
	 *
	 * @since 1.0.0
	 * @return array Status descriptors.
	 */
	public static function vwv_status() {
		$config = self::vwv_configuration();
		return array(
			'configuration' => is_wp_error( $config ) ? 'invalid' : $config,
			'abilities'     => function_exists( 'wp_register_ability' ),
			'cli'           => defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ),
			'mcp_adapter'   => class_exists( 'WP\MCP\Core\McpAdapter' ),
			'bridges'       => array_keys( self::vwv_bridges() ),
		);
	}

	/**
	 * Returns the fixed operation classes.
	 *
	 * @since 1.0.0
	 * @return array Operation to quota class.
	 */
	private static function vwv_operations() {
		return array(
			'list'     => 'read',
			'read'     => 'read',
			'search'   => 'read',
			'hits'     => 'read',
			'stats'    => 'read',
			'download' => 'read',
			'zip'      => 'read',
			'export'   => 'read',
			'index'    => 'write',
			'metadata' => 'write',
			'fields'   => 'write',
			'policy'   => 'write',
			'issue'    => 'write',
			'revoke'   => 'write',
			'import'   => 'write',
			'email'    => 'email',
		);
	}

	/**
	 * Creates a public-safe error without sensitive input.
	 *
	 * @since 1.0.0
	 * @param string $code Safe error suffix.
	 * @return WP_Error Error.
	 */
	private static function vwv_error( $code = 'forbidden' ) {
		return new WP_Error( 'vwv_api_' . $code, __( 'The local operation is unavailable or not permitted.', 'vaultweave' ) );
	}

	/**
	 * Validates an explicitly bounded list of positive object IDs.
	 *
	 * @since 1.0.0
	 * @param mixed $ids IDs.
	 * @return array|WP_Error IDs.
	 */
	private static function vwv_ids( $ids ) {
		if ( ! is_array( $ids ) || ! array_is_list( $ids ) || count( $ids ) < 1 || count( $ids ) > 100 ) {
			return self::vwv_error( 'scope' );
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return self::vwv_error( 'scope' );
			}
		}
		return array_values( array_unique( $ids ) );
	}

	/**
	 * Validates an explicit list without coercing nested or mixed values.
	 *
	 * @since 1.0.0
	 * @param mixed $scopes Operation list.
	 * @return bool Whether the scopes are well formed.
	 */
	private static function vwv_scopes( $scopes ) {
		if ( ! is_array( $scopes ) || ! array_is_list( $scopes ) || ! $scopes || count( $scopes ) > count( self::vwv_operations() ) ) {
			return false;
		}
		foreach ( $scopes as $scope ) {
			if ( ! is_string( $scope ) || ! isset( self::vwv_operations()[ $scope ] ) ) {
				return false;
			}
		}
		return count( array_unique( $scopes ) ) === count( $scopes );
	}

	/**
	 * Reads and validates the owned state namespace.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @return array|WP_Error Operator state.
	 */
	private static function vwv_state( array $state ) {
		$owned = $state['operators'] ?? array(
			'schema' => 1,
			'keys'   => array(),
			'usage'  => array(),
			'audit'  => array(),
		);
		if ( ! is_array( $owned ) || 1 !== ( $owned['schema'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array( 'keys', 'usage', 'audit' ) as $key ) {
			if ( ! isset( $owned[ $key ] ) || ! is_array( $owned[ $key ] ) ) {
				return self::vwv_error( 'state' );
			}
		}
		if ( count( $owned['keys'] ) > 500 || count( $owned['usage'] ) > 1000 || count( $owned['audit'] ) > 1000 || array_diff( array_keys( $owned ), array( 'schema', 'keys', 'usage', 'audit' ) ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $owned['keys'] as $id => $key ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) || ! is_array( $key ) || count( $key ) !== 9 || array_diff( array_keys( $key ), array( 'user', 'label', 'scopes', 'files', 'created', 'expires', 'revoked', 'revoked_at', 'digest' ) ) || ! is_int( $key['user'] ?? null ) || $key['user'] < 1 || ! is_int( $key['created'] ?? null ) || $key['created'] < 1 || ! is_string( $key['label'] ?? null ) || strlen( $key['label'] ) > 100 || ! is_int( $key['expires'] ?? null ) || $key['expires'] <= $key['created'] || ! is_bool( $key['revoked'] ?? null ) || ! is_int( $key['revoked_at'] ?? null ) || $key['revoked_at'] < 0 || ( $key['revoked'] ? 0 === $key['revoked_at'] : 0 !== $key['revoked_at'] ) || ! is_string( $key['digest'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key['digest'] ) || ! self::vwv_scopes( $key['scopes'] ?? null ) || is_wp_error( self::vwv_ids( $key['files'] ?? null ) ) ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $owned['audit'] as $id => $row ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $id ) || ! is_array( $row ) || count( $row ) !== 5 || array_diff( array_keys( $row ), array( 'user', 'operation', 'file', 'scope', 'time', 'outcome' ) ) || ! is_int( $row['user'] ?? null ) || $row['user'] < 1 || ! is_int( $row['time'] ?? null ) || $row['time'] < 1 || ! is_string( $row['operation'] ?? null ) || ! isset( self::vwv_operations()[ $row['operation'] ] ) || ! self::vwv_audit_subject( $row ) || ! in_array( $row['outcome'] ?? null, array( 'pending', 'completed', 'failed_or_uncertain', 'authorization_changed' ), true ) ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $owned['usage'] as $user => $usage ) {
			if ( ! is_int( $user ) || $user < 1 || ! is_array( $usage ) || count( $usage ) !== 4 || array_diff( array_keys( $usage ), array( 'started', 'read', 'write', 'email' ) ) ) {
				return self::vwv_error( 'state' );
			}
			foreach ( $usage as $value ) {
				if ( ! is_int( $value ) || $value < 0 ) {
					return self::vwv_error( 'state' );
				}
			}
		}
		return $owned;
	}

	/**
	 * Issues a key for this authenticated user's explicit files only.
	 *
	 * @since 1.0.0
	 * @param string $label Display label.
	 * @param array  $scopes Explicit operations.
	 * @param array  $files Explicit file IDs.
	 * @param int    $expires Unix expiry, at most ninety days.
	 * @return array|WP_Error Once-only secret and descriptor.
	 */
	public static function vwv_issue_key( $label, array $scopes, array $files, $expires ) {
		$user   = get_current_user_id();
		$config = self::vwv_configuration();
		$files  = self::vwv_ids( $files );
		if ( is_wp_error( $config ) || ! $config['rest'] || $user < 1 || ! is_string( $label ) || '' === trim( $label ) || strlen( $label ) > 100 || ! self::vwv_scopes( $scopes ) || is_wp_error( $files ) || ! is_int( $expires ) || $expires <= time() || $expires > time() + 90 * DAY_IN_SECONDS ) {
			return self::vwv_error( 'input' );
		}
		foreach ( $files as $file ) {
			foreach ( $scopes as $scope ) {
				$check = self::vwv_authorize( $file, $user, $scope, array() );
				if ( is_wp_error( $check ) ) {
					return $check;
				}
			}
		}
		try {
			$id     = bin2hex( random_bytes( 16 ) );
			$secret = bin2hex( random_bytes( 32 ) );
		} catch ( Exception $exception ) {
			return self::vwv_error( 'random' );
		}
		$key    = array(
			'user'       => $user,
			'label'      => sanitize_text_field( $label ),
			'scopes'     => array_values( array_unique( $scopes ) ),
			'files'      => $files,
			'created'    => time(),
			'expires'    => $expires,
			'revoked'    => false,
			'revoked_at' => 0,
			'digest'     => hash( 'sha256', $secret ),
		);
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $key, $user ) {
				$owned = self::vwv_state( $state );
				if ( is_wp_error( $owned ) || count( $owned['keys'] ) >= 500 || isset( $owned['keys'][ $id ] ) ) {
					return self::vwv_error( 'state' );
				}
				$count = count( array_filter( $owned['keys'], static fn( $item ) => $item['user'] === $user && ! $item['revoked'] && $item['expires'] > time() ) );
				if ( $count >= 20 ) {
					return self::vwv_error( 'key_limit' );
				}
				$owned['keys'][ $id ] = $key;
				$state['operators']   = $owned;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'id'      => $id,
			'secret'  => 'vwv_' . $id . '.' . $secret,
			'expires' => $expires,
			'files'   => $files,
			'scopes'  => $key['scopes'],
		);
	}

	/**
	 * Lists safe descriptors for the actual current user.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Descriptors.
	 */
	public static function vwv_keys() {
		$state = VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $owned ) || get_current_user_id() < 1 ) {
			return self::vwv_error( 'state' );
		}
		$rows = array();
		foreach ( $owned['keys'] as $id => $key ) {
			if ( get_current_user_id() === $key['user'] ) {
				unset( $key['digest'] );
				$rows[] = array_merge( array( 'id' => $id ), $key );
			}
		}
		return $rows;
	}

	/**
	 * Revokes this user's key even when the provider switch is disabled.
	 *
	 * @since 1.0.0
	 * @param string $id Key ID.
	 * @return true|WP_Error Result.
	 */
	public static function vwv_revoke_key( $id ) {
		$user = get_current_user_id();
		if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) || $user < 1 ) {
			return self::vwv_error();
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $user ) {
				$owned = self::vwv_state( $state );
				if ( is_wp_error( $owned ) || ( $owned['keys'][ $id ]['user'] ?? 0 ) !== $user ) {
					return self::vwv_error();
				}
				if ( ! $owned['keys'][ $id ]['revoked'] ) {
					$owned['keys'][ $id ]['revoked_at'] = time();
				}
				$owned['keys'][ $id ]['revoked'] = true;
				$state['operators']              = $owned;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Seals internal claims against accidental browser-array substitution.
	 *
	 * @since 1.0.0
	 * @param array $claims Claims without seal.
	 * @return array|WP_Error Sealed claims.
	 */
	private static function vwv_seal( array $claims ) {
		try {
			if ( '' === self::$vwv_secret ) {
				self::$vwv_secret = random_bytes( 32 );
			}
		} catch ( Exception $exception ) {
			return self::vwv_error( 'random' );
		}
		$claims['seal'] = hash_hmac( 'sha256', wp_json_encode( $claims ), self::$vwv_secret );
		return $claims;
	}

	/**
	 * Authenticates a private key without changing ambient user identity.
	 *
	 * @since 1.0.0
	 * @param string $raw Once-issued raw key from a private authorization header.
	 * @return array|WP_Error Request principal.
	 */
	public static function vwv_authenticate( $raw ) {
		$config = self::vwv_configuration();
		if ( is_wp_error( $config ) || ! $config['rest'] || ! is_string( $raw ) || ! preg_match( '/^vwv_([a-f0-9]{32})\.([a-f0-9]{64})$/D', $raw, $parts ) ) {
			return self::vwv_error();
		}
		$state = VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		$key   = is_wp_error( $owned ) ? null : ( $owned['keys'][ $parts[1] ] ?? null );
		if ( ! is_array( $key ) || $key['revoked'] || $key['expires'] <= time() || ! get_userdata( $key['user'] ) || ! hash_equals( $key['digest'], hash( 'sha256', $parts[2] ) ) ) {
			return self::vwv_error();
		}
		return self::vwv_seal(
			array(
				'user'          => $key['user'],
				'key'           => $parts[1],
				'fingerprint'   => hash( 'sha256', wp_json_encode( $key ) ),
				'channel'       => 'rest',
				'configuration' => hash( 'sha256', wp_json_encode( $config ) ),
			)
		);
	}

	/**
	 * Creates a native principal from the actual authenticated WordPress user.
	 *
	 * @since 1.0.0
	 * @param string $channel Native tools, cli or mcp.
	 * @return array|WP_Error Principal.
	 */
	public static function vwv_native( $channel ) {
		$config = self::vwv_configuration();
		if ( ! in_array( $channel, array( 'tools', 'cli', 'mcp' ), true ) || is_wp_error( $config ) || ! $config[ $channel ] || get_current_user_id() < 1 || ( 'cli' === $channel && ( ! defined( 'WP_CLI' ) || ! WP_CLI || ! class_exists( 'WP_CLI' ) ) ) || ( 'mcp' === $channel && ! class_exists( 'WP\MCP\Core\McpAdapter' ) ) ) {
			return self::vwv_error( 'disabled' );
		}
		return self::vwv_seal(
			array(
				'user'          => get_current_user_id(),
				'key'           => '',
				'fingerprint'   => '',
				'channel'       => $channel,
				'configuration' => hash( 'sha256', wp_json_encode( $config ) ),
			)
		);
	}

	/**
	 * Rechecks a sealed principal, exact current identity and current key state.
	 *
	 * @since 1.0.0
	 * @param array      $principal Request-local sealed principal.
	 * @param string     $operation Fixed operation.
	 * @param int        $file Exact file or zero before input parsing.
	 * @param array|null $state Exact Admission candidate, when available.
	 * @return true|WP_Error Result.
	 */
	public static function vwv_verify_principal( array $principal, $operation, $file = 0, ?array $state = null ) {
		if ( ! is_string( $operation ) || ! is_int( $file ) || $file < 0 ) {
			return self::vwv_error( 'input' );
		}
		$config = self::vwv_configuration( $state );
		$seal   = $principal['seal'] ?? '';
		unset( $principal['seal'] );
		$kind = self::vwv_operations()[ $operation ] ?? '';
		if ( '' === self::$vwv_secret || ! is_string( $seal ) || ! hash_equals( hash_hmac( 'sha256', wp_json_encode( $principal ), self::$vwv_secret ), $seal ) || ! is_int( $principal['user'] ?? null ) || $principal['user'] < 1 || get_current_user_id() !== $principal['user'] || ! get_userdata( $principal['user'] ) || is_wp_error( $config ) || ! $kind || ! $config[ $kind ] || ! isset( $config[ $principal['channel'] ?? '' ] ) || ! $config[ $principal['channel'] ] || ! hash_equals( $principal['configuration'], hash( 'sha256', wp_json_encode( $config ) ) ) ) {
			return self::vwv_error();
		}
		if ( '' !== $principal['key'] ) {
			$state = $state ?? VWV_Admission::vwv_read();
			$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
			return is_wp_error( $owned ) ? $owned : self::vwv_key_check( $owned, $principal, $operation, $file );
		}
		return true;
	}

	/**
	 * Validates key scope inside a candidate CAS state too.
	 *
	 * @since 1.0.0
	 * @param array  $owned Operator state.
	 * @param array  $principal Verified principal.
	 * @param string $operation Operation.
	 * @param int    $file Exact file.
	 * @return true|WP_Error Result.
	 */
	private static function vwv_key_check( array $owned, array $principal, $operation, $file ) {
		$key = $owned['keys'][ $principal['key'] ] ?? null;
		if ( ! is_array( $key ) || $key['user'] !== $principal['user'] || $key['revoked'] || $key['expires'] <= time() || ! hash_equals( $principal['fingerprint'], hash( 'sha256', wp_json_encode( $key ) ) ) || ! in_array( $operation, $key['scopes'], true ) || ( $file && ! in_array( $file, $key['files'], true ) ) ) {
			return self::vwv_error( 'scope' );
		}
		return true;
	}

	/**
	 * Delegates access to the authoritative policy and native object ownership.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param int    $user Actual current user.
	 * @param string $operation Fixed operation.
	 * @param array  $context Existing sealed Policy proof.
	 * @return true|WP_Error Result.
	 */
	private static function vwv_authorize( $file, $user, $operation, array $context ) {
		$record = VWV_Policy::vwv_public_record( $file, $user );
		$post   = get_post( $file );
		if ( is_wp_error( $record ) || ! $post || 'vwv_file' !== $post->post_type ) {
			return self::vwv_error();
		}
		if ( 'read' !== ( self::vwv_operations()[ $operation ] ?? '' ) && ! user_can( $user, 'manage_vwv' ) && ( ! user_can( $user, 'manage_own_vwv' ) || $user !== (int) $post->post_author ) ) {
			return self::vwv_error();
		}
		if ( in_array( $operation, array( 'download', 'zip', 'export', 'search', 'hits', 'index' ), true ) ) {
			$check = VWV_Policy::vwv_check( $file, $user, $context );
			if ( is_wp_error( $check ) ) {
				return self::vwv_error();
			}
		}
		if ( 'stats' === $operation && ! user_can( $user, 'manage_vwv' ) && ( ! user_can( $user, 'manage_own_vwv' ) || $user !== (int) $post->post_author ) ) {
			return self::vwv_error();
		}
		return true;
	}

	/**
	 * Reads only fixed server-provided composition bridges.
	 *
	 * @since 1.0.0
	 * @return array Callables.
	 */
	private static function vwv_bridges() {
		$input = apply_filters( 'vwv_api_bridges', array() );
		$valid = array();
		foreach ( array( 'download', 'zip', 'import', 'export', 'email' ) as $operation ) {
			if ( is_array( $input ) && isset( $input[ $operation ] ) && is_callable( $input[ $operation ] ) ) {
				$valid[ $operation ] = $input[ $operation ];
			}
		}
		return $valid;
	}

	/**
	 * Checks either an original file audit or a native CLI import subject.
	 *
	 * @since 1.0.0
	 * @param array $row Audit row with only recognized fields.
	 * @return bool Whether the row has one recognized subject.
	 */
	private static function vwv_audit_subject( array $row ): bool {
		if ( array_key_exists( 'file', $row ) ) {
			return ! array_key_exists( 'scope', $row ) && is_int( $row['file'] ) && 0 < $row['file'];
		}
		return 'import' === $row['operation'] && is_array( $row['scope'] ?? null ) && self::vwv_cli_import_scope( $row['scope'] );
	}

	/**
	 * Checks the exact typed subject of a CLI import attempt.
	 *
	 * @since 1.0.0
	 * @param array $scope Root and operation, with batch for status.
	 * @return bool Whether the subject is well formed.
	 */
	private static function vwv_cli_import_scope( array $scope ): bool {
		if ( ! is_string( $scope['root'] ?? null ) || ! preg_match( '/^[a-z][a-z0-9_-]{0,63}$/D', $scope['root'] ) || 'media' === $scope['root'] || str_starts_with( $scope['root'], 'remote-' ) ) {
			return false;
		}
		return in_array( $scope['mode'] ?? null, array( 'status', 'apply' ), true ) && 3 === count( $scope ) && is_string( $scope['batch'] ?? null ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $scope['batch'] );
	}

	/**
	 * Charges a bounded attempt atomically; external effects never run in CAS.
	 *
	 * @since 1.0.0
	 * @param array     $principal Verified principal.
	 * @param string    $operation Operation.
	 * @param int|array $subject Exact file or native CLI import scope.
	 * @param string    $request Unique retry identifier.
	 * @return true|WP_Error Result.
	 */
	private static function vwv_charge( array $principal, $operation, $subject, $request ) {
		$config = self::vwv_configuration();
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		$result = VWV_Admission::vwv_change(
			static fn( $state ) => self::vwv_charge_state( $state, $principal, $operation, $subject, $request, $config )
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Projects one existing operator attempt onto the Admission candidate.
	 *
	 * @since 1.0.0
	 * @param array      $state Admission candidate.
	 * @param array      $principal Verified operator.
	 * @param string     $operation Known operation.
	 * @param int|array  $subject Exact file or native CLI import scope.
	 * @param string     $request Exact request identifier.
	 * @param array      $config Existing applicable operator settings.
	 * @param array|null $configuration_state Exact state for native REST admission.
	 * @return array|WP_Error Projected candidate or business denial.
	 */
	private static function vwv_charge_state( array $state, array $principal, $operation, $subject, $request, array $config, ?array $configuration_state = null ) {
		$kind  = self::vwv_operations()[ $operation ];
		$owned = self::vwv_state( $state );
		$now   = time();
		if ( is_wp_error( $owned ) || get_current_user_id() !== $principal['user'] || hash( 'sha256', wp_json_encode( self::vwv_configuration( $configuration_state ) ) ) !== $principal['configuration'] ) {
			return self::vwv_error( 'state' );
		}
		if ( is_array( $subject ) && ( 'import' !== $operation || 'cli' !== $principal['channel'] || '' !== $principal['key'] || ! current_user_can( 'manage_vwv' ) || ! self::vwv_cli_import_scope( $subject ) ) ) {
			return self::vwv_error();
		}
		$check = '' === $principal['key'] ? true : self::vwv_key_check( $owned, $principal, $operation, $subject );
		if ( is_wp_error( $check ) || isset( $owned['audit'][ $request ] ) ) {
			return self::vwv_error( 'duplicate_or_revoked' );
		}
		if ( ! isset( $owned['usage'][ $principal['user'] ] ) && count( $owned['usage'] ) >= 1000 ) {
			return self::vwv_error( 'quota_state_full' );
		}
		$usage = $owned['usage'][ $principal['user'] ] ?? array(
			'started' => $now,
			'read'    => 0,
			'write'   => 0,
			'email'   => 0,
		);
		foreach ( array( 'started', 'read', 'write', 'email' ) as $field ) {
			if ( ! is_int( $usage[ $field ] ?? null ) || $usage[ $field ] < 0 ) {
				return self::vwv_error( 'state' );
			}
		}
		if ( $now >= $usage['started'] + $config['period'] ) {
			$usage = array(
				'started' => $now,
				'read'    => 0,
				'write'   => 0,
				'email'   => 0,
			);
		}
		if ( $usage[ $kind ] >= $config[ $kind . '_limit' ] ) {
			return self::vwv_error( 'quota' );
		}
		if ( count( $owned['audit'] ) >= 1000 ) {
			return self::vwv_error( 'audit_full' );
		}
		++$usage[ $kind ];
		$subject_key                          = is_array( $subject ) ? 'scope' : 'file';
		$owned['usage'][ $principal['user'] ] = $usage;
		$owned['audit'][ $request ]           = array(
			'user'       => $principal['user'],
			'operation'  => $operation,
			$subject_key => $subject,
			'time'       => $now,
			'outcome'    => 'pending',
		);
		$state['operators']                   = $owned;
		return $state;
	}

	/**
	 * Prepares a full single-file download from an authenticated REST operation.
	 *
	 * @since 1.0.0
	 * @param array $principal Native scoped key principal.
	 * @param array $input Validated JSON object shape.
	 * @return array|WP_Error Internal plan input or safe failure.
	 */
	public static function vwv_download_request( array $principal, array $input ) {
		$files = self::vwv_ids( $input['files'] ?? null );
		$valid = self::vwv_input( 'download', $input );
		if ( is_wp_error( $files ) || 1 !== count( $input['files'] ) || is_wp_error( $valid ) || 'GET' !== ( $input['method'] ?? 'GET' ) || array_key_exists( 'range', $input ) ) {
			return self::vwv_error( 'input' );
		}
		$file    = $files[0];
		$request = $input['request_id'] ?? '';
		$check   = self::vwv_download_principal( $principal, $file );
		if ( is_wp_error( $check ) || ! is_string( $request ) || ( '' !== $request && ! preg_match( '/^[a-f0-9]{64}$/D', $request ) ) ) {
			return is_wp_error( $check ) ? $check : self::vwv_error( 'input' );
		}
		try {
			return array(
				'file'      => $file,
				'principal' => $principal,
				'request'   => '' === $request ? bin2hex( random_bytes( 32 ) ) : $request,
			);
		} catch ( Exception $exception ) {
			return self::vwv_error( 'random' );
		}
	}

	/**
	 * Rechecks the same REST download key, actor, operation and exact file.
	 *
	 * @since 1.0.0
	 * @param array      $principal Request-owned principal.
	 * @param int        $file Protected file ID.
	 * @param array|null $state Exact Admission candidate, when available.
	 * @return true|WP_Error Current permission.
	 */
	public static function vwv_download_principal( array $principal, int $file, ?array $state = null ) {
		if ( 'rest' !== ( $principal['channel'] ?? null ) || empty( $principal['key'] ) || $file < 1 ) {
			return self::vwv_error();
		}
		return self::vwv_verify_principal( $principal, 'download', $file, $state );
	}

	/**
	 * Applies the operator projection within this exact regular-file admission.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @param array $operator Request-bound operator download.
	 * @param int   $file Exact protected file.
	 * @return array|WP_Error Updated candidate or safe refusal.
	 */
	public static function vwv_download_charge( array $state, array $operator, int $file ) {
		if ( ( $operator['file'] ?? null ) !== $file || ! is_array( $operator['principal'] ?? null ) || ! is_string( $operator['request'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $operator['request'] ) ) {
			return self::vwv_error( 'input' );
		}
		$check = self::vwv_download_principal( $operator['principal'], $file, $state );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$config = self::vwv_configuration( $state );
		return is_wp_error( $config ) ? $config : self::vwv_charge_state( $state, $operator['principal'], 'download', $file, $operator['request'], $config, $state );
	}

	/**
	 * Uses the existing operator visibility and file access policy.
	 *
	 * @since 1.0.0
	 * @param int   $file Exact protected file.
	 * @param array $context Current sealed access claims.
	 * @return true|WP_Error Current permission.
	 */
	public static function vwv_download_allowed( int $file, array $context ) {
		return self::vwv_authorize( $file, get_current_user_id(), 'download', $context );
	}

	/**
	 * Finishes only the reserved audit row for this settled transfer.
	 *
	 * @since 1.0.0
	 * @param array $operator Exact admitted operator download.
	 * @param bool  $complete Whether the complete stream settled.
	 * @return array|WP_Error Terminal state or audit uncertainty.
	 */
	public static function vwv_download_finish( array $operator, bool $complete ) {
		return self::vwv_finish( $operator['request'], $complete ? 'completed' : 'failed_or_uncertain', $operator );
	}

	/**
	 * Binds the exact ordered private ZIP file list to this REST request.
	 *
	 * @since 1.0.0
	 * @param array $principal Current sealed REST principal.
	 * @param array $input Decoded JSON object.
	 * @return array|WP_Error Internal list or safe refusal.
	 */
	public static function vwv_zip_request( array $principal, array $input ) {
		$files   = self::vwv_ids( $input['files'] ?? null );
		$valid   = self::vwv_input( 'zip', $input );
		$request = $input['request_id'] ?? '';
		$page    = $input['page'] ?? 1;
		if ( is_wp_error( $files ) || $files !== $input['files'] || is_wp_error( $valid ) || ! is_int( $page ) || $page < 1 || $page > 10000 || ! is_string( $request ) || ( '' !== $request && ! preg_match( '/^[a-f0-9]{64}$/D', $request ) ) ) {
			return self::vwv_error( 'input' );
		}
		try {
			$operator = array(
				'files'     => $files,
				'principal' => $principal,
				'request'   => '' === $request ? bin2hex( random_bytes( 32 ) ) : $request,
			);
		} catch ( Exception $exception ) {
			return self::vwv_error( 'random' );
		}
		$check = self::vwv_zip_principal( $operator );
		return is_wp_error( $check ) ? $check : $operator;
	}

	/**
	 * Verifies the same REST key and every explicit file in one current state.
	 *
	 * @since 1.0.0
	 * @param array      $operator Exact request-bound list and principal.
	 * @param array|null $state Optional exact Admission candidate.
	 * @return true|WP_Error Current authorization.
	 */
	public static function vwv_zip_principal( array $operator, ?array $state = null ) {
		$principal = $operator['principal'] ?? null;
		$files     = self::vwv_ids( $operator['files'] ?? null );
		if ( ! is_array( $principal ) || 'rest' !== ( $principal['channel'] ?? null ) || empty( $principal['key'] ) || is_wp_error( $files ) || $files !== $operator['files'] || ! is_string( $operator['request'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $operator['request'] ) ) {
			return self::vwv_error( 'input' );
		}
		$state = $state ?? VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$check = self::vwv_verify_principal( $principal, 'zip', 0, $state );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$key = $state['operators']['keys'][ $principal['key'] ];
		return array_diff( $files, $key['files'] ) ? self::vwv_error( 'scope' ) : true;
	}

	/**
	 * Applies exactly one operator attempt inside the archive Admission change.
	 *
	 * @since 1.0.0
	 * @param array $state Exact native candidate.
	 * @param array $operator Exact request-bound list.
	 * @return array|WP_Error Updated candidate or safe refusal.
	 */
	public static function vwv_zip_charge( array $state, array $operator ) {
		$check = self::vwv_zip_principal( $operator, $state );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$config = self::vwv_configuration( $state );
		return is_wp_error( $config ) ? $config : self::vwv_charge_state( $state, $operator['principal'], 'zip', $operator['files'][0], $operator['request'], $config, $state );
	}

	/**
	 * Uses the existing operator access and file visibility policy for an entry.
	 *
	 * @since 1.0.0
	 * @param int   $file Exact protected file.
	 * @param array $context Current sealed access claims.
	 * @return true|WP_Error Current permission.
	 */
	public static function vwv_zip_allowed( int $file, array $context ) {
		return self::vwv_authorize( $file, get_current_user_id(), 'zip', $context );
	}

	/**
	 * Settles the exact admitted archive audit once.
	 *
	 * @since 1.0.0
	 * @param array $operator Exact admitted list.
	 * @param bool  $complete Whether the full transfer settled.
	 * @return array|WP_Error Terminal state or audit uncertainty.
	 */
	public static function vwv_zip_finish( array $operator, bool $complete ) {
		$operator['file'] = $operator['files'][0];
		return self::vwv_finish( $operator['request'], $complete ? 'completed' : 'failed_or_uncertain', $operator, 'zip' );
	}

	/**
	 * Bounds each public input before quotas or trusted composition.
	 *
	 * @since 1.0.0
	 * @param string $operation Fixed operation.
	 * @param array  $input Candidate input.
	 * @return true|WP_Error Result.
	 */
	private static function vwv_input( $operation, array $input ) {
		$extra = array(
			'list'     => array(),
			'read'     => array(),
			'stats'    => array(),
			'index'    => array(),
			'zip'      => array(),
			'search'   => array( 'query' ),
			'hits'     => array( 'query' ),
			'metadata' => array( 'title', 'description' ),
			'fields'   => array( 'fields' ),
			'policy'   => array( 'patch' ),
			'issue'    => array( 'constraints' ),
			'revoke'   => array( 'link' ),
			'download' => array( 'method', 'range' ),
			'export'   => array( 'format' ),
			'import'   => array( 'data' ),
			'email'    => array( 'recipient', 'constraints' ),
		);
		if ( ! isset( $extra[ $operation ] ) || array_diff( array_keys( $input ), array_merge( array( 'files', 'page', 'request_id' ), $extra[ $operation ] ) ) ) {
			return self::vwv_error( 'input' );
		}
		$page = $input['page'] ?? 1;
		if ( ! is_int( $page ) || $page < 1 || $page > 10000 || ( in_array( $operation, array( 'search', 'hits' ), true ) && ( ! is_string( $input['query'] ?? null ) || strlen( $input['query'] ) < 2 || strlen( $input['query'] ) > 160 ) ) ) {
			return self::vwv_error( 'input' );
		}
		foreach ( array( 'link', 'recipient' ) as $field ) {
			if ( in_array( $field, $extra[ $operation ], true ) && ( ! is_int( $input[ $field ] ?? null ) || $input[ $field ] < 1 ) ) {
				return self::vwv_error( 'input' );
			}
		}
		foreach ( array( 'patch', 'fields', 'constraints', 'data' ) as $field ) {
			if ( in_array( $field, $extra[ $operation ], true ) && ! is_array( $input[ $field ] ?? null ) ) {
				return self::vwv_error( 'input' );
			}
		}
		if ( 'download' === $operation && ( ! in_array( $input['method'] ?? 'GET', array( 'GET', 'HEAD' ), true ) || ( isset( $input['range'] ) && ( ! is_string( $input['range'] ) || strlen( $input['range'] ) > 160 || preg_match( '/[\r\n]/', $input['range'] ) ) ) ) ) {
			return self::vwv_error( 'input' );
		}
		if ( 'export' === $operation && 'json' !== ( $input['format'] ?? 'json' ) ) {
			return self::vwv_error( 'input' );
		}
		if ( 'email' === $operation && ( ! get_userdata( $input['recipient'] ) || 'recipient' !== ( $input['constraints']['mode'] ?? 'recipient' ) || ( isset( $input['constraints']['user'] ) && $input['recipient'] !== $input['constraints']['user'] ) ) ) {
			return self::vwv_error( 'input' );
		}
		if ( in_array( $operation, array( 'issue', 'email' ), true ) ) {
			$constraints = $input['constraints'];
			$mode        = $constraints['mode'] ?? 'recipient';
			$user        = $constraints['user'] ?? ( 'email' === $operation ? $input['recipient'] : get_current_user_id() );
			$expires     = $constraints['expires'] ?? time() + DAY_IN_SECONDS;
			$starts      = $constraints['starts'] ?? 0;
			$uses        = $constraints['max_uses'] ?? 0;
			if ( array_diff( array_keys( $constraints ), array( 'mode', 'user', 'expires', 'starts', 'max_uses' ) ) || ! in_array( $mode, array( 'recipient', 'bearer' ), true ) || ! is_int( $user ) || $user < 0 || ! is_int( $expires ) || $expires <= time() || ! is_int( $starts ) || $starts < 0 || $starts >= $expires || ! is_int( $uses ) || $uses < 0 || ( 'recipient' === $mode && ! get_userdata( $user ) ) ) {
				return self::vwv_error( 'input' );
			}
		}
		if ( 'metadata' === $operation && ( ! is_string( $input['title'] ?? null ) || ! is_string( $input['description'] ?? null ) || strlen( $input['title'] ) > 200 || strlen( $input['description'] ) > 5000 ) ) {
			return self::vwv_error( 'input' );
		}
		return true;
	}

	/**
	 * Executes an authorized typed operation or an explicit trusted bridge.
	 *
	 * @since 1.0.0
	 * @param array  $principal Sealed request principal.
	 * @param string $operation Fixed operation.
	 * @param array  $input Typed operation input; files always explicit.
	 * @param array  $contexts File-keyed sealed Policy contexts.
	 * @return mixed|WP_Error Domain result.
	 */
	public static function vwv_execute( array $principal, $operation, array $input, array $contexts = array() ) {
		$encoded = wp_json_encode( $input );
		if ( ! is_string( $encoded ) || strlen( $encoded ) > 32768 ) {
			return self::vwv_error( 'input' );
		}
		foreach ( $contexts as $context ) {
			if ( ! is_array( $context ) ) {
				return self::vwv_error( 'input' );
			}
		}
		$check = self::vwv_verify_principal( $principal, $operation );
		$files = self::vwv_ids( $input['files'] ?? null );
		if ( is_wp_error( $check ) || is_wp_error( $files ) ) {
			return self::vwv_error();
		}
		$check = self::vwv_input( $operation, $input );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		if ( ! in_array( $operation, array( 'list', 'search', 'hits', 'zip', 'export' ), true ) && 1 !== count( $files ) ) {
			return self::vwv_error( 'input' );
		}
		$request = $input['request_id'] ?? '';
		if ( '' !== $request && ( ! is_string( $request ) || ! preg_match( '/^[a-f0-9]{64}$/D', $request ) ) ) {
			return self::vwv_error( 'input' );
		}
		foreach ( $files as $file ) {
			$check = self::vwv_verify_principal( $principal, $operation, $file );
			if ( is_wp_error( $check ) ) {
				return $check;
			}
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( $files ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$permitted = array();
		foreach ( $files as $file ) {
			$check = self::vwv_verify_principal( $principal, $operation, $file );
			if ( is_wp_error( $check ) ) {
				return $check;
			}
			$check = self::vwv_authorize( $file, $principal['user'], $operation, $contexts[ $file ] ?? array() );
			if ( is_wp_error( $check ) ) {
				if ( in_array( $operation, array( 'list', 'search', 'hits' ), true ) ) {
					continue;
				}
				return $check;
			}
			$permitted[] = $file;
		}
		$files = $permitted;
		if ( ! $files ) {
			return array(
				'items' => array(),
				'page'  => 1,
				'more'  => false,
			);
		}
		$bridges = self::vwv_bridges();
		if ( 'email' === $operation && ! isset( $bridges['email'] ) && '' === $principal['key'] && in_array( $principal['channel'], array( 'tools', 'cli' ), true ) && function_exists( 'wp_mail' ) ) {
			$bridges['email'] = array( __CLASS__, 'vwv_email' );
		}
		if ( in_array( $operation, array( 'download', 'zip', 'import', 'export', 'email' ), true ) && ! isset( $bridges[ $operation ] ) ) {
			return self::vwv_error( 'bridge_unavailable' );
		}
		$page = $input['page'] ?? 1;
		if ( ! is_int( $page ) || $page < 1 || $page > 10000 || ( in_array( $operation, array( 'search', 'hits' ), true ) && ( ! is_string( $input['query'] ?? null ) || strlen( $input['query'] ) < 2 || strlen( $input['query'] ) > 160 ) ) ) {
			return self::vwv_error( 'input' );
		}
		$request = $input['request_id'] ?? '';
		if ( '' === $request ) {
			try {
				$request = bin2hex( random_bytes( 32 ) );
			} catch ( Exception $exception ) {
				return self::vwv_error( 'random' );
			}
		}
		if ( ! is_string( $request ) || ! preg_match( '/^[a-f0-9]{64}$/D', $request ) ) {
			return self::vwv_error( 'input' );
		}
		$check = self::vwv_charge( $principal, $operation, $files[0], $request );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		try {
			$ready = self::vwv_verify_principal( $principal, $operation );
			foreach ( $files as $file ) {
				if ( ! is_wp_error( $ready ) ) {
					$ready = self::vwv_authorize( $file, $principal['user'], $operation, $contexts[ $file ] ?? array() );
				}
			}
			$result = is_wp_error( $ready ) ? $ready : self::vwv_dispatch( $principal, $operation, $input, $files, $contexts, $bridges, $page );
		} catch ( Throwable $exception ) {
			$result = self::vwv_error( 'effect_uncertain' );
		}
		$final = self::vwv_verify_principal( $principal, $operation );
		foreach ( $files as $file ) {
			if ( ! is_wp_error( $final ) ) {
				$final = self::vwv_authorize( $file, $principal['user'], $operation, $contexts[ $file ] ?? array() );
			}
		}
		$outcome  = is_wp_error( $final ) ? 'authorization_changed' : ( is_wp_error( $result ) ? 'failed_or_uncertain' : 'completed' );
		$recorded = self::vwv_finish( $request, $outcome );
		if ( is_wp_error( $recorded ) ) {
			return self::vwv_error( 'audit_uncertain' );
		}
		return is_wp_error( $final ) ? self::vwv_error( 'effect_uncertain' ) : ( is_wp_error( $result ) ? self::vwv_error( 'operation_failed' ) : $result );
	}

	/**
	 * Dispatches only already authorized operations.
	 *
	 * @since 1.0.0
	 * @param array  $principal Principal.
	 * @param string $operation Operation.
	 * @param array  $input Typed input.
	 * @param array  $files Files.
	 * @param array  $contexts Sealed contexts.
	 * @param array  $bridges Trusted callables.
	 * @param int    $page Page.
	 * @return mixed|WP_Error Result.
	 */
	private static function vwv_dispatch( array $principal, $operation, array $input, array $files, array $contexts, array $bridges, $page ) {
		$file = $files[0];
		if ( isset( $bridges[ $operation ] ) ) {
			$input['files'] = $files;
			if ( 'email' === $operation ) {
				$input['constraints']['mode'] = 'recipient';
				$input['constraints']['user'] = $input['recipient'];
			}
			return call_user_func( $bridges[ $operation ], $principal, $input, $contexts );
		}
		switch ( $operation ) {
			case 'list':
				$rows = array();
				foreach ( array_slice( $files, ( $page - 1 ) * 20, 20 ) as $id ) {
					$rows[] = VWV_Policy::vwv_public_record( $id, $principal['user'] );
				}
				return array(
					'items' => $rows,
					'page'  => $page,
					'more'  => count( $files ) > $page * 20,
				);
			case 'read':
				return VWV_Policy::vwv_public_record( $file, $principal['user'] );
			case 'search':
			case 'hits':
				return VWV_Documents::vwv_search( $input['query'], $files, $principal['user'], $page );
			case 'stats':
				return VWV_Reports::vwv_aggregate( array( 'file' => $file ) );
			case 'index':
				$result = VWV_Documents::vwv_index( $file, $principal['user'] );
				return is_wp_error( $result ) ? $result : array(
					'file'    => $file,
					'indexed' => true,
				);
			case 'policy':
				$result = is_array( $input['patch'] ?? null ) ? VWV_Policy::vwv_update( $file, $input['patch'], $principal['user'] ) : self::vwv_error( 'input' );
				return is_wp_error( $result ) ? $result : array(
					'file'    => $file,
					'updated' => true,
				);
			case 'fields':
				$result = is_array( $input['fields'] ?? null ) ? VWV_Documents::vwv_save_fields( $file, $input['fields'], $principal['user'] ) : self::vwv_error( 'input' );
				return is_wp_error( $result ) ? $result : array(
					'file'    => $file,
					'updated' => true,
				);
			case 'metadata':
				if ( ! is_string( $input['title'] ?? null ) || ! is_string( $input['description'] ?? null ) || strlen( $input['title'] ) > 200 || strlen( $input['description'] ) > 5000 ) {
					return self::vwv_error( 'input' );
				}
				$post = get_post( $file );
				if ( ! $post || 'vwv_file' !== $post->post_type || ( ! current_user_can( 'manage_vwv' ) && $principal['user'] !== (int) $post->post_author ) ) {
					return self::vwv_error();
				}
				$result = wp_update_post(
					wp_slash(
						array(
							'ID'           => $file,
							'post_title'   => sanitize_text_field( $input['title'] ),
							'post_content' => sanitize_textarea_field( $input['description'] ),
						)
					),
					true
				);
				return is_wp_error( $result ) ? self::vwv_error( 'write' ) : VWV_Policy::vwv_public_record( $file, $principal['user'] );
			case 'issue':
				return is_array( $input['constraints'] ?? null ) ? VWV_Delivery::vwv_issue( $file, $input['constraints'] ) : self::vwv_error( 'input' );
			case 'revoke':
				$state = VWV_Admission::vwv_read();
				$id    = $input['link'] ?? null;
				if ( ! is_int( $id ) || $id < 1 || is_wp_error( $state ) || ( $state['grants'][ $id ]['file'] ?? 0 ) !== $file ) {
					return self::vwv_error();
				}
				$result = VWV_Delivery::vwv_revoke( $id );
				return is_wp_error( $result ) ? $result : array( 'revoked' => true );
		}
		return self::vwv_error( 'unavailable' );
	}

	/**
	 * Sends one native recipient link after the operator attempt is reserved.
	 *
	 * @since 1.0.0
	 * @param array $principal Current sealed local operator.
	 * @param array $input Validated dispatch input.
	 * @param array $contexts Existing sealed authorization contexts.
	 * @return array|WP_Error WordPress mail acceptance or a private failure.
	 */
	private static function vwv_email( array $principal, array $input, array $contexts ) {
		$file        = $input['files'][0];
		$recipient   = $input['recipient'];
		$address     = self::vwv_recipient_email( $recipient );
		$constraints = $input['constraints'] + array(
			'expires'  => time() + DAY_IN_SECONDS,
			'starts'   => 0,
			'max_uses' => 0,
		);
		if ( '' === $address ) {
			return self::vwv_error( 'input' );
		}

		$issued = VWV_Delivery::vwv_issue( $file, $constraints );
		if ( is_wp_error( $issued ) || ! is_int( $issued['id'] ?? null ) || $issued['id'] < 1 || ! is_string( $issued['url'] ?? null ) || '' === $issued['url'] ) {
			return self::vwv_error( 'effect_uncertain' );
		}

		$subject = __( 'Your VaultWeave private link', 'vaultweave' );
		$body    = __( 'Sign in with your account to use this private link. Current access rules, expiry and usage limits apply.', 'vaultweave' ) . "\n\n" . $issued['url'];
		$state   = VWV_Admission::vwv_read();
		$grant   = is_wp_error( $state ) ? null : ( $state['grants'][ $issued['id'] ] ?? null );
		if ( ! is_array( $grant ) || 'vwv_link' !== get_post_type( $issued['id'] )
			|| ( $grant['file'] ?? null ) !== $file || ( $grant['user'] ?? null ) !== $recipient
			|| 'recipient' !== ( $grant['mode'] ?? null ) || false !== ( $grant['revoked'] ?? null )
			|| ( $grant['expires'] ?? null ) !== $constraints['expires'] || $grant['expires'] <= time()
			|| ( $grant['starts'] ?? null ) !== $constraints['starts'] || ( $grant['max_uses'] ?? null ) !== $constraints['max_uses']
			|| is_wp_error( self::vwv_verify_principal( $principal, 'email', $file ) )
			|| is_wp_error( self::vwv_authorize( $file, $principal['user'], 'email', $contexts[ $file ] ?? array() ) )
			|| self::vwv_recipient_email( $recipient ) !== $address
		) {
			return self::vwv_error( 'effect_uncertain' );
		}
		if ( true !== wp_mail( $address, $subject, $body, array( 'Content-Type: text/plain; charset=UTF-8' ) ) ) {
			return self::vwv_error( 'effect_uncertain' );
		}
		return array( 'accepted' => true );
	}

	/**
	 * Resolves a current account's valid address without reusing prior request data.
	 *
	 * @since 1.0.0
	 * @param int $recipient Exact named WordPress account.
	 * @return string Current valid address or an empty string.
	 */
	private static function vwv_recipient_email( int $recipient ): string {
		wp_cache_delete( $recipient, 'users' );
		$account = get_userdata( $recipient );
		return $account && is_email( $account->user_email ) ? $account->user_email : '';
	}

	/**
	 * Records a safe terminal audit outcome without refunding uncertain attempts.
	 *
	 * @since 1.0.0
	 * @param string $request Request ID.
	 * @param string $outcome Fixed outcome.
	 * @param array  $operator Optional exact admitted REST transfer.
	 * @param string $operation Exact expected REST operation. Default regular download.
	 * @return array|WP_Error CAS state.
	 */
	private static function vwv_finish( $request, $outcome, array $operator = array(), string $operation = 'download' ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $request, $outcome, $operator, $operation ) {
				$owned = self::vwv_state( $state );
				if ( is_wp_error( $owned ) || ! isset( $owned['audit'][ $request ] ) ) {
					return self::vwv_error( 'state' );
				}
				$row = $owned['audit'][ $request ];
				if ( $operator && ( 'pending' !== $row['outcome'] || $operation !== $row['operation'] || $operator['file'] !== $row['file'] || $operator['principal']['user'] !== $row['user'] ) ) {
					return self::vwv_error( 'state' );
				}
				$owned['audit'][ $request ]['outcome'] = $outcome;
				$state['operators']                    = $owned;
				return $state;
			}
		);
	}

	/**
	 * Returns bounded current-user audit records, without raw request identifiers.
	 *
	 * @since 1.0.0
	 * @param int $page Page.
	 * @return array|WP_Error Safe rows.
	 */
	public static function vwv_audit( $page = 1 ) {
		$state = VWV_Admission::vwv_read();
		$owned = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $owned ) || ! is_int( $page ) || $page < 1 || $page > 1000 || get_current_user_id() < 1 ) {
			return self::vwv_error();
		}
		$rows = array_values( array_filter( $owned['audit'], static fn( $row ) => is_array( $row ) && ( $row['user'] ?? 0 ) === get_current_user_id() ) );
		return array(
			'items' => array_slice( array_reverse( $rows ), ( $page - 1 ) * 50, 50 ),
			'page'  => $page,
			'more'  => count( $rows ) > $page * 50,
		);
	}

	/**
	 * Requires a manager or a real native executor with an actual claimed job proof.
	 *
	 * @since 1.0.0
	 * @return bool Whether this request may perform retention maintenance.
	 */
	private static function vwv_executor() {
		if ( current_user_can( 'manage_vwv' ) ) {
			return true;
		}
		$native = ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) || ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) );
		return $native && true === apply_filters( 'vwv_api_retention_executor', false );
	}

	/**
	 * Identifies only aged terminal records inside the owned namespace.
	 *
	 * @since 1.0.0
	 * @param array $owned Validated owned state.
	 * @param int   $cutoff Current server retention cutoff.
	 * @param int   $period Current quota period.
	 * @return array Namespace and key pairs eligible for removal.
	 */
	private static function vwv_prunable( array $owned, $cutoff, $period ) {
		$eligible = array();
		foreach ( $owned['keys'] as $id => $key ) {
			$terminal = $key['revoked'] ? min( $key['revoked_at'], $key['expires'] ) : $key['expires'];
			if ( $terminal < $cutoff && ( $key['revoked'] || $key['expires'] <= time() ) ) {
				$eligible[] = array( 'keys', $id );
			}
		}
		foreach ( $owned['audit'] as $id => $row ) {
			$terminal = 'completed' === $row['outcome'] || ( 'failed_or_uncertain' === $row['outcome'] && in_array( $row['operation'], array( 'list', 'read', 'search', 'hits', 'stats' ), true ) );
			if ( $terminal && $row['time'] < $cutoff ) {
				$eligible[] = array( 'audit', $id );
			}
		}
		foreach ( $owned['usage'] as $user => $usage ) {
			if ( $usage['started'] + $period < $cutoff ) {
				$eligible[] = array( 'usage', $user );
			}
		}
		return $eligible;
	}

	/**
	 * Prunes one bounded batch using the existing server retention setting only.
	 *
	 * Operator retry-ID deduplication lasts at least twenty-four hours and then
	 * follows the configured retention period. Pending and uncertain effects are
	 * preserved. Webhook transport receipts are never pruned by this operation.
	 *
	 * @since 1.0.0
	 * @param int $limit Optional. Maximum removed records, 1 to 100. Default 100.
	 * @return array|WP_Error Removed counts, cutoff and whether eligible work remains.
	 */
	public static function vwv_prune( $limit = 100 ) {
		if ( ! self::vwv_executor() || ! is_int( $limit ) || $limit < 1 || $limit > 100 ) {
			return self::vwv_error();
		}
		$days   = VWV_Store::vwv_settings()['retention_days'] ?? null;
		$config = self::vwv_configuration();
		if ( ! is_int( $days ) || $days < 0 || $days > 3650 || is_wp_error( $config ) ) {
			return self::vwv_error( 'configuration' );
		}
		$summary = array(
			'removed' => array(
				'keys'  => 0,
				'audit' => 0,
				'usage' => 0,
			),
			'cutoff'  => null,
			'more'    => false,
		);
		if ( 0 === $days ) {
			return $summary;
		}
		$cutoff = time() - max( 1, $days ) * DAY_IN_SECONDS;
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $limit, $days, $config, $cutoff, &$summary ) {
				$owned = self::vwv_state( $state );
				if ( is_wp_error( $owned ) || ! self::vwv_executor() || ( VWV_Store::vwv_settings()['retention_days'] ?? null ) !== $days || self::vwv_configuration() !== $config ) {
					return self::vwv_error( 'state' );
				}
				// Recompute the local response projection on every candidate retry.
				$summary = array(
					'removed' => array(
						'keys'  => 0,
						'audit' => 0,
						'usage' => 0,
					),
					'cutoff'  => $cutoff,
					'more'    => false,
				);
				foreach ( array_slice( self::vwv_prunable( $owned, $cutoff, $config['period'] ), 0, $limit ) as $entry ) {
					unset( $owned[ $entry[0] ][ $entry[1] ] );
					++$summary['removed'][ $entry[0] ];
				}
				$summary['more']    = (bool) self::vwv_prunable( $owned, $cutoff, $config['period'] );
				$state['operators'] = $owned;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $summary;
	}

	/**
	 * Registers guarded documented native hooks; main calls this explicitly.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'wp_abilities_api_categories_init', array( __CLASS__, 'vwv_category' ) );
		add_action( 'wp_abilities_api_init', array( __CLASS__, 'vwv_abilities' ) );
		if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
			WP_CLI::add_command(
				'vaultweave operator',
				array( __CLASS__, 'vwv_cli' ),
				array(
					'shortdesc' => 'Runs an explicitly scoped VaultWeave operation as the authenticated WordPress user.',
					'synopsis'  => array(
						array(
							'type'     => 'positional',
							'name'     => 'operation',
							'optional' => false,
						),
						array(
							'type'        => 'assoc',
							'name'        => 'input',
							'optional'    => false,
							'description' => 'A JSON object with files or an import data object for status/apply of a prepared batch.',
						),
					),
				)
			);
		}
	}

	/**
	 * Registers the native category only when the platform exists.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_category() {
		if ( function_exists( 'wp_register_ability_category' ) ) {
			wp_register_ability_category(
				'vaultweave',
				array(
					'label'       => __( 'VaultWeave', 'vaultweave' ),
					'description' => __( 'Explicitly scoped private file operations.', 'vaultweave' ),
				)
			);
		}
	}

	/**
	 * Registers a local ability with explicit schemas and permission callback.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_abilities() {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}
		wp_register_ability(
			'vaultweave/operator',
			array(
				'label'               => __( 'VaultWeave file operation', 'vaultweave' ),
				'description'         => __( 'Runs one explicitly scoped operation with current private file authorization.', 'vaultweave' ),
				'category'            => 'vaultweave',
				'input_schema'        => array(
					'type'                 => 'object',
					'required'             => array( 'operation', 'input' ),
					'properties'           => array(
						'operation' => array(
							'type' => 'string',
							'enum' => array_keys( self::vwv_operations() ),
						),
						'input'     => array( 'type' => 'object' ),
					),
					'additionalProperties' => false,
				),
				'output_schema'       => array(),
				'permission_callback' => array( __CLASS__, 'vwv_ability_permission' ),
				'execute_callback'    => array( __CLASS__, 'vwv_ability_execute' ),
				'meta'                => array(
					'public'       => false,
					'show_in_rest' => false,
					'mcp'          => array( 'public' => false ),
				),
			)
		);
	}

	/**
	 * Checks actual native identity before the domain's detailed authorization.
	 *
	 * @since 1.0.0
	 * @param mixed $input Ability input.
	 * @return bool|WP_Error Permission.
	 */
	public static function vwv_ability_permission( $input ) {
		if ( ! is_array( $input ) || ! is_string( $input['operation'] ?? null ) || ! is_array( $input['input'] ?? null ) ) {
			return self::vwv_error( 'input' );
		}
		$principal = self::vwv_native( 'tools' );
		return is_wp_error( $principal ) ? $principal : self::vwv_verify_principal( $principal, $input['operation'] );
	}

	/**
	 * Executes the local native ability without enabling external MCP exposure.
	 *
	 * @since 1.0.0
	 * @param array $input Ability input.
	 * @return mixed|WP_Error Result.
	 */
	public static function vwv_ability_execute( array $input ) {
		$check = self::vwv_ability_permission( $input );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		return self::vwv_execute( self::vwv_native( 'tools' ), $input['operation'], $input['input'] );
	}

	/**
	 * Rechecks the native manager and the current enabled local import root.
	 *
	 * @since 1.0.0
	 * @param array  $principal Native CLI principal.
	 * @param string $root Configured root selector.
	 * @return bool Whether this manager can use the selected root.
	 */
	private static function vwv_cli_import_allowed( array $principal, string $root ): bool {
		if ( is_wp_error( self::vwv_verify_principal( $principal, 'import' ) ) || ! current_user_can( 'manage_vwv' ) ) {
			return false;
		}
		$context = VWV_Source_Runtime::vwv_import_context( 'status', $principal['user'], $root );
		return ! is_wp_error( $context ) && false === ( $context['external'] ?? null );
	}

	/**
	 * Inspects or queues a prepared import batch through native WP-CLI.
	 *
	 * @since 1.0.0
	 * @param array $principal Native CLI principal.
	 * @param array $input Exact CLI request.
	 * @return array|WP_Error Safe result or generic error.
	 */
	private static function vwv_cli_import( array $principal, array $input ): array|WP_Error {
		$data = $input['data'] ?? null;
		if ( array_diff( array_keys( $input ), array( 'data', 'request_id' ) ) || ! is_array( $data ) ) {
			return self::vwv_error( 'input' );
		}
		$scope = $data;
		if ( ! self::vwv_cli_import_scope( $scope ) ) {
			return self::vwv_error( 'input' );
		}
		$actor   = $principal['user'];
		$root    = $scope['root'];
		$apply   = 'apply' === $scope['mode'];
		$batch   = $scope['batch'];
		$request = $input['request_id'] ?? '';
		if ( '' === $request ) {
			try {
				$request = bin2hex( random_bytes( 32 ) );
			} catch ( Exception $exception ) {
				return self::vwv_error( 'random' );
			}
		}
		if ( ! is_string( $request ) || ! preg_match( '/^[a-f0-9]{64}$/D', $request ) ) {
			return self::vwv_error( 'input' );
		}
		if ( ! self::vwv_cli_import_allowed( $principal, $root ) ) {
			return self::vwv_error();
		}
		$preflight = $apply ? VWV_Source_Runtime::vwv_cli_apply_import( $principal, $root, $batch, false ) : VWV_Imports::vwv_status( $batch, $actor, $root );
		if ( is_wp_error( $preflight ) ) {
			return self::vwv_error();
		}
		$check = self::vwv_charge( $principal, 'import', $scope, $request );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		try {
			$result = self::vwv_error();
			if ( self::vwv_cli_import_allowed( $principal, $root ) ) {
				$result = $apply ? VWV_Source_Runtime::vwv_cli_apply_import( $principal, $root, $batch, true ) : VWV_Imports::vwv_status( $batch, $actor, $root );
			}
		} catch ( Throwable $exception ) {
			$result = self::vwv_error( 'effect_uncertain' );
		}
		$allowed  = self::vwv_cli_import_allowed( $principal, $root );
		$outcome  = ! $allowed ? 'authorization_changed' : ( is_wp_error( $result ) ? 'failed_or_uncertain' : 'completed' );
		$recorded = self::vwv_finish( $request, $outcome );
		if ( is_wp_error( $recorded ) ) {
			return self::vwv_error( 'audit_uncertain' );
		}
		if ( ! $allowed || is_wp_error( $result ) ) {
			return self::vwv_error( ! $allowed ? 'effect_uncertain' : 'operation_failed' );
		}
		return self::vwv_cli_import_result( $scope['mode'], $result );
	}

	/**
	 * Projects a native status receipt without paths, file metadata or claims.
	 *
	 * @since 1.0.0
	 * @param string $mode Exact CLI import mode.
	 * @param array  $result Current authorized domain receipt.
	 * @return array Scoped CLI result for the current manager.
	 */
	private static function vwv_cli_import_result( string $mode, array $result ): array {
		$summary = array_intersect_key( $result, array_flip( array( 'id', 'total', 'pending', 'processing', 'uncertain', 'complete', 'review', 'error', 'terminal', 'compacted' ) ) );
		if ( 'apply' === $mode ) {
			$summary['job']        = $result['job'];
			$summary['job_status'] = $result['job_status'];
		}
		$summary['mode'] = $mode;
		$summary['rows'] = array();
		foreach ( $result['rows'] as $row ) {
			$error             = $row['error'];
			$summary['rows'][] = array(
				'number'          => $row['number'],
				'status'          => $row['status'],
				'error'           => '' === $error || preg_match( '/^vwv_[a-z0-9_]{1,60}$/D', $error ) ? $error : 'vwv_import_row_error',
				'requires_review' => ! empty( $row['review'] ),
			);
		}
		return $summary;
	}

	/**
	 * Runs CLI work as the user established by native WP-CLI authentication only.
	 *
	 * @since 1.0.0
	 * @param array $args Positional operation.
	 * @param array $assoc_args JSON input option.
	 * @return void
	 */
	public static function vwv_cli( array $args, array $assoc_args ) {
		$principal = self::vwv_native( 'cli' );
		$input     = isset( $assoc_args['input'] ) && is_string( $assoc_args['input'] ) && strlen( $assoc_args['input'] ) <= 32768 ? json_decode( $assoc_args['input'], true, 32 ) : null;
		$operation = $args[0] ?? '';
		if ( is_wp_error( $principal ) || ! is_array( $input ) || ! is_string( $operation ) || 'issue' === $operation ) {
			WP_CLI::error( __( 'The scoped CLI operation is unavailable. Private link secrets must use the private issuance interface.', 'vaultweave' ) );
			return;
		}
		$result = 'import' === $operation && ! array_key_exists( 'files', $input ) ? self::vwv_cli_import( $principal, $input ) : self::vwv_execute( $principal, $operation, $input );
		if ( is_wp_error( $result ) ) {
			WP_CLI::error( $result->get_error_message() );
			return;
		}
		WP_CLI::line( wp_json_encode( $result ) );
	}
}
