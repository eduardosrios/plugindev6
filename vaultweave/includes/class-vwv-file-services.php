<?php
/**
 * Optional authenticated storage and recipient-specific file presentation.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes private transformations without granting delivery access.
 *
 * @since 1.0.0
 */
final class VWV_File_Services {

	/**
	 * Trusted host callbacks, never accepted from browser requests.
	 *
	 * @var array
	 */
	private static $vwv_bridges = array();

	/**
	 * Server-only keyring override retaining prior wrapping keys.
	 *
	 * @var callable|null
	 */
	private static $vwv_keyring = null;

	/**
	 * Exact request-owned temporary files eligible for cleanup.
	 *
	 * @var array
	 */
	private static $vwv_owned = array();

	/**
	 * Consumed opaque metadata-finalization invocations.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_storage_finishes = array();

	/**
	 * Registers scoped management controls and authenticated actions.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register() {
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_integrations' ) );
		add_action( 'vwv_admin_file_integrations', array( __CLASS__, 'vwv_file' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_notices' ) );
		add_action( 'wp_ajax_vwv_file_services', array( __CLASS__, 'vwv_ajax' ) );
		add_shortcode( 'vaultweave_viewer', array( __CLASS__, 'vwv_shortcode' ) );
	}

	/**
	 * Installs the exact approved host composition callbacks.
	 *
	 * @since 1.0.0
	 * @param array $bridges Optional ready, workspace, publish and stopped callbacks.
	 * @return true|WP_Error Whether the trusted callback set was accepted.
	 */
	public static function vwv_set_bridges( array $bridges ) {
		if ( array_diff( array_keys( $bridges ), array( 'ready', 'workspace', 'publish', 'stopped' ) ) ) {
			return self::vwv_error( 'bridge' );
		}
		foreach ( $bridges as $callback ) {
			if ( ! is_callable( $callback ) ) {
				return self::vwv_error( 'bridge' );
			}
		}
		self::$vwv_bridges = $bridges;
		return true;
	}

	/**
	 * Installs a server-only current and retained-prior wrapping keyring.
	 *
	 * @since 1.0.0
	 * @param callable $keyring Returns current key ID and keys keyed by exact ID.
	 */
	public static function vwv_set_keyring( callable $keyring ) {
		self::$vwv_keyring = $keyring;
	}

	/**
	 * Returns a nondisclosing localized failure without native details.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable internal category.
	 * @return WP_Error Safe failure retaining protected originals.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_file_services_' . $reason, __( 'The file service could not complete safely. Review its current setup and stored state before retrying; an interrupted operation may require recovery.', 'vaultweave' ) );
	}

	/**
	 * Reads strict optional private state without resetting malformed data.
	 *
	 * @since 1.0.0
	 * @param array|null $state Optional pure CAS candidate. Default reads Admission.
	 * @return array|WP_Error Validated namespace or failure.
	 */
	private static function vwv_state( $state = null ) {
		$state = null === $state ? VWV_Admission::vwv_read() : $state;
		if ( is_wp_error( $state ) || ! is_array( $state ) ) {
			return self::vwv_error( 'state' );
		}
		$value = $state['file_services'] ?? array(
			'schema'       => 1,
			'revision'     => 1,
			'encryption'   => false,
			'auto_encrypt' => false,
			'lease'        => array(),
		);
		if ( ! is_array( $value ) || array_keys( $value ) !== array( 'schema', 'revision', 'encryption', 'auto_encrypt', 'lease' ) || 1 !== $value['schema'] || ! is_int( $value['revision'] ) || $value['revision'] < 1 || $value['revision'] >= PHP_INT_MAX || ! is_bool( $value['encryption'] ) || ! is_bool( $value['auto_encrypt'] ) || ( $value['auto_encrypt'] && ! $value['encryption'] ) || ! is_array( $value['lease'] ) ) {
			return self::vwv_error( 'state' );
		}
		if ( $value['lease'] && ! self::vwv_worker_lease( $value['lease'] ) && ( array_keys( $value['lease'] ) !== array( 'claim', 'actor', 'session', 'operation', 'file', 'binding' ) || ! is_string( $value['lease']['claim'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $value['lease']['claim'] ) || ! is_int( $value['lease']['actor'] ) || $value['lease']['actor'] < 1 || ! is_string( $value['lease']['session'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $value['lease']['session'] ) || ! in_array( $value['lease']['operation'], array( 'encrypt', 'restore', 'rewrap' ), true ) || ! is_int( $value['lease']['file'] ) || $value['lease']['file'] < 1 || ! is_string( $value['lease']['binding'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $value['lease']['binding'] ) ) ) {
			return self::vwv_error( 'state' );
		}
		return $value;
	}

	/**
	 * Gets a validated server-only wrapping keyring without persistence.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current and retained keys, never a browser DTO.
	 */
	private static function vwv_keys() {
		if ( ! function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) || ! function_exists( 'hash_hkdf' ) ) {
			return self::vwv_error( 'dependency' );
		}
		try {
			if ( is_callable( self::$vwv_keyring ) ) {
				$ring = call_user_func( self::$vwv_keyring );
			} else {
				$key  = hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, 'vaultweave-storage-wrap-v1', home_url( '/' ) );
				$id   = substr( hash( 'sha256', $key ), 0, 24 );
				$ring = array(
					'current' => $id,
					'keys'    => array( $id => $key ),
				);
			}
			if ( ! is_array( $ring ) || array_keys( $ring ) !== array( 'current', 'keys' ) || ! is_string( $ring['current'] ) || ! preg_match( '/^[a-f0-9]{24}$/D', $ring['current'] ) || ! is_array( $ring['keys'] ) || ! isset( $ring['keys'][ $ring['current'] ] ) || count( $ring['keys'] ) > 16 ) {
				return self::vwv_error( 'keyring' );
			}
			foreach ( $ring['keys'] as $id => $key ) {
				if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{24}$/D', $id ) || ! is_string( $key ) || 32 !== strlen( $key ) ) {
					return self::vwv_error( 'keyring' );
				}
			}
			return $ring;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'keyring' );
		}
	}

	/**
	 * Reads per-file presentation settings through their exact schema.
	 *
	 * @since 1.0.0
	 * @param int $id Existing file ID.
	 * @return array|WP_Error Safe optional settings.
	 */
	public static function vwv_settings( $id ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$value = $record['integration']['file_services']['config'] ?? array(
			'revision'        => 1,
			'view_only'       => false,
			'preview_seconds' => 0,
			'stamp'           => false,
			'image'           => 0,
			'watermark'       => '',
			'image_sha256'    => '',
		);
		return self::vwv_validate_settings( $value );
	}

	/**
	 * Validates bounded customer presentation controls without path input.
	 *
	 * @since 1.0.0
	 * @param mixed $value Complete current settings.
	 * @return array|WP_Error Exact valid settings or failure.
	 */
	private static function vwv_validate_settings( $value ) {
		if ( ! is_array( $value ) || array_keys( $value ) !== array( 'revision', 'view_only', 'preview_seconds', 'stamp', 'image', 'watermark', 'image_sha256' ) || ! is_int( $value['revision'] ) || $value['revision'] < 1 || $value['revision'] >= PHP_INT_MAX || ! is_bool( $value['view_only'] ) || ! is_bool( $value['stamp'] ) || ! is_int( $value['preview_seconds'] ) || $value['preview_seconds'] < 0 || $value['preview_seconds'] > 86400 || ! is_int( $value['image'] ) || $value['image'] < 0 || ! is_string( $value['watermark'] ) || strlen( $value['watermark'] ) > 120 || ! preg_match( '//u', $value['watermark'] ) || preg_match( '/[\x00-\x1F\x7F%\\\\]/', $value['watermark'] ) || str_starts_with( $value['watermark'], '@' ) || ! is_string( $value['image_sha256'] ) || ( 0 === $value['image'] ? '' !== $value['image_sha256'] : ! preg_match( '/^[a-f0-9]{64}$/D', $value['image_sha256'] ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		return $value;
	}

	/**
	 * Authorizes actual current management identity independently of Policy.
	 *
	 * @since 1.0.0
	 * @param int $id Existing file ID.
	 * @return array|WP_Error Current native record or permission failure.
	 */
	private static function vwv_manage( $id ) {
		$record = VWV_Store::vwv_record( $id );
		return is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) ? self::vwv_error( 'permission' ) : $record;
	}

	/**
	 * Resolves logical immutable identity and exact physical storage bytes.
	 *
	 * @since 1.0.0
	 * @param int    $id File ID.
	 * @param string $version Exact immutable version, or empty for current.
	 * @param string $member Exact member, or empty for primary.
	 * @return array|WP_Error Internal member with physical storage receipt.
	 */
	public static function vwv_storage( $id, $version = '', $member = '' ) {
		return self::vwv_read_storage( $id, $version, $member, false );
	}

	/**
	 * Resolves physical storage with optional authorized integrity diagnostics.
	 *
	 * @since 1.0.0
	 * @param int    $id File ID.
	 * @param string $version Exact immutable version, or empty for current.
	 * @param string $member Exact member, or empty for primary.
	 * @param bool   $diagnose Whether to distinguish integrity findings.
	 * @return array|WP_Error Internal storage receipt or failure.
	 */
	private static function vwv_read_storage( $id, $version, $member, bool $diagnose ) {
		$record = VWV_Store::vwv_record( $id );
		if ( ! is_int( $id ) || $id < 1 || is_wp_error( $record ) || 'protected' !== $record['status'] || ! is_string( $version ) || ! is_string( $member ) ) {
			return self::vwv_error( 'source' );
		}
		$version = '' === $version ? $record['current'] : $version;
		if ( ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ( '' !== $member && ! preg_match( '/^[a-f0-9]{24}$/D', $member ) ) ) {
			return self::vwv_error( 'source' );
		}
		$members = $record['versions'][ $version ]['members'] ?? null;
		if ( ! is_array( $members ) || ! array_is_list( $members ) || ! $members ) {
			return self::vwv_error( 'source' );
		}
		foreach ( $members as $candidate ) {
			if ( ! VWV_Vault::vwv_valid_member( $candidate ) || ! str_starts_with( $candidate['path'], $version . '/' ) ) {
				return self::vwv_error( 'manifest' );
			}
		}
		foreach ( $members as $candidate ) {
			if ( $member && $member !== $candidate['id'] ) {
				continue;
			}
			$binding = hash( 'sha256', wp_json_encode( array( $id, $version, $candidate['id'], $candidate['size'], $candidate['sha256'] ) ) );
			$stored  = $record['integration']['file_services']['storage'][ $version . ':' . $candidate['id'] ] ?? null;
			$path    = VWV_Vault::vwv_root() . '/' . $candidate['path'];
			if ( null !== $stored ) {
				if ( ! is_array( $stored ) || array_keys( $stored ) !== array( 'schema', 'path', 'size', 'sha256', 'binding', 'key' ) || 1 !== $stored['schema'] || ! is_string( $stored['path'] ) || ! preg_match( '/^encrypted\/[a-f0-9]{24}\/[a-f0-9]{24}\.bin$/D', $stored['path'] ) || ! is_int( $stored['size'] ) || $stored['size'] < 57 || ! is_string( $stored['sha256'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $stored['sha256'] ) || $binding !== $stored['binding'] || ! is_array( $stored['key'] ) || array_keys( $stored['key'] ) !== array( 'id', 'nonce', 'cipher' ) || ! is_string( $stored['key']['id'] ) || ! preg_match( '/^[a-f0-9]{24}$/D', $stored['key']['id'] ) || ! is_string( $stored['key']['nonce'] ) || ! preg_match( '/^[a-f0-9]{48}$/D', $stored['key']['nonce'] ) || ! is_string( $stored['key']['cipher'] ) || ! preg_match( '/^[a-f0-9]{96}$/D', $stored['key']['cipher'] ) ) {
					return self::vwv_error( 'manifest' );
				}
				$path = VWV_Vault::vwv_root() . '/' . $stored['path'];
			}
			$size = null === $stored ? $candidate['size'] : $stored['size'];
			$hash = null === $stored ? $candidate['sha256'] : $stored['sha256'];
			if ( $diagnose ) {
				$issue = self::vwv_storage_issue( $path, $size, $hash );
				if ( is_wp_error( $issue ) ) {
					return $issue;
				}
			} elseif ( $size > 17179869184 || ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || filesize( $path ) !== $size || hash_file( 'sha256', $path ) !== $hash ) {
				return self::vwv_error( 'integrity' );
			}
			return array(
				'file'    => $id,
				'version' => $version,
				'member'  => $candidate,
				'binding' => $binding,
				'storage' => $stored,
				'path'    => wp_normalize_path( realpath( $path ) ),
			);
		}
		return self::vwv_error( 'source' );
	}

	/**
	 * Identifies storage failures for the authorized integrity check.
	 *
	 * @since 1.0.0
	 * @param string $path Validated manifest storage path.
	 * @param int    $size Expected physical size.
	 * @param string $hash Expected physical SHA-256.
	 * @return WP_Error|null A safe finding, or null for matching bytes.
	 */
	private static function vwv_storage_issue( string $path, int $size, string $hash ): ?WP_Error {
		$root = VWV_Vault::vwv_root();
		clearstatcache( true, $path );
		if ( $size > 17179869184 ) {
			return self::vwv_error( 'storage_unchecked' );
		}
		if ( ! VWV_Vault::vwv_contained( $path, $root ) ) {
			$parent      = realpath( dirname( $path ) );
			$actual_root = realpath( $root );
			if ( false !== $parent && false !== $actual_root && is_readable( $parent ) && ! file_exists( $path ) && ! is_link( $path ) ) {
				$parent   = trailingslashit( wp_normalize_path( $parent ) );
				$boundary = trailingslashit( wp_normalize_path( $actual_root ) );
				if ( '\\' === DIRECTORY_SEPARATOR ) {
					$parent   = strtolower( $parent );
					$boundary = strtolower( $boundary );
				}
				if ( str_starts_with( $parent, $boundary ) ) {
					return self::vwv_error( 'storage_missing' );
				}
			}
			return self::vwv_error( 'storage_unchecked' );
		}
		$actual_size = is_readable( $path ) ? filesize( $path ) : false;
		if ( false === $actual_size ) {
			return self::vwv_error( 'storage_unchecked' );
		}
		if ( $actual_size !== $size ) {
			return self::vwv_error( 'storage_mismatch' );
		}
		$actual_hash = hash_file( 'sha256', $path );
		if ( false === $actual_hash ) {
			return self::vwv_error( 'storage_unchecked' );
		}
		return $actual_hash === $hash ? null : self::vwv_error( 'storage_mismatch' );
	}

	/**
	 * Uses actual current Policy without inventing browser authority claims.
	 *
	 * @since 1.0.0
	 * @param int         $id File ID.
	 * @param array       $context Exact existing sealed context, or default empty.
	 * @param object|null $remote_proof Optional exact live Remote Host reader proof.
	 * @return true|WP_Error Actual current permission result.
	 */
	private static function vwv_permission( $id, array $context, ?object $remote_proof = null ) {
		$actor = get_current_user_id();
		if ( null !== $remote_proof ) {
			$authority = VWV_Remote_Host::vwv_reader_authority( $remote_proof, $id );
			if ( is_wp_error( $authority ) || $context !== $authority['context'] ) {
				return self::vwv_error( 'permission' );
			}
			$actor = $authority['actor'];
		}
		$result = VWV_Policy::vwv_check( $id, $actor, $context );
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Checks actual host integration readiness without claiming edge proof.
	 *
	 * @since 1.0.0
	 * @return bool Whether main explicitly installed all required reader bridges.
	 */
	private static function vwv_ready() {
		try {
			return isset( self::$vwv_bridges['ready'], self::$vwv_bridges['workspace'], self::$vwv_bridges['publish'] ) && true === call_user_func( self::$vwv_bridges['ready'] );
		} catch ( Throwable $error ) {
			return false;
		}
	}

	/**
	 * Creates one request-owned private output below a trusted verified root.
	 *
	 * @since 1.0.0
	 * @param string $extension Fixed internal output extension.
	 * @return array|WP_Error New destination and internal cleanup identity.
	 */
	private static function vwv_destination( $extension ) {
		if ( ! isset( self::$vwv_bridges['workspace'] ) || ! in_array( $extension, array( 'bin', 'pdf' ), true ) ) {
			return self::vwv_error( 'workspace' );
		}
		try {
			$root = call_user_func( self::$vwv_bridges['workspace'] );
			if ( ! is_array( $root ) || true !== ( $root['verified'] ?? null ) || ! is_string( $root['path'] ?? null ) || ! is_dir( $root['path'] ) || is_link( $root['path'] ) || ! VWV_Vault::vwv_contained( $root['path'] . '/.vwv-workspace', $root['path'] ) ) {
				return self::vwv_error( 'workspace' );
			}
			$token      = bin2hex( random_bytes( 32 ) );
			$directory  = wp_normalize_path( realpath( $root['path'] ) ) . '/vwv-' . bin2hex( random_bytes( 16 ) );
			$filesystem = self::vwv_filesystem();
			if ( ! $filesystem->mkdir( $directory, 0700 ) || is_link( $directory ) ) {
				return self::vwv_error( 'workspace' );
			}
			$value                     = array(
				'token' => $token,
				'path'  => $directory . '/output.' . $extension,
			);
			self::$vwv_owned[ $token ] = array(
				'directory' => $directory,
				'path'      => $value['path'],
				'root'      => wp_normalize_path( realpath( $root['path'] ) ),
				'sha256'    => null,
				'size'      => null,
				'identity'  => null,
			);
			if ( 1 === count( self::$vwv_owned ) ) {
				register_shutdown_function( array( __CLASS__, 'vwv_cleanup' ) );
			}
			return $value;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'workspace' );
		}
	}

	/**
	 * Gets direct WordPress filesystem operations for exact owned cleanup.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Direct Native local WordPress adapter.
	 */
	private static function vwv_filesystem() {
		if ( ! class_exists( 'WP_Filesystem_Direct' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Seals only an actual completed request-owned file for later cleanup.
	 *
	 * @since 1.0.0
	 * @param array $destination Exact internally created destination.
	 * @return true|WP_Error Whether the completed file was retained safely.
	 */
	private static function vwv_seal( array $destination ) {
		$token = $destination['token'];
		$owned = self::$vwv_owned[ $token ] ?? null;
		if ( ! $owned || ! VWV_Vault::vwv_contained( $owned['path'], $owned['directory'] ) ) {
			return self::vwv_error( 'temporary' );
		}
		self::$vwv_owned[ $token ]['sha256'] = hash_file( 'sha256', $owned['path'] );
		self::$vwv_owned[ $token ]['size']   = filesize( $owned['path'] );
		$stat                                = lstat( $owned['path'] );
		if ( ! is_array( $stat ) ) {
			return self::vwv_error( 'temporary' ); }
		self::$vwv_owned[ $token ]['identity'] = array( $stat['dev'], $stat['ino'] );
		return true;
	}

	/**
	 * Releases only exact unchanged files created by this request.
	 *
	 * @since 1.0.0
	 * @param array $receipt Opaque token from this request's internal result.
	 * @return true|WP_Error Actual cleanup or retained uncertain files.
	 */
	public static function vwv_release( array $receipt ) {
		$token = $receipt['token'] ?? null;
		$owned = is_string( $token ) ? ( self::$vwv_owned[ $token ] ?? null ) : null;
		if ( ! $owned || is_link( $owned['directory'] ) || wp_normalize_path( dirname( $owned['directory'] ) ) !== $owned['root'] ) {
			return self::vwv_error( 'cleanup' );
		}
		$filesystem = self::vwv_filesystem();
		if ( file_exists( $owned['path'] ) ) {
			$stat = lstat( $owned['path'] );
			if ( ! is_array( $stat ) || array( $stat['dev'], $stat['ino'] ) !== ( $owned['identity'] ?? null ) ) {
				return self::vwv_error( 'cleanup' ); }
			if ( null === $owned['sha256'] || ! VWV_Vault::vwv_contained( $owned['path'], $owned['directory'] ) || filesize( $owned['path'] ) !== $owned['size'] || hash_file( 'sha256', $owned['path'] ) !== $owned['sha256'] || ! $filesystem->delete( $owned['path'], false, 'f' ) ) {
				return self::vwv_error( 'cleanup' );
			}
		}
		if ( array() !== $filesystem->dirlist( $owned['directory'], true, false ) || ! $filesystem->rmdir( $owned['directory'], false ) ) {
			return self::vwv_error( 'cleanup' );
		}
		unset( self::$vwv_owned[ $token ] );
		return true;
	}

	/**
	 * Attempts shutdown cleanup without deleting changed or unowned paths.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_cleanup() {
		foreach ( array_keys( self::$vwv_owned ) as $token ) {
			self::vwv_release( array( 'token' => $token ) );
		}
	}

	/**
	 * Authenticates a per-member wrapped data key using retained server material.
	 *
	 * @since 1.0.0
	 * @param array $source Current exact storage identity.
	 * @param bool  $diagnose Preserve typed dependency failures for integrity feedback.
	 * @return string|WP_Error Private binary data key, never a browser DTO.
	 */
	private static function vwv_unwrap( array $source, bool $diagnose = false ) {
		$ring = self::vwv_keys();
		if ( $diagnose && is_wp_error( $ring ) && 'vwv_file_services_dependency' === $ring->get_error_code() ) {
			return $ring;
		}
		$envelope = $source['storage']['key'];
		if ( is_wp_error( $ring ) || ! isset( $ring['keys'][ $envelope['id'] ] ) ) {
			return self::vwv_error( 'missing_key' );
		}
		try {
			$key = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt( hex2bin( $envelope['cipher'] ), $source['binding'], hex2bin( $envelope['nonce'] ), $ring['keys'][ $envelope['id'] ] );
			return is_string( $key ) && 32 === strlen( $key ) ? $key : self::vwv_error( 'authentication' );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'authentication' );
		}
	}

	/**
	 * Wraps a private data key with exact immutable member associated data.
	 *
	 * @since 1.0.0
	 * @param string $key Private 32-byte data key.
	 * @param string $binding Exact immutable identity hash.
	 * @return array|WP_Error Authenticated envelope without plaintext key.
	 */
	private static function vwv_wrap( $key, $binding ) {
		$ring = self::vwv_keys();
		if ( is_wp_error( $ring ) ) {
			return $ring;
		}
		$nonce = random_bytes( 24 );
		return array(
			'id'     => $ring['current'],
			'nonce'  => bin2hex( $nonce ),
			'cipher' => bin2hex( sodium_crypto_aead_xchacha20poly1305_ietf_encrypt( $key, $binding, $nonce, $ring['keys'][ $ring['current'] ] ) ),
		);
	}

	/**
	 * Produces complete private plaintext, using authentication before publication.
	 *
	 * @since 1.0.0
	 * @param array $source Current exact source identity.
	 * @param bool  $diagnose Preserve typed dependency failures for integrity feedback.
	 * @return array|WP_Error Path and optional request-owned cleanup token.
	 */
	private static function vwv_plaintext( array $source, bool $diagnose = false ) {
		if ( null === $source['storage'] ) {
			return array(
				'path'    => $source['path'],
				'cleanup' => array(),
			);
		}
		$key = self::vwv_unwrap( $source, $diagnose );
		if ( is_wp_error( $key ) ) {
			return $key;
		}
		$destination = self::vwv_destination( 'bin' );
		if ( is_wp_error( $destination ) ) {
			sodium_memzero( $key );
			return $destination;
		}
		try {
			$result = VWV_Crypto::vwv_decrypt( $source['path'], $destination['path'], $key );
		} finally {
			sodium_memzero( $key );
		}
		if ( is_wp_error( $result ) || $result['plaintext_size'] !== $source['member']['size'] || $result['plaintext_sha256'] !== $source['member']['sha256'] || is_wp_error( self::vwv_seal( $destination ) ) ) {
			self::vwv_release( $destination );
			return $diagnose && is_wp_error( $result ) && 'vwv_crypto_dependency' === $result->get_error_code()
				? self::vwv_error( 'dependency' )
				: self::vwv_error( 'authentication' );
		}
		return array(
			'path'    => $destination['path'],
			'cleanup' => $destination,
		);
	}

	/**
	 * Classifies stored MIME for the native protected viewer.
	 *
	 * @since 1.0.0
	 * @param string $mime Stored member MIME type.
	 * @return string Native HTML element name, or an empty string when unsupported.
	 */
	private static function vwv_viewer_element( string $mime ): string {
		return match ( true ) {
			str_starts_with( $mime, 'audio/' ) => 'audio',
			str_starts_with( $mime, 'video/' ) => 'video',
			str_starts_with( $mime, 'image/' ) => 'img',
			in_array( $mime, array( 'application/pdf', 'text/html' ), true ) => 'iframe',
			default => '',
		};
	}

	/**
	 * Prepares final private delivery bytes; this does not reserve or emit bytes.
	 *
	 * @since 1.0.0
	 * @param int         $id File ID.
	 * @param string      $version Immutable version, or empty for current.
	 * @param string      $member Exact member, or empty for primary.
	 * @param string      $purpose Trusted route purpose: stream, viewer, zip or extract.
	 * @param array       $context Existing sealed Policy context, default empty.
	 * @param object|null $remote_proof Optional exact live Remote Host reader proof.
	 * @return array|WP_Error Internal final-byte descriptor and cleanup token.
	 */
	public static function vwv_prepare_delivery( $id, $version = '', $member = '', $purpose = 'stream', array $context = array(), ?object $remote_proof = null ) {
		if ( null !== $remote_proof ) {
			$authority = VWV_Remote_Host::vwv_reader_authority( $remote_proof, $id, $version, $member );
			if ( is_wp_error( $authority ) || 'extract' !== $purpose || $version !== $authority['identity']['version'] || $member !== $authority['identity']['id'] || $context !== $authority['context'] ) {
				return self::vwv_error( 'permission' );
			}
		}
		if ( ! in_array( $purpose, array( 'stream', 'viewer', 'zip', 'extract' ), true ) || is_wp_error( self::vwv_permission( $id, $context, $remote_proof ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$actor    = get_current_user_id();
		$session  = hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) );
		$settings = self::vwv_settings( $id );
		$source   = self::vwv_storage( $id, $version, $member );
		if ( is_wp_error( $settings ) || is_wp_error( $source ) || ( $settings['view_only'] && 'viewer' !== $purpose ) ) {
			return self::vwv_error( 'view_only_or_source' );
		}
		if ( 'viewer' === $purpose && '' === self::vwv_viewer_element( $source['member']['mime'] ) ) {
			return self::vwv_error( 'viewer_type' );
		}
		$plain = self::vwv_plaintext( $source );
		if ( is_wp_error( $plain ) ) {
			return $plain;
		}
		$cleanup    = $plain['cleanup'];
		$path       = $plain['path'];
		$rasterized = false;
		if ( $settings['stamp'] && 'extract' !== $purpose ) {
			if ( 'application/pdf' !== $source['member']['mime'] ) {
				if ( $cleanup ) {
					self::vwv_release( $cleanup ); }
				return self::vwv_error( 'stamp_type' );
			}
			$destination = self::vwv_destination( 'pdf' );
			$stamp       = self::vwv_stamp_options( $settings );
			$result      = is_wp_error( $destination ) || is_wp_error( $stamp ) ? self::vwv_error( 'stamp_setup' ) : VWV_PDF::vwv_stamp( $path, $destination['path'], $stamp );
			if ( $cleanup ) {
				self::vwv_release( $cleanup ); }
			if ( is_wp_error( $result ) || is_wp_error( self::vwv_seal( $destination ) ) ) {
				if ( ! is_wp_error( $destination ) ) {
					self::vwv_release( $destination ); }
				return self::vwv_error( 'stamp' );
			}
			$cleanup    = $destination;
			$path       = $destination['path'];
			$rasterized = true;
		}
		$current = self::vwv_storage( $id, $source['version'], $source['member']['id'] );
		if ( get_current_user_id() !== $actor || hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) ) !== $session || is_wp_error( self::vwv_permission( $id, $context, $remote_proof ) ) || is_wp_error( $current ) || $current !== $source || self::vwv_settings( $id ) !== $settings ) {
			if ( $cleanup ) {
				self::vwv_release( $cleanup ); }
			return self::vwv_error( 'changed' );
		}
		return array(
			'file'            => $id,
			'version'         => $source['version'],
			'member'          => $source['member']['id'],
			'binding'         => $source['binding'],
			'path'            => $path,
			'size'            => filesize( $path ),
			'sha256'          => hash_file( 'sha256', $path ),
			'mime'            => $source['member']['mime'],
			'name'            => $source['member']['name'],
			'cleanup'         => $cleanup,
			'rasterized'      => $rasterized,
			'ranges'          => ! $rasterized,
			'preview_seconds' => $settings['preview_seconds'],
			'actor'           => $actor,
			'purpose'         => $purpose,
		);
	}

	/**
	 * Builds recipient text and approved local image paths without browser identity.
	 *
	 * @since 1.0.0
	 * @param array $settings Current validated presentation settings.
	 * @return array|WP_Error Native stamp options with licensed bundled font.
	 */
	private static function vwv_stamp_options( array $settings ) {
		$user = get_userdata( get_current_user_id() );
		/* translators: %s: Actual current recipient display name. */
		$recipient = sprintf( __( 'Recipient: %s', 'vaultweave' ), $user ? $user->display_name : __( 'Guest', 'vaultweave' ) );
		/* translators: %s: UTC issue date and time. */
		$issued = sprintf( __( 'Issued: %s', 'vaultweave' ), gmdate( 'Y-m-d H:i:s' ) . ' UTC' );
		$stamp  = array(
			'font'      => VWV_PATH . 'assets/fonts/NotoSans-Regular.ttf',
			'lines'     => array( $recipient, $issued ),
			'watermark' => $settings['watermark'],
		);
		if ( $user && $user->user_email ) {
			$stamp['lines'][] = $user->user_email; }
		if ( $settings['image'] ) {
			$post    = get_post( $settings['image'] );
			$image   = get_attached_file( $settings['image'], true );
			$uploads = wp_get_upload_dir();
			if ( ! $post || 'attachment' !== $post->post_type || ! in_array( get_post_mime_type( $post ), array( 'image/png', 'image/jpeg' ), true ) || ! is_string( $image ) || ! VWV_Vault::vwv_contained( $image, $uploads['basedir'] ) || filesize( $image ) > 2097152 || hash_file( 'sha256', $image ) !== $settings['image_sha256'] ) {
				return self::vwv_error( 'image' );
			}
			$stamp['image'] = $image;
		}
		return $stamp;
	}

	/**
	 * Acquires a nonexpiring effect claim before any transformation or publication.
	 *
	 * @since 1.0.0
	 * @param string      $operation Selected encrypt, restore or rewrap action.
	 * @param array       $source Exact current source.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return array|WP_Error Owned claim and namespace revision.
	 */
	private static function vwv_claim( $operation, array $source, ?object $storage_proof = null ) {
		if ( null !== $storage_proof ) {
			$authority = VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $source['file'], $source['version'], $source['member']['id'], $source['binding'], 'effect' );
			if ( 'encrypt' !== $operation || is_wp_error( $authority ) ) {
				return self::vwv_error( 'storage_authority' );
			}
			$claim  = $authority['claim'];
			$record = VWV_Store::vwv_record( $source['file'] );
			if ( ! is_array( $record ) ) {
				return self::vwv_error( 'storage_record' );
			}
			$result = VWV_Admission::vwv_change(
				static function ( $state ) use ( $source, $claim, $record, $storage_proof ) {
					$value = self::vwv_state( $state );
					$proof = VWV_Policy::vwv_storage_authority_state( $state, $source['file'], $record, $claim, $storage_proof, 'effect' );
					if ( is_wp_error( $value ) || is_wp_error( $proof ) || $value['lease'] || ! $value['encryption'] || ! $value['auto_encrypt'] || $value['revision'] + 1 !== $claim['revision'] ) {
						return self::vwv_error( 'storage_claim' );
					}
					$value['lease'] = $claim['lease'];
					++$value['revision'];
					$state['file_services'] = $value;
					return $state;
				}
			);
			return is_wp_error( $result ) ? $result : $claim;
		}

		$claim   = bin2hex( random_bytes( 16 ) );
		$actor   = get_current_user_id();
		$session = hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) );
		$lease   = array(
			'claim'     => $claim,
			'actor'     => $actor,
			'session'   => $session,
			'operation' => $operation,
			'file'      => $source['file'],
			'binding'   => $source['binding'],
		);
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $lease, $operation ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['lease'] || ( 'encrypt' === $operation && ! $value['encryption'] ) ) {
					return self::vwv_error( 'busy_or_disabled' );
				}
				$value['lease'] = $lease;
				++$value['revision'];
				$state['file_services'] = $value;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'lease'    => $lease,
			'revision' => $result['file_services']['revision'],
		);
	}

	/**
	 * Rechecks the exact actor, source and nonexpiring effect claim.
	 *
	 * @since 1.0.0
	 * @param array       $source Exact pre-effect source identity.
	 * @param array       $claim Owned claim and revision.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return bool Whether the caller still owns the unchanged effect boundary.
	 */
	private static function vwv_owned_claim( array $source, array $claim, ?object $storage_proof = null ) {
		$state   = self::vwv_state();
		$current = self::vwv_storage( $source['file'], $source['version'], $source['member']['id'] );
		if ( null !== $storage_proof ) {
			$authority = VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $source['file'], $source['version'], $source['member']['id'], $source['binding'], 'effect' );
			return ! is_wp_error( $authority ) && $authority['claim'] === $claim && ! is_wp_error( $state ) && $state['lease'] === $claim['lease'] && $state['revision'] === $claim['revision'] && $current === $source;
		}

		return ! is_wp_error( $state ) && $state['lease'] === $claim['lease'] && $state['revision'] === $claim['revision'] && get_current_user_id() === $claim['lease']['actor'] && hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) ) === $claim['lease']['session'] && ! is_wp_error( self::vwv_manage( $source['file'] ) ) && ! is_wp_error( self::vwv_permission( $source['file'], array() ) ) && $current === $source;
	}

	/**
	 * Releases only the exact reviewed effect boundary by pure conditional change.
	 *
	 * @since 1.0.0
	 * @param array $claim Exact owned claim and revision.
	 * @return array|WP_Error Updated namespace or retained uncertainty.
	 */
	private static function vwv_finish( array $claim ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $claim ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['lease'] !== $claim['lease'] || $value['revision'] !== $claim['revision'] ) {
					return self::vwv_error( 'claim' );
				}
				$value['lease'] = array();
				++$value['revision'];
				$state['file_services'] = $value;
				return $state;
			}
		);
	}

	/**
	 * Runs a selected storage transition through actual native engines and host publication.
	 *
	 * No plaintext removal or reader cutover is inferred from a prepared ciphertext.
	 * The trusted host publisher must implement the reserved immutable transition.
	 *
	 * @since 1.0.0
	 * @param string      $operation Selected encrypt, restore or rewrap action.
	 * @param int         $id File ID.
	 * @param string      $version Exact selected immutable version.
	 * @param string      $member Exact selected immutable member.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return array|WP_Error Verified actual storage state or retained interrupted claim.
	 */
	public static function vwv_transform( $operation, $id, $version = '', $member = '', ?object $storage_proof = null ) {
		if ( ! in_array( $operation, array( 'encrypt', 'restore', 'rewrap' ), true ) || ! self::vwv_ready() || ( null === $storage_proof && ( is_wp_error( self::vwv_manage( $id ) ) || is_wp_error( self::vwv_permission( $id, array() ) ) ) ) ) {
			return self::vwv_error( 'setup_or_permission' );
		}
		$source = self::vwv_storage( $id, $version, $member );
		if ( is_wp_error( $source ) || ( 'encrypt' === $operation ) !== ( null === $source['storage'] ) ) {
			return self::vwv_error( 'storage_mode' );
		}
		if ( null !== $storage_proof ) {
			$authority = VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $id, $source['version'], $source['member']['id'], $source['binding'], 'effect' );
			if ( 'encrypt' !== $operation || is_wp_error( $authority ) ) {
				return self::vwv_error( 'storage_authority' );
			}
		}

		$claim = self::vwv_claim( $operation, $source, $storage_proof );
		if ( is_wp_error( $claim ) ) {
			return $claim; }
		$prepared = array();
		$cleanup  = array();
		try {
			if ( 'encrypt' === $operation ) {
				$key = random_bytes( 32 );
				try {
					$destination = self::vwv_destination( 'bin' );
					$envelope    = self::vwv_wrap( $key, $source['binding'] );
					$crypto      = is_wp_error( $destination ) || is_wp_error( $envelope ) ? self::vwv_error( 'setup' ) : VWV_Crypto::vwv_encrypt( $source['path'], $destination['path'], $key );
				} finally {
					sodium_memzero( $key ); }
				if ( is_wp_error( $crypto ) || $crypto['plaintext_size'] !== $source['member']['size'] || $crypto['plaintext_sha256'] !== $source['member']['sha256'] || is_wp_error( self::vwv_seal( $destination ) ) ) {
					return self::vwv_error( 'encryption' ); }
				$cleanup  = $destination;
				$prepared = array(
					'path'    => $destination['path'],
					'size'    => $crypto['ciphertext_size'],
					'sha256'  => $crypto['ciphertext_sha256'],
					'binding' => $source['binding'],
					'key'     => $envelope,
				);
			} elseif ( 'restore' === $operation ) {
				$plain = self::vwv_plaintext( $source );
				if ( is_wp_error( $plain ) ) {
					return $plain; }
				$cleanup  = $plain['cleanup'];
				$prepared = array(
					'path'    => $plain['path'],
					'size'    => $source['member']['size'],
					'sha256'  => $source['member']['sha256'],
					'binding' => $source['binding'],
				);
			} else {
				$key = self::vwv_unwrap( $source );
				if ( is_wp_error( $key ) ) {
					return $key; }
				try {
					$envelope = self::vwv_wrap( $key, $source['binding'] );
				} finally {
					sodium_memzero( $key ); }
				if ( is_wp_error( $envelope ) ) {
					return $envelope; }
				$prepared = array_replace( $source['storage'], array( 'key' => $envelope ) );
			}
			if ( ! self::vwv_owned_claim( $source, $claim, $storage_proof ) ) {
				return self::vwv_error( 'changed' ); }
			$result = null === $storage_proof ? call_user_func( self::$vwv_bridges['publish'], $operation, $source, $prepared, $claim ) : call_user_func( self::$vwv_bridges['publish'], $operation, $source, $prepared, $claim, $storage_proof );
			if ( true !== $result ) {
				return self::vwv_error( 'publication_uncertain' ); }
			$current  = self::vwv_storage( $id, $source['version'], $source['member']['id'] );
			$original = VWV_Vault::vwv_root() . '/' . $source['member']['path'];
			if ( is_wp_error( $current ) || ( null === $storage_proof && ( is_wp_error( self::vwv_permission( $id, array() ) ) || get_current_user_id() !== $claim['lease']['actor'] || hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) ) !== $claim['lease']['session'] ) ) || ( 'restore' === $operation ? null !== $current['storage'] : ( null === $current['storage'] || $current['storage']['key'] !== $prepared['key'] || file_exists( $original ) ) ) || ( 'encrypt' === $operation && ( $current['storage']['sha256'] !== $prepared['sha256'] || $current['storage']['size'] !== $prepared['size'] ) ) ) {
				return self::vwv_error( 'publication_uncertain' );
			}
			if ( null !== $storage_proof ) {
				$authority = VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $id, $source['version'], $source['member']['id'], $source['binding'], 'effect' );
				$record    = VWV_Store::vwv_record( $id );
				$receipt   = is_array( $record ) ? ( $record['integration']['file_services']['publication'] ?? null ) : null;
				if ( is_wp_error( $authority ) || $authority['claim'] !== $claim || ! is_array( $receipt ) || 'complete' !== ( $receipt['phase'] ?? null ) || ( $receipt['claim'] ?? null ) !== $claim['lease']['claim'] ) {
					return self::vwv_error( 'publication_uncertain' );
				}
				return array(
					'kind'        => 'storage_publication_pending',
					'operation'   => 'encrypt',
					'file'        => $id,
					'claim'       => $claim,
					'publication' => $receipt,
				);
			}

			$finished = self::vwv_finish( $claim );
			return is_wp_error( $finished ) ? $finished : array(
				'operation' => $operation,
				'file'      => $id,
				'encrypted' => null !== $current['storage'],
				'verified'  => true,
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'interrupted' );
		} finally {
			if ( $cleanup ) {
				self::vwv_release( $cleanup ); }
		}
	}

	/**
	 * Runs the optional automatic trigger under actual current management authority.
	 *
	 * @since 1.0.0
	 * @param int $id Newly protected native file ID from the trusted import composition.
	 * @return array|WP_Error Actual transition, disabled status or permission failure.
	 */
	public static function vwv_automatic( $id ) {
		$state = self::vwv_state();
		return is_wp_error( $state ) ? $state : ( $state['encryption'] && $state['auto_encrypt'] ? self::vwv_transform( 'encrypt', $id ) : array( 'disabled' => true ) );
	}

	/**
	 * Recovers an exact interrupted claim only after independent stopped-worker review.
	 *
	 * @since 1.0.0
	 * @param string $claim Exact current nonexpiring claim.
	 * @param int    $revision Current reviewed namespace revision.
	 * @param string $nonce Current manager nonce.
	 * @return array|WP_Error Released review boundary without replay or deletion.
	 */
	public static function vwv_recover( $claim, $revision, $nonce ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! wp_verify_nonce( $nonce, 'vwv_file_services' ) || ! isset( self::$vwv_bridges['stopped'] ) ) {
			return self::vwv_error( 'permission' ); }
		$state = self::vwv_state();
		if ( is_wp_error( $state ) || ! $state['lease'] || $state['lease']['claim'] !== $claim || $state['revision'] !== $revision ) {
			return self::vwv_error( 'claim' ); }
		try {
			$stopped = true === call_user_func( self::$vwv_bridges['stopped'], $state['lease'] );
		} catch ( Throwable $error ) {
			$stopped = false; }
		if ( ! $stopped ) {
			return self::vwv_error( 'worker_not_verified' ); }
		$result = self::vwv_finish(
			array(
				'lease'    => $state['lease'],
				'revision' => $revision,
			)
		);
		return is_wp_error( $result ) ? $result : array(
			'review_required' => true,
			'replayed'        => false,
		);
	}

	/**
	 * Returns safe setup state without keys, paths or transformed private receipts.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current namespace and real dependency availability.
	 */
	public static function vwv_status() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' ); }
		$state = self::vwv_state();
		$ring  = self::vwv_keys();
		if ( is_wp_error( $state ) ) {
			return $state; }
		return array(
			'revision'      => $state['revision'],
			'encryption'    => $state['encryption'],
			'auto_encrypt'  => $state['auto_encrypt'],
			'key_available' => ! is_wp_error( $ring ),
			'reader_bridge' => self::vwv_ready(),
			'pdf_native'    => class_exists( 'Imagick' ) && class_exists( 'VWV_PDF' ),
			'font'          => is_file( VWV_PATH . 'assets/fonts/NotoSans-Regular.ttf' ),
			'claim'         => $state['lease']['claim'] ?? '',
			'interrupted'   => (bool) $state['lease'],
		);
	}

	/**
	 * Saves optional global triggers using exact current private revision CAS.
	 *
	 * @since 1.0.0
	 * @param array $input Complete typed global settings and revision.
	 * @return array|WP_Error Safe current status after a pure state transition.
	 */
	private static function vwv_save_global( array $input ) {
		if ( ! current_user_can( 'manage_vwv' ) || array_keys( $input ) !== array( 'revision', 'encryption', 'auto_encrypt' ) || ! is_int( $input['revision'] ) || ! is_bool( $input['encryption'] ) || ! is_bool( $input['auto_encrypt'] ) || ( $input['auto_encrypt'] && ! $input['encryption'] ) ) {
			return self::vwv_error( 'configuration' ); }
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $input ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['lease'] || $value['revision'] !== $input['revision'] ) {
					return self::vwv_error( 'revision' ); }
				$value['encryption']   = $input['encryption'];
				$value['auto_encrypt'] = $input['auto_encrypt'];
				++$value['revision'];
				$state['file_services'] = $value;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_status();
	}

	/**
	 * Saves an exact per-file presentation revision without changing Policy or bytes.
	 *
	 * @since 1.0.0
	 * @param array $input File ID and complete presentation settings.
	 * @return array|WP_Error Updated nonsecret settings or an actual conflict.
	 */
	private static function vwv_save_file( array $input ) {
		$id     = $input['file'] ?? null;
		$config = $input['configuration'] ?? null;
		$record = is_int( $id ) ? self::vwv_manage( $id ) : self::vwv_error( 'input' );
		if ( is_wp_error( $record ) || ! is_array( $config ) || array_keys( $config ) !== array( 'revision', 'view_only', 'preview_seconds', 'stamp', 'image', 'watermark' ) ) {
			return self::vwv_error( 'permission' ); }
		$config['image_sha256'] = '';
		if ( is_int( $config['image'] ) && $config['image'] > 0 ) {
			$post    = get_post( $config['image'] );
			$path    = get_attached_file( $config['image'], true );
			$uploads = wp_get_upload_dir();
			if ( ! $post || 'attachment' !== $post->post_type || ( ! current_user_can( 'manage_vwv' ) && get_current_user_id() !== (int) $post->post_author ) || ! in_array( get_post_mime_type( $post ), array( 'image/png', 'image/jpeg' ), true ) || ! is_string( $path ) || ! VWV_Vault::vwv_contained( $path, $uploads['basedir'] ) || filesize( $path ) > 2097152 ) {
				return self::vwv_error( 'image' ); }
			$config['image_sha256'] = hash_file( 'sha256', $path );
		}
		$config = self::vwv_validate_settings( $config );
		if ( is_wp_error( $config ) ) {
			return $config; }
		if ( ( $config['view_only'] || $config['stamp'] || $config['preview_seconds'] > 0 ) && ! self::vwv_ready() ) {
			return self::vwv_error( 'setup' );
		}
		if ( $config['stamp'] && ( ! class_exists( 'Imagick' ) || ! class_exists( 'VWV_PDF' ) || ! is_file( VWV_PATH . 'assets/fonts/NotoSans-Regular.ttf' ) ) ) {
			return self::vwv_error( 'stamp_setup' );
		}
		$actor   = get_current_user_id();
		$manager = current_user_can( 'manage_vwv' );
		$result  = VWV_Store::vwv_mutate_record(
			$id,
			static function ( $current ) use ( $config, $actor, $manager, $record ) {
				$previous = $current['integration']['file_services']['config'] ?? array(
					'revision'        => 1,
					'view_only'       => false,
					'preview_seconds' => 0,
					'stamp'           => false,
					'image'           => 0,
					'watermark'       => '',
					'image_sha256'    => '',
				);
				if ( is_wp_error( self::vwv_validate_settings( $previous ) ) || $previous['revision'] !== $config['revision'] || $current['current'] !== $record['current'] || ( ! $manager && $current['owner'] !== $actor ) ) {
					return self::vwv_error( 'revision' ); }
				$next = $config;
				++$next['revision'];
				$integration                            = $current['integration'] ?? array();
				$integration['file_services']['config'] = $next;
				return array( 'integration' => $integration );
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_settings( $id );
	}

	/**
	 * Dispatches bounded nonce-protected management actions using real current identity.
	 *
	 * @since 1.0.0
	 * @param string $operation Recognized customer action.
	 * @param array  $input Typed unslashed JSON, never keys, paths or Policy proof.
	 * @param string $nonce Current session action nonce.
	 * @return array|WP_Error Nondisclosing actual action result.
	 */
	public static function vwv_dispatch( $operation, array $input, $nonce ) {
		if ( ! get_current_user_id() || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_file_services' ) || ! is_string( $operation ) || strlen( wp_json_encode( $input ) ) > 8192 || array_intersect( array_keys( $input ), array( 'context', 'actor', 'key', 'path', 'keyring' ) ) ) {
			return self::vwv_error( 'permission' ); }
		if ( 'save_global' === $operation ) {
			return self::vwv_save_global( $input ); }
		if ( 'save_file' === $operation ) {
			return self::vwv_save_file( $input ); }
		if ( 'status' === $operation ) {
			return self::vwv_status(); }
		if ( in_array( $operation, array( 'encrypt', 'restore', 'rewrap' ), true ) && is_int( $input['file'] ?? null ) && is_string( $input['version'] ?? null ) && is_string( $input['member'] ?? null ) ) {
			return self::vwv_transform( $operation, $input['file'], $input['version'], $input['member'] ); }
		return self::vwv_error( 'input' );
	}

	/**
	 * Handles only the registered authenticated native AJAX request.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_ajax() {
		check_ajax_referer( 'vwv_file_services', 'vwv_nonce' );
		$raw       = filter_input( INPUT_POST, 'vwv_payload', FILTER_UNSAFE_RAW );
		$operation = filter_input( INPUT_POST, 'vwv_operation', FILTER_UNSAFE_RAW );
		$nonce     = filter_input( INPUT_POST, 'vwv_nonce', FILTER_UNSAFE_RAW );
		$input     = is_string( $raw ) && strlen( $raw ) <= 8192 ? json_decode( $raw, true, 8 ) : null;
		$result    = is_array( $input ) ? self::vwv_dispatch( $operation, $input, $nonce ) : self::vwv_error( 'input' );
		if ( is_wp_error( $result ) ) {
			$message = $result->get_error_message();
			$code    = $result->get_error_code();
			if ( 'save_file' === $operation && true === ( $input['configuration']['stamp'] ?? false ) && current_user_can( 'manage_vwv' ) ) {
				$message = match ( $code ) {
					'vwv_file_services_setup' => __( 'PDF stamping needs a verified private workspace and working private file access. Check the VaultWeave storage setup, then save again.', 'vaultweave' ),
					'vwv_file_services_stamp_setup' => __( 'PDF stamping needs PHP Imagick with PDF support, the VaultWeave PDF files and the bundled font. Check with your host and verify the plugin installation, then save again.', 'vaultweave' ),
					default => $message,
				};
			}
			wp_send_json_error(
				array(
					'message' => $message,
					'code'    => $code,
				),
				400
			); }
		wp_send_json_success( $result );
	}

	/**
	 * Enqueues owned assets only for actual rendered controls or native viewers.
	 *
	 * @since 1.0.0
	 */
	private static function vwv_assets() {
		wp_enqueue_style( 'vwv-file-services', VWV_URL . 'assets/css/file-services.css', array(), VWV_VERSION );
		wp_enqueue_script( 'vwv-file-services', VWV_URL . 'assets/js/file-services.js', array(), VWV_VERSION, true );
		wp_localize_script(
			'vwv-file-services',
			'vwvFileServices',
			array(
				'url'      => admin_url( 'admin-ajax.php' ),
				'nonce'    => wp_create_nonce( 'vwv_file_services' ),
				'working'  => __( 'Working…', 'vaultweave' ),
				'complete' => __( 'The operation completed. Reload to review its current stored state.', 'vaultweave' ),
				'failed'   => __( 'The operation could not complete. Review its actual state before retrying.', 'vaultweave' ),
				'image'    => __( 'Choose a PNG or JPEG stamp', 'vaultweave' ),
				'choose'   => __( 'Use this image', 'vaultweave' ),
				'preview'  => __( 'The selected preview boundary has been reached.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Prints an explicitly labeled native control.
	 *
	 * @since 1.0.0
	 * @param string $name Recognized customer field.
	 * @param string $label Localized customer label.
	 * @param mixed  $value Actual stored boolean, integer or string.
	 * @param string $type Native checkbox, number or text type.
	 */
	private static function vwv_field( $name, $label, $value, $type = 'text' ) {
		$id = wp_unique_id( 'vwv-file-service-' );
		echo '<label class="vwv-fs-field" for="' . esc_attr( $id ) . '"><span>' . esc_html( $label ) . '</span><input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( is_bool( $value ) ? '1' : (string) $value ) . '"' . ( 'checkbox' === $type ? checked( $value, true, false ) : '' ) . ' /></label>';
	}

	/**
	 * Renders genuine optional storage controls with honest setup boundaries.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_integrations() {
		$status = self::vwv_status();
		if ( is_wp_error( $status ) ) {
			return; }
		self::vwv_assets();
		echo '<section class="vwv-file-services"><h3>' . esc_html__( 'Encrypted storage and protected viewing', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Encryption is optional. Preserve the server secrets and any prior wrapping keys with your protected backup. Changing or losing those secrets can make existing encrypted files unrecoverable. Turning this option off stops new encryption; it does not remove encryption from existing files.', 'vaultweave' ) . '</p><form method="post" class="vwv-fs-form" data-vwv-fs-action="save_global" data-vwv-fs-revision="' . esc_attr( $status['revision'] ) . '">';
		self::vwv_field( 'encryption', __( 'Enable authenticated encrypted storage', 'vaultweave' ), $status['encryption'], 'checkbox' );
		self::vwv_field( 'auto_encrypt', __( 'Encrypt newly protected files automatically', 'vaultweave' ), $status['auto_encrypt'], 'checkbox' );
		echo '<p>' . esc_html__( 'Automatic protection needs the actual authorized import bridge. It never impersonates an administrator in background work.', 'vaultweave' ) . '</p><button type="submit" class="button button-primary">' . esc_html__( 'Save file service settings', 'vaultweave' ) . '</button><output aria-live="polite"></output></form></section>';
	}

	/**
	 * Renders current-owner file options and explicit immutable storage operations.
	 *
	 * @since 1.0.0
	 * @param int $id Existing managed file ID.
	 */
	public static function vwv_file( $id ) {
		if ( ! is_int( $id ) || is_wp_error( self::vwv_manage( $id ) ) ) {
			return; }
		$config = self::vwv_settings( $id );
		$source = self::vwv_storage( $id );
		if ( is_wp_error( $config ) || is_wp_error( $source ) ) {
			return; }
		self::vwv_assets();
		wp_enqueue_media();
		$ring = self::vwv_keys();
		if ( ! self::vwv_ready() || ( $source['storage'] && ( is_wp_error( $ring ) || ! isset( $ring['keys'][ $source['storage']['key']['id'] ] ) ) ) ) {
			echo '<p class="notice notice-warning">' . esc_html__( 'File services need their complete private storage and reader integration. Existing ciphertext also needs its exact retained wrapping key. Missing keys cannot be reconstructed; do not retry a storage transition until the actual stored state has been reviewed.', 'vaultweave' ) . '</p>';
		}
		if ( $config['stamp'] ) {
			echo '<p>' . esc_html__( 'Recipient copies require the licensed bundled font and working native Imagick PDF support. Delegate or format errors deny delivery. Each stamped copy is a full response; partial ranges are unavailable.', 'vaultweave' ) . '</p>';
		}
		echo '<section class="vwv-file-services"><h3>' . esc_html__( 'Viewing and recipient PDF copies', 'vaultweave' ) . '</h3><form method="post" class="vwv-fs-form" data-vwv-fs-action="save_file" data-vwv-fs-file="' . esc_attr( $id ) . '" data-vwv-fs-revision="' . esc_attr( $config['revision'] ) . '">';
		self::vwv_field( 'view_only', __( 'View only: remove ordinary save, ZIP and raw-file routes', 'vaultweave' ), $config['view_only'], 'checkbox' );
		self::vwv_field( 'preview_seconds', __( 'Audio/video preview seconds (0 means no preview limit)', 'vaultweave' ), $config['preview_seconds'], 'number' );
		self::vwv_field( 'stamp', __( 'Require a recipient-stamped PDF derivative', 'vaultweave' ), $config['stamp'], 'checkbox' );
		self::vwv_field( 'watermark', __( 'Visible watermark text (optional)', 'vaultweave' ), $config['watermark'] );
		echo '<input type="hidden" name="image" value="' . esc_attr( $config['image'] ) . '" /><button type="button" class="button vwv-fs-image">' . esc_html__( 'Choose stamp image', 'vaultweave' ) . '</button><button type="button" class="button vwv-fs-image-clear">' . esc_html__( 'Remove stamp image', 'vaultweave' ) . '</button><span class="vwv-fs-image-status">' . esc_html( $config['image'] ? get_the_title( $config['image'] ) : __( 'No image selected', 'vaultweave' ) ) . '</span><p>' . esc_html__( 'PDF copies are rasterized. Searchable text, forms, vectors and signature semantics are lost in the delivered copy; the protected original remains recoverable. Stamping failures never substitute an unstamped original. Delivered browser bytes may still be saved or recorded. The preview limit controls ordinary playback, not a guarantee against capturing received bytes.', 'vaultweave' ) . '</p><button type="submit" class="button button-primary">' . esc_html__( 'Save viewing options', 'vaultweave' ) . '</button><output aria-live="polite"></output></form>';
		echo '<form method="post" class="vwv-fs-form" data-vwv-fs-file="' . esc_attr( $id ) . '" data-vwv-fs-version="' . esc_attr( $source['version'] ) . '" data-vwv-fs-member="' . esc_attr( $source['member']['id'] ) . '"><p>' . esc_html( null === $source['storage'] ? __( 'This member is stored as protected plaintext.', 'vaultweave' ) : __( 'This member is stored as authenticated ciphertext.', 'vaultweave' ) ) . '</p>';
		if ( null === $source['storage'] ) {
			echo '<button type="submit" name="vwv_fs_operation" value="encrypt" class="button">' . esc_html__( 'Encrypt this stored member', 'vaultweave' ) . '</button>';
		} else {
			echo '<button type="submit" name="vwv_fs_operation" value="restore" class="button">' . esc_html__( 'Restore protected plaintext', 'vaultweave' ) . '</button><button type="submit" name="vwv_fs_operation" value="rewrap" class="button">' . esc_html__( 'Use current server wrapping key', 'vaultweave' ) . '</button>'; }
		echo '<output aria-live="polite"></output></form></section>';
	}

	/**
	 * Keeps unavailable enabled setup and interrupted effects visible to managers.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_notices() {
		$status = self::vwv_status();
		if ( is_wp_error( $status ) ) {
			return; }
		if ( $status['interrupted'] || ( $status['encryption'] && ( ! $status['key_available'] || ! $status['reader_bridge'] ) ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'VaultWeave file services need review. Verify the private workspace, complete storage/read bridges and retained wrapping keys. An interrupted operation requires confirmation that its worker stopped and inspection of actual stored bytes; elapsed time is not recovery authority.', 'vaultweave' ) . '</p></div>';
		}
	}

	/**
	 * Constructs the existing local inline viewer URL for an exact member.
	 *
	 * Callers check permission before presenting the URL. Delivery independently
	 * checks current access and prepares the authorized viewer bytes.
	 *
	 * @since 1.0.0
	 * @param int    $id      Actual managed file ID.
	 * @param string $version Exact immutable version.
	 * @param string $member  Exact immutable member.
	 * @return string Local controlled viewer URL.
	 */
	public static function vwv_viewer_url( int $id, string $version, string $member ): string {
		return add_query_arg(
			'vwv_viewer',
			'1',
			VWV_Delivery::vwv_url(
				$id,
				array(
					'version' => $version,
					'member'  => $member,
					'inline'  => '1',
				)
			)
		);
	}

	/**
	 * Renders native authorized PDF, image, HTML, audio and video viewers or playlists.
	 *
	 * @since 1.0.0
	 * @param array $ids One through twenty explicitly selected file IDs.
	 * @return string Escaped current-user native viewers or safe denial text.
	 */
	public static function vwv_render( array $ids ) {
		if ( ! $ids || ! array_is_list( $ids ) || count( $ids ) > 20 ) {
			return ''; }
		if ( headers_sent() && ! VWV_Frontend::vwv_response_private() ) {
			return '<p>' . esc_html__( 'The protected viewer is unavailable on this page.', 'vaultweave' ) . '</p>';
		}
		self::vwv_assets();
		if ( ! headers_sent() ) {
			nocache_headers();
		}
		$html = '<section class="vwv-file-services vwv-fs-playlist"><p>' . esc_html__( 'Protected viewing does not prevent saving or recording bytes already delivered to your browser.', 'vaultweave' ) . '</p>';
		foreach ( array_unique( $ids ) as $id ) {
			if ( ! is_int( $id ) || $id < 1 || is_wp_error( self::vwv_permission( $id, array() ) ) ) {
				continue; }
			$source = self::vwv_storage( $id );
			$config = self::vwv_settings( $id );
			$record = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $source ) || is_wp_error( $config ) || is_wp_error( $record ) ) {
				continue; }
			$url     = self::vwv_viewer_url( $id, $source['version'], $source['member']['id'] );
			$element = self::vwv_viewer_element( $source['member']['mime'] );
			$html   .= '<article class="vwv-fs-viewer"><h3>' . esc_html( $record['title'] ) . '</h3>';
			if ( 'audio' === $element || 'video' === $element ) {
				$tag   = 'audio' === $element ? 'audio' : 'video';
				$html .= '<' . $tag . ' controls="controls" controlslist="nodownload" preload="metadata" data-vwv-preview="' . esc_attr( $config['preview_seconds'] ) . '" src="' . esc_url( $url ) . '"></' . $tag . '><output class="vwv-fs-preview-status" aria-live="polite"></output>';
			} elseif ( 'img' === $element ) {
				$html .= '<img src="' . esc_url( $url ) . '" alt="' . esc_attr( $record['title'] ) . '" loading="lazy" />';
			} elseif ( 'iframe' === $element ) {
				$html .= '<iframe title="' . esc_attr( $record['title'] ) . '" src="' . esc_url( $url ) . '" sandbox="" referrerpolicy="no-referrer" loading="lazy"></iframe>';
			} else {
				$html .= '<p>' . esc_html__( 'This file type has no supported native viewer.', 'vaultweave' ) . '</p>';
			}
			if ( '' !== $config['watermark'] ) {
				$html .= '<p class="vwv-fs-watermark">' . esc_html( $config['watermark'] ) . '</p>'; }
			$html .= '</article>';
		}
		return $html . '</section>';
	}

	/**
	 * Parses only bounded positive IDs for the native protected viewer shortcode.
	 *
	 * @since 1.0.0
	 * @param array $attributes Explicit selected file IDs.
	 * @return string Authorized component markup.
	 */
	public static function vwv_shortcode( $attributes ) {
		$attributes = shortcode_atts( array( 'ids' => '' ), is_array( $attributes ) ? $attributes : array(), 'vaultweave_viewer' );
		if ( ! is_string( $attributes['ids'] ) || strlen( $attributes['ids'] ) > 240 || ! preg_match( '/^[1-9][0-9]{0,9}(,[1-9][0-9]{0,9}){0,19}$/D', $attributes['ids'] ) ) {
			return ''; }
		return self::vwv_render( array_map( 'intval', explode( ',', $attributes['ids'] ) ) );
	}
	/**
	 * Verifies authenticated logical bytes without exposing a plaintext path.
	 *
	 * @since 1.0.0
	 * @param int    $id Actual managed file.
	 * @param string $version Exact immutable version or current.
	 * @param string $member Exact member or primary.
	 * @param array  $context Existing sealed Policy context or empty.
	 * @param bool   $diagnose Include detailed storage findings for integrity checks.
	 * @return array|WP_Error Pathless verified logical digest or actual failure.
	 */
	public static function vwv_verify_member( $id, $version = '', $member = '', array $context = array(), bool $diagnose = false ) {
		if ( get_current_user_id() < 1 || is_wp_error( self::vwv_manage( $id ) ) || is_wp_error( self::vwv_permission( $id, $context ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$source = self::vwv_read_storage( $id, $version, $member, $diagnose );
		if ( is_wp_error( $source ) ) {
			return $source;
		}
		$actor    = get_current_user_id();
		$session  = wp_get_session_token();
		$settings = self::vwv_settings( $id );
		$plain    = self::vwv_plaintext( $source, $diagnose );
		if ( is_wp_error( $plain ) ) {
			return $plain;
		}
		try {
			if ( filesize( $plain['path'] ) !== $source['member']['size'] || hash_file( 'sha256', $plain['path'] ) !== $source['member']['sha256'] || self::vwv_storage( $id, $source['version'], $source['member']['id'] ) !== $source || get_current_user_id() !== $actor || wp_get_session_token() !== $session || is_wp_error( self::vwv_manage( $id ) ) || is_wp_error( self::vwv_permission( $id, $context ) ) || self::vwv_settings( $id ) !== $settings ) {
				return self::vwv_error( 'changed' );
			}
			return array(
				'version' => $source['version'],
				'id'      => $source['member']['id'],
				'size'    => $source['member']['size'],
				'sha256'  => $source['member']['sha256'],
				'binding' => $source['binding'],
			);
		} finally {
			if ( $plain['cleanup'] ) {
				self::vwv_release( $plain['cleanup'] );
			}
		}
	}

	/**
	 * Clears one exact worker lease after actual native terminal success.
	 *
	 * Reentry is consumed before fresh checks. Conditional callback retries share
	 * this invocation and perform no binary, provider or native operations.
	 *
	 * @since 1.0.0
	 * @param object $proof Genuine privately finalizing Source child.
	 * @param int    $file Actual protected file.
	 * @param string $version Exact immutable version.
	 * @param string $member Exact immutable member.
	 * @param string $binding Exact logical binding.
	 * @param array  $claim Exact preallocated worker claim.
	 * @param array  $publication Actual completed encryption receipt.
	 * @return array|WP_Error Finalized transformation or retained uncertainty.
	 */
	public static function vwv_finish_storage( object $proof, int $file, string $version, string $member, string $binding, array $claim, array $publication ) {
		$id = spl_object_id( $proof );
		if ( isset( self::$vwv_storage_finishes[ $id ] ) ) {
			return self::vwv_error( 'storage_finalization_used' );
		}
		self::$vwv_storage_finishes[ $id ] = $proof;
		$authority                         = VWV_Source_Runtime::vwv_verify_storage( $proof, $file, $version, $member, $binding, 'finalize' );
		$record                            = VWV_Store::vwv_record( $file );
		$current                           = self::vwv_storage( $file, $version, $member );
		$original                          = is_array( $current ) ? VWV_Vault::vwv_root() . '/' . $current['member']['path'] : '';
		if ( is_wp_error( $authority ) || $authority['claim'] !== $claim || ! is_array( $record ) || ( $record['integration']['file_services']['publication'] ?? null ) !== $publication || array_keys( $publication ) !== array( 'schema', 'claim', 'revision', 'operation', 'version', 'member', 'binding', 'target', 'size', 'sha256', 'phase' ) || 1 !== $publication['schema'] || 'complete' !== $publication['phase'] || 'encrypt' !== $publication['operation'] || $publication['claim'] !== $claim['lease']['claim'] || $publication['revision'] !== $claim['revision'] || $publication['version'] !== $version || $publication['member'] !== $member || $publication['binding'] !== $binding || is_wp_error( $current ) || ! is_array( $current['storage'] ) || $current['storage']['path'] !== $publication['target'] || $current['storage']['size'] !== $publication['size'] || $current['storage']['sha256'] !== $publication['sha256'] || file_exists( $original ) ) {
			return self::vwv_error( 'storage_finalization' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $proof, $file, $record, $claim ) {
				$value     = self::vwv_state( $state );
				$authority = VWV_Policy::vwv_storage_authority_state( $state, $file, $record, $claim, $proof, 'finalize' );
				if ( is_wp_error( $value ) || is_wp_error( $authority ) || $value['lease'] !== $claim['lease'] || $value['revision'] !== $claim['revision'] ) {
					return self::vwv_error( 'storage_finalization_candidate' );
				}
				$value['lease'] = array();
				++$value['revision'];
				$state['file_services'] = $value;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'operation' => 'encrypt',
			'file'      => $file,
			'encrypted' => true,
			'verified'  => true,
		);
	}


	/**
	 * Validates the exact worker diagnostic lease without granting authority.
	 *
	 * @param array $lease Persisted worker lease.
	 * @return bool Whether ordered fields and types are exact.
	 */
	private static function vwv_worker_lease( array $lease ) {
		$authority = $lease['authority'] ?? null;
		return array_keys( $lease ) === array( 'claim', 'actor', 'session', 'operation', 'file', 'binding', 'authority' )
			&& is_string( $lease['claim'] ) && preg_match( '/^[a-f0-9]{32}$/D', $lease['claim'] )
			&& 0 === $lease['actor'] && is_string( $lease['session'] ) && preg_match( '/^[a-f0-9]{64}$/D', $lease['session'] )
			&& 'encrypt' === $lease['operation'] && is_int( $lease['file'] ) && $lease['file'] > 0
			&& is_string( $lease['binding'] ) && preg_match( '/^[a-f0-9]{64}$/D', $lease['binding'] )
			&& is_array( $authority ) && array_keys( $authority ) === array( 'kind', 'principal', 'job_id', 'job_type', 'payload_sha256', 'execution_sha256', 'scope_sha256' )
			&& 'source_storage_v1' === $authority['kind'] && is_int( $authority['principal'] ) && $authority['principal'] > 0
			&& is_int( $authority['job_id'] ) && $authority['job_id'] > 0 && in_array( $authority['job_type'], array( 'source_import', 'source_protection' ), true )
			&& is_string( $authority['payload_sha256'] ) && preg_match( '/^[a-f0-9]{64}$/D', $authority['payload_sha256'] )
			&& is_string( $authority['execution_sha256'] ) && preg_match( '/^[a-f0-9]{64}$/D', $authority['execution_sha256'] )
			&& is_string( $authority['scope_sha256'] ) && preg_match( '/^[a-f0-9]{64}$/D', $authority['scope_sha256'] );
	}
}
