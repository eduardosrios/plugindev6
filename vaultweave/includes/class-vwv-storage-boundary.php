<?php
/**
 * Current native HTTP evidence for the private transformation workspace.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Issues short-lived certificates without changing existing protection rules.
 *
 * @since 1.0.0
 */
final class VWV_Storage_Boundary {

	/**
	 * Main-owned verifier of the actual synchronous Delivery composition.
	 *
	 * @var callable|null
	 */
	private static $vwv_readiness = null;

	/**
	 * Request-local successful certificate and its exact local snapshot.
	 *
	 * @var array
	 */
	private static $vwv_cached = array();

	/**
	 * Installs a trusted verifier, never a request or settings flag.
	 *
	 * The verifier returns a lowercase SHA256 composition generation only when
	 * real Delivery uses the synchronous plaintext lifetime and cleanup contract.
	 * It must not call the certificate resolver recursively. No prior successful
	 * transfer is required. Main owns verifying the actual installed composition.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Returns current generation or WP_Error.
	 */
	public static function vwv_set_readiness( callable $resolver ) {
		self::$vwv_readiness = $resolver;
		self::$vwv_cached    = array();
	}

	/**
	 * Returns a safe failure without disclosing local paths or response bodies.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable internal failure category.
	 * @return WP_Error Explicit unavailable boundary.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_storage_boundary_' . $reason, __( 'The current private storage boundary could not be verified. Existing files and protection rules were preserved.', 'vaultweave' ) );
	}

	/**
	 * Resolves the existing local WordPress filesystem connection.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Direct|WP_Error Actual local connection or failure.
	 */
	private static function vwv_filesystem() {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) || ! function_exists( 'wp_tempnam' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! $wp_filesystem && ! WP_Filesystem() ) {
			return self::vwv_error( 'filesystem' );
		}
		return $wp_filesystem instanceof WP_Filesystem_Direct ? $wp_filesystem : self::vwv_error( 'filesystem' );
	}

	/**
	 * Gets the current implementation generation from the trusted main verifier.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Verified composition generation or unavailable.
	 */
	private static function vwv_generation() {
		if ( ! is_callable( self::$vwv_readiness ) ) {
			return self::vwv_error( 'delivery' );
		}
		$value = call_user_func( self::$vwv_readiness );
		return is_string( $value ) && preg_match( '/^[a-f0-9]{64}$/D', $value ) ? $value : self::vwv_error( 'delivery' );
	}

	/**
	 * Requires a canonical directory and rejects symlinks through its boundary.
	 *
	 * @since 1.0.0
	 * @param string $path Existing directory.
	 * @param string $boundary Existing ancestor or the same directory.
	 * @return bool Whether the actual directory is trusted and contained.
	 */
	private static function vwv_directory( $path, $boundary ) {
		$real = realpath( $path );
		$base = realpath( $boundary );
		if ( false === $real || false === $base || ! is_dir( $real ) || wp_normalize_path( $real ) !== wp_normalize_path( $path ) ) {
			return false;
		}
		$cursor = wp_normalize_path( $real );
		$base   = wp_normalize_path( $base );
		if ( $cursor !== $base && ! str_starts_with( $cursor, trailingslashit( $base ) ) ) {
			return false;
		}
		while ( true ) {
			if ( is_link( $cursor ) ) {
				return false;
			}
			if ( $cursor === $base ) {
				return true;
			}
			$cursor = wp_normalize_path( dirname( $cursor ) );
		}
	}

	/**
	 * Validates a native URL without accepting credentials or alternate origins.
	 *
	 * @since 1.0.0
	 * @param string $url Native configured URL.
	 * @return array|WP_Error Scheme, host and effective port, or failure.
	 */
	private static function vwv_origin( $url ) {
		$parts = is_string( $url ) ? wp_parse_url( $url ) : false;
		if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'] ) || ! in_array( $parts['scheme'], array( 'http', 'https' ), true ) || array_intersect( array_keys( $parts ), array( 'user', 'pass', 'query', 'fragment' ) ) || preg_match( '/[\x00-\x20\x7f\\\\]/', $url ) ) {
			return self::vwv_error( 'origin' );
		}
		$port = $parts['port'] ?? ( 'https' === $parts['scheme'] ? 443 : 80 );
		return array( $parts['scheme'], strtolower( $parts['host'] ), $port );
	}

	/**
	 * Reads the exact bounded local file identity used before cleanup and reuse.
	 *
	 * @since 1.0.0
	 * @param string $path Existing regular file.
	 * @param string $boundary Trusted containing directory.
	 * @param int    $limit Maximum bytes.
	 * @return array|WP_Error Current identity or failure.
	 */
	private static function vwv_file( $path, $boundary, $limit ) {
		clearstatcache( true, $path );
		if ( ! VWV_Vault::vwv_contained( $path, $boundary ) ) {
			return self::vwv_error( 'file' );
		}
		$file = new SplFileInfo( $path );
		$size = $file->getSize();
		if ( $size < 0 || $size > $limit ) {
			return self::vwv_error( 'size' );
		}
		$hash = hash_file( 'sha256', $path );
		if ( ! is_string( $hash ) ) {
			return self::vwv_error( 'hash' );
		}
		return array( wp_normalize_path( $file->getRealPath() ), $file->getInode(), $file->getCTime(), $size, $hash );
	}

	/**
	 * Creates only a new owned workspace or validates its authenticated marker.
	 *
	 * @since 1.0.0
	 * @param WP_Filesystem_Direct $filesystem Actual local connection.
	 * @param string               $root Existing canonical Vault root.
	 * @return string|WP_Error Canonical workspace or failure preserving artifacts.
	 */
	private static function vwv_workspace( $filesystem, $root ) {
		$workspace = $root . '/file-services-workspace';
		$marker    = $workspace . '/.vwv-workspace';
		$site      = self::vwv_installation_site();
		if ( is_wp_error( $site ) ) {
			return $site;
		}
		$binding = hash( 'sha256', wp_json_encode( array( $root, $workspace, $site ) ) );
		$created = false;
		if ( ! $filesystem->exists( $workspace ) ) {
			$created = $filesystem->mkdir( $workspace, FS_CHMOD_DIR );
			if ( ! $created ) {
				return self::vwv_error( 'workspace_create' );
			}
		}
		if ( ! self::vwv_directory( $workspace, $root ) ) {
			return self::vwv_error( 'workspace' );
		}
		if ( $created && ! $filesystem->exists( $marker ) ) {
			$value        = array(
				'schema'  => 1,
				'binding' => $binding,
				'nonce'   => bin2hex( random_bytes( 32 ) ),
			);
			$value['mac'] = hash_hmac( 'sha256', wp_json_encode( $value ), wp_salt( 'auth' ) );
			if ( ! $filesystem->put_contents( $marker, wp_json_encode( $value ), FS_CHMOD_FILE ) ) {
				return self::vwv_error( 'marker_create' );
			}
		}
		$identity = self::vwv_file( $marker, $root, 4096 );
		$value    = is_wp_error( $identity ) ? null : json_decode( $filesystem->get_contents( $marker ), true );
		if ( ! is_array( $value ) || array_keys( $value ) !== array( 'schema', 'binding', 'nonce', 'mac' ) || 1 !== $value['schema'] || $binding !== $value['binding'] || ! is_string( $value['nonce'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $value['nonce'] ) || ! is_string( $value['mac'] ) ) {
			return self::vwv_error( 'marker' );
		}
		$mac = $value['mac'];
		unset( $value['mac'] );
		return hash_equals( hash_hmac( 'sha256', wp_json_encode( $value ), wp_salt( 'auth' ) ), $mac ) ? $workspace : self::vwv_error( 'marker' );
	}

	/**
	 * Resolves the stored installation identity independently of request URLs.
	 *
	 * Native alloptions remains subject to WordPress cache and filter behavior.
	 * Current request mapping and HTTP evidence are verified separately.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Stored native site identity or unavailable boundary.
	 */
	private static function vwv_installation_site() {
		$options = wp_load_alloptions( true );
		if ( ! is_array( $options ) || ! array_key_exists( 'home', $options ) || ! is_string( $options['home'] ) ) {
			return self::vwv_error( 'installation_identity' );
		}
		$site = $options['home'];
		if ( '' === $site ) {
			$site = $options['siteurl'] ?? null;
		}
		if ( ! is_string( $site ) || strlen( $site ) > 2048 || 1 !== preg_match( '//u', $site ) || is_wp_error( self::vwv_origin( $site ) ) ) {
			return self::vwv_error( 'installation_identity' );
		}
		return untrailingslashit( $site ) . '/';
	}

	/**
	 * Snapshots the current local facts without writing or trusting saved flags.
	 *
	 * @since 1.0.0
	 * @param string $workspace Exact owned workspace.
	 * @return array|WP_Error Current configuration and local identities.
	 */
	private static function vwv_snapshot( $workspace ) {
		$root       = wp_normalize_path( realpath( VWV_Vault::vwv_root() ) );
		$content    = wp_normalize_path( realpath( WP_CONTENT_DIR ) );
		$generation = self::vwv_generation();
		$state      = VWV_Admission::vwv_read();
		$site       = home_url( '/' );
		$url        = content_url( '/' );
		$origin     = self::vwv_origin( $site );
		$revision   = is_array( $state ) && ! array_key_exists( 'file_services', $state ) ? 1 : ( is_array( $state['file_services'] ?? null ) ? ( $state['file_services']['revision'] ?? null ) : null );
		if ( is_wp_error( $generation ) || is_wp_error( $origin ) || self::vwv_origin( $url ) !== $origin || ! is_int( $revision ) || $revision < 1 || is_link( WP_CONTENT_DIR ) || ! self::vwv_directory( $root, $content ) || $content . '/vaultweave-private' !== $root || ! self::vwv_directory( $workspace, $root ) ) {
			return self::vwv_error( 'snapshot' );
		}
		$rules = array();
		foreach ( array( '.htaccess', 'file-services-workspace/.htaccess' ) as $relative ) {
			if ( '.htaccess' !== $relative && ! file_exists( $root . '/' . $relative ) ) {
				continue;
			}
			$identity = self::vwv_file( $root . '/' . $relative, $root, 65536 );
			if ( is_wp_error( $identity ) ) {
				return $identity;
			}
			$rules[ $relative ] = $identity;
		}
		ksort( $rules, SORT_STRING );
		$marker = self::vwv_file( $workspace . '/.vwv-workspace', $root, 4096 );
		return is_wp_error( $marker ) ? $marker : array( $root, $content, $site, $url, $revision, $workspace, $marker, $rules, $generation );
	}

	/**
	 * Observes one exact native endpoint without redirects or client credentials.
	 *
	 * @since 1.0.0
	 * @param string $url Same-origin configured native endpoint.
	 * @param string $method GET or HEAD.
	 * @return array|WP_Error Actual status and bounded response body.
	 */
	private static function vwv_http( $url, $method ) {
		$response = wp_remote_request(
			$url,
			array(
				'method'              => $method,
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 4096,
				'sslverify'           => true,
				'cookies'             => array(),
				'headers'             => array( 'Cache-Control' => 'no-store' ),
			)
		);
		if ( is_wp_error( $response ) || wp_remote_retrieve_header( $response, 'location' ) ) {
			return self::vwv_error( 'http' );
		}
		return array( wp_remote_retrieve_response_code( $response ), wp_remote_retrieve_body( $response ) );
	}

	/**
	 * Issues the exact existing File Runtime certificate after real HTTP probes.
	 *
	 * No private certificate or response is persisted. Only the owned nonsecret
	 * public challenge is removed; uncertain private artifacts remain recoverable.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current certificate or explicit unavailable boundary.
	 */
	public static function vwv_certificate() {
		$challenge  = '';
		$owned      = null;
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		try {
			$root = wp_normalize_path( realpath( VWV_Vault::vwv_root() ) );
			if ( is_wp_error( self::vwv_generation() ) || ! $root || is_link( VWV_Vault::vwv_root() ) || ! self::vwv_directory( $root, wp_normalize_path( realpath( WP_CONTENT_DIR ) ) ) ) {
				return self::vwv_error( 'setup' );
			}
			$workspace = self::vwv_workspace( $filesystem, $root );
			if ( is_wp_error( $workspace ) ) {
				return $workspace;
			}
			$snapshot = self::vwv_snapshot( $workspace );
			if ( is_wp_error( $snapshot ) ) {
				return $snapshot;
			}
			if ( self::$vwv_cached && self::$vwv_cached['snapshot'] === $snapshot && self::$vwv_cached['proof']['checked'] <= time() && time() - self::$vwv_cached['proof']['checked'] <= 30 ) {
				return self::$vwv_cached['proof'];
			}
			$challenge = wp_tempnam( 'vwv-boundary-' . bin2hex( random_bytes( 16 ) ), trailingslashit( $snapshot[1] ) );
			$reserved  = is_string( $challenge ) ? self::vwv_file( $challenge, $snapshot[1], 0 ) : self::vwv_error( 'reservation' );
			if ( is_wp_error( $reserved ) || wp_normalize_path( dirname( $challenge ) ) !== $snapshot[1] || ! str_starts_with( basename( $challenge ), 'vwv-boundary-' ) ) {
				return self::vwv_error( 'reservation' );
			}
			$body = 'VaultWeave nonsecret native mapping challenge ' . bin2hex( random_bytes( 32 ) );
			if ( ! $filesystem->put_contents( $challenge, $body, FS_CHMOD_FILE ) ) {
				return self::vwv_error( 'challenge_write' );
			}
			$owned = self::vwv_file( $challenge, $snapshot[1], 4096 );
			if ( is_wp_error( $owned ) || array_slice( $owned, 0, 2 ) !== array_slice( $reserved, 0, 2 ) || hash( 'sha256', $body ) !== $owned[4] ) {
				$owned = null;
				return self::vwv_error( 'challenge_identity' );
			}
			$public_url  = rtrim( $snapshot[3], '/' ) . '/' . rawurlencode( basename( $challenge ) );
			$private_url = rtrim( $snapshot[3], '/' ) . '/vaultweave-private/file-services-workspace/.vwv-workspace';
			if ( self::vwv_origin( $public_url ) !== self::vwv_origin( $snapshot[2] ) || self::vwv_origin( $private_url ) !== self::vwv_origin( $snapshot[2] ) ) {
				return self::vwv_error( 'origin' );
			}
			$get  = self::vwv_http( $public_url, 'GET' );
			$head = self::vwv_http( $public_url, 'HEAD' );
			if ( array( 200, $body ) !== $get || is_wp_error( $head ) || 200 !== $head[0] ) {
				return self::vwv_error( 'mapping' );
			}
			$deny_get  = self::vwv_http( $private_url, 'GET' );
			$deny_head = self::vwv_http( $private_url, 'HEAD' );
			if ( is_wp_error( $deny_get ) || is_wp_error( $deny_head ) || ! in_array( $deny_get[0], array( 403, 404 ), true ) || ! in_array( $deny_head[0], array( 403, 404 ), true ) || str_contains( $deny_get[1], $filesystem->get_contents( $workspace . '/.vwv-workspace' ) ) || self::vwv_file( $challenge, $snapshot[1], 4096 ) !== $owned || self::vwv_snapshot( $workspace ) !== $snapshot ) {
				return self::vwv_error( 'changed_or_public' );
			}
			$rules = array();
			foreach ( $snapshot[7] as $relative => $identity ) {
				$rules[ $relative ] = $identity[4];
			}
			$proof            = array(
				'schema'        => 1,
				'root'          => wp_normalize_path( VWV_Vault::vwv_root() ),
				'realpath'      => $root,
				'site'          => $snapshot[2],
				'configuration' => $snapshot[4],
				'workspace'     => $workspace,
				'marker_sha256' => $snapshot[6][4],
				'rules'         => $rules,
				'checked'       => time(),
				'denial'        => array(
					'url_digest' => hash( 'sha256', $private_url ),
					'get'        => $deny_get[0],
					'head'       => $deny_head[0],
				),
				'evidence'      => hash( 'sha256', wp_json_encode( array( $snapshot, hash( 'sha256', $public_url ), $owned, $get, $head, $deny_get, $deny_head ) ) ),
			);
			self::$vwv_cached = array(
				'snapshot' => $snapshot,
				'proof'    => $proof,
			);
			return $proof;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'observation' );
		} finally {
			if ( is_array( $owned ) && self::vwv_file( $challenge, wp_normalize_path( realpath( WP_CONTENT_DIR ) ), 4096 ) === $owned ) {
				$filesystem->delete( $challenge, false, 'f' );
			}
		}
	}

	/**
	 * Trusted verifier of the actual package Delivery composition.
	 *
	 * @var callable|null
	 */
	private static $vwv_package_readiness = null;

	/**
	 * Installs the main-owned current package implementation verifier.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Returns current lowercase SHA256 generation or WP_Error.
	 */
	public static function vwv_set_package_readiness( callable $resolver ) {
		self::$vwv_package_readiness = $resolver;
	}

	/**
	 * Resolves current package readiness without inferring it from a flag.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Actual reviewed composition generation or failure.
	 */
	private static function vwv_package_generation() {
		if ( ! is_callable( self::$vwv_package_readiness ) ) {
			return self::vwv_error( 'package_delivery' );
		}
		$value = call_user_func( self::$vwv_package_readiness );
		return is_string( $value ) && preg_match( '/^[a-f0-9]{64}$/D', $value ) ? $value : self::vwv_error( 'package_delivery' );
	}

	/**
	 * Creates an owned nonsecret probe using a genuinely exclusive reservation.
	 *
	 * @since 1.0.0
	 * @param WP_Filesystem_Direct $filesystem Native local connection.
	 * @param string               $directory Exact canonical directory.
	 * @param string               $suffix Optional. Exact future payload basename. Default empty.
	 * @return array|WP_Error Internal path, body and exact cleanup identity.
	 */
	private static function vwv_package_probe( $filesystem, $directory, $suffix = '' ) {
		$path = wp_tempnam( 'vwv-package-' . bin2hex( random_bytes( 16 ) ), trailingslashit( $directory ) );
		$zero = is_string( $path ) ? self::vwv_file( $path, $directory, 0 ) : self::vwv_error( 'package_reserve' );
		if ( is_wp_error( $zero ) || wp_normalize_path( dirname( $path ) ) !== $directory || ! str_starts_with( basename( $path ), 'vwv-package-' ) ) {
			return self::vwv_error( 'package_reserve' );
		}
		if ( '' !== $suffix ) {
			$target = $directory . '/' . $suffix;
			if ( $filesystem->exists( $target ) || ! $filesystem->move( $path, $target, false ) ) {
				return self::vwv_error( 'package_reserve' );
			}
			$path = $target;
		}
		$body = 'VaultWeave nonsecret package mapping ' . bin2hex( random_bytes( 32 ) );
		if ( ! $filesystem->put_contents( $path, $body, FS_CHMOD_FILE ) ) {
			return self::vwv_error( 'package_probe' );
		}
		$identity = self::vwv_file( $path, $directory, 4096 );
		if ( is_wp_error( $identity ) || $identity[1] !== $zero[1] || ! hash_equals( $identity[4], hash( 'sha256', $body ) ) ) {
			return self::vwv_error( 'package_probe' );
		}
		return array(
			'path'     => $path,
			'body'     => $body,
			'identity' => $identity,
		);
	}

	/**
	 * Creates only a new exclusive package workspace or verifies its marker.
	 *
	 * Existing empty, foreign or copied-marker directories are never adopted.
	 *
	 * @since 1.0.0
	 * @param WP_Filesystem_Direct $filesystem Native local connection.
	 * @param string               $workspace Exact random package directory.
	 * @param string               $root Canonical Vault root.
	 * @param bool                 $create Whether this is initial preflight.
	 * @param array                $layout Exact future ZIP and staging filenames.
	 * @return true|WP_Error Authenticated owned directory or unavailable.
	 */
	private static function vwv_package_marker( $filesystem, $workspace, $root, $create, array $layout ) {
		$marker  = $workspace . '/.vwv-package';
		$binding = hash( 'sha256', wp_json_encode( array( $root, $workspace, home_url( '/' ), $layout ) ) );
		if ( ! $filesystem->exists( $workspace ) ) {
			if ( ! $create || ! $filesystem->mkdir( $workspace, FS_CHMOD_DIR ) || ! self::vwv_directory( $workspace, $root ) ) {
				return self::vwv_error( 'package_create' );
			}
			$value        = array(
				'schema'  => 1,
				'binding' => $binding,
				'nonce'   => bin2hex( random_bytes( 32 ) ),
			);
			$value['mac'] = hash_hmac( 'sha256', wp_json_encode( $value ), wp_salt( 'auth' ) );
			$reserved     = wp_tempnam( 'vwv-package-marker-' . bin2hex( random_bytes( 16 ) ), trailingslashit( $workspace ) );
			if ( ! is_string( $reserved ) || wp_normalize_path( dirname( $reserved ) ) !== $workspace || is_wp_error( self::vwv_file( $reserved, $workspace, 0 ) ) || ! $filesystem->put_contents( $reserved, wp_json_encode( $value ), FS_CHMOD_FILE ) || ! $filesystem->move( $reserved, $marker, false ) ) {
				return self::vwv_error( 'package_marker_create' );
			}
		}
		$identity = self::vwv_file( $marker, $root, 4096 );
		$value    = is_wp_error( $identity ) ? null : json_decode( $filesystem->get_contents( $marker ), true );
		if ( ! self::vwv_directory( $workspace, $root ) || ! is_array( $value ) || array_keys( $value ) !== array( 'schema', 'binding', 'nonce', 'mac' ) || 1 !== $value['schema'] || $binding !== $value['binding'] || ! is_string( $value['nonce'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $value['nonce'] ) || ! is_string( $value['mac'] ) ) {
			return self::vwv_error( 'package_marker' );
		}
		$mac = $value['mac'];
		unset( $value['mac'] );
		return hash_equals( hash_hmac( 'sha256', wp_json_encode( $value ), wp_salt( 'auth' ) ), $mac ) ? true : self::vwv_error( 'package_marker' );
	}

	/**
	 * Captures exact native mapping, marker, rules and current package generation.
	 *
	 * @since 1.0.0
	 * @param string     $workspace Exact owned directory.
	 * @param array|null $archive Optional. Exact existing archive; null for preflight.
	 * @return array|WP_Error Current local identities or failure.
	 */
	private static function vwv_package_snapshot( $workspace, $archive ) {
		$root       = wp_normalize_path( realpath( VWV_Vault::vwv_root() ) );
		$content    = wp_normalize_path( realpath( WP_CONTENT_DIR ) );
		$generation = self::vwv_package_generation();
		$site       = home_url( '/' );
		$url        = content_url( '/' );
		$origin     = self::vwv_origin( $site );
		$state      = VWV_Admission::vwv_read();
		$config     = is_array( $state ) && ! array_key_exists( 'file_services', $state ) ? 1 : ( $state['file_services']['revision'] ?? null );
		if ( is_wp_error( $generation ) || is_wp_error( $origin ) || self::vwv_origin( $url ) !== $origin || ! is_int( $config ) || $config < 1 || is_link( WP_CONTENT_DIR ) || $root !== $content . '/vaultweave-private' || ! self::vwv_directory( $root, $content ) || ! self::vwv_directory( $workspace, $root ) || ! preg_match( '#^' . preg_quote( $root, '#' ) . '/packages/[a-f0-9]{32}$#D', $workspace ) ) {
			return self::vwv_error( 'package_snapshot' );
		}
		$rules = array();
		foreach ( array( $content, $root, $root . '/packages', $workspace ) as $directory ) {
			foreach ( array( '.htaccess', 'web.config' ) as $name ) {
				$path = $directory . '/' . $name;
				if ( ! file_exists( $path ) && ! is_link( $path ) ) {
					if ( $root === $directory && '.htaccess' === $name ) {
						return self::vwv_error( 'package_rules' );
					}
					$rules[ $path ] = null;
					continue;
				}
				$identity = self::vwv_file( $path, $content, 65536 );
				if ( is_wp_error( $identity ) ) {
					return $identity;
				}
				$rules[ $path ] = $identity;
			}
		}
		$marker = self::vwv_file( $workspace . '/.vwv-package', $root, 4096 );
		$bytes  = null;
		if ( null !== $archive ) {
			$path = is_string( $archive['path'] ?? null ) ? $root . '/' . $archive['path'] : '';
			if ( dirname( $path ) !== $workspace || ! preg_match( '/^[a-f0-9]{32}\.zip$/D', basename( $path ) ) || ! is_int( $archive['size'] ?? null ) || $archive['size'] < 1 || $archive['size'] > 269484032 || ! is_string( $archive['sha256'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $archive['sha256'] ) ) {
				return self::vwv_error( 'package_archive' );
			}
			$bytes = self::vwv_file( $path, $root, 269484032 );
			if ( is_wp_error( $bytes ) || $bytes[3] !== $archive['size'] || ! hash_equals( $bytes[4], $archive['sha256'] ) ) {
				return self::vwv_error( 'package_archive' );
			}
		}
		return is_wp_error( $marker ) ? $marker : array(
			'root'          => $root,
			'content'       => $content,
			'site'          => $site,
			'url'           => $url,
			'configuration' => $config,
			'workspace'     => $workspace,
			'marker'        => $marker,
			'rules'         => $rules,
			'generation'    => $generation,
			'archive'       => $bytes,
		);
	}

	/**
	 * Certifies package staging and an optional exact archive with real HTTP.
	 *
	 * Initial calls exclusively create the requested random workspace. Private
	 * artifacts survive uncertain outcomes. Only exact owned nonsecret probes
	 * are removed, after identity and containment verification.
	 *
	 * @since 1.0.0
	 * @param string     $workspace Canonical random package workspace.
	 * @param array|null $archive Optional. Existing archive descriptor; null before payload.
	 * @param array      $layout Optional. Required exact filenames for initial preflight. Default empty.
	 * @return array|WP_Error Private current certificate or explicit unavailable.
	 */
	public static function vwv_package_certificate( $workspace, $archive = null, array $layout = array() ) {
		$owned      = array();
		$deadline   = microtime( true ) + 30;
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		try {
			$root = wp_normalize_path( realpath( VWV_Vault::vwv_root() ) );
			if ( ! is_string( $workspace ) || ( null !== $archive && ! is_array( $archive ) ) || is_wp_error( self::vwv_package_generation() ) || ! $root || is_link( VWV_Vault::vwv_root() ) || ! self::vwv_directory( $root, wp_normalize_path( realpath( WP_CONTENT_DIR ) ) ) || ! self::vwv_directory( $root . '/packages', $root ) || ! preg_match( '#^' . preg_quote( $root, '#' ) . '/packages/[a-f0-9]{32}$#D', $workspace ) ) {
				return self::vwv_error( 'package_setup' );
			}

			if ( null !== $archive ) {
				$layout = array(
					'zip'     => basename( $archive['path'] ?? '' ),
					'members' => array_column( $archive['outputs'] ?? array(), 'id' ),
				);
			}
			if ( array_keys( $layout ) !== array( 'zip', 'members' ) || ! is_string( $layout['zip'] ) || ! preg_match( '/^[a-f0-9]{32}\.zip$/D', $layout['zip'] ) || ! is_array( $layout['members'] ) || ! array_is_list( $layout['members'] ) || ! $layout['members'] || count( $layout['members'] ) > 100 || count( array_unique( $layout['members'], SORT_REGULAR ) ) !== count( $layout['members'] ) ) {
				return self::vwv_error( 'package_layout' );
			}
			foreach ( $layout['members'] as $member ) {
				if ( ! is_string( $member ) || ! preg_match( '/^[a-f0-9]{24}$/D', $member ) ) {
					return self::vwv_error( 'package_layout' );
				}
			}
			$marker = self::vwv_package_marker( $filesystem, $workspace, $root, null === $archive, $layout );
			if ( is_wp_error( $marker ) ) {
				return $marker;
			}
			$snapshot = self::vwv_package_snapshot( $workspace, $archive );
			if ( is_wp_error( $snapshot ) ) {
				return $snapshot;
			}
			$public = self::vwv_package_probe( $filesystem, $snapshot['content'] );
			if ( is_wp_error( $public ) ) {
				return $public;
			}
			$owned[] = $public;
			$mapping = rtrim( $snapshot['url'], '/' ) . '/' . rawurlencode( basename( $public['path'] ) );
			$get     = self::vwv_package_http( $mapping, 'GET', $deadline );
			$head    = self::vwv_package_http( $mapping, 'HEAD', $deadline );
			if ( array( 200, $public['body'] ) !== $get || is_wp_error( $head ) || 200 !== $head[0] ) {
				return self::vwv_error( 'package_mapping' );
			}
			$paths    = array( $workspace . '/.vwv-package' );
			$payloads = array_merge(
				array_map(
					static function ( $id ) {
						return $id . '.bin';
					},
					$layout['members']
				),
				array( $layout['zip'] )
			);
			foreach ( $payloads as $name ) {
				if ( null === $archive ) {
					$probe = self::vwv_package_probe( $filesystem, $workspace, $name );
					if ( is_wp_error( $probe ) ) {
						return $probe;
					}
					$owned[] = $probe;
				}
				$paths[] = $workspace . '/' . $name;
			}
			if ( null === $archive ) {
				$probe = self::vwv_package_probe( $filesystem, $workspace, '.vwv-package-state' );
				if ( is_wp_error( $probe ) ) {
					return $probe;
				}
				$owned[] = $probe;
			}
			if ( null === $archive || file_exists( $workspace . '/.vwv-package-state' ) ) {
				$paths[] = $workspace . '/.vwv-package-state';
			}
			$denials = array();
			foreach ( $paths as $path ) {
				$relative = substr( $path, strlen( $snapshot['content'] ) + 1 );
				$url      = rtrim( $snapshot['url'], '/' ) . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $relative ) ) );
				$input    = new SplFileObject( $path, 'rb' );
				$sample   = $input->getSize() > 0 ? $input->fread( min( 64, $input->getSize() ) ) : '';
				$get      = self::vwv_package_http( $url, 'GET', $deadline );
				$head     = self::vwv_package_http( $url, 'HEAD', $deadline );
				if ( is_wp_error( $get ) || is_wp_error( $head ) || ! in_array( $get[0], array( 403, 404 ), true ) || ! in_array( $head[0], array( 403, 404 ), true ) || ( is_string( $sample ) && '' !== $sample && str_contains( $get[1], $sample ) ) ) {
					return self::vwv_error( 'package_public' );
				}
				$denials[] = array(
					'url_digest' => hash( 'sha256', $url ),
					'get'        => $get[0],
					'head'       => $head[0],
				);
			}
			foreach ( $owned as $probe ) {
				if ( self::vwv_file( $probe['path'], dirname( $probe['path'] ), 4096 ) !== $probe['identity'] ) {
					return self::vwv_error( 'package_probe_changed' );
				}
			}
			if ( self::vwv_package_snapshot( $workspace, $archive ) !== $snapshot || true !== self::vwv_package_marker( $filesystem, $workspace, $root, false, $layout ) ) {
				return self::vwv_error( 'package_changed' );
			}
			return array(
				'schema'         => 1,
				'workspace'      => $workspace,
				'generation'     => $snapshot['generation'],
				'checked'        => time(),
				'archive_sha256' => null === $archive ? '' : $archive['sha256'],
				'snapshot'       => hash( 'sha256', wp_json_encode( $snapshot ) ),
				'denials'        => $denials,
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'package_observation' );
		} finally {
			foreach ( $owned as $probe ) {
				self::vwv_package_cleanup( $filesystem, $probe );
			}
		}
	}

	/**
	 * Removes only an unchanged owned nonsecret probe, preserving uncertainty.
	 *
	 * @since 1.0.0
	 * @param WP_Filesystem_Direct $filesystem Actual native connection.
	 * @param array                $probe Exact initial path and identity.
	 * @return bool Whether this owned probe was safely removed.
	 */
	private static function vwv_package_cleanup( $filesystem, array $probe ) {
		try {
			return self::vwv_file( $probe['path'], dirname( $probe['path'] ), 4096 ) === $probe['identity'] && $filesystem->delete( $probe['path'], false, 'f' );
		} catch ( Throwable $error ) {
			return false;
		}
	}

	/**
	 * Observes exact package URLs within one cooperative thirty-second budget.
	 *
	 * @since 1.0.0
	 * @param string $url Same-origin native URL.
	 * @param string $method GET or HEAD.
	 * @param float  $deadline Monotonic request-local wall-clock deadline.
	 * @return array|WP_Error Bounded status/body or unavailable.
	 */
	private static function vwv_package_http( $url, $method, $deadline ) {
		$remaining = $deadline - microtime( true );
		if ( $remaining <= 0 ) {
			return self::vwv_error( 'package_deadline' );
		}
		$response = wp_remote_request(
			$url,
			array(
				'method'              => $method,
				'timeout'             => min( 5, $remaining ),
				'redirection'         => 0,
				'limit_response_size' => 4096,
				'sslverify'           => true,
				'cookies'             => array(),
				'headers'             => array( 'Cache-Control' => 'no-store' ),
			)
		);
		if ( is_wp_error( $response ) || microtime( true ) > $deadline || wp_remote_retrieve_header( $response, 'location' ) ) {
			return self::vwv_error( 'package_http' );
		}
		return array( wp_remote_retrieve_response_code( $response ), wp_remote_retrieve_body( $response ) );
	}
	/**
	 * Validates existing local package ownership without HTTP or byte authority.
	 *
	 * @since 1.0.0
	 * @param string $workspace Exact existing native workspace.
	 * @param array  $layout Exact original generated names.
	 * @return array|WP_Error Source-independent ownership digests.
	 */
	public static function vwv_package_ownership( $workspace, array $layout ) {
		try {
			$root = wp_normalize_path( realpath( VWV_Vault::vwv_root() ) );
			if ( ! is_string( $workspace ) || ! $root || ! preg_match( '#^' . preg_quote( $root, '#' ) . '/packages/[a-f0-9]{32}$#D', $workspace ) || ! self::vwv_directory( $workspace, $root ) || array_keys( $layout ) !== array( 'zip', 'members' ) || ! is_string( $layout['zip'] ) || ! preg_match( '/^[a-f0-9]{32}\.zip$/D', $layout['zip'] ) || ! is_array( $layout['members'] ) || ! array_is_list( $layout['members'] ) || ! $layout['members'] || count( $layout['members'] ) > 100 || count( array_unique( $layout['members'], SORT_REGULAR ) ) !== count( $layout['members'] ) ) {
				return self::vwv_error( 'package_ownership' );
			}
			foreach ( $layout['members'] as $member ) {
				if ( ! is_string( $member ) || ! preg_match( '/^[a-f0-9]{24}$/D', $member ) ) {
					return self::vwv_error( 'package_ownership' );
				}
			}
			$filesystem = self::vwv_filesystem();
			if ( is_wp_error( $filesystem ) || true !== self::vwv_package_marker( $filesystem, $workspace, $root, false, $layout ) ) {
				return self::vwv_error( 'package_ownership' );
			}
			$marker = self::vwv_file( $workspace . '/.vwv-package', $workspace, 4096 );
			return is_wp_error( $marker ) ? $marker : array(
				'schema'           => 1,
				'root_digest'      => hash( 'sha256', $root ),
				'workspace_digest' => hash( 'sha256', $workspace ),
				'site_digest'      => hash( 'sha256', home_url( '/' ) ),
				'marker_sha256'    => $marker[4],
				'layout_digest'    => hash( 'sha256', wp_json_encode( $layout ) ),
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'package_ownership' );
		}
	}
}
