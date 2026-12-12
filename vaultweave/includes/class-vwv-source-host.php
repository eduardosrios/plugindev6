<?php
/**
 * Trusted native source catalog, mapping observations and existing admin views.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes existing engines without accepting browser filesystem authority.
 *
 * @since 1.0.0
 */
final class VWV_Source_Host {

	/**
	 * Main-installed definitions, native mapping, rollout, writers and resolver.
	 *
	 * @var array
	 */
	private static $vwv_bridge = array();

	/**
	 * Shipped mapping callback that accepts Host's immediate rollout observation.
	 *
	 * @var Closure|null
	 */
	private static $vwv_observed_mapping = null;

	/**
	 * Whether actual registration has completed in this request.
	 *
	 * @var bool
	 */
	private static $vwv_registered = false;

	/**
	 * Current request mapping receipts, never persisted or exported.
	 *
	 * @var array
	 */
	private static $vwv_proofs = array();

	/**
	 * Returns a safe unavailable result without paths or native response bodies.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable failure category.
	 * @return WP_Error
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_source_host_' . $reason, __( 'This source is unavailable until its current server mapping, configuration and safe worker boundary are verified. Existing originals and protection were preserved.', 'vaultweave' ) );
	}

	/**
	 * Installs genuine main-owned native verifiers before registration.
	 *
	 * Definitions return generation, Media steward/policy and approved roots.
	 * Mapping returns the exact Runtime binding, checked/evidence/rollout and
	 * canonical anchor_root/anchor_url/root_url; private roots require denial.
	 * Writers verifies an already held whole-operation original-writer barrier.
	 * These callbacks are server composition, never request input or saved flags.
	 *
	 * @since 1.0.0
	 * @param callable      $definitions Current server definitions.
	 * @param callable      $mapping Actual current native mapping verifier.
	 * @param callable      $readiness Actual completed native rollout verifier.
	 * @param callable|null $writers Actual held original-writer barrier verifier.
	 * @param callable|null $external Existing exact Remote Imports resolver.
	 * @param Closure|null  $observed_mapping Shipped mapping using the immediate Host rollout.
	 * @return true|WP_Error
	 */
	public static function vwv_set_bridge( callable $definitions, callable $mapping, callable $readiness, ?callable $writers = null, ?callable $external = null, ?Closure $observed_mapping = null ) {
		if ( self::$vwv_registered ) {
			return self::vwv_error( 'registered' );
		}
		self::$vwv_bridge           = array( $definitions, $mapping, $readiness, $writers, $external );
		self::$vwv_observed_mapping = $observed_mapping;
		self::$vwv_proofs           = array();
		return true;
	}

	/**
	 * Adds the exact Remote resolver without replacing native source authority.
	 *
	 * Existing definitions, mapping, rollout, writers and request proofs remain
	 * unchanged. An occupied different resolver requires explicit composition.
	 *
	 * @since 1.0.0
	 * @param callable $external Trusted exact external Imports context resolver.
	 * @return true|WP_Error Actual installation or an unchanged conflict.
	 */
	public static function vwv_set_external( callable $external ) {
		if ( self::$vwv_registered ) {
			return self::vwv_error( 'registered' );
		}
		if ( array_keys( self::$vwv_bridge ) !== range( 0, 4 ) || ! is_callable( self::$vwv_bridge[0] ) || ! is_callable( self::$vwv_bridge[1] ) || ! is_callable( self::$vwv_bridge[2] ) || ( null !== self::$vwv_bridge[3] && ! is_callable( self::$vwv_bridge[3] ) ) ) {
			return self::vwv_error( 'bridge' );
		}
		if ( null !== self::$vwv_bridge[4] && self::$vwv_bridge[4] !== $external ) {
			return self::vwv_error( 'external' );
		}
		self::$vwv_bridge[4] = $external;
		return true;
	}

	/**
	 * Registers actual existing handlers and scoped native admin composition.
	 *
	 * Registration alone never proves mapping, drain or protected bytes.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return true;
		}
		$result = VWV_Source_Runtime::vwv_set_fence_readiness( array( __CLASS__, 'vwv_readiness' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		VWV_Source_Runtime::vwv_set_bridge( array( __CLASS__, 'vwv_roots' ), array( __CLASS__, 'vwv_certificate' ), array( 'VWV_Source_Runtime', 'vwv_fence_evidence' ), self::$vwv_bridge[4] ?? null );
		$result = VWV_Source_Runtime::vwv_register();
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		VWV_Source_UI::vwv_register();
		VWV_Source_Upload::vwv_register();
		VWV_Protection::vwv_register();
		add_action( 'vwv_admin_sources', array( __CLASS__, 'vwv_render_files' ) );
		add_action( 'vwv_admin_transfer', array( __CLASS__, 'vwv_render_transfer' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_warning' ) );
		self::$vwv_registered = true;
		return true;
	}

	/**
	 * Validates a lowercase immutable digest.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @param int   $length Required hexadecimal length.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length = 64 ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value );
	}

	/**
	 * Requires an exact existing canonical directory without linked ancestors.
	 *
	 * @since 1.0.0
	 * @param mixed $path Server-approved local directory.
	 * @return string|WP_Error
	 */
	private static function vwv_directory( $path ) {
		if ( ! is_string( $path ) || '' === $path || strlen( $path ) > 4096 || str_contains( $path, '://' ) || preg_match( '/[\x00-\x1f\x7f]/', $path ) || is_link( $path ) ) {
			return self::vwv_error( 'directory' );
		}
		$real = realpath( $path );
		if ( false === $real || ! is_dir( $real ) || wp_normalize_path( $real ) !== untrailingslashit( wp_normalize_path( $path ) ) || dirname( $real ) === $real ) {
			return self::vwv_error( 'directory' );
		}
		$cursor = $real;
		while ( dirname( $cursor ) !== $cursor ) {
			if ( is_link( $cursor ) ) {
				return self::vwv_error( 'directory' );
			}
			$cursor = dirname( $cursor );
		}
		return wp_normalize_path( $real );
	}

	/**
	 * Recognizes an absent native Media directory without creating a source.
	 *
	 * Only one missing child below an existing canonical unlinked parent is
	 * accepted. Invalid, linked or inaccessible locations remain unavailable.
	 *
	 * @since 1.0.0
	 * @param mixed $path Native uploads directory candidate.
	 * @return bool Whether the directory is genuinely absent at a canonical path.
	 */
	private static function vwv_absent_media_directory( $path ) {
		if ( ! is_string( $path ) || '' === $path || strlen( $path ) > 4096 || str_contains( $path, '://' ) || preg_match( '/[\x00-\x1f\x7f]/', $path ) || file_exists( $path ) || is_link( $path ) ) {
			return false;
		}
		$path   = untrailingslashit( wp_normalize_path( $path ) );
		$parent = self::vwv_directory( dirname( $path ) );
		return ! is_wp_error( $parent ) && $path === $parent . '/' . basename( $path );
	}

	/**
	 * Requires a bounded native directory URL without alternate origin or query.
	 *
	 * @since 1.0.0
	 * @param mixed $url Exact configured native directory URL.
	 * @return string|WP_Error
	 */
	private static function vwv_url( $url ) {
		$parts = is_string( $url ) ? wp_parse_url( $url ) : false;
		$home  = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $parts ) || ! is_array( $home ) || strlen( $url ) > 2048 || preg_match( '/[\x00-\x20\x7f\\\\]/', $url ) || array_intersect( array_keys( $parts ), array( 'user', 'pass', 'query', 'fragment' ) ) || ! in_array( $parts['scheme'] ?? '', array( 'https', 'http' ), true ) || ( $parts['scheme'] ?? null ) !== ( $home['scheme'] ?? null ) || strtolower( $parts['host'] ?? '' ) !== strtolower( $home['host'] ?? '' ) || ( $parts['port'] ?? ( 'https' === $parts['scheme'] ? 443 : 80 ) ) !== ( $home['port'] ?? ( 'https' === ( $home['scheme'] ?? '' ) ? 443 : 80 ) ) ) {
			return self::vwv_error( 'url' );
		}
		foreach ( explode( '/', $parts['path'] ?? '' ) as $part ) {
			$decoded = rawurldecode( $part );
			if ( in_array( $decoded, array( '.', '..' ), true ) || str_contains( $decoded, '/' ) || str_contains( $decoded, '\\' ) || preg_match( '/[\x00-\x1f\x7f]/', $decoded ) ) {
				return self::vwv_error( 'url' );
			}
		}
		return untrailingslashit( $url );
	}

	/**
	 * Gets current server definitions and derives stable native Media identity.
	 *
	 * @since 1.0.0
	 * @param int $actor Actual current actor or genuine background subject.
	 * @return array|WP_Error
	 */
	public static function vwv_roots( $actor ) {
		if ( ! is_int( $actor ) || $actor < 0 || ( $actor && ! get_userdata( $actor ) ) || ! is_callable( self::$vwv_bridge[0] ?? null ) ) {
			return self::vwv_error( 'definitions' );
		}
		try {
			$value = call_user_func( self::$vwv_bridge[0] );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'definitions' );
		}
		if ( ! is_array( $value ) || array_diff( array_keys( $value ), array( 'generation', 'media', 'roots' ) ) || ! self::vwv_hex( $value['generation'] ?? null ) || ! is_array( $value['media'] ?? null ) || array_diff( array_keys( $value['media'] ), array( 'owner', 'policy' ) ) || ! is_array( $value['roots'] ?? null ) || count( $value['roots'] ) > 20 || isset( $value['roots']['media'] ) ) {
			return self::vwv_error( 'definitions' );
		}
		$upload = wp_get_upload_dir();
		if ( ! empty( $upload['error'] ) ) {
			return self::vwv_error( 'uploads' );
		}
		$media = array(
			'label'      => __( 'Media Library', 'vaultweave' ),
			'root'       => $upload['basedir'] ?? '',
			'base_url'   => $upload['baseurl'] ?? '',
			'owner'      => $value['media']['owner'] ?? null,
			'policy'     => $value['media']['policy'] ?? null,
			'protection' => true,
			'imports'    => false,
			'pull'       => false,
		);
		$roots = array( 'media' => $media ) + $value['roots'];
		$seen  = array();
		foreach ( $roots as $selector => &$root ) {
			if ( ! is_string( $selector ) || ! preg_match( '/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D', $selector ) || ! is_array( $root ) || array_diff( array_keys( $root ), array( 'label', 'root', 'base_url', 'owner', 'policy', 'protection', 'imports', 'pull', 'private' ) ) || ! is_string( $root['label'] ?? null ) || '' === $root['label'] || strlen( $root['label'] ) > 160 || sanitize_text_field( $root['label'] ) !== $root['label'] || wp_check_invalid_utf8( $root['label'] ) !== $root['label'] || ! is_int( $root['owner'] ?? null ) || $root['owner'] < 1 || ! get_userdata( $root['owner'] ) || ! is_array( $root['policy'] ?? null ) || is_wp_error( VWV_Policy::vwv_validate( $root['policy'] ) ) ) {
				return self::vwv_error( 'definition' );
			}
			foreach ( array( 'protection', 'imports', 'pull' ) as $flag ) {
				if ( ! is_bool( $root[ $flag ] ?? null ) ) {
					return self::vwv_error( 'definition' );
				}
			}
			if ( isset( $root['private'] ) && ! is_bool( $root['private'] ) ) {
				return self::vwv_error( 'definition' );
			}
			$directory = self::vwv_directory( $root['root'] ?? null );
			$url       = self::vwv_url( $root['base_url'] ?? null );
			if ( 'media' === $selector && is_wp_error( $directory ) && ! is_wp_error( $url ) && self::vwv_absent_media_directory( $root['root'] ?? null ) ) {
				unset( $roots[ $selector ] );
				continue;
			}
			if ( is_wp_error( $directory ) || is_wp_error( $url ) || isset( $seen[ strtolower( $directory ) ] ) || isset( $seen[ $url ] ) ) {
				return self::vwv_error( 'definition' );
			}
			if ( 'media' !== $selector ) {
				foreach ( array( ABSPATH, WP_CONTENT_DIR, $upload['basedir'] ) as $protected ) {
					$actual = realpath( $protected );
					if ( false !== $actual && ( strtolower( wp_normalize_path( $actual ) ) === strtolower( $directory ) || str_starts_with( strtolower( wp_normalize_path( $actual ) ), strtolower( trailingslashit( $directory ) ) ) ) ) {
						return self::vwv_error( 'definition' );
					}
				}
			}
			$root['root']                     = $directory;
			$root['base_url']                 = $url;
			$root['revision']                 = substr( VWV_Source_Runtime::vwv_digest( array( $value['generation'], $selector, array_diff_key( $root, array( 'label' => true ) ) ) ), 0, 32 );
			$seen[ $url ]                     = true;
			$seen[ strtolower( $directory ) ] = true;
			if ( 'media' === $selector && $actor ) {
				$root['owner'] = $actor;
			}
		}
		unset( $root );
		return $roots;
	}

	/**
	 * Gets genuine current rollout evidence without inferring readiness locally.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error
	 */
	public static function vwv_readiness() {
		try {
			$value = is_callable( self::$vwv_bridge[2] ?? null ) ? call_user_func( self::$vwv_bridge[2] ) : null;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'readiness' );
		}
		return self::vwv_hex( $value ) ? $value : self::vwv_error( 'readiness' );
	}

	/**
	 * Checks a new or existing bounded regular-file identity without path escape.
	 *
	 * @since 1.0.0
	 * @param string $path Exact local file.
	 * @param string $root Canonical containing root.
	 * @param int    $limit Maximum file bytes.
	 * @return array|WP_Error
	 */
	private static function vwv_file( $path, $root, $limit = 4096 ) {
		clearstatcache( true, $path );
		if ( ! VWV_Vault::vwv_contained( $path, $root ) ) {
			return self::vwv_error( 'file' );
		}
		$file = new SplFileInfo( $path );
		$size = $file->getSize();
		$hash = $size >= 0 && $size <= $limit ? hash_file( 'sha256', $path ) : false;
		return is_string( $hash ) ? array( wp_normalize_path( $file->getRealPath() ), $file->getInode(), $file->getCTime(), $size, $hash ) : self::vwv_error( 'file' );
	}

	/**
	 * Captures applicable local override identities; main owns Apache config proof.
	 *
	 * @since 1.0.0
	 * @param string $directory Current canonical directory.
	 * @return array|WP_Error
	 */
	private static function vwv_rules( $directory ) {
		$result = array();
		for ( $depth = 0; $depth < 64; ++$depth ) {
			$path = trailingslashit( $directory ) . '.htaccess';
			if ( file_exists( $path ) || is_link( $path ) ) {
				$identity = self::vwv_file( $path, $directory, 65536 );
				if ( is_wp_error( $identity ) ) {
					return $identity;
				}
				$result[ $path ] = $identity;
			}
			if ( wp_normalize_path( dirname( $directory ) ) === $directory ) {
				return $result;
			}
			$directory = wp_normalize_path( dirname( $directory ) );
		}
		return self::vwv_error( 'rules' );
	}

	/**
	 * Validates the exact trusted native relationship before and after probes.
	 *
	 * @since 1.0.0
	 * @param string $kind Existing mapping or private kind.
	 * @param array  $binding Exact Runtime binding.
	 * @param array  $config Private current definition.
	 * @return array|WP_Error
	 */
	private static function vwv_mapping( $kind, array $binding, array $config ) {
		$rollout = self::vwv_readiness();
		if ( is_wp_error( $rollout ) || ! is_callable( self::$vwv_bridge[1] ?? null ) ) {
			return self::vwv_error( 'mapping' );
		}
		$value = null === self::$vwv_observed_mapping
			? call_user_func( self::$vwv_bridge[1], $kind, $binding, $config )
			: ( self::$vwv_observed_mapping )( $kind, $binding, $config, $rollout );
		if ( ! is_array( $value ) || array_intersect_key( $value, $binding ) !== $binding || ! is_int( $value['checked'] ?? null ) || $value['checked'] > time() || $value['checked'] < time() - 300 || ! self::vwv_hex( $value['evidence'] ?? null ) || ( $value['rollout'] ?? null ) !== $rollout ) {
			return self::vwv_error( 'mapping' );
		}
		$anchor = self::vwv_directory( $value['anchor_root'] ?? null );
		$url    = self::vwv_url( $value['anchor_url'] ?? null );
		$root   = self::vwv_directory( $config['root'] ?? null );
		$target = self::vwv_url( $value['root_url'] ?? null );
		if ( is_wp_error( $anchor ) || is_wp_error( $url ) || is_wp_error( $root ) || is_wp_error( $target ) || ( 'mapping' === $kind && self::vwv_url( $config['base_url'] ?? null ) !== $target ) ) {
			return self::vwv_error( 'mapping' );
		}
		if ( $root === $anchor || str_starts_with( $root, trailingslashit( $anchor ) ) ) {
			$relative = ltrim( substr( $root, strlen( $anchor ) ), '/' );
			$expected = $url . ( '' === $relative ? '' : '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $relative ) ) ) );
			if ( $target !== $expected ) {
				return self::vwv_error( 'mapping' );
			}
		}
		$rules = array( self::vwv_rules( $root ), self::vwv_rules( $anchor ) );
		if ( is_wp_error( $rules[0] ) || is_wp_error( $rules[1] ) ) {
			return self::vwv_error( 'rules' );
		}
		$choices = VWV_Source_UI::vwv_configuration();
		$roots   = self::vwv_roots( get_current_user_id() );
		if ( is_wp_error( $choices ) || is_wp_error( $roots ) ) {
			return self::vwv_error( 'changed' );
		}
		$current = $roots[ $binding['selector'] ] ?? null;
		if ( is_array( $current ) ) {
			$choice = $choices['roots'][ $binding['selector'] ] ?? array();
			if ( $choices['revision'] !== $binding['configuration'] || true !== ( $choice['enabled'] ?? false ) || ( $choice['revision'] ?? null ) !== $current['revision'] || $current['revision'] !== $config['revision'] || $current['root'] !== $root || ( $config['base_url'] ?? '' ) !== $current['base_url'] || $current['policy'] !== $config['policy'] || ( 'media' !== $binding['selector'] && $current['owner'] !== $config['owner'] ) ) {
				return self::vwv_error( 'changed' );
			}
		} elseif ( 'private' !== $kind || ! is_callable( self::$vwv_bridge[4] ?? null ) ) {
			return self::vwv_error( 'changed' );
		}
		$marker = array();
		if ( 'private' === $kind ) {
			$relative = $value['denial'] ?? null;
			if ( ! is_string( $relative ) || '' === $relative || strlen( $relative ) > 512 || preg_match( '/[\\\\\x00-\x20\x7f?#%:]/', $relative ) || array_intersect( explode( '/', $relative ), array( '', '.', '..' ) ) ) {
				return self::vwv_error( 'denial' );
			}
			$marker = self::vwv_file( $root . '/' . $relative, $root );
			if ( is_wp_error( $marker ) || $marker[3] < 1 ) {
				return self::vwv_error( 'denial' );
			}
		}
		unset( $value['checked'] );
		return array( $value, $root, $anchor, $url, $target, $rules, $choices, $marker );
	}

	/**
	 * Observes bounded actual native HTTP without redirects or client credentials.
	 *
	 * @since 1.0.0
	 * @param string $url Verified same-origin native URL.
	 * @param string $method GET or HEAD.
	 * @return array|WP_Error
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
	 * Issues the existing Runtime certificate from actual bounded native probes.
	 *
	 * Main's callback must attest the current real root/Alias/override relation.
	 * An anchor challenge alone cannot prove an unrelated directory's mapping.
	 * No source rule is changed and no private source is made publicly readable.
	 *
	 * @since 1.0.0
	 * @param string $kind Mapping or private.
	 * @param array  $binding Exact Runtime certificate binding.
	 * @param array  $config Current private approved definition.
	 * @return array|WP_Error
	 */
	public static function vwv_certificate( $kind, array $binding, array $config ) {
		$path   = '';
		$owned  = null;
		$handle = null;
		$root   = '';
		try {
			$expected = array(
				'kind'            => $kind,
				'selector'        => $binding['selector'] ?? null,
				'revision'        => $config['revision'] ?? null,
				'root_digest'     => VWV_Source_Runtime::vwv_digest( $config['root'] ?? '' ),
				'base_url_digest' => VWV_Source_Runtime::vwv_digest( $config['base_url'] ?? '' ),
				'configuration'   => $binding['configuration'] ?? null,
			);
			if ( ! in_array( $kind, array( 'mapping', 'private' ), true ) || $binding !== $expected || ! is_string( $binding['selector'] ) || ! self::vwv_hex( $binding['revision'], 32 ) || ! is_int( $binding['configuration'] ) || $binding['configuration'] < 0 ) {
				return self::vwv_error( 'binding' );
			}
			$before = self::vwv_mapping( $kind, $binding, $config );
			if ( is_wp_error( $before ) ) {
				return $before;
			}
			$key = VWV_Source_Runtime::vwv_digest( array( $binding, $before ) );
			if ( isset( self::$vwv_proofs[ $key ] ) && self::$vwv_proofs[ $key ]['checked'] >= time() - 30 ) {
				return self::$vwv_proofs[ $key ];
			}
			if ( count( self::$vwv_proofs ) >= 32 ) {
				return self::vwv_error( 'capacity' );
			}
			$root   = $before[2];
			$path   = $root . '/vwv-source-probe-' . bin2hex( random_bytes( 20 ) ) . '.txt';
			$body   = 'VaultWeave nonsecret source mapping challenge ' . bin2hex( random_bytes( 32 ) );
			$handle = new SplFileObject( $path, 'x+b' );
			$owned  = self::vwv_file( $path, $root );
			if ( is_wp_error( $owned ) || strlen( $body ) !== $handle->fwrite( $body ) || ! $handle->fflush() ) {
				return self::vwv_error( 'challenge' );
			}
			$written = self::vwv_file( $path, $root );
			if ( is_wp_error( $written ) || array_slice( $owned, 0, 2 ) !== array_slice( $written, 0, 2 ) || hash( 'sha256', $body ) !== $written[4] ) {
				$owned = null;
				return self::vwv_error( 'challenge' );
			}
			$owned = $written;
			$url   = $before[3] . '/' . rawurlencode( basename( $path ) );
			$get   = self::vwv_http( $url, 'GET' );
			$head  = self::vwv_http( $url, 'HEAD' );
			if ( array( 200, $body ) !== $get || is_wp_error( $head ) || 200 !== $head[0] ) {
				return self::vwv_error( 'mapping' );
			}
			$denial = array();
			if ( 'private' === $kind ) {
				$relative = $before[0]['denial'] ?? null;
				if ( ! is_string( $relative ) || '' === $relative || strlen( $relative ) > 512 || preg_match( '/[\\\\\x00-\x20\x7f?#%:]/', $relative ) || array_intersect( explode( '/', $relative ), array( '', '.', '..' ) ) ) {
					return self::vwv_error( 'denial' );
				}
				$private = $before[1] . '/' . $relative;
				$file    = self::vwv_file( $private, $before[1] );
				if ( is_wp_error( $file ) || $file[3] < 1 ) {
					return self::vwv_error( 'denial' );
				}
				$reader    = new SplFileObject( $private, 'rb' );
				$bytes     = $reader->fread( $file[3] );
				$target    = $before[4] . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $relative ) ) );
				$deny_get  = self::vwv_http( $target, 'GET' );
				$deny_head = self::vwv_http( $target, 'HEAD' );
				if ( strlen( $bytes ) !== $file[3] || is_wp_error( $deny_get ) || is_wp_error( $deny_head ) || ! in_array( $deny_get[0], array( 403, 404 ), true ) || ! in_array( $deny_head[0], array( 403, 404 ), true ) || str_contains( $deny_get[1], $bytes ) || self::vwv_file( $private, $before[1] ) !== $file ) {
					return self::vwv_error( 'denial' );
				}
				$denial = array( $file, $deny_get, $deny_head );
			}
			if ( self::vwv_file( $path, $root ) !== $owned || self::vwv_mapping( $kind, $binding, $config ) !== $before ) {
				return self::vwv_error( 'changed' );
			}
			$proof                    = $binding + array(
				'checked'  => time(),
				'evidence' => VWV_Source_Runtime::vwv_digest( array( $before, $owned, $get, $head, $denial ) ),
			);
			self::$vwv_proofs[ $key ] = $proof;
			return $proof;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'observation' );
		} finally {
			$handle = null;
			if ( is_array( $owned ) && self::vwv_file( $path, $root ) === $owned ) {
				wp_delete_file( $path );
			}
		}
	}

	/**
	 * Requires actual held original-writer exclusion for complete media restore.
	 *
	 * This verifier never acquires exclusion later or treats lease age as proof.
	 * Main must retain its real barrier until the synchronous operation finishes.
	 *
	 * @since 1.0.0
	 * @param int    $actor Actual manager.
	 * @param string $selector Current approved selector.
	 * @param int    $attachment Actual native attachment.
	 * @param array  $config Current trusted definition.
	 * @param int    $configuration Current choice generation.
	 * @return true|WP_Error
	 */
	public static function vwv_restore_guard( $actor, $selector, $attachment, array $config, $configuration ) {
		$rollout = self::vwv_readiness();
		if ( is_wp_error( $rollout ) || ! is_callable( self::$vwv_bridge[3] ?? null ) || ! is_int( $actor ) || $actor < 1 || get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) || 'media' !== $selector || ! is_int( $attachment ) || $attachment < 1 || '' === wp_get_session_token() ) {
			return self::vwv_error( 'restore_unavailable' );
		}
		$binding = array(
			'operation'      => 'unprotect',
			'actor'          => $actor,
			'currentUser'    => get_current_user_id(),
			'sessionDigest'  => hash( 'sha256', wp_get_session_token() ),
			'selector'       => $selector,
			'attachment'     => $attachment,
			'rootDigest'     => VWV_Source_Runtime::vwv_digest( $config['root'] ),
			'sourceRevision' => $config['revision'],
			'configuration'  => $configuration,
			'rollout'        => $rollout,
		);
		try {
			$value = call_user_func( self::$vwv_bridge[3], $binding );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'restore_unavailable' );
		}
		return is_array( $value ) && array_intersect_key( $value, $binding ) === $binding && is_int( $value['checked'] ?? null ) && $value['checked'] <= time() && $value['checked'] >= time() - 300 && self::vwv_hex( $value['evidence'] ?? null ) ? true : self::vwv_error( 'restore_unavailable' );
	}

	/**
	 * Returns current manager-only pathless setup status, never protected status.
	 *
	 * @since 1.0.0
	 * @param int $actor Actual current manager.
	 * @return array|WP_Error
	 */
	public static function vwv_status( $actor ) {
		if ( ! is_int( $actor ) || get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		$choices = VWV_Source_UI::vwv_configuration();
		$roots   = self::vwv_roots( $actor );
		$state   = VWV_Admission::vwv_read();
		if ( is_wp_error( $choices ) || is_wp_error( $roots ) || is_wp_error( $state ) || ( isset( $state['protection'] ) && ( ! is_array( $state['protection'] ) || 1 !== ( $state['protection']['schema'] ?? null ) || ! is_array( $state['protection']['lease'] ?? null ) ) ) ) {
			return self::vwv_error( 'setup_required' );
		}
		$result = array();
		foreach ( array_unique( array_merge( array_keys( $roots ), array_keys( $choices['roots'] ) ) ) as $selector ) {
			$root    = $roots[ $selector ] ?? null;
			$choice  = $choices['roots'][ $selector ] ?? array();
			$enabled = true === ( $choice['enabled'] ?? false );
			$matches = is_array( $root ) && ( $choice['revision'] ?? '' ) === $root['revision'];
			$state   = ! $enabled ? 'disabled' : ( ! $matches ? 'stale_configuration' : 'configured_unverified' );
			if ( $enabled && $matches && is_wp_error( self::vwv_readiness() ) ) {
				$state = 'fence_unavailable';
			}
			if ( $enabled && 'configured_unverified' === $state ) {
				$kind    = true === ( $root['private'] ?? false ) ? 'private' : 'mapping';
				$binding = array(
					'kind'            => $kind,
					'selector'        => $selector,
					'revision'        => $root['revision'],
					'root_digest'     => VWV_Source_Runtime::vwv_digest( $root['root'] ),
					'base_url_digest' => VWV_Source_Runtime::vwv_digest( $root['base_url'] ),
					'configuration'   => $choices['revision'],
				);
				if ( is_wp_error( self::vwv_certificate( $kind, $binding, $root ) ) ) {
					$state = 'setup_required';
				}
			}
			$admission = VWV_Admission::vwv_read();
			if ( $enabled && ( is_wp_error( $admission ) || ! empty( $admission['protection']['lease'] ) ) ) {
				$state = 'review_required';
			}
			$result[ $selector ] = array(
				'label'          => $root['label'] ?? __( 'Unavailable approved source', 'vaultweave' ),
				'enabled'        => $enabled,
				'revision_match' => $matches,
				'state'          => $state,
				'warning'        => $enabled && 'configured_unverified' !== $state,
				'message'        => __( 'Configured sources still require actual protection or import receipts. Existing originals and server boundaries are preserved.', 'vaultweave' ),
			);
		}
		return $result;
	}

	/**
	 * Renders existing Files views with real native destinations.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_render_files() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$view = filter_input( INPUT_GET, 'vwv_source_view', FILTER_UNSAFE_RAW );
		$view = in_array( $view, array( 'sources', 'media' ), true ) ? $view : 'sources';
		echo '<nav aria-label="' . esc_attr__( 'File sources', 'vaultweave' ) . '">';
		foreach ( array(
			'sources' => __( 'Sources', 'vaultweave' ),
			'media'   => __( 'Media Library', 'vaultweave' ),
		) as $target => $label ) {
			echo '<a href="' . esc_url(
				add_query_arg(
					array(
						'page'            => 'vwv-files',
						'vwv_source_view' => $target,
					),
					admin_url( 'admin.php' )
				)
			) . '"' . ( $view === $target ? ' aria-current="page"' : '' ) . '>' . esc_html( $label ) . '</a> ';
		}
		echo '</nav>';
		echo wp_kses( VWV_Source_UI::vwv_render( $view ), VWV_Source_UI::vwv_allowed_html() );
	}

	/**
	 * Renders the existing entity-transfer component within Export/Import.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_render_transfer() {
		if ( current_user_can( 'manage_vwv' ) ) {
			echo wp_kses( VWV_Source_UI::vwv_render( 'transfer' ), VWV_Source_UI::vwv_allowed_html() );
		}
	}

	/**
	 * Keeps actual blocking setup visible on the current manager Dashboard.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_warning() {
		$screen = get_current_screen();
		if ( ! $screen || 'dashboard' !== $screen->id || ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$config = VWV_Source_UI::vwv_configuration();
		if ( is_array( $config ) && ! array_filter(
			$config['roots'],
			static function ( $root ) {
				return $root['enabled']; }
		) ) {
			return;
		}
		$status = self::vwv_status( get_current_user_id() );
		$warn   = is_wp_error( $status );
		foreach ( is_array( $status ) ? $status : array() as $row ) {
			$warn = $warn || $row['warning'];
		}
		if ( $warn ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'An enabled file source needs current server mapping or safe worker setup. Existing protection remains in place. Review Sources before running protection, imports or restore.', 'vaultweave' ) . ' <a href="' . esc_url(
				add_query_arg(
					array(
						'page'            => 'vwv-files',
						'vwv_source_view' => 'sources',
					),
					admin_url( 'admin.php' )
				)
			) . '">' . esc_html__( 'Review Sources', 'vaultweave' ) . '</a></p></div>';
		}
	}
}
