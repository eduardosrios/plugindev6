<?php
/**
 * Native WordPress source definitions and bounded customer directory enrollment.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Supplies native defaults without replacing source authority or certificates.
 *
 * @since 1.0.0
 */
final class VWV_Source_Native {

	/**
	 * Genuine deployment verifier installed by server composition.
	 *
	 * @var callable|null
	 */
	private static $vwv_readiness = null;

	/**
	 * Returns pathless actionable failure information.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable reason.
	 * @return WP_Error
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_source_native_' . $reason, __( 'This directory or native server boundary could not be verified. Check the selected native location and relative directory. Existing sources and originals were preserved.', 'vaultweave' ) );
	}

	/**
	 * Installs actual rollout authority, never a browser or saved readiness flag.
	 *
	 * @since 1.0.0
	 * @param callable $readiness Current native deployment verifier.
	 * @return void
	 */
	public static function vwv_set_readiness( callable $readiness ) {
		self::$vwv_readiness = $readiness;
	}

	/**
	 * Returns genuine current authority or an explicit unavailable state.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error
	 */
	public static function vwv_readiness() {
		if ( ! is_callable( self::$vwv_readiness ) ) {
			return self::vwv_error( 'rollout_unavailable' );
		}
		try {
			$value = call_user_func( self::$vwv_readiness );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'rollout_unavailable' );
		}
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $value ) ? $value : self::vwv_error( 'rollout_unavailable' );
	}

	/**
	 * Installs the shipped definitions and mapping before Host registration.
	 *
	 * Server-specific composition may replace the existing Host bridge before
	 * registration. No writer barrier or external Import authority is invented.
	 *
	 * @since 1.0.0
	 * @param callable|null $writers Already-held server writer verifier, or none.
	 * @return true|WP_Error
	 */
	public static function vwv_register( ?callable $writers = null ) {
		return VWV_Source_Host::vwv_set_bridge(
			array( __CLASS__, 'vwv_definitions' ),
			array( __CLASS__, 'vwv_mapping' ),
			array( __CLASS__, 'vwv_readiness' ),
			$writers,
			null,
			Closure::fromCallable( array( __CLASS__, 'vwv_mapping_observed' ) )
		);
	}

	/**
	 * Requires an exact canonical existing directory with no linked ancestors.
	 *
	 * @since 1.0.0
	 * @param mixed $path Directory candidate.
	 * @return string|WP_Error
	 */
	private static function vwv_directory( $path ) {
		if ( ! is_string( $path ) || '' === $path || strlen( $path ) > 4096 || preg_match( '/[\x00-\x1f\x7f]/', $path ) || str_contains( $path, '://' ) ) {
			return self::vwv_error( 'directory' );
		}
		$real = realpath( $path );
		if ( false === $real || ! is_dir( $real ) || is_link( $path ) || wp_normalize_path( $real ) !== untrailingslashit( wp_normalize_path( $path ) ) || dirname( $real ) === $real ) {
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
	 * Checks a native same-origin URL without browser host authority.
	 *
	 * @since 1.0.0
	 * @param mixed $url Native configured URL.
	 * @return string|WP_Error
	 */
	private static function vwv_url( $url ) {
		$parts = is_string( $url ) ? wp_parse_url( $url ) : false;
		$home  = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $parts ) || ! is_array( $home ) || strlen( $url ) > 2048 || preg_match( '/[\x00-\x20\x7f\\\\]/', $url ) || array_intersect( array_keys( $parts ), array( 'user', 'pass', 'query', 'fragment' ) ) || ! in_array( $parts['scheme'] ?? '', array( 'https', 'http' ), true ) || ( $parts['scheme'] ?? null ) !== ( $home['scheme'] ?? null ) || strtolower( $parts['host'] ?? '' ) !== strtolower( $home['host'] ?? '' ) || ( $parts['port'] ?? ( 'https' === $parts['scheme'] ? 443 : 80 ) ) !== ( $home['port'] ?? ( 'https' === ( $home['scheme'] ?? '' ) ? 443 : 80 ) ) ) {
			return self::vwv_error( 'origin' );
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
	 * Resolves only fixed native WordPress directory and URL pairs.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	private static function vwv_anchors() {
		$pairs = array(
			'site'    => array( ABSPATH, site_url( '/' ) ),
			'content' => array( WP_CONTENT_DIR, content_url( '/' ) ),
		);
		foreach ( $pairs as &$pair ) {
			$pair = array( self::vwv_directory( untrailingslashit( wp_normalize_path( $pair[0] ) ) ), self::vwv_url( $pair[1] ) );
			if ( is_wp_error( $pair[0] ) || is_wp_error( $pair[1] ) ) {
				return self::vwv_error( 'anchors' );
			}
		}
		unset( $pair );
		return $pairs;
	}

	/**
	 * Compares directory authority without case-dependent Windows ambiguity.
	 *
	 * @since 1.0.0
	 * @param string $left First canonical directory.
	 * @param string $right Second canonical directory.
	 * @return bool
	 */
	private static function vwv_overlap( $left, $right ) {
		$left  = strtolower( untrailingslashit( $left ) );
		$right = strtolower( untrailingslashit( $right ) );
		return $left === $right || str_starts_with( $left, $right . '/' ) || str_starts_with( $right, $left . '/' );
	}

	/**
	 * Resolves a validated immutable definition, rejecting protected code roots.
	 *
	 * @since 1.0.0
	 * @param array $definition Typed stored definition.
	 * @param array $anchors Current native anchor pairs.
	 * @return array|WP_Error
	 */
	private static function vwv_resolve( array $definition, array $anchors ) {
		$anchor = $anchors[ $definition['anchor'] ?? '' ] ?? null;
		if ( ! is_array( $anchor ) || ! is_string( $definition['relative'] ?? null ) ) {
			return self::vwv_error( 'definition' );
		}
		$path = self::vwv_directory( $anchor[0] . '/' . $definition['relative'] );
		if ( is_wp_error( $path ) || ! str_starts_with( $path, $anchor[0] . '/' ) ) {
			return self::vwv_error( 'containment' );
		}
		$upload = wp_get_upload_dir();
		if ( ! empty( $upload['error'] ) || ! is_string( $upload['basedir'] ?? null ) ) {
			return self::vwv_error( 'uploads' );
		}
		foreach ( array( $anchors['site'][0] . '/wp-admin', $anchors['site'][0] . '/wp-includes', WP_PLUGIN_DIR, $anchors['content'][0] . '/themes', $anchors['content'][0] . '/mu-plugins', $anchors['content'][0] . '/vaultweave-private' ) as $reserved ) {
			if ( self::vwv_overlap( $path, wp_normalize_path( $reserved ) ) ) {
				return self::vwv_error( 'reserved' );
			}
		}
		foreach ( array( $anchors['site'][0], $anchors['content'][0], wp_normalize_path( $upload['basedir'] ) ) as $reserved ) {
			if ( strtolower( $path ) === strtolower( $reserved ) || str_starts_with( strtolower( $reserved ), strtolower( $path ) . '/' ) ) {
				return self::vwv_error( 'reserved' );
			}
		}
		return array(
			'label'      => $definition['label'],
			'root'       => $path,
			'base_url'   => $anchor[1] . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $definition['relative'] ) ) ),
			'owner'      => $definition['owner'],
			'policy'     => VWV_Policy::vwv_defaults(),
			'protection' => true,
			'imports'    => true,
			'pull'       => true,
		);
	}

	/**
	 * Prepares a private native directory candidate for the UI's existing CAS.
	 *
	 * Returned paths must never be sent as customer feedback or persisted as
	 * browser-controlled authority. Enrollment itself creates no files.
	 *
	 * @since 1.0.0
	 * @param int   $actor Actual current manager.
	 * @param array $input Exact label, anchor and relative directory.
	 * @return array|WP_Error
	 */
	public static function vwv_prepare_root( $actor, array $input ) {
		if ( ! is_int( $actor ) || $actor < 1 || get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() || array_diff( array_keys( $input ), array( 'label', 'anchor', 'relative' ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$definition = $input + array(
			'kind'  => 'directory',
			'owner' => $actor,
		);
		if ( ! VWV_Source_UI::vwv_definition_valid( $definition ) ) {
			return self::vwv_error( 'definition' );
		}
		$anchors = self::vwv_anchors();
		$root    = is_wp_error( $anchors ) ? $anchors : self::vwv_resolve( $definition, $anchors );
		$roots   = VWV_Source_Host::vwv_roots( $actor );
		if ( is_wp_error( $root ) || is_wp_error( $roots ) ) {
			return self::vwv_error( 'directory' );
		}
		foreach ( $roots as $existing ) {
			if ( self::vwv_overlap( $root['root'], $existing['root'] ) ) {
				return self::vwv_error( 'overlap' );
			}
		}
		return array(
			'definition' => $definition,
			'root'       => $root,
		);
	}

	/**
	 * Supplies native Media and saved directory definitions without new state.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	public static function vwv_definitions() {
		$anchors = self::vwv_anchors();
		$config  = VWV_Source_UI::vwv_configuration();
		$users   = new WP_User_Query(
			array(
				'capability'  => 'manage_vwv',
				'number'      => 1,
				'orderby'     => 'ID',
				'order'       => 'ASC',
				'fields'      => 'ID',
				'count_total' => false,
			)
		);
		$ids     = $users->get_results();
		$owner   = isset( $ids[0] ) ? (int) $ids[0] : 0;
		if ( is_wp_error( $anchors ) || is_wp_error( $config ) || ! $owner || ! user_can( $owner, 'manage_vwv' ) ) {
			return self::vwv_error( 'definitions' );
		}
		$roots = array();
		foreach ( $config['roots'] as $selector => $choice ) {
			if ( ! isset( $choice['definition'] ) ) {
				continue;
			}
			$definition = $choice['definition'];
			if ( ! VWV_Source_UI::vwv_definition_valid( $definition ) || ! get_userdata( $definition['owner'] ) || ! user_can( $definition['owner'], 'manage_vwv' ) || 'media' === $selector ) {
				return self::vwv_error( 'definition' );
			}
			$root = self::vwv_resolve( $definition, $anchors );
			if ( is_wp_error( $root ) ) {
				return $root;
			}
			foreach ( $roots as $existing ) {
				if ( self::vwv_overlap( $root['root'], $existing['root'] ) ) {
					return self::vwv_error( 'overlap' );
				}
			}
			$roots[ $selector ] = $root;
		}
		return array(
			'generation' => VWV_Source_Runtime::vwv_digest( array( 'native-source-v1', $anchors ) ),
			'media'      => array(
				'owner'  => $owner,
				'policy' => VWV_Policy::vwv_defaults(),
			),
			'roots'      => $roots,
		);
	}

	/**
	 * Supplies exact conventional native mapping; Host still performs HTTP proof.
	 *
	 * Unusual aliases/proxies require the existing server-owned Host extension.
	 * This method never treats a mapping digest as worker rollout authority.
	 *
	 * @since 1.0.0
	 * @param string $kind Existing certificate kind.
	 * @param array  $binding Exact Runtime request binding.
	 * @param array  $config Existing trusted resolved root configuration.
	 * @return array|WP_Error
	 */
	public static function vwv_mapping( $kind, array $binding, array $config ) {
		return self::vwv_mapping_observed( $kind, $binding, $config, self::vwv_readiness() );
	}

	/**
	 * Resolves native mapping using the rollout just observed by its caller.
	 *
	 * @since 1.0.0
	 * @param string          $kind Existing certificate kind.
	 * @param array           $binding Exact Runtime request binding.
	 * @param array           $config Existing trusted resolved root configuration.
	 * @param string|WP_Error $rollout Fresh native rollout or its original failure.
	 * @return array|WP_Error
	 */
	private static function vwv_mapping_observed( $kind, array $binding, array $config, string|WP_Error $rollout ): array|WP_Error {
		$anchors = self::vwv_anchors();
		if ( ! in_array( $kind, array( 'mapping', 'private' ), true ) || is_wp_error( $rollout ) || is_wp_error( $anchors ) || PHP_SAPI !== 'apache2handler' ) {
			return self::vwv_error( 'mapping' );
		}
		$document = isset( $_SERVER['DOCUMENT_ROOT'] ) && is_string( $_SERVER['DOCUMENT_ROOT'] ) ? self::vwv_directory( untrailingslashit( wp_normalize_path( sanitize_text_field( wp_unslash( $_SERVER['DOCUMENT_ROOT'] ) ) ) ) ) : self::vwv_error( 'document' );
		$script   = isset( $_SERVER['SCRIPT_FILENAME'] ) && is_string( $_SERVER['SCRIPT_FILENAME'] ) ? realpath( sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) ) : false;
		$name     = isset( $_SERVER['SCRIPT_NAME'] ) && is_string( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		if ( is_wp_error( $document ) || false === $script || ! is_file( $script ) || ! str_starts_with( wp_normalize_path( $script ), $anchors['site'][0] . '/' ) || ( $anchors['site'][0] !== $document && ! str_starts_with( $anchors['site'][0], $document . '/' ) ) ) {
			return self::vwv_error( 'mapping' );
		}
		$script_relative = substr( wp_normalize_path( $script ), strlen( $document ) );
		$site_relative   = substr( $anchors['site'][0], strlen( $document ) );
		$site_path       = wp_parse_url( $anchors['site'][1], PHP_URL_PATH );
		if ( $name !== $script_relative || untrailingslashit( (string) $site_path ) !== $site_relative ) {
			return self::vwv_error( 'alias' );
		}
		foreach ( $anchors as $anchor ) {
			$anchor_path = wp_parse_url( $anchor[1], PHP_URL_PATH );
			if ( ( $anchor[0] !== $document && ! str_starts_with( $anchor[0], $document . '/' ) ) || untrailingslashit( (string) $anchor_path ) !== substr( $anchor[0], strlen( $document ) ) ) {
				continue;
			}
			$path = $config['root'] ?? '';
			if ( ! is_string( $path ) || ! str_starts_with( $path, $anchor[0] . '/' ) ) {
				continue;
			}
			$relative = substr( $path, strlen( $anchor[0] ) + 1 );
			$url      = $anchor[1] . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $relative ) ) );
			$target   = $config['base_url'] ?? null;
			if ( ( 'mapping' === $kind && $url !== $target ) || is_wp_error( self::vwv_directory( $path ) ) ) {
				continue;
			}
			$denial = array();
			if ( 'private' === $kind ) {
				if ( ! is_callable( array( 'VWV_Remote_Host', 'vwv_mapping_marker' ) ) ) {
					return self::vwv_error( 'private_marker' );
				}
				$marker = VWV_Remote_Host::vwv_mapping_marker( $config );
				if ( is_wp_error( $marker ) ) {
					return $marker;
				}
				$denial['denial'] = $marker;
			}
			return $binding + $denial + array(
				'checked'     => time(),
				'evidence'    => VWV_Source_Runtime::vwv_digest( array( $document, $script_relative, $anchors, $binding, $rollout ) ),
				'rollout'     => $rollout,
				'anchor_root' => $anchor[0],
				'anchor_url'  => $anchor[1],
				'root_url'    => $url,
			);
		}
		return self::vwv_error( 'mapping' );
	}
}
