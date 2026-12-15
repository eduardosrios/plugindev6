<?php
/**
 * Source-directory boundaries and exact rendered media mappings.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Preserves source bytes while composing native imports and denied source URLs.
 *
 * @since 1.0.0
 */
final class VWV_Protection {

	/**
	 * Trusted current configuration resolver, installed only by server bootstrap.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_context = null;

	/**
	 * Trusted native unprotect effect bridge.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_restore = null;

	/**
	 * Request-local final generation candidates, never durable jobs.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_candidates = array();

	/**
	 * Registers private composition callbacks; browser input cannot install these.
	 *
	 * @since 1.0.0
	 * @param callable $context Current configured root and actual authority resolver.
	 * @param callable $restore Idempotent native unprotect and recovery bridge.
	 * @return void
	 */
	public static function vwv_set_bridge( callable $context, callable $restore ) {
		self::$vwv_context = $context;
		self::$vwv_restore = $restore;
	}

	/**
	 * Registers media lifecycle and exact rendered URL filters once.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		if ( false !== has_filter( 'wp_generate_attachment_metadata', array( __CLASS__, 'vwv_generated' ) ) ) {
			return;
		}
		add_filter( 'wp_generate_attachment_metadata', array( __CLASS__, 'vwv_generated' ), PHP_INT_MAX, 3 );
		add_action( 'shutdown', array( __CLASS__, 'vwv_automatic' ), 20 );
		add_filter( 'the_content', array( __CLASS__, 'vwv_rewrite_html' ), 20 );
		add_filter( 'widget_text_content', array( __CLASS__, 'vwv_rewrite_html' ), 20 );
		add_filter( 'wp_calculate_image_srcset', array( __CLASS__, 'vwv_srcset' ), 20 );
	}

	/**
	 * Queues only final new-upload generation; core metadata is never changed here.
	 *
	 * @since 1.0.0
	 * @param array  $metadata Actual generated metadata.
	 * @param int    $attachment Native attachment ID.
	 * @param string $context Native create or update context.
	 * @return array Original metadata without alteration.
	 */
	public static function vwv_generated( $metadata, $attachment, $context = 'create' ) {
		VWV_Source_Upload::vwv_generated( $metadata, $attachment, $context );
		return $metadata;
	}

	/**
	 * Processes bounded candidates after persisted metadata and editor backup writes.
	 *
	 * @since 1.0.0
	 * @return array Per-attachment safe outcomes; exclusions remain untouched.
	 */
	public static function vwv_automatic() {
		return VWV_Source_Upload::vwv_automatic();
	}

	/**
	 * Resolves and validates an explicitly configured root without browser paths.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact operation.
	 * @param int    $actor Current subject or actual main-attested job owner.
	 * @param string $selector Configured opaque root selector.
	 * @param int    $attachment Optional native media attachment.
	 * @return array|WP_Error Private trusted configuration or failure.
	 */
	private static function vwv_authority( $operation, $actor, $selector, $attachment = 0 ) {
		if ( ! is_int( $actor ) || 0 > $actor || ( 0 === $actor && 'render' !== $operation ) || ! is_string( $selector ) || ! preg_match( '/^[a-zA-Z0-9_-]{1,64}$/D', $selector ) || ! is_callable( self::$vwv_context ) || ( 0 < $actor && ! get_userdata( $actor ) ) ) {
			return self::vwv_error( 'setup' );
		}
		try {
			$config = call_user_func( self::$vwv_context, $operation, $actor, $selector, $attachment );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'setup' );
		}
		if ( is_array( $config ) && false === ( $config['enabled'] ?? null ) ) {
			return self::vwv_error( 'disabled' );
		}
		if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) || true !== ( $config['mapping_verified'] ?? null ) || ( $config['actor'] ?? null ) !== $actor || ! self::vwv_hex( $config['revision'] ?? null, 32 ) || ! is_string( $config['job'] ?? null ) || ( '' !== $config['job'] && ! self::vwv_hex( $config['job'], 64 ) ) || ! is_string( $config['root'] ?? null ) || ! is_string( $config['base_url'] ?? null ) || ! is_int( $config['owner'] ?? null ) || ! get_userdata( $config['owner'] ) || ! is_array( $config['policy'] ?? null ) || is_wp_error( VWV_Policy::vwv_validate( $config['policy'] ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$current = get_current_user_id();
		if ( 'render' !== $operation && ( ( $current !== $actor && ( 0 !== $current || '' === $config['job'] ) ) || ( ! user_can( $actor, 'manage_vwv' ) && ( 0 === $attachment || ! user_can( $actor, 'upload_vwv' ) || $config['owner'] !== $actor ) ) ) ) {
			return self::vwv_error( 'authority' );
		}
		$root = realpath( $config['root'] );
		if ( false === $root || ! is_dir( $root ) || dirname( $root ) === $root || is_link( $config['root'] ) || strtolower( wp_normalize_path( $root ) ) !== strtolower( untrailingslashit( wp_normalize_path( $config['root'] ) ) ) ) {
			return self::vwv_error( 'root' );
		}
		$config['root'] = untrailingslashit( wp_normalize_path( $root ) );
		$cursor         = $config['root'];
		while ( dirname( $cursor ) !== $cursor ) {
			if ( is_link( $cursor ) ) {
				return self::vwv_error( 'redirect' );
			}
			$cursor = dirname( $cursor );
		}
		$site = wp_parse_url( home_url( '/' ) );
		$url  = wp_parse_url( $config['base_url'] );
		if ( ! is_array( $url ) || ! in_array( $url['scheme'] ?? null, array( 'http', 'https' ), true ) || strtolower( $url['host'] ?? '' ) !== strtolower( $site['host'] ?? '' ) || ( $url['port'] ?? null ) !== ( $site['port'] ?? null ) || ( $url['scheme'] ?? '' ) !== ( $site['scheme'] ?? '' ) || ( isset( $url['query'] ) || isset( $url['fragment'] ) ) || isset( $url['user'] ) || isset( $url['pass'] ) || str_contains( rawurldecode( $url['path'] ?? '' ), '..' ) || preg_match( '/[\\x00-\\x20\\\\]/', $config['base_url'] ) ) {
			return self::vwv_error( 'url' );
		}
		$config['base_url'] = untrailingslashit( $config['base_url'] );
		if ( 0 === $attachment ) {
			foreach ( array( ABSPATH, WP_CONTENT_DIR, wp_get_upload_dir()['basedir'] ) as $forbidden ) {
				$forbidden = strtolower( untrailingslashit( wp_normalize_path( false !== realpath( $forbidden ) ? realpath( $forbidden ) : $forbidden ) ) );
				if ( strtolower( $config['root'] ) === $forbidden || str_starts_with( $forbidden . '/', strtolower( $config['root'] ) . '/' ) ) {
					return self::vwv_error( 'root_scope' );
				}
			}
		} else {
			$uploads = wp_get_upload_dir();
			if ( strtolower( $config['root'] ) !== strtolower( untrailingslashit( wp_normalize_path( false !== realpath( $uploads['basedir'] ) ? realpath( $uploads['basedir'] ) : '' ) ) ) || untrailingslashit( $uploads['baseurl'] ) !== $config['base_url'] ) {
				return self::vwv_error( 'media_root' );
			}
			$post = get_post( $attachment );
			if ( ! $post || 'attachment' !== $post->post_type || $config['owner'] !== (int) $post->post_author || ( 'render' !== $operation && ! user_can( $actor, 'manage_vwv' ) && (int) $post->post_author !== $actor ) ) {
				return self::vwv_error( 'media_owner' );
			}
		}
		return $config;
	}

	/**
	 * Checks a lowercase digest without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @param int   $length Expected hexadecimal length.
	 * @return bool Whether the digest is valid.
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value );
	}

	/**
	 * Fingerprints private configuration without persisting absolute root paths.
	 *
	 * @since 1.0.0
	 * @param array $config Current trusted configuration.
	 * @return string SHA256 identity.
	 */
	private static function vwv_fingerprint( array $config ) {
		return hash( 'sha256', wp_json_encode( array( $config['revision'], $config['root'], $config['base_url'], $config['owner'], $config['policy'] ) ) );
	}

	/**
	 * Validates a bounded source-relative path, excluding server control files.
	 *
	 * @since 1.0.0
	 * @param mixed $path Relative native filename.
	 * @return bool Whether the path is acceptable.
	 */
	private static function vwv_relative( $path ) {
		if ( ! is_string( $path ) || '' === $path || strlen( $path ) > 1024 || wp_check_invalid_utf8( $path ) !== $path || preg_match( '/[\\x00-\\x1f\\x7f\\\\<>:"|?*]/', $path ) || count( explode( '/', $path ) ) > 9 ) {
			return false;
		}
		foreach ( explode( '/', $path ) as $segment ) {
			if ( '' === $segment || '.' === $segment || '..' === $segment || '.' === $segment[0] || ' ' === substr( $segment, -1 ) || '.' === substr( $segment, -1 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Hashes an actual contained regular source using native bounded streaming.
	 *
	 * @since 1.0.0
	 * @param string $relative Configured-root relative source.
	 * @param array  $config Current trusted root.
	 * @return array|WP_Error Internal member descriptor or failure.
	 */
	private static function vwv_member( $relative, array $config ) {
		$path = $config['root'] . '/' . $relative;
		if ( ! self::vwv_relative( $relative ) || true !== VWV_Vault::vwv_contained( $path, $config['root'] ) || strtolower( wp_normalize_path( false !== realpath( $path ) ? realpath( $path ) : '' ) ) !== strtolower( $path ) ) {
			return self::vwv_error( 'source' );
		}
		$size      = filesize( $path );
		$settings  = VWV_Store::vwv_settings();
		$allowed   = is_string( $settings['allowed_extensions'] ?? null ) ? array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) ) : array();
		$extension = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		$type      = wp_check_filetype_and_ext( $path, wp_basename( $relative ) );
		if ( ! is_int( $size ) || 0 > $size || 67108864 < $size || ! is_int( $settings['max_upload_mb'] ?? null ) || $size > $settings['max_upload_mb'] * 1048576 || ! in_array( $extension, $allowed, true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1', 'htaccess', 'ini', 'config', 'htpasswd' ), true ) || ! is_string( $type['type'] ?? null ) ) {
			return self::vwv_error( 'type_or_size' );
		}
		$hash = hash_file( 'sha256', $path );
		if ( ! self::vwv_hex( $hash, 64 ) || filesize( $path ) !== $size ) {
			return self::vwv_error( 'source_changed' );
		}
		return array(
			'path'   => $relative,
			'name'   => wp_basename( $relative ),
			'mime'   => $type['type'],
			'size'   => $size,
			'sha256' => $hash,
		);
	}

	/**
	 * Inventories persisted current, scaled, original, thumbnail and edit backup files.
	 *
	 * @since 1.0.0
	 * @param int   $attachment Native media attachment.
	 * @param array $config Current trusted uploads root.
	 * @return array|WP_Error Complete actual members or explicit failure.
	 */
	private static function vwv_inventory( $attachment, array $config ) {
		$source = get_attached_file( $attachment, true );
		if ( ! is_string( $source ) || true !== VWV_Vault::vwv_contained( $source, $config['root'] ) ) {
			return self::vwv_error( 'source' );
		}
		$source   = realpath( $source );
		$relative = substr( wp_normalize_path( $source ), strlen( $config['root'] ) + 1 );
		$metadata = wp_get_attachment_metadata( $attachment, true );
		$backup   = get_post_meta( $attachment, '_wp_attachment_backup_sizes', true );
		if ( ( false !== $metadata && ! is_array( $metadata ) ) || ( '' !== $backup && ! is_array( $backup ) ) ) {
			return self::vwv_error( 'media_metadata' );
		}
		$metadata  = is_array( $metadata ) ? $metadata : array();
		$directory = '.' === dirname( $relative ) ? '' : dirname( $relative ) . '/';
		$paths     = array( $relative );
		if ( isset( $metadata['file'] ) && $metadata['file'] !== $relative ) {
			return self::vwv_error( 'media_metadata' );
		}
		if ( ! is_array( $metadata['sizes'] ?? array() ) ) {
			return self::vwv_error( 'media_metadata' );
		}
		$variants = array_values( $metadata['sizes'] ?? array() );
		if ( isset( $metadata['original_image'] ) ) {
			$variants[] = array( 'file' => $metadata['original_image'] );
		}
		foreach ( is_array( $backup ) ? $backup : array() as $variant ) {
			$variants[] = $variant;
		}
		foreach ( $variants as $variant ) {
			if ( ! is_array( $variant ) || ! is_string( $variant['file'] ?? null ) || wp_basename( $variant['file'] ) !== $variant['file'] ) {
				return self::vwv_error( 'media_metadata' );
			}
			$paths[] = $directory . $variant['file'];
		}
		$paths = array_values( array_unique( $paths ) );
		if ( count( $paths ) > 100 ) {
			return self::vwv_error( 'member_limit' );
		}
		$members = array();
		$bytes   = 0;
		foreach ( $paths as $path ) {
			$member = self::vwv_member( $path, $config );
			if ( is_wp_error( $member ) ) {
				return $member;
			}
			$bytes += $member['size'];
			if ( $bytes > 268435456 ) {
				return self::vwv_error( 'byte_limit' );
			}
			$members[] = $member;
		}
		return $members;
	}

	/**
	 * Reads only this bounded private namespace, preserving all other admission data.
	 *
	 * @since 1.0.0
	 * @param array $state Actual current admission candidate.
	 * @return array|WP_Error Validated protection state or failure.
	 */
	private static function vwv_state( array $state ) {
		$value = $state['protection'] ?? array(
			'schema'   => 1,
			'revision' => 0,
			'lease'    => array(),
			'entries'  => array(),
		);
		if ( ! is_array( $value ) || 1 !== ( $value['schema'] ?? null ) || ! is_int( $value['revision'] ?? null ) || 0 > $value['revision'] || ! is_array( $value['lease'] ?? null ) || ! is_array( $value['entries'] ?? null ) || count( $value['entries'] ) > 512 || strlen( wp_json_encode( $value ) ) > 8388608 ) {
			return self::vwv_error( 'state' );
		}
		if ( $value['lease'] && ( ! self::vwv_hex( $value['lease']['claim'] ?? null, 64 ) || ! self::vwv_hex( $value['lease']['config'] ?? null, 64 ) || ! is_int( $value['lease']['actor'] ?? null ) || ! is_string( $value['lease']['selector'] ?? null ) || ! is_int( $value['lease']['attachment'] ?? null ) || ! is_string( $value['lease']['entry'] ?? null ) ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $value['entries'] as $key => $entry ) {
			if ( ! self::vwv_hex( $key, 64 ) || ! is_array( $entry ) || ! is_string( $entry['selector'] ?? null ) || ! is_int( $entry['attachment'] ?? null ) || ! self::vwv_hex( $entry['config'] ?? null, 64 ) || ! self::vwv_hex( $entry['revision'] ?? null, 32 ) || ! is_array( $entry['members'] ?? null ) || ! array_is_list( $entry['members'] ) || count( $entry['members'] ) > 100 || ! is_array( $entry['batches'] ?? null ) || count( $entry['batches'] ) > 1 || ! is_array( $entry['maps'] ?? null ) || count( $entry['maps'] ) > 100 || ! is_array( $entry['boundaries'] ?? null ) || count( $entry['boundaries'] ) > 100 || ! in_array( $entry['status'] ?? null, array( 'prepared', 'protected', 'unprotected' ), true ) ) {
				return self::vwv_error( 'state' );
			}
			foreach ( $entry['batches'] as $batch ) {
				if ( ! self::vwv_hex( $batch, 64 ) ) {
					return self::vwv_error( 'state' ); }
			}
			foreach ( $entry['boundaries'] as $directory => $digest ) {
				if ( ! is_string( $directory ) || ( '' !== $directory && ! self::vwv_relative( $directory ) ) || ! self::vwv_hex( $digest, 64 ) ) {
					return self::vwv_error( 'state' ); }
			}
			foreach ( $entry['maps'] as $path => $map ) {
				if ( ! self::vwv_relative( $path ) || ! is_array( $map ) || ! is_int( $map['file'] ?? null ) || 1 > $map['file'] || ! self::vwv_hex( $map['version'] ?? null, 24 ) || ! self::vwv_hex( $map['member'] ?? null, 24 ) || ! self::vwv_hex( $map['sha256'] ?? null, 64 ) || ! is_int( $map['size'] ?? null ) || 0 > $map['size'] || 67108864 < $map['size'] ) {
					return self::vwv_error( 'state' ); }
			}
			foreach ( $entry['members'] as $member ) {
				if ( ! is_array( $member ) || ! self::vwv_relative( $member['path'] ?? null ) || ! self::vwv_hex( $member['sha256'] ?? null, 64 ) || ! is_int( $member['size'] ?? null ) || 0 > $member['size'] || ! is_string( $member['name'] ?? null ) || ! is_string( $member['mime'] ?? null ) ) {
					return self::vwv_error( 'state' );
				}
			}
		}
		return $value;
	}

	/**
	 * Serializes source-boundary effects with an explicit nonexpiring claim.
	 *
	 * @since 1.0.0
	 * @param string     $selector Current configured selector.
	 * @param int        $attachment Optional attachment identity.
	 * @param int        $actor Actual authorized subject.
	 * @param string     $entry Stable receipt identity.
	 * @param array      $config Current trusted configuration.
	 * @param array|null $receipt Initial exact receipt, persisted before effects.
	 * @return string|WP_Error Fresh claim or explicit busy error.
	 */
	private static function vwv_claim( $selector, $attachment, $actor, $entry, array $config, ?array $receipt = null ) {
		$claim  = bin2hex( random_bytes( 32 ) );
		$lease  = array(
			'claim'      => $claim,
			'selector'   => $selector,
			'attachment' => $attachment,
			'actor'      => $actor,
			'entry'      => $entry,
			'config'     => self::vwv_fingerprint( $config ),
		);
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $lease, $receipt ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['lease'] ) {
					return self::vwv_error( 'busy_or_recovery' );
				}
				if ( null !== $receipt ) {
					if ( isset( $value['entries'][ $lease['entry'] ] ) && $value['entries'][ $lease['entry'] ] !== $receipt ) {
						return self::vwv_error( 'receipt_changed' );
					}
					$value['entries'][ $lease['entry'] ] = $receipt;
				}
				$value['lease'] = $lease;
				++$value['revision'];
				$state['protection'] = $value;
				return is_wp_error( self::vwv_state( $state ) ) ? self::vwv_error( 'capacity' ) : $state;
			}
		);
		return is_wp_error( $result ) ? $result : $claim;
	}

	/**
	 * Rechecks actual subject, root revision and exact active effect claim.
	 *
	 * @since 1.0.0
	 * @param string $claim Active private claim.
	 * @param string $operation Actual operation.
	 * @return array|WP_Error Current trusted configuration or explicit failure.
	 */
	private static function vwv_fence( $claim, $operation = 'protect' ) {
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) || ( $value['lease']['claim'] ?? null ) !== $claim ) {
			return self::vwv_error( 'claim_changed' );
		}
		$lease  = $value['lease'];
		$config = self::vwv_authority( $operation, $lease['actor'], $lease['selector'], $lease['attachment'] );
		if ( is_wp_error( $config ) || self::vwv_fingerprint( $config ) !== $lease['config'] ) {
			return self::vwv_error( 'configuration_changed' );
		}
		$held = VWV_Source_Runtime::vwv_fence_evidence(
			array(
				'operation' => $operation,
				'claim'     => $claim,
				'actor'     => $lease['actor'],
				'selector'  => $lease['selector'],
				'revision'  => $config['revision'],
			)
		);
		if ( is_wp_error( $held ) ) {
			return $held;
		}

		return $config;
	}

	/**
	 * Releases a known completed effect without allowing time-only takeover.
	 *
	 * @since 1.0.0
	 * @param string $claim Exact active private claim.
	 * @return array|WP_Error Actual changed state or failure.
	 */
	private static function vwv_release( $claim ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $claim ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || ( $value['lease']['claim'] ?? null ) !== $claim ) {
					return self::vwv_error( 'claim_changed' );
				}
				$value['lease'] = array();
				++$value['revision'];
				$state['protection'] = $value;
				return $state;
			}
		);
	}

	/**
	 * Initializes the native WordPress local filesystem abstraction.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Base|WP_Error Actual local filesystem or safe failure.
	 */
	private static function vwv_filesystem() {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ( ! $wp_filesystem && ! WP_Filesystem() ) || ! $wp_filesystem || 'direct' !== $wp_filesystem->method ) {
			return self::vwv_error( 'local_filesystem' );
		}
		return $wp_filesystem;
	}

	/**
	 * Returns immutable Apache rules; later media changes only toggle owned markers.
	 *
	 * @since 1.0.0
	 * @param bool $all Whether this configured directory denies every source.
	 * @return string Exact marker-scoped rules.
	 */
	private static function vwv_rules( $all ) {
		$body = $all ? "Require all denied\n" : implode( "\n", array( 'RewriteEngine On', 'RewriteRule "\\.vwv-(?:deny|partial)(?:$|/)" "-" [F,END,NC]', 'RewriteCond "%{REQUEST_FILENAME}.vwv-deny" -f', 'RewriteRule "^" "-" [F,END]' ) ) . "\n";
		return "# BEGIN VaultWeave Protection\nOptions -Indexes -MultiViews\nAcceptPathInfo Off\n" . $body . "# END VaultWeave Protection\n";
	}

	/**
	 * Installs a dispatcher once, preserving unrelated bytes and protected siblings.
	 *
	 * @since 1.0.0
	 * @param string $directory Actual trusted contained directory.
	 * @param bool   $all Full directory denial or media marker dispatcher.
	 * @param string $claim Current fenced effect claim.
	 * @return bool|WP_Error Strict true only for an exact persisted rule block.
	 */
	private static function vwv_install( $directory, $all, $claim ) {
		$config     = self::vwv_fence( $claim );
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $config ) || is_wp_error( $filesystem ) || ! is_dir( $directory ) || is_link( $directory ) || ( $directory !== $config['root'] && ! str_starts_with( $directory . '/', $config['root'] . '/' ) ) ) {
			return self::vwv_error( 'rules_scope' );
		}
		$path = $directory . '/.htaccess';
		if ( is_link( $path ) || ( file_exists( $path ) && ( ! is_file( $path ) || filesize( $path ) > 65536 ) ) ) {
			return self::vwv_error( 'rules_review' );
		}
		$before = file_exists( $path ) ? $filesystem->get_contents( $path ) : '';
		if ( ! is_string( $before ) ) {
			return self::vwv_error( 'rules_read' );
		}
		$rules = self::vwv_rules( $all );
		if ( str_starts_with( $before, $rules ) ) {
			return true;
		}
		if ( str_contains( $before, '# BEGIN VaultWeave Protection' ) || str_contains( $before, '# END VaultWeave Protection' ) ) {
			return self::vwv_error( 'rules_review' );
		}
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) ) {
			return $value;
		}
		foreach ( $value['entries'] as $entry_key => $entry ) {
			if ( $entry_key === $value['lease']['entry'] && 'prepared' === $entry['status'] && ! $entry['batches'] ) {
				continue;
			}
			if ( 'unprotected' === $entry['status'] || $entry['selector'] !== $value['lease']['selector'] ) {
				continue;
			}
			foreach ( $entry['members'] as $member ) {
				if ( dirname( $config['root'] . '/' . $member['path'] ) === $directory ) {
					return self::vwv_error( 'existing_boundary_missing' );
				}
			}
		}
		if ( is_wp_error( self::vwv_fence( $claim ) ) || ( file_exists( $path ) ? $filesystem->get_contents( $path ) : '' ) !== $before || ! $filesystem->put_contents( $path, $rules . $before, FS_CHMOD_FILE ) || $filesystem->get_contents( $path ) !== $rules . $before ) {
			return self::vwv_error( 'rules_write' );
		}
		return true;
	}

	/**
	 * Publishes a new nonsecret deny marker without rewriting a sibling dispatcher.
	 *
	 * @since 1.0.0
	 * @param array  $member Exact source descriptor.
	 * @param array  $config Current root configuration.
	 * @param string $claim Exact active effect claim.
	 * @param bool   $owned Whether this receipt already owns this marker.
	 * @return bool|WP_Error True for the exact owned marker, or explicit failure.
	 */
	private static function vwv_marker( array $member, array $config, $claim, $owned ) {
		$path       = $config['root'] . '/' . $member['path'] . '.vwv-deny';
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) || is_wp_error( self::vwv_fence( $claim ) ) || strlen( wp_basename( $path ) ) > 240 || is_link( $path ) ) {
			return self::vwv_error( 'marker' );
		}
		$content = "VaultWeave nonsecret source boundary\n";
		if ( file_exists( $path ) ) {
			return $owned && is_file( $path ) && $filesystem->get_contents( $path ) === $content ? true : self::vwv_error( 'marker_review' );
		}
		$partial = dirname( $path ) . '/.vwv-' . bin2hex( random_bytes( 16 ) ) . '.vwv-partial';
		if ( file_exists( $partial ) || ! $filesystem->put_contents( $partial, $content, FS_CHMOD_FILE ) ) {
			return self::vwv_error( 'marker_write' );
		}
		$published = ! is_wp_error( self::vwv_fence( $claim ) ) && ! file_exists( $path ) && link( $partial, $path );
		wp_delete_file( $partial );
		return $published && $filesystem->get_contents( $path ) === $content ? true : self::vwv_error( 'marker_write' );
	}

	/**
	 * Converts a contained relative source to its exact configured public URL.
	 *
	 * @since 1.0.0
	 * @param string $relative Validated source path.
	 * @param array  $config Trusted server mapping.
	 * @return string Encoded source URL without secrets.
	 */
	private static function vwv_source_url( $relative, array $config ) {
		return $config['base_url'] . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $relative ) ) );
	}

	/**
	 * Requires actual bounded same-origin HTTP denial, without redirects or cookies.
	 *
	 * @since 1.0.0
	 * @param string     $url Trusted configured source or directory URL.
	 * @param array|null $member Optional actual source descriptor for response comparison.
	 * @param array|null $config Optional verified local root for response comparison.
	 * @return bool|WP_Error True for denied source access or explicit failure.
	 */
	private static function vwv_denied( $url, ?array $member = null, ?array $config = null ) {
		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 1024,
				'headers'             => array(
					'Cache-Control' => 'no-cache',
					'Range'         => 'bytes=0-0',
				),
				'cookies'             => array(),
				'sslverify'           => true,
			)
		);
		if ( is_wp_error( $response ) || ! in_array( wp_remote_retrieve_response_code( $response ), array( 403, 404 ), true ) ) {
			return self::vwv_error( 'http_boundary' ); }
		if ( null !== $member && null !== $config && 0 < $member['size'] ) {
			try {
				$file   = new SplFileObject( $config['root'] . '/' . $member['path'], 'rb' );
				$prefix = $file->fread( min( 1024, $member['size'] ) );
				$body   = wp_remote_retrieve_body( $response );
				if ( '' !== $prefix && ( str_contains( $body, $prefix ) || ( str_starts_with( $prefix, $body ) && '' !== $body ) ) ) {
					return self::vwv_error( 'http_source_bytes' ); }
			} catch ( Throwable $exception ) {
				return self::vwv_error( 'source_read' ); }
		}
		return true;
	}

	/**
	 * Rechecks source bytes, immutable rules and known exact source HTTP URLs.
	 *
	 * @since 1.0.0
	 * @param array  $members Exact inventoried sources.
	 * @param array  $config Current configuration.
	 * @param bool   $all Full custom-directory denial or exact media markers.
	 * @param string $claim Current active effect claim.
	 * @return bool|WP_Error True only for current verified boundary and source bytes.
	 */
	private static function vwv_verify_boundary( array $members, array $config, $all, $claim ) {
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		$deadline = microtime( true ) + 20;
		foreach ( $members as $member ) {
			if ( microtime( true ) > $deadline || is_wp_error( self::vwv_fence( $claim ) ) || self::vwv_member( $member['path'], $config ) !== $member ) {
				return self::vwv_error( 'source_or_context_changed' );
			}
			$directory = $all ? $config['root'] : dirname( $config['root'] . '/' . $member['path'] );
			$rules     = $filesystem->get_contents( $directory . '/.htaccess' );
			if ( ! is_string( $rules ) || ! str_starts_with( $rules, self::vwv_rules( $all ) ) || is_link( $directory . '/.htaccess' ) || ( ! $all && ( is_link( $config['root'] . '/' . $member['path'] . '.vwv-deny' ) || $filesystem->get_contents( $config['root'] . '/' . $member['path'] . '.vwv-deny' ) !== "VaultWeave nonsecret source boundary\n" ) ) || true !== self::vwv_denied( self::vwv_source_url( $member['path'], $config ), $member, $config ) ) {
				return self::vwv_error( 'http_boundary' );
			}
		}
		return true;
	}
	/**
	 * Protects an approved directory and prepares bounded native import rows.
	 *
	 * Omitted paths select at most one hundred supported files. Explicit paths let
	 * the existing importer process a larger approved root in separate batches.
	 *
	 * @since 1.0.0
	 * @param string $selector Configured opaque root selector.
	 * @param int    $actor Actual current manager or genuine claimed-job manager.
	 * @param array  $paths Optional exact relative paths, never absolute paths.
	 * @return array|WP_Error Actual prepared status or explicit failure.
	 */
	public static function vwv_root( $selector, $actor, array $paths = array() ) {
		return VWV_Source_Runtime::vwv_with_fence(
			'protection',
			'protect',
			$actor,
			$selector,
			0,
			static function () use ( $actor, $selector, $paths ) {
				$config = self::vwv_authority( 'protect', $actor, $selector );
				if ( is_wp_error( $config ) || ! class_exists( 'VWV_Imports' ) || count( $paths ) > 100 || ! array_is_list( $paths ) ) {
					return self::vwv_error( 'root_setup' );
				}
				foreach ( $paths as $path ) {
					if ( ! self::vwv_relative( $path ) ) {
						return self::vwv_error( 'selection' ); }
				}
				$inventory = self::vwv_scan( $config );
				if ( is_wp_error( $inventory ) ) {
					return $inventory;
				}
				if ( ! $paths ) {
					$paths = $inventory;
				}
				if ( ! $paths || count( $paths ) > 100 || count( array_unique( $paths, SORT_REGULAR ) ) !== count( $paths ) || array_diff( $paths, $inventory ) ) {
					return self::vwv_error( 'selection_limit' );
				}
				$members = array();
				$bytes   = 0;
				foreach ( $paths as $path ) {
					$member = self::vwv_member( $path, $config );
					if ( is_wp_error( $member ) ) {
						return $member;
					}
					$bytes += $member['size'];
					if ( 268435456 < $bytes ) {
						return self::vwv_error( 'byte_limit' );
					}
					$members[] = $member;
				}
				return self::vwv_protect( $selector, 0, $actor, $config, $members );
			}
		);
	}

	/**
	 * Enumerates a bounded root while rejecting nested rules and redirected entries.
	 *
	 * @since 1.0.0
	 * @param array $config Exact current root configuration.
	 * @return array|WP_Error Sorted permitted source paths or failure.
	 */
	private static function vwv_scan( array $config ) {
		$pending  = array( '' );
		$paths    = array();
		$count    = 0;
		$deadline = microtime( true ) + 20;
		$settings = VWV_Store::vwv_settings();
		$allowed  = array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) );
		try {
			while ( $pending ) {
				$relative  = array_pop( $pending );
				$directory = new DirectoryIterator( $config['root'] . ( '' === $relative ? '' : '/' . $relative ) );
				foreach ( $directory as $item ) {
					if ( $item->isDot() ) {
						continue;
					}
					$path   = ( '' === $relative ? '' : $relative . '/' ) . $item->getFilename();
					$actual = realpath( $config['root'] . '/' . $path );
					if ( ++$count > 1000 || microtime( true ) > $deadline || $item->isLink() || false === $actual || strtolower( wp_normalize_path( $actual ) ) !== strtolower( $config['root'] . '/' . $path ) ) {
						return self::vwv_error( 'folder_limit_or_redirect' );
					}
					if ( '.htaccess' === strtolower( $item->getFilename() ) ) {
						if ( '' !== $relative ) {
							return self::vwv_error( 'nested_server_rules' );
						}
						continue;
					}
					if ( ! self::vwv_relative( $path ) ) {
						return self::vwv_error( 'source_name' );
					}
					if ( $item->isDir() ) {
						$pending[] = $path;
					} elseif ( $item->isFile() && in_array( strtolower( pathinfo( $path, PATHINFO_EXTENSION ) ), $allowed, true ) ) {
						$paths[] = $path;
					} elseif ( ! $item->isFile() ) {
						return self::vwv_error( 'source_type' );
					}
				}
			}
		} catch ( UnexpectedValueException $exception ) {
			return self::vwv_error( 'folder_read' );
		}
		sort( $paths, SORT_STRING );
		return $paths;
	}

	/**
	 * Protects every persisted known derivative of one authorized native attachment.
	 *
	 * @since 1.0.0
	 * @param int $attachment Exact native attachment ID.
	 * @param int $actor Current uploader/manager or genuine claimed-job owner.
	 * @return array|WP_Error Actual prepared status or explicit failure.
	 */
	public static function vwv_media( $attachment, $actor ) {
		return VWV_Source_Runtime::vwv_with_fence(
			'protection',
			'protect',
			$actor,
			'media',
			$attachment,
			static function () use ( $actor, $attachment ) {
				if ( ! is_int( $attachment ) || 1 > $attachment || ! class_exists( 'VWV_Imports' ) ) {
					return self::vwv_error( 'media' );
				}
				$config  = self::vwv_authority( 'protect', $actor, 'media', $attachment );
				$members = is_wp_error( $config ) ? $config : self::vwv_inventory( $attachment, $config );
				return is_wp_error( $members ) ? $members : self::vwv_protect( 'media', $attachment, $actor, $config, $members );
			}
		);
	}

	/**
	 * Composes exact source rows through the existing durable importer.
	 *
	 * @since 1.0.0
	 * @param string $selector Exact configured selector.
	 * @param int    $attachment Optional native media identity.
	 * @param int    $actor Actual authorized subject.
	 * @param array  $config Current root configuration.
	 * @param array  $members Actual verified source inventory.
	 * @return array|WP_Error Safe preparation result or retained uncertain failure.
	 */
	private static function vwv_protect( $selector, $attachment, $actor, array $config, array $members ) {
		$key   = hash( 'sha256', wp_json_encode( array( $selector, $attachment, $attachment ? array() : array_column( $members, 'path' ) ) ) );
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) ) {
			return $value;
		}
		$old = $value['entries'][ $key ] ?? null;
		if ( is_array( $old ) && ( self::vwv_fingerprint( $config ) !== $old['config'] || $old['members'] !== $members ) ) {
			return self::vwv_error( 'changed_source_review' );
		}
		$receipt = is_array( $old ) ? $old : array(
			'selector'   => $selector,
			'attachment' => $attachment,
			'config'     => self::vwv_fingerprint( $config ),
			'revision'   => $config['revision'],
			'members'    => $members,
			'batches'    => array(),
			'status'     => 'prepared',
			'maps'       => array(),
			'boundaries' => array(),
		);
		$claim   = self::vwv_claim( $selector, $attachment, $actor, $key, $config, $receipt );
		if ( is_wp_error( $claim ) ) {
			return $claim;
		}
		if ( 0 === $attachment ) {
			$installed = self::vwv_install( $config['root'], true, $claim );
			if ( is_wp_error( $installed ) || true !== self::vwv_denied( $config['base_url'] . '/' ) ) {
				return self::vwv_error( 'directory_boundary' );
			}
		} else {
			foreach ( $members as $member ) {
				$directory = dirname( $config['root'] . '/' . $member['path'] );
				$installed = self::vwv_media_rules( $directory, $config, $claim );
				$marker    = is_wp_error( $installed ) ? $installed : self::vwv_marker( $member, $config, $claim, is_array( $old ) );
				if ( is_wp_error( $marker ) ) {
					return $marker;
				}
			}
		}
		$verified = self::vwv_verify_boundary( $members, $config, 0 === $attachment, $claim );
		if ( is_wp_error( $verified ) ) {
			return $verified;
		}
		$receipt['boundaries'] = self::vwv_boundary_hashes( $members, $config, 0 === $attachment );
		if ( is_wp_error( $receipt['boundaries'] ) ) {
			return $receipt['boundaries']; }
		if ( is_array( $old ) && 'unprotected' === $old['status'] ) {
			return self::vwv_reprotect( $key, $receipt, $config, $claim, $actor );
		}
		$rows = array();
		if ( $attachment ) {
			$rows[] = self::vwv_row( 'media_' . $attachment, $members, $config );
		} else {
			foreach ( $members as $member ) {
				$rows[] = self::vwv_row( 'path_' . substr( hash( 'sha256', wp_json_encode( $member['path'] ) ), 0, 32 ), array( $member ), $config );
			}
		}
		foreach ( $rows as $row ) {
			if ( is_wp_error( $row ) ) {
				return $row;
			}
		}
		$prepared = VWV_Imports::vwv_prepare(
			array(
				'schema'  => 1,
				'records' => $rows,
			),
			$actor,
			$selector
		);
		if ( is_wp_error( $prepared ) || is_wp_error( self::vwv_fence( $claim ) ) || ! self::vwv_hex( $prepared['id'] ?? null, 64 ) ) {
			return self::vwv_error( 'import_prepare' );
		}
		$receipt['batches'] = array( $prepared['id'] );
		$result             = self::vwv_save( $key, $receipt, $claim );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$released = self::vwv_release( $claim );
		return is_wp_error( $released ) ? $released : self::vwv_status( $selector, $actor, $attachment );
	}

	/**
	 * Verifies ancestor media dispatchers without accepting nested overriding rules.
	 *
	 * @since 1.0.0
	 * @param string $directory Exact source parent directory.
	 * @param array  $config Trusted uploads configuration.
	 * @param string $claim Current effect claim.
	 * @return bool|WP_Error True for actual installed dispatchers or explicit failure.
	 */
	private static function vwv_media_rules( $directory, array $config, $claim ) {
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		$cursor          = $directory;
		$boundary_length = strlen( $config['root'] );
		$cursor_length   = strlen( $cursor );
		while ( $cursor_length >= $boundary_length ) {
			$path = $cursor . '/.htaccess';
			if ( file_exists( $path ) && ( is_link( $path ) || ! is_file( $path ) || filesize( $path ) > 65536 ) ) {
				return self::vwv_error( 'nested_server_rules' );
			}
			if ( $cursor !== $directory && $cursor !== $config['root'] && file_exists( $path ) && ! str_starts_with( (string) $filesystem->get_contents( $path ), self::vwv_rules( false ) ) ) {
				return self::vwv_error( 'nested_server_rules' );
			}
			if ( $cursor === $config['root'] ) {
				break;
			}
			$cursor        = dirname( $cursor );
			$cursor_length = strlen( $cursor );
		}
		return self::vwv_install( $directory, false, $claim );
	}

	/**
	 * Creates one exact native transfer row without credentials or filesystem paths.
	 *
	 * @since 1.0.0
	 * @param string $key Stable row identity.
	 * @param array  $members Actual contained source members.
	 * @param array  $config Trusted owner and native policy.
	 * @return array|WP_Error Exact importer row or unsupported policy failure.
	 */
	private static function vwv_row( $key, array $members, array $config ) {
		if ( $config['policy']['passwords'] ?? array() ) {
			return self::vwv_error( 'policy_review' );
		}
		$version = substr( hash( 'sha256', 'version:' . $key ), 0, 24 );
		$result  = array();
		foreach ( $members as $member ) {
			$result[] = array(
				'key'    => substr( hash( 'sha256', 'member:' . $member['path'] ), 0, 24 ),
				'name'   => $member['name'],
				'mime'   => $member['mime'],
				'size'   => $member['size'],
				'sha256' => $member['sha256'],
				'source' => array(
					'type' => 'local',
					'path' => $member['path'],
				),
			);
		}
		return array(
			'key'         => $key,
			'kind'        => 'document',
			'title'       => sanitize_text_field( $members[0]['name'] ),
			'description' => '',
			'owner'       => $config['owner'],
			'current'     => $version,
			'recipients'  => $config['policy']['users'],
			'fields'      => array(),
			'policy'      => array( 'file' => $config['policy'] ),
			'passwords'   => array(),
			'versions'    => array(
				array(
					'key'     => $version,
					'created' => 0,
					'notes'   => '',
					'members' => $result,
				),
			),
			'package'     => array(),
		);
	}

	/**
	 * Persists only a fenced receipt, preserving unrelated state and configuration.
	 *
	 * @since 1.0.0
	 * @param string $key Exact retained receipt identity.
	 * @param array  $receipt Complete bounded receipt.
	 * @param string $claim Exact active effect claim.
	 * @return array|WP_Error Actual changed state or explicit conflict.
	 */
	private static function vwv_save( $key, array $receipt, $claim ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $receipt, $claim ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || ( $value['lease']['claim'] ?? null ) !== $claim || ( $value['lease']['entry'] ?? null ) !== $key ) {
					return self::vwv_error( 'claim_changed' );
				}
				$value['entries'][ $key ] = $receipt;
				++$value['revision'];
				$state['protection'] = $value;
				return is_wp_error( self::vwv_state( $state ) ) ? self::vwv_error( 'capacity' ) : $state;
			}
		);
	}

	/**
	 * Advances only the existing importer and publishes independently verified maps.
	 *
	 * @since 1.0.0
	 * @param string $batch Actual retained import batch digest.
	 * @param int    $actor Current authorized actor or actual main-attested job owner.
	 * @param int    $limit Native bounded step limit from one to ten.
	 * @return array|WP_Error Native import progress or explicit failure.
	 */
	public static function vwv_step( $batch, $actor, $limit = 10 ) {
		$state = VWV_Admission::vwv_read();
		foreach ( is_array( $state ) ? ( $state['protection']['entries'] ?? array() ) : array() as $entry ) {
			if ( in_array( $batch, $entry['batches'] ?? array(), true ) ) {
				$selector = $entry['selector'];
				return VWV_Source_Runtime::vwv_with_fence(
					'protection',
					'step',
					$actor,
					$selector,
					$batch,
					static function () use ( $actor, $batch, $limit ) {
						$state = VWV_Admission::vwv_read();
						$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
						if ( is_wp_error( $value ) || ! self::vwv_hex( $batch, 64 ) || ! is_int( $limit ) || 1 > $limit || 10 < $limit ) {
							return self::vwv_error( 'batch' );
						}
						foreach ( $value['entries'] as $key => $entry ) {
							if ( ! in_array( $batch, $entry['batches'], true ) || 'unprotected' === $entry['status'] ) {
								continue;
							}
							$config = self::vwv_authority( 'step', $actor, $entry['selector'], $entry['attachment'] );
							if ( is_wp_error( $config ) || self::vwv_fingerprint( $config ) !== $entry['config'] ) {
								return self::vwv_error( 'configuration_changed' );
							}
							$claim = self::vwv_claim( $entry['selector'], $entry['attachment'], $actor, $key, $config );
							if ( is_wp_error( $claim ) ) {
								return $claim;
							}
							$verified = self::vwv_verify_boundary( $entry['members'], $config, 0 === $entry['attachment'], $claim );
							if ( is_wp_error( $verified ) ) {
								return $verified;
							}
							$result = VWV_Imports::vwv_step( $batch, $actor, $limit );
							$after  = VWV_Admission::vwv_read();
							if ( is_wp_error( $result ) || is_wp_error( $after ) || is_wp_error( self::vwv_fence( $claim, 'step' ) ) ) {
								return self::vwv_error( 'import_step' );
							}
							$verified = self::vwv_verify_boundary( $entry['members'], $config, 0 === $entry['attachment'], $claim );
							if ( is_wp_error( $verified ) || self::vwv_boundary_hashes( $entry['members'], $config, 0 === $entry['attachment'] ) !== $entry['boundaries'] ) {
								return self::vwv_error( 'boundary_changed' ); }
							$maps = self::vwv_native_maps( $entry, $after );
							if ( is_wp_error( $maps ) ) {
								return $maps;
							}
							$entry['maps']   = $maps;
							$entry['status'] = count( $maps ) === count( $entry['members'] ) ? 'protected' : 'prepared';
							$saved           = self::vwv_save( $key, $entry, $claim );
							if ( is_wp_error( $saved ) ) {
								return $saved;
							}
							$released = self::vwv_release( $claim );
							return is_wp_error( $released ) ? $released : $result;
						}
						return self::vwv_error( 'batch' );
					}
				);

			}
		}
		return self::vwv_error( 'batch' );
	}

	/**
	 * Derives exact current native maps from completed importer receipts and bytes.
	 *
	 * @since 1.0.0
	 * @param array $entry Actual retained source receipt.
	 * @param array $state Current native admission state.
	 * @return array|WP_Error Verified source maps or explicit corruption.
	 */
	private static function vwv_native_maps( array $entry, array $state ) {
		$maps = array();
		foreach ( $entry['batches'] as $batch ) {
			$rows = $state['imports']['batches'][ $batch ]['rows'] ?? null;
			if ( ! is_array( $rows ) ) {
				return self::vwv_error( 'import_receipt' );
			}
			foreach ( $rows as $row ) {
				if ( 'complete' !== ( $row['status'] ?? null ) ) {
					continue;
				}
				$record  = VWV_Store::vwv_record( $row['file'] );
				$receipt = is_array( $record ) ? ( $record['integration']['import'] ?? null ) : null;
				if ( ! is_array( $receipt ) || ( $receipt['operation'] ?? null ) !== $row['operation'] || ( $record['owner'] ?? null ) !== $row['row']['owner'] || ( $receipt['revision'] ?? null ) !== $entry['revision'] || 'private' !== get_post_status( $row['file'] ) || 'protected' !== ( $record['status'] ?? null ) ) {
					return self::vwv_error( 'native_receipt' );
				}
				foreach ( $row['row']['versions'] as $version ) {
					foreach ( $version['members'] as $member ) {
						$path     = $member['source']['path'] ?? '';
						$native   = array(
							'file'    => $row['file'],
							'version' => $receipt['versions'][ $version['key'] ] ?? '',
							'member'  => $receipt['members'][ $version['key'] ][ $member['key'] ] ?? '',
							'sha256'  => $member['sha256'],
							'size'    => $member['size'],
						);
						$expected = array_values(
							array_filter(
								$entry['members'],
								static function ( $source ) use ( $path ) {
									return $source['path'] === $path;
								}
							)
						);
						if ( 1 !== count( $expected ) || $expected[0]['sha256'] !== $native['sha256'] || $expected[0]['size'] !== $native['size'] || ! self::vwv_native( $native ) || isset( $maps[ $path ] ) ) {
							return self::vwv_error( 'native_member' );
						}
						$maps[ $path ] = $native;
					}
				}
			}
		}
		return $maps;
	}

	/**
	 * Requires the exact current private native member and actual immutable hash.
	 *
	 * @since 1.0.0
	 * @param array $map Exact persisted native mapping.
	 * @return bool Whether actual current native bytes match this mapping.
	 */
	private static function vwv_native( array $map ) {
		if ( ! is_int( $map['file'] ?? null ) || 1 > $map['file'] || ! self::vwv_hex( $map['version'] ?? null, 24 ) || ! self::vwv_hex( $map['member'] ?? null, 24 ) || ! self::vwv_hex( $map['sha256'] ?? null, 64 ) || ! is_int( $map['size'] ?? null ) || 0 > $map['size'] || 67108864 < $map['size'] ) {
			return false;
		}
		$record = VWV_Store::vwv_record( $map['file'] );
		if ( ! is_array( $record ) || 'protected' !== ( $record['status'] ?? null ) || ( $record['current'] ?? null ) !== $map['version'] || 'private' !== get_post_status( $map['file'] ) ) {
			return false;
		}
		$member = VWV_File_Runtime::vwv_identity( $map['file'], $map['version'], $map['member'] );
		return is_array( $member ) && ( $member['version'] ?? null ) === $map['version'] && ( $member['id'] ?? null ) === $map['member'] && ( $member['size'] ?? null ) === $map['size'] && ( $member['sha256'] ?? null ) === $map['sha256'];
	}

	/**
	 * Runs actual manager-selected bounded protection or unprotection steps.
	 *
	 * @since 1.0.0
	 * @param array $attachments Exact filtered native attachment IDs.
	 * @param int   $actor Current actual manager; no request-field impersonation.
	 * @param bool  $protect True protects; false requests native unprotection.
	 * @return array|WP_Error Per-item actual progress or permission failure.
	 */
	public static function vwv_bulk( array $attachments, $actor, $protect = true ) {
		if ( ! is_int( $actor ) || get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) || ! is_bool( $protect ) || ! array_is_list( $attachments ) || count( $attachments ) > 10 || count( array_unique( $attachments, SORT_REGULAR ) ) !== count( $attachments ) ) {
			return self::vwv_error( 'bulk' );
		}
		foreach ( $attachments as $attachment ) {
			if ( ! is_int( $attachment ) || 1 > $attachment ) {
				return self::vwv_error( 'bulk' );
			}
		}
		$result = array();
		foreach ( $attachments as $attachment ) {
			$outcome               = $protect ? self::vwv_media( $attachment, $actor ) : self::vwv_unprotect( $attachment, $actor );
			$result[ $attachment ] = is_wp_error( $outcome ) ? array( 'error' => $outcome->get_error_code() ) : $outcome;
			if ( is_wp_error( $outcome ) ) {
				break;
			}
		}
		return $result;
	}

	/**
	 * Checks the recorded Media protection associated with a native attachment.
	 *
	 * @since 1.0.0
	 * @param int $attachment Native WordPress attachment ID.
	 * @return bool Whether the native attachment page should stay private.
	 */
	public static function vwv_media_attachment_private( int $attachment ): bool {
		if ( 1 > $attachment ) {
			return false;
		}
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) ) {
			return false;
		}
		$key   = hash( 'sha256', wp_json_encode( array( 'media', $attachment, array() ) ) );
		$entry = $value['entries'][ $key ] ?? null;
		if ( ! $entry || 'media' !== $entry['selector'] || $attachment !== $entry['attachment'] || ! $entry['members'] || ! $entry['batches'] ) {
			return false;
		}

		$prepared = 'prepared' === $entry['status'];
		if ( $prepared && $entry['maps'] ) {
			return false;
		}
		if ( ! $prepared && 'protected' !== $entry['status'] ) {
			// A restore releases the exact lease only after verifying public delivery.
			$lease = $value['lease'];
			if ( 'unprotected' !== $entry['status']
				|| 'media' !== ( $lease['selector'] ?? null )
				|| ( $lease['attachment'] ?? null ) !== $attachment
				|| ( $lease['entry'] ?? null ) !== $key
				|| ( $lease['config'] ?? null ) !== $entry['config']
			) {
				return false;
			}
		}

		$maps = $entry['maps'];
		$seen = array();
		foreach ( $entry['members'] as $member ) {
			$path      = $member['path'];
			$directory = dirname( $path );
			if ( isset( $seen[ $path ] ) || ! isset( $entry['boundaries'][ '.' === $directory ? '' : $directory ] ) ) {
				return false;
			}
			$seen[ $path ] = true;
			if ( $prepared ) {
				continue;
			}
			$map = $maps[ $path ] ?? null;
			if ( ! $map || $member['sha256'] !== $map['sha256'] || $member['size'] !== $map['size'] ) {
				return false;
			}
			unset( $maps[ $path ] );
		}
		return ! $maps;
	}

	/**
	 * Returns safe actual setup/progress without exposing roots, source names or keys.
	 *
	 * @since 1.0.0
	 * @param string $selector Configured root selector.
	 * @param int    $actor Current authorized manager/uploader.
	 * @param int    $attachment Optional exact media identity.
	 * @return array Safe warning and bounded receipt DTO.
	 */
	public static function vwv_status( $selector, $actor, $attachment = 0 ) {
		$config = self::vwv_authority( 'status', $actor, $selector, $attachment );
		if ( is_wp_error( $config ) ) {
			if ( 'vwv_protection_disabled' === $config->get_error_code() ) {
				return array(
					'state'    => 'disabled',
					'warning'  => false,
					'receipts' => array(),
				);
			}
			return array(
				'state'    => 'setup_required',
				'warning'  => true,
				'message'  => __( 'Protection is unavailable until an approved source root and its server boundary are configured.', 'vaultweave' ),
				'receipts' => array(),
			);
		}
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) ) {
			return array(
				'state'    => 'recovery_required',
				'warning'  => true,
				'receipts' => array(),
			);
		}
		$rows = array();
		foreach ( $value['entries'] as $key => $entry ) {
			if ( $entry['selector'] === $selector && $entry['attachment'] === $attachment && self::vwv_fingerprint( $config ) === $entry['config'] ) {
				$rows[] = array(
					'id'      => $key,
					'status'  => $entry['status'],
					'members' => count( $entry['members'] ),
					'mapped'  => count( $entry['maps'] ),
					'batches' => $entry['batches'],
				);
			}
		}
		return array(
			'state'    => $value['lease'] ? 'recovery_required' : ( $rows ? 'prepared_or_protected' : 'configured_unverified' ),
			'warning'  => (bool) $value['lease'] || ! $rows,
			'receipts' => $rows,
			'revision' => $value['revision'],
		);
	}
	/**
	 * Removes only owned media markers after a genuine native unprotect transition.
	 *
	 * @since 1.0.0
	 * @param int $attachment Exact native attachment ID.
	 * @param int $actor Actual current manager.
	 * @return array|WP_Error Safe actual outcome or retained recovery failure.
	 */
	public static function vwv_unprotect( $attachment, $actor ) {
		return VWV_Source_Runtime::vwv_with_fence(
			'protection',
			'unprotect',
			$actor,
			'media',
			$attachment,
			static function () use ( $actor, $attachment ) {
				if ( ! is_int( $attachment ) || 1 > $attachment || get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) || ! is_callable( self::$vwv_restore ) ) {
					return self::vwv_error( 'restore_unavailable' );
				}
				$config = self::vwv_authority( 'unprotect', $actor, 'media', $attachment );
				$state  = VWV_Admission::vwv_read();
				$value  = is_wp_error( $state ) ? $state : self::vwv_state( $state );
				$key    = hash( 'sha256', wp_json_encode( array( 'media', $attachment, array() ) ) );
				$entry  = is_array( $value ) ? ( $value['entries'][ $key ] ?? null ) : null;
				if ( is_wp_error( $config ) || ! is_array( $entry ) || self::vwv_fingerprint( $config ) !== $entry['config'] || ! in_array( $entry['status'], array( 'protected', 'unprotected' ), true ) || count( $entry['maps'] ) !== count( $entry['members'] ) ) {
					return self::vwv_error( 'restore_review' );
				}
				$claim = self::vwv_claim( 'media', $attachment, $actor, $key, $config );
				if ( is_wp_error( $claim ) ) {
					return $claim;
				}
				$records  = array();
				$policies = array();
				foreach ( $entry['maps'] as $map ) {
					$record = VWV_Store::vwv_record( $map['file'] );
					if ( ! is_array( $record ) || ! in_array( $record['status'] ?? null, array( 'protected', 'pending' ), true ) || ( $record['current'] ?? null ) !== $map['version'] || 'private' !== get_post_status( $map['file'] ) ) {
						return self::vwv_error( 'restore_review' );
					}
					unset( $record['status'], $record['updated'] );
					$records[ $map['file'] ]  = $record;
					$policies[ $map['file'] ] = $state['policies'][ $map['file'] ] ?? null;
				}
				$request = array(
					'operation'  => 'unprotect',
					'claim'      => $claim,
					'actor'      => $actor,
					'attachment' => $attachment,
					'selector'   => 'media',
					'revision'   => $config['revision'],
					'config'     => $config,
					'receipt'    => $entry,
				);
				try {
					$outcome = call_user_func( self::$vwv_restore, $request );
				} catch ( Throwable $exception ) {
					return self::vwv_error( 'restore_uncertain' );
				}
				$after = VWV_Admission::vwv_read();
				if ( ! is_array( $outcome ) || true !== ( $outcome['unprotected'] ?? null ) || true !== ( $outcome['quiescent'] ?? null ) || ( $outcome['claim'] ?? null ) !== $claim || is_wp_error( $after ) || is_wp_error( self::vwv_fence( $claim, 'unprotect' ) ) || self::vwv_inventory( $attachment, $config ) !== $entry['members'] ) {
					return self::vwv_error( 'restore_unproved' );
				}
				foreach ( $records as $id => $expected ) {
					$current = VWV_Store::vwv_record( $id );
					if ( ! is_array( $current ) || 'pending' !== ( $current['status'] ?? null ) || 'private' !== get_post_status( $id ) || ( $after['policies'][ $id ] ?? null ) !== $policies[ $id ] ) {
						return self::vwv_error( 'restore_native_state' );
					}
					unset( $current['status'], $current['updated'] );
					if ( $current !== $expected ) {
						return self::vwv_error( 'restore_native_state' );
					}
				}
				$filesystem = self::vwv_filesystem();
				if ( is_wp_error( $filesystem ) ) {
					return self::vwv_error( 'restore_receipt' );
				}
				foreach ( $entry['members'] as $member ) {
					$marker = $config['root'] . '/' . $member['path'] . '.vwv-deny';
					if ( is_wp_error( self::vwv_fence( $claim, 'unprotect' ) ) || self::vwv_member( $member['path'], $config ) !== $member || is_link( $marker ) || ( file_exists( $marker ) && ( ! is_file( $marker ) || $filesystem->get_contents( $marker ) !== "VaultWeave nonsecret source boundary\n" ) ) ) {
						return self::vwv_error( 'restore_marker' );
					}
					if ( file_exists( $marker ) ) {
						wp_delete_file( $marker );
					}
					if ( file_exists( $marker ) ) {
						return self::vwv_error( 'restore_marker' );
					}
				}
				foreach ( $entry['members'] as $member ) {
					if ( is_wp_error( self::vwv_fence( $claim, 'unprotect' ) ) || true !== self::vwv_public_source( $member, $config ) ) {
						return self::vwv_error( 'restore_http' ); }
				}
				$after = VWV_Admission::vwv_read();
				if ( is_wp_error( $after ) || is_wp_error( self::vwv_fence( $claim, 'unprotect' ) ) || self::vwv_inventory( $attachment, $config ) !== $entry['members'] ) {
					return self::vwv_error( 'restore_unproved' );
				}
				foreach ( $records as $id => $expected ) {
					$current = VWV_Store::vwv_record( $id );
					if ( ! is_array( $current ) || 'pending' !== ( $current['status'] ?? null ) || 'private' !== get_post_status( $id ) || ( $after['policies'][ $id ] ?? null ) !== $policies[ $id ] ) {
						return self::vwv_error( 'restore_native_state' );
					}
					unset( $current['status'], $current['updated'] );
					if ( $current !== $expected ) {
						return self::vwv_error( 'restore_native_state' );
					}
				}
				$entry['status'] = 'unprotected';
				$saved           = self::vwv_save( $key, $entry, $claim );
				if ( is_wp_error( $saved ) ) {
					return self::vwv_error( 'restore_receipt' );
				}
				$released = self::vwv_release( $claim );
				return is_wp_error( $released ) ? $released : array(
					'attachment'         => $attachment,
					'status'             => 'unprotected',
					'originals_verified' => true,
				);
			}
		);
	}

	/**
	 * Releases an interrupted claim only after trusted exact worker-quiescence proof.
	 *
	 * The main recovery interface must verify its capability and nonce, show the
	 * retained effect, and require operator verification that its prior worker has
	 * stopped. An elapsed timestamp never proves quiescence or removes markers.
	 *
	 * @since 1.0.0
	 * @param string $claim Exact retained private effect claim.
	 * @param int    $revision Exact current protection namespace revision.
	 * @param int    $actor Actual current manager.
	 * @return array|WP_Error Reviewed recovery receipt or conflict.
	 */
	public static function vwv_recover( $claim, $revision, $actor ) {
		$state    = VWV_Admission::vwv_read();
		$selector = is_array( $state ) ? ( $state['protection']['lease']['selector'] ?? null ) : null;
		if ( ! is_string( $selector ) ) {
			return self::vwv_error( 'recovery_changed' );
		}
		return VWV_Source_Runtime::vwv_with_fence(
			'protection',
			'recover',
			$actor,
			$selector,
			array(
				'claim'    => $claim,
				'revision' => $revision,
			),
			static function () use ( $actor, $claim, $revision ) {
				if ( ! self::vwv_hex( $claim, 64 ) || ! is_int( $revision ) || get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) ) {
					return self::vwv_error( 'recovery_permission' );
				}
				$state = VWV_Admission::vwv_read();
				$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['revision'] !== $revision || ( $value['lease']['claim'] ?? null ) !== $claim ) {
					return self::vwv_error( 'recovery_changed' );
				}
				$lease  = $value['lease'];
				$config = self::vwv_authority( 'recover', $actor, $lease['selector'], $lease['attachment'] );
				if ( is_wp_error( $config ) || ( $config['quiescent_claim'] ?? null ) !== $claim || self::vwv_fingerprint( $config ) !== $lease['config'] ) {
					return self::vwv_error( 'recovery_quiescence' );
				}
				$result = VWV_Admission::vwv_change(
					static function ( $candidate ) use ( $claim, $revision ) {
						$current = self::vwv_state( $candidate );
						if ( is_wp_error( $current ) || $current['revision'] !== $revision || ( $current['lease']['claim'] ?? null ) !== $claim ) {
							return self::vwv_error( 'recovery_changed' );
						}
						$current['lease'] = array();
						++$current['revision'];
						$candidate['protection'] = $current;
						return $candidate;
					}
				);
				return is_wp_error( $result ) ? $result : array(
					'state'             => 'review_required',
					'revision'          => $result['protection']['revision'],
					'boundary_retained' => true,
				);
			}
		);
	}

	/**
	 * Replaces only an exact known source URL with a stable controlled route.
	 *
	 * No grant/token is created. The delivery route independently evaluates every
	 * current byte lock. Unknown URLs and any URL with a query remain unchanged.
	 *
	 * @since 1.0.0
	 * @param mixed $url Original rendered URL attribute.
	 * @return mixed Original value or exact controlled URL.
	 */
	public static function vwv_replace_url( $url ) {
		if ( ! is_string( $url ) || strlen( $url ) > 2048 || ! class_exists( 'VWV_Delivery' ) ) {
			return $url;
		}
		$parsed = wp_parse_url( $url );
		if ( ! is_array( $parsed ) || isset( $parsed['query'] ) || isset( $parsed['user'] ) || isset( $parsed['pass'] ) || str_starts_with( $url, '//' ) ) {
			return $url;
		}
		$fragment  = isset( $parsed['fragment'] ) ? '#' . $parsed['fragment'] : '';
		$candidate = '' !== $fragment ? substr( $url, 0, -strlen( $fragment ) ) : $url;
		if ( str_starts_with( $candidate, '/' ) ) {
			$home      = wp_parse_url( home_url( '/' ) );
			$candidate = $home['scheme'] . '://' . $home['host'] . ( isset( $home['port'] ) ? ':' . $home['port'] : '' ) . $candidate;
		}
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) || $value['lease'] ) {
			return $url;
		}
		foreach ( $value['entries'] as $entry ) {
			if ( 'protected' !== $entry['status'] ) {
				continue;
			}
			$config = self::vwv_authority( 'render', get_current_user_id(), $entry['selector'], $entry['attachment'] );
			if ( is_wp_error( $config ) || self::vwv_fingerprint( $config ) !== $entry['config'] ) {
				continue;
			}
			foreach ( $entry['members'] as $member ) {
				if ( self::vwv_source_url( $member['path'], $config ) !== $candidate || ! isset( $entry['maps'][ $member['path'] ] ) ) {
					continue;
				}
				$map = $entry['maps'][ $member['path'] ];
				if ( $map['sha256'] !== $member['sha256'] || $map['size'] !== $member['size'] || ! self::vwv_native( $map ) || self::vwv_boundary_hashes( $entry['members'], $config, 0 === $entry['attachment'] ) !== $entry['boundaries'] || ! self::vwv_current_boundary( $member, $config, 0 === $entry['attachment'] ) ) {
					return $url;
				}
				return VWV_Delivery::vwv_url(
					$map['file'],
					array(
						'version' => $map['version'],
						'member'  => $map['member'],
						'inline'  => 1,
					)
				) . $fragment;
			}
		}
		return $url;
	}

	/**
	 * Checks that published source rules, markers and bytes remain unchanged locally.
	 *
	 * HTTP was proved before map publication; final server/CDN behavior remains a
	 * deployment invariant and is not inferred afresh from a local file read.
	 *
	 * @since 1.0.0
	 * @param array $member Exact source descriptor.
	 * @param array $config Current trusted source root.
	 * @param bool  $all Full root denial or exact marker dispatcher.
	 * @return bool Whether the locally retained boundary is still exact.
	 */
	private static function vwv_current_boundary( array $member, array $config, $all ) {
		$filesystem = self::vwv_filesystem();
		$directory  = $all ? $config['root'] : dirname( $config['root'] . '/' . $member['path'] );
		if ( is_wp_error( $filesystem ) || is_link( $directory . '/.htaccess' ) || ! is_file( $directory . '/.htaccess' ) || filesize( $directory . '/.htaccess' ) > 65536 || ! str_starts_with( (string) $filesystem->get_contents( $directory . '/.htaccess' ), self::vwv_rules( $all ) ) || self::vwv_member( $member['path'], $config ) !== $member ) {
			return false;
		}
		if ( $all ) {
			$parent = dirname( $config['root'] . '/' . $member['path'] );
			while ( $parent !== $config['root'] ) {
				if ( file_exists( $parent . '/.htaccess' ) || is_link( $parent . '/.htaccess' ) ) {
					return false;
				}
				$parent = dirname( $parent );
			}
			return true;
		}
		$marker = $config['root'] . '/' . $member['path'] . '.vwv-deny';
		return ! is_link( $marker ) && is_file( $marker ) && $filesystem->get_contents( $marker ) === "VaultWeave nonsecret source boundary\n";
	}

	/**
	 * Rewrites only actual native URL attributes, preserving text and other HTML.
	 *
	 * @since 1.0.0
	 * @param mixed $html Original rendered HTML.
	 * @return mixed Safely transformed HTML or unchanged input.
	 */
	public static function vwv_rewrite_html( $html ) {
		if ( ! is_string( $html ) || strlen( $html ) > 2097152 || ! class_exists( 'WP_HTML_Tag_Processor' ) ) {
			return $html;
		}
		$processor = new WP_HTML_Tag_Processor( $html );
		$tags      = array(
			'A'      => array( 'href' ),
			'IMG'    => array( 'src' ),
			'SOURCE' => array( 'src' ),
			'AUDIO'  => array( 'src' ),
			'VIDEO'  => array( 'src', 'poster' ),
			'IFRAME' => array( 'src' ),
			'EMBED'  => array( 'src' ),
			'OBJECT' => array( 'data' ),
		);
		$count     = 0;
		while ( $processor->next_tag() ) {
			if ( ++$count > 5000 ) {
				return $html;
			}
			$tag = $processor->get_tag();
			foreach ( $tags[ $tag ] ?? array() as $attribute ) {
				$url         = $processor->get_attribute( $attribute );
				$replacement = self::vwv_replace_url( $url );
				if ( $replacement !== $url ) {
					$processor->set_attribute( $attribute, $replacement );
				}
			}
			if ( in_array( $tag, array( 'IMG', 'SOURCE' ), true ) ) {
				$value       = $processor->get_attribute( 'srcset' );
				$replacement = self::vwv_html_srcset( $value );
				if ( $replacement !== $value ) {
					$processor->set_attribute( 'srcset', $replacement );
				}
			}
		}
		return $processor->get_updated_html();
	}

	/**
	 * Rewrites bounded unambiguous absolute/root-relative HTML srcset candidates.
	 *
	 * Data URLs, raw comma filenames, malformed or relative candidate sets stay
	 * unchanged. Native generated srcsets use the dedicated structured filter.
	 *
	 * @since 1.0.0
	 * @param mixed $value Actual native HTML srcset attribute.
	 * @return mixed Updated attribute or original unrecognized value.
	 */
	private static function vwv_html_srcset( $value ) {
		if ( ! is_string( $value ) || strlen( $value ) > 16384 ) {
			return $value;
		}
		$candidates = explode( ',', $value );
		if ( count( $candidates ) > 100 ) {
			return $value;
		}
		$parsed = array();
		foreach ( $candidates as $candidate ) {
			if ( ! preg_match( '~^\s*((?:https?://|/(?!/))[^\s,]+)(\s+(?:[1-9][0-9]*w|[0-9]+(?:\.[0-9]+)?x))?\s*$~D', $candidate, $match ) ) {
				return $value;
			}
			$parsed[] = $match[1];
		}
		foreach ( $candidates as $index => &$candidate ) {
			$replacement = self::vwv_replace_url( $parsed[ $index ] );
			if ( $replacement !== $parsed[ $index ] ) {
				$candidate = str_replace( $parsed[ $index ], $replacement, $candidate );
			}
		}
		unset( $candidate );
		return implode( ',', $candidates );
	}

	/**
	 * Preserves native srcset descriptors and changes only exact mapped URLs.
	 *
	 * @since 1.0.0
	 * @param mixed $sources Core generated candidate map.
	 * @return mixed Original structure with exact recognized URLs replaced.
	 */
	public static function vwv_srcset( $sources ) {
		if ( ! is_array( $sources ) || count( $sources ) > 100 ) {
			return $sources;
		}
		foreach ( $sources as &$source ) {
			if ( is_array( $source ) && is_string( $source['url'] ?? null ) ) {
				$source['url'] = self::vwv_replace_url( $source['url'] );
			}
		}
		unset( $source );
		return $sources;
	}
	/**
	 * Retains complete rule-file identities so later local edits withdraw mappings.
	 *
	 * @since 1.0.0
	 * @param array $members Actual source inventory.
	 * @param array $config Current trusted root.
	 * @param bool  $all Full directory denial or per-parent media dispatcher.
	 * @return array|WP_Error Relative directory to exact rule SHA256 map.
	 */
	private static function vwv_boundary_hashes( array $members, array $config, $all ) {
		$hashes = array();
		foreach ( $members as $member ) {
			$relative = $all || '.' === dirname( $member['path'] ) ? '' : dirname( $member['path'] );
			$path     = $config['root'] . ( '' === $relative ? '' : '/' . $relative ) . '/.htaccess';
			if ( ! is_file( $path ) || is_link( $path ) || filesize( $path ) > 65536 ) {
				return self::vwv_error( 'rules_changed' );
			}
			$digest = hash_file( 'sha256', $path );
			if ( ! self::vwv_hex( $digest, 64 ) ) {
				return self::vwv_error( 'rules_changed' );
			}
			$hashes[ $relative ] = $digest;
		}
		ksort( $hashes, SORT_STRING );
		return $hashes;
	}

	/**
	 * Reactivates an unchanged native receipt only through the actual main bridge.
	 *
	 * @since 1.0.0
	 * @param string $key Exact retained receipt identity.
	 * @param array  $entry Current unprotected receipt.
	 * @param array  $config Current root configuration.
	 * @param string $claim Active private effect claim.
	 * @param int    $actor Actual current actor.
	 * @return array|WP_Error Safe actual native transition result or retained failure.
	 */
	private static function vwv_reprotect( $key, array $entry, array $config, $claim, $actor ) {
		if ( ! is_callable( self::$vwv_restore ) ) {
			return self::vwv_error( 'restore_unavailable' );
		}
		$before = VWV_Admission::vwv_read();
		if ( is_wp_error( $before ) ) {
			return $before;
		}
		$records = array();
		foreach ( $entry['maps'] as $map ) {
			$record = VWV_Store::vwv_record( $map['file'] );
			if ( ! is_array( $record ) || 'pending' !== ( $record['status'] ?? null ) ) {
				return self::vwv_error( 'restore_review' );
			}
			unset( $record['status'], $record['updated'] );
			$records[ $map['file'] ] = $record;
		}
		$request = array(
			'operation'  => 'protect',
			'claim'      => $claim,
			'actor'      => $actor,
			'attachment' => $entry['attachment'],
			'selector'   => $entry['selector'],
			'revision'   => $config['revision'],
			'config'     => $config,
			'receipt'    => $entry,
		);
		try {
			$outcome = call_user_func( self::$vwv_restore, $request );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'restore_uncertain' );
		}
		$after = VWV_Admission::vwv_read();
		if ( ! is_array( $outcome ) || true !== ( $outcome['protected'] ?? null ) || true !== ( $outcome['quiescent'] ?? null ) || ( $outcome['claim'] ?? null ) !== $claim || is_wp_error( $after ) || is_wp_error( self::vwv_fence( $claim ) ) ) {
			return self::vwv_error( 'restore_unproved' );
		}
		foreach ( $records as $id => $expected ) {
			$current = VWV_Store::vwv_record( $id );
			if ( ! is_array( $current ) || 'protected' !== ( $current['status'] ?? null ) || ( $before['policies'][ $id ] ?? null ) !== ( $after['policies'][ $id ] ?? null ) ) {
				return self::vwv_error( 'restore_native_state' );
			}
			unset( $current['status'], $current['updated'] );
			if ( $current !== $expected ) {
				return self::vwv_error( 'restore_native_state' );
			}
		}
		foreach ( $entry['maps'] as $map ) {
			if ( ! self::vwv_native( $map ) ) {
				return self::vwv_error( 'native_member' );
			}
		}
		if ( count( $entry['maps'] ) !== count( $entry['members'] ) || is_wp_error( self::vwv_verify_boundary( $entry['members'], $config, false, $claim ) ) ) {
			return self::vwv_error( 'restore_unproved' );
		}
		$entry['status'] = 'protected';
		$result          = self::vwv_save( $key, $entry, $claim );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$released = self::vwv_release( $claim );
		return is_wp_error( $released ) ? $released : self::vwv_status( $entry['selector'], $actor, $entry['attachment'] );
	}
	/**
	 * Checks a bounded HTTP source prefix after authorized native unprotection.
	 *
	 * @since 1.0.0
	 * @param array $member Exact original descriptor.
	 * @param array $config Trusted root and URL mapping.
	 * @return bool|WP_Error True for matching prefix or explicit failure.
	 */
	private static function vwv_public_source( array $member, array $config ) {
		$end      = min( 1023, max( 0, $member['size'] - 1 ) );
		$response = wp_remote_get(
			self::vwv_source_url( $member['path'], $config ),
			array(
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 1024,
				'headers'             => array(
					'Cache-Control' => 'no-cache',
					'Range'         => 'bytes=0-' . $end,
				),
				'cookies'             => array(),
				'sslverify'           => true,
			)
		);
		if ( is_wp_error( $response ) || ! in_array( wp_remote_retrieve_response_code( $response ), array( 200, 206 ), true ) ) {
			return self::vwv_error( 'restore_http' );
		}
		if ( 206 === wp_remote_retrieve_response_code( $response ) && wp_remote_retrieve_header( $response, 'content-range' ) !== 'bytes 0-' . $end . '/' . $member['size'] ) {
			return self::vwv_error( 'restore_http_range' );
		}
		try {
			$file     = new SplFileObject( $config['root'] . '/' . $member['path'], 'rb' );
			$expected = 0 === $member['size'] ? '' : $file->fread( $end + 1 );
			return wp_remote_retrieve_body( $response ) === $expected ? true : self::vwv_error( 'restore_http_bytes' );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'source_read' );
		}
	}
	/**
	 * Produces a safe translated failure with a stable actionable code.
	 *
	 * @since 1.0.0
	 * @param string $code Stable diagnostic suffix.
	 * @return WP_Error Failure without absolute paths.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_protection_' . $code, __( 'Protection needs attention. Check source setup, current permissions and the retained operation before retrying.', 'vaultweave' ) );
	}
	/**
	 * Identifies only a currently receipt-owned root control file during pull.
	 *
	 * @since 1.0.0
	 * @param string $selector Configured directory selector.
	 * @param int    $actor Actual current manager or genuine claimed-job owner.
	 * @param string $relative Scanner-verified source-relative path.
	 * @param array  $context Current Imports context, compared with native authority.
	 * @return array|false|WP_Error Recheckable identity, unrelated file, or review failure.
	 */
	public static function vwv_pull_control( $selector, $actor, $relative, array $context ) {
		if ( ! is_string( $relative ) || str_contains( $relative, '/' ) || '.htaccess' !== strtolower( $relative ) ) {
			return false;
		}
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $value ) ) {
			return $value;
		}
		$references = array();
		foreach ( $value['entries'] as $key => $entry ) {
			if ( $entry['selector'] === $selector && 0 === $entry['attachment'] && isset( $entry['boundaries'][''] ) ) {
				$references[ $key ] = $entry;
			}
		}
		if ( ! $references ) {
			return false;
		}
		$config = self::vwv_authority( 'status', $actor, $selector );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		foreach ( array( 'root', 'revision', 'owner', 'policy', 'base_url' ) as $field ) {
			if ( ( $context[ $field ] ?? null ) !== $config[ $field ] ) {
				return self::vwv_error( 'pull_control_configuration' );
			}
		}
		if ( $value['lease'] && $value['lease']['selector'] === $selector ) {
			return self::vwv_error( 'busy_or_recovery' );
		}
		$path   = $config['root'] . '/' . $relative;
		$actual = realpath( $path );
		if ( realpath( $config['root'] . '/.htaccess' ) !== $actual ) {
			return false;
		}
		$identity = self::vwv_pull_control_file( $path );
		if ( is_wp_error( $identity ) ) {
			return $identity;
		}
		$fingerprint = self::vwv_fingerprint( $config );
		foreach ( $references as $key => $entry ) {
			if ( $entry['config'] !== $fingerprint || $entry['revision'] !== $config['revision'] || ! in_array( $entry['status'], array( 'prepared', 'protected' ), true ) || ! $entry['batches'] || $entry['boundaries'][''] !== $identity['sha256'] ) {
				return self::vwv_error( 'pull_control_review' );
			}
			$references[ $key ] = hash( 'sha256', wp_json_encode( $entry ) );
		}
		ksort( $references, SORT_STRING );
		return array(
			'relative'      => basename( $actual ),
			'configuration' => $fingerprint,
			'references'    => $references,
			'file'          => $identity,
		);
	}

	/**
	 * Reads one bounded regular control file without following a redirected path.
	 *
	 * @since 1.0.0
	 * @param string $path Actual native root control path, never browser input.
	 * @return array|WP_Error Open-file identity and full retained byte digest.
	 */
	private static function vwv_pull_control_file( $path ) {
		clearstatcache( true, $path );
		if ( is_link( $path ) || ! is_file( $path ) ) {
			return self::vwv_error( 'pull_control_type' );
		}
		try {
			$file   = new SplFileObject( $path, 'rb' );
			$before = $file->fstat();
			if ( ! is_array( $before ) || 0100000 !== ( $before['mode'] & 0170000 ) || 0 > $before['size'] || 65536 < $before['size'] ) {
				return self::vwv_error( 'pull_control_size' );
			}
			$bytes = $file->fread( 65537 );
			$after = $file->fstat();
			clearstatcache( true, $path );
			$native = new SplFileInfo( $path );
			$rules  = self::vwv_rules( true );
			if ( ! is_string( $bytes ) || strlen( $bytes ) !== $before['size'] || ! is_array( $after ) || array_intersect_key( $after, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) !== array_intersect_key( $before, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) || $native->isLink() || ! $native->isFile() || $native->getInode() !== $before['ino'] || $native->getSize() !== $before['size'] || $native->getMTime() !== $before['mtime'] || ! str_starts_with( $bytes, $rules ) || 1 !== substr_count( $bytes, '# BEGIN VaultWeave Protection' ) || 1 !== substr_count( $bytes, '# END VaultWeave Protection' ) ) {
				return self::vwv_error( 'pull_control_identity' );
			}
			return array(
				'sha256' => hash( 'sha256', $bytes ),
				'stat'   => array_intersect_key( $before, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ),
			);
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'pull_control_read' );
		}
	}


	/**
	 * Proves a completed source mapping without changing its claims or bytes.
	 *
	 * @since 1.0.0
	 * @param string $batch Exact retained import batch ID.
	 * @param int    $actor Current subject or genuine claimed-job owner.
	 * @return array|WP_Error Current entry and native publication digests.
	 */
	public static function vwv_completion_proof( $batch, $actor ) {
		if ( ! self::vwv_hex( $batch, 64 ) || ! is_int( $actor ) || 1 > $actor ) {
			return self::vwv_error( 'completion' ); }
		$state = VWV_Admission::vwv_read();
		$value = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		$input = is_array( $state ) ? ( $state['imports']['batches'][ $batch ] ?? null ) : null;
		if ( is_wp_error( $value ) || ! self::vwv_hex( $batch, 64 ) || ! is_int( $actor ) || 1 > $actor || ! is_array( $input ) || ( $input['actor'] ?? null ) !== $actor ) {
			return self::vwv_error( 'completion' );
		}
		$matches = array();
		foreach ( $value['entries'] as $key => $entry ) {
			if ( in_array( $batch, $entry['batches'], true ) ) {
				$matches[ $key ] = $entry;
			}
		}
		if ( 1 !== count( $matches ) ) {
			return self::vwv_error( 'completion_reference' );
		}
		$key    = array_key_first( $matches );
		$entry  = $matches[ $key ];
		$config = self::vwv_authority( 'status', $actor, $entry['selector'], $entry['attachment'] );
		if ( is_wp_error( $config ) || 'protected' !== $entry['status'] || ! $entry['members'] || count( $entry['members'] ) !== count( $entry['maps'] ) || ( $input['root'] ?? null ) !== $entry['selector'] || ( $input['revision'] ?? null ) !== $entry['revision'] || $config['revision'] !== $entry['revision'] || self::vwv_fingerprint( $config ) !== $entry['config'] ) {
			return self::vwv_error( 'completion_configuration' );
		}
		if ( ! is_array( $input['rows'] ?? null ) || ! array_is_list( $input['rows'] ) || ! $input['rows'] || count( $input['rows'] ) > 100 ) {
			return self::vwv_error( 'completion_row' ); }
		foreach ( $input['rows'] as $row ) {
			if ( ! is_array( $row ) || ! is_int( $row['file'] ?? null ) || $row['file'] < 1 || ! self::vwv_hex( $row['operation'] ?? null, 64 ) || ! is_array( $row['row'] ?? null ) || ! is_int( $row['row']['owner'] ?? null ) || $row['row']['owner'] < 1 || ! is_array( $row['row']['versions'] ?? null ) || ! array_is_list( $row['row']['versions'] ) || ! $row['row']['versions'] || count( $row['row']['versions'] ) > 20 ) {
				return self::vwv_error( 'completion_row' ); }
			foreach ( $row['row']['versions'] as $version ) {
				if ( ! is_array( $version ) || ! self::vwv_hex( $version['key'] ?? null, 24 ) || ! is_array( $version['members'] ?? null ) || ! array_is_list( $version['members'] ) || ! $version['members'] || count( $version['members'] ) > 100 ) {
					return self::vwv_error( 'completion_row' ); }
				foreach ( $version['members'] as $member ) {
					if ( ! is_array( $member ) || ! self::vwv_hex( $member['key'] ?? null, 24 ) || ! self::vwv_hex( $member['sha256'] ?? null, 64 ) || ! is_int( $member['size'] ?? null ) || $member['size'] < 0 || $member['size'] > 67108864 || ! is_array( $member['source'] ?? null ) || ! self::vwv_relative( $member['source']['path'] ?? null ) ) {
						return self::vwv_error( 'completion_row' ); }
				}
			}
		}
		if ( 0 < $entry['attachment'] ) {
			$members = self::vwv_inventory( $entry['attachment'], $config );
			if ( is_wp_error( $members ) || $members !== $entry['members'] ) {
				return self::vwv_error( 'completion_source' ); }
		} else {
			foreach ( $entry['members'] as $member ) {
				$current = self::vwv_member( $member['path'], $config );
				if ( is_wp_error( $current ) || $current !== $member ) {
					return self::vwv_error( 'completion_source' ); }
			}
		}
		$maps = self::vwv_native_maps( $entry, $state );
		if ( is_wp_error( $maps ) || $maps !== $entry['maps'] ) {
			return self::vwv_error( 'completion_maps' );
		}
		$native = array();
		foreach ( $input['rows'] as $row ) {
			if ( 'complete' !== ( $row['status'] ?? null ) || array() !== ( $row['review'] ?? null ) || '' !== ( $row['error'] ?? null ) ) {
				return self::vwv_error( 'completion_row' );
			}
			$record  = VWV_Store::vwv_record( $row['file'] );
			$receipt = is_array( $record ) ? ( $record['integration']['import'] ?? null ) : null;
			if ( ! is_array( $receipt ) || isset( $record['integration']['import_pending'] ) || ( $receipt['source_metadata'] ?? null ) !== ( $row['source_metadata'] ?? null ) || ! is_array( $receipt['versions'] ?? null ) || ! is_array( $receipt['members'] ?? null ) ) {
				return self::vwv_error( 'completion_publication' );
			}
			$native[ $row['file'] ] = array(
				'receipt_sha256' => hash( 'sha256', wp_json_encode( $receipt ) ),
				'record_sha256'  => hash( 'sha256', wp_json_encode( array( $record['owner'], $record['current'], $record['versions'], $receipt ) ) ),
				'versions'       => $receipt['versions'],
				'members'        => $receipt['members'],
			);
		}
		return array(
			'entry'        => $key,
			'entry_sha256' => hash( 'sha256', wp_json_encode( $entry ) ),
			'native'       => $native,
		);
	}

	/**
	 * Verifies one published protected file within a full or partial source batch.
	 *
	 * @since 1.0.0
	 * @param string $batch Exact retained batch.
	 * @param int    $principal Genuine current Source principal.
	 * @param int    $file Exact protected file.
	 * @return array|WP_Error Current source and native-map evidence.
	 */
	public static function vwv_storage_publication( string $batch, int $principal, int $file ) {
		$state = VWV_Admission::vwv_read();
		$value = is_array( $state ) ? self::vwv_state( $state ) : self::vwv_error( 'state' );
		$input = is_array( $state ) ? ( $state['imports']['batches'][ $batch ] ?? null ) : null;
		if ( ! self::vwv_hex( $batch, 64 ) || $principal < 1 || $file < 1 || is_wp_error( $value ) || ! is_array( $input ) || ( $input['actor'] ?? null ) !== $principal ) {
			return self::vwv_error( 'storage_publication' );
		}
		$matches = array();
		foreach ( $value['entries'] as $key => $entry ) {
			if ( in_array( $batch, $entry['batches'], true ) ) {
				$matches[ $key ] = $entry;
			}
		}
		if ( 1 !== count( $matches ) ) {
			return self::vwv_error( 'storage_reference' );
		}
		$key    = array_key_first( $matches );
		$entry  = $matches[ $key ];
		$config = self::vwv_authority( 'status', $principal, $entry['selector'], $entry['attachment'] );
		if ( is_wp_error( $config ) || ! in_array( $entry['status'], array( 'prepared', 'protected' ), true ) || ! $entry['members'] || ( $input['root'] ?? null ) !== $entry['selector'] || ( $input['revision'] ?? null ) !== $entry['revision'] || $config['revision'] !== $entry['revision'] || self::vwv_fingerprint( $config ) !== $entry['config'] ) {
			return self::vwv_error( 'storage_configuration' );
		}
		if ( $entry['attachment'] > 0 ) {
			if ( self::vwv_inventory( $entry['attachment'], $config ) !== $entry['members'] ) {
				return self::vwv_error( 'storage_source' );
			}
		} else {
			foreach ( $entry['members'] as $member ) {
				if ( self::vwv_member( $member['path'], $config ) !== $member ) {
					return self::vwv_error( 'storage_source' );
				}
			}
		}
		$maps = self::vwv_native_maps( $entry, $state );
		if ( is_wp_error( $maps ) || $maps !== $entry['maps'] ) {
			return self::vwv_error( 'storage_maps' );
		}
		$selected = array_values(
			array_filter(
				$maps,
				static function ( $map ) use ( $file ) {
					return $map['file'] === $file;
				}
			)
		);
		if ( ! $selected ) {
			return self::vwv_error( 'storage_file' );
		}
		$complete = 'protected' === $entry['status'] && count( $maps ) === count( $entry['members'] );
		$proof    = $complete ? self::vwv_completion_proof( $batch, $principal ) : null;
		if ( is_wp_error( $proof ) ) {
			return $proof;
		}
		return array(
			'batch'        => $batch,
			'file'         => $file,
			'entry'        => $key,
			'entry_sha256' => hash( 'sha256', wp_json_encode( $entry ) ),
			'state'        => $complete ? 'complete' : 'partial',
			'attachment'   => $entry['attachment'],
			'maps'         => $selected,
			'completion'   => $proof,
		);
	}
}
