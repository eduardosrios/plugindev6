<?php
/**
 * Operation-bound private request effects and their native immutable receipts.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes existing access effects without introducing a second effect engine.
 *
 * @since 1.0.0
 */
final class VWV_Access_Runtime {

	/**
	 * Whether native composition filters were registered in this request.
	 *
	 * @var bool
	 */
	private static $vwv_registered = false;

	/**
	 * Request-local opaque authorizations; never persisted or sent to browsers.
	 *
	 * @var array
	 */
	private static $vwv_proofs = array();

	/**
	 * Registers missing native ingress, issuance and reconciliation composition.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return;
		}
		self::$vwv_registered = true;

		add_filter(
			'wxr_export_skip_postmeta',
			static function ( $skip, $key, $meta ) {
				if ( $skip || ! is_object( $meta ) || ! isset( $meta->post_id ) ) {
					return $skip;
				}
				$type = get_post_type( absint( $meta->post_id ) );
				return ( '_vwv_link' === $key && 'vwv_link' === $type ) || ( '_vwv_admission' === $key && 'vwv_system' === $type ) ? true : $skip;
			},
			10,
			3
		);
		add_filter( 'vwv_access_ingress', array( __CLASS__, 'vwv_ingress_callback' ) );
		foreach ( array( 'issuance', 'reconcile' ) as $kind ) {
			add_filter(
				'vwv_access_' . $kind,
				static function ( $callback ) use ( $kind ) {
					return is_callable( $callback ) ? $callback : array( __CLASS__, 'vwv_' . $kind );
				}
			);
		}
	}

	/**
	 * Resolves the native intake effect without overriding an installed bridge.
	 *
	 * @since 1.0.0
	 * @param mixed $callback Existing ingress bridge.
	 * @return callable Existing bridge or the native ingress callback.
	 */
	public static function vwv_ingress_callback( $callback ): callable {
		return is_callable( $callback ) ? $callback : array( __CLASS__, 'vwv_ingress' );
	}

	/**
	 * Creates a safe actionable error without sources, secrets or email details.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable failure suffix.
	 * @return WP_Error
	 */
	private static function vwv_error( $reason ) {
		$message = __( 'The private request effect is incomplete or no longer authorized. A manager must review its existing receipt; do not repeat the submission.', 'vaultweave' );
		if ( 'upload' === $reason ) {
			$message = __( 'Choose a genuine permitted upload within the current file type and size limits.', 'vaultweave' );
		}
		if ( 'unavailable' === $reason ) {
			$message = __( 'The trusted private request publication or notification service is unavailable. No completed effect was reported.', 'vaultweave' );
		}
		return new WP_Error( 'vwv_access_runtime_' . $reason, $message );
	}

	/**
	 * Reads one exact native private request and bounded existing effects.
	 *
	 * @since 1.0.0
	 * @param int $id Exact request post.
	 * @return array|WP_Error Internal data and native owner.
	 */
	private static function vwv_request( $id ) {
		if ( is_int( $id ) && $id > 0 ) {
			wp_cache_delete( $id, 'posts' );
		}
		$post = is_int( $id ) && $id > 0 ? get_post( $id ) : null;
		if ( ! $post || 'vwv_request' !== $post->post_type || 'private' !== $post->post_status ) {
			return self::vwv_error( 'request' );
		}
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, '_vwv_access', false );
		$data = 1 === count( $rows ) ? $rows[0] : null;
		if ( ! is_array( $data ) || 1 !== ( $data['schema'] ?? null ) || ! is_int( $data['revision'] ?? null ) || $data['revision'] < 1 || ! in_array( $data['kind'] ?? '', array( 'intake', 'access' ), true ) || ! in_array( $data['status'] ?? '', array( 'open', 'closed' ), true ) || ! is_int( $data['recipient'] ?? null ) || $data['recipient'] < 0 || ! is_int( $data['deadline'] ?? null ) || ! is_array( $data['effects'] ?? null ) || count( $data['effects'] ) > 20 || ! is_array( $data['comments'] ?? null ) || count( $data['comments'] ) > 100 || ! get_userdata( (int) $post->post_author ) ) {
			return self::vwv_error( 'request' );
		}
		return array(
			'id'    => $id,
			'owner' => (int) $post->post_author,
			'data'  => $data,
		);
	}

	/**
	 * Checks actual native account management without impersonating the owner.
	 *
	 * @since 1.0.0
	 * @param int $owner Current native request/file owner.
	 * @return bool
	 */
	private static function vwv_manager( $owner ) {
		$actor = get_current_user_id();
		return $actor > 0 && ( current_user_can( 'manage_vwv' ) || ( $actor === $owner && current_user_can( 'manage_own_vwv' ) ) );
	}

	/**
	 * Revalidates the exact reserved UI context against native current state.
	 *
	 * The callback itself is registered trusted PHP composition, not a route.
	 * Guest invitation/nonce verification belongs to the existing Access UI.
	 *
	 * @since 1.0.0
	 * @param array $context Immutable server-derived Access UI context.
	 * @param bool  $reconcile Whether a genuine manager is inspecting a receipt.
	 * @return array|WP_Error Current native request and exact effect.
	 */
	private static function vwv_context( array $context, $reconcile = false ) {
		$keys = array( 'request', 'operation', 'kind', 'owner', 'recipient', 'file', 'challenge', 'actor', 'mode' );
		if ( array_diff( array_keys( $context ), $keys ) || array_diff( $keys, array_keys( $context ) ) ) {
			return self::vwv_error( 'context' );
		}
		foreach ( array( 'request', 'owner', 'recipient', 'file', 'actor' ) as $key ) {
			if ( ! is_int( $context[ $key ] ) || $context[ $key ] < 0 ) {
				return self::vwv_error( 'context' );
			}
		}
		if ( get_current_user_id() !== $context['actor'] || ! is_string( $context['operation'] ) || ! preg_match( '/^[a-f0-9]{32}(?:[a-f0-9]{32})?$/D', $context['operation'] ) || ! in_array( $context['kind'], array( 'ingress', 'issuance' ), true ) || ! in_array( $context['mode'], array( 'instant', 'email' ), true ) || ! is_string( $context['challenge'] ) ) {
			return self::vwv_error( 'context' );
		}
		if ( ! $reconcile && ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( $context['actor'] && ( ! get_userdata( $context['actor'] ) || '' === wp_get_session_token() ) ) ) ) {
			return self::vwv_error( 'identity' );
		}
		$request = self::vwv_request( $context['request'] );
		if ( is_wp_error( $request ) ) {
			return $request;
		}
		$data   = $request['data'];
		$effect = $data['effects'][ $context['operation'] ] ?? null;
		$kind   = 'access' === $data['kind'] ? 'issuance' : 'ingress';
		if ( $request['owner'] !== $context['owner'] || $data['recipient'] !== $context['recipient'] || $kind !== $context['kind'] || ( $data['file'] ?? 0 ) !== $context['file'] || ( $data['challenge'] ?? '' ) !== $context['challenge'] || ! is_array( $effect ) || 'pending' !== ( $effect['status'] ?? '' ) || ( $effect['kind'] ?? '' ) !== $kind || ( $effect['mode'] ?? '' ) !== $context['mode'] || ! is_int( $effect['actor'] ?? null ) || ! is_int( $effect['created'] ?? null ) ) {
			return self::vwv_error( 'binding' );
		}
		if ( $reconcile ) {
			if ( ! self::vwv_manager( $request['owner'] ) ) {
				return self::vwv_error( 'permission' );
			}
		} elseif ( 'open' !== $data['status'] || $effect['actor'] !== $context['actor'] || ( 'ingress' === $kind && ( $data['deadline'] <= time() || ( ! self::vwv_manager( $request['owner'] ) && $context['actor'] !== $data['recipient'] ) ) ) || ( 'issuance' === $kind && ! self::vwv_manager( $request['owner'] ) ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( 'issuance' === $kind ) {
			wp_cache_delete( $context['file'], 'posts' );
			$file = VWV_Store::vwv_record( $context['file'] );
			if ( is_wp_error( $file ) || $file['owner'] !== $context['owner'] || hash( 'sha256', $context['challenge'] ) !== $context['operation'] ) {
				return self::vwv_error( 'binding' );
			}
		} elseif ( 32 !== strlen( $context['operation'] ) ) {
			return self::vwv_error( 'binding' );
		}
		$request['effect'] = $effect;
		return $request;
	}

	/**
	 * Stores bounded receipt data only within the existing reserved effect.
	 *
	 * @since 1.0.0
	 * @param array      $context Exact current server context.
	 * @param array|null $expected Exact prior receipt, or null when absent.
	 * @param array      $next Complete bounded private receipt.
	 * @return true|WP_Error
	 */
	private static function vwv_receipt( array $context, $expected, array $next ) {
		if ( strlen( (string) wp_json_encode( $next ) ) > 8192 ) {
			return self::vwv_error( 'receipt' );
		}
		for ( $attempt = 0; $attempt < 8; ++$attempt ) {
			$current = self::vwv_context( $context );
			if ( is_wp_error( $current ) ) {
				return $current;
			}
			$previous = $current['data'];
			$receipt  = $previous['effects'][ $context['operation'] ]['runtime'] ?? null;
			if ( $receipt !== $expected ) {
				return self::vwv_error( 'uncertain' );
			}
			$next_data = $previous;
			$next_data['effects'][ $context['operation'] ]['runtime'] = $next;
			++$next_data['revision'];
			if ( VWV_Store::vwv_compare_metadata( $context['request'], '_vwv_access', $next_data, $previous ) ) {
				return true;
			}
		}
		return self::vwv_error( 'conflict' );
	}

	/**
	 * Generates a private short-lived one-use native publication authorization.
	 *
	 * @since 1.0.0
	 * @param array $context Existing immutable context.
	 * @param array $receipt Current persisted runtime receipt.
	 * @return string Opaque request-local authorization.
	 */
	private static function vwv_proof( array $context, array $receipt ) {
		$proof                      = bin2hex( random_bytes( 32 ) );
		self::$vwv_proofs[ $proof ] = array(
			'context' => $context,
			'receipt' => $receipt,
			'session' => hash( 'sha256', wp_get_session_token() ),
			'until'   => microtime( true ) + 30,
			'used'    => false,
		);
		return $proof;
	}

	/**
	 * Resolves and optionally consumes an actual request-local authorization.
	 *
	 * @since 1.0.0
	 * @param string $proof Opaque PHP-only handle.
	 * @param string $kind Exact ingress or issuance kind.
	 * @param bool   $consume Whether this is the first publication entry.
	 * @return array|WP_Error Internal context and persisted receipt.
	 */
	public static function vwv_operation_current( $proof, $kind, $consume = false ) {
		$owned = is_string( $proof ) ? ( self::$vwv_proofs[ $proof ] ?? null ) : null;
		if ( ! is_array( $owned ) || $owned['until'] < microtime( true ) || $owned['context']['kind'] !== $kind || ! hash_equals( $owned['session'], hash( 'sha256', wp_get_session_token() ) ) || ( $consume && $owned['used'] ) ) {
			return self::vwv_error( 'proof' );
		}
		$current = self::vwv_context( $owned['context'] );
		if ( is_wp_error( $current ) || ( $current['effect']['runtime'] ?? null ) !== $owned['receipt'] || 'reserved' !== ( $owned['receipt']['phase'] ?? '' ) ) {
			return self::vwv_error( 'proof' );
		}
		if ( 'ingress' === $kind ) {
			$settings = self::vwv_settings();
			if ( is_wp_error( $settings ) || ( $owned['receipt']['source']['config'] ?? '' ) !== $settings['fingerprint'] ) {
				return self::vwv_error( 'configuration' );
			}
		} elseif ( is_wp_error( self::vwv_approved( $owned['context'] ) ) ) {
			return self::vwv_error( 'approval' );
		}
		if ( $consume ) {
			self::$vwv_proofs[ $proof ]['used'] = true;
		}
		return array(
			'proof'   => $proof,
			'context' => $owned['context'],
			'receipt' => $owned['receipt'],
		);
	}

	/**
	 * Resolves current configured upload bounds without accepting browser limits.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Native settings and stable digest.
	 */
	private static function vwv_settings() {
		$settings = VWV_Store::vwv_settings();
		if ( ! is_int( $settings['max_upload_mb'] ?? null ) || $settings['max_upload_mb'] < 1 || $settings['max_upload_mb'] > 2048 || ! is_string( $settings['allowed_extensions'] ?? null ) || strlen( $settings['allowed_extensions'] ) > 4096 ) {
			return self::vwv_error( 'upload' );
		}
		return array(
			'maximum'     => min( PHP_INT_MAX, $settings['max_upload_mb'] * 1048576 ),
			'extensions'  => array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) ),
			'fingerprint' => hash( 'sha256', wp_json_encode( array( $settings['max_upload_mb'], $settings['allowed_extensions'] ) ) ),
		);
	}

	/**
	 * Resolves the same pathless source name for Intake preparation and native upload.
	 *
	 * @since 1.0.0
	 * @param string $name Once-normalized native basename.
	 * @param int    $size Exact byte length.
	 * @return array|WP_Error Pathless upload identity or invalid upload.
	 */
	public static function vwv_intake_descriptor( string $name, int $size ): array|WP_Error {
		$settings = self::vwv_settings();
		return is_wp_error( $settings ) ? $settings : self::vwv_upload_identity( $name, $size, $settings );
	}

	/**
	 * Validates the existing native basename, size and extension rules.
	 *
	 * @since 1.0.0
	 * @param string $name Native basename.
	 * @param int    $size Native byte count.
	 * @param array  $settings Resolved native settings.
	 * @return array|WP_Error Pathless identity.
	 */
	private static function vwv_upload_identity( string $name, int $size, array $settings ): array|WP_Error {
		if ( $size < 1 || $size > $settings['maximum'] || strlen( $name ) > 160 || '' === $name || str_contains( $name, '/' ) || str_contains( $name, '\\' ) || ! mb_check_encoding( $name, 'UTF-8' ) ) {
			return self::vwv_error( 'upload' );
		}
		$name      = sanitize_file_name( $name );
		$extension = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( ! in_array( $extension, $settings['extensions'], true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' ), true ) ) {
			return self::vwv_error( 'upload' );
		}
		return array(
			'name'   => $name,
			'size'   => $size,
			'config' => $settings['fingerprint'],
		);
	}

	/**
	 * Binds the actual PHP multipart bytes to the first-party selection.
	 *
	 * @since 1.0.0
	 * @param array $upload Actual native multipart upload.
	 * @return array|WP_Error Pathless descriptor with the exact chunk digest.
	 */
	public static function vwv_intake_upload( array $upload ): array|WP_Error {
		$source = $upload['tmp_name'] ?? null;
		$name   = $upload['name'] ?? null;
		$size   = $upload['size'] ?? null;
		if ( ! is_string( $source ) || ! is_string( $name ) || ! is_int( $size ) || UPLOAD_ERR_OK !== ( $upload['error'] ?? null ) || ! is_uploaded_file( $source ) || is_link( $source ) || filesize( $source ) !== $size ) {
			return self::vwv_error( 'upload' );
		}
		$identity = self::vwv_intake_descriptor( $name, $size );
		$digest   = is_wp_error( $identity ) ? null : self::vwv_intake_digest( $source, $size );
		if ( null === $digest ) {
			return self::vwv_error( 'upload' );
		}
		$identity['digest'] = $digest;
		return $identity;
	}

	/**
	 * Hashes ordered SHA-256 leaves of exact reads of up to one MiB.
	 *
	 * @since 1.0.0
	 * @param string $source Already verified native multipart path.
	 * @param int    $size Exact total length.
	 * @return string|null Lowercase digest or unreadable/mismatched bytes.
	 */
	private static function vwv_intake_digest( string $source, int $size ): ?string {
		try {
			$input = new SplFileObject( $source, 'rb' );
			$hash  = hash_init( 'sha256' );
			for ( $left = $size; $left > 0; $left -= $length ) {
				$length = min( $left, 1048576 );
				$chunk  = $input->fread( $length );
				if ( ! is_string( $chunk ) || strlen( $chunk ) !== $length ) {
					return null;
				}
				hash_update( $hash, hash( 'sha256', $chunk, true ) );
			}
			return '' === $input->fread( 1 ) ? hash_final( $hash ) : null;
		} catch ( RuntimeException $e ) {
			return null;
		}
	}

	/**
	 * Validates genuine native upload provenance and current server file rules.
	 *
	 * @since 1.0.0
	 * @param array $upload Actual PHP upload descriptor.
	 * @return array|WP_Error Current source identity, never browser authority.
	 */
	private static function vwv_upload( array $upload ) {
		$settings = self::vwv_settings();
		$source   = $upload['tmp_name'] ?? null;
		$name     = $upload['name'] ?? null;
		$size     = $upload['size'] ?? null;
		if ( is_wp_error( $settings ) || ! is_string( $source ) || ! is_string( $name ) || ! is_int( $size ) || UPLOAD_ERR_OK !== ( $upload['error'] ?? null ) || ! is_uploaded_file( $source ) || is_link( $source ) || filesize( $source ) !== $size ) {
			return self::vwv_error( 'upload' );
		}
		$identity = self::vwv_upload_identity( $name, $size, $settings );
		if ( is_wp_error( $identity ) ) {
			return $identity;
		}
		$name      = $identity['name'];
		$extension = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( ! function_exists( 'wp_check_filetype_and_ext' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$type = wp_check_filetype_and_ext( $source, $name, get_allowed_mime_types() );
		$hash = hash_file( 'sha256', $source );
		if ( ! is_array( $type ) || ! is_string( $type['type'] ?? null ) || '' === $type['type'] || ( $type['ext'] ?? '' ) !== $extension || ! is_string( $hash ) ) {
			return self::vwv_error( 'upload' );
		}
		return array(
			'temporary' => $source,
			'name'      => $name,
			'size'      => $upload['size'],
			'sha256'    => $hash,
			'mime'      => $type['type'],
			'config'    => $settings['fingerprint'],
		);
	}

	/**
	 * Produces a stable immutable request identity excluding mutable comments.
	 *
	 * @since 1.0.0
	 * @param array $context Exact existing Access UI context.
	 * @return string SHA-256 identity.
	 */
	private static function vwv_fingerprint( array $context ) {
		foreach ( array( 'request', 'owner', 'recipient', 'file' ) as $field ) {
			if ( ! is_int( $context[ $field ] ?? null ) ) {
				return '';
			}
		}
		foreach ( array( 'operation', 'kind', 'challenge', 'mode' ) as $field ) {
			if ( ! is_string( $context[ $field ] ?? null ) ) {
				return '';
			}
		}
		return hash( 'sha256', wp_json_encode( array( $context['request'], $context['operation'], $context['kind'], $context['owner'], $context['recipient'], $context['file'], $context['challenge'], $context['mode'] ) ) );
	}

	/**
	 * Reserves and copies one verified upload into the actual denied intake root.
	 *
	 * @since 1.0.0
	 * @param array $context Existing reserved request effect.
	 * @param array $upload Verified native source identity.
	 * @return array|WP_Error Private immutable staging receipt.
	 */
	private static function vwv_stage( array $context, array $upload ) {
		$boundary = VWV_Vault::vwv_prepare();
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		global $wp_filesystem;
		$incoming = VWV_Vault::vwv_root() . '/incoming';
		if ( ! $wp_filesystem || is_link( $incoming ) || ( ! $wp_filesystem->is_dir( $incoming ) && ! $wp_filesystem->mkdir( $incoming, FS_CHMOD_DIR ) ) ) {
			return self::vwv_error( 'stage' );
		}
		$directory = $incoming . '/access-' . bin2hex( random_bytes( 16 ) );
		$path      = $directory . '/' . $upload['name'];
		$receipt   = array(
			'phase'       => 'preparing',
			'fingerprint' => self::vwv_fingerprint( $context ),
			'publication' => 'vwv-access-' . hash( 'sha256', $context['request'] . ':' . $context['operation'] ),
			'source'      => array(
				'path'   => $path,
				'name'   => $upload['name'],
				'size'   => $upload['size'],
				'sha256' => $upload['sha256'],
				'mime'   => $upload['mime'],
				'config' => $upload['config'],
			),
		);
		$reserved  = self::vwv_receipt( $context, null, $receipt );
		if ( is_wp_error( $reserved ) ) {
			return $reserved;
		}
		if ( $wp_filesystem->exists( $directory ) || ! $wp_filesystem->mkdir( $directory, FS_CHMOD_DIR ) || is_wp_error( self::vwv_context( $context ) ) || ! $wp_filesystem->copy( $upload['temporary'], $path, false, FS_CHMOD_FILE ) || ! VWV_Vault::vwv_contained( $path, $incoming ) || filesize( $path ) !== $upload['size'] || ! hash_equals( $upload['sha256'], (string) hash_file( 'sha256', $path ) ) || ! hash_equals( $upload['sha256'], (string) hash_file( 'sha256', $upload['temporary'] ) ) ) {
			return self::vwv_error( 'uncertain' );
		}
		$settings = self::vwv_settings();
		if ( is_wp_error( $settings ) || ! hash_equals( $upload['config'], $settings['fingerprint'] ) ) {
			return self::vwv_error( 'configuration' );
		}
		$next          = $receipt;
		$next['phase'] = 'reserved';
		$saved         = self::vwv_receipt( $context, $receipt, $next );
		return is_wp_error( $saved ) ? $saved : $next;
	}

	/**
	 * Resolves a one-use request publication proof for the genuine Vault boundary.
	 *
	 * @since 1.0.0
	 * @param string $proof Opaque current PHP authorization.
	 * @param string $source Exact reserved immutable private source.
	 * @return array|WP_Error Fixed native publication inputs.
	 */
	public static function vwv_import_context( $proof, $source ) {
		$owned = self::vwv_operation_current( $proof, 'ingress', true );
		if ( is_wp_error( $owned ) ) {
			return $owned;
		}
		$member   = $owned['receipt']['source'] ?? null;
		$settings = self::vwv_settings();
		if ( ! is_array( $member ) || ! is_string( $source ) || ( $member['path'] ?? null ) !== $source || is_wp_error( $settings ) || ! hash_equals( $member['config'], $settings['fingerprint'] ) || ! VWV_Vault::vwv_contained( $source, VWV_Vault::vwv_root() . '/incoming' ) || filesize( $source ) !== $member['size'] || ! hash_equals( $member['sha256'], (string) hash_file( 'sha256', $source ) ) ) {
			return self::vwv_error( 'source' );
		}
		return $owned + array(
			'record' => array(
				'owner'       => $owned['context']['owner'],
				'title'       => $member['name'],
				'description' => '',
				'policy'      => VWV_Policy::vwv_defaults(),
			),
		);
	}

	/**
	 * Performs actual private intake once and returns only a proved file receipt.
	 *
	 * @since 1.0.0
	 * @param array $context Exact existing server-side effect context.
	 * @param array $native_upload Native PHP upload; paths are never unslashed.
	 * @return array|WP_Error Stored immutable file receipt or explicit uncertainty.
	 */
	public static function vwv_ingress( array $context, array $native_upload ) {
		$current = self::vwv_context( $context );
		if ( is_wp_error( $current ) || 'ingress' !== ( $context['kind'] ?? '' ) || isset( $current['effect']['runtime'] ) || ! is_callable( array( 'VWV_Vault', 'vwv_import_request' ) ) ) {
			return is_wp_error( $current ) ? $current : self::vwv_error( 'unavailable' );
		}
		$upload = self::vwv_upload( $native_upload );
		if ( is_wp_error( $upload ) ) {
			self::vwv_receipt(
				$context,
				null,
				array(
					'phase'       => 'rejected',
					'fingerprint' => self::vwv_fingerprint( $context ),
				)
			);
			return $upload;
		}
		$stage = self::vwv_stage( $context, $upload );
		if ( is_wp_error( $stage ) ) {
			return $stage;
		}
		$proof = self::vwv_proof( $context, $stage );
		try {
			$file = VWV_Vault::vwv_import_request( $stage['source']['path'], $proof );
		} finally {
			unset( self::$vwv_proofs[ $proof ] );
		}
		if ( is_wp_error( $file ) || ! is_int( $file ) ) {
			return is_wp_error( $file ) ? $file : self::vwv_error( 'uncertain' );
		}
		$receipt = self::vwv_file_receipt( $context, $stage, $file );
		if ( is_wp_error( $receipt ) ) {
			return $receipt;
		}
		$next          = $stage + array(
			'file'    => $file,
			'version' => $receipt['version'],
			'member'  => $receipt['member'],
		);
		$next['phase'] = 'published';
		$saved         = self::vwv_receipt( $context, $stage, $next );
		return is_wp_error( $saved ) ? $saved : array(
			'operation' => $context['operation'],
			'status'    => 'stored',
			'file'      => $file,
		);
	}

	/**
	 * Verifies actual immutable published bytes against their initial operation.
	 *
	 * @since 1.0.0
	 * @param array $context Exact request identity.
	 * @param array $receipt Persisted source reservation.
	 * @param int   $file Actual candidate file.
	 * @return array|WP_Error Internal immutable IDs only.
	 */
	private static function vwv_file_receipt( array $context, array $receipt, $file ) {
		$record  = is_int( $file ) ? VWV_Store::vwv_record( $file ) : self::vwv_error( 'file' );
		$source  = $receipt['source'] ?? null;
		$binding = is_wp_error( $record ) ? null : ( $record['integration']['access'] ?? null );
		$post    = is_int( $file ) ? get_post( $file ) : null;
		if ( ! $post || 'private' !== $post->post_status || ! is_array( $source ) || ! is_string( $source['path'] ?? null ) || ! is_string( $source['name'] ?? null ) || ! is_string( $source['mime'] ?? null ) || ! is_int( $source['size'] ?? null ) || $source['size'] < 1 || ! is_string( $source['sha256'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $source['sha256'] ) ) {
			return self::vwv_error( 'file_receipt' );
		}
		if ( is_wp_error( $record ) || ! is_array( $source ) || ! is_array( $binding ) || $record['owner'] !== $context['owner'] || ! in_array( $record['status'] ?? '', array( 'pending_review', 'protected' ), true ) || ( $binding['request'] ?? null ) !== $context['request'] || ( $binding['operation'] ?? null ) !== $context['operation'] || ( $binding['fingerprint'] ?? null ) !== self::vwv_fingerprint( $context ) || ( $binding['source_sha256'] ?? null ) !== $source['sha256'] || ( $binding['source_size'] ?? null ) !== $source['size'] || ( $binding['source_original'] ?? null ) !== $source['path'] ) {
			return self::vwv_error( 'file_receipt' );
		}
		if ( ! is_string( $record['current'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}$/D', $record['current'] ) || ! is_array( $record['versions'] ?? null ) ) {
			return self::vwv_error( 'file_receipt' );
		}
		$version = $record['versions'][ $record['current'] ] ?? null;
		if ( ! is_array( $version ) || ( $version['id'] ?? null ) !== $record['current'] || ! is_array( $version['members'] ?? null ) || ! array_is_list( $version['members'] ) || count( $version['members'] ) !== 1 ) {
			return self::vwv_error( 'file_receipt' );
		}
		$member   = $version['members'][0];
		$path     = VWV_Vault::vwv_root() . '/' . ( $member['path'] ?? '' );
		$identity = 'protected' === $record['status'] ? VWV_File_Runtime::vwv_identity( $file, $record['current'], $member['id'] ?? '' ) : null;
		$verified = 'protected' === $record['status'] ? ( is_array( $identity ) && $identity['sha256'] === $source['sha256'] && $identity['size'] === $source['size'] ) : ( VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) && filesize( $path ) === $member['size'] && hash_equals( $member['sha256'], (string) hash_file( 'sha256', $path ) ) );
		if ( ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $record['current'] . '/' ) || $member['name'] !== $source['name'] || $member['mime'] !== $source['mime'] || $member['original'] !== $source['path'] || $member['size'] !== $source['size'] || $member['sha256'] !== $source['sha256'] || ! $verified ) {
			return self::vwv_error( 'file_receipt' );
		}
		return array(
			'file'    => $file,
			'version' => $record['current'],
			'member'  => $member['id'],
		);
	}

	/**
	 * Resolves a genuine current verified and manager-approved email form proof.
	 *
	 * @since 1.0.0
	 * @param array $context Exact request/challenge/file/subject.
	 * @return array|WP_Error Original current challenge and time-bounded proof.
	 */
	private static function vwv_approved( array $context ) {
		$state     = VWV_Admission::vwv_read();
		$challenge = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $context['challenge'] ] ?? null );
		if ( ! is_array( $challenge ) || 'form' !== ( $challenge['kind'] ?? '' ) || ( $challenge['file'] ?? null ) !== $context['file'] || ( $challenge['user'] ?? null ) !== $context['recipient'] || true !== ( $challenge['verified'] ?? null ) || true !== ( $challenge['approved'] ?? null ) || false !== ( $challenge['declined'] ?? null ) || ! is_string( $challenge['required'] ?? null ) || ! is_string( $challenge['grant'] ?? null ) || ! is_email( $challenge['email'] ?? '' ) || ! is_int( $challenge['verified_at'] ?? null ) || $challenge['verified_at'] <= time() - 7 * DAY_IN_SECONDS || ! VWV_Workflows::vwv_verified_gate( 'form', $context['file'], $context['recipient'], $challenge['required'], $challenge['grant'] ) ) {
			return self::vwv_error( 'approval' );
		}
		$key   = hash( 'sha256', wp_json_encode( array( 'form', $context['file'], $context['recipient'], $challenge['required'], $challenge['grant'] ) ) );
		$proof = $state['workflows']['proofs'][ $key ] ?? null;
		if ( ! is_array( $proof ) || ! is_int( $proof['expires'] ?? null ) || $proof['expires'] <= time() ) {
			return self::vwv_error( 'approval' );
		}
		return array(
			'challenge' => $challenge,
			'proof'     => $proof,
		);
	}

	/**
	 * Resolves one-use issuance authority for the native Delivery operation.
	 *
	 * @since 1.0.0
	 * @param string $proof Current request-local manager proof.
	 * @param int    $file Exact current file.
	 * @return array|WP_Error Current issuance identity.
	 */
	public static function vwv_issue_context( $proof, $file ) {
		$owned = self::vwv_operation_current( $proof, 'issuance', true );
		if ( is_wp_error( $owned ) || ! is_int( $file ) || $owned['context']['file'] !== $file ) {
			return self::vwv_error( 'proof' );
		}
		$approved = self::vwv_approved( $owned['context'] );
		return is_wp_error( $approved ) ? $approved : $owned + $approved;
	}

	/**
	 * Wraps a token for its exact private operation and native grant identity.
	 *
	 * @since 1.0.0
	 * @param string $token Actual server-generated grant token.
	 * @param array  $context Validated private request identity.
	 * @param int    $grant Actual native link ID.
	 * @return string|WP_Error Authenticated purpose-separated hexadecimal receipt.
	 */
	public static function vwv_seal_token( $token, array $context, $grant ) {
		if ( 64 !== strlen( self::vwv_fingerprint( $context ) ) || ! is_string( $token ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) || ! is_int( $grant ) || $grant < 1 || ! function_exists( 'sodium_crypto_secretbox' ) ) {
			return self::vwv_error( 'secret' );
		}
		$key     = hash_hmac( 'sha256', 'vaultweave-access-link-receipt-v1', wp_salt( 'auth' ), true );
		$nonce   = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$plain   = wp_json_encode(
			array(
				'token'   => $token,
				'binding' => hash( 'sha256', self::vwv_fingerprint( $context ) . ':' . $grant ),
			)
		);
		$wrapped = bin2hex( $nonce . sodium_crypto_secretbox( $plain, $nonce, $key ) );
		sodium_memzero( $key );
		sodium_memzero( $plain );
		return $wrapped;
	}

	/**
	 * Opens a token only for the same native operation and grant.
	 *
	 * @since 1.0.0
	 * @param string $wrapped Private authenticated receipt.
	 * @param array  $context Validated current native request identity.
	 * @param int    $grant Actual matching link ID.
	 * @return string|WP_Error Actual token, never a public persisted DTO.
	 */
	public static function vwv_open_token( $wrapped, array $context, $grant ) {
		if ( 64 !== strlen( self::vwv_fingerprint( $context ) ) || ! is_string( $wrapped ) || strlen( $wrapped ) > 2048 || ! preg_match( '/^[a-f0-9]+$/D', $wrapped ) || strlen( $wrapped ) % 2 || strlen( $wrapped ) < 82 || ! is_int( $grant ) || $grant < 1 || ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
			return self::vwv_error( 'secret' );
		}
		$packed = hex2bin( $wrapped );
		$key    = hash_hmac( 'sha256', 'vaultweave-access-link-receipt-v1', wp_salt( 'auth' ), true );
		$plain  = sodium_crypto_secretbox_open( substr( $packed, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $packed, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $key );
		sodium_memzero( $key );
		$data = is_string( $plain ) ? json_decode( $plain, true ) : null;
		if ( is_string( $plain ) ) {
			sodium_memzero( $plain );
		}
		if ( ! is_array( $data ) || ! is_string( $data['token'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $data['token'] ) || ! is_string( $data['binding'] ?? null ) || ! hash_equals( hash( 'sha256', self::vwv_fingerprint( $context ) . ':' . $grant ), $data['binding'] ) ) {
			return self::vwv_error( 'secret' );
		}
		return $data['token'];
	}

	/**
	 * Resolves the single current native grant for this exact request operation.
	 *
	 * @since 1.0.0
	 * @param array $context Exact private request identity.
	 * @return array|WP_Error Private native grant and current form proof.
	 */
	private static function vwv_grant_receipt( array $context ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$matches = array();
		foreach ( $state['grants'] as $id => $grant ) {
			if ( is_array( $grant ) && ( $grant['access']['request'] ?? null ) === $context['request'] && ( $grant['access']['operation'] ?? null ) === $context['operation'] ) {
				$matches[ $id ] = $grant;
			}
		}
		if ( count( $matches ) !== 1 ) {
			return self::vwv_error( 'grant_receipt' );
		}
		$id       = (int) array_key_first( $matches );
		$grant    = $matches[ $id ];
		$approved = self::vwv_approved( $context );
		if ( is_wp_error( $approved ) || 'vwv_link' !== get_post_type( $id ) || ( $grant['file'] ?? null ) !== $context['file'] || ( $grant['user'] ?? null ) !== $context['recipient'] || ( $grant['mode'] ?? null ) !== ( $context['recipient'] ? 'recipient' : 'bearer' ) || false !== ( $grant['revoked'] ?? null ) || ! is_int( $grant['starts'] ?? null ) || $grant['starts'] > time() || ! is_int( $grant['expires'] ?? null ) || $grant['expires'] <= time() || ! is_int( $grant['max_uses'] ?? null ) || $grant['max_uses'] < 0 || ( $grant['max_uses'] && ( $state['usage']['scopes'][ 'link:' . $id ]['count'] ?? 0 ) >= $grant['max_uses'] ) || ( $grant['access']['challenge'] ?? null ) !== $context['challenge'] || ( $grant['access']['fingerprint'] ?? null ) !== self::vwv_fingerprint( $context ) || ! is_string( $grant['token_digest'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $grant['token_digest'] ) || ! VWV_Workflows::vwv_verified_gate( 'form', $context['file'], $context['recipient'], $approved['challenge']['required'], (string) $id ) ) {
			return self::vwv_error( 'grant_receipt' );
		}
		$token = self::vwv_open_token( $grant['access']['secret'] ?? '', $context, $id );
		if ( is_wp_error( $token ) || ! hash_equals( $grant['token_digest'], hash( 'sha256', $token ) ) ) {
			return self::vwv_error( 'grant_receipt' );
		}
		return array(
			'id'    => $id,
			'grant' => $grant,
			'email' => $approved['challenge']['email'],
		);
	}

	/**
	 * Verifies an actual canonical job, payload and authoritative registry entry.
	 *
	 * @since 1.0.0
	 * @param array $context Exact operation identity.
	 * @return array|WP_Error Existing genuine job ID and status.
	 */
	private static function vwv_job_receipt( array $context ) {
		$payload = array(
			'request'   => $context['request'],
			'operation' => $context['operation'],
		);
		$key     = hash( 'sha256', 'access_link_email:access-link:' . $context['request'] . ':' . $context['operation'] );
		$state   = VWV_Admission::vwv_read();
		$id      = is_wp_error( $state ) ? null : ( $state['jobs'][ $key ] ?? null );
		if ( ! is_int( $id ) || $id < 1 || 'vwv_job' !== get_post_type( $id ) ) {
			return self::vwv_error( 'job_receipt' );
		}
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, '_vwv_job', false );
		$job  = 1 === count( $rows ) ? $rows[0] : null;
		if ( ! is_array( $job ) || ( $job['type'] ?? null ) !== 'access_link_email' || ( $job['key'] ?? null ) !== $key || ( $job['payload'] ?? null ) !== $payload || ! in_array( $job['status'] ?? '', array( 'pending', 'running', 'complete', 'error', 'uncertain', 'blocked' ), true ) ) {
			return self::vwv_error( 'job_receipt' );
		}
		return array(
			'id'     => $id,
			'status' => $job['status'],
		);
	}

	/**
	 * Issues one native approved link and optional durable existing mail job.
	 *
	 * @since 1.0.0
	 * @param array $context Existing server-derived request operation.
	 * @param array $unused No upload descriptor is accepted for issuance.
	 * @return array|WP_Error Real issued grant/job and immediate instant URL.
	 */
	public static function vwv_issuance( array $context, array $unused = array() ) {
		$current = self::vwv_context( $context );
		if ( is_wp_error( $current ) || $unused || 'issuance' !== ( $context['kind'] ?? '' ) || isset( $current['effect']['runtime'] ) || ! is_callable( array( 'VWV_Delivery', 'vwv_issue_operation' ) ) || ! is_callable( array( 'VWV_Workflows', 'vwv_bind_approved' ) ) ) {
			return is_wp_error( $current ) ? $current : self::vwv_error( 'unavailable' );
		}
		$approved = self::vwv_approved( $context );
		if ( is_wp_error( $approved ) ) {
			return $approved;
		}
		$constraints = array(
			'mode'     => $context['recipient'] ? 'recipient' : 'bearer',
			'user'     => $context['recipient'],
			'expires'  => time() + DAY_IN_SECONDS,
			'starts'   => 0,
			'max_uses' => 0,
		);
		if ( '' !== $approved['challenge']['grant'] ) {
			$state    = VWV_Admission::vwv_read();
			$original = is_wp_error( $state ) ? null : ( $state['grants'][ $approved['challenge']['grant'] ] ?? null );
			if ( ! is_array( $original ) || ! is_int( $original['expires'] ?? null ) ) {
				return self::vwv_error( 'grant_receipt' );
			}
			if ( $original['expires'] ) {
				$constraints['expires'] = min( $constraints['expires'], $original['expires'] );
			}
		}
		$receipt  = array(
			'phase'       => 'reserved',
			'fingerprint' => self::vwv_fingerprint( $context ),
			'constraints' => $constraints,
		);
		$reserved = self::vwv_receipt( $context, null, $receipt );
		if ( is_wp_error( $reserved ) ) {
			return $reserved;
		}
		$proof = self::vwv_proof( $context, $receipt );
		try {
			$issued = VWV_Delivery::vwv_issue_operation( $context['file'], $constraints, $proof );
			if ( is_wp_error( $issued ) || ! is_int( $issued['id'] ?? null ) ) {
				return is_wp_error( $issued ) ? $issued : self::vwv_error( 'uncertain' );
			}
			$bound = VWV_Workflows::vwv_bind_approved( $context['challenge'], $issued['id'], $proof );
			if ( is_wp_error( $bound ) ) {
				return $bound;
			}
			$grant = self::vwv_grant_receipt( $context );
			if ( is_wp_error( $grant ) || $grant['id'] !== $issued['id'] ) {
				return self::vwv_error( 'grant_receipt' );
			}
			$job = 0;
			if ( 'email' === $context['mode'] ) {
				$job        = VWV_Store::vwv_job(
					'access_link_email',
					array(
						'request'   => $context['request'],
						'operation' => $context['operation'],
					),
					'access-link:' . $context['request'] . ':' . $context['operation']
				);
				$native_job = is_wp_error( $job ) ? $job : self::vwv_job_receipt( $context );
				if ( is_wp_error( $native_job ) || $native_job['id'] !== $job ) {
					return self::vwv_error( 'job_receipt' );
				}
			}
			$next          = $receipt + array(
				'grant' => $issued['id'],
				'job'   => $job,
			);
			$next['phase'] = 'issued';
			$saved         = self::vwv_receipt( $context, $receipt, $next );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
			$result = array(
				'operation' => $context['operation'],
				'status'    => 'issued',
				'grant'     => $issued['id'],
				'job'       => $job,
			);
			if ( 'instant' === $context['mode'] ) {
				$result['url'] = $issued['url'];
			}
			return $result;
		} finally {
			unset( self::$vwv_proofs[ $proof ] );
		}
	}

	/**
	 * Resolves only proved existing effects without replaying external actions.
	 *
	 * @since 1.0.0
	 * @param array $context Existing manager-authorized operation.
	 * @param array $unused No source or browser receipt is accepted.
	 * @return array|WP_Error Actual receipt or explicit unresolved uncertainty.
	 */
	public static function vwv_reconcile( array $context, array $unused = array() ) {
		$current = self::vwv_context( $context, true );
		if ( is_wp_error( $current ) || $unused ) {
			return is_wp_error( $current ) ? $current : self::vwv_error( 'context' );
		}
		$receipt = $current['effect']['runtime'] ?? null;
		if ( ! is_array( $receipt ) || ( $receipt['fingerprint'] ?? null ) !== self::vwv_fingerprint( $context ) ) {
			return self::vwv_error( 'uncertain' );
		}
		if ( 'ingress' === $context['kind'] ) {
			if ( 'rejected' === ( $receipt['phase'] ?? '' ) && ! isset( $receipt['source'] ) ) {
				return array(
					'operation' => $context['operation'],
					'status'    => 'not_applied',
				);
			}
			if ( ! is_string( $receipt['publication'] ?? null ) ) {
				return self::vwv_error( 'uncertain' );
			}
			$query = new WP_Query(
				array(
					'post_type'      => 'vwv_file',
					'post_status'    => 'private',
					'name'           => $receipt['publication'],
					'posts_per_page' => 2,
					'fields'         => 'ids',
					'no_found_rows'  => true,
				)
			);
			if ( count( $query->posts ) !== 1 ) {
				return self::vwv_error( 'uncertain' );
			}
			$file     = (int) $query->posts[0];
			$verified = self::vwv_file_receipt( $context, $receipt, $file );
			return is_wp_error( $verified ) ? $verified : array(
				'operation' => $context['operation'],
				'status'    => 'stored',
				'file'      => $file,
			);
		}
		$grant = self::vwv_grant_receipt( $context );
		if ( is_wp_error( $grant ) ) {
			return $grant;
		}
		$job = 'email' === $context['mode'] ? self::vwv_job_receipt( $context ) : array( 'id' => 0 );
		return is_wp_error( $job ) ? $job : array(
			'operation' => $context['operation'],
			'status'    => 'issued',
			'grant'     => $grant['id'],
			'job'       => $job['id'],
		);
	}

	/**
	 * Prepares current private link mail for the existing claimed Jobs executor.
	 *
	 * @since 1.0.0
	 * @param array $payload Exact existing job references, never a URL or email.
	 * @return array|WP_Error Current verified recipient and controlled URL.
	 */
	public static function vwv_mail_payload( array $payload ) {
		if ( array_diff( array_keys( $payload ), array( 'request', 'operation' ) ) || ! is_int( $payload['request'] ?? null ) || ! is_string( $payload['operation'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $payload['operation'] ) || ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) ) {
			return self::vwv_error( 'mail' );
		}
		$request = self::vwv_request( $payload['request'] );
		if ( is_wp_error( $request ) ) {
			return $request;
		}
		$data   = $request['data'];
		$effect = $data['effects'][ $payload['operation'] ] ?? null;
		if ( 'access' !== $data['kind'] || 'open' !== $data['status'] || ! is_array( $effect ) || 'issuance' !== ( $effect['kind'] ?? '' ) || 'email' !== ( $effect['mode'] ?? '' ) || ! in_array( $effect['status'] ?? '', array( 'pending', 'issued' ), true ) || ! is_int( $data['file'] ?? null ) || ! is_string( $data['challenge'] ?? null ) || hash( 'sha256', $data['challenge'] ) !== $payload['operation'] ) {
			return self::vwv_error( 'mail' );
		}
		$context = array(
			'request'   => $payload['request'],
			'operation' => $payload['operation'],
			'kind'      => 'issuance',
			'owner'     => $request['owner'],
			'recipient' => $data['recipient'],
			'file'      => $data['file'],
			'challenge' => $data['challenge'],
			'actor'     => get_current_user_id(),
			'mode'      => 'email',
		);
		$file    = VWV_Store::vwv_record( $context['file'] );
		$grant   = self::vwv_grant_receipt( $context );
		$job     = self::vwv_job_receipt( $context );
		if ( is_wp_error( $file ) || $file['owner'] !== $context['owner'] || is_wp_error( $grant ) || is_wp_error( $job ) ) {
			return self::vwv_error( 'mail' );
		}
		$token = self::vwv_open_token( $grant['grant']['access']['secret'], $context, $grant['id'] );
		return is_wp_error( $token ) ? $token : array(
			'recipient' => $grant['email'],
			'url'       => VWV_Delivery::vwv_url(
				$context['file'],
				array(
					'grant' => $grant['id'],
					'token' => $token,
				)
			),
		);
	}

	/**
	 * Projects an approved native request's exact private mail subject.
	 *
	 * @since 1.0.0
	 * @param array $payload Original request and operation job references.
	 * @param array $current Exact freshly prepared recipient and scoped URL.
	 * @return array|WP_Error Private recipient and one native file part.
	 */
	public static function vwv_template_mail_subject( array $payload, array $current ) {
		$fresh = self::vwv_mail_payload( $payload );
		if ( is_wp_error( $fresh ) || $fresh !== $current || ! is_email( $fresh['recipient'] ?? '' ) ) {
			return self::vwv_error( 'mail' );
		}
		$request = self::vwv_request( $payload['request'] );
		$data    = is_wp_error( $request ) ? null : $request['data'];
		$file    = is_array( $data ) ? ( $data['file'] ?? null ) : null;
		$user    = is_array( $data ) ? ( $data['recipient'] ?? null ) : null;
		if ( ! is_int( $file ) || $file < 1 || 'vwv_file' !== get_post_type( $file ) || is_wp_error( VWV_Store::vwv_record( $file ) ) || ! is_int( $user ) || $user < 0 || ( $user && ! get_userdata( $user ) ) || ! is_string( $fresh['url'] ?? null ) || '' === $fresh['url'] || self::vwv_mail_payload( $payload ) !== $fresh ) {
			return self::vwv_error( 'mail' );
		}
		return array(
			'recipient' => $fresh['recipient'],
			'parts'     => array(
				array(
					'file'    => $file,
					'user'    => $user,
					'url'     => $fresh['url'],
					'message' => __( 'Your requested access has been approved. Open this private link:', 'vaultweave' ),
				),
			),
		);
	}
}
