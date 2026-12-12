<?php
/**
 * Current logical identities and request-owned private file composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Composes existing storage engines without granting file access. */
final class VWV_File_Runtime {

	/**
	 * Current server-owned boundary certificate resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_boundary = null;

	/**
	 * Installs native composition and protects operational native exports.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		VWV_File_Services::vwv_set_bridges(
			array(
				'ready'     => array( __CLASS__, 'vwv_ready' ),
				'workspace' => array( __CLASS__, 'vwv_workspace' ),
				'publish'   => array( __CLASS__, 'vwv_publish' ),
			)
		);
		add_filter( 'wxr_export_skip_postmeta', array( __CLASS__, 'vwv_skip_export' ), 10, 3 );
	}

	/**
	 * Sets the trusted current certificate resolver, never a browser flag.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Server-owned current boundary and transport evidence.
	 * @return void
	 */
	public static function vwv_set_boundary( callable $resolver ) {
		self::$vwv_boundary = $resolver;
	}

	/**
	 * Excludes private operational file metadata from native WXR.
	 *
	 * @since 1.0.0
	 * @param bool   $skip Existing filter decision.
	 * @param string $key Native metadata key.
	 * @param object $meta Native metadata row.
	 * @return bool Current or narrowly scoped skip decision.
	 */
	public static function vwv_skip_export( $skip, $key, $meta ) {
		return $skip || ( '_vwv_record' === $key && is_object( $meta ) && isset( $meta->post_id ) && 'vwv_file' === get_post_type( $meta->post_id ) );
	}

	/**
	 * Resolves a pathless logical identity and actual physical integrity.
	 *
	 * This is not authorization or proof that ciphertext has been authenticated.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native file ID.
	 * @param string $version Immutable version or current.
	 * @param string $member Exact member or primary.
	 * @return array|WP_Error Pathless internal identity or actual failure.
	 */
	public static function vwv_identity( $file, $version = '', $member = '' ) {
		if ( ! is_int( $file ) || $file < 1 || ! is_string( $version ) || ! is_string( $member ) || 'private' !== get_post_status( $file ) ) {
			return self::vwv_error( 'identity' );
		}
		$source   = VWV_File_Services::vwv_storage( $file, $version, $member );
		$settings = VWV_File_Services::vwv_settings( $file );
		if ( is_wp_error( $source ) || is_wp_error( $settings ) ) {
			return is_wp_error( $source ) ? $source : $settings;
		}
		$user                          = get_userdata( get_current_user_id() );
		$result                        = $source['member'];
		$result['original']            = '';
		$result['file']                = $file;
		$result['version']             = $source['version'];
		$result['binding']             = $source['binding'];
		$result['source_fingerprint']  = self::vwv_digest( $source['path'] );
		$result['storage_fingerprint'] = self::vwv_digest( array( $source['storage'], $source['path'] ) );
		$result['config_fingerprint']  = self::vwv_digest( array( $settings, get_current_user_id(), wp_get_session_token(), $user ? $user->display_name : '', $user ? $user->user_email : '' ) );
		return $result;
	}

	/**
	 * Keeps verified private bytes within one synchronous consumer lifetime.
	 *
	 * Consumers must return before transport exit and must not retain private paths.
	 *
	 * @since 1.0.0
	 * @param int      $file Native file ID.
	 * @param string   $version Immutable version or current.
	 * @param string   $member Exact member or primary.
	 * @param string   $purpose Existing stream, viewer, zip or extract purpose.
	 * @param array    $context Existing sealed Policy context or empty.
	 * @param callable $consume Synchronous trusted consumer of descriptor and identity.
	 * @return mixed Consumer result or current permission/integrity failure.
	 */
	public static function vwv_with_plaintext( $file, $version, $member, $purpose, array $context, callable $consume ) {
		$identity = self::vwv_identity( $file, $version, $member );
		$actor    = get_current_user_id();
		$session  = wp_get_session_token();
		if ( is_wp_error( $identity ) ) {
			return $identity;
		}
		$bytes = VWV_File_Services::vwv_prepare_delivery( $file, $identity['version'], $identity['id'], $purpose, $context );
		if ( is_wp_error( $bytes ) ) {
			return $bytes;
		}
		try {
			if ( self::vwv_identity( $file, $identity['version'], $identity['id'] ) !== $identity || get_current_user_id() !== $actor || wp_get_session_token() !== $session || ! self::vwv_bytes( $bytes ) || true !== VWV_Policy::vwv_check( $file, $actor, $context ) ) {
				return self::vwv_error( 'changed' );
			}
			$binding                     = new stdClass();
			$bytes['completion_binding'] = $binding;
			$bytes['absolute_path']      = $bytes['path'];
			$result                      = call_user_func( $consume, $bytes, $identity );
			if ( self::vwv_identity( $file, $identity['version'], $identity['id'] ) !== $identity || get_current_user_id() !== $actor || wp_get_session_token() !== $session || ! self::vwv_bytes( $bytes ) ) {
				return self::vwv_error( 'changed_or_path' );
			}
			if ( $result instanceof VWV_Admission ) {
				$state   = VWV_Admission::vwv_read();
				$state   = is_wp_error( $state ) ? $state : VWV_Admission::vwv_completion_state( $result, $state, $binding, $file, $actor );
				$allowed = is_wp_error( $state ) ? $state : VWV_Policy::vwv_with_entitlements(
					$state,
					array(
						array(
							'file' => $file,
							'user' => $actor,
						),
					),
					static function () use ( $state, $file, $actor, $context ) {
						return VWV_Policy::vwv_check_state( $state, $file, $actor, $context );
					}
				);
				$result  = true;
			} else {
				$allowed = VWV_Policy::vwv_check( $file, $actor, $context );
			}
			if ( true !== $allowed || self::vwv_path_escape( $result, $bytes['path'] ) ) {
				return self::vwv_error( 'changed_or_path' );
			}
			return $result;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'consumer' );
		} finally {
			if ( $bytes['cleanup'] ) {
				VWV_File_Services::vwv_release( $bytes['cleanup'] );
			}
		}
	}

	/**
	 * Rejects explicit descriptor/path escape through returned structures.
	 *
	 * @since 1.0.0
	 * @param mixed  $value Consumer result.
	 * @param string $path Acquired path.
	 * @param int    $depth Bounded nested result depth.
	 * @return bool Whether a path or unsupported container escaped.
	 */
	private static function vwv_path_escape( $value, $path, $depth = 0 ) {
		if ( $depth > 32 || is_resource( $value ) || ( is_object( $value ) && ! is_wp_error( $value ) ) ) {
			return true;
		}
		if ( is_wp_error( $value ) ) {
			foreach ( $value->get_error_codes() as $code ) {
				if ( self::vwv_path_escape( array( $code, $value->get_error_messages( $code ), $value->get_all_error_data( $code ) ), $path, $depth + 1 ) ) {
					return true;
				}
			}
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $key => $item ) {
				if ( self::vwv_path_escape( $key, $path, $depth + 1 ) || self::vwv_path_escape( $item, $path, $depth + 1 ) ) {
					return true;
				}
			}
		}
		return is_string( $value ) && str_contains( wp_normalize_path( $value ), wp_normalize_path( $path ) );
	}

	/**
	 * Validates actual current private workspace and server evidence.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual private workspace or unavailable certificate.
	 */
	public static function vwv_workspace() {
		if ( ! is_callable( self::$vwv_boundary ) ) {
			return self::vwv_error( 'certificate' );
		}
		try {
			$proof = call_user_func( self::$vwv_boundary );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'certificate' );
		}
		$root  = realpath( VWV_Vault::vwv_root() );
		$state = VWV_Admission::vwv_read();
		if ( ! is_array( $state ) || ! is_array( $proof ) || array_keys( $proof ) !== array( 'schema', 'root', 'realpath', 'site', 'configuration', 'workspace', 'marker_sha256', 'rules', 'checked', 'denial', 'evidence' ) || 1 !== $proof['schema'] || false === $root || is_link( VWV_Vault::vwv_root() ) || wp_normalize_path( VWV_Vault::vwv_root() ) !== $proof['root'] || wp_normalize_path( $root ) !== $proof['realpath'] || home_url( '/' ) !== $proof['site'] || ! is_int( $proof['configuration'] ) || ( $state['file_services']['revision'] ?? 1 ) !== $proof['configuration'] || ! self::vwv_hex( $proof['evidence'], 64 ) || ! is_int( $proof['checked'] ) || $proof['checked'] > time() || time() - $proof['checked'] > 300 || ! is_array( $proof['denial'] ) || array_keys( $proof['denial'] ) !== array( 'url_digest', 'get', 'head' ) || ! self::vwv_hex( $proof['denial']['url_digest'], 64 ) || ! in_array( $proof['denial']['get'], array( 403, 404 ), true ) || ! in_array( $proof['denial']['head'], array( 403, 404 ), true ) || ! is_array( $proof['rules'] ) || ! $proof['rules'] || count( $proof['rules'] ) > 8 || ! is_string( $proof['workspace'] ) ) {
			return self::vwv_error( 'certificate' );
		}
		$rules = $proof['rules'];
		ksort( $rules, SORT_STRING );
		if ( $rules !== $proof['rules'] ) {
			return self::vwv_error( 'rules' );
		}
		$workspace = realpath( $proof['workspace'] );
		$marker    = $proof['workspace'] . '/.vwv-workspace';
		if ( false === $workspace || wp_normalize_path( $workspace ) !== $proof['workspace'] || ! self::vwv_directory( $workspace, $root ) || ! VWV_Vault::vwv_contained( $marker, $root ) || ! self::vwv_hex( $proof['marker_sha256'], 64 ) || filesize( $marker ) > 4096 || hash_file( 'sha256', $marker ) !== $proof['marker_sha256'] ) {
			return self::vwv_error( 'workspace' );
		}
		foreach ( $proof['rules'] as $relative => $hash ) {
			if ( ! is_string( $relative ) || ! preg_match( '#^(?:[a-zA-Z0-9_-]+/)*\.htaccess$#D', $relative ) || ! self::vwv_hex( $hash, 64 ) || ! VWV_Vault::vwv_contained( $root . '/' . $relative, $root ) || filesize( $root . '/' . $relative ) > 65536 || hash_file( 'sha256', $root . '/' . $relative ) !== $hash ) {
				return self::vwv_error( 'rules' );
			}
		}
		return array(
			'path'     => $workspace,
			'verified' => true,
		);
	}

	/**
	 * Requires current genuine host evidence rather than class availability.
	 *
	 * @since 1.0.0
	 * @return bool Whether the current host certificate is usable.
	 */
	public static function vwv_ready() {
		return ! is_wp_error( self::vwv_workspace() );
	}

	/**
	 * Publishes immutable storage through the existing exact nonexpiring claim.
	 *
	 * @since 1.0.0
	 * @param string      $operation Existing encrypt, restore or rewrap action.
	 * @param array       $source Exact native immutable source.
	 * @param array       $prepared Existing engine's verified private output.
	 * @param array       $claim Existing FileServices lease and revision.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return true|WP_Error Actual completed publication or retained uncertainty.
	 */
	public static function vwv_publish( $operation, array $source, array $prepared, array $claim, ?object $storage_proof = null ) {
		if ( ! is_int( $source['file'] ?? null ) || $source['file'] < 1 || ! self::vwv_hex( $source['version'] ?? null, 24 ) || ! is_array( $source['member'] ?? null ) || ! VWV_Vault::vwv_valid_member( $source['member'] ) || ! self::vwv_hex( $source['binding'] ?? null, 64 ) || ! is_int( $prepared['size'] ?? null ) || $prepared['size'] < 0 || $prepared['size'] > 17179869184 || ! self::vwv_hex( $prepared['sha256'] ?? null, 64 ) || ( 'restore' !== $operation && ( ! is_array( $prepared['key'] ?? null ) || array_keys( $prepared['key'] ) !== array( 'id', 'nonce', 'cipher' ) || ! self::vwv_hex( $prepared['key']['id'], 24 ) || ! self::vwv_hex( $prepared['key']['nonce'], 48 ) || ! self::vwv_hex( $prepared['key']['cipher'], 96 ) ) ) ) {
			return self::vwv_error( 'publication_input' );
		}
		if ( ! in_array( $operation, array( 'encrypt', 'restore', 'rewrap' ), true ) || ! self::vwv_claim( $source, $claim, $storage_proof ) || ( $claim['lease']['operation'] ?? null ) !== $operation || ! self::vwv_ready() || VWV_File_Services::vwv_storage( $source['file'], $source['version'], $source['member']['id'] ) !== $source || ( $prepared['binding'] ?? null ) !== $source['binding'] ) {
			return self::vwv_error( 'claim' );
		}
		if ( ( 'restore' === $operation && ( $prepared['size'] !== $source['member']['size'] || $prepared['sha256'] !== $source['member']['sha256'] ) ) || ( 'rewrap' === $operation && ( ! is_array( $source['storage'] ) || $prepared['size'] !== $source['storage']['size'] || $prepared['sha256'] !== $source['storage']['sha256'] || ( $prepared['path'] ?? null ) !== $source['path'] ) ) ) {
			return self::vwv_error( 'prepared_identity' );
		}
		$record = VWV_Store::vwv_record( $source['file'] );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$root     = VWV_Vault::vwv_root();
		$target   = 'encrypt' === $operation ? 'encrypted/' . bin2hex( random_bytes( 12 ) ) . '/' . bin2hex( random_bytes( 12 ) ) . '.bin' : ( 'restore' === $operation ? $source['member']['path'] : $source['storage']['path'] );
		$receipt  = array(
			'schema'    => 1,
			'claim'     => $claim['lease']['claim'],
			'revision'  => $claim['revision'],
			'operation' => $operation,
			'version'   => $source['version'],
			'member'    => $source['member']['id'],
			'binding'   => $source['binding'],
			'target'    => $target,
			'size'      => $prepared['size'],
			'sha256'    => $prepared['sha256'],
			'phase'     => 'reserved',
		);
		$previous = $record['integration']['file_services']['publication'] ?? null;
		if ( null !== $previous && ( ! self::vwv_valid_receipt( $previous ) || 'complete' !== $previous['phase'] ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		$reserved = self::vwv_observed_commit( $record, $source, $claim, $previous, $receipt, null, $storage_proof );
		if ( is_wp_error( $reserved ) ) {
			return $reserved;
		}
		if ( 'rewrap' !== $operation ) {
			$copied = self::vwv_copy( $prepared, $root . '/' . $target );
			if ( is_wp_error( $copied ) ) {
				return $copied;
			}
		}
		if ( ! self::vwv_claim( $source, $claim, $storage_proof ) || VWV_File_Services::vwv_storage( $source['file'], $source['version'], $source['member']['id'] ) !== $source || ! self::vwv_ready() ) {
			return self::vwv_error( 'changed' );
		}
		$stored           = 'restore' === $operation ? null : array(
			'schema'  => 1,
			'path'    => $target,
			'size'    => $prepared['size'],
			'sha256'  => $prepared['sha256'],
			'binding' => $source['binding'],
			'key'     => $prepared['key'],
		);
		$cutover          = $receipt;
		$cutover['phase'] = 'cutover';
		$changed          = self::vwv_observed_commit( $record, $source, $claim, $receipt, $cutover, array( 'storage' => $stored ), $storage_proof );
		if ( is_wp_error( $changed ) ) {
			return $changed;
		}
		$current = VWV_File_Services::vwv_storage( $source['file'], $source['version'], $source['member']['id'] );
		if ( is_wp_error( $current ) || $current['storage'] !== $stored || ! self::vwv_claim( $source, $claim, $storage_proof ) ) {
			return self::vwv_error( 'cutover' );
		}
		if ( 'encrypt' === $operation ) {
			if ( ! VWV_Vault::vwv_contained( $source['path'], $root ) || filesize( $source['path'] ) !== $source['member']['size'] || hash_file( 'sha256', $source['path'] ) !== $source['member']['sha256'] ) {
				return self::vwv_error( 'source_cleanup' );
			}
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
			$filesystem = new WP_Filesystem_Direct( null );
			if ( ! $filesystem->delete( $source['path'], false, 'f' ) || file_exists( $source['path'] ) ) {
				return self::vwv_error( 'source_cleanup' );
			}
		}
		$complete          = $receipt;
		$complete['phase'] = 'complete';
		$result            = self::vwv_observed_commit( $record, $source, $claim, $cutover, $complete, array( 'expected' => $stored ), $storage_proof );
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Applies only receipt/storage changes with fresh pure candidate fences.
	 *
	 * @since 1.0.0
	 * @param array       $record Original typed record.
	 * @param array       $source Original immutable source.
	 * @param array       $claim Existing lease.
	 * @param array|null  $previous Exact expected receipt.
	 * @param array       $receipt Next bounded receipt.
	 * @param array|null  $transition Optional cutover or final storage fence.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return array|WP_Error Actual Store result.
	 */
	private static function vwv_commit( array $record, array $source, array $claim, $previous, array $receipt, $transition, ?object $storage_proof = null ) {
		$storage_state = null === $storage_proof ? null : VWV_Admission::vwv_read();
		$settings      = VWV_File_Services::vwv_settings( $source['file'] );
		return VWV_Store::vwv_mutate_record(
			$source['file'],
			static function ( $candidate ) use ( $record, $source, $claim, $previous, $receipt, $transition, $settings, $storage_proof, $storage_state ) {
				$services = $candidate['integration']['file_services'] ?? array();
				$key      = $source['version'] . ':' . $source['member']['id'];
				$expected = is_array( $transition ) && array_key_exists( 'expected', $transition ) ? $transition['expected'] : $source['storage'];
				$owned    = null === $storage_proof ? self::vwv_claim( $source, $claim ) : ( is_array( $storage_state ) && ! is_wp_error( VWV_Policy::vwv_storage_authority_state( $storage_state, $source['file'], $candidate, $claim, $storage_proof, 'effect' ) ) );
				if ( ! $owned || ( $candidate['status'] ?? null ) !== 'protected' || ( $candidate['owner'] ?? null ) !== $record['owner'] || ( $candidate['current'] ?? null ) !== $record['current'] || ( $candidate['versions'] ?? null ) !== $record['versions'] || ( $services['config'] ?? null ) !== ( $record['integration']['file_services']['config'] ?? null ) || ( $services['publication'] ?? null ) !== $previous || ( $services['storage'][ $key ] ?? null ) !== $expected || ( null === $storage_proof && VWV_File_Services::vwv_settings( $source['file'] ) !== $settings ) ) {
					return self::vwv_error( 'candidate' );
				}
				if ( is_array( $transition ) && array_key_exists( 'storage', $transition ) ) {
					if ( null === $transition['storage'] ) {
						unset( $services['storage'][ $key ] );
					} else {
						$services['storage'][ $key ] = $transition['storage'];
					}
				}
				$services['publication']      = $receipt;
				$integration                  = $candidate['integration'] ?? array();
				$integration['file_services'] = $services;
				return array( 'integration' => $integration );
			}
		);
	}

	/**
	 * Rechecks native management, Policy and the existing exact effect claim.
	 *
	 * @since 1.0.0
	 * @param array       $source Immutable logical source.
	 * @param array       $claim Existing effect claim.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return bool Whether the actual current caller owns this claim.
	 */
	private static function vwv_claim( array $source, array $claim, ?object $storage_proof = null ) {
		$state  = VWV_Admission::vwv_read();
		$record = VWV_Store::vwv_record( $source['file'] );
		if ( null !== $storage_proof ) {
			$authority = VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $source['file'], $source['version'], $source['member']['id'], $source['binding'], 'effect' );
			return ! is_wp_error( $authority ) && $authority['claim'] === $claim && ( $state['file_services']['lease'] ?? null ) === $claim['lease'] && ( $state['file_services']['revision'] ?? null ) === $claim['revision'];
		}

		$lease = $claim['lease'] ?? null;
		return is_array( $state ) && is_array( $record ) && is_array( $lease ) && ( $state['file_services']['lease'] ?? null ) === $lease && ( $state['file_services']['revision'] ?? null ) === ( $claim['revision'] ?? null ) && ( $lease['file'] ?? null ) === $source['file'] && ( $lease['binding'] ?? null ) === $source['binding'] && get_current_user_id() === ( $lease['actor'] ?? null ) && hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) ) === ( $lease['session'] ?? null ) && ( current_user_can( 'manage_vwv' ) || ( current_user_can( 'manage_own_vwv' ) && get_current_user_id() === $record['owner'] ) ) && true === VWV_Policy::vwv_check( $source['file'], get_current_user_id() );
	}

	/**
	 * Copies verified bytes into one absent private immutable destination.
	 *
	 * @since 1.0.0
	 * @param array  $prepared Native verified source descriptor.
	 * @param string $destination Reserved absent path.
	 * @return true|WP_Error Verified actual copy or retained private failure artifact.
	 */
	private static function vwv_copy( array $prepared, $destination ) {
		$root = VWV_Vault::vwv_root();
		if ( ! is_string( $prepared['path'] ?? null ) || ! is_int( $prepared['size'] ?? null ) || $prepared['size'] < 0 || $prepared['size'] > 17179869184 || ! self::vwv_hex( $prepared['sha256'] ?? null, 64 ) || ! VWV_Vault::vwv_contained( $prepared['path'], $root ) || filesize( $prepared['path'] ) !== $prepared['size'] || hash_file( 'sha256', $prepared['path'] ) !== $prepared['sha256'] || file_exists( $destination ) || is_link( $destination ) || ! wp_mkdir_p( dirname( $destination ) ) || ! self::vwv_directory( dirname( $destination ), realpath( $root ) ) ) {
			return self::vwv_error( 'copy_source' );
		}
		try {
			$input    = new SplFileObject( $prepared['path'], 'rb' );
			$output   = new SplFileObject( $destination, 'xb' );
			$deadline = microtime( true ) + 120;
			$read     = 0;
			while ( ! $input->eof() ) {
				$chunk = $input->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $input->eof() ) || strlen( $chunk ) > $prepared['size'] - $read || microtime( true ) > $deadline || $output->fwrite( $chunk ) !== strlen( $chunk ) ) {
					return self::vwv_error( 'copy' );
				}
				$read += strlen( $chunk );
			}
			if ( ! $output->fflush() || $read !== $prepared['size'] ) {
				return self::vwv_error( 'copy' );
			}
			unset( $output );
			clearstatcache( true, $destination );
			return VWV_Vault::vwv_contained( $destination, $root ) && filesize( $destination ) === $prepared['size'] && hash_file( 'sha256', $destination ) === $prepared['sha256'] && hash_file( 'sha256', $prepared['path'] ) === $prepared['sha256'] ? true : self::vwv_error( 'copy_integrity' );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'copy' );
		}
	}

	/**
	 * Inspects an interrupted exact publication without replaying any effects.
	 *
	 * @since 1.0.0
	 * @param int    $file Current managed file.
	 * @param string $claim Exact existing lease identifier.
	 * @return array|WP_Error Pathless evidence or retained uncertainty.
	 */
	public static function vwv_reconcile( $file, $claim ) {
		$record = VWV_Store::vwv_record( $file );
		$state  = VWV_Admission::vwv_read();
		$lease  = is_array( $state ) ? ( $state['file_services']['lease'] ?? null ) : null;
		$value  = is_array( $record ) ? ( $record['integration']['file_services']['publication'] ?? null ) : null;
		if ( ! is_int( $file ) || $file < 1 || ! is_array( $lease ) || ! self::vwv_valid_receipt( $value ) || ( $value['revision'] ?? null ) !== ( $state['file_services']['revision'] ?? null ) || ( $value['binding'] ?? null ) !== ( $lease['binding'] ?? null ) || ( $value['operation'] ?? null ) !== ( $lease['operation'] ?? null ) || ! self::vwv_hex( $claim, 32 ) || ( $lease['claim'] ?? null ) !== $claim || ( $value['claim'] ?? null ) !== $claim || ( $lease['file'] ?? null ) !== $file || ! current_user_can( 'manage_vwv' ) || true !== VWV_Policy::vwv_check( $file, get_current_user_id() ) ) {
			return self::vwv_error( 'reconcile' );
		}
		$identity = self::vwv_identity( $file, $value['version'], $value['member'] );
		$target   = VWV_Vault::vwv_root() . '/' . $value['target'];
		$physical = VWV_Vault::vwv_contained( $target, VWV_Vault::vwv_root() ) && filesize( $target ) === $value['size'] && hash_file( 'sha256', $target ) === $value['sha256'];
		return is_wp_error( $identity ) ? $identity : array(
			'claim'                => $claim,
			'phase'                => $value['phase'],
			'identity'             => $identity['binding'],
			'physical_matched'     => $physical,
			'uncertain'            => true,
			'replayed'             => false,
			'worker_stop_verified' => false,
		);
	}

	/**
	 * Encrypts actual fully published members under the current native actor.
	 *
	 * @since 1.0.0
	 * @param int         $file Actual durably published protected file.
	 * @param array|null  $selection Optional. Exact ordered new version/member tuples; null retains the legacy history walk.
	 * @param object|null $storage_proof Optional. Genuine one-member Source child. Default null preserves ordinary authorization.
	 * @return array|WP_Error Actual per-member transitions or disabled/failure.
	 */
	public static function vwv_automatic( $file, ?array $selection = null, ?object $storage_proof = null ) {
		$state  = VWV_Admission::vwv_read();
		$record = VWV_Store::vwv_record( $file );
		if ( ! is_int( $file ) || $file < 1 || ! is_array( $state ) || ! is_array( $record ) || 'protected' !== ( $record['status'] ?? null ) ) {
			return self::vwv_error( 'publication' );
		}
		if ( null !== $selection ) {
			if ( ! array_is_list( $selection ) || ! $selection || count( $selection ) > 100 || ( null !== $storage_proof && 1 !== count( $selection ) ) ) {
				return self::vwv_error( 'selection' );
			}
			$seen = array();
			foreach ( $selection as $tuple ) {
				if ( ! is_array( $tuple ) || array_keys( $tuple ) !== array( 'version', 'member' ) || ! self::vwv_hex( $tuple['version'], 24 ) || ! self::vwv_hex( $tuple['member'], 24 ) || isset( $seen[ $tuple['version'] . ':' . $tuple['member'] ] ) ) {
					return self::vwv_error( 'selection' );
				}
				$found = false;
				foreach ( $record['versions'][ $tuple['version'] ]['members'] ?? array() as $member ) {
					$found = $found || $member['id'] === $tuple['member'];
				}
				if ( ! $found ) {
					return self::vwv_error( 'selection' );
				}
				$seen[ $tuple['version'] . ':' . $tuple['member'] ] = true;
			}
		} elseif ( null !== $storage_proof ) {
			return self::vwv_error( 'selection' );
		}
		if ( null !== $storage_proof ) {
			$tuple  = $selection[0];
			$source = VWV_File_Services::vwv_storage( $file, $tuple['version'], $tuple['member'] );
			$proof  = is_array( $source ) ? VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $file, $tuple['version'], $tuple['member'], $source['binding'], 'effect' ) : $source;
			if ( is_wp_error( $proof ) || null !== $source['storage'] || empty( $state['file_services']['encryption'] ) || empty( $state['file_services']['auto_encrypt'] ) ) {
				return self::vwv_error( 'storage_authority' );
			}
		}
		if ( empty( $state['file_services']['encryption'] ) || empty( $state['file_services']['auto_encrypt'] ) ) {
			return array( 'disabled' => true );
		}
		$results = array();
		if ( null !== $selection ) {
			foreach ( $selection as $tuple ) {
				$source = VWV_File_Services::vwv_storage( $file, $tuple['version'], $tuple['member'] );
				$result = is_wp_error( $source ) ? $source : ( null === $source['storage'] ? VWV_File_Services::vwv_transform( 'encrypt', $file, $tuple['version'], $tuple['member'], $storage_proof ) : array( 'already_encrypted' => true ) );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$results[] = $result;
			}
			return $results;
		}
		foreach ( $record['versions'] ?? array() as $version => $entry ) {
			foreach ( $entry['members'] ?? array() as $member ) {
				if ( count( $results ) >= 100 ) {
					return self::vwv_error( 'member_limit' );
				}
				$source = VWV_File_Services::vwv_storage( $file, $version, $member['id'] );
				$result = is_wp_error( $source ) ? $source : ( null === $source['storage'] ? VWV_File_Services::vwv_transform( 'encrypt', $file, $version, $member['id'] ) : array( 'already_encrypted' => true ) );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$results[] = $result;
			}
		}
		return $results;
	}
	/**
	 * Checks every directory component without following symbolic redirection.
	 *
	 * @since 1.0.0
	 * @param string $path Existing directory.
	 * @param string $root Actual private root.
	 * @return bool Whether the directory is genuinely contained.
	 */
	private static function vwv_directory( $path, $root ) {
		$path = wp_normalize_path( $path );
		$root = wp_normalize_path( $root );
		if ( ! str_starts_with( strtolower( $path ), strtolower( $root ) . '/' ) ) {
			return false;
		}
		$check = $root;
		foreach ( explode( '/', substr( $path, strlen( $root ) + 1 ) ) as $part ) {
			$check .= '/' . $part;
			if ( ! is_dir( $check ) || is_link( $check ) || wp_normalize_path( realpath( $check ) ) !== $check ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Hashes internal typed identity without disclosing its fields.
	 *
	 * @since 1.0.0
	 * @param mixed $value Typed native identity.
	 * @return string Digest.
	 */
	private static function vwv_digest( $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Validates a fixed lowercase hexadecimal identifier.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @param int   $length Exact expected length.
	 * @return bool Whether valid.
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && ctype_xdigit( $value ) && strtolower( $value ) === $value;
	}

	/**
	 * Returns a safe local composition failure.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable safe diagnostic suffix.
	 * @return WP_Error Failure without paths, secrets or browser authority.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_file_runtime_' . $reason, __( 'The private file operation needs current permissions, verified storage and recovery review.', 'vaultweave' ) );
	}
	/**
	 * Checks final acquired bytes before and after a synchronous consumer.
	 *
	 * @since 1.0.0
	 * @param array $bytes Actual engine descriptor.
	 * @return bool Whether the exact acquired bytes remain unchanged.
	 */
	private static function vwv_bytes( array $bytes ) {
		clearstatcache( true, $bytes['path'] );
		return VWV_Vault::vwv_contained( $bytes['path'], VWV_Vault::vwv_root() ) && filesize( $bytes['path'] ) === $bytes['size'] && hash_file( 'sha256', $bytes['path'] ) === $bytes['sha256'];
	}

	/**
	 * Validates the one bounded publication receipt before recovery inspection.
	 *
	 * @since 1.0.0
	 * @param mixed $value Stored private receipt.
	 * @return bool Whether its exact typed shape is usable.
	 */
	private static function vwv_valid_receipt( $value ) {
		return is_array( $value ) && array_keys( $value ) === array( 'schema', 'claim', 'revision', 'operation', 'version', 'member', 'binding', 'target', 'size', 'sha256', 'phase' ) && 1 === $value['schema'] && self::vwv_hex( $value['claim'], 32 ) && is_int( $value['revision'] ) && $value['revision'] > 0 && in_array( $value['operation'], array( 'encrypt', 'restore', 'rewrap' ), true ) && self::vwv_hex( $value['version'], 24 ) && self::vwv_hex( $value['member'], 24 ) && self::vwv_hex( $value['binding'], 64 ) && is_string( $value['target'] ) && (bool) preg_match( '#^(?:encrypted/)?[a-f0-9]{24}/[a-f0-9]{24}\\.bin$#D', $value['target'] ) && is_int( $value['size'] ) && $value['size'] >= 0 && $value['size'] <= 17179869184 && self::vwv_hex( $value['sha256'], 64 ) && in_array( $value['phase'], array( 'reserved', 'cutover', 'complete' ), true );
	}
	/**
	 * Consume unstamped logical bytes under an actual live Remote Host proof.
	 *
	 * @param int      $file Exact native file.
	 * @param string   $version Exact native version.
	 * @param string   $member Exact native member.
	 * @param object   $proof Opaque request-local Host reader proof.
	 * @param callable $consume Synchronous native consumer; paths cannot escape.
	 * @return mixed|WP_Error Safe native consumer result.
	 */
	public static function vwv_with_remote_plaintext( $file, $version, $member, object $proof, callable $consume ) {
		$authority = VWV_Remote_Host::vwv_reader_authority( $proof, $file, $version, $member );
		$identity  = self::vwv_identity( $file, $version, $member );
		$actor     = get_current_user_id();
		$session   = wp_get_session_token();
		if ( is_wp_error( $authority ) || is_wp_error( $identity ) || $authority['identity'] !== $identity ) {
			return self::vwv_error( 'remote_proof' );
		}
		$bytes = VWV_File_Services::vwv_prepare_delivery( $file, $identity['version'], $identity['id'], 'extract', $authority['context'], $proof );
		if ( is_wp_error( $bytes ) ) {
			return $bytes;
		}
		try {
			if ( VWV_Remote_Host::vwv_reader_authority( $proof, $file, $version, $member ) !== $authority || self::vwv_identity( $file, $version, $member ) !== $identity || get_current_user_id() !== $actor || wp_get_session_token() !== $session || ! self::vwv_bytes( $bytes ) ) {
				return self::vwv_error( 'changed' );
			}
			$bytes['absolute_path'] = $bytes['path'];
			$result                 = call_user_func( $consume, $bytes, $identity );
			if ( VWV_Remote_Host::vwv_reader_authority( $proof, $file, $version, $member ) !== $authority || self::vwv_identity( $file, $version, $member ) !== $identity || get_current_user_id() !== $actor || wp_get_session_token() !== $session || ! self::vwv_bytes( $bytes ) || self::vwv_path_escape( $result, $bytes['path'] ) ) {
				return self::vwv_error( 'changed_or_path' );
			}
			return $result;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'consumer' );
		} finally {
			if ( $bytes['cleanup'] ) {
				VWV_File_Services::vwv_release( $bytes['cleanup'] );
			}
		}
	}

	/**
	 * Prepare a fresh entitlement observation for one original publication commit.
	 *
	 * No observation spans copying or original-file cleanup. A failed later commit
	 * preserves the existing publication receipt and its possible byte effects.
	 *
	 * @param array       $record Original native record.
	 * @param array       $source Verified source identity.
	 * @param array       $claim Current publication claim.
	 * @param array|null  $previous Expected previous publication receipt.
	 * @param array       $receipt Next publication receipt.
	 * @param array|null  $transition Original storage transition.
	 * @param object|null $storage_proof Optional. Genuine Source storage child. Default null preserves ordinary user checks.
	 * @return mixed Original commit result or an observation error.
	 */
	private static function vwv_observed_commit( array $record, array $source, array $claim, $previous, array $receipt, $transition, ?object $storage_proof = null ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( null !== $storage_proof ) {
			$authority = VWV_Source_Runtime::vwv_verify_storage( $storage_proof, $source['file'], $source['version'], $source['member']['id'], $source['binding'], 'effect' );
			if ( is_wp_error( $authority ) || $authority['claim'] !== $claim ) {
				return self::vwv_error( 'storage_authority' );
			}
			return self::vwv_commit( $record, $source, $claim, $previous, $receipt, $transition, $storage_proof );
		}

		if ( ! is_callable( array( 'VWV_Policy', 'vwv_with_entitlements' ) ) ) {
			return self::vwv_error( 'entitlements_unavailable' );
		}
		$targets = array(
			array(
				'file' => $source['file'],
				'user' => get_current_user_id(),
			),
		);
		return VWV_Policy::vwv_with_entitlements(
			$state,
			$targets,
			static function () use ( $record, $source, $claim, $previous, $receipt, $transition ) {
				return self::vwv_commit( $record, $source, $claim, $previous, $receipt, $transition );
			}
		);
	}

	/**
	 * Reads one ordinary download's logical identity without opening storage.
	 *
	 * Existing delivery must verify the actual source after proving access.
	 *
	 * @since 1.0.0
	 * @param array  $record Current native private file record.
	 * @param int    $file Exact native file ID.
	 * @param string $version Requested immutable version, or current if empty.
	 * @param string $member Requested immutable member, or primary if empty.
	 * @return array|WP_Error Pathless logical identity or unavailable.
	 */
	public static function vwv_download_identity( array $record, int $file, string $version, string $member ): array|WP_Error {
		$version     = '' === $version ? ( $record['current'] ?? null ) : $version;
		$versions    = $record['versions'] ?? null;
		$integration = $record['integration'] ?? array();
		if ( 1 > $file || ( $record['id'] ?? null ) !== $file || 'private' !== get_post_status( $file ) || 'protected' !== ( $record['status'] ?? null ) || ! is_array( $integration ) || array_key_exists( 'package', $integration ) || ! is_array( $versions ) || ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ( '' !== $member && ! preg_match( '/^[a-f0-9]{24}$/D', $member ) ) ) {
			return self::vwv_error( 'identity' );
		}
		$entry    = $versions[ $version ] ?? null;
		$members  = is_array( $entry ) ? ( $entry['members'] ?? null ) : null;
		$services = $integration['file_services'] ?? array();
		if ( ! is_array( $entry ) || ( $entry['id'] ?? null ) !== $version || ! is_array( $members ) || ! array_is_list( $members ) || ! $members || count( $members ) > 2000 || ! is_array( $services ) ) {
			return self::vwv_error( 'identity' );
		}
		$settings    = VWV_File_Services::vwv_settings( $file );
		$storage     = $services['storage'] ?? array();
		$publication = $services['publication'] ?? null;
		if ( null !== $publication && ( ! is_array( $publication ) || 'complete' !== ( $publication['phase'] ?? null ) ) ) {
			return self::vwv_error( 'identity' );
		}
		if ( ! is_array( $settings ) || false !== ( $settings['view_only'] ?? null ) || false !== ( $settings['stamp'] ?? null ) || ! is_array( $storage ) ) {
			return self::vwv_error( 'identity' );
		}

		$selected = null;
		$seen     = array();
		foreach ( $members as $candidate ) {
			if ( ! VWV_Vault::vwv_valid_member( $candidate ) || ! str_starts_with( $candidate['path'], $version . '/' ) || isset( $seen[ $candidate['id'] ] ) ) {
				return self::vwv_error( 'identity' );
			}
			$seen[ $candidate['id'] ] = true;
			if ( null === $selected && ( '' === $member || $candidate['id'] === $member ) ) {
				$selected = $candidate;
			}
		}
		if ( null === $selected || $selected['size'] > 17179869184 || array_key_exists( $version . ':' . $selected['id'], $storage ) || VWV_Store::vwv_record( $file ) !== $record ) {
			return self::vwv_error( 'identity' );
		}
		$metadata = wp_json_encode( array( $file, $version, $selected['path'], $selected['name'], $selected['mime'], $selected['size'], $selected['sha256'], $settings ) );
		if ( ! is_string( $metadata ) ) {
			return self::vwv_error( 'identity' );
		}
		return array(
			'file'                => $file,
			'version'             => $version,
			'id'                  => $selected['id'],
			'sha256'              => $selected['sha256'],
			'size'                => $selected['size'],
			'logical_fingerprint' => hash( 'sha256', $metadata ),
		);
	}
}
