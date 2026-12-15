<?php
/**
 * Recoverable server-denied file storage.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Owns the protected byte boundary and immutable generations.
 *
 * @since 1.0.0
 */
final class VWV_Vault {

	/**
	 * Returns the owned vault root.
	 *
	 * @since 1.0.0
	 * @return string
	 */
	public static function vwv_root() {
		return wp_normalize_path( WP_CONTENT_DIR . '/vaultweave-private' );
	}

	/**
	 * Initializes the WordPress filesystem abstraction.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Base|WP_Error
	 */
	private static function vwv_filesystem() {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! $wp_filesystem && ! WP_Filesystem() ) {
			return new WP_Error( 'vwv_filesystem', __( 'The file storage connection is unavailable.', 'vaultweave' ) );
		}
		return $wp_filesystem;
	}

	/**
	 * Proves an owned destination cannot serve a nonsecret test file directly.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	public static function vwv_prepare() {
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		$root = self::vwv_root();
		if ( is_link( $root ) || ( ! $filesystem->is_dir( $root ) && ! $filesystem->mkdir( $root, FS_CHMOD_DIR ) ) ) {
			return new WP_Error( 'vwv_vault_directory', __( 'The private storage directory cannot be prepared.', 'vaultweave' ) );
		}
		$rules     = "# VaultWeave private storage\nOptions -Indexes\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n";
		$rule_path = $root . '/.htaccess';
		if ( $filesystem->exists( $rule_path ) ) {
			if ( $rules !== $filesystem->get_contents( $rule_path ) ) {
				return new WP_Error( 'vwv_vault_rules', __( 'Private storage contains different server rules. They were preserved; protection needs review.', 'vaultweave' ) );
			}
		} elseif ( ! $filesystem->put_contents( $rule_path, $rules, FS_CHMOD_FILE ) ) {
			return new WP_Error( 'vwv_vault_rules', __( 'Private storage server rules could not be written.', 'vaultweave' ) );
		}
		$sentinel = 'VaultWeave nonsecret boundary probe';
		if ( ! $filesystem->put_contents( $root . '/vwv-boundary.txt', $sentinel, FS_CHMOD_FILE ) ) {
			return new WP_Error( 'vwv_vault_probe', __( 'The storage boundary test could not be created.', 'vaultweave' ) );
		}
		$response = wp_remote_get(
			content_url( '/vaultweave-private/vwv-boundary.txt' ),
			array(
				'timeout'             => 10,
				'redirection'         => 0,
				'limit_response_size' => 4096,
			)
		);
		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'vwv_vault_http', __( 'The private storage HTTP boundary could not be verified.', 'vaultweave' ) );
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( ! in_array( $status, array( 403, 404 ), true ) || str_contains( wp_remote_retrieve_body( $response ), $sentinel ) ) {
			return new WP_Error( 'vwv_vault_public', __( 'The server did not deny direct private storage access. No file was declared protected.', 'vaultweave' ) );
		}
		$result = array(
			'status'  => $status,
			'checked' => time(),
		);
		update_option( 'vwv_boundary', $result, false );
		return $result;
	}

	/**
	 * Checks exact real-path containment without accepting symlink files.
	 *
	 * @since 1.0.0
	 * @param string $path Existing regular file.
	 * @param string $root Existing trusted root.
	 * @return bool
	 */
	public static function vwv_contained( $path, $root ) {
		$real_path = realpath( $path );
		$real_root = realpath( $root );
		if ( false === $real_path || false === $real_root || ! is_file( $real_path ) || is_link( $path ) ) {
			return false;
		}
		$normalized = wp_normalize_path( $real_path );
		$boundary   = trailingslashit( wp_normalize_path( $real_root ) );
		if ( '\\' === DIRECTORY_SEPARATOR ) {
			$normalized = strtolower( $normalized );
			$boundary   = strtolower( $boundary );
		}
		if ( ! str_starts_with( $normalized, $boundary ) ) {
			return false;
		}
		$cursor          = dirname( $path );
		$boundary_length = strlen( untrailingslashit( $boundary ) );
		$cursor_length   = strlen( wp_normalize_path( $cursor ) );
		while ( $cursor_length >= $boundary_length ) {
			if ( is_link( $cursor ) ) {
				return false;
			}
			$parent = dirname( $cursor );
			if ( $parent === $cursor ) {
				break;
			}
			$cursor        = $parent;
			$cursor_length = strlen( wp_normalize_path( $cursor ) );
		}
		return true;
	}

	/**
	 * Imports a file and any explicitly identified media derivatives recoverably.
	 *
	 * The caller must authorize the source selection. This service additionally
	 * restricts imports to site uploads or its owned private upload staging root.
	 *
	 * @since 1.0.0
	 * @param string $source Existing upload file.
	 * @param array  $record_data Owner, title, attachment and policy input.
	 * @param bool   $pending_review Whether verified bytes await manager approval instead of delivery.
	 * @return int|WP_Error
	 */
	public static function vwv_import( $source, array $record_data, $pending_review = false ) {
		return self::vwv_import_execute( $source, $record_data, $pending_review );
	}

	/**
	 * Publishes a genuinely authorized private request into owner-only review.
	 *
	 * Ordinary import authority remains unchanged. The opaque proof is issued
	 * only by the current trusted request callback and cannot arrive in a URL.
	 *
	 * @since 1.0.0
	 * @param string $source Exact reserved private source.
	 * @param string $proof Current request-local one-use authorization.
	 * @return int|WP_Error Actual pending-review file, never a plan.
	 */
	public static function vwv_import_request( $source, $proof ) {
		if ( ! is_callable( array( 'VWV_Access_Runtime', 'vwv_import_context' ) ) ) {
			return new WP_Error( 'vwv_request_service', __( 'The trusted private request service is unavailable.', 'vaultweave' ) );
		}
		$operation = VWV_Access_Runtime::vwv_import_context( $proof, $source );
		return is_wp_error( $operation ) ? $operation : self::vwv_import_execute( $source, $operation['record'], true, $operation );
	}

	/**
	 * Shares native immutable copying and publication across authorized callers.
	 *
	 * @since 1.0.0
	 * @param string $source Authorized native source.
	 * @param array  $record_data Native owner and ordinary metadata.
	 * @param bool   $pending_review Exact publication choice.
	 * @param array  $operation Optional validated private request operation.
	 * @param array  $form_operation Optional genuine scoped native form operation.
	 * @return int|WP_Error Actual native file.
	 */
	private static function vwv_import_execute( $source, array $record_data, $pending_review, array $operation = array(), array $form_operation = array() ) {
		if ( ! is_bool( $pending_review ) ) {
			return new WP_Error( 'vwv_pending_type', __( 'Choose a valid private publication mode.', 'vaultweave' ) );
		}
		if ( $form_operation && ( $operation || $pending_review || is_wp_error( self::vwv_form_current( $form_operation ) ) ) ) {
			return self::vwv_form_error( 'operation' );
		}
		$demo_proof = array_key_exists( 'demo_proof', $record_data ) ? $record_data['demo_proof'] : '';
		$demo       = '' !== $demo_proof && class_exists( 'VWV_Demos' ) ? VWV_Demos::vwv_operation_current( $demo_proof, 'document' ) : array();
		if ( ! is_string( $demo_proof ) || ( '' !== $demo_proof && ( ! $demo || is_wp_error( $demo ) || $operation || $form_operation || $pending_review || $source !== $demo['source'] || ( $record_data['owner'] ?? null ) !== $demo['owner'] || ( $record_data['title'] ?? null ) !== $demo['title'] || ( $record_data['description'] ?? null ) !== $demo['description'] || ( $record_data['policy'] ?? null ) !== VWV_Policy::vwv_defaults() || ! empty( $record_data['attachment_id'] ) ) ) ) {
			return new WP_Error( 'vwv_demo_operation', __( 'The private example operation is no longer authorized.', 'vaultweave' ) );
		}
		$actor = get_current_user_id();
		$owner = absint( $record_data['owner'] ?? $actor );
		if ( ! $operation && ! $form_operation && ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'upload_vwv' ) || $owner !== $actor ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot protect this file.', 'vaultweave' ) );
		}
		if ( $operation && is_wp_error( VWV_Access_Runtime::vwv_operation_current( $operation['proof'], 'ingress' ) ) ) {
			return new WP_Error( 'vwv_request_publication', __( 'The private request publication is no longer authorized.', 'vaultweave' ) );
		}
		$upload = array();
		if ( ! $operation && ! $form_operation && ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) ) {
			$upload   = class_exists( 'VWV_Uploads' ) ? VWV_Uploads::vwv_publication_context() : null;
			$expected = is_array( $upload ) ? array(
				'owner'       => $upload['owner'],
				'title'       => $upload['title'],
				'description' => $upload['description'],
			) : null;
			if ( ! is_array( $upload ) || ! $pending_review || 0 !== $upload['file'] || $source !== $upload['source'] || ! self::vwv_contained( $source, self::vwv_root() . '/incoming' ) || filesize( $source ) !== $upload['size'] || hash_file( 'sha256', $source ) !== $upload['sha256'] || $expected !== $record_data ) {
				return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
			}
		}
		$uploads     = wp_get_upload_dir();
		$source_root = $form_operation ? $form_operation['source']['root'] : ( self::vwv_contained( $source, $uploads['basedir'] ) ? $uploads['basedir'] : self::vwv_root() . '/incoming' );
		if ( $form_operation && ( $owner !== $form_operation['mapping']['upload_owner'] || $source !== $form_operation['source']['original'] || ! self::vwv_contained( $source, $source_root ) || filesize( $source ) !== $form_operation['source']['size'] || hash_file( 'sha256', $source ) !== $form_operation['source']['sha256'] ) ) {
			return self::vwv_form_error( 'source' );
		}
		if ( ! get_userdata( $owner ) || ! self::vwv_contained( $source, $source_root ) ) {
			return new WP_Error( 'vwv_source', __( 'Choose an existing file inside the permitted upload directory.', 'vaultweave' ) );
		}
		$extension = strtolower( pathinfo( $source, PATHINFO_EXTENSION ) );
		$settings  = VWV_Store::vwv_settings();
		if ( filesize( $source ) > $settings['max_upload_mb'] * 1048576 ) {
			return new WP_Error( 'vwv_source_size', __( 'The file exceeds the configured upload size.', 'vaultweave' ) );
		}
		$allowed = array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) );
		if ( ! in_array( $extension, $allowed, true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' ), true ) ) {
			return new WP_Error( 'vwv_type', __( 'This file type is not permitted.', 'vaultweave' ) );
		}
		$boundary = self::vwv_prepare();
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		$attachment_id = absint( $record_data['attachment_id'] ?? 0 );
		$sources       = array( wp_normalize_path( realpath( $source ) ) );
		if ( $attachment_id ) {
			$attachment = get_post( $attachment_id );
			if ( ! $attachment || 'attachment' !== $attachment->post_type || ( ! current_user_can( 'manage_vwv' ) && $actor !== (int) $attachment->post_author ) || wp_normalize_path( get_attached_file( $attachment_id, true ) ) !== $sources[0] ) {
				return new WP_Error( 'vwv_attachment', __( 'The selected media item does not match the authorized source.', 'vaultweave' ) );
			}
			$metadata = wp_get_attachment_metadata( $attachment_id );
			$base     = dirname( $sources[0] );
			foreach ( is_array( $metadata['sizes'] ?? null ) ? $metadata['sizes'] : array() as $size ) {
				if ( ! empty( $size['file'] ) ) {
					$sources[] = $base . '/' . wp_basename( $size['file'] );
				}
			}
			if ( ! empty( $metadata['original_image'] ) ) {
				$sources[] = $base . '/' . wp_basename( $metadata['original_image'] );
			}
		}
		$sources    = array_values( array_unique( $sources ) );
		$filesystem = self::vwv_filesystem();
		if ( $form_operation && is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		$version   = bin2hex( random_bytes( 12 ) );
		$directory = self::vwv_root() . '/' . $version;
		if ( ! $filesystem->mkdir( $directory, FS_CHMOD_DIR ) ) {
			return new WP_Error( 'vwv_version_directory', __( 'A private file generation could not be created.', 'vaultweave' ) );
		}
		if ( $form_operation && count( $sources ) > 1000 ) {
			return self::vwv_form_error( 'capacity' );
		}
		$members = array();
		foreach ( $sources as $original ) {
			if ( ! self::vwv_contained( $original, $source_root ) ) {
				return new WP_Error( 'vwv_derivative', __( 'A related media file is missing or outside the permitted directory. Originals were retained.', 'vaultweave' ) );
			}
			$member_id = bin2hex( random_bytes( 12 ) );
			$relative  = $version . '/' . $member_id . '.bin';
			$target    = self::vwv_root() . '/' . $relative;
			$hash      = hash_file( 'sha256', $original );
			if ( ! $filesystem->copy( $original, $target, false, FS_CHMOD_FILE ) || ! is_string( $hash ) || ! hash_equals( $hash, (string) hash_file( 'sha256', $target ) ) ) {
				return new WP_Error( 'vwv_copy', __( 'Private copying failed. The original files were retained.', 'vaultweave' ) );
			}
			$type      = wp_check_filetype( wp_basename( $original ) );
			$members[] = array(
				'id'       => $member_id,
				'path'     => $relative,
				'name'     => wp_basename( $original ),
				'mime'     => $type['type'] ? $type['type'] : 'application/octet-stream',
				'size'     => filesize( $target ),
				'sha256'   => $hash,
				'original' => $original,
			);
		}
		if ( $operation && ( is_wp_error( VWV_Access_Runtime::vwv_operation_current( $operation['proof'], 'ingress' ) ) || count( $members ) !== 1 || $members[0]['sha256'] !== $operation['receipt']['source']['sha256'] || $members[0]['size'] !== $operation['receipt']['source']['size'] ) ) {
			return new WP_Error( 'vwv_request_publication', __( 'The private request source or authorization changed. Recovery bytes remain private.', 'vaultweave' ) );
		}
		if ( $form_operation && ( is_wp_error( self::vwv_form_current( $form_operation ) ) || is_wp_error( VWV_Source_Runtime::vwv_form_fence_evidence( $form_operation['proof'] ) ) || ! isset( $members[0] ) || $members[0]['sha256'] !== $form_operation['source']['sha256'] || $members[0]['size'] !== $form_operation['source']['size'] ) ) {
			return self::vwv_form_error( 'source' );
		}
		$id = wp_insert_post(
			wp_slash(
				array(
					'post_type'    => 'vwv_file',
					'post_status'  => 'private',
					'post_name'    => $demo ? $demo['locator'] : ( $form_operation ? 'vwv-form-' . $form_operation['item']['operation'] : ( $operation ? $operation['receipt']['publication'] : '' ) ),
					'post_author'  => $owner,
					'post_title'   => sanitize_text_field( $record_data['title'] ?? wp_basename( $source ) ),
					'post_content' => wp_kses_post( $record_data['description'] ?? '' ),
				)
			),
			true
		);
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$form_post = $form_operation ? get_post( $id ) : null;
		if ( $form_operation && ( ! $form_post || 'vwv-form-' . $form_operation['item']['operation'] !== $form_post->post_name || is_wp_error( self::vwv_form_current( $form_operation ) ) ) ) {
			return self::vwv_form_error( 'uncertain' );
		}
		$record = array(
			'schema'        => 1,
			'status'        => 'pending',
			'attachment_id' => $attachment_id,
			'current'       => $version,
			'versions'      => array(
				$version => array(
					'id'      => $version,
					'created' => time(),
					'notes'   => '',
					'members' => $members,
				),
			),
			'fields'        => array(),
		);
		if ( $demo ) {
			$record['integration']['demo'] = $demo['marker'];
		}
		if ( $operation ) {
			$record['integration']['access'] = array(
				'request'         => $operation['context']['request'],
				'operation'       => $operation['context']['operation'],
				'fingerprint'     => $operation['receipt']['fingerprint'],
				'source_sha256'   => $operation['receipt']['source']['sha256'],
				'source_size'     => $operation['receipt']['source']['size'],
				'source_original' => $source,
			);
		}
		if ( $form_operation ) {
			$record['integration']['forms'] = array(
				'schema'          => 1,
				'receipt'         => $form_operation['receipt']['id'],
				'effect'          => $form_operation['receipt']['effect']['id'],
				'item'            => $form_operation['item']['item'],
				'operation'       => $form_operation['item']['operation'],
				'revision'        => $form_operation['receipt']['revision'],
				'fingerprint'     => $form_operation['receipt']['effect']['fingerprint'],
				'source_sha256'   => $form_operation['source']['sha256'],
				'source_size'     => $form_operation['source']['size'],
				'source_original' => $source,
				'manifest'        => hash( 'sha256', wp_json_encode( $record['versions'][ $version ] ) ),
			);
		}
		if ( ! add_post_meta( $id, '_vwv_record', wp_slash( $record ), true ) ) {
			return new WP_Error( 'vwv_manifest', __( 'The private manifest could not be saved. Originals were retained.', 'vaultweave' ) );
		}
		if ( $form_operation ) {
			$policy = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $form_operation ) {
					if ( is_wp_error( self::vwv_form_current( $form_operation, $state ) ) || array_key_exists( $id, $state['policies'] ) ) {
						return self::vwv_form_error( 'policy' );
					}
					$state['policies'][ $id ] = VWV_Policy::vwv_defaults();
					return $state;
				}
			);
		} elseif ( $operation ) {
			$policy = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $operation ) {
					if ( is_wp_error( VWV_Access_Runtime::vwv_operation_current( $operation['proof'], 'ingress' ) ) || array_key_exists( $id, $state['policies'] ) ) {
						return new WP_Error( 'vwv_request_policy', __( 'The private request policy could not be initialized safely.', 'vaultweave' ) );
					}
					$state['policies'][ $id ] = VWV_Policy::vwv_defaults();
					return $state;
				}
			);
		} elseif ( $upload ) {
			$policy = VWV_Uploads::vwv_initialize_publication( $id );
		} else {
			$policy = VWV_Policy::vwv_update( $id, $record_data['policy'] ?? array(), $actor );
		}
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		return self::vwv_import_tail( $id, $members, $source_root, $pending_review, $record, $operation, $form_operation, $demo, $demo_proof, $filesystem, $upload );
	}

	/**
	 * Resumes only the existing file selected inside original upload reconciliation.
	 *
	 * @since 1.0.0
	 * @return int|WP_Error Original existing file identifier, or denied partial state.
	 */
	public static function vwv_resume_upload() {
		$upload = VWV_Uploads::vwv_publication_context();
		if ( is_wp_error( $upload ) || $upload['file'] < 1 ) {
			return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
		}
		$id     = $upload['file'];
		$policy = VWV_Uploads::vwv_initialize_publication( $id );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		$record     = VWV_Store::vwv_record( $id );
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $record ) || is_wp_error( $filesystem ) ) {
			return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
		}
		$members = $record['versions'][ $record['current'] ]['members'];
		return self::vwv_import_tail( $id, $members, self::vwv_root() . '/incoming', true, $record, array(), array(), array(), '', $filesystem, $upload );
	}

	/**
	 * Checks current native upload facts around the original publication tail.
	 *
	 * @since 1.0.0
	 * @param int    $id Actual pending native file.
	 * @param array  $upload Original frame facts.
	 * @param array  $record Exact prepared native record observation.
	 * @param string $stage Fixed original source, removed or published boundary.
	 * @return bool Whether the same current pending publication remains intact.
	 */
	private static function vwv_upload_tail_current( $id, array $upload, array $record, string $stage ) {
		if ( ! in_array( $stage, array( 'source', 'removed', 'published' ), true ) || VWV_Uploads::vwv_publication_context() !== $upload || VWV_Store::vwv_record( $id ) !== $record || 'private' !== get_post_status( $id ) || ( 'published' === $stage ? 'pending_review' : 'pending' ) !== ( $record['status'] ?? null ) || 0 !== ( $record['attachment_id'] ?? null ) || array() !== ( $record['fields'] ?? null ) || ( array_key_exists( 'integration', $record ) && array() !== $record['integration'] ) || $record['owner'] !== $upload['owner'] || $record['title'] !== $upload['title'] || $record['description'] !== $upload['description'] || 1 !== count( $record['versions'] ) ) {
			return false;
		}
		$state   = VWV_Admission::vwv_read();
		$version = $record['versions'][ $record['current'] ] ?? null;
		$member  = is_array( $version ) && 1 === count( $version['members'] ?? array() ) ? reset( $version['members'] ) : null;
		if ( is_wp_error( $state ) || ( $state['policies'][ $id ] ?? null ) !== VWV_Policy::vwv_defaults() || ( ! is_array( $state['workflows']['events'] ?? array() ) || array_key_exists( $id, $state['workflows']['events'] ?? array() ) ) || ! self::vwv_valid_member( $member ) || $member['original'] !== $upload['source'] || $member['name'] !== $upload['name'] || $member['mime'] !== $upload['mime'] || $member['sha256'] !== $upload['sha256'] || $member['size'] !== $upload['size'] || ! str_starts_with( $member['path'], $record['current'] . '/' ) ) {
			return false;
		}
		$target = self::vwv_root() . '/' . $member['path'];
		if ( ! self::vwv_contained( $target, self::vwv_root() ) || filesize( $target ) !== $member['size'] || hash_file( 'sha256', $target ) !== $member['sha256'] ) {
			return false;
		}
		return 'source' !== $stage ? ! file_exists( $member['original'] ) : ( self::vwv_contained( $member['original'], self::vwv_root() . '/incoming' ) && filesize( $member['original'] ) === $member['size'] && hash_file( 'sha256', $member['original'] ) === $member['sha256'] );
	}

	/**
	 * Runs the original source-removal and publication tail for its native import.
	 *
	 * @since 1.0.0
	 * @param int                $id Original native file.
	 * @param array              $members Original immutable source members.
	 * @param string             $source_root Original permitted source boundary.
	 * @param bool               $pending_review Original publication mode.
	 * @param array              $record Original prepared manifest.
	 * @param array              $operation Original Access operation.
	 * @param array              $form_operation Original Forms operation.
	 * @param array              $demo Original example operation.
	 * @param string             $demo_proof Original example proof.
	 * @param WP_Filesystem_Base $filesystem Original native filesystem.
	 * @param array              $upload_publication Original upload-only frame, otherwise empty.
	 * @return int|WP_Error Original publication result.
	 */
	private static function vwv_import_tail( $id, array $members, $source_root, $pending_review, array $record, array $operation, array $form_operation, array $demo, $demo_proof, $filesystem, array $upload_publication ) {
		$version       = $record['current'];
		$upload_record = $upload_publication ? VWV_Store::vwv_record( $id ) : array();
		if ( $upload_publication && ( is_wp_error( $upload_record ) || ! self::vwv_upload_tail_current( $id, $upload_publication, $upload_record, 'source' ) ) ) {
			return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
		}
		foreach ( $members as $member ) {
			if ( $operation && ( is_wp_error( VWV_Access_Runtime::vwv_operation_current( $operation['proof'], 'ingress' ) ) || filesize( $member['original'] ) !== $member['size'] || ! hash_equals( $member['sha256'], (string) hash_file( 'sha256', $member['original'] ) ) ) ) {
				return new WP_Error( 'vwv_request_source_changed', __( 'The private request source changed before publication. Recovery bytes remain private.', 'vaultweave' ) );
			}
			if ( $form_operation && ( is_wp_error( self::vwv_form_current( $form_operation ) ) || is_wp_error( VWV_Source_Runtime::vwv_form_fence_evidence( $form_operation['proof'] ) ) || ! self::vwv_contained( $member['original'], $source_root ) || filesize( $member['original'] ) !== $member['size'] || hash_file( 'sha256', $member['original'] ) !== $member['sha256'] ) ) {
				return self::vwv_form_error( 'changed' );
			}
			$cf7_temporary = false;
			if ( '\\' === DIRECTORY_SEPARATOR && $form_operation && 'cf7' === $form_operation['receipt']['adapter'] ) {
				foreach ( $form_operation['receipt']['uploads'] as $upload ) {
					if ( ! is_array( $upload ) || ! isset( $upload['locator'] ) || ! is_string( $upload['locator'] ) || '' === $upload['locator'] || array(
						'field'      => $form_operation['source']['field'],
						'rows'       => $form_operation['source']['rows'],
						'attachment' => 0,
						'locator'    => $upload['locator'],
						'source'     => 'native_temporary',
					) !== $upload ) {
						continue;
					}
					$temporary = realpath( $upload['locator'] );
					if ( is_string( $temporary ) && ! is_link( $upload['locator'] ) && is_file( $temporary ) && is_readable( $temporary ) && wp_normalize_path( $temporary ) === $member['original'] ) {
						$cf7_temporary = true;
						break;
					}
				}
			}
			$removed = $cf7_temporary ? self::vwv_form_remove_temporary( $filesystem, $member['original'] ) : $filesystem->delete( $member['original'], false, 'f' );
			if ( ! $removed || file_exists( $member['original'] ) ) {
				VWV_Store::vwv_save_record( $id, array( 'status' => 'error' ) );
				return new WP_Error( 'vwv_source_removal', __( 'A public source could not be removed. Private recovery copies remain; protection is not complete.', 'vaultweave' ) );
			}
		}
		if ( $upload_publication && ! self::vwv_upload_tail_current( $id, $upload_publication, $upload_record, 'removed' ) ) {
			return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
		}
		if ( $form_operation ) {
			$proof = VWV_Source_Runtime::vwv_form_publication_proof( $form_operation['proof'], $id, $version, $record['versions'][ $version ] );
			if ( is_wp_error( $proof ) ) {
				return $proof;
			}
			$saved = VWV_Store::vwv_notice_record(
				$id,
				static function ( $candidate ) use ( $proof, $record, $id, $form_operation ) {
					$authority = VWV_Source_Runtime::vwv_import_authority( $proof, null, $id );
					if ( is_wp_error( $authority ) || $candidate !== $authority['record'] || 'pending' !== $candidate['status'] || $candidate['owner'] !== $form_operation['mapping']['upload_owner'] || $candidate['current'] !== $record['current'] || $candidate['versions'] !== $record['versions'] || ( $candidate['integration']['forms'] ?? null ) !== $record['integration']['forms'] ) {
						return self::vwv_form_error( 'changed' );
					}
					return array( 'status' => 'protected' );
				},
				array(
					'kind'      => 'upload',
					'operation' => 'forms:' . $form_operation['item']['operation'],
					'first'     => true,
					'proof'     => $proof,
				)
			);
		} elseif ( $operation ) {
			$saved = VWV_Store::vwv_mutate_record(
				$id,
				static function ( $candidate ) use ( $operation, $record ) {
					if ( is_wp_error( VWV_Access_Runtime::vwv_operation_current( $operation['proof'], 'ingress' ) ) || 'pending' !== $candidate['status'] || $candidate['owner'] !== $operation['context']['owner'] || $candidate['current'] !== $record['current'] || $candidate['versions'] !== $record['versions'] || ( $candidate['integration']['access'] ?? null ) !== $record['integration']['access'] ) {
						return new WP_Error( 'vwv_request_publication', __( 'The private request publication changed and needs review.', 'vaultweave' ) );
					}
					return array( 'status' => 'pending_review' );
				}
			);
		} else {
			$saved = VWV_Store::vwv_notice_record(
				$id,
				static function ( $candidate ) use ( $pending_review, $demo, $demo_proof, $record, $upload_publication, $upload_record ) {
					if ( $upload_publication && ( $candidate !== $upload_record ) ) {
						return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
					}
					if ( $demo && ( VWV_Demos::vwv_operation_current( $demo_proof, 'document' ) !== $demo || $candidate['owner'] !== $demo['owner'] || 'pending' !== $candidate['status'] || $candidate['current'] !== $record['current'] || $candidate['versions'] !== $record['versions'] || ( $candidate['integration']['demo'] ?? null ) !== $demo['marker'] ) ) {
						return new WP_Error( 'vwv_demo_publication', __( 'The private example publication needs review.', 'vaultweave' ) );
					}
					return array( 'status' => $pending_review ? 'pending_review' : 'protected' );
				},
				array(
					'kind'      => 'upload',
					'operation' => 'upload:' . $version,
					'first'     => true,
				)
			);
		}
		if ( $upload_publication && ! is_wp_error( $saved ) ) {
			$upload_record['status'] = 'pending_review';
			if ( ! self::vwv_upload_tail_current( $id, $upload_publication, $upload_record, 'published' ) ) {
				return new WP_Error( 'vwv_upload_publication', __( 'The private upload publication is no longer authorized.', 'vaultweave' ) );
			}
		}
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$published = VWV_Store::vwv_record( $id );
		if ( is_array( $published ) && 'pending_review' === ( $published['status'] ?? null ) ) {
			return $id;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_array( $state ) && ( empty( $state['file_services']['encryption'] ) || empty( $state['file_services']['auto_encrypt'] ) ) ) {
			return $id;
		}
		$selection = array();
		foreach ( $record['versions'][ $version ]['members'] as $member ) {
			$selection[] = array(
				'version' => $version,
				'member'  => $member['id'],
			);
		}
		$encrypted = VWV_File_Runtime::vwv_automatic( $id, $selection );
		return is_wp_error( $encrypted ) ? new WP_Error( 'vwv_automatic_encryption_review', __( 'The file was saved. Automatic encryption needs review; do not repeat the import.', 'vaultweave' ), array( 'file' => $id ) ) : $id;
	}


	/**
	 * Stages one authorized replacement without deleting its public source.
	 *
	 * The caller owns source selection and file ownership. This boundary further
	 * limits bytes to normal site uploads or this plugin's denied intake area.
	 *
	 * @since 1.0.0
	 * @param string $source Existing caller-authorized upload path.
	 * @return array|WP_Error Immutable version with one verified member.
	 */
	public static function vwv_stage_file( $source ) {
		if ( ! is_string( $source ) || '' === $source ) {
			return new WP_Error( 'vwv_source', __( 'Choose an existing authorized upload file.', 'vaultweave' ) );
		}
		if ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'upload_vwv' ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot stage replacement files.', 'vaultweave' ) );
		}
		$uploads = wp_get_upload_dir();
		$root    = self::vwv_contained( $source, $uploads['basedir'] ) ? $uploads['basedir'] : self::vwv_root() . '/incoming';
		if ( ! is_string( $source ) || ! self::vwv_contained( $source, $root ) ) {
			return new WP_Error( 'vwv_source', __( 'Choose an existing authorized upload file.', 'vaultweave' ) );
		}
		$settings  = VWV_Store::vwv_settings();
		$extension = strtolower( pathinfo( $source, PATHINFO_EXTENSION ) );
		$allowed   = array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) );
		if ( ! in_array( $extension, $allowed, true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' ), true ) || filesize( $source ) > $settings['max_upload_mb'] * 1048576 ) {
			return new WP_Error( 'vwv_source_type', __( 'The replacement type or size is not permitted.', 'vaultweave' ) );
		}
		$boundary   = self::vwv_prepare();
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $boundary ) || is_wp_error( $filesystem ) ) {
			return is_wp_error( $boundary ) ? $boundary : $filesystem;
		}
		$version  = bin2hex( random_bytes( 12 ) );
		$member   = bin2hex( random_bytes( 12 ) );
		$relative = $version . '/' . $member . '.bin';
		$target   = self::vwv_root() . '/' . $relative;
		$hash     = hash_file( 'sha256', $source );
		if ( ! is_string( $hash ) || ! $filesystem->mkdir( self::vwv_root() . '/' . $version, FS_CHMOD_DIR ) || ! $filesystem->copy( $source, $target, false, FS_CHMOD_FILE ) || ! hash_equals( $hash, (string) hash_file( 'sha256', $target ) ) ) {
			return new WP_Error( 'vwv_stage_copy', __( 'The replacement could not be copied safely. Its source was retained.', 'vaultweave' ) );
		}
		$type = wp_check_filetype( wp_basename( $source ) );
		return array(
			'id'      => $version,
			'created' => time(),
			'notes'   => '',
			'members' => array(
				array(
					'id'       => $member,
					'path'     => $relative,
					'name'     => wp_basename( $source ),
					'mime'     => $type['type'] ? $type['type'] : 'application/octet-stream',
					'size'     => filesize( $target ),
					'sha256'   => $hash,
					'original' => wp_normalize_path( realpath( $source ) ),
				),
			),
		);
	}

	/**
	 * Removes only a still-identical authorized source after private staging.
	 *
	 * @since 1.0.0
	 * @param array $member Exact private version member, not browser data.
	 * @return true|WP_Error Whether the source is absent or safely removed.
	 */
	public static function vwv_remove_staged_source( array $member ) {
		if ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'upload_vwv' ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot finalize replacement files.', 'vaultweave' ) );
		}
		$source = $member['original'] ?? null;
		if ( ! is_string( $source ) || ! is_string( $member['sha256'] ?? null ) || ! is_int( $member['size'] ?? null ) ) {
			return new WP_Error( 'vwv_source_record', __( 'The replacement recovery record is invalid.', 'vaultweave' ) );
		}
		if ( ! file_exists( $source ) ) {
			return true;
		}
		$uploads = wp_get_upload_dir();
		if ( ( ! self::vwv_contained( $source, $uploads['basedir'] ) && ! self::vwv_contained( $source, self::vwv_root() . '/incoming' ) ) || filesize( $source ) !== $member['size'] || ! hash_equals( $member['sha256'], (string) hash_file( 'sha256', $source ) ) ) {
			return new WP_Error( 'vwv_source_changed', __( 'The source changed after staging. It was preserved for review.', 'vaultweave' ) );
		}
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) || ! $filesystem->delete( $source, false, 'f' ) || file_exists( $source ) ) {
			return new WP_Error( 'vwv_source_removal', __( 'The staged source could not be removed. Private recovery bytes remain.', 'vaultweave' ) );
		}
		return true;
	}

	/**
	 * Validates immutable local member fields before filesystem access.
	 *
	 * @since 1.0.0
	 * @param mixed $member Stored member definition.
	 * @return bool Whether the required fields have safe exact types.
	 */
	public static function vwv_valid_member( $member ) {
		if ( ! is_array( $member ) || ! is_string( $member['id'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}$/D', $member['id'] ) || ! is_string( $member['path'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}\/[a-f0-9]{24}\.bin$/D', $member['path'] ) || wp_basename( $member['path'], '.bin' ) !== $member['id'] ) {
			return false;
		}
		return is_string( $member['name'] ?? null ) && '' !== $member['name'] && strlen( $member['name'] ) <= 1024 && is_string( $member['mime'] ?? null ) && (bool) preg_match( '/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/iD', $member['mime'] ) && is_int( $member['size'] ?? null ) && $member['size'] >= 0 && is_string( $member['sha256'] ?? null ) && (bool) preg_match( '/^[a-f0-9]{64}$/D', $member['sha256'] ) && is_string( $member['original'] ?? null );
	}

	/**
	 * Resolves a contained immutable member for internal authorized services.
	 *
	 * @since 1.0.0
	 * @param int    $id File ID.
	 * @param string $version Optional version identifier.
	 * @param string $member_id Optional member identifier.
	 * @return array|WP_Error
	 */
	public static function vwv_current( $id, $version = '', $member_id = '' ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? '' ) ) {
			return new WP_Error( 'vwv_unavailable', __( 'The protected file is unavailable.', 'vaultweave' ) );
		}
		$version = '' === $version ? ( $record['current'] ?? null ) : $version;
		if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_string( $member_id ) || ( '' !== $member_id && ! preg_match( '/^[a-f0-9]{24}$/D', $member_id ) ) ) {
			return new WP_Error( 'vwv_member', __( 'The selected file version is unavailable.', 'vaultweave' ) );
		}
		$members = $record['versions'][ $version ]['members'] ?? array();
		if ( ! is_array( $members ) || ! array_is_list( $members ) || ! $members ) {
			return new WP_Error( 'vwv_member', __( 'The selected file version is unavailable.', 'vaultweave' ) );
		}
		foreach ( $members as $member ) {
			if ( ! self::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) ) {
				return new WP_Error( 'vwv_member', __( 'The stored file definition needs recovery.', 'vaultweave' ) );
			}
		}
		foreach ( $members as $member ) {
			if ( $member_id && $member_id !== $member['id'] ) {
				continue;
			}
			$services = $record['integration']['file_services'] ?? array();
			if ( ! is_array( $services ) || ( isset( $services['storage'] ) && ! is_array( $services['storage'] ) ) || array_key_exists( $version . ':' . $member['id'], $services['storage'] ?? array() ) ) {
				return new WP_Error( 'vwv_encrypted_reader', __( 'Use the verified private reader for this stored member.', 'vaultweave' ) );
			}
			$path = self::vwv_root() . '/' . $member['path'];
			if ( ! self::vwv_contained( $path, self::vwv_root() ) || filesize( $path ) !== $member['size'] ) {
				return new WP_Error( 'vwv_bytes', __( 'The stored file is missing or has changed. Run its integrity check.', 'vaultweave' ) );
			}
			$member['absolute_path'] = wp_normalize_path( realpath( $path ) );
			$member['version']       = $version;
			return $member;
		}
		return new WP_Error( 'vwv_member', __( 'The selected file version is unavailable.', 'vaultweave' ) );
	}
	/**
	 * Publishes a complete document using genuine current Imports authority.
	 *
	 * Originals are retained. Partial post/filesystem effects remain recoverable;
	 * these independent native records are not one atomic transaction.
	 *
	 * @since 1.0.0
	 * @param array         $request Exact existing Imports request.
	 * @param object        $proof Opaque request-local Source Runtime authority.
	 * @param WP_Error|null $verification_error Optional. Receives and returns the original entry-verification failure when supplied. Default null.
	 * @return int|WP_Error Native file ID or retained failure.
	 */
	public static function vwv_import_document( array $request, object $proof, ?WP_Error &$verification_error = null ) {
		$verification_error = null;
		$authority          = VWV_Source_Runtime::vwv_verify_import( $proof );
		if ( is_wp_error( $authority ) ) {
			$verification_error = $authority;
			return func_num_args() > 2 ? $authority : new WP_Error( 'vwv_document_authority', __( 'The source document publication is not authorized.', 'vaultweave' ) );
		}
		if ( $authority !== $request || ! empty( $request['context']['target'] ) ) {
			return new WP_Error( 'vwv_document_authority', __( 'The source document publication is not authorized.', 'vaultweave' ) );
		}
		$manifest = self::vwv_document_manifest( $request );
		return is_wp_error( $manifest ) ? $manifest : self::vwv_document_publish( $request, $proof, $manifest );
	}

	/**
	 * Appends one pinned generation while retaining every prior native identity.
	 *
	 * The trusted request describes the complete bounded history. Ordinary source
	 * pull changes remain review events and cannot select this target implicitly.
	 *
	 * @since 1.0.0
	 * @param int           $id Explicit existing native file target.
	 * @param array         $request Exact full-snapshot Imports request.
	 * @param object        $proof Opaque current Source Runtime authority.
	 * @param WP_Error|null $verification_error Optional. Receives and returns the original entry-verification failure when supplied. Default null.
	 * @return int|WP_Error Native target or retained failure.
	 */
	public static function vwv_append_document( $id, array $request, object $proof, ?WP_Error &$verification_error = null ) {
		$verification_error = null;
		$authority          = VWV_Source_Runtime::vwv_verify_import( $proof );
		if ( is_wp_error( $authority ) ) {
			$verification_error = $authority;
			return func_num_args() > 3 ? $authority : new WP_Error( 'vwv_document_target', __( 'The selected file, current version or policy changed. Its history was preserved.', 'vaultweave' ) );
		}
		$target = $request['context']['target'] ?? array();
		$record = VWV_Store::vwv_record( $id );
		$state  = VWV_Admission::vwv_read();
		if ( $authority !== $request || ! is_int( $id ) || $id < 1 || ( $target['id'] ?? null ) !== $id || ( $target['operation'] ?? null ) !== $request['operation'] || ! is_array( $record ) || is_wp_error( $state ) || 'private' !== get_post_status( $id ) || 'protected' !== ( $record['status'] ?? null ) || $request['review'] || ( $target['expected_current'] ?? null ) !== ( $record['current'] ?? null ) || ( $target['expected_manifest_sha256'] ?? null ) !== VWV_Source_Runtime::vwv_digest( $record ) || ( $record['owner'] ?? null ) !== $request['row']['owner'] || ( $record['title'] ?? null ) !== $request['row']['title'] || ( $record['description'] ?? null ) !== $request['row']['description'] || ( $record['fields'] ?? array() ) !== $request['row']['fields'] || ( $state['policies'][ $id ] ?? null ) !== $request['row']['policy']['file'] || 'document' !== $request['row']['kind'] || ! empty( $record['checkout'] ) || ! empty( $record['integration']['import_pending'] ) ) {
			return new WP_Error( 'vwv_document_target', __( 'The selected file, current version or policy changed. Its history was preserved.', 'vaultweave' ) );
		}
		$manifest = self::vwv_document_manifest( $request, $record );
		return is_wp_error( $manifest ) ? $manifest : self::vwv_document_publish( $request, $proof, $manifest, $id );
	}

	/**
	 * Creates native identities and maps all versions, members and package fields.
	 *
	 * @since 1.0.0
	 * @param array $request Exact trusted Imports request.
	 * @param array $prior Optional exact existing native record.
	 * @return array|WP_Error Initial complete private manifest.
	 */
	private static function vwv_document_manifest( array $request, array $prior = array() ) {
		$row      = $request['row'];
		$target   = $request['context']['target'] ?? array();
		$versions = array();
		$receipt  = array(
			'operation'       => $request['operation'],
			'revision'        => $request['revision'],
			'review'          => $request['review'],
			'source_metadata' => $request['source_metadata'],
			'versions'        => array(),
			'members'         => array(),
			'complete'        => false,
		);
		$new      = 0;
		foreach ( $row['versions'] as $version ) {
			$existing = $target['versions'][ $version['key'] ] ?? '';
			$id       = $existing ? $existing : bin2hex( random_bytes( 12 ) );
			if ( isset( $versions[ $id ] ) || ( $existing && ! isset( $prior['versions'][ $existing ] ) ) ) {
				return new WP_Error( 'vwv_document_history', __( 'The complete source history does not match the existing file.', 'vaultweave' ) );
			}
			$native = array(
				'id'      => $id,
				'created' => $version['created'],
				'notes'   => $version['notes'],
				'members' => array(),
			);
			foreach ( $version['members'] as $member ) {
				$member_id = $existing ? ( $target['members'][ $version['key'] ][ $member['key'] ] ?? '' ) : bin2hex( random_bytes( 12 ) );
				$stored    = null;
				if ( $existing ) {
					foreach ( $prior['versions'][ $existing ]['members'] as $candidate ) {
						if ( $candidate['id'] === $member_id ) {
							$stored = $candidate;
						}
					}
					if ( ! is_array( $stored ) || ! self::vwv_valid_member( $stored ) || array( $stored['name'], $stored['mime'], $stored['size'], $stored['sha256'] ) !== array( $member['name'], $member['mime'], $member['size'], $member['sha256'] ) ) {
						return new WP_Error( 'vwv_document_history', __( 'The complete source history does not match the existing file.', 'vaultweave' ) );
					}
				} else {
					$stored = array(
						'id'       => $member_id,
						'path'     => $id . '/' . $member_id . '.bin',
						'name'     => $member['name'],
						'mime'     => $member['mime'],
						'size'     => $member['size'],
						'sha256'   => $member['sha256'],
						'original' => '',
					);
				}
				$native['members'][]                                     = $stored;
				$receipt['members'][ $version['key'] ][ $member['key'] ] = $member_id;
			}
			if ( $existing ) {
				if ( $native !== $prior['versions'][ $existing ] ) {
					return new WP_Error( 'vwv_document_history', __( 'The complete source history does not match the existing file.', 'vaultweave' ) );
				}
			} else {
				++$new;
				if ( $prior && ( $target['source_generation'] ?? null ) !== $version['key'] ) {
					return new WP_Error( 'vwv_document_generation', __( 'Choose the exact reviewed new source generation.', 'vaultweave' ) );
				}
			}
			$versions[ $id ]                        = $native;
			$receipt['versions'][ $version['key'] ] = $id;
		}
		if ( $prior && ( 1 !== $new || count( $versions ) !== count( $prior['versions'] ) + 1 || count( $target['versions'] ?? array() ) !== count( $prior['versions'] ) || array_diff_key( $prior['versions'], $versions ) || $row['current'] !== $target['source_generation'] ) ) {
			return new WP_Error( 'vwv_document_history', __( 'Appending requires the complete unchanged history and one reviewed new generation.', 'vaultweave' ) );
		}
		$integration           = $prior['integration'] ?? array();
		$integration['import'] = $receipt;
		if ( $row['package'] ) {
			$members = $row['package'];
			foreach ( $members as &$member ) {
				$child         = $request['references'][ $member['file'] ] ?? 0;
				$record        = VWV_Store::vwv_record( $child );
				$child_receipt = is_array( $record ) ? ( $record['integration']['import'] ?? null ) : null;
				if ( ! is_array( $child_receipt ) ) {
					return new WP_Error( 'vwv_document_package', __( 'A package source reference is not available.', 'vaultweave' ) );
				}
				$member['file'] = $child;
				$source_version = $member['version'];
				if ( '' === $source_version && '' !== $member['member'] ) {
					$source_version = array_search( $record['current'], $child_receipt['versions'], true );
				}
				$member['version'] = '' === $member['version'] ? '' : ( $child_receipt['versions'][ $source_version ] ?? null );
				$member['member']  = '' === $member['member'] ? '' : ( $child_receipt['members'][ $source_version ][ $member['member'] ] ?? null );
			}
			unset( $member );
			$integration['package'] = array(
				'schema'   => 1,
				'revision' => substr( $request['operation'], 0, 32 ),
				'members'  => $members,
			);
			if ( is_wp_error( VWV_Packages::vwv_validate( $integration['package'] ) ) ) {
				return new WP_Error( 'vwv_document_package', __( 'The mapped package definition is invalid.', 'vaultweave' ) );
			}
		}
		return array(
			'schema'        => 1,
			'status'        => 'pending',
			'attachment_id' => 0,
			'current'       => '' === $row['current'] ? '' : $receipt['versions'][ $row['current'] ],
			'versions'      => $versions,
			'fields'        => $row['fields'],
			'integration'   => $integration,
		);
	}

	/**
	 * Copies new generations, retaining originals and prior immutable byte paths.
	 *
	 * @since 1.0.0
	 * @param array  $request Exact trusted sources.
	 * @param object $proof Genuine local proof.
	 * @param array  $manifest Complete native manifest.
	 * @return true|WP_Error Verified copies or retained partial failure.
	 */
	private static function vwv_document_sources( array $request, object $proof, array $manifest ) {
		$filesystem = self::vwv_filesystem();
		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}
		// Verify the complete inventory again before publication, and each member immediately before its copy.
		foreach ( $request['sources'] as $source_index => $source ) {
			$authority = VWV_Source_Runtime::vwv_verify_import( $proof, $source_index );
			$version   = $manifest['integration']['import']['versions'][ $source['version'] ];
			$member    = $manifest['integration']['import']['members'][ $source['version'] ][ $source['member'] ];
			$path      = self::vwv_root() . '/' . $version . '/' . $member . '.bin';
			if ( is_wp_error( $authority ) ) {
				return $authority;
			}
			if ( ! isset( $request['context']['target']['versions'][ $source['version'] ] ) ) {
				$directory = dirname( $path );
				if ( is_link( $directory ) || ( ! $filesystem->is_dir( $directory ) && ! $filesystem->mkdir( $directory, FS_CHMOD_DIR ) ) || $filesystem->exists( $path ) || ! $filesystem->copy( $source['absolute_path'], $path, false, FS_CHMOD_FILE ) ) {
					return new WP_Error( 'vwv_document_copy', __( 'The private copy could not be completed. Source originals were preserved.', 'vaultweave' ) );
				}
			}
			if ( ! self::vwv_contained( $path, self::vwv_root() ) || VWV_Source_Runtime::vwv_hash( $path, $source['size'] ) !== $source['sha256'] ) {
				return new WP_Error( 'vwv_document_bytes', __( 'The private source bytes changed. Publication needs review.', 'vaultweave' ) );
			}
		}
		return true;
	}

	/**
	 * Retains initial pending metadata before effects and fences final publication.
	 *
	 * @since 1.0.0
	 * @param array  $request Exact existing Imports request.
	 * @param object $proof Genuine local publication proof.
	 * @param array  $manifest Initial private manifest.
	 * @param int    $existing Optional genuine append target.
	 * @return int|WP_Error Native published ID or retained failure.
	 */
	private static function vwv_document_publish( array $request, object $proof, array $manifest, $existing = 0 ) {
		$boundary = self::vwv_prepare();
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		$begun = VWV_Source_Runtime::vwv_begin_import( $proof, $manifest, $existing );
		if ( is_wp_error( $begun ) ) {
			return $begun;
		}
		$id      = $existing;
		$initial = $existing ? VWV_Store::vwv_record( $existing ) : array();
		if ( ! $existing ) {
			$id = wp_insert_post(
				wp_slash(
					array(
						'post_type'    => 'vwv_file',
						'post_status'  => 'private',
						'post_name'    => 'vwv-import-' . $request['operation'],
						'post_author'  => $request['row']['owner'],
						'post_title'   => $request['row']['title'],
						'post_content' => $request['row']['description'],
					)
				),
				true
			);
			if ( is_wp_error( $id ) || ! add_post_meta( $id, '_vwv_record', wp_slash( $manifest ), true ) ) {
				return new WP_Error( 'vwv_document_manifest', __( 'The private pending record needs reconciliation. Originals were preserved.', 'vaultweave' ) );
			}
			$initial = VWV_Store::vwv_record( $id );
		} else {
			$pending = array(
				'operation' => $request['operation'],
				'claim'     => $request['claim'],
				'manifest'  => $manifest,
			);
			$witness = VWV_Source_Runtime::vwv_append_witness( $proof, 'pending' );
			if ( is_wp_error( $witness ) ) {
				return $witness;
			}
			$saved = VWV_Store::vwv_mutate_record(
				$id,
				static function ( $candidate ) use ( $request, $proof, $pending ) {
					if ( is_wp_error( VWV_Source_Runtime::vwv_import_authority( $proof ) ) || VWV_Source_Runtime::vwv_digest( $candidate ) !== $request['context']['target']['expected_manifest_sha256'] ) {
						return new WP_Error( 'vwv_document_changed', __( 'The file changed before appending. Its history was preserved.', 'vaultweave' ) );
					}
					$integration                   = $candidate['integration'] ?? array();
					$integration['import_pending'] = $pending;
					return array( 'integration' => $integration );
				},
				$witness
			);
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
			$initial = VWV_Store::vwv_record( $id );
		}
		$bound = VWV_Source_Runtime::vwv_finish_import( $proof, $id );
		$copy  = is_wp_error( $bound ) ? $bound : self::vwv_document_sources( $request, $proof, $manifest );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		if ( ! $existing ) {
			$policy = VWV_Policy::vwv_import_policy( $id, $proof );
			if ( is_wp_error( $policy ) ) {
				return $policy;
			}
		}
		$fresh = VWV_Source_Runtime::vwv_verify_import( $proof );
		if ( is_wp_error( $fresh ) ) {
			return $fresh;
		}
		$manifest['status']                            = $request['review'] ? 'pending' : 'protected';
		$manifest['integration']['import']['complete'] = true;
		$transition                                    = static function ( $candidate ) use ( $initial, $manifest, $proof, $id, $existing, $request ) {
			$state = VWV_Admission::vwv_read();
			if ( $candidate !== $initial || is_wp_error( $state ) || is_wp_error( VWV_Source_Runtime::vwv_import_authority( $proof, $state, $id ) ) || ( $state['policies'][ $id ] ?? null ) !== $request['row']['policy']['file'] ) {
				return new WP_Error( 'vwv_document_changed', __( 'The source, policy or pending file changed before publication.', 'vaultweave' ) );
			}
			if ( $existing ) {
				$integration = $candidate['integration'];
				unset( $integration['import_pending'] );
				$integration['import'] = $manifest['integration']['import'];
				return array(
					'versions'    => $manifest['versions'],
					'current'     => $manifest['current'],
					'integration' => $integration,
				);
			}
			return array(
				'status'      => $manifest['status'],
				'integration' => $manifest['integration'],
			);
		};
		if ( ! $existing && 'package' === $request['row']['kind'] && array() === $manifest['versions'] && '' === $manifest['current'] && is_array( $manifest['integration']['package'] ?? null ) && ! is_wp_error( VWV_Packages::vwv_validate( $manifest['integration']['package'] ) ) ) {
			$saved = VWV_Store::vwv_mutate_record( $id, $transition );
		} else {
			$saved = VWV_Store::vwv_notice_record(
				$id,
				$transition,
				array(
					'kind'      => $existing ? 'edit' : 'upload',
					'operation' => 'import:' . $request['operation'],
					'first'     => ! $existing,
					'proof'     => $proof,
				)
			);
		}
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$finished = VWV_Source_Runtime::vwv_finish_import( $proof, $id, true );
		return is_wp_error( $finished ) ? $finished : $id;
	}
	/**
	 * Request-local native publication snapshots, never admission authority.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_form_snapshots = array();

	/**
	 * Removes an authorized Windows CF7 temporary source after verified copying.
	 *
	 * The caller already holds the current Forms fence and source-byte proof.
	 * Windows maps CF7's readonly mode to its file attribute; only the owner-write
	 * bit is requested here. A retained source is restored to its original mode.
	 *
	 * @since 1.0.0
	 * @param WP_Filesystem_Base $filesystem Current native filesystem transport.
	 * @param string             $source Exact verified native temporary original.
	 * @return bool Whether deletion succeeded and the original is absent.
	 */
	private static function vwv_form_remove_temporary( $filesystem, $source ) {
		clearstatcache( true, $source );
		$identity  = lstat( $source );
		$canonical = realpath( $source );
		if ( ! is_array( $identity ) || ! is_string( $canonical ) || ! is_int( $identity['mode'] ) || ! is_int( $identity['dev'] ) || ! is_int( $identity['ino'] ) || $identity['ino'] <= 0 || ! self::vwv_form_source_same( $source, $canonical, $identity ) ) {
			return false;
		}
		$mode    = $identity['mode'] & 0777;
		$changed = 0 === ( $mode & 0200 );
		try {
			if ( $changed && self::vwv_form_source_same( $source, $canonical, $identity ) ) {
				$prepared = $filesystem->chmod( $source, $mode | 0200, false );
				clearstatcache( true, $source );
				$permissions = fileperms( $source );
				if ( ! $prepared || ! is_int( $permissions ) || 0 === ( $permissions & 0200 ) ) {
					return false;
				}
			}
			if ( ! self::vwv_form_source_same( $source, $canonical, $identity ) ) {
				return false;
			}
			$removed = $filesystem->delete( $source, false, 'f' );
			clearstatcache( true, $source );
			return $removed && ! file_exists( $source );
		} finally {
			if ( $changed && self::vwv_form_source_same( $source, $canonical, $identity ) ) {
				$filesystem->chmod( $source, $mode, false );
				clearstatcache( true, $source );
			}
		}
	}

	/**
	 * Rechecks the same native Windows file before permission or removal effects.
	 *
	 * @since 1.0.0
	 * @param string $source Exact native locator.
	 * @param string $canonical Original resolved native path.
	 * @param array  $identity Original native device and file identity.
	 * @return bool Whether the nonsymlink regular file still has that identity.
	 */
	private static function vwv_form_source_same( $source, $canonical, array $identity ) {
		clearstatcache( true, $source );
		if ( ! is_file( $source ) || is_link( $source ) || realpath( $source ) !== $canonical ) {
			return false;
		}
		$current = lstat( $source );
		return is_array( $current ) && $current['dev'] === $identity['dev'] && $current['ino'] === $identity['ino'];
	}

	/**
	 * Protects one genuine current native form upload through the existing engine.
	 *
	 * @since 1.0.0
	 * @param string $source Exact captured native source, never a browser path.
	 * @param string $proof Current opaque Forms Runtime handle.
	 * @return int|WP_Error Actual immutable protected native record ID.
	 */
	public static function vwv_import_form( $source, $proof ) {
		$operation = self::vwv_form_context( $source, $proof );
		if ( is_wp_error( $operation ) ) {
			return $operation;
		}
		$binding = array(
			'receipt'   => $operation['receipt']['id'],
			'effect'    => $operation['receipt']['effect']['id'],
			'item'      => $operation['item']['item'],
			'operation' => $operation['item']['operation'],
		);
		$found   = self::vwv_form_find( $binding['operation'] );
		if ( is_wp_error( $found ) ) {
			return $found;
		}
		if ( $found ) {
			$binding['file'] = $found[0];
			$published       = self::vwv_form_publication( $binding );
			return is_wp_error( $published ) ? $published : $published['file'];
		}
		return self::vwv_import_execute(
			$source,
			array(
				'owner'         => $operation['mapping']['upload_owner'],
				'attachment_id' => $operation['source']['attachment'],
				'title'         => wp_basename( $source ),
			),
			false,
			array(),
			$operation
		);
	}

	/**
	 * Resolves exactly one captured source under the actual held Source fence.
	 *
	 * @since 1.0.0
	 * @param string $source Exact normalized native original path.
	 * @param string $proof Opaque request-local Runtime handle.
	 * @return array|WP_Error
	 */
	private static function vwv_form_context( $source, $proof ) {
		if ( ! is_string( $source ) || '' === $source || strlen( $source ) > 4096 || str_contains( $source, "\0" ) || ! is_callable( array( 'VWV_Forms_Runtime', 'vwv_operation_current' ) ) || ! is_callable( array( 'VWV_Source_Runtime', 'vwv_form_fence_evidence' ) ) ) {
			return self::vwv_form_error( 'source' );
		}
		$live  = VWV_Forms_Runtime::vwv_operation_current( $proof, 'import' );
		$fence = VWV_Source_Runtime::vwv_form_fence_evidence( $proof );
		if ( is_wp_error( $live ) || is_wp_error( $fence ) || ! is_array( $live['sources'] ?? null ) || ! array_is_list( $live['sources'] ) || count( $live['sources'] ) > 100 ) {
			return self::vwv_form_error( 'proof' );
		}
		$matches = array();
		foreach ( $live['sources'] as $index => $native ) {
			if ( ( $native['original'] ?? null ) === $source ) {
				$matches[] = $index;
			}
		}
		if ( 1 !== count( $matches ) ) {
			return self::vwv_form_error( 'source' );
		}
		$index  = $matches[0];
		$native = $live['sources'][ $index ];
		$item   = $live['receipt']['effect']['items'][ $index ] ?? null;
		$tuple  = array(
			'original' => $source,
			'size'     => $native['size'] ?? null,
			'sha256'   => $native['sha256'] ?? null,
		);
		if ( ! is_array( $item ) || ( $item['source'] ?? null ) !== $tuple || ! is_string( $native['root'] ?? null ) || ! is_int( $native['attachment'] ?? null ) || $native['attachment'] < 0 || ! is_int( $tuple['size'] ) || $tuple['size'] < 0 || ! self::vwv_form_hex( $tuple['sha256'], 64 ) || ! is_int( $live['mapping']['upload_owner'] ?? null ) || $live['mapping']['upload_owner'] < 1 ) {
			return self::vwv_form_error( 'source' );
		}
		return array(
			'proof'   => $proof,
			'receipt' => $live['receipt'],
			'mapping' => $live['mapping'],
			'source'  => $native,
			'item'    => $item,
			'fence'   => $fence,
		);
	}

	/**
	 * Rechecks a prevalidated form operation against an actual Admission candidate.
	 *
	 * No filesystem, readiness, network, decryption or publication occurs here.
	 *
	 * @since 1.0.0
	 * @param array      $operation Private server-derived current operation.
	 * @param array|null $candidate Actual existing Admission candidate, if supplied.
	 * @return array|WP_Error
	 */
	private static function vwv_form_current( array $operation, ?array $candidate = null ) {
		$state = null === $candidate ? VWV_Admission::vwv_read() : $candidate;
		$live  = is_wp_error( $state ) ? $state : VWV_Source_Runtime::vwv_form_candidate( $operation['proof'], $state, $operation['fence'] );
		if ( is_wp_error( $live ) || $live['receipt']['id'] !== $operation['receipt']['id'] || $live['receipt']['effect']['id'] !== $operation['receipt']['effect']['id'] || $live['receipt']['effect']['fingerprint'] !== $operation['receipt']['effect']['fingerprint'] || $live['receipt']['revision'] !== $operation['receipt']['revision'] || $live['mapping'] !== $operation['mapping'] || ! in_array( $operation['item'], $live['receipt']['effect']['items'], true ) || ! in_array( $operation['source'], $live['sources'], true ) ) {
			return self::vwv_form_error( 'changed' );
		}
		return $live;
	}

	/**
	 * Observes exact immutable native publication facts without replaying effects.
	 *
	 * Manager reconciliation is observation only, including after actor loss.
	 * Current completion additionally requires the Runtime proof and pure evidence.
	 *
	 * @since 1.0.0
	 * @param array $binding Receipt, effect, item, operation and optional native ID.
	 * @return array|WP_Error Pathless seven-field logical publication descriptor.
	 */
	public static function vwv_form_publication( array $binding ) {
		if ( array_diff( array_keys( $binding ), array( 'receipt', 'effect', 'item', 'operation', 'file' ) ) || ! self::vwv_form_hex( $binding['receipt'] ?? null, 64 ) || ! self::vwv_form_hex( $binding['effect'] ?? null, 32 ) || ! self::vwv_form_hex( $binding['item'] ?? null, 64 ) || ! self::vwv_form_hex( $binding['operation'] ?? null, 32 ) || ( isset( $binding['file'] ) && ( ! is_int( $binding['file'] ) || $binding['file'] < 1 ) ) || ! is_callable( array( 'VWV_Forms', 'vwv_runtime_state' ) ) || ! is_callable( array( 'VWV_File_Services', 'vwv_storage' ) ) ) {
			return self::vwv_form_error( 'binding' );
		}
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $binding['receipt'], $binding['effect'], 'effect' );
		if ( is_wp_error( $live ) && ! is_wp_error( $state ) ) {
			$live = VWV_Forms::vwv_runtime_state( $state, $binding['receipt'], $binding['effect'], 'result' );
		}
		if ( is_wp_error( $live ) && ! is_wp_error( $state ) ) {
			$live = VWV_Forms::vwv_runtime_state( $state, $binding['receipt'], $binding['effect'], 'reconcile' );
		}
		if ( is_wp_error( $live ) ) {
			return self::vwv_form_error( 'subject' );
		}
		$row     = $live['receipt'];
		$mapping = $live['mapping'];
		if ( null === $mapping ) {
			// Manager observation validates stored structure, never current authority.
			$mapping  = $state['forms']['mappings'][ $row['adapter'] ][ $row['form'] ] ?? array();
			$revision = $mapping['revision'] ?? null;
			unset( $mapping['revision'] );
			$mapping = VWV_Forms::vwv_validate_mapping( $row['adapter'], $row['form'], $mapping );
			if ( is_wp_error( $mapping ) || $revision !== $row['revision'] ) {
				return self::vwv_form_error( 'changed' );
			}
		}
		$items = array_values(
			array_filter(
				$row['effect']['items'],
				static function ( $item ) use ( $binding ) {
					return $item['item'] === $binding['item'] && $item['operation'] === $binding['operation'];
				}
			)
		);
		if ( 1 !== count( $items ) || ! is_array( $items[0]['source'] ?? null ) ) {
			return self::vwv_form_error( 'source' );
		}
		$found = self::vwv_form_find( $binding['operation'] );
		if ( is_wp_error( $found ) || 1 !== count( $found ) || ( isset( $binding['file'] ) && $binding['file'] !== $found[0] ) ) {
			return self::vwv_form_error( 'uncertain' );
		}
		$file   = $found[0];
		$record = VWV_Store::vwv_record( $file );
		$item   = $items[0];
		if ( is_wp_error( $record ) || 'private' !== get_post_status( $file ) || 'protected' !== $record['status'] || $record['owner'] !== $mapping['upload_owner'] || ! self::vwv_form_marker( $record, $row, $item ) || ! self::vwv_form_policy( $state, $row, $mapping, $file, 'observe' ) ) {
			return self::vwv_form_error( 'publication' );
		}
		$version = $record['current'];
		$entry   = $record['versions'][ $version ] ?? null;
		$primary = array();
		$seen    = array();
		if ( ! is_array( $entry ) || ! is_array( $entry['members'] ?? null ) || ! array_is_list( $entry['members'] ) || ! $entry['members'] || count( $entry['members'] ) > 1000 ) {
			return self::vwv_form_error( 'manifest' );
		}
		$crypto = $record['integration']['file_services']['publication'] ?? null;
		if ( null !== $crypto && ( ! is_array( $crypto ) || 'complete' !== ( $crypto['phase'] ?? null ) ) ) {
			return self::vwv_form_error( 'uncertain' );
		}
		foreach ( $entry['members'] as $member ) {
			if ( ! self::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) || isset( $seen[ $member['path'] ] ) || isset( $seen[ $member['original'] ] ) || file_exists( $member['original'] ) || is_link( $member['original'] ) ) {
				return self::vwv_form_error( 'integrity' );
			}
			$seen[ $member['path'] ]     = true;
			$seen[ $member['original'] ] = true;
			$storage                     = VWV_File_Services::vwv_storage( $file, $version, $member['id'] );
			if ( is_wp_error( $storage ) || $storage['member'] !== $member || ( null !== $storage['storage'] && null === $crypto ) ) {
				return self::vwv_form_error( 'integrity' );
			}
			if ( $member['original'] === $item['source']['original'] && $member['size'] === $item['source']['size'] && $member['sha256'] === $item['source']['sha256'] ) {
				$primary[] = $member;
			}
		}
		$notice = $record['integration']['notices']['operations'][ $record['integration']['notices']['first'] ?? '' ] ?? null;
		if ( 1 !== count( $primary ) || ! is_array( $notice ) || 'upload' !== ( $notice['kind'] ?? null ) || true !== ( $notice['first'] ?? null ) || $notice['version'] !== $version || ! VWV_Store::vwv_notice_receipt( $file, $notice ) || VWV_Store::vwv_record( $file ) !== $record ) {
			return self::vwv_form_error( 'publication' );
		}
		$output = array(
			'item'      => $item['item'],
			'operation' => $item['operation'],
			'file'      => $file,
			'version'   => $version,
			'member'    => $primary[0]['id'],
			'sha256'    => $primary[0]['sha256'],
			'size'      => $primary[0]['size'],
		);
		$key    = hash( 'sha256', wp_json_encode( $output ) );
		if ( ! isset( self::$vwv_form_snapshots[ $key ] ) && count( self::$vwv_form_snapshots ) >= 256 ) {
			return self::vwv_form_error( 'capacity' );
		}
		self::$vwv_form_snapshots[ $key ] = array(
			'record'    => $record,
			'receipt'   => $row['id'],
			'effect'    => $row['effect']['id'],
			'output'    => $output,
			'post_name' => get_post( $file )->post_name,
			'deadline'  => microtime( true ) + 30,
		);
		return $output;
	}

	/**
	 * Validates current candidate publication evidence without filesystem calls.
	 *
	 * Runtime authenticates its private handle before passing its captured entry.
	 * Returning true here alone never creates a claim, publication or grant.
	 *
	 * @since 1.0.0
	 * @param array $state Actual same-candidate Admission state.
	 * @param array $receipt Exact current native Forms receipt.
	 * @param array $proof Runtime's already authenticated private proof entry.
	 * @return true|WP_Error
	 */
	public static function vwv_form_evidence( array $state, array $receipt, array $proof ) {
		$facts = $proof['facts'] ?? null;
		if ( ! is_array( $facts ) || 1 !== ( $facts['schema'] ?? null ) || ! is_int( $facts['issued'] ?? null ) || ! is_int( $facts['expires'] ?? null ) || $facts['issued'] > time() || $facts['expires'] <= time() || $facts['expires'] - $facts['issued'] > 30 || ( $facts['receipt'] ?? null ) !== ( $receipt['id'] ?? null ) || ( $facts['effect'] ?? null ) !== ( $receipt['effect']['id'] ?? null ) || ( $facts['fingerprint'] ?? null ) !== ( $receipt['effect']['fingerprint'] ?? null ) ) {
			return self::vwv_form_error( 'proof' );
		}
		$live = is_callable( array( 'VWV_Forms', 'vwv_runtime_candidate' ) ) ? VWV_Forms::vwv_runtime_candidate( $state, $receipt['id'], $receipt['effect']['id'], 'effect' ) : self::vwv_form_error( 'candidate_bridge' );
		if ( is_wp_error( $live ) || $live['receipt'] !== $receipt ) {
			return self::vwv_form_error( 'changed' );
		}
		$items = $receipt['effect']['items'];
		if ( 'reserve' === ( $proof['phase'] ?? null ) ) {
			$sources = $proof['sources'] ?? null;
			if ( ! is_array( $sources ) || ! array_is_list( $sources ) || ! is_array( $facts['items'] ?? null ) || ! array_is_list( $facts['items'] ) || count( $sources ) !== count( $items ) || count( $facts['items'] ) !== count( $items ) ) {
				return self::vwv_form_error( 'source' );
			}
			foreach ( $items as $index => $item ) {
				$source = $sources[ $index ];
				$tuple  = array(
					'original' => $source['original'] ?? null,
					'size'     => $source['size'] ?? null,
					'sha256'   => $source['sha256'] ?? null,
				);
				if ( array(
					'item'      => $item['item'],
					'operation' => $item['operation'],
					'source'    => $tuple,
				) !== $facts['items'][ $index ] || ( isset( $item['source'] ) && $item['source'] !== $tuple ) || ! is_string( $tuple['original'] ) || '' === $tuple['original'] || strlen( $tuple['original'] ) > 4096 || str_contains( $tuple['original'], "\0" ) || ! is_int( $tuple['size'] ) || $tuple['size'] < 0 || ! self::vwv_form_hex( $tuple['sha256'], 64 ) || ! is_string( $source['root'] ?? null ) || ! str_starts_with( $tuple['original'], rtrim( $source['root'], '/' ) . '/' ) ) {
					return self::vwv_form_error( 'source' );
				}
			}
			return true;
		}
		if ( ! in_array( $proof['phase'] ?? null, array( 'issue', 'complete' ), true ) || ! is_array( $facts['outputs'] ?? null ) || ! array_is_list( $facts['outputs'] ) || count( $facts['outputs'] ) !== count( $items ) ) {
			return self::vwv_form_error( 'publication' );
		}
		$seen = array();
		foreach ( $facts['outputs'] as $index => $output ) {
			$item  = $items[ $index ];
			$key   = hash( 'sha256', wp_json_encode( $output ) );
			$cache = self::$vwv_form_snapshots[ $key ] ?? null;
			if ( ! is_array( $cache ) || microtime( true ) > $cache['deadline'] || $cache['receipt'] !== $receipt['id'] || $cache['effect'] !== $receipt['effect']['id'] || $cache['output'] !== $output || ! is_array( $output ) || count( $output ) !== 7 || ( $output['item'] ?? null ) !== $item['item'] || ( $output['operation'] ?? null ) !== $item['operation'] || isset( $seen[ $output['file'] ] ) || ( $output['sha256'] ?? null ) !== ( $item['source']['sha256'] ?? null ) || ( $output['size'] ?? null ) !== ( $item['source']['size'] ?? null ) || VWV_Store::vwv_record( $output['file'] ) !== $cache['record'] || 'private' !== get_post_status( $output['file'] ) || ( get_post( $output['file'] )->post_name ?? null ) !== $cache['post_name'] || ! self::vwv_form_marker( $cache['record'], $receipt, $item ) || $cache['record']['owner'] !== $live['mapping']['upload_owner'] || ! self::vwv_form_policy( $state, $receipt, $live['mapping'], $output['file'], $proof['phase'], $facts['grants'] ?? array() ) ) {
				return self::vwv_form_error( 'changed' );
			}
			$seen[ $output['file'] ] = true;
		}
		return true;
	}

	/**
	 * Requires the exact immutable private publication marker and source tuple.
	 *
	 * @since 1.0.0
	 * @param array $record Native current record.
	 * @param array $receipt Exact native Forms receipt.
	 * @param array $item Exact already-claimed native source item.
	 * @return bool
	 */
	private static function vwv_form_marker( array $record, array $receipt, array $item ) {
		$marker = $record['integration']['forms'] ?? null;
		$keys   = array( 'schema', 'receipt', 'effect', 'item', 'operation', 'revision', 'fingerprint', 'source_sha256', 'source_size', 'source_original', 'manifest' );
		$source = $item['source'] ?? null;
		return is_array( $marker ) && array_keys( $marker ) === $keys && 1 === $marker['schema'] && $marker['receipt'] === $receipt['id'] && $marker['effect'] === $receipt['effect']['id'] && $marker['item'] === $item['item'] && $marker['operation'] === $item['operation'] && $marker['revision'] === $receipt['revision'] && $marker['fingerprint'] === $receipt['effect']['fingerprint'] && is_array( $source ) && $marker['source_original'] === $source['original'] && $marker['source_size'] === $source['size'] && $marker['source_sha256'] === $source['sha256'] && hash( 'sha256', wp_json_encode( $record['versions'][ $record['current'] ] ?? null ) ) === $marker['manifest'];
	}

	/**
	 * Finds at most two exact native operation markers, including incomplete posts.
	 *
	 * @since 1.0.0
	 * @param string $operation Native item operation32.
	 * @return array|WP_Error Native IDs; ambiguity never starts another import.
	 */
	private static function vwv_form_find( $operation ) {
		if ( ! self::vwv_form_hex( $operation, 32 ) ) {
			return self::vwv_form_error( 'binding' );
		}
		$ids = get_posts(
			array(
				'post_type'        => 'vwv_file',
				'post_status'      => array_values( get_post_stati() ),
				'name'             => 'vwv-form-' . $operation,
				'posts_per_page'   => 2,
				'no_found_rows'    => true,
				'suppress_filters' => true,
				'fields'           => 'ids',
			)
		);
		if ( ! is_array( $ids ) || count( $ids ) > 1 ) {
			return self::vwv_form_error( 'uncertain' );
		}
		return array_map( 'intval', $ids );
	}

	/**
	 * Validates a fixed lowercase hexadecimal identity.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate native identity.
	 * @param int   $length Exact byte length.
	 * @return bool
	 */
	private static function vwv_form_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Returns an explicit safe form-publication failure without private paths.
	 *
	 * @since 1.0.0
	 * @param string $code Fixed internal failure code.
	 * @return WP_Error
	 */
	private static function vwv_form_error( $code ) {
		return new WP_Error( 'vwv_form_' . $code, __( 'The protected form upload could not be verified. Its current receipt needs review before another attempt.', 'vaultweave' ) );
	}

	/**
	 * Checks only the exact initial or completion-bound fresh-output leaf.
	 *
	 * Delivery owns projection and full grant validation; this is a narrow readback
	 * fence. Global, ancestor and existing-target policies are never modified.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual Admission candidate.
	 * @param array  $row Exact current Forms receipt.
	 * @param array  $mapping Current validated mapping.
	 * @param int    $file Fresh immutable native output.
	 * @param string $phase issue, complete or observe.
	 * @param array  $links Actual Runtime completion facts, when completing.
	 * @return bool
	 */
	private static function vwv_form_policy( array $state, array $row, array $mapping, $file, $phase, array $links = array() ) {
		$actual = $state['policies'][ $file ] ?? null;
		if ( ! $mapping['email']['enabled'] || 'issue' === $phase || ( 'observe' === $phase && 'complete' !== $row['status'] ) ) {
			return VWV_Policy::vwv_defaults() === $actual;
		}
		if ( ! is_callable( array( 'VWV_Delivery', 'vwv_form_output_policy' ) ) ) {
			return false;
		}
		$expected = VWV_Delivery::vwv_form_output_policy( $state, $row, $file );
		if ( is_wp_error( $expected ) || ! is_array( $expected ) || $actual !== $expected ) {
			return false;
		}
		$links = 'observe' === $phase ? $row['effect']['links'] : $links;
		$found = array();
		foreach ( $links as $link ) {
			if ( ( $link['file'] ?? null ) === $file && '' === ( $link['required'] ?? null ) && is_string( $link['grant'] ?? null ) && preg_match( '/^[1-9][0-9]*$/D', $link['grant'] ) ) {
				$found[] = $link['grant'];
			}
		}
		if ( 1 !== count( $found ) ) {
			return false;
		}
		$grant = $state['grants'][ $found[0] ] ?? null;
		$forms = is_array( $grant ) ? ( $grant['forms'] ?? null ) : null;
		$mode  = 'bearer' === $mapping['email']['access'] || 0 === $row['user'] ? 'bearer' : 'recipient';
		if ( ! is_array( $forms ) || array_keys( $forms ) !== array( 'receipt', 'effect', 'revision', 'operation', 'fingerprint', 'secret' ) || $forms['receipt'] !== $row['id'] || $forms['effect'] !== $row['effect']['id'] || $forms['revision'] !== $row['revision'] || substr( hash( 'sha256', 'forms-grant:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $file ), 0, 32 ) !== $forms['operation'] || ! is_string( $forms['secret'] ) || '' === $forms['secret'] || ( $grant['file'] ?? null ) !== $file || ( $grant['user'] ?? null ) !== $row['user'] || false !== ( $grant['revoked'] ?? null ) || ( $grant['mode'] ?? null ) !== $mode || 0 !== ( $grant['starts'] ?? null ) || ! is_int( $grant['expires'] ?? null ) || $grant['expires'] <= time() || ( $grant['max_uses'] ?? null ) !== $mapping['email']['max_uses'] ) {
			return false;
		}
		$fields = array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' );
		return hash( 'sha256', wp_json_encode( array_intersect_key( $grant, array_flip( $fields ) ) ) ) === $forms['fingerprint'];
	}

	/**
	 * Accounts for every native payload and physical entry without changing it.
	 *
	 * Known encrypted members retain their original ciphertext and key envelopes;
	 * the existing read-only storage resolver validates them without decrypting.
	 * This observation grants no authority and requires the caller's live fence.
	 *
	 * @since 1.0.0
	 * @param array $inventory Complete Store publication inventory, never browser data.
	 * @param array $context Exact original Runtime request context.
	 * @param float $deadline Original absolute microtime deadline, never renewed.
	 * @return true|WP_Error Complete physical reference closure or safe refusal.
	 */
	public static function vwv_import_artifact_inventory( array $inventory, array $context, $deadline ) {
		set_error_handler(
			static function () {
				throw new RuntimeException( 'Incomplete publication observation.' );
			}
		);
		try {
			if ( array_keys( $inventory ) !== array( 'schema', 'operation', 'records', 'selected', 'append' ) || 1 !== $inventory['schema'] || ! is_string( $inventory['operation'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $inventory['operation'] ) || ! is_array( $inventory['records'] ) || ! array_is_list( $inventory['records'] ) || count( $inventory['records'] ) > 5000 || ! is_array( $inventory['selected'] ) || ! array_is_list( $inventory['selected'] ) || ! self::vwv_import_artifact_time( $deadline ) || ( ( array_key_exists( 'target', $context ) && array() !== $context['target'] ) ? ( ! is_array( $inventory['append'] ) || ( $inventory['append']['target'] ?? null ) !== $context['target'] ) : null !== $inventory['append'] ) ) {
				return self::vwv_import_artifact_error();
			}
			$root = realpath( self::vwv_root() );
			if ( false === $root || is_link( self::vwv_root() ) || ! is_dir( $root ) || wp_normalize_path( $root ) !== untrailingslashit( wp_normalize_path( self::vwv_root() ) ) ) {
				return self::vwv_import_artifact_error();
			}
			$root        = wp_normalize_path( $root );
			$references  = array();
			$directories = array(
				''                        => true,
				'encrypted'               => true,
				'incoming'                => true,
				'packages'                => true,
				'file-services-workspace' => true,
			);
			$ids         = array();
			foreach ( $inventory['records'] as $entry ) {
				if ( ! is_array( $entry ) || array_keys( $entry ) !== array( 'post', 'record' ) || ! is_array( $entry['post'] ) || array_keys( $entry['post'] ) !== array( 'id', 'type', 'status', 'name', 'author', 'title', 'content' ) || ! is_int( $entry['post']['id'] ) || $entry['post']['id'] < 1 || isset( $ids[ $entry['post']['id'] ] ) || 'vwv_file' !== $entry['post']['type'] || ! is_array( $entry['record'] ) ) {
					return self::vwv_import_artifact_error();
				}
				$ids[ $entry['post']['id'] ] = true;
				$result                      = self::vwv_import_artifact_references( $entry['post']['id'], $entry['record'], $references, $directories, $root, $deadline );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$pending = $entry['record']['integration']['import_pending'] ?? null;
				if ( null !== $pending ) {
					if ( ! is_array( $pending ) || ! is_array( $pending['manifest'] ?? null ) ) {
						return self::vwv_import_artifact_error();
					}
					$result = self::vwv_import_artifact_references( $entry['post']['id'], $pending['manifest'], $references, $directories, $root, $deadline );
					if ( is_wp_error( $result ) ) {
						return $result;
					}
				}
			}
			foreach ( $inventory['selected'] as $id ) {
				if ( ! is_int( $id ) || ! isset( $ids[ $id ] ) ) {
					return self::vwv_import_artifact_error();
				}
			}
			if ( null !== $inventory['append'] && ( ! is_array( $inventory['append']['entry'] ?? null ) || ! in_array( $inventory['append']['entry'], $inventory['records'], true ) ) ) {
				return self::vwv_import_artifact_error();
			}
			$before = self::vwv_import_artifact_tree( $root, $directories, $deadline );
			if ( is_wp_error( $before ) ) {
				return $before;
			}
			$observed = array();
			foreach ( $before as $relative => $identity ) {
				if ( 'directory' === $identity['type'] ) {
					continue;
				}
				if ( isset( $references[ $relative ] ) ) {
					$reference = $references[ $relative ];
					$hash      = self::vwv_import_artifact_hash( $root . '/' . $relative, $root, $reference['size'], $deadline );
					if ( ! is_string( $hash ) || ! hash_equals( $reference['sha256'], $hash ) ) {
						return self::vwv_import_artifact_error();
					}
					$observed[ $relative ] = true;
				} elseif ( ! self::vwv_import_artifact_boundary( $root, $relative, $deadline ) && ! self::vwv_import_artifact_unrelated( $relative ) ) {
					return self::vwv_import_artifact_error();
				}
			}
			if ( count( $observed ) !== count( $references ) || array_diff_key( $references, $observed ) ) {
				return self::vwv_import_artifact_error();
			}
			$after = self::vwv_import_artifact_tree( $root, $directories, $deadline );
			return ! is_wp_error( $after ) && $before === $after && self::vwv_import_artifact_time( $deadline ) ? true : self::vwv_import_artifact_error();
		} catch ( Throwable $error ) {
			return self::vwv_import_artifact_error();
		} finally {
			restore_error_handler();
		}
	}

	/**
	 * Maps immutable native and pending identities to unique physical storage.
	 *
	 * @since 1.0.0
	 * @param int    $file Native file identity.
	 * @param array  $record Complete validated native or explicitly pending manifest.
	 * @param array  $references Shared exact physical reference map.
	 * @param array  $directories Shared set of supported physical directory identities.
	 * @param string $root Canonical private root.
	 * @param float  $deadline Original absolute deadline.
	 * @return true|WP_Error Complete member map or unsupported storage state.
	 */
	private static function vwv_import_artifact_references( $file, array $record, array &$references, array &$directories, $root, $deadline ) {
		if ( 1 !== ( $record['schema'] ?? null ) || ! is_array( $record['versions'] ?? null ) || ! is_string( $record['status'] ?? null ) || ( isset( $record['integration'] ) && ! is_array( $record['integration'] ) ) ) {
			return self::vwv_import_artifact_error();
		}
		$services = $record['integration']['file_services'] ?? array();
		if ( ! is_array( $services ) || ( array_key_exists( 'storage', $services ) && ! is_array( $services['storage'] ) ) ) {
			return self::vwv_import_artifact_error();
		}
		$storage = $services['storage'] ?? array();
		$used    = array();
		foreach ( $record['versions'] as $version => $definition ) {
			if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_array( $definition ) || ( $definition['id'] ?? null ) !== $version || ! is_array( $definition['members'] ?? null ) || ! array_is_list( $definition['members'] ) || ! $definition['members'] ) {
				return self::vwv_import_artifact_error();
			}
			$directories[ $version ] = true;
			foreach ( $definition['members'] as $member ) {
				if ( ! self::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) || $member['size'] > 17179869184 || ! self::vwv_import_artifact_time( $deadline ) ) {
					return self::vwv_import_artifact_error();
				}
				$key      = $version . ':' . $member['id'];
				$relative = $member['path'];
				$size     = $member['size'];
				$hash     = $member['sha256'];
				$stored   = array_key_exists( $key, $storage ) ? $storage[ $key ] : null;
				if ( array_key_exists( $key, $storage ) && null === $stored ) {
					return self::vwv_import_artifact_error();
				}
				if ( null !== $stored ) {
					if ( 'protected' !== $record['status'] || ! class_exists( 'VWV_File_Services' ) ) {
						return self::vwv_import_artifact_error();
					}
					$source = VWV_File_Services::vwv_storage( $file, $version, $member['id'] );
					if ( is_wp_error( $source ) || ! is_array( $source ) || $source['file'] !== $file || $source['version'] !== $version || $source['member'] !== $member || $source['storage'] !== $stored || ! is_array( $stored ) || ! is_string( $stored['path'] ?? null ) || ! preg_match( '#^encrypted/[a-f0-9]{24}/[a-f0-9]{24}\.bin$#D', $stored['path'] ) || ! is_int( $stored['size'] ?? null ) || $stored['size'] < 57 || $stored['size'] > 17179869184 || ! is_string( $stored['sha256'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $stored['sha256'] ) || $source['path'] !== $root . '/' . $stored['path'] || ! self::vwv_import_artifact_time( $deadline ) ) {
						return self::vwv_import_artifact_error();
					}
					$relative                            = $stored['path'];
					$size                                = $stored['size'];
					$hash                                = $stored['sha256'];
					$used[ $key ]                        = true;
					$directories[ dirname( $relative ) ] = true;
				}
				$reference = array(
					'owner'  => array( $file, $version, $member['id'] ),
					'size'   => $size,
					'sha256' => $hash,
				);
				if ( isset( $references[ $relative ] ) && $references[ $relative ] !== $reference ) {
					return self::vwv_import_artifact_error();
				}
				$references[ $relative ] = $reference;
				if ( count( $references ) > 20000 ) {
					return self::vwv_import_artifact_error();
				}
			}
		}
		if ( array_diff_key( $storage, $used ) ) {
			return self::vwv_import_artifact_error();
		}
		if ( array_key_exists( 'publication', $services ) ) {
			$receipt = $services['publication'];
			if ( ! is_array( $receipt ) || array_keys( $receipt ) !== array( 'schema', 'claim', 'revision', 'operation', 'version', 'member', 'binding', 'target', 'size', 'sha256', 'phase' ) || 1 !== $receipt['schema'] || 'complete' !== $receipt['phase'] || ! is_string( $receipt['claim'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $receipt['claim'] ) || ! is_int( $receipt['revision'] ) || $receipt['revision'] < 1 || ! in_array( $receipt['operation'], array( 'encrypt', 'restore', 'rewrap' ), true ) || ! is_string( $receipt['version'] ) || ! is_string( $receipt['member'] ) || ! is_string( $receipt['target'] ) || ! isset( $references[ $receipt['target'] ] ) || array( $file, $receipt['version'], $receipt['member'] ) !== $references[ $receipt['target'] ]['owner'] || $references[ $receipt['target'] ]['size'] !== $receipt['size'] || $references[ $receipt['target'] ]['sha256'] !== $receipt['sha256'] ) {
				return self::vwv_import_artifact_error();
			}
			$member = null;
			foreach ( $record['versions'][ $receipt['version'] ]['members'] ?? array() as $candidate ) {
				if ( $candidate['id'] === $receipt['member'] ) {
					$member = $candidate;
				}
			}
			if ( ! is_array( $member ) || hash( 'sha256', wp_json_encode( array( $file, $receipt['version'], $member['id'], $member['size'], $member['sha256'] ) ) ) !== $receipt['binding'] ) {
				return self::vwv_import_artifact_error();
			}
		}
		return true;
	}

	/**
	 * Enumerates every physical entry, refusing aliases and unknown directories.
	 *
	 * @since 1.0.0
	 * @param string $root Canonical private root.
	 * @param array  $directories Exact supported directory set from native references.
	 * @param float  $deadline Original absolute deadline.
	 * @return array|WP_Error Sorted full path/stat inventory or incomplete traversal.
	 */
	private static function vwv_import_artifact_tree( $root, array $directories, $deadline ) {
		$pending = array( '' );
		$result  = array();
		clearstatcache( true, $root );
		$root_stat = lstat( $root );
		if ( ! is_array( $root_stat ) ) {
			return self::vwv_import_artifact_error();
		}
		$result[''] = array( 'type' => 'directory' );
		foreach ( array( 'dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime' ) as $field ) {
			$result[''][ $field ] = $root_stat[ $field ];
		}
		try {
			while ( $pending ) {
				$relative = array_pop( $pending );
				$path     = '' === $relative ? $root : $root . '/' . $relative;
				if ( ! self::vwv_import_artifact_time( $deadline ) || ( ! isset( $directories[ $relative ] ) && ! self::vwv_import_artifact_unrelated( $relative, true ) ) || ! is_dir( $path ) || is_link( $path ) || wp_normalize_path( realpath( $path ) ) !== $path ) {
					return self::vwv_import_artifact_error();
				}
				$iterator = new DirectoryIterator( $path );
				foreach ( $iterator as $entry ) {
					if ( $entry->isDot() ) {
						continue;
					}
					$name  = $entry->getFilename();
					$child = '' === $relative ? $name : $relative . '/' . $name;
					$full  = $root . '/' . $child;
					if ( count( $result ) >= 20000 || strlen( $child ) > 512 || ! self::vwv_import_artifact_time( $deadline ) || $entry->isLink() || wp_normalize_path( realpath( $full ) ) !== $full ) {
						return self::vwv_import_artifact_error();
					}
					clearstatcache( true, $full );
					$stat = lstat( $full );
					if ( ! is_array( $stat ) || ( ! $entry->isFile() && ! $entry->isDir() ) || ( $entry->isFile() && ( 1 !== $stat['nlink'] || ! self::vwv_contained( $full, $root ) ) ) ) {
						return self::vwv_import_artifact_error();
					}
					$identity = array( 'type' => $entry->isDir() ? 'directory' : 'file' );
					foreach ( array( 'dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime' ) as $field ) {
						$identity[ $field ] = $stat[ $field ];
					}
					$result[ $child ] = $identity;
					if ( $entry->isDir() ) {
						if ( ! isset( $directories[ $child ] ) && ! self::vwv_import_artifact_unrelated( $child, true ) ) {
							return self::vwv_import_artifact_error();
						}
						$pending[] = $child;
					}
				}
			}
		} catch ( Throwable $error ) {
			return self::vwv_import_artifact_error();
		}
		ksort( $result, SORT_STRING );
		return $result;
	}

	/**
	 * Hashes one exact regular payload with a deadline check between each chunk.
	 *
	 * @since 1.0.0
	 * @param string $path Exact contained physical path.
	 * @param string $root Canonical private root.
	 * @param int    $size Expected complete byte count, at most sixteen GiB.
	 * @param float  $deadline Original absolute deadline.
	 * @return string|false Exact SHA-256 digest or incomplete observation.
	 */
	private static function vwv_import_artifact_hash( $path, $root, $size, $deadline ) {
		if ( ! is_int( $size ) || $size < 0 || $size > 17179869184 || ! self::vwv_contained( $path, $root ) || ! self::vwv_import_artifact_time( $deadline ) ) {
			return false;
		}
		try {
			$reader = new SplFileObject( $path, 'rb' );
			$before = $reader->fstat();
			if ( ! is_array( $before ) || 1 !== $before['nlink'] || $before['size'] !== $size ) {
				return false;
			}
			$hash  = hash_init( 'sha256' );
			$bytes = 0;
			while ( ! $reader->eof() ) {
				if ( ! self::vwv_import_artifact_time( $deadline ) ) {
					return false;
				}
				$chunk = $reader->fread( 1048576 );
				if ( ! is_string( $chunk ) || ( '' === $chunk && ! $reader->eof() ) ) {
					return false;
				}
				$bytes += strlen( $chunk );
				if ( $bytes > $size ) {
					return false;
				}
				hash_update( $hash, $chunk );
			}
			$after = $reader->fstat();
			clearstatcache( true, $path );
			$named = lstat( $path );
			foreach ( array( 'dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime' ) as $field ) {
				if ( ! is_array( $after ) || ! is_array( $named ) || $before[ $field ] !== $after[ $field ] || $after[ $field ] !== $named[ $field ] ) {
					return false;
				}
			}
			return $bytes === $size && self::vwv_contained( $path, $root ) && self::vwv_import_artifact_time( $deadline ) ? hash_final( $hash ) : false;
		} catch ( Throwable $error ) {
			return false;
		}
	}

	/**
	 * Recognizes only exact original nonpayload boundary and workspace artifacts.
	 *
	 * @since 1.0.0
	 * @param string $root Canonical private root.
	 * @param string $relative Complete observed relative file path.
	 * @param float  $deadline Original absolute deadline.
	 * @return bool Whether the bounded unchanged artifact belongs to this protocol.
	 */
	private static function vwv_import_artifact_boundary( $root, $relative, $deadline ) {
		$rules = array( '.htaccess', 'incoming/.htaccess', 'packages/.htaccess', 'file-services-workspace/.htaccess' );
		$limit = in_array( $relative, $rules, true ) ? 65536 : 4096;
		if ( ! in_array( $relative, array_merge( $rules, array( '.vwv-source-fence', 'vwv-boundary.txt', 'file-services-workspace/.vwv-workspace' ) ), true ) || ! self::vwv_contained( $root . '/' . $relative, $root ) || filesize( $root . '/' . $relative ) > $limit || ! self::vwv_import_artifact_time( $deadline ) ) {
			return false;
		}
		try {
			$reader = new SplFileObject( $root . '/' . $relative, 'rb' );
			$value  = $reader->fread( $limit + 1 );
			if ( ! is_string( $value ) || strlen( $value ) > $limit || ! self::vwv_import_artifact_time( $deadline ) ) {
				return false;
			}
			if ( in_array( $relative, $rules, true ) ) {
				return true;
			}
			if ( 'vwv-boundary.txt' === $relative ) {
				return 'VaultWeave nonsecret boundary probe' === $value;
			}
			if ( '.vwv-source-fence' === $relative ) {
				$binding = array(
					'schema' => 1,
					'site'   => home_url( '/' ),
					'path'   => $root . '/.vwv-source-fence',
				);
				return wp_json_encode(
					array(
						'binding'   => $binding,
						'signature' => hash_hmac( 'sha256', VWV_Source_Runtime::vwv_digest( $binding ), wp_salt( 'auth' ) ),
					)
				) . "\n" === $value;
			}
			$marker  = json_decode( $value, true );
			$options = wp_load_alloptions( true );
			$site    = is_array( $options ) && is_string( $options['home'] ?? null ) ? $options['home'] : null;
			$site    = '' === $site ? ( $options['siteurl'] ?? null ) : $site;
			if ( ! is_string( $site ) || ! is_array( $marker ) || array_keys( $marker ) !== array( 'schema', 'binding', 'nonce', 'mac' ) || 1 !== $marker['schema'] || ! is_string( $marker['nonce'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $marker['nonce'] ) || ! is_string( $marker['mac'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $marker['mac'] ) || hash( 'sha256', wp_json_encode( array( $root, $root . '/file-services-workspace', untrailingslashit( $site ) . '/' ) ) ) !== $marker['binding'] ) {
				return false;
			}
			$mac = $marker['mac'];
			unset( $marker['mac'] );
			return hash_equals( hash_hmac( 'sha256', wp_json_encode( $marker ), wp_salt( 'auth' ) ), $mac ) && self::vwv_import_artifact_time( $deadline );
		} catch ( Throwable $error ) {
			return false;
		}
	}

	/**
	 * Classifies nonpayload paths while preserving complete tree observation.
	 *
	 * Source document copies use only generated version/member binary paths.
	 * Intake and package artifacts still receive the complete bounded tree and
	 * identity checks, but their bytes cannot establish Source publication.
	 * Exact workspace child directories remain fully traversed; their descendants
	 * are not classified here, so both complete sorted trees must still match.
	 * Known boundary markers always retain their separate validation.
	 *
	 * @since 1.0.0
	 * @param string $relative Complete observed path relative to the private root.
	 * @param bool   $directory Whether the observed entry is a directory.
	 * @return bool Whether this path is disjoint from Source publication payloads.
	 */
	private static function vwv_import_artifact_unrelated( $relative, $directory = false ) {
		$markers = array( '.htaccess', 'incoming/.htaccess', 'packages/.htaccess', 'file-services-workspace/.htaccess', '.vwv-source-fence', 'vwv-boundary.txt' );
		if ( in_array( $relative, $markers, true ) ) {
			return false;
		}
		if ( true === $directory && preg_match( '#^file-services-workspace/vwv-[a-f0-9]{32}$#D', $relative ) ) {
			return true;
		}
		if ( str_starts_with( $relative, 'incoming/' ) || str_starts_with( $relative, 'packages/' ) ) {
			return true;
		}
		return ! $directory && ! str_contains( $relative, '/' );
	}

	/**
	 * Checks the unchanged finite absolute observation deadline.
	 *
	 * @since 1.0.0
	 * @param mixed $deadline Original absolute microtime boundary.
	 * @return bool Whether another read may begin.
	 */
	private static function vwv_import_artifact_time( $deadline ) {
		return ( is_float( $deadline ) || is_int( $deadline ) ) && is_finite( (float) $deadline ) && microtime( true ) < $deadline;
	}

	/**
	 * Creates a fixed error without exporting paths, envelopes or private values.
	 *
	 * @since 1.0.0
	 * @return WP_Error Complete physical publication closure remains unproved.
	 */
	private static function vwv_import_artifact_error() {
		return new WP_Error( 'vwv_import_artifacts_unknown', __( 'The complete private publication artifacts could not be verified. Existing files and recovery history were retained.', 'vaultweave' ) );
	}
}
