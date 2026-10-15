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
	 * @return int|WP_Error
	 */
	public static function vwv_import( $source, array $record_data ) {
		$actor = get_current_user_id();
		$owner = absint( $record_data['owner'] ?? $actor );
		if ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'upload_vwv' ) || $owner !== $actor ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot protect this file.', 'vaultweave' ) );
		}
		$uploads     = wp_get_upload_dir();
		$source_root = self::vwv_contained( $source, $uploads['basedir'] ) ? $uploads['basedir'] : self::vwv_root() . '/incoming';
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
		$version    = bin2hex( random_bytes( 12 ) );
		$directory  = self::vwv_root() . '/' . $version;
		if ( ! $filesystem->mkdir( $directory, FS_CHMOD_DIR ) ) {
			return new WP_Error( 'vwv_version_directory', __( 'A private file generation could not be created.', 'vaultweave' ) );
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
		$id = wp_insert_post(
			wp_slash(
				array(
					'post_type'    => 'vwv_file',
					'post_status'  => 'private',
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
		if ( ! add_post_meta( $id, '_vwv_record', wp_slash( $record ), true ) ) {
			return new WP_Error( 'vwv_manifest', __( 'The private manifest could not be saved. Originals were retained.', 'vaultweave' ) );
		}
		$policy = VWV_Policy::vwv_update( $id, $record_data['policy'] ?? array(), $actor );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		foreach ( $members as $member ) {
			if ( ! $filesystem->delete( $member['original'], false, 'f' ) || file_exists( $member['original'] ) ) {
				VWV_Store::vwv_save_record( $id, array( 'status' => 'error' ) );
				return new WP_Error( 'vwv_source_removal', __( 'A public source could not be removed. Private recovery copies remain; protection is not complete.', 'vaultweave' ) );
			}
		}
		$saved = VWV_Store::vwv_save_record( $id, array( 'status' => 'protected' ) );
		return is_wp_error( $saved ) ? $saved : $id;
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
}
