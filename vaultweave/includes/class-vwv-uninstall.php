<?php
/**
 * Removes VaultWeave data after explicit uninstall opt-in.
 *
 * @package VaultWeave
 */

defined( 'ABSPATH' ) || exit;

/**
 * Coordinates the isolated WordPress uninstall lifecycle.
 *
 * @since 1.0.0
 */
final class VWV_Uninstall {

	/**
	 * Removes exact owned data without exposing private originals.
	 *
	 * @since 1.0.0
	 * @return bool Whether removal finished.
	 */
	public static function vwv_remove(): bool {
		VWV_Store::vwv_register();
		VWV_Access_UI::vwv_register_request_index();

		$types = array( 'vwv_file', 'vwv_link', 'vwv_event', 'vwv_job', 'vwv_request', 'vwv_lead', 'vwv_template', 'vwv_subscription' );
		if ( ! self::vwv_remove_private_payloads() || ! self::vwv_remove_posts( $types ) || ! self::vwv_remove_terms() ) {
			return false;
		}

		if ( ! self::vwv_remove_shared_meta( 'post', '_vwv_source_upload' )
			|| ! self::vwv_remove_shared_meta( 'user', '_vwv_social_effect' )
			|| ! self::vwv_remove_shared_meta( 'user', '_vwv_semantic_collections' ) ) {
			return false;
		}

		if ( ! self::vwv_remove_capabilities() ) {
			return false;
		}

		foreach ( array( 'vwv_system_id', 'vwv_boundary' ) as $option ) {
			delete_option( $option );
			if ( null !== get_option( $option, null ) ) {
				return false;
			}
		}
		if ( ! self::vwv_remove_posts( array( 'vwv_system' ) ) ) {
			return false;
		}

		delete_option( 'vwv_settings' );
		return null === get_option( 'vwv_settings', null );
	}

	/**
	 * Removes private temporary payloads before deleting their ownership records.
	 *
	 * @since 1.0.0
	 * @return bool Whether the current ownership proofs allowed private cleanup.
	 */
	private static function vwv_remove_private_payloads(): bool {
		if ( VWV_Store::vwv_system_id() ) {
			$state = VWV_Admission::vwv_read();
			if ( is_wp_error( $state ) || $state['sessions'] || ! VWV_Uploads::vwv_uninstall_payloads( $state ) ) {
				return false;
			}
		}

		return true === VWV_Packages::vwv_uninstall_payloads();
	}

	/**
	 * Removes owned capabilities and verifies WordPress saved the change.
	 *
	 * @since 1.0.0
	 * @return bool Whether persisted roles contain no VaultWeave grants.
	 */
	private static function vwv_remove_capabilities(): bool {
		$roles        = wp_roles();
		$capabilities = array( 'manage_vwv', 'upload_vwv', 'manage_own_vwv' );
		foreach ( $roles->role_objects as $role ) {
			foreach ( $capabilities as $capability ) {
				if ( array_key_exists( $capability, $role->capabilities ) ) {
					$role->remove_cap( $capability );
				}
			}
		}

		$saved = get_option( $roles->role_key, array() );
		if ( ! is_array( $saved ) ) {
			return false;
		}
		foreach ( $saved as $definition ) {
			$grants = $definition['capabilities'] ?? array();
			if ( ! is_array( $grants ) || array_intersect( $capabilities, array_keys( $grants ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Removes one exact metadata key from shared WordPress objects.
	 *
	 * Core returns false for an absent key and for a database failure. Its
	 * final database error and metadata interception distinguish those cases.
	 *
	 * @since 1.0.0
	 * @param string $type WordPress metadata object type.
	 * @param string $key Exact VaultWeave key.
	 * @return bool Whether normal cleanup succeeded or the key was absent.
	 */
	private static function vwv_remove_shared_meta( string $type, string $key ): bool {
		global $wpdb;
		$hook        = "delete_{$type}_metadata";
		$intercepted = false;
		$observe     = static function ( $value ) use ( &$intercepted ) {
			$intercepted = null !== $value;
			return $value;
		};
		add_filter( $hook, $observe, PHP_INT_MAX );
		try {
			delete_metadata( $type, 0, $key, '', true );
			return ! $intercepted && '' === $wpdb->last_error;
		} finally {
			remove_filter( $hook, $observe, PHP_INT_MAX );
		}
	}

	/**
	 * Removes native objects in small batches across all registered statuses.
	 *
	 * @since 1.0.0
	 * @param array $types Exact VaultWeave post types to remove.
	 * @return bool Whether all owned objects could be removed.
	 */
	private static function vwv_remove_posts( array $types ): bool {
		$statuses = array_values( get_post_stati() );
		do {
			$ids = get_posts(
				array(
					'post_type'      => $types,
					'post_status'    => $statuses,
					'fields'         => 'ids',
					'orderby'        => 'ID',
					'order'          => 'ASC',
					'posts_per_page' => 100,
				)
			);
			foreach ( $ids as $id ) {
				$type = get_post_type( $id );
				if ( ! in_array( $type, $types, true ) || ! self::vwv_can_remove_post( $id, $statuses ) ) {
					return false;
				}
				if ( ! self::vwv_remove_post( $id, $type ) ) {
					return false;
				}
			}
		} while ( $ids );
		return true;
	}

	/**
	 * Removes an owned post and its approved private bytes after core accepts deletion.
	 *
	 * @since 1.0.0
	 * @param int    $id Existing owned post.
	 * @param string $type Verified VaultWeave post type.
	 * @return bool Whether WordPress removed the post.
	 */
	private static function vwv_remove_post( int $id, string $type ): bool {
		if ( 'vwv_file' !== $type ) {
			return (bool) wp_delete_post( $id, true ) && ! get_post( $id );
		}

		$remove = static function ( $deleting ) use ( $id ) {
			if ( $id === $deleting && ! self::vwv_remove_file_members( $id ) ) {
				throw new RuntimeException( 'vwv_uninstall_file_members' );
			}
		};
		add_action( 'before_delete_post', $remove, PHP_INT_MAX );
		try {
			return (bool) wp_delete_post( $id, true ) && ! get_post( $id );
		} catch ( RuntimeException $error ) {
			return false;
		} finally {
			remove_action( 'before_delete_post', $remove, PHP_INT_MAX );
		}
	}

	/**
	 * Prevents core from reparenting an existing WordPress attachment.
	 *
	 * @since 1.0.0
	 * @param int   $id Owned post identity.
	 * @param array $statuses Registered WordPress post statuses.
	 * @return bool Whether removal would leave attachment ownership unchanged.
	 */
	private static function vwv_can_remove_post( int $id, array $statuses ): bool {
		return ! get_posts(
			array(
				'post_type'      => 'attachment',
				'post_status'    => $statuses,
				'post_parent'    => $id,
				'fields'         => 'ids',
				'posts_per_page' => 1,
			)
		);
	}

	/**
	 * Removes owned terms after WordPress has removed the object relationships.
	 *
	 * @since 1.0.0
	 * @return bool Whether term cleanup completed.
	 */
	private static function vwv_remove_terms(): bool {
		foreach ( array( 'vwv_category', 'vwv_folder', 'vwv_tag', 'vwv_request_recipient' ) as $taxonomy ) {
			do {
				$ids = get_terms(
					array(
						'taxonomy'   => $taxonomy,
						'hide_empty' => false,
						'fields'     => 'ids',
						'number'     => 100,
					)
				);
				if ( is_wp_error( $ids ) ) {
					return false;
				}
				foreach ( $ids as $id ) {
					if ( true !== wp_delete_term( (int) $id, $taxonomy ) || null !== get_term( (int) $id, $taxonomy ) ) {
						return false;
					}
				}
			} while ( $ids );
		}
		return true;
	}

	/**
	 * Removes only manifest-owned, verified local vault copies for one file.
	 *
	 * @since 1.0.0
	 * @param int $id Native file identity to be removed.
	 * @return bool Whether all found owned copies were safely removed.
	 */
	private static function vwv_remove_file_members( int $id ): bool {
		$manifest = get_post_meta( $id, '_vwv_record', true );
		$copies   = self::vwv_manifest_copies( $id, $manifest );
		if ( false === $copies ) {
			return false;
		}

		$root       = VWV_Vault::vwv_root();
		$filesystem = null;
		foreach ( $copies as $relative => $identity ) {
			$path = $root . '/' . $relative;
			clearstatcache( true, $path );
			if ( ! file_exists( $path ) && ! is_link( $path ) ) {
				continue;
			}
			if ( ! self::vwv_matches_copy( $path, $root, $identity ) ) {
				return false;
			}
			if ( null === $filesystem ) {
				global $wp_filesystem;
				require_once ABSPATH . 'wp-admin/includes/file.php';
				if ( ! $wp_filesystem && ! WP_Filesystem( false, $root ) ) {
					return false;
				}
				$filesystem = $wp_filesystem;
			}
			if ( ! $filesystem instanceof WP_Filesystem_Direct || ! $filesystem->delete( $path, false, 'f' ) ) {
				return false;
			}
			clearstatcache( true, $path );
			if ( file_exists( $path ) || is_link( $path ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Maps validated immutable member identities to owned local copy names.
	 *
	 * @since 1.0.0
	 * @param int   $id Native file identity.
	 * @param mixed $manifest Persisted file record.
	 * @return array|false Owned copy identities or an unrecognized manifest.
	 */
	private static function vwv_manifest_copies( int $id, $manifest ): array|false {
		if ( '' === $manifest ) {
			return array();
		}
		if ( ! is_array( $manifest ) || 1 !== ( $manifest['schema'] ?? null ) || ! is_array( $manifest['versions'] ?? null ) ) {
			return false;
		}
		$storage = $manifest['integration']['file_services']['storage'] ?? array();
		if ( ! is_array( $storage ) ) {
			return false;
		}

		$copies = array();
		foreach ( $manifest['versions'] as $version => $definition ) {
			if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_array( $definition['members'] ?? null ) ) {
				return false;
			}
			foreach ( $definition['members'] as $member ) {
				if ( ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) ) {
					return false;
				}
				$copies[ $member['path'] ] = array(
					'size'   => $member['size'],
					'sha256' => $member['sha256'],
				);
				$key                       = $version . ':' . $member['id'];
				if ( ! array_key_exists( $key, $storage ) ) {
					continue;
				}

				$encrypted = $storage[ $key ];
				$binding   = hash( 'sha256', wp_json_encode( array( $id, $version, $member['id'], $member['size'], $member['sha256'] ) ) );
				if ( ! self::vwv_valid_encrypted_copy( $encrypted, $binding ) ) {
					return false;
				}
				$copies[ $encrypted['path'] ] = array(
					'size'   => $encrypted['size'],
					'sha256' => $encrypted['sha256'],
				);
				unset( $storage[ $key ] );
			}
		}
		return $storage ? false : $copies;
	}

	/**
	 * Verifies the encrypted copy descriptor is bound to its logical member.
	 *
	 * @since 1.0.0
	 * @param mixed  $encrypted Persisted encrypted copy descriptor.
	 * @param string $binding Logical file, version, member, size, and hash identity.
	 * @return bool Whether the descriptor identifies an owned encrypted copy.
	 */
	private static function vwv_valid_encrypted_copy( $encrypted, string $binding ): bool {
		return is_array( $encrypted )
			&& 1 === ( $encrypted['schema'] ?? null )
			&& is_string( $encrypted['binding'] ?? null )
			&& hash_equals( $binding, $encrypted['binding'] )
			&& is_string( $encrypted['path'] ?? null )
			&& (bool) preg_match( '#^encrypted/[a-f0-9]{24}/[a-f0-9]{24}\.bin$#D', $encrypted['path'] )
			&& is_int( $encrypted['size'] ?? null )
			&& $encrypted['size'] >= 57
			&& is_string( $encrypted['sha256'] ?? null )
			&& (bool) preg_match( '/^[a-f0-9]{64}$/D', $encrypted['sha256'] );
	}

	/**
	 * Confirms an exact regular file and unchanged bytes within the real local vault.
	 *
	 * @since 1.0.0
	 * @param string $path Candidate local copy path.
	 * @param string $root Configured local vault path.
	 * @param array  $identity Recorded size and SHA-256.
	 * @return bool Whether the candidate still matches the owned copy.
	 */
	private static function vwv_matches_copy( string $path, string $root, array $identity ): bool {
		if ( ! VWV_Vault::vwv_contained( $path, $root ) ) {
			return false;
		}
		$content = realpath( WP_CONTENT_DIR );
		$actual  = realpath( $path );
		if ( false === $content || false === $actual ) {
			return false;
		}

		$relative = substr( $path, strlen( $root ) );
		$expected = wp_normalize_path( $content . '/vaultweave-private' . $relative );
		$before   = lstat( $path );
		if ( wp_normalize_path( $actual ) !== $expected || ! is_array( $before ) || 1 !== $before['nlink']
			|| $identity['size'] !== $before['size'] || hash_file( 'sha256', $path ) !== $identity['sha256'] ) {
			return false;
		}

		clearstatcache( true, $path );
		$after = is_file( $path ) && ! is_link( $path ) ? lstat( $path ) : false;
		$keys  = array_flip( array( 'dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime' ) );
		return is_array( $after ) && array_intersect_key( $before, $keys ) === array_intersect_key( $after, $keys )
			&& wp_normalize_path( realpath( $path ) ) === $expected;
	}
}
