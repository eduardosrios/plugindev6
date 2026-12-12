<?php
/**
 * Manager organization for private VaultWeave file taxonomies.
 *
 * @package VaultWeave
 */

defined( 'ABSPATH' ) || exit;

/**
 * Writes existing WordPress terms and references without copying a file.
 *
 * @since 1.0.0
 */
final class VWV_Organization {

	/**
	 * Maximum direct memberships submitted in one operation.
	 *
	 * @var int
	 */
	private const VWV_MAX_MEMBERSHIPS = 100;

	/**
	 * Resolves one privately registered organization taxonomy.
	 *
	 * @since 1.0.0
	 * @param string $kind Category or folder.
	 * @return string Native taxonomy name, or empty for an invalid kind.
	 */
	public static function vwv_taxonomy( string $kind ): string {
		return in_array( $kind, array( 'category', 'folder' ), true ) ? 'vwv_' . $kind : '';
	}

	/**
	 * Lists existing terms solely for a native file manager.
	 *
	 * @since 1.0.0
	 * @param string $kind Category or folder.
	 * @return array|WP_Error Existing root and child terms or an error.
	 */
	public static function vwv_terms( string $kind ): array|WP_Error {
		$taxonomy = self::vwv_taxonomy( $kind );
		if ( '' === $taxonomy || ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error();
		}
		return get_terms(
			array(
				'taxonomy'   => $taxonomy,
				'hide_empty' => false,
			)
		);
	}

	/**
	 * Serializes native organization writes and related inherited rule edits.
	 *
	 * @since 1.0.0
	 * @param callable $write Current authenticated manager action.
	 * @return mixed Action result or a private error.
	 */
	public static function vwv_write( callable $write ) {
		if ( ! get_current_user_id() || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return self::vwv_error();
		}
		if ( ! class_exists( 'WP_Upgrader' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		}
		if ( ! WP_Upgrader::create_lock( 'vwv_file_organization' ) ) {
			return new WP_Error( 'vwv_organization_busy', __( 'File organization is being updated. Reload and try again.', 'vaultweave' ) );
		}
		try {
			return $write();
		} finally {
			WP_Upgrader::release_lock( 'vwv_file_organization' );
		}
	}

	/**
	 * Creates a native organization term or moves the exact selected term.
	 *
	 * @since 1.0.0
	 * @param string $kind Category or folder.
	 * @param int    $term Term ID, or zero to create a term.
	 * @param int    $parent_id New parent, or zero for top level.
	 * @param int    $expected Expected current parent, or zero for creation.
	 * @param string $name New name for creation only.
	 * @return true|WP_Error Confirmed change or a private error.
	 */
	public static function vwv_save_term( string $kind, int $term, int $parent_id, int $expected, string $name ): true|WP_Error {
		$taxonomy = self::vwv_taxonomy( $kind );
		$name     = sanitize_text_field( $name );
		if ( '' === $taxonomy || min( $term, $parent_id, $expected ) < 0 || ( 0 === $term && ( 0 !== $expected || '' === $name || strlen( $name ) > 160 ) ) ) {
			return self::vwv_error();
		}
		return self::vwv_write(
			static function () use ( $taxonomy, $term, $parent_id, $expected, $name ): true|WP_Error {
				$path = self::vwv_path( $taxonomy, $parent_id );
				if ( is_wp_error( $path ) || in_array( $term, $path, true ) ) {
					return self::vwv_error();
				}
				if ( ! $term ) {
					$saved = wp_insert_term( $name, $taxonomy, array( 'parent' => $parent_id ) );
					if ( is_wp_error( $saved ) ) {
						return $saved;
					}
					$selected = get_term( $saved['term_id'], $taxonomy );
					return $selected instanceof WP_Term && $selected->parent === $parent_id ? true : self::vwv_error();
				}
				$selected = get_term( $term, $taxonomy );
				if ( ! $selected instanceof WP_Term || $selected->parent !== $expected ) {
					return self::vwv_error();
				}
				if ( $expected === $parent_id ) {
					return true;
				}
				$old = self::vwv_path( $taxonomy, $expected );
				if ( is_wp_error( $old ) ) {
					return $old;
				}
				$access = self::vwv_preserve_rules( $taxonomy, $old, $path );
				if ( is_wp_error( $access ) ) {
					return $access;
				}
				$saved    = wp_update_term( $term, $taxonomy, array( 'parent' => $parent_id ) );
				$observed = get_term( $term, $taxonomy );
				return ! is_wp_error( $saved ) && $observed instanceof WP_Term && $observed->parent === $parent_id ? true : self::vwv_error();
			}
		);
	}

	/**
	 * Returns direct positive membership IDs and an exact form fingerprint.
	 *
	 * @since 1.0.0
	 * @param int    $file Protected file ID.
	 * @param string $kind Category or folder.
	 * @return array|WP_Error Membership IDs and the current expected value.
	 */
	public static function vwv_membership( int $file, string $kind ): array|WP_Error {
		$taxonomy = self::vwv_taxonomy( $kind );
		if ( '' === $taxonomy || $file < 1 || ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error();
		}
		$ids = self::vwv_members( $file, $taxonomy );
		if ( is_wp_error( $ids ) ) {
			return $ids;
		}
		return array(
			'ids'      => $ids,
			'expected' => hash( 'sha256', implode( ',', $ids ) ),
		);
	}

	/**
	 * Changes just one taxonomy's membership on the same protected file.
	 *
	 * Adds and verifies new relationships before removing any existing reference.
	 * Existing inherited rules cannot be silently discarded by the operation.
	 *
	 * @since 1.0.0
	 * @param int    $file Protected file ID.
	 * @param string $kind Category or folder.
	 * @param string $expected Existing form membership fingerprint.
	 * @param array  $ids Exact requested native term IDs.
	 * @return true|WP_Error Confirmed change or a private error.
	 */
	public static function vwv_assign( int $file, string $kind, string $expected, array $ids ): true|WP_Error {
		$taxonomy = self::vwv_taxonomy( $kind );
		$typed    = self::vwv_ids( $ids );
		if ( '' === $taxonomy || $file < 1 || ! preg_match( '/^[a-f0-9]{64}$/D', $expected ) || is_wp_error( $typed ) ) {
			return self::vwv_error();
		}
		return self::vwv_write(
			static function () use ( $file, $kind, $taxonomy, $expected, $typed ): true|WP_Error {
				$record  = VWV_Store::vwv_record( $file );
				$current = self::vwv_membership( $file, $kind );
				if ( ! is_array( $record ) || 'protected' !== ( $record['status'] ?? null ) || 'private' !== get_post_status( $file ) || is_wp_error( $current ) || ! hash_equals( $current['expected'], $expected ) ) {
					return self::vwv_error();
				}
				$before = $current['ids'];
				if ( $before === $typed ) {
					return true;
				}
				$old = self::vwv_paths( $taxonomy, $before );
				$new = self::vwv_paths( $taxonomy, $typed );
				if ( is_wp_error( $old ) || is_wp_error( $new ) ) {
					return self::vwv_error();
				}
				$access = self::vwv_preserve_rules( $taxonomy, $old, $new );
				return is_wp_error( $access ) ? $access : self::vwv_replace_members( $file, $taxonomy, $before, $typed );
			}
		);
	}

	/**
	 * Applies checked native relationships without removing an old reference first.
	 *
	 * @since 1.0.0
	 * @param int    $file Protected file ID.
	 * @param string $taxonomy Exact native taxonomy.
	 * @param array  $before Exact old direct relationships.
	 * @param array  $after Exact desired direct relationships.
	 * @return true|WP_Error Confirmed change or a private error.
	 */
	private static function vwv_replace_members( int $file, string $taxonomy, array $before, array $after ): true|WP_Error {
		$added   = array_values( array_diff( $after, $before ) );
		$removed = array_values( array_diff( $before, $after ) );
		if ( $added ) {
			$result   = wp_add_object_terms( $file, $added, $taxonomy );
			$combined = array_merge( $before, $added );
			sort( $combined, SORT_NUMERIC );
			if ( is_wp_error( $result ) || self::vwv_members( $file, $taxonomy ) !== $combined ) {
				wp_remove_object_terms( $file, $added, $taxonomy );
				return self::vwv_error();
			}
		}
		if ( $removed && true !== wp_remove_object_terms( $file, $removed, $taxonomy ) ) {
			return self::vwv_error();
		}
		return self::vwv_members( $file, $taxonomy ) === $after ? true : self::vwv_error();
	}

	/**
	 * Reads and types direct relationships without creating terms.
	 *
	 * @since 1.0.0
	 * @param int    $file Existing native file ID.
	 * @param string $taxonomy Exact native taxonomy.
	 * @return array|WP_Error Sorted positive integer term IDs or an error.
	 */
	private static function vwv_members( int $file, string $taxonomy ): array|WP_Error {
		$ids = wp_get_object_terms( $file, $taxonomy, array( 'fields' => 'ids' ) );
		return is_array( $ids ) ? self::vwv_ids( $ids ) : self::vwv_error();
	}

	/**
	 * Validates a finite set of exact positive term IDs.
	 *
	 * @since 1.0.0
	 * @param array $ids Submitted or retained IDs.
	 * @return array|WP_Error Sorted integer IDs or an error.
	 */
	private static function vwv_ids( array $ids ): array|WP_Error {
		if ( ! array_is_list( $ids ) || count( $ids ) > self::VWV_MAX_MEMBERSHIPS || count( array_unique( $ids, SORT_REGULAR ) ) !== count( $ids ) ) {
			return self::vwv_error();
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return self::vwv_error();
			}
		}
		sort( $ids, SORT_NUMERIC );
		return $ids;
	}

	/**
	 * Collects the union of exact term paths for one taxonomy.
	 *
	 * @since 1.0.0
	 * @param string $taxonomy Exact native taxonomy.
	 * @param array  $ids Exact direct membership IDs.
	 * @return array|WP_Error Unique linked term IDs or an error.
	 */
	private static function vwv_paths( string $taxonomy, array $ids ): array|WP_Error {
		$linked = array();
		foreach ( $ids as $id ) {
			$path = self::vwv_path( $taxonomy, $id );
			if ( is_wp_error( $path ) ) {
				return $path;
			}
			foreach ( $path as $parent ) {
				$linked[ $parent ] = true;
			}
		}
		return array_keys( $linked );
	}

	/**
	 * Reads the exact native parent chain and rejects loops or changed terms.
	 *
	 * @since 1.0.0
	 * @param string $taxonomy Exact native taxonomy.
	 * @param int    $term Root of the checked path, or zero.
	 * @return array|WP_Error Exact IDs including the selected term.
	 */
	private static function vwv_path( string $taxonomy, int $term ): array|WP_Error {
		$seen = array();
		while ( $term ) {
			if ( isset( $seen[ $term ] ) || count( $seen ) >= 64 ) {
				return self::vwv_error();
			}
			$current = get_term( $term, $taxonomy );
			if ( ! $current instanceof WP_Term || $current->parent < 0 ) {
				return self::vwv_error();
			}
			$seen[ $term ] = true;
			$term          = $current->parent;
		}
		return array_keys( $seen );
	}

	/**
	 * Prevents a move from withdrawing an existing inherited access rule.
	 *
	 * @since 1.0.0
	 * @param string $taxonomy Exact native taxonomy.
	 * @param array  $before Previously effective term IDs.
	 * @param array  $after Proposed effective term IDs.
	 * @return true|WP_Error Allowed change or a private explanation.
	 */
	private static function vwv_preserve_rules( string $taxonomy, array $before, array $after ): true|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return self::vwv_error();
		}
		foreach ( array_diff( $before, $after ) as $term ) {
			if ( array_key_exists( substr( $taxonomy, 4 ) . ':' . $term, $state['policies'] ) ) {
				return new WP_Error( 'vwv_organization_policy', __( 'This change would remove an inherited access rule. Review the current access rules before moving this item.', 'vaultweave' ) );
			}
		}
		return true;
	}

	/**
	 * Returns a safe validation or stale-state explanation.
	 *
	 * @since 1.0.0
	 * @return WP_Error Private organization error.
	 */
	private static function vwv_error(): WP_Error {
		return new WP_Error( 'vwv_organization', __( 'File organization could not be saved. Reload the current categories and folders before trying again.', 'vaultweave' ) );
	}
}
