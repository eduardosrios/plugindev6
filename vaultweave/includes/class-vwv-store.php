<?php
/**
 * Typed shared persistence and lifecycle.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Provides the shared WordPress storage boundary.
 *
 * @since 1.0.0
 */
final class VWV_Store {

	/**
	 * Registers private resource types and organization.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		$args = array(
			'public'       => false,
			'show_ui'      => false,
			'show_in_rest' => false,
			'rewrite'      => false,
			'query_var'    => false,
			'supports'     => array( 'title', 'editor', 'author' ),
		);
		register_post_type( 'vwv_file', $args );
		register_post_type( 'vwv_link', $args );
		register_post_type( 'vwv_event', $args );
		register_post_type( 'vwv_job', $args );
		register_post_type( 'vwv_request', $args );
		register_post_type( 'vwv_lead', $args );
		register_post_type( 'vwv_template', $args );
		register_post_type( 'vwv_subscription', $args );
		register_post_type( 'vwv_system', $args );
		foreach ( array( 'category', 'folder', 'tag' ) as $kind ) {
			register_taxonomy(
				'vwv_' . $kind,
				'vwv_file',
				array(
					'public'       => false,
					'show_ui'      => false,
					'show_in_rest' => false,
					'hierarchical' => 'tag' !== $kind,
					'rewrite'      => false,
				)
			);
		}
	}

	/**
	 * Returns complete typed settings with safe defaults.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_settings() {
		$defaults = array(
			'logging_enabled'     => true,
			'ip_collection'       => 'anonymized',
			'retention_days'      => 30,
			'max_upload_mb'       => 64,
			'allowed_extensions'  => 'pdf,txt,csv,jpg,jpeg,png,gif,webp,avif,docx,xlsx,pptx,odt,ods,odp,zip,mp3,mp4',
			'denial_page'         => 0,
			'delete_on_uninstall' => false,
			'providers'           => array(),
			'auto_protect'        => false,
			'auto_types'          => array(),
			'auto_roles'          => array(),
		);
		$saved    = get_option( 'vwv_settings', array() );
		return array_merge( $defaults, is_array( $saved ) ? array_intersect_key( $saved, $defaults ) : array() );
	}

	/**
	 * Applies a recognized settings patch without clearing missing keys.
	 *
	 * Authorization belongs to the entry point invoking this internal service.
	 *
	 * @since 1.0.0
	 * @param array $patch Recognized settings to update.
	 * @return array|WP_Error
	 */
	public static function vwv_save_settings( array $patch ) {
		$settings = self::vwv_settings();
		foreach ( $patch as $key => $value ) {
			if ( ! array_key_exists( $key, $settings ) ) {
				return new WP_Error( 'vwv_setting', __( 'Unknown setting.', 'vaultweave' ) );
			}
			if ( is_bool( $settings[ $key ] ) ) {
				if ( ! is_bool( $value ) ) {
					return new WP_Error( 'vwv_setting_type', __( 'A switch must be on or off.', 'vaultweave' ) );
				}
			} elseif ( is_int( $settings[ $key ] ) ) {
				if ( ! is_int( $value ) || $value < 0 ) {
					return new WP_Error( 'vwv_setting_type', __( 'Enter a valid nonnegative number.', 'vaultweave' ) );
				}
			} elseif ( is_array( $settings[ $key ] ) ) {
				if ( ! is_array( $value ) ) {
					return new WP_Error( 'vwv_setting_type', __( 'Enter a valid list.', 'vaultweave' ) );
				}
			} elseif ( ! is_string( $value ) ) {
				return new WP_Error( 'vwv_setting_type', __( 'Enter valid text.', 'vaultweave' ) );
			}
			$settings[ $key ] = $value;
		}
		if ( ! in_array( $settings['ip_collection'], array( 'none', 'anonymized', 'full' ), true ) || $settings['retention_days'] > 3650 || $settings['max_upload_mb'] < 1 || $settings['max_upload_mb'] > 2048 ) {
			return new WP_Error( 'vwv_setting_range', __( 'A setting is outside its permitted range.', 'vaultweave' ) );
		}
		update_option( 'vwv_settings', $settings, false );
		return $settings;
	}

	/**
	 * Returns an internal file record, never a public view model.
	 *
	 * @since 1.0.0
	 * @param int $id File post ID.
	 * @return array|WP_Error
	 */
	public static function vwv_record( $id ) {
		$post   = get_post( $id );
		$record = get_post_meta( $id, '_vwv_record', true );
		if ( ! $post || 'vwv_file' !== $post->post_type || ! is_array( $record ) || 1 !== ( $record['schema'] ?? 0 ) ) {
			return new WP_Error( 'vwv_missing', __( 'The file is unavailable.', 'vaultweave' ) );
		}
		$record['id']          = (int) $post->ID;
		$record['owner']       = (int) $post->post_author;
		$record['title']       = $post->post_title;
		$record['description'] = $post->post_content;
		return $record;
	}

	/**
	 * Patches non-policy file metadata without resetting missing fields.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $patch Validated internal patch.
	 * @return array|WP_Error
	 */
	public static function vwv_save_record( $id, array $patch ) {
		$allowed = array( 'status', 'versions', 'current', 'attachment_id', 'source', 'fields', 'checkout', 'review', 'index', 'integrity', 'integration', 'members', 'template', 'view_only', 'stamp' );
		foreach ( $patch as $key => $value ) {
			if ( ! in_array( $key, $allowed, true ) ) {
				return new WP_Error( 'vwv_record_field', __( 'The file field cannot be changed here.', 'vaultweave' ) );
			}
		}
		for ( $attempt = 0; $attempt < 8; ++$attempt ) {
			wp_cache_delete( $id, 'post_meta' );
			$rows = get_post_meta( $id, '_vwv_record', false );
			if ( 'vwv_file' !== get_post_type( $id ) || 1 !== count( $rows ) || ! is_array( $rows[0] ) || 1 !== ( $rows[0]['schema'] ?? 0 ) ) {
				return new WP_Error( 'vwv_missing', __( 'The file record is unavailable.', 'vaultweave' ) );
			}
			$previous = $rows[0];
			$next     = array_merge( $previous, $patch );
			if ( $previous === $next || true === update_metadata( 'post', $id, '_vwv_record', $next, $previous ) ) {
				return self::vwv_record( $id );
			}
		}
		return new WP_Error( 'vwv_busy', __( 'The file changed concurrently. Please try again.', 'vaultweave' ) );
	}

	/**
	 * Appends a safe actual outcome without bearer secrets.
	 *
	 * @since 1.0.0
	 * @param array $data Event values.
	 * @return int|WP_Error
	 */
	public static function vwv_event( array $data ) {
		$settings = self::vwv_settings();
		if ( ! $settings['logging_enabled'] ) {
			return 0;
		}
		$allowed       = array( 'file', 'version', 'link', 'actor', 'recipient', 'outcome', 'reason', 'bytes', 'request_id', 'referrer', 'browser' );
		$event         = array_intersect_key( $data, array_flip( $allowed ) );
		$event['time'] = time();
		$id            = wp_insert_post(
			array(
				'post_type'   => 'vwv_event',
				'post_status' => 'private',
				'post_title'  => sanitize_key( $event['outcome'] ?? 'error' ),
				'post_author' => absint( $event['actor'] ?? 0 ),
			),
			true
		);
		if ( ! is_wp_error( $id ) ) {
			update_post_meta( $id, '_vwv_event', $event );
		}
		return $id;
	}

	/**
	 * Creates or returns a durable deduplicated job.
	 *
	 * @since 1.0.0
	 * @param string $type Job type.
	 * @param array  $payload Internal bounded values.
	 * @param string $deduplication_key Stable logical operation key.
	 * @return int|WP_Error
	 */
	public static function vwv_job( $type, array $payload, $deduplication_key ) {
		$key = hash( 'sha256', $type . ':' . $deduplication_key );
		$ids = get_posts(
			array(
				'post_type'      => 'vwv_job',
				'post_status'    => 'private',
				'posts_per_page' => 1,
				'fields'         => 'ids',
				'name'           => $key,
			)
		);
		if ( $ids ) {
			return (int) $ids[0];
		}
		$id = wp_insert_post(
			array(
				'post_type'   => 'vwv_job',
				'post_status' => 'private',
				'post_name'   => $key,
				'post_title'  => sanitize_key( $type ),
			),
			true
		);
		if ( ! is_wp_error( $id ) ) {
			update_post_meta(
				$id,
				'_vwv_job',
				array(
					'type'     => sanitize_key( $type ),
					'payload'  => $payload,
					'status'   => 'pending',
					'attempts' => 0,
					'due'      => time(),
				)
			);
		}
		return $id;
	}

	/**
	 * Returns the singleton admission record ID without creating during admission.
	 *
	 * @since 1.0.0
	 * @return int
	 */
	public static function vwv_system_id() {
		return absint( get_option( 'vwv_system_id', 0 ) );
	}

	/**
	 * Initializes owned state once, retaining existing customer data.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_activate() {
		self::vwv_register();
		$role = get_role( 'administrator' );
		if ( $role ) {
			foreach ( array( 'manage_vwv', 'upload_vwv', 'manage_own_vwv' ) as $capability ) {
				$role->add_cap( $capability );
			}
		}
		if ( ! self::vwv_system_id() ) {
			$id = wp_insert_post(
				array(
					'post_type'   => 'vwv_system',
					'post_status' => 'private',
					'post_title'  => 'VaultWeave admission',
				),
				true
			);
			if ( is_wp_error( $id ) ) {
				wp_die( esc_html__( 'VaultWeave could not initialize its protected admission state.', 'vaultweave' ) );
			}
			add_post_meta(
				$id,
				'_vwv_admission',
				array(
					'schema'   => 1,
					'revision' => 1,
					'policies' => array(),
					'grants'   => array(),
					'usage'    => array(),
					'sessions' => array(),
				),
				true
			);
			update_option( 'vwv_system_id', $id, false );
		}
		add_option( 'vwv_settings', self::vwv_settings(), '', false );
		if ( ! wp_next_scheduled( 'vwv_maintenance' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'vwv_maintenance' );
		}
	}

	/**
	 * Removes only owned scheduling, retaining files and server protection.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_deactivate() {
		wp_clear_scheduled_hook( 'vwv_maintenance' );
	}
}
