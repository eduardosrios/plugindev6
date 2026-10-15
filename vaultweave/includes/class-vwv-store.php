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
	 * Updates one existing owned metadata value without implicit row creation.
	 *
	 * WordPress may otherwise add a missing key despite a previous-value check.
	 * The request-local guard applies only to this exact object and key. Initial
	 * creation remains an explicit, separately authorized add operation.
	 *
	 * @since 1.0.0
	 * @param int    $id Existing post ID.
	 * @param string $key Plugin-owned private metadata key.
	 * @param array  $next Complete next value.
	 * @param array  $previous Exact nonempty prior value.
	 * @return bool Whether the exact existing value was updated.
	 */
	public static function vwv_compare_metadata( $id, $key, array $next, array $previous ) {
		if ( ! is_int( $id ) || $id < 1 || ! is_string( $key ) || ! preg_match( '/^_vwv_[a-z_]{1,64}$/D', $key ) || ! $previous ) {
			return false;
		}
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, $key, false );
		if ( 1 !== count( $rows ) || $rows[0] !== $previous ) {
			return false;
		}
		$guard = static function ( $check, $object_id, $name ) use ( $id, $key ) {
			return $id === $object_id && $key === $name ? false : $check;
		};
		add_filter( 'add_post_metadata', $guard, PHP_INT_MAX, 3 );
		try {
			return true === update_metadata( 'post', $id, $key, wp_slash( $next ), $previous );
		} finally {
			remove_filter( 'add_post_metadata', $guard, PHP_INT_MAX );
		}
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
		return self::vwv_mutate_record(
			$id,
			static function () use ( $patch ) {
				return $patch;
			}
		);
	}

	/**
	 * Derives a metadata patch from the exact current conditional-update candidate.
	 *
	 * Callbacks may run again and must not copy bytes, send messages or invoke
	 * external services. Returned patches preserve every omitted metadata field.
	 *
	 * @since 1.0.0
	 * @param int      $id Existing protected file ID.
	 * @param callable $callback Pure callback receiving the current internal record.
	 * @return array|WP_Error Updated internal record or a failed transition.
	 */
	public static function vwv_mutate_record( $id, callable $callback ) {
		$allowed = array( 'status', 'versions', 'current', 'attachment_id', 'source', 'fields', 'checkout', 'review', 'index', 'integrity', 'integration', 'members', 'template', 'view_only', 'stamp' );
		for ( $attempt = 0; $attempt < 8; ++$attempt ) {
			wp_cache_delete( $id, 'post_meta' );
			$rows = get_post_meta( $id, '_vwv_record', false );
			$post = get_post( $id );
			if ( ! $post || 'vwv_file' !== $post->post_type || 1 !== count( $rows ) || ! is_array( $rows[0] ) || 1 !== ( $rows[0]['schema'] ?? 0 ) ) {
				return new WP_Error( 'vwv_missing', __( 'The file record is unavailable.', 'vaultweave' ) );
			}
			$previous = $rows[0];
			$record   = array_merge(
				$previous,
				array(
					'id'          => (int) $post->ID,
					'owner'       => (int) $post->post_author,
					'title'       => $post->post_title,
					'description' => $post->post_content,
				)
			);
			try {
				$patch = $callback( $record );
			} catch ( Throwable $exception ) {
				return new WP_Error( 'vwv_record_callback', __( 'The file transition could not be prepared.', 'vaultweave' ) );
			}
			if ( is_wp_error( $patch ) ) {
				return $patch;
			}
			if ( ! is_array( $patch ) || array_diff( array_keys( $patch ), $allowed ) ) {
				return new WP_Error( 'vwv_record_field', __( 'The file field cannot be changed here.', 'vaultweave' ) );
			}
			$next = array_merge( $previous, $patch );
			if ( $previous === $next || self::vwv_compare_metadata( $id, '_vwv_record', $next, $previous ) ) {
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
		$server = array();
		foreach ( array(
			'ip'       => 'REMOTE_ADDR',
			'browser'  => 'HTTP_USER_AGENT',
			'referrer' => 'HTTP_REFERER',
		) as $key => $header ) {
			$server[ $key ] = isset( $_SERVER[ $header ] ) && is_string( $_SERVER[ $header ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) : '';
		}
		$event = VWV_Reports::vwv_prepare_event( $data, $server );
		if ( false === $event ) {
			return 0;
		}
		if ( is_wp_error( $event ) ) {
			return $event;
		}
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
			update_post_meta( $id, '_vwv_event', wp_slash( $event ) );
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
		if ( ! is_string( $type ) || ! preg_match( '/^[a-z][a-z0-9_]{0,63}$/D', $type ) || ! is_string( $deduplication_key ) || '' === $deduplication_key || strlen( $deduplication_key ) > 512 || strlen( (string) wp_json_encode( $payload ) ) > 65536 ) {
			return new WP_Error( 'vwv_job_input', __( 'The background operation is invalid or too large.', 'vaultweave' ) );
		}
		$key   = hash( 'sha256', $type . ':' . $deduplication_key );
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( isset( $state['jobs'][ $key ] ) ) {
			$id = $state['jobs'][ $key ];
			return is_int( $id ) && 'vwv_job' === get_post_type( $id ) ? $id : new WP_Error( 'vwv_job_state', __( 'The saved operation needs recovery.', 'vaultweave' ) );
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
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$job = array(
			'type'     => $type,
			'payload'  => $payload,
			'key'      => $key,
			'status'   => 'pending',
			'attempts' => 0,
			'due'      => time(),
		);
		if ( ! add_post_meta( $id, '_vwv_job', wp_slash( $job ), true ) ) {
			return new WP_Error( 'vwv_job_save', __( 'The background operation could not be saved.', 'vaultweave' ) );
		}
		$accepted = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $key, $id ) {
				if ( isset( $candidate['jobs'] ) && ! is_array( $candidate['jobs'] ) ) {
					return new WP_Error( 'vwv_job_state', __( 'The operation registry needs recovery.', 'vaultweave' ) );
				}
				if ( ! isset( $candidate['jobs'][ $key ] ) ) {
					$candidate['jobs'][ $key ] = $id;
				}
				return $candidate;
			}
		);
		if ( is_wp_error( $accepted ) || $accepted['jobs'][ $key ] !== $id ) {
			$job['status'] = is_wp_error( $accepted ) ? 'error' : 'superseded';
			update_post_meta( $id, '_vwv_job', wp_slash( $job ) );
			return is_wp_error( $accepted ) ? $accepted : (int) $accepted['jobs'][ $key ];
		}
		wp_schedule_single_event( time() + 1, 'vwv_job_wake', array( $id ) );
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
		VWV_Maintenance::vwv_schedule();
	}

	/**
	 * Removes only owned scheduling, retaining files and server protection.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_deactivate() {
		wp_clear_scheduled_hook( 'vwv_maintenance' );
		wp_clear_scheduled_hook( 'vwv_jobs_tick' );
		wp_unschedule_hook( 'vwv_job_wake' );
	}
}
