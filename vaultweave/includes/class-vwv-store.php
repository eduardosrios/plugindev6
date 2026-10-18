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
		$defaults = self::vwv_settings_defaults();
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
		if ( array_diff_key( $patch, self::vwv_settings_defaults() ) ) {
			return new WP_Error( 'vwv_setting', __( 'Unknown setting.', 'vaultweave' ) );
		}
		$settings = self::vwv_validate_settings( array_replace( $settings, $patch ) );
		if ( is_wp_error( $settings ) ) {
			return $settings;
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
	 * @param int    $due Optional. Initial native UTC due timestamp; zero means immediate. Maximum one year ahead.
	 * @return int|WP_Error
	 */
	public static function vwv_job( $type, array $payload, $deduplication_key, $due = 0 ) {
		$now = time();
		if ( ! is_string( $type ) || ! preg_match( '/^[a-z][a-z0-9_]{0,63}$/D', $type ) || ! is_string( $deduplication_key ) || '' === $deduplication_key || strlen( $deduplication_key ) > 512 || strlen( (string) wp_json_encode( $payload ) ) > 65536 || ! is_int( $due ) || $due < 0 || ( 0 !== $due && ( $due < $now || $due > $now + YEAR_IN_SECONDS ) ) ) {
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
			'due'      => 0 === $due ? $now : $due,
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
		wp_schedule_single_event( 0 === $due ? $now + 1 : max( $now + 1, $due ), 'vwv_job_wake', array( $id ) );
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

	/**
	 * Hashes logical publication identity without exporting private source paths.
	 *
	 * @since 1.0.0
	 * @param array $record Internal exact native record.
	 * @return string Logical result digest; it does not authorize file bytes.
	 */
	public static function vwv_notice_result( array $record ) {
		$version = $record['current'] ?? '';
		return hash( 'sha256', maybe_serialize( array( $record['id'] ?? 0, $version, $record['versions'][ $version ] ?? null, $record['fields'] ?? array() ) ) );
	}

	/**
	 * Verifies one signed immutable publication receipt against its native file.
	 *
	 * @since 1.0.0
	 * @param int   $file Actual native file ID.
	 * @param array $receipt Persisted operation receipt.
	 * @return bool Whether the actual producer signature and retained version match.
	 */
	public static function vwv_notice_receipt( $file, array $receipt ) {
		$signature = $receipt['signature'] ?? null;
		unset( $receipt['signature'], $receipt['ack'] );
		$record = self::vwv_record( $file );
		return ! is_wp_error( $record ) && 1 === ( $receipt['schema'] ?? null ) && ( $receipt['file'] ?? null ) === $file && is_string( $signature ) && hash_equals( hash_hmac( 'sha256', maybe_serialize( $receipt ), wp_salt( 'auth' ) ), $signature ) && is_string( $receipt['version'] ?? null ) && isset( $record['versions'][ $receipt['version'] ] ) && ( $receipt['manifest'] ?? null ) === hash( 'sha256', maybe_serialize( $record['versions'][ $receipt['version'] ] ) );
	}

	/**
	 * Publishes a real authorized record transition and its recoverable receipt.
	 *
	 * The transition remains pure and is retried by existing record CAS. Source
	 * authority is checked natively; neither callback true nor a browser claim
	 * establishes publication. Notice failure cannot undo already copied bytes.
	 *
	 * @since 1.0.0
	 * @param int      $file Actual native file ID.
	 * @param callable $transition Existing authorized pure record patch callback.
	 * @param array    $operation Kind/operation/first and optional native source proof.
	 * @return array|WP_Error Actual committed record or prepublication failure.
	 */
	public static function vwv_notice_record( $file, callable $transition, array $operation ) {
		if ( ! is_int( $file ) || $file < 1 || ! in_array( $operation['kind'] ?? null, array( 'upload', 'edit' ), true ) || ! is_string( $operation['operation'] ?? null ) || ! preg_match( '/^[a-zA-Z0-9_.:\-]{1,128}$/D', $operation['operation'] ) || ! is_bool( $operation['first'] ?? null ) ) {
			return new WP_Error( 'vwv_notice_source', __( 'The publication receipt is invalid.', 'vaultweave' ) );
		}
		$actor     = get_current_user_id();
		$retention = self::vwv_settings()['retention_days'] ?? 0;
		$saved     = self::vwv_mutate_record(
			$file,
			static function ( $record ) use ( $file, $actor, $transition, $operation, $retention ) {
				$source    = $operation['proof'] ?? null;
				$authority = is_object( $source ) && class_exists( 'VWV_Source_Runtime' ) ? VWV_Source_Runtime::vwv_import_authority( $source ) : false;
				$native    = $actor > 0 && get_current_user_id() === $actor && ( current_user_can( 'manage_vwv' ) || ( $record['owner'] === $actor && current_user_can( 'manage_own_vwv' ) ) || ( $record['owner'] === $actor && current_user_can( 'upload_vwv' ) && 'upload' === $operation['kind'] ) );
				if ( ! $native && ( ! is_object( $source ) || is_wp_error( $authority ) || false === $authority ) ) {
					return new WP_Error( 'vwv_notice_authority', __( 'The publication is no longer authorized.', 'vaultweave' ) );
				}
				$patch = $transition( $record );
				if ( is_wp_error( $patch ) || ! is_array( $patch ) ) {
					return is_wp_error( $patch ) ? $patch : new WP_Error( 'vwv_notice_source', __( 'The publication receipt is invalid.', 'vaultweave' ) );
				}
				$next = array_merge( $record, $patch );
				if ( 'protected' !== ( $next['status'] ?? null ) || ( self::vwv_notice_result( $next ) === self::vwv_notice_result( $record ) && 'protected' === ( $record['status'] ?? null ) ) ) {
					return $patch;
				}
				$version = $next['current'] ?? null;
				$entry   = is_string( $version ) ? ( $next['versions'][ $version ] ?? null ) : null;
				if ( ! is_array( $entry ) || ! is_array( $entry['members'] ?? null ) || ! $entry['members'] || count( $entry['members'] ) > 1000 ) {
					return new WP_Error( 'vwv_notice_source', __( 'The immutable publication definition is invalid.', 'vaultweave' ) );
				}
				foreach ( $entry['members'] as $member ) {
					if ( ! is_array( $member ) || ! VWV_Vault::vwv_valid_member( $member ) ) {
						return new WP_Error( 'vwv_notice_source', __( 'The immutable publication definition is invalid.', 'vaultweave' ) );
					}
				}
				$integration = $next['integration'] ?? array();
				$receipts    = $integration['notices'] ?? array(
					'operations' => array(),
					'first'      => null,
				);
				if ( ! is_array( $receipts ) || ! is_array( $receipts['operations'] ?? null ) || ! array_key_exists( 'first', $receipts ) ) {
					return new WP_Error( 'vwv_notice_capacity', __( 'Publication receipts need maintenance before another file change.', 'vaultweave' ) );
				}
				if ( is_int( $retention ) && $retention > 0 ) {
					$cutoff       = time() - $retention * DAY_IN_SECONDS;
					$notice_state = VWV_Admission::vwv_read();
					foreach ( $receipts['operations'] as $receipt_key => $old_receipt ) {
												$fact_key = hash( 'sha256', maybe_serialize( array( $old_receipt['kind'] ?? '', 'file', $file, $receipt_key, $old_receipt['result'] ?? '' ) ) );
						if ( ! is_wp_error( $notice_state ) && ! isset( $notice_state['workflows']['notices']['facts'][ $fact_key ] ) && $receipt_key !== $receipts['first'] && true === ( $old_receipt['ack'] ?? null ) && is_int( $old_receipt['time'] ?? null ) && $old_receipt['time'] < $cutoff ) {
							unset( $receipts['operations'][ $receipt_key ] );
						}
					}
				}
				$first = $operation['first'] && null === $receipts['first'];
				if ( $first && ! in_array( $record['status'] ?? null, array( 'pending', 'pending_review' ), true ) ) {
					return new WP_Error( 'vwv_notice_source', __( 'The first publication transition is invalid.', 'vaultweave' ) );
				}
				$result = self::vwv_notice_result( $next );
				$key    = hash( 'sha256', $file . ':' . $operation['kind'] . ':' . $operation['operation'] . ':' . $result );
				if ( ! isset( $receipts['operations'][ $key ] ) ) {
					if ( count( $receipts['operations'] ) >= 100 ) {
						return new WP_Error( 'vwv_notice_capacity', __( 'Publication receipts need maintenance before another file change.', 'vaultweave' ) );
					}
					$receipt                        = array(
						'schema'   => 1,
						'kind'     => $operation['kind'],
						'file'     => $file,
						'time'     => time(),
						'result'   => $result,
						'first'    => $first,
						'version'  => $version,
						'manifest' => hash( 'sha256', maybe_serialize( $entry ) ),
					);
					$receipt['signature']           = hash_hmac( 'sha256', maybe_serialize( $receipt ), wp_salt( 'auth' ) );
					$receipt['ack']                 = false;
					$receipts['operations'][ $key ] = $receipt;
				}
				if ( $first ) {
					$receipts['first'] = $key;
				}
				$integration['notices'] = $receipts;
				$patch['integration']   = $integration;
				return $patch;
			}
		);
		if ( ! is_wp_error( $saved ) && class_exists( 'VWV_Workflows' ) ) {
			foreach ( $saved['integration']['notices']['operations'] ?? array() as $key => $receipt ) {
				if ( false === ( $receipt['ack'] ?? null ) ) {
					VWV_Workflows::vwv_commit_record_event( $file, $key );
				}
			}
		}
		return $saved;
	}
	/**
	 * Returns the canonical defaults without reading saved state.
	 *
	 * @since 1.0.0
	 * @return array Complete settings defaults.
	 */
	public static function vwv_settings_defaults() {
		return array(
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
			'elementor_enabled'   => false,
		);
	}

	/**
	 * Validates a complete settings candidate without effects.
	 *
	 * @since 1.0.0
	 * @param array $settings Complete candidate including internal providers.
	 * @return array|WP_Error Valid settings or the offending recognized key.
	 */
	public static function vwv_validate_settings( array $settings ) {
		$defaults = self::vwv_settings_defaults();
		if ( count( $settings ) !== count( $defaults ) || array_diff_key( $settings, $defaults ) || array_diff_key( $defaults, $settings ) ) {
			return new WP_Error( 'vwv_setting', __( 'Unknown or missing setting.', 'vaultweave' ) );
		}
		foreach ( $defaults as $key => $default ) {
			$value = $settings[ $key ];
			$valid = gettype( $value ) === gettype( $default );
			if ( is_int( $default ) ) {
				$valid = $valid && $value >= 0;
			}
			if ( in_array( $key, array( 'auto_types', 'auto_roles' ), true ) && is_array( $value ) ) {
				$valid = $valid && array_is_list( $value );
				foreach ( $value as $item ) {
					$valid = $valid && is_string( $item );
				}
			}
			if ( 'ip_collection' === $key ) {
				$valid = $valid && in_array( $value, array( 'none', 'anonymized', 'full' ), true );
			} elseif ( 'retention_days' === $key ) {
				$valid = $valid && $value <= 3650;
			} elseif ( 'max_upload_mb' === $key ) {
				$valid = $valid && $value >= 1 && $value <= 2048;
			}
			if ( ! $valid ) {
				return new WP_Error( 'vwv_setting_value', __( 'A setting has an invalid type or is outside its permitted range.', 'vaultweave' ), array( 'field' => $key ) );
			}
		}
		return $settings;
	}
}
