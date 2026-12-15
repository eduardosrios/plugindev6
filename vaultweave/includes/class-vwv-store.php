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
		// VaultWeave handles file ownership and management in its own controllers.
		register_post_type(
			'vwv_file',
			$args + array(
				'capability_type' => array( 'vwv_file', 'vwv_files' ),
				'map_meta_cap'    => false,
			)
		);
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
	 * @param int           $id Existing protected file ID.
	 * @param callable      $callback Pure callback receiving the current internal record.
	 * @param callable|null $witness Optional native append CAS witness. Default null.
	 * @return array|WP_Error Updated internal record or a failed transition.
	 */
	public static function vwv_mutate_record( $id, callable $callback, ?callable $witness = null ) {
		$allowed = array( 'status', 'versions', 'current', 'attachment_id', 'source', 'fields', 'library_fields', 'checkout', 'review', 'index', 'integrity', 'integration', 'members', 'template', 'view_only', 'stamp' );
		for ( $attempt = 0; $attempt < 8; ++$attempt ) {
			wp_cache_delete( $id, 'post_meta' );
			if ( null !== $witness ) {
				wp_cache_delete( $id, 'posts' );
			}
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
			if ( array_key_exists( 'fields', $patch ) && ! array_key_exists( 'library_fields', $patch ) && is_array( $previous['library_fields'] ?? null ) ) {
				$patch['library_fields'] = self::vwv_retained_library_fields( $previous, $patch['fields'] );
			}
			$next = array_merge( $previous, $patch );
			if ( null === $witness ) {
				if ( $previous === $next || self::vwv_compare_metadata( $id, '_vwv_record', $next, $previous ) ) {
					return self::vwv_record( $id );
				}
				continue;
			}
			// The witness sees only this CAS candidate and its captured post identity.
			$computed = array_merge(
				$next,
				array(
					'id'          => (int) $post->ID,
					'owner'       => (int) $post->post_author,
					'title'       => $post->post_title,
					'description' => $post->post_content,
				)
			);
			try {
				$prepared = $witness( $record, $computed, false );
				if ( true !== $prepared ) {
					return is_wp_error( $prepared ) ? $prepared : new WP_Error( 'vwv_record_witness', __( 'The native append record changed.', 'vaultweave' ) );
				}
				if ( $previous === $next ) {
					return self::vwv_record( $id );
				}
				if ( self::vwv_compare_metadata( $id, '_vwv_record', $next, $previous ) ) {
					$committed = $witness( $record, $computed, true );
					if ( true !== $committed ) {
						return is_wp_error( $committed ) ? $committed : new WP_Error( 'vwv_record_witness', __( 'The native append record changed.', 'vaultweave' ) );
					}
					wp_cache_delete( $id, 'post_meta' );
					wp_cache_delete( $id, 'posts' );
					$actual = self::vwv_record( $id );
					return $actual === $computed ? $actual : new WP_Error( 'vwv_record_witness', __( 'The native append record changed.', 'vaultweave' ) );
				}
			} catch ( Throwable $exception ) {
				return new WP_Error( 'vwv_record_witness', __( 'The native append record changed.', 'vaultweave' ) );
			}
		}
		return new WP_Error( 'vwv_busy', __( 'The file changed concurrently. Please try again.', 'vaultweave' ) );
	}

	/**
	 * Retains only approvals whose exact field survives an ordinary record write.
	 *
	 * @since 1.0.0
	 * @param array $previous Previous internal record.
	 * @param mixed $fields Replacement private fields.
	 * @return array Retained approvals.
	 */
	private static function vwv_retained_library_fields( array $previous, mixed $fields ): array {
		$before = $previous['fields'] ?? array();
		if ( ! is_array( $before ) || ! is_array( $fields ) ) {
			return array();
		}
		$retained = array_intersect_key( $previous['library_fields'], $before, $fields );
		foreach ( array_keys( $retained ) as $key ) {
			$old = $before[ $key ];
			$new = $fields[ $key ];
			if ( $old !== $new || ( is_float( $old['value'] ?? null ) && pack( 'E', $old['value'] ) !== pack( 'E', $new['value'] ) ) ) {
				unset( $retained[ $key ] );
			}
		}
		return $retained;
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
		$proof   = $operation['proof'] ?? null;
		$witness = is_object( $proof ) && class_exists( 'VWV_Source_Runtime' ) ? VWV_Source_Runtime::vwv_append_witness( $proof, 'published' ) : null;
		if ( is_wp_error( $witness ) ) {
			return $witness;
		}
		$notices   = null;
		$committed = null === $witness ? null : static function ( array $before, array $after, bool $saved ) use ( $witness, &$notices ) {
			return $witness( $before, $after, $saved, array( 'notices' => $notices ) );
		};
		$actor     = get_current_user_id();
		$retention = self::vwv_settings()['retention_days'] ?? 0;
		$saved     = self::vwv_mutate_record(
			$file,
			static function ( $record ) use ( $file, $actor, $transition, $operation, $retention, &$notices ) {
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
				$notices                = $receipts;
				$integration['notices'] = $receipts;
				$patch['integration']   = $integration;
				return $patch;
			},
			$committed
		);
		if ( ! is_wp_error( $saved ) && class_exists( 'VWV_Workflows' ) ) {
			foreach ( $saved['integration']['notices']['operations'] ?? array() as $key => $receipt ) {
				if ( false === ( $receipt['ack'] ?? null ) ) {
					$ack = null === $witness ? null : VWV_Source_Runtime::vwv_append_witness( $proof, 'ack' );
					if ( is_wp_error( $ack ) ) {
						return $ack;
					}
					$observed = null === $ack ? null : static function ( array $before, array $after, bool $saved ) use ( $ack, $key ) {
						return $ack( $before, $after, $saved, array( 'operation' => $key ) );
					};
					$event    = VWV_Workflows::vwv_commit_record_event( $file, $key, $observed );
					if ( null !== $witness && is_wp_error( $event ) ) {
						return $event;
					}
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

	/**
	 * Observes every native publication and raw record without granting authority.
	 *
	 * The caller owns the live Source fence. Query bounds are refusal limits;
	 * neither a missing effect nor this observational array authorizes a retry.
	 *
	 * @since 1.0.0
	 * @param array $request Exact validated fourteen-field Runtime Imports request.
	 * @param float $deadline Original absolute microtime deadline, never renewed.
	 * @return array|WP_Error Complete typed inventory or an incomplete-state error.
	 */
	public static function vwv_import_publication_inventory( array $request, $deadline ) {
		set_error_handler(
			static function () {
				throw new RuntimeException( 'Incomplete publication observation.' );
			}
		);
		try {
			$keys = array( 'batch', 'index', 'operation', 'claim', 'fresh', 'actor', 'root', 'revision', 'row', 'review', 'source_metadata', 'sources', 'references', 'context' );
			if ( array_diff( array_keys( $request ), $keys ) || array_diff( $keys, array_keys( $request ) ) || ! is_string( $request['operation'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $request['operation'] ) || ! is_array( $request['context'] ) || ! is_array( $request['row'] ) || ! is_array( $request['review'] ) || ! self::vwv_import_inventory_time( $deadline ) ) {
				return self::vwv_import_inventory_error();
			}
			$before = self::vwv_import_inventory_snapshot( $request['operation'], $deadline );
			if ( is_wp_error( $before ) ) {
				return $before;
			}
			$posts = array();
			foreach ( $before['posts'] as $post ) {
				$id     = self::vwv_import_inventory_integer( $post['ID'], 1 );
				$author = self::vwv_import_inventory_integer( $post['post_author'], 0 );
				if ( false === $id || false === $author || isset( $posts[ $id ] ) || 'vwv_file' !== $post['post_type'] ) {
					return self::vwv_import_inventory_error();
				}
				foreach ( array( 'post_status', 'post_name', 'post_title', 'post_content' ) as $field ) {
					if ( ! is_string( $post[ $field ] ) ) {
						return self::vwv_import_inventory_error();
					}
				}
				$posts[ $id ] = array(
					'id'      => $id,
					'type'    => 'vwv_file',
					'status'  => $post['post_status'],
					'name'    => $post['post_name'],
					'author'  => $author,
					'title'   => $post['post_title'],
					'content' => $post['post_content'],
				);
			}
			$raw = array();
			foreach ( $before['metadata'] as $meta ) {
				$id = self::vwv_import_inventory_integer( $meta['post_id'], 1 );
				if ( false === $id || false === self::vwv_import_inventory_integer( $meta['meta_id'], 1 ) || '_vwv_record' !== $meta['meta_key'] || ! isset( $posts[ $id ] ) || isset( $raw[ $id ] ) || ! is_string( $meta['meta_value'] ) ) {
					return self::vwv_import_inventory_error();
				}
				$record = self::vwv_import_inventory_decode( $meta['meta_value'], $deadline );
				if ( is_wp_error( $record ) ) {
					return $record;
				}
				$raw[ $id ] = $record;
			}
			$inventory = array(
				'schema'    => 1,
				'operation' => $request['operation'],
				'records'   => array(),
				'selected'  => array(),
				'append'    => null,
			);
			$slug      = 'vwv-import-' . $request['operation'];
			foreach ( $posts as $id => $post ) {
				if ( ! isset( $raw[ $id ] ) || ! self::vwv_import_inventory_time( $deadline ) ) {
					return self::vwv_import_inventory_error();
				}
				$entry                  = array(
					'post'   => $post,
					'record' => $raw[ $id ],
				);
				$inventory['records'][] = $entry;
				$integration            = $raw[ $id ]['integration'] ?? array();
				if ( $post['name'] === $slug || str_starts_with( $post['name'], $slug . '-' ) || ( $integration['import']['operation'] ?? null ) === $request['operation'] || ( $integration['import_pending']['operation'] ?? null ) === $request['operation'] ) {
					$inventory['selected'][] = $id;
				}
				if ( ( array_key_exists( 'target', $request['context'] ) && array() !== $request['context']['target'] ) && ( $request['context']['target']['id'] ?? null ) === $id ) {
					$inventory['append'] = array(
						'target' => $request['context']['target'],
						'entry'  => $entry,
					);
				}
			}
			if ( ( array_key_exists( 'target', $request['context'] ) && array() !== $request['context']['target'] ) && ! self::vwv_import_inventory_append( $inventory['append'], $request, $deadline ) ) {
				return self::vwv_import_inventory_error();
			}
			$after = self::vwv_import_inventory_snapshot( $request['operation'], $deadline );
			return ! is_wp_error( $after ) && $before === $after && self::vwv_import_inventory_time( $deadline ) ? $inventory : self::vwv_import_inventory_error();
		} catch ( Throwable $error ) {
			return self::vwv_import_inventory_error();
		} finally {
			restore_error_handler();
		}
	}

	/**
	 * Reads complete ordered SQL pages, including orphan and duplicate metadata.
	 *
	 * @since 1.0.0
	 * @param string $operation Validated operation digest.
	 * @param float  $deadline Original absolute deadline.
	 * @return array|WP_Error Exact raw rows, capped by refusal rather than truncation.
	 */
	private static function vwv_import_inventory_snapshot( $operation, $deadline ) {
		global $wpdb;
		$result = array(
			'posts'    => array(),
			'metadata' => array(),
		);
		$bytes  = 0;
		$slug   = 'vwv-import-' . $operation;
		foreach ( array( 'posts', 'metadata' ) as $kind ) {
			for ( $offset = 0; $offset <= 5000; $offset += 16 ) {
				if ( ! self::vwv_import_inventory_time( $deadline ) ) {
					return self::vwv_import_inventory_error();
				}
				if ( 'posts' === $kind ) {
					$rows = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_type, post_status, post_name, post_author, CASE WHEN OCTET_LENGTH(post_title) <= 2097152 THEN post_title ELSE NULL END AS post_title, CASE WHEN OCTET_LENGTH(post_content) <= 2097152 THEN post_content ELSE NULL END AS post_content FROM {$wpdb->posts} WHERE post_type = %s OR post_name = %s OR post_name LIKE %s ORDER BY ID ASC LIMIT %d OFFSET %d", 'vwv_file', $slug, $wpdb->esc_like( $slug . '-' ) . '%', 16, $offset ), ARRAY_A );
				} else {
					$rows = $wpdb->get_results( $wpdb->prepare( "SELECT meta_id, post_id, meta_key, CASE WHEN OCTET_LENGTH(meta_value) <= 2097152 THEN meta_value ELSE NULL END AS meta_value FROM {$wpdb->postmeta} WHERE meta_key = %s ORDER BY meta_id ASC LIMIT %d OFFSET %d", '_vwv_record', 16, $offset ), ARRAY_A );
				}
				if ( '' !== $wpdb->last_error || ! is_array( $rows ) || ! array_is_list( $rows ) || count( $rows ) > 16 || ! self::vwv_import_inventory_time( $deadline ) ) {
					return self::vwv_import_inventory_error();
				}
				foreach ( $rows as $row ) {
					if ( ! is_array( $row ) || count( $result[ $kind ] ) >= 5000 ) {
						return self::vwv_import_inventory_error();
					}
					foreach ( $row as $value ) {
						if ( ! is_string( $value ) && ! is_int( $value ) ) {
							return self::vwv_import_inventory_error();
						}
						$bytes += strlen( (string) $value );
					}
					if ( $bytes > 16777216 ) {
						return self::vwv_import_inventory_error();
					}
					$result[ $kind ][] = $row;
				}
				if ( count( $rows ) < 16 ) {
					break;
				}
			}
		}
		return $result;
	}

	/**
	 * Decodes canonical native metadata with classes disabled and bounded trees.
	 *
	 * The sole caller runs inside the public inventory warning guard. Its catch
	 * returns the fixed failure; its finally restores the original caller handler.
	 *
	 * @since 1.0.0
	 * @param string $bytes Complete original serialized metadata.
	 * @param float  $deadline Original absolute deadline.
	 * @return array|WP_Error Full original record, without derived post fields.
	 */
	private static function vwv_import_inventory_decode( $bytes, $deadline ) {
		if ( strlen( $bytes ) > 2097152 || ! is_serialized( $bytes ) || ! self::vwv_import_inventory_time( $deadline ) ) {
			return self::vwv_import_inventory_error();
		}
		$value = unserialize(
			$bytes,
			array(
				'allowed_classes' => false,
				'max_depth'       => 64,
			)
		);
		$nodes = 0;
		return is_array( $value ) && self::vwv_import_inventory_tree( $value, $nodes, 0, $deadline ) && maybe_serialize( $value ) === $bytes && self::vwv_import_inventory_record( $value, 0 ) ? $value : self::vwv_import_inventory_error();
	}

	/**
	 * Rejects objects, recursive data, excessive depth and expired traversal.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native metadata subtree.
	 * @param int   $nodes Shared visited-node count.
	 * @param int   $depth Current array depth.
	 * @param float $deadline Original absolute deadline.
	 * @return bool Whether every leaf has a supported immutable PHP type.
	 */
	private static function vwv_import_inventory_tree( $value, &$nodes, $depth, $deadline ) {
		++$nodes;
		if ( $nodes > 100000 || $depth > 64 || ! self::vwv_import_inventory_time( $deadline ) ) {
			return false;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $child ) {
				if ( ! self::vwv_import_inventory_tree( $child, $nodes, $depth + 1, $deadline ) ) {
					return false;
				}
			}
			return true;
		}
		return null === $value || is_string( $value ) || is_int( $value ) || is_bool( $value ) || ( is_float( $value ) && is_finite( $value ) );
	}

	/**
	 * Validates native member identities and Source publication marker shapes.
	 *
	 * @since 1.0.0
	 * @param mixed $record Full raw native record or pending manifest.
	 * @param int   $depth Pending-manifest nesting depth; only one is supported.
	 * @return bool Whether all physical-reference fields are structurally sound.
	 */
	private static function vwv_import_inventory_record( $record, $depth ) {
		if ( ! is_array( $record ) || 1 !== ( $record['schema'] ?? null ) || ! is_string( $record['status'] ?? null ) || '' === $record['status'] || ! is_array( $record['versions'] ?? null ) || count( $record['versions'] ) > 2000 || ! is_string( $record['current'] ?? null ) || ( '' !== $record['current'] && ! isset( $record['versions'][ $record['current'] ] ) ) || ( array_key_exists( 'integration', $record ) && ! is_array( $record['integration'] ) ) ) {
			return false;
		}
		$empty_parent = array() === $record['versions'] && '' === $record['current'];
		if ( ( array_key_exists( 'attachment_id', $record ) ? ( ! is_int( $record['attachment_id'] ) || $record['attachment_id'] < 0 ) : ! $empty_parent ) || ( array_key_exists( 'fields', $record ) ? ! is_array( $record['fields'] ) : ! $empty_parent ) ) {
			return false;
		}
		foreach ( $record['versions'] as $id => $version ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{24}$/D', $id ) || ! is_array( $version ) || ( $version['id'] ?? null ) !== $id || ! is_int( $version['created'] ?? null ) || $version['created'] < 0 || ! is_string( $version['notes'] ?? null ) || ! is_array( $version['members'] ?? null ) || ! array_is_list( $version['members'] ) || ! $version['members'] || count( $version['members'] ) > 2000 ) {
				return false;
			}
			$ids = array();
			foreach ( $version['members'] as $member ) {
				if ( ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $id . '/' ) || isset( $ids[ $member['id'] ] ) ) {
					return false;
				}
				$ids[ $member['id'] ] = true;
			}
		}
		$integration = $record['integration'] ?? array();
		if ( array_key_exists( 'import', $integration ) ) {
			$receipt = $integration['import'];
			if ( ! is_array( $receipt ) || ! is_string( $receipt['operation'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $receipt['operation'] ) || ! is_string( $receipt['revision'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $receipt['revision'] ) || ! is_array( $receipt['review'] ?? null ) || ! is_array( $receipt['source_metadata'] ?? null ) || ! is_array( $receipt['versions'] ?? null ) || ! is_array( $receipt['members'] ?? null ) || ! is_bool( $receipt['complete'] ?? null ) ) {
				return false;
			}
			foreach ( $receipt['versions'] as $source => $native ) {
				if ( ! is_string( $source ) || ! is_string( $native ) || ! isset( $record['versions'][ $native ] ) || ! is_array( $receipt['members'][ $source ] ?? null ) ) {
					return false;
				}
				foreach ( $receipt['members'][ $source ] as $source_member => $native_member ) {
					if ( ! is_string( $source_member ) || ! is_string( $native_member ) || ! preg_match( '/^[a-f0-9]{24}$/D', $native_member ) ) {
						return false;
					}
				}
				$members = array_column( $record['versions'][ $native ]['members'], 'id' );
				if ( count( $receipt['members'][ $source ] ) !== count( $members ) || array_diff( $receipt['members'][ $source ], $members ) || count( array_unique( $receipt['members'][ $source ], SORT_REGULAR ) ) !== count( $members ) ) {
					return false;
				}
			}
			if ( array_diff_key( $receipt['members'], $receipt['versions'] ) || count( array_unique( $receipt['versions'], SORT_REGULAR ) ) !== count( $receipt['versions'] ) ) {
				return false;
			}
		}
		if ( array_key_exists( 'import_pending', $integration ) ) {
			$pending = $integration['import_pending'];
			if ( $depth > 0 || ! is_array( $pending ) || array_keys( $pending ) !== array( 'operation', 'claim', 'manifest' ) || ! is_string( $pending['operation'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $pending['operation'] ) || ! is_string( $pending['claim'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $pending['claim'] ) || ! self::vwv_import_inventory_record( $pending['manifest'], $depth + 1 ) || ( $pending['manifest']['integration']['import']['operation'] ?? null ) !== $pending['operation'] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Applies the original append target, policy and complete history predicates.
	 *
	 * @since 1.0.0
	 * @param mixed $append Explicit captured target entry, never a guessed target.
	 * @param array $request Original Runtime Imports request.
	 * @param float $deadline Original absolute deadline.
	 * @return bool Whether the complete existing append history still matches.
	 */
	private static function vwv_import_inventory_append( $append, array $request, $deadline ) {
		if ( ! is_array( $append ) || ! is_array( $append['target'] ) || ! is_array( $append['entry'] ) || ! self::vwv_import_inventory_time( $deadline ) ) {
			return false;
		}
		$target                = $append['target'];
		$post                  = $append['entry']['post'];
		$record                = $append['entry']['record'];
		$native                = $record;
		$native['id']          = $post['id'];
		$native['owner']       = $post['author'];
		$native['title']       = $post['title'];
		$native['description'] = $post['content'];
		$state                 = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || $target !== $request['context']['target'] || ( $target['id'] ?? null ) !== $post['id'] || ( $target['operation'] ?? null ) !== $request['operation'] || 'private' !== $post['status'] || 'protected' !== $record['status'] || $request['review'] || ( $target['expected_current'] ?? null ) !== $record['current'] || ( $target['expected_manifest_sha256'] ?? null ) !== VWV_Source_Runtime::vwv_digest( $native ) || ( $request['row']['owner'] ?? null ) !== $post['author'] || ( $request['row']['title'] ?? null ) !== $post['title'] || ( $request['row']['description'] ?? null ) !== $post['content'] || ( $request['row']['fields'] ?? null ) !== $record['fields'] || ( $state['policies'][ $post['id'] ] ?? null ) !== ( $request['row']['policy']['file'] ?? null ) || 'document' !== ( $request['row']['kind'] ?? null ) || ! empty( $record['checkout'] ) || ! empty( $record['integration']['import_pending'] ) || ! is_array( $target['versions'] ?? null ) || ! is_array( $target['members'] ?? null ) || ! is_array( $request['row']['versions'] ?? null ) ) {
			return false;
		}
		$history = array();
		$new     = 0;
		foreach ( $request['row']['versions'] as $version ) {
			$key = $version['key'] ?? null;
			if ( ! is_string( $key ) || ! is_array( $version['members'] ?? null ) || ! self::vwv_import_inventory_time( $deadline ) ) {
				return false;
			}
			if ( ! array_key_exists( $key, $target['versions'] ) ) {
				++$new;
				if ( ( $target['source_generation'] ?? null ) !== $key || $request['row']['current'] !== $key ) {
					return false;
				}
				continue;
			}
			$id = $target['versions'][ $key ];
			if ( ! is_string( $id ) || isset( $history[ $id ] ) || ! isset( $record['versions'][ $id ] ) || ! is_array( $target['members'][ $key ] ?? null ) ) {
				return false;
			}
			$stored = $record['versions'][ $id ];
			if ( ( $version['created'] ?? null ) !== $stored['created'] || ( $version['notes'] ?? null ) !== $stored['notes'] || count( $version['members'] ) !== count( $stored['members'] ) || count( $target['members'][ $key ] ) !== count( $stored['members'] ) ) {
				return false;
			}
			foreach ( $version['members'] as $index => $member ) {
				$prior = $stored['members'][ $index ];
				if ( ! is_string( $member['key'] ?? null ) || ( $target['members'][ $key ][ $member['key'] ] ?? null ) !== $prior['id'] || array( $member['name'] ?? null, $member['mime'] ?? null, $member['size'] ?? null, $member['sha256'] ?? null ) !== array( $prior['name'], $prior['mime'], $prior['size'], $prior['sha256'] ) ) {
					return false;
				}
			}
			$history[ $id ] = true;
		}
		return 1 === $new && count( $history ) === count( $record['versions'] ) && count( $target['versions'] ) === count( $history ) && ! array_diff_key( $target['members'], $target['versions'] ) && self::vwv_import_inventory_time( $deadline );
	}

	/**
	 * Converts only canonical database decimal integers within the host range.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native SQL integer representation.
	 * @param int   $minimum Inclusive lower bound.
	 * @return int|false Exact integer or unsupported representation.
	 */
	private static function vwv_import_inventory_integer( $value, $minimum ) {
		if ( is_int( $value ) ) {
			return $value >= $minimum ? $value : false;
		}
		if ( ! is_string( $value ) || ! preg_match( '/^(?:0|[1-9][0-9]*)$/D', $value ) ) {
			return false;
		}
		return filter_var( $value, FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => $minimum ) ) );
	}

	/**
	 * Checks the caller's unchanged finite absolute time boundary.
	 *
	 * @since 1.0.0
	 * @param mixed $deadline Original absolute microtime value.
	 * @return bool Whether bounded observation may continue.
	 */
	private static function vwv_import_inventory_time( $deadline ) {
		return ( is_float( $deadline ) || is_int( $deadline ) ) && is_finite( (float) $deadline ) && microtime( true ) < $deadline;
	}

	/**
	 * Creates a fixed error without exporting private records or SQL diagnostics.
	 *
	 * @since 1.0.0
	 * @return WP_Error Native publication state could not be completely observed.
	 */
	private static function vwv_import_inventory_error() {
		return new WP_Error( 'vwv_import_inventory_unknown', __( 'The complete publication history could not be verified. Existing files and recovery history were retained.', 'vaultweave' ) );
	}
}
