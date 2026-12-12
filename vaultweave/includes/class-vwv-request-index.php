<?php
/**
 * Builds the assigned-request index through the existing WordPress job queue.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Schedules only repeatable projections of existing private intake records.
 *
 * @since 1.0.0
 */
final class VWV_Request_Index {

	/**
	 * Attaches the private index to existing initialization and queue recovery.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_filter( 'vwv_request_index_ready', array( __CLASS__, 'vwv_ready' ) );
		add_action( 'admin_init', array( __CLASS__, 'vwv_start' ), 20 );
		add_action( 'vwv_jobs_tick', array( __CLASS__, 'vwv_collect' ), 30 );
		VWV_Jobs::vwv_register_handler( 'request_index_scan', array( __CLASS__, 'vwv_prepare_scan' ), array( __CLASS__, 'vwv_execute_scan' ), true );
		VWV_Jobs::vwv_register_handler( 'request_index_repair', array( __CLASS__, 'vwv_prepare_repair' ), array( __CLASS__, 'vwv_execute_repair' ), true );
	}

	/**
	 * Exposes readiness only for the exact stored initial scan plan.
	 *
	 * @since 1.0.0
	 * @return bool Whether the historical index has been established.
	 */
	public static function vwv_ready(): bool {
		$index = self::vwv_index( VWV_Admission::vwv_read() );
		return is_array( $index ) && $index['ready'];
	}

	/**
	 * Starts the index on the first genuine manager visit after installation.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_start() {
		if ( current_user_can( 'manage_vwv' ) && ! self::vwv_ready() ) {
			self::vwv_collect();
		}
	}

	/**
	 * Enqueues one bounded current scan through the owned queue cadence.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_collect() {
		if ( ! taxonomy_exists( 'vwv_request_recipient' ) || ( ! wp_doing_cron() && ! current_user_can( 'manage_vwv' ) && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) ) {
			return;
		}

		$index = self::vwv_index( VWV_Admission::vwv_read() );
		if ( null === $index ) {
			$now  = time();
			$plan = self::vwv_plan( 'initial', $now, $now - YEAR_IN_SECONDS - 2 * DAY_IN_SECONDS );
			if ( is_wp_error( $plan ) ) {
				return;
			}
			$saved = VWV_Admission::vwv_change(
				static function ( array $state ) use ( $plan ) {
					if ( ! array_key_exists( 'request_index', $state ) ) {
						$state['request_index'] = array(
							'plan'    => $plan,
							'cursor'  => 0,
							'ready'   => false,
							'covered' => 0,
						);
					}
					return $state;
				}
			);
			$index = self::vwv_index( $saved );
		}
		if ( ! is_array( $index ) ) {
			return;
		}
		if ( ! $index['ready'] ) {
			self::vwv_schedule_scan( $index['plan'], $index['cursor'] );
			return;
		}

		$covered = $index['covered'];
		$start   = intdiv( time(), HOUR_IN_SECONDS ) * HOUR_IN_SECONDS;
		if ( $start > $covered ) {
			$delta = self::vwv_plan( 'delta', $start, max( $start - YEAR_IN_SECONDS - 2 * DAY_IN_SECONDS, $covered - 2 * HOUR_IN_SECONDS ) );
			if ( ! is_wp_error( $delta ) ) {
				self::vwv_schedule_scan( $delta, 0 );
			}
		}
	}

	/**
	 * Freezes a live native private-request upper ID and date window.
	 *
	 * @since 1.0.0
	 * @param string $scope Initial or recurring projection.
	 * @param int    $started Fixed coverage time for this plan.
	 * @param int    $cutoff Earliest candidate date.
	 * @return array|WP_Error Exact immutable scan fields.
	 */
	private static function vwv_plan( string $scope, int $started, int $cutoff ) {
		global $wpdb;
		$query = new WP_Query(
			array(
				'post_type'        => 'vwv_request',
				'post_status'      => 'private',
				'posts_per_page'   => 1,
				'orderby'          => 'ID',
				'order'            => 'DESC',
				'fields'           => 'ids',
				'no_found_rows'    => true,
				'cache_results'    => false,
				'suppress_filters' => true,
			)
		);
		if ( '' !== $wpdb->last_error ) {
			return self::vwv_error();
		}
		return array(
			'scope'   => $scope,
			'started' => $started,
			'cutoff'  => $cutoff,
			'upper'   => (int) ( $query->posts[0] ?? 0 ),
		);
	}

	/**
	 * Checks exact bounded immutable queue input.
	 *
	 * @since 1.0.0
	 * @param array $payload Stored job payload.
	 * @return bool Whether the payload has the expected typed shape.
	 */
	private static function vwv_scan_input( array $payload ): bool {
		return array( 'scope', 'started', 'cutoff', 'upper', 'after' ) === array_keys( $payload )
			&& in_array( $payload['scope'], array( 'initial', 'delta' ), true )
			&& is_int( $payload['started'] ) && $payload['started'] > 0 && $payload['started'] <= time()
			&& is_int( $payload['cutoff'] ) && $payload['cutoff'] > 0 && $payload['cutoff'] <= $payload['started']
			&& is_int( $payload['upper'] ) && $payload['upper'] >= 0
			&& is_int( $payload['after'] ) && $payload['after'] >= 0 && $payload['after'] <= $payload['upper'];
	}

	/**
	 * Queues an exact scan slice, permitting repeatable retries on the next tick.
	 *
	 * @since 1.0.0
	 * @param array $plan Immutable window and upper bound.
	 * @param int   $after Last processed ID.
	 * @return int|WP_Error Canonical job, zero for a superseded slice, or error.
	 */
	private static function vwv_schedule_scan( array $plan, int $after ) {
		$payload = $plan + array( 'after' => $after );
		if ( ! self::vwv_scan_input( $payload ) ) {
			return self::vwv_error();
		}
		$key    = self::vwv_scan_queue_prefix( $payload );
		$bucket = intdiv( time(), 15 * MINUTE_IN_SECONDS );
		if ( 'initial' === $plan['scope'] ) {
			$bucket = self::vwv_initial_scan_bucket( $payload, $key, $bucket );
			if ( is_wp_error( $bucket ) || 0 === $bucket ) {
				return $bucket;
			}
		}
		return VWV_Store::vwv_job( 'request_index_scan', $payload, $key . $bucket );
	}

	/**
	 * Pins the current initial slice to one existing queue identity.
	 *
	 * Reserving the bucket before enqueue lets another request finish an
	 * interrupted enqueue with the same key. Settled errors retain their
	 * job history and can use a new bucket on the next scheduling interval.
	 *
	 * @since 1.0.0
	 * @param array  $payload Exact initial scan slice.
	 * @param string $key Existing Store key prefix for the slice.
	 * @param int    $bucket Current retry interval.
	 * @return int|WP_Error Pinned bucket, zero for a superseded slice, or error.
	 */
	private static function vwv_initial_scan_bucket( array $payload, string $key, int $bucket ) {
		$state = VWV_Admission::vwv_read();
		$index = self::vwv_index( $state );
		$plan  = array_slice( $payload, 0, 4, true );
		if ( ! is_array( $index ) ) {
			return self::vwv_error();
		}
		if ( $index['ready'] || $index['plan'] !== $plan || $index['cursor'] !== $payload['after'] ) {
			return 0;
		}

		$pinned = $index['scan_bucket'] ?? 0;
		if ( $pinned ) {
			$status = self::vwv_scan_job_status( $state, $payload, $key, $pinned );
			if ( is_wp_error( $status ) ) {
				return $status;
			}
			if ( $bucket <= $pinned || 'error' !== $status ) {
				return $pinned;
			}
		} elseif ( ! empty( $state['jobs'] ) ) {
			// Every legacy key for this immutable plan was created after it started.
			$first = max( 1, intdiv( $payload['started'], 15 * MINUTE_IN_SECONDS ) );
			for ( $legacy = $first; $legacy <= $bucket; ++$legacy ) {
				$status = self::vwv_scan_job_status( $state, $payload, $key, $legacy );
				if ( is_wp_error( $status ) ) {
					return $status;
				}
				if ( in_array( $status, array( 'pending', 'running', 'blocked', 'uncertain' ), true ) ) {
					$bucket = $legacy;
					break;
				}
			}
		}

		$saved = VWV_Admission::vwv_change(
			static function ( array $candidate ) use ( $index, $bucket ) {
				if ( self::vwv_index( $candidate ) !== $index ) {
					return new WP_Error( 'vwv_index_scan_changed' );
				}
				$candidate['request_index']['scan_bucket'] = $bucket;
				return $candidate;
			}
		);
		if ( is_wp_error( $saved ) && 'vwv_index_scan_changed' !== $saved->get_error_code() ) {
			return $saved;
		}
		$current = self::vwv_index( is_wp_error( $saved ) ? VWV_Admission::vwv_read() : $saved );
		if ( ! is_array( $current ) ) {
			return self::vwv_error();
		}
		if ( $current['ready'] || $current['plan'] !== $plan || $current['cursor'] !== $payload['after'] ) {
			return 0;
		}
		return $current['scan_bucket'] ?? self::vwv_error();
	}

	/**
	 * Encodes the existing Store prefix for an exact scan slice.
	 *
	 * @since 1.0.0
	 * @param array $payload Exact expected scan slice.
	 * @return string Store key prefix before the retry interval.
	 */
	private static function vwv_scan_queue_prefix( array $payload ): string {
		return 'request-index-v1:' . hash( 'sha256', implode( ':', $payload ) ) . ':';
	}

	/**
	 * Computes the canonical Admission key for the existing Store identity.
	 *
	 * @since 1.0.0
	 * @param string $key Existing Store key prefix for the slice.
	 * @param int    $bucket Retry interval.
	 * @return string Admission registry key.
	 */
	private static function vwv_scan_registry_key( string $key, int $bucket ): string {
		return hash( 'sha256', 'request_index_scan:' . $key . $bucket );
	}

	/**
	 * Reads a canonical job only when the exact queue key is registered.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param array  $payload Exact expected scan slice.
	 * @param string $key Existing Store key prefix for the slice.
	 * @param int    $bucket Bucket to look up.
	 * @return string|WP_Error Empty when a reservation has not queued its job yet.
	 */
	private static function vwv_scan_job_status( array $state, array $payload, string $key, int $bucket ) {
		$key = self::vwv_scan_registry_key( $key, $bucket );
		if ( ! isset( $state['jobs'][ $key ] ) ) {
			return '';
		}
		$status = VWV_Jobs::vwv_status( $state['jobs'][ $key ], 'request_index_scan', $payload );
		return is_wp_error( $status ) ? $status : $status['status'];
	}

	/**
	 * Prepares a scan without writing any index data.
	 *
	 * @since 1.0.0
	 * @param array $payload Saved immutable slice.
	 * @return array|WP_Error Validated slice or generic failure.
	 */
	public static function vwv_prepare_scan( array $payload ) {
		if ( ! self::vwv_scan_input( $payload ) || ! taxonomy_exists( 'vwv_request_recipient' ) ) {
			return self::vwv_error();
		}
		$plan  = array_slice( $payload, 0, 4, true );
		$index = self::vwv_index( VWV_Admission::vwv_read() );
		if ( ! is_array( $index ) || ( 'initial' === $plan['scope'] ? $index['plan'] !== $plan || $payload['after'] > $index['cursor'] : ! $index['ready'] ) ) {
			return self::vwv_error();
		}
		return $payload;
	}

	/**
	 * Completes one owned index batch after the existing durable effect claim.
	 *
	 * @since 1.0.0
	 * @param array $prepared Exact validated payload.
	 * @param array $payload Saved immutable slice.
	 * @param int   $id Actual job ID.
	 * @return true|WP_Error Batch settlement.
	 */
	public static function vwv_execute_scan( array $prepared, array $payload, int $id ) {
		$claim = static function () use ( $id, $payload ): bool {
			return VWV_Jobs::vwv_is_executing_identity( 'request_index_scan', $id, $payload );
		};
		if ( $prepared !== $payload || ! self::vwv_scan_input( $payload ) || ! $claim() ) {
			return self::vwv_error();
		}
		$plan    = array_slice( $payload, 0, 4, true );
		$initial = 'initial' === $plan['scope'];
		$state   = VWV_Admission::vwv_read();
		$index   = self::vwv_index( $state );
		if ( ! is_array( $index ) || ( $initial ? $index['plan'] !== $plan || $payload['after'] > $index['cursor'] : ! $index['ready'] ) ) {
			return self::vwv_error();
		}
		if ( $initial ? $index['ready'] || $payload['after'] < $index['cursor'] : $plan['started'] <= $index['covered'] ) {
			return $claim() ? true : self::vwv_error();
		}
		if ( $initial && isset( $index['scan_bucket'] ) ) {
			$key = self::vwv_scan_registry_key( self::vwv_scan_queue_prefix( $payload ), $index['scan_bucket'] );
			if ( ( $state['jobs'][ $key ] ?? null ) !== $id ) {
				return $claim() ? true : self::vwv_error();
			}
		}

		$after = $initial ? $index['cursor'] : $payload['after'];
		$batch = VWV_Access_UI::vwv_project_request_batch( $after, $plan['upper'], $plan['cutoff'], 32, $claim );
		if ( is_wp_error( $batch ) ) {
			return $batch;
		}
		foreach ( $batch['shells'] as $request ) {
			if ( ! $claim() ) {
				return self::vwv_error();
			}
			$repair = VWV_Store::vwv_job(
				'request_index_repair',
				array(
					'version' => 1,
					'request' => $request,
				),
				'request-index-v1:' . $request,
				time() + 2 * MINUTE_IN_SECONDS
			);
			if ( is_wp_error( $repair ) ) {
				return $repair;
			}
		}
		if ( ! $batch['complete'] && ( $batch['cursor'] <= $after || $batch['cursor'] > $plan['upper'] ) ) {
			return self::vwv_error();
		}

		if ( $initial || $batch['complete'] ) {
			$saved = self::vwv_settle( $plan, $batch, $claim );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
		}
		if ( ! $claim() ) {
			return self::vwv_error();
		}
		if ( ! $batch['complete'] ) {
			$next = self::vwv_schedule_scan( $plan, $batch['cursor'] );
			if ( is_wp_error( $next ) ) {
				return $next;
			}
		}
		return $claim() ? true : self::vwv_error();
	}

	/**
	 * Reads the optional typed scan state without creating it on a frontend request.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $state Current owned persistent state.
	 * @return array|WP_Error|null Valid index, unavailable, or absent on an upgrade.
	 */
	private static function vwv_index( $state ) {
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( ! array_key_exists( 'request_index', $state ) ) {
			return null;
		}
		$index = $state['request_index'];
		$keys  = array( 'plan', 'cursor', 'ready', 'covered' );
		if ( is_array( $index ) && array_key_exists( 'scan_bucket', $index ) ) {
			$keys[] = 'scan_bucket';
			if ( ! is_int( $index['scan_bucket'] ) || $index['scan_bucket'] < 1 ) {
				return self::vwv_error();
			}
		}
		if ( ! is_array( $index ) || array_keys( $index ) !== $keys
			|| ! is_array( $index['plan'] ) || 4 !== count( $index['plan'] )
			|| ! is_int( $index['cursor'] ) || ! is_bool( $index['ready'] ) || ! is_int( $index['covered'] )
			|| ! self::vwv_scan_input( $index['plan'] + array( 'after' => $index['cursor'] ) )
			|| 'initial' !== $index['plan']['scope'] ) {
			return self::vwv_error();
		}
		if ( $index['ready'] ? $index['covered'] < $index['plan']['started'] || $index['covered'] > time() : 0 !== $index['covered'] ) {
			return self::vwv_error();
		}
		return $index;
	}

	/**
	 * Commits monotonic progress for the exact plan through the existing state CAS.
	 *
	 * @since 1.0.0
	 * @param array    $plan Immutable scan window.
	 * @param array    $batch Verified cursor and completion marker.
	 * @param callable $claim Whether the exact job still owns projection.
	 * @return true|WP_Error Durable progress outcome.
	 */
	private static function vwv_settle( array $plan, array $batch, callable $claim ) {
		$result = VWV_Admission::vwv_change(
			static function ( array $state ) use ( $plan, $batch, $claim ) {
				$index = self::vwv_index( $state );
				if ( ! $claim() || ! is_array( $index ) ) {
					return self::vwv_error();
				}
				if ( 'initial' === $plan['scope'] ) {
					if ( $index['plan'] !== $plan ) {
						return self::vwv_error();
					}
					if ( $batch['complete'] ) {
						unset( $index['scan_bucket'] );
					}
					$index['cursor'] = max( $index['cursor'], $batch['cursor'] );
					$index['ready']  = $index['ready'] || $batch['complete'];
				}
				if ( $batch['complete'] ) {
					if ( ! $index['ready'] ) {
						return self::vwv_error();
					}
					$index['covered'] = max( $index['covered'], $plan['started'] );
				}
				$state['request_index'] = $index;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Prepares an exact one-request projection repair without changing records.
	 *
	 * @since 1.0.0
	 * @param array $payload Saved repair data.
	 * @return array|WP_Error Validated immutable repair request.
	 */
	public static function vwv_prepare_repair( array $payload ) {
		return array( 'version', 'request' ) === array_keys( $payload ) && 1 === $payload['version'] && is_int( $payload['request'] ) && $payload['request'] > 0 && taxonomy_exists( 'vwv_request_recipient' ) ? $payload : self::vwv_error();
	}

	/**
	 * Rechecks and repairs only one request under its exact live claim.
	 *
	 * @since 1.0.0
	 * @param array $prepared Exact validated repair data.
	 * @param array $payload Saved repair data.
	 * @param int   $id Actual job ID.
	 * @return true|WP_Error Repair result.
	 */
	public static function vwv_execute_repair( array $prepared, array $payload, int $id ) {
		$claim = static function () use ( $id, $payload ): bool {
			return VWV_Jobs::vwv_is_executing_identity( 'request_index_repair', $id, $payload );
		};
		if ( $prepared !== $payload || is_wp_error( self::vwv_prepare_repair( $payload ) ) || ! $claim() ) {
			return self::vwv_error();
		}
		$result = VWV_Access_UI::vwv_project_request( $payload['request'], $claim );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $claim() ? true : self::vwv_error();
	}

	/**
	 * Provides one customer-safe operation failure for the existing job status.
	 *
	 * @since 1.0.0
	 * @return WP_Error Generic current index failure.
	 */
	private static function vwv_error(): WP_Error {
		return new WP_Error( 'vwv_request_index', __( 'Assigned requests could not be indexed yet.', 'vaultweave' ) );
	}
}
