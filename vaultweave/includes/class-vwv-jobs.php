<?php
/**
 * Bounded, conditionally claimed background operations.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Executes only canonical jobs with explicit server-registered handlers.
 *
 * @since 1.0.0
 */
final class VWV_Jobs {

	/**
	 * Trusted request-local handlers; never populated from browser input.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_handlers = array();

	/**
	 * Actual request-local effect claims, never supplied by a caller.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_executing = array();

	/**
	 * Proves that this request is executing the current claimed operation type.
	 *
	 * @since 1.0.0
	 * @param string $type Exact trusted handler type.
	 * @return bool Whether the live effect claim still belongs to this worker.
	 */
	public static function vwv_is_executing( $type ) {
		if ( ! is_string( $type ) || ! self::$vwv_executing ) {
			return false;
		}
		$active = end( self::$vwv_executing );
		if ( $active['type'] !== $type ) {
			return false;
		}
		$job = self::vwv_read( $active['id'] );
		return ! is_wp_error( $job ) && 'running' === $job['status'] && 'effect' === ( $job['phase'] ?? '' ) && ( $job['claim'] ?? '' ) === $active['claim'] && ( $job['lease'] ?? 0 ) > time();
	}

	/**
	 * Verifies the exact current worker, immutable input and live effect claim.
	 *
	 * @since 1.0.0
	 * @param string $type Exact trusted handler type.
	 * @param int    $id Canonical job ID.
	 * @param array  $payload Exact immutable operation input.
	 * @return bool Whether this request still owns that precise operation.
	 */
	public static function vwv_is_executing_identity( $type, $id, array $payload ) {
		if ( ! is_string( $type ) || ! is_int( $id ) || $id < 1 || ! self::$vwv_executing ) {
			return false;
		}
		$active = end( self::$vwv_executing );
		if ( $active['id'] !== $id || $active['type'] !== $type || ! self::vwv_is_executing( $type ) ) {
			return false;
		}
		$job = self::vwv_read( $id );
		return ! is_wp_error( $job ) && $job['type'] === $type && $job['payload'] === $payload && ( $job['claim'] ?? '' ) === $active['claim'] && 'running' === $job['status'] && 'effect' === ( $job['phase'] ?? '' ) && ( $job['lease'] ?? 0 ) > time();
	}

	/**
	 * Attaches owned recurring execution without changing existing schedules.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'vwv_jobs_tick', array( __CLASS__, 'vwv_tick' ) );
		add_action( 'vwv_job_wake', array( __CLASS__, 'vwv_run' ) );
		if ( is_callable( array( 'VWV_Documents', 'vwv_register_index_jobs' ) ) ) {
			VWV_Documents::vwv_register_index_jobs();
		}
	}

	/**
	 * Registers a trusted PHP handler and its actual retry semantics.
	 *
	 * Preparation must recheck current source/recipient/configuration and return
	 * private request-local data. It must not perform non-idempotent effects.
	 * Execution receives that data once after its durable effect marker exists.
	 *
	 * @since 1.0.0
	 * @param string        $type Existing canonical job type.
	 * @param callable      $prepare Current-state preparation callback.
	 * @param callable      $execute Actual effect callback.
	 * @param bool          $idempotent Whether replay is demonstrably safe. Default false.
	 * @param callable|null $dispatch   Optional pure request-local eligibility check.
	 * @return true|WP_Error Registration result.
	 */
	public static function vwv_register_handler( $type, callable $prepare, callable $execute, $idempotent = false, ?callable $dispatch = null ) {
		if ( ! is_string( $type ) || ! preg_match( '/^[a-z][a-z0-9_]{0,63}$/D', $type ) || ! is_bool( $idempotent ) || isset( self::$vwv_handlers[ $type ] ) ) {
			return new WP_Error( 'vwv_job_handler', __( 'The operation handler is invalid or already registered.', 'vaultweave' ) );
		}
		self::$vwv_handlers[ $type ] = array(
			'prepare'    => $prepare,
			'execute'    => $execute,
			'idempotent' => $idempotent,
			'dispatch'   => $dispatch,
		);
		return true;
	}

	/**
	 * Checks optional request-local dispatch eligibility without changing durable state.
	 *
	 * @since 1.0.0
	 * @param array $job Exact validated job.
	 * @param int   $id  Canonical job ID.
	 * @return bool Whether this request may claim the job.
	 */
	private static function vwv_dispatchable( array $job, int $id ): bool {
		$dispatch = self::$vwv_handlers[ $job['type'] ]['dispatch'] ?? null;
		return null === $dispatch || true === $dispatch( $job['payload'], $id );
	}

	/**
	 * Returns current safe job status to the actual trusted executor.
	 *
	 * @since 1.0.0
	 * @param int    $id Canonical job ID.
	 * @param string $type Optional. Expected exact internal type. Default empty.
	 * @param array  $payload Optional. Exact immutable input when type is supplied.
	 * @param bool   $readiness Whether to include the current timing readiness.
	 * @return array|WP_Error Safe state without immutable private payload.
	 */
	public static function vwv_status( $id, $type = '', array $payload = array(), bool $readiness = false ) {
		if ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return new WP_Error( 'vwv_job_forbidden', __( 'You cannot inspect background operations.', 'vaultweave' ) );
		}
		$job = self::vwv_read( $id );
		if ( ! is_wp_error( $job ) && '' !== $type && ( $job['type'] !== $type || $job['payload'] !== $payload ) ) {
			return new WP_Error( 'vwv_job_identity', __( 'The saved operation does not match its expected input.', 'vaultweave' ) );
		}
		if ( is_wp_error( $job ) ) {
			return $job;
		}
		$result = array(
			'status'   => $job['status'],
			'attempts' => $job['attempts'],
			'due'      => $job['due'],
			'message'  => $job['message'] ?? '',
		);
		if ( $readiness ) {
			$now               = time();
			$result['due_now'] = $job['due'] <= $now && ( 'pending' === $job['status'] || ( 'running' === $job['status'] && is_int( $job['lease'] ?? null ) && $job['lease'] > 0 && $job['lease'] <= $now && is_string( $job['claim'] ?? null ) && preg_match( '/^[a-f0-9]{32}$/D', $job['claim'] ) && in_array( $job['phase'] ?? '', array( 'prepared', 'effect' ), true ) ) );
		}
		return $result;
	}

	/**
	 * Finds completed folder-pull continuation pointers that can be discarded.
	 *
	 * @since 1.0.0
	 * @param array $continuations Saved continuation cycles keyed by native job ID.
	 * @return int[] Exact completed job IDs, up to one bounded batch.
	 */
	public static function vwv_completed_source_continuations( array $continuations ): array {
		update_meta_cache( 'post', array_keys( $continuations ) );
		$completed = array();
		foreach ( $continuations as $id => $cycle ) {
			$hint = get_post_meta( $id, '_vwv_job', true );
			if ( ! is_array( $hint ) || 'complete' !== ( $hint['status'] ?? null ) || 'source_import' !== ( $hint['type'] ?? null ) ) {
				continue;
			}
			$job = self::vwv_read( $id );
			if ( is_wp_error( $job ) || 'complete' !== $job['status'] || 'source_import' !== $job['type'] ) {
				continue;
			}
			$payload = $job['payload'];
			if ( isset( $payload['kind'] ) || 'imports' !== ( $payload['engine'] ?? null ) || ! is_string( $payload['batch'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $payload['batch'] ) ) {
				continue;
			}
			$payload['batch'] = '';
			if ( $payload === $cycle ) {
				$completed[] = $id;
				if ( count( $completed ) >= 16 ) {
					break;
				}
			}
		}
		return $completed;
	}

	/**
	 * Reads one exact job only if the authoritative registry still owns it.
	 *
	 * @since 1.0.0
	 * @param int $id Internal job post ID.
	 * @return array|WP_Error Private job or closed corruption/ownership failure.
	 */
	private static function vwv_read( $id ) {
		if ( ! is_int( $id ) || $id < 1 ) {
			return new WP_Error( 'vwv_job_record', __( 'The background operation needs recovery.', 'vaultweave' ) );
		}
		$state = VWV_Admission::vwv_read();
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, '_vwv_job', false );
		if ( is_wp_error( $state ) || ! is_int( $id ) || $id < 1 || 'vwv_job' !== get_post_type( $id ) || 1 !== count( $rows ) || ! is_array( $rows[0] ) ) {
			return new WP_Error( 'vwv_job_record', __( 'The background operation needs recovery.', 'vaultweave' ) );
		}
		$job = $rows[0];
		if ( ! is_string( $job['key'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $job['key'] ) || ( $state['jobs'][ $job['key'] ] ?? null ) !== $id || ! is_string( $job['type'] ?? null ) || ! preg_match( '/^[a-z][a-z0-9_]{0,63}$/D', $job['type'] ) || ! is_array( $job['payload'] ?? null ) || ! is_int( $job['attempts'] ?? null ) || $job['attempts'] < 0 || ! is_int( $job['due'] ?? null ) || ! in_array( $job['status'] ?? '', array( 'pending', 'running', 'complete', 'error', 'uncertain', 'blocked' ), true ) ) {
			return new WP_Error( 'vwv_job_record', __( 'The background operation needs recovery.', 'vaultweave' ) );
		}
		return $job;
	}

	/**
	 * Applies a pure exact-value transition without losing another worker's claim.
	 *
	 * @since 1.0.0
	 * @param int      $id Canonical job ID.
	 * @param callable $callback Pure transition returning the complete job value.
	 * @return array|WP_Error Accepted job or conflict.
	 */
	private static function vwv_change( $id, callable $callback ) {
		for ( $attempt = 0; $attempt < 8; ++$attempt ) {
			$previous = self::vwv_read( $id );
			if ( is_wp_error( $previous ) ) {
				return $previous;
			}
			$next = $callback( $previous );
			if ( is_wp_error( $next ) ) {
				return $next;
			}
			if ( ! is_array( $next ) || $next['key'] !== $previous['key'] || $next['type'] !== $previous['type'] || $next['payload'] !== $previous['payload'] ) {
				return new WP_Error( 'vwv_job_transition', __( 'The operation transition was rejected.', 'vaultweave' ) );
			}
			if ( $next === $previous || VWV_Store::vwv_compare_metadata( $id, '_vwv_job', $next, $previous ) ) {
				return $next;
			}
		}
		return new WP_Error( 'vwv_job_busy', __( 'Another worker changed this operation.', 'vaultweave' ) );
	}

	/**
	 * Executes one due job under an exclusive durable claim.
	 *
	 * Expired effect claims are never automatically replayed unless the trusted
	 * handler explicitly guarantees idempotence. SMTP acceptance is not delivery.
	 *
	 * @since 1.0.0
	 * @param int $id Canonical job ID.
	 * @return array|WP_Error Safe outcome without payload or handler secrets.
	 */
	public static function vwv_run( $id ) {
		if ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return new WP_Error( 'vwv_job_forbidden', __( 'You cannot run background operations.', 'vaultweave' ) );
		}
		$token = bin2hex( random_bytes( 16 ) );
		$job   = self::vwv_change(
			$id,
			static function ( $candidate ) use ( $id, $token ) {
				if ( ! self::vwv_dispatchable( $candidate, $id ) ) {
					return new WP_Error( 'vwv_job_deferred', __( 'This operation is waiting for its authorized requester.', 'vaultweave' ) );
				}
				if ( 'complete' === $candidate['status'] || in_array( $candidate['status'], array( 'error', 'uncertain' ), true ) || $candidate['due'] > time() ) {
					return new WP_Error( 'vwv_job_not_due', __( 'This operation is complete, waiting or needs explicit review.', 'vaultweave' ) );
				}
				$handler = self::$vwv_handlers[ $candidate['type'] ] ?? null;
				if ( 'running' === $candidate['status'] ) {
					if ( ! is_string( $candidate['claim'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $candidate['claim'] ) || ! is_int( $candidate['lease'] ?? null ) || $candidate['lease'] < 1 || ! in_array( $candidate['phase'] ?? '', array( 'prepared', 'effect' ), true ) || $candidate['lease'] > time() ) {
						return new WP_Error( 'vwv_job_claimed', __( 'This operation already has an active worker or needs recovery.', 'vaultweave' ) );
					}
					if ( 'effect' === $candidate['phase'] && ( ! $handler || ! $handler['idempotent'] ) ) {
						$candidate['status']  = 'uncertain';
						$candidate['message'] = __( 'The previous worker stopped after starting an effect. Verify its result before retrying.', 'vaultweave' );
						return $candidate;
					}
				}
				if ( ! $handler ) {
					$candidate['status']  = 'blocked';
					$candidate['due']     = time() + HOUR_IN_SECONDS;
					$candidate['message'] = __( 'The required operation handler is unavailable.', 'vaultweave' );
					return $candidate;
				}
				if ( $candidate['attempts'] >= 1000 ) {
					return new WP_Error( 'vwv_job_attempts', __( 'This operation needs administrative recovery.', 'vaultweave' ) );
				}
				$candidate['status']  = 'running';
				$candidate['phase']   = 'prepared';
				$candidate['claim']   = $token;
				$candidate['lease']   = time() + 120;
				$candidate['message'] = '';
				++$candidate['attempts'];
				return $candidate;
			}
		);
		if ( is_wp_error( $job ) ) {
			return $job;
		}
		if ( 'running' !== $job['status'] || ( $job['claim'] ?? '' ) !== $token ) {
			return array( 'status' => $job['status'] );
		}
		$handler = self::$vwv_handlers[ $job['type'] ];
		try {
			$prepared = call_user_func( $handler['prepare'], $job['payload'], $id );
		} catch ( Throwable $exception ) {
			$prepared = new WP_Error( 'vwv_job_prepare', __( 'The operation could not be prepared safely.', 'vaultweave' ) );
		}
		if ( is_wp_error( $prepared ) ) {
			return self::vwv_finish( $id, $token, 'error', __( 'The current operation prerequisites were not met. Review its configuration before retrying.', 'vaultweave' ) );
		}
		$marked = self::vwv_change(
			$id,
			static function ( $candidate ) use ( $token ) {
				if ( 'running' !== $candidate['status'] || ( $candidate['claim'] ?? '' ) !== $token || 'prepared' !== ( $candidate['phase'] ?? '' ) || ( $candidate['lease'] ?? 0 ) <= time() ) {
					return new WP_Error( 'vwv_job_claim_changed', __( 'The operation claim expired or changed before execution.', 'vaultweave' ) );
				}
				$candidate['phase'] = 'effect';
				return $candidate;
			}
		);
		if ( is_wp_error( $marked ) ) {
			return $marked;
		}
		try {
			self::$vwv_executing[] = array(
				'id'    => $id,
				'type'  => $job['type'],
				'claim' => $token,
			);
			try {
				$result = call_user_func( $handler['execute'], $prepared, $job['payload'], $id );
			} finally {
				array_pop( self::$vwv_executing );
			}
		} catch ( Throwable $exception ) {
			return self::vwv_finish( $id, $token, 'uncertain', __( 'The worker stopped during execution. Verify the result before retrying.', 'vaultweave' ) );
		}
		if ( is_wp_error( $result ) && in_array( $job['type'], array( 'source_import', 'source_protection' ), true ) && 'vwv_source_runtime_job_encryption_review' === $result->get_error_code() ) {
			return self::vwv_finish( $id, $token, 'error', __( 'Automatic encryption could not be confirmed. Check encryption status for the protected files before retrying.', 'vaultweave' ) );
		}
		return self::vwv_finish( $id, $token, true === $result ? 'complete' : 'error', true === $result ? '' : __( 'The effect did not confirm success. Verify its result before retrying.', 'vaultweave' ) );
	}

	/**
	 * Settles only the exact worker claim, retaining uncertain outcomes honestly.
	 *
	 * @since 1.0.0
	 * @param int    $id Canonical job ID.
	 * @param string $token Exact worker token.
	 * @param string $status Complete, error or uncertain.
	 * @param string $message Safe fixed explanation without transport details.
	 * @return array|WP_Error Safe settled status.
	 */
	private static function vwv_finish( $id, $token, $status, $message ) {
		$result = self::vwv_change(
			$id,
			static function ( $candidate ) use ( $token, $status, $message ) {
				if ( ! in_array( $candidate['status'], array( 'running', 'uncertain' ), true ) || ( $candidate['claim'] ?? '' ) !== $token ) {
					return new WP_Error( 'vwv_job_claim_changed', __( 'A different worker now owns this operation.', 'vaultweave' ) );
				}
				$candidate['status']   = $status;
				$candidate['message']  = $message;
				$candidate['finished'] = time();
				return $candidate;
			}
		);
		return is_wp_error( $result ) ? $result : array( 'status' => $result['status'] );
	}

	/**
	 * Retries a reviewed failure without changing its identity or immutable input.
	 *
	 * @since 1.0.0
	 * @param int    $id Canonical job ID.
	 * @param bool   $acknowledged Explicit acknowledgement of possible prior effects.
	 * @param string $expected_status Optional exact error or blocked status. Empty preserves legacy retries.
	 * @return array|WP_Error Safe retry status.
	 */
	public static function vwv_retry( $id, $acknowledged = false, $expected_status = '' ) {
		if ( ! current_user_can( 'manage_vwv' ) || true !== $acknowledged || ! is_string( $expected_status ) || ! in_array( $expected_status, array( '', 'error', 'blocked' ), true ) ) {
			return new WP_Error( 'vwv_job_retry', __( 'An administrator must verify the previous result before retrying.', 'vaultweave' ) );
		}
		$result = self::vwv_change(
			$id,
			static function ( $candidate ) use ( $expected_status ) {
				$claim         = $candidate['claim'] ?? null;
				$settled_error = 'error' === $expected_status && is_string( $claim ) && preg_match( '/^[a-f0-9]{32}$/D', $claim ) && $candidate['attempts'] > 0 && in_array( $candidate['phase'] ?? '', array( 'prepared', 'effect' ), true ) && is_int( $candidate['lease'] ?? null ) && $candidate['lease'] > 0 && is_int( $candidate['finished'] ?? null ) && $candidate['finished'] > 0;
				if ( ( '' !== $expected_status && ( $candidate['status'] !== $expected_status || ( '' !== $claim && ! $settled_error ) ) ) || ! in_array( $candidate['status'], array( 'error', 'uncertain', 'blocked' ), true ) ) {
					return new WP_Error( 'vwv_job_retry_state', __( 'This operation is not awaiting a retry.', 'vaultweave' ) );
				}
				$candidate['status']  = 'pending';
				$candidate['due']     = time();
				$candidate['claim']   = '';
				$candidate['message'] = '';
				return $candidate;
			}
		);
		return is_wp_error( $result ) ? $result : array( 'status' => $result['status'] );
	}

	/**
	 * Examines up to 100 queued IDs in ascending order and runs at most five due jobs.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe outcomes; no payload, credentials or recipients.
	 */
	public static function vwv_tick() {
		if ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return new WP_Error( 'vwv_job_forbidden', __( 'You cannot run background operations.', 'vaultweave' ) );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || ! is_array( $state['jobs'] ?? array() ) || ! is_int( $state['job_cursor'] ?? 0 ) ) {
			return new WP_Error( 'vwv_job_registry', __( 'The background registry needs administrative recovery.', 'vaultweave' ) );
		}

		$cursor   = $state['job_cursor'] ?? 0;
		$highest  = 0;
		$heap     = new SplMaxHeap();
		$selected = array();
		foreach ( $state['jobs'] ?? array() as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return new WP_Error( 'vwv_job_registry', __( 'The background registry needs administrative recovery.', 'vaultweave' ) );
			}
			$highest = max( $highest, $id );
			if ( $id <= $cursor || isset( $selected[ $id ] ) ) {
				continue;
			}
			// Keep only the smallest 100 distinct IDs after the cursor.
			if ( count( $selected ) >= 100 ) {
				if ( $id >= $heap->top() ) {
					continue;
				}
				unset( $selected[ $heap->extract() ] );
			}
			$heap->insert( $id );
			$selected[ $id ] = true;
		}

		$ids = array_keys( $selected );
		sort( $ids, SORT_REGULAR );
		$outcomes = array();
		$started  = microtime( true );
		foreach ( $ids as $id ) {
			$cursor = $id;
			$job    = self::vwv_read( $id );
			if ( ! is_wp_error( $job ) && in_array( $job['status'], array( 'pending', 'running', 'blocked' ), true ) && $job['due'] <= time() && self::vwv_dispatchable( $job, $id ) ) {
				$result          = self::vwv_run( $id );
				$outcomes[ $id ] = is_wp_error( $result ) ? $result->get_error_code() : $result['status'];
			}
			if ( count( $outcomes ) >= 5 || microtime( true ) - $started >= 25 ) {
				break;
			}
		}
		$next = $highest > 0 && $cursor < $highest ? $cursor : 0;
		VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $next ) {
				$candidate['job_cursor'] = $next;
				return $candidate;
			}
		);
		return $outcomes;
	}
}
