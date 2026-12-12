<?php
/**
 * Native scheduling and bounded maintenance composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Connects actual cron execution to current jobs, recipients and retention.
 *
 * @since 1.0.0
 */
final class VWV_Maintenance {

	/**
	 * Exact enclosing maintenance worker identity, retained only during execution.
	 *
	 * @since 1.0.0
	 * @var array{id?:int,payload?:array} Request-local ID and immutable payload.
	 */
	private static $vwv_execution = array();

	/**
	 * Registers only owned hooks and trusted operation handlers.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_filter( 'cron_schedules', array( __CLASS__, 'vwv_intervals' ) );
		add_action( 'admin_init', array( __CLASS__, 'vwv_upgrade_schedule' ) );
		add_action( 'vwv_maintenance', array( __CLASS__, 'vwv_collect' ) );
		add_action( 'vwv_jobs_tick', array( __CLASS__, 'vwv_reconcile' ), 20 );
		add_action( 'vwv_job_wake', array( __CLASS__, 'vwv_reconcile' ), 20 );
		add_filter( 'vwv_api_retention_executor', array( __CLASS__, 'vwv_retention_executor' ) );
		VWV_Jobs::vwv_register_handler( 'maintenance', array( __CLASS__, 'vwv_prepare' ), array( __CLASS__, 'vwv_execute' ), true );
	}

	/**
	 * Adds the plugin-owned queue interval without altering other schedules.
	 *
	 * @since 1.0.0
	 * @param array $intervals Existing native schedules.
	 * @return array Schedules including the bounded queue interval.
	 */
	public static function vwv_intervals( array $intervals ) {
		$intervals['vwv_quarter_hour'] = array(
			'interval' => 15 * MINUTE_IN_SECONDS,
			'display'  => __( 'VaultWeave queue recovery interval', 'vaultweave' ),
		);
		return $intervals;
	}

	/**
	 * Ensures owned schedules exist, retaining all existing customer records.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error Actual scheduling result.
	 */
	public static function vwv_schedule() {
		foreach (
			array(
				'vwv_maintenance' => 'hourly',
				'vwv_jobs_tick'   => 'vwv_quarter_hour',
			) as $hook => $interval
		) {
			if ( ! wp_next_scheduled( $hook ) ) {
				$result = wp_schedule_event( time() + MINUTE_IN_SECONDS, $interval, $hook, array(), true );
				if ( is_wp_error( $result ) || true !== $result ) {
					return is_wp_error( $result ) ? $result : new WP_Error( 'vwv_schedule', __( 'Background scheduling could not be initialized.', 'vaultweave' ) );
				}
			}
		}
		return true;
	}

	/**
	 * Repairs missing owned schedules during an actual manager visit.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_upgrade_schedule() {
		if ( current_user_can( 'manage_vwv' ) ) {
			self::vwv_schedule();
		}
	}

	/**
	 * Requires the real current executor, without changing its identity.
	 *
	 * @since 1.0.0
	 * @return bool Whether native cron, CLI or a manager is executing.
	 */
	private static function vwv_executor() {
		return current_user_can( 'manage_vwv' ) || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Collects current summary/digest work and one hourly maintenance identity.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe queued counts and actual failures.
	 */
	public static function vwv_collect() {
		if ( ! self::vwv_executor() ) {
			return new WP_Error( 'vwv_maintenance_forbidden', __( 'You cannot run background maintenance.', 'vaultweave' ) );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$subscriptions = $state['workflows']['subscriptions'] ?? array();
		$cursor        = $state['maintenance']['subscription_cursor'] ?? '';
		if ( ! is_array( $subscriptions ) || count( $subscriptions ) > 10000 || ! is_string( $cursor ) || ( '' !== $cursor && ! preg_match( '/^[a-f0-9]{64}$/D', $cursor ) ) ) {
			return new WP_Error( 'vwv_maintenance_state', __( 'Background subscription state needs recovery.', 'vaultweave' ) );
		}
		$keys = array_keys( $subscriptions );
		sort( $keys, SORT_STRING );
		$due     = array();
		$scanned = 0;
		$next    = '';
		foreach ( $keys as $key ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) ) {
				return new WP_Error( 'vwv_maintenance_state', __( 'Background subscription state needs recovery.', 'vaultweave' ) );
			}
			if ( strcmp( $key, $cursor ) <= 0 ) {
				continue;
			}
			$next = $key;
			++$scanned;
			$subscription = $subscriptions[ $key ];
			if ( ! is_array( $subscription ) || ! is_int( $subscription['next_due'] ?? null ) ) {
				return new WP_Error( 'vwv_maintenance_state', __( 'Background subscription state needs recovery.', 'vaultweave' ) );
			}
			if ( 'active' === ( $subscription['status'] ?? '' ) && ( $subscription['next_due'] <= time() || isset( $subscription['digest'] ) ) ) {
				$due[] = $key;
			}
			if ( $scanned >= 100 || count( $due ) >= 25 ) {
				break;
			}
		}
		$next  = $keys && strcmp( $next, end( $keys ) ) < 0 ? $next : '';
		$saved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $next ) {
				if ( isset( $candidate['maintenance'] ) && ! is_array( $candidate['maintenance'] ) ) {
					return new WP_Error( 'vwv_maintenance_state', __( 'Background maintenance state needs recovery.', 'vaultweave' ) );
				}
				$candidate['maintenance']['subscription_cursor'] = $next;
				return $candidate;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$review_offset = $state['maintenance']['review_offset'] ?? 0;
		if ( ! is_int( $review_offset ) || $review_offset < 0 ) {
			return new WP_Error( 'vwv_maintenance_state', __( 'Background review progress needs recovery.', 'vaultweave' ) );
		}
		$review_ids       = get_posts(
			array(
				'post_type'      => 'vwv_file',
				'post_status'    => 'private',
				'posts_per_page' => 100,
				'offset'         => $review_offset,
				'fields'         => 'ids',
				'orderby'        => 'ID',
				'order'          => 'ASC',
			)
		);
		$reviews          = $review_ids ? VWV_Documents::vwv_due_reviews( $review_ids ) : array();
		$review_next      = count( $review_ids ) === 100 ? $review_offset + 100 : 0;
		$review_progress  = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $review_offset, $review_next ) {
				if ( ( $candidate['maintenance']['review_offset'] ?? 0 ) !== $review_offset ) {
					return new WP_Error( 'vwv_maintenance_changed', __( 'Background review progress changed.', 'vaultweave' ) );
				}
				$candidate['maintenance']['review_offset'] = $review_next;
				return $candidate;
			}
		);
		$confirmations    = VWV_Workflows::vwv_reconcile_subscriptions();
		$notices          = VWV_Workflows::vwv_reconcile_notices();
		$notice_retention = VWV_Workflows::vwv_prune_notices();
		$digests          = VWV_Workflows::vwv_digest_jobs( $due );
		$summary          = VWV_Reports::vwv_summary_due();
		$period           = gmdate( 'YmdH' );
		$job              = VWV_Store::vwv_job( 'maintenance', array( 'period' => $period ), 'maintenance:' . $period );
		return array(
			'digests'          => $digests,
			'reviews'          => $reviews,
			'review_progress'  => $review_progress,
			'confirmations'    => $confirmations,
			'notices'          => $notices,
			'notice_retention' => $notice_retention,
			'summary'          => $summary,
			'maintenance'      => $job,
		);
	}

	/**
	 * Reconciles real recipient outcomes after each native queue tick.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual reconciliation result.
	 */
	public static function vwv_reconcile() {
		return self::vwv_executor() ? VWV_Notifications::vwv_reconcile() : new WP_Error( 'vwv_maintenance_forbidden', __( 'You cannot run background maintenance.', 'vaultweave' ) );
	}

	/**
	 * Validates the exact immutable scheduled maintenance payload.
	 *
	 * @since 1.0.0
	 * @param array $payload Canonical immutable job input.
	 * @return array|WP_Error Prepared input without external effects.
	 */
	public static function vwv_prepare( array $payload ) {
		if ( ! self::vwv_executor() || array( 'period' ) !== array_keys( $payload ) || ! is_string( $payload['period'] ) || ! preg_match( '/^[0-9]{10}$/D', $payload['period'] ) ) {
			return new WP_Error( 'vwv_maintenance_job', __( 'The scheduled maintenance input is invalid.', 'vaultweave' ) );
		}
		return $payload;
	}

	/**
	 * Executes one coordinated retention batch under its actual effect claim.
	 *
	 * @since 1.0.0
	 * @param array $prepared Previously validated request-local input.
	 * @param array $payload Exact immutable job input.
	 * @param int   $id Actual native job ID supplied by the executing worker.
	 * @return true|WP_Error Real bounded maintenance outcome.
	 */
	public static function vwv_execute( array $prepared, array $payload, $id ) {
		if ( $prepared !== $payload || ! self::vwv_executor() || self::$vwv_execution || ! VWV_Jobs::vwv_is_executing_identity( 'maintenance', $id, $payload ) ) {
			return new WP_Error( 'vwv_maintenance_claim', __( 'The maintenance claim is no longer current.', 'vaultweave' ) );
		}
		self::$vwv_execution = array(
			'id'      => $id,
			'payload' => $payload,
		);
		try {
			if ( ! self::vwv_retention_executor() ) {
				return new WP_Error( 'vwv_maintenance_claim', __( 'The maintenance claim is no longer current.', 'vaultweave' ) );
			}
			$result = VWV_Reports::vwv_retention();
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			if ( ! self::vwv_retention_executor() ) {
				return new WP_Error( 'vwv_maintenance_claim', __( 'The maintenance claim is no longer current.', 'vaultweave' ) );
			}
			if ( class_exists( 'VWV_API', false ) ) {
				$pruned = VWV_API::vwv_prune( 100 );
				if ( is_wp_error( $pruned ) ) {
					return $pruned;
				}
			}
			if ( class_exists( 'VWV_Packages', false ) ) {
				$packages = VWV_Packages::vwv_prune( $id, $payload );
				if ( is_wp_error( $packages ) ) {
					return $packages;
				}
			}
			if ( class_exists( 'VWV_Uploads', false ) ) {
				$uploads = VWV_Uploads::vwv_prune( $id, $payload );
				if ( is_wp_error( $uploads ) ) {
					return $uploads;
				}
			}
			return self::vwv_retention_executor() ? true : new WP_Error( 'vwv_maintenance_claim', __( 'The maintenance claim is no longer current.', 'vaultweave' ) );
		} finally {
			self::$vwv_execution = array();
		}
	}

	/**
	 * Supplies native API retention with a genuine current maintenance claim.
	 *
	 * @since 1.0.0
	 * @return bool Whether this request owns the executing maintenance claim.
	 */
	public static function vwv_retention_executor() {
		return self::$vwv_execution && VWV_Jobs::vwv_is_executing_identity( 'maintenance', self::$vwv_execution['id'], self::$vwv_execution['payload'] );
	}
}
