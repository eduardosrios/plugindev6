<?php
/**
 * Current-recipient notification composition for canonical durable jobs.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Sends only revalidated workflow payloads and independently claimed summaries.
 *
 * @since 1.0.0
 */
final class VWV_Notifications {

	/**
	 * Registers trusted handlers without executing or scheduling their effects.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		foreach ( array( 'workflow_email', 'subscription_confirm', 'reader_digest', 'activity_summary_email' ) as $type ) {
			VWV_Jobs::vwv_register_handler(
				$type,
				static function ( $payload ) use ( $type ) {
					return self::vwv_prepare( $type, $payload );
				},
				static function ( $prepared, $payload ) use ( $type ) {
					return self::vwv_send( $type, $prepared, $payload );
				}
			);
		}
		VWV_Jobs::vwv_register_handler(
			'activity_summary',
			static function ( $payload ) {
				return self::vwv_summary( $payload );
			},
			static function ( $prepared, $payload ) {
				return self::vwv_fanout( $payload );
			},
			true
		);
	}

	/**
	 * Recognizes the actual trusted background execution context.
	 *
	 * @since 1.0.0
	 * @return bool Whether the caller is a manager, cron or native CLI.
	 */
	private static function vwv_executor() {
		return current_user_can( 'manage_vwv' ) || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Returns a fixed safe failure without recipient or transport details.
	 *
	 * @since 1.0.0
	 * @return WP_Error Current prerequisites or state failure.
	 */
	private static function vwv_error() {
		return new WP_Error( 'vwv_notification', __( 'The current notification is unavailable or needs review.', 'vaultweave' ) );
	}

	/**
	 * Resolves one existing exact logical summary from its authoritative run.
	 *
	 * @since 1.0.0
	 * @param array $payload Internal canonical job payload.
	 * @return array|WP_Error Actual current report and selected recipients.
	 */
	private static function vwv_summary( array $payload ) {
		return self::vwv_executor() && is_string( $payload['run_key'] ?? null ) ? VWV_Reports::vwv_summary_report( $payload['run_key'] ) : self::vwv_error();
	}

	/**
	 * Revalidates exact current configuration, subject and workflow state.
	 *
	 * @since 1.0.0
	 * @param string $type Server-registered operation type.
	 * @param array  $payload Immutable canonical job payload.
	 * @return array|WP_Error Private current mail data.
	 */
	private static function vwv_prepare( $type, array $payload ) {
		if ( ! self::vwv_executor() ) {
			return self::vwv_error();
		}
		if ( 'workflow_email' === $type ) {
			return VWV_Workflows::vwv_mail_payload( $payload['challenge'] ?? null, $payload['resend'] ?? null );
		}
		if ( in_array( $type, array( 'subscription_confirm', 'reader_digest' ), true ) ) {
			return VWV_Workflows::vwv_subscription_payload( $payload['subscription'] ?? null, $payload['revision'] ?? null, 'reader_digest' === $type ? ( $payload['operation'] ?? null ) : '' );
		}
		if ( 'activity_summary_email' !== $type || ! is_int( $payload['recipient'] ?? null ) ) {
			return self::vwv_error();
		}
		$summary = self::vwv_summary( $payload );
		$account = get_userdata( $payload['recipient'] );
		if ( is_wp_error( $summary ) || ! $account || ! user_can( $account, 'manage_vwv' ) || ! in_array( $payload['recipient'], $summary['recipients'], true ) || ! is_email( $account->user_email ) ) {
			return self::vwv_error();
		}
		return array(
			'recipient' => $account->user_email,
			'report'    => $summary['report'],
			'filters'   => $summary['filters'],
		);
	}

	/**
	 * Builds a localized plain-text summary from actual retained totals.
	 *
	 * @since 1.0.0
	 * @param array $data Current private report mail data.
	 * @return string Plain text without individual activity or private source paths.
	 */
	private static function vwv_summary_text( array $data ) {
		$zone   = new DateTimeZone( $data['report']['interval']['timezone'] );
		$from   = wp_date( 'Y-m-d', $data['report']['interval']['from'], $zone );
		$to     = wp_date( 'Y-m-d', $data['report']['interval']['to'] - 1, $zone );
		$report = $data['report'];
		return implode(
			"\n",
			array(
				__( 'VaultWeave activity summary', 'vaultweave' ),
				/* translators: 1: first local date, 2: last local date, 3: time zone. */
				sprintf( __( 'Period: %1$s through %2$s (%3$s)', 'vaultweave' ), $from, $to, $zone->getName() ),
				/* translators: %d: actual completed download count. */
				sprintf( __( 'Downloads: %d', 'vaultweave' ), $report['downloads'] ),
				/* translators: %s: transferred bytes formatted for display. */
				sprintf( __( 'Transferred: %s', 'vaultweave' ), size_format( $report['bytes'], 2 ) ),
				/* translators: %d: actual denied access count. */
				sprintf( __( 'Denied access: %d', 'vaultweave' ), $report['denied'] ),
				/* translators: %d: actual recorded error count. */
				sprintf( __( 'Errors: %d', 'vaultweave' ), $report['errors'] ),
				__( 'Only retained activity is included. Open Reports in your WordPress dashboard for the detailed results.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Sends only a fresh matching recipient payload after the durable effect mark.
	 *
	 * A true mail return means transport acceptance, never proven inbox arrival.
	 * Digest acknowledgement failures remain review-required after acceptance.
	 *
	 * @since 1.0.0
	 * @param string $type Server-registered operation type.
	 * @param array  $prepared Private data from the preparation phase.
	 * @param array  $payload Immutable canonical operation payload.
	 * @return true|WP_Error Actual accepted send and required acknowledgement.
	 */
	private static function vwv_send( $type, array $prepared, array $payload ) {
		$current = self::vwv_prepare( $type, $payload );
		if ( is_wp_error( $current ) || $current !== $prepared || ! is_email( $current['recipient'] ?? '' ) ) {
			return self::vwv_error();
		}
		if ( 'reader_digest' === $type && ! $current['files'] ) {
			return VWV_Workflows::vwv_digest_complete( $payload['subscription'], $payload['operation'], true );
		}
		$subject = __( 'VaultWeave verification code', 'vaultweave' );
		if ( 'activity_summary_email' === $type ) {
			$subject = __( 'VaultWeave activity summary', 'vaultweave' );
			$body    = self::vwv_summary_text( $current );
		} elseif ( 'reader_digest' === $type ) {
			$subject = __( 'New files in your VaultWeave library', 'vaultweave' );
			$lines   = array( __( 'These new files are currently available to your account:', 'vaultweave' ), '' );
			foreach ( $current['files'] as $file ) {
				$lines[] = sanitize_text_field( $file['title'] ) . "\n" . VWV_Delivery::vwv_url( $file['id'] );
			}
			$lines[] = '';
			$lines[] = __( 'Sign in with the subscribed account to open protected files. Access is checked again when you open a file.', 'vaultweave' );
			$lines[] = __( 'You can unsubscribe in your library subscription settings.', 'vaultweave' );
			$body    = implode( "\n", $lines );
		} else {
			/* translators: %s: one-time verification code. */
			$body  = sprintf( __( 'Your VaultWeave verification code is: %s', 'vaultweave' ), $current['code'] );
			$body .= "\n\n" . __( 'Use this code only in the verification you requested. Never share it. Expired or replaced codes cannot be used.', 'vaultweave' );
		}
		if ( true !== wp_mail( $current['recipient'], $subject, $body, array( 'Content-Type: text/plain; charset=UTF-8' ) ) ) {
			return self::vwv_error();
		}
		return 'reader_digest' === $type ? VWV_Workflows::vwv_digest_complete( $payload['subscription'], $payload['operation'], true ) : true;
	}

	/**
	 * Creates independently claimed recipient jobs without repeating accepted mail.
	 *
	 * This operation is idempotent: every recipient has one stable job identity.
	 * A lost map commit can safely reconcile the already registered child job.
	 *
	 * @since 1.0.0
	 * @param array $payload Canonical logical summary payload.
	 * @return true|WP_Error Actual child registration and durable map result.
	 */
	private static function vwv_fanout( array $payload ) {
		$summary = self::vwv_summary( $payload );
		if ( is_wp_error( $summary ) ) {
			return $summary;
		}
		$children = array();
		foreach ( $summary['recipients'] as $recipient ) {
			$job = VWV_Store::vwv_job(
				'activity_summary_email',
				array(
					'run_key'   => $payload['run_key'],
					'recipient' => $recipient,
				),
				$payload['run_key'] . ':' . $recipient
			);
			if ( is_wp_error( $job ) ) {
				return $job;
			}
			$children[ $recipient ] = $job;
		}
		$accepted = VWV_Admission::vwv_change(
			static function ( $state ) use ( $payload, $children ) {
				$run = $state['reports']['runs'][ $payload['run_key'] ] ?? null;
				if ( ! is_array( $run ) || 'queued' !== ( $run['status'] ?? '' ) || ! is_array( $run['deliveries'] ?? array() ) ) {
					return self::vwv_error();
				}
				foreach ( $children as $recipient => $job ) {
					if ( isset( $run['deliveries'][ $recipient ] ) && $run['deliveries'][ $recipient ] !== $job ) {
						return self::vwv_error();
					}
					$run['deliveries'][ $recipient ] = $job;
				}
				$state['reports']['runs'][ $payload['run_key'] ] = $run;
				return $state;
			}
		);
		return is_wp_error( $accepted ) ? $accepted : true;
	}

	/**
	 * Queues only reviewed failed jobs while preserving accepted recipient jobs.
	 *
	 * The operator must check possible prior effects before acknowledging retry.
	 *
	 * @since 1.0.0
	 * @param string $run_key Existing exact logical summary hash.
	 * @param bool   $acknowledged Explicit acknowledgement of possible prior mail.
	 * @return array|WP_Error Actual queued count, never a claim of sending.
	 */
	public static function vwv_retry_summary( $run_key, $acknowledged = false ) {
		if ( ! current_user_can( 'manage_vwv' ) || true !== $acknowledged || ! is_string( $run_key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run_key ) ) {
			return self::vwv_error();
		}
		$state = VWV_Admission::vwv_read();
		$run   = is_wp_error( $state ) ? null : ( $state['reports']['runs'][ $run_key ] ?? null );
		if ( ! is_array( $run ) || 'error' !== ( $run['status'] ?? '' ) || ! is_array( $run['payload'] ?? null ) || ! is_int( $run['job'] ?? null ) || ! is_array( $run['deliveries'] ?? array() ) || count( $run['deliveries'] ?? array() ) > 20 ) {
			return self::vwv_error();
		}
		$jobs   = array();
		$parent = VWV_Jobs::vwv_status( $run['job'], 'activity_summary', $run['payload'] );
		if ( is_wp_error( $parent ) ) {
			return $parent;
		}
		if ( in_array( $parent['status'], array( 'error', 'uncertain', 'blocked' ), true ) ) {
			$jobs[] = $run['job'];
		}
		foreach ( $run['deliveries'] ?? array() as $recipient => $id ) {
			if ( ! is_int( $recipient ) || $recipient < 1 || ! is_int( $id ) || $id < 1 ) {
				return self::vwv_error();
			}
			$job = VWV_Jobs::vwv_status(
				$id,
				'activity_summary_email',
				array(
					'run_key'   => $run_key,
					'recipient' => $recipient,
				)
			);
			if ( is_wp_error( $job ) ) {
				return $job;
			}
			if ( in_array( $job['status'], array( 'error', 'uncertain', 'blocked' ), true ) ) {
				$jobs[] = $id;
			}
		}
		if ( ! $jobs ) {
			return self::vwv_error();
		}
		$result = VWV_Reports::vwv_summary_retry( $run_key );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		foreach ( $jobs as $id ) {
			$retry = VWV_Jobs::vwv_retry( $id, true );
			if ( is_wp_error( $retry ) ) {
				return $retry;
			}
		}
		return array( 'queued' => count( $jobs ) );
	}

	/**
	 * Reconciles at most 25 summary run maps against actual canonical child states.
	 *
	 * @since 1.0.0
	 * @return int|WP_Error Number of logical runs actually settled.
	 */
	public static function vwv_reconcile() {
		$state = self::vwv_executor() ? VWV_Admission::vwv_read() : self::vwv_error();
		if ( is_wp_error( $state ) || ! is_array( $state['reports']['runs'] ?? array() ) || ! is_int( $state['notification_cursor'] ?? 0 ) || count( $state['reports']['runs'] ?? array() ) > 25000 ) {
			return self::vwv_error();
		}
		$runs    = $state['reports']['runs'] ?? array();
		$keys    = array_keys( $runs );
		$cursor  = max( 0, $state['notification_cursor'] ?? 0 );
		$settled = 0;
		sort( $keys, SORT_STRING );
		foreach ( array_slice( $keys, $cursor, 25 ) as $key ) {
			++$cursor;
			$run = $runs[ $key ];
			if ( ! is_array( $run ) || 'queued' !== ( $run['status'] ?? '' ) ) {
				continue;
			}
			$parent = is_int( $run['job'] ?? null ) && is_array( $run['payload'] ?? null ) ? VWV_Jobs::vwv_status( $run['job'], 'activity_summary', $run['payload'] ) : self::vwv_error();
			$failed = is_wp_error( $parent ) || in_array( $parent['status'], array( 'error', 'uncertain', 'blocked' ), true );
			$map    = $run['deliveries'] ?? array();
			if ( ! is_array( $map ) || count( $map ) > 20 ) {
				$failed = true;
				$map    = array();
			}
			if ( ! $map && ! is_wp_error( $parent ) && 'complete' === $parent['status'] ) {
				$failed = true;
			}
			$complete = (bool) $map;
			foreach ( $map as $recipient => $id ) {
				$job = VWV_Jobs::vwv_status(
					$id,
					'activity_summary_email',
					array(
						'run_key'   => $key,
						'recipient' => $recipient,
					)
				);
				if ( is_wp_error( $job ) || ! is_int( $recipient ) || $recipient < 1 ) {
					$failed = true;
					break;
				}
				$complete = $complete && 'complete' === $job['status'];
				$failed   = $failed || in_array( $job['status'], array( 'error', 'uncertain', 'blocked' ), true );
			}
			if ( $complete || $failed ) {
				$result   = VWV_Reports::vwv_summary_result( $key, $failed ? 'error' : 'sent', $failed ? __( 'A summary operation failed or needs review. Accepted recipient messages will not be resent automatically.', 'vaultweave' ) : __( 'The mail transport accepted all selected messages. Inbox delivery is unverified.', 'vaultweave' ) );
				$settled += is_wp_error( $result ) ? 0 : 1;
			}
		}
		$next = $cursor < count( $keys ) ? $cursor : 0;
		VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $next ) {
				$candidate['notification_cursor'] = $next;
				return $candidate;
			}
		);
		return $settled;
	}
}
