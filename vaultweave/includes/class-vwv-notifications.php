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
		foreach ( array( 'workflow_email', 'subscription_confirm', 'reader_digest', 'activity_summary_email', 'access_link_email', 'form_link_email' ) as $type ) {
			VWV_Jobs::vwv_register_handler(
				$type,
				static function ( $payload, $id = 0 ) use ( $type ) {
					return self::vwv_prepare( $type, $payload, $id );
				},
				static function ( $prepared, $payload, $id ) use ( $type ) {
					return self::vwv_send( $type, $prepared, $payload, $id );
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
	 * @param int    $id Optional. Exact native job ID for Forms preparation.
	 * @return array|WP_Error Private current mail data.
	 */
	private static function vwv_prepare( $type, array $payload, $id = 0 ) {
		if ( ! self::vwv_executor() ) {
			return self::vwv_error();
		}
		if ( 'form_link_email' === $type ) {
			return is_callable( array( 'VWV_Forms_Runtime', 'vwv_mail_payload' ) ) ? VWV_Forms_Runtime::vwv_mail_payload( $payload, $id ) : self::vwv_error();
		}
		if ( 'access_link_email' === $type ) {
			return is_callable( array( 'VWV_Access_Runtime', 'vwv_mail_payload' ) ) ? VWV_Access_Runtime::vwv_mail_payload( $payload ) : self::vwv_error();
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
	 * @param array $data      Current private report data.
	 * @param bool  $for_email Include the message heading and dashboard guidance. Default true.
	 * @return string Plain text without individual activity or private source paths.
	 */
	public static function vwv_summary_text( array $data, bool $for_email = true ): string {
		$zone   = new DateTimeZone( $data['report']['interval']['timezone'] );
		$from   = wp_date( 'Y-m-d', $data['report']['interval']['from'], $zone );
		$to     = wp_date( 'Y-m-d', $data['report']['interval']['to'] - 1, $zone );
		$report = $data['report'];
		$lines  = array(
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
		);
		if ( $for_email ) {
			array_unshift( $lines, __( 'VaultWeave activity summary', 'vaultweave' ) );
			$lines[] = __( 'Only retained activity is included. Open Reports in your WordPress dashboard for the detailed results.', 'vaultweave' );
		}
		return implode( "\n", $lines );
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
	 * @param int    $id Actual native job ID supplied by the executing worker.
	 * @return true|WP_Error Actual accepted send and required acknowledgement.
	 */
	private static function vwv_send( $type, array $prepared, array $payload, $id ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( $type, $id, $payload ) ) {
			return self::vwv_error();
		}
		if ( 'form_link_email' === $type ) {
			return self::vwv_form_send( $prepared, $payload, $id );
		}
		$current = self::vwv_prepare( $type, $payload );
		if ( is_wp_error( $current ) || $current !== $prepared || ! is_email( $current['recipient'] ?? '' ) || ! VWV_Jobs::vwv_is_executing_identity( $type, $id, $payload ) ) {
			return self::vwv_error();
		}
		if ( 'reader_digest' === $type && ! $current['files'] ) {
			return VWV_Workflows::vwv_digest_complete( $payload['subscription'], $payload['operation'], true );
		}
		$subject = __( 'VaultWeave verification code', 'vaultweave' );
		if ( 'access_link_email' === $type ) {
			$subject = __( 'Your approved VaultWeave private link', 'vaultweave' );
			$body    = __( 'Your requested access has been approved. Open this private link:', 'vaultweave' ) . "\n\n" . $current['url'] . "\n\n" . __( 'Keep this link private. Current access rules, expiry and download allowances still apply.', 'vaultweave' );
		} elseif ( 'activity_summary_email' === $type ) {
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
		$message = self::vwv_template_message( $type, $current, $payload, $id, $body );
		if ( is_wp_error( $message ) ) {
			return $message;
		}
		if ( self::vwv_prepare( $type, $payload, $id ) !== $current || ! VWV_Jobs::vwv_is_executing_identity( $type, $id, $payload ) ) {
			return self::vwv_error();
		}
		if ( true !== ( $message['html'] ? self::vwv_mail_html( $type, $current, $payload, $id, $subject, $message['body'], $body ) : wp_mail( $current['recipient'], $subject, $message['body'], array( 'Content-Type: text/plain; charset=UTF-8' ) ) ) ) {
			return self::vwv_error();
		}
		if ( 'reader_digest' === $type && ! VWV_Jobs::vwv_is_executing_identity( $type, $id, $payload ) ) {
			/* Transport already accepted the message; retain the review-required outcome. */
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

	/**
	 * Returns the sole typed event-notification configuration, disabled by default.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe manager configuration, without private recipients.
	 */
	public static function vwv_notice_configuration() {
		if ( ! current_user_can( 'manage_vwv' ) || get_current_user_id() < 1 ) {
			return self::vwv_error();
		}
		return VWV_Workflows::vwv_notice_configure();
	}

	/**
	 * Saves only selected bounded native recipient/scope configuration.
	 *
	 * @since 1.0.0
	 * @param array       $configuration Strict enabled boolean and typed rule list.
	 * @param string|null $expected_revision Optional. Exact current configuration revision for browser saves.
	 * @return array|WP_Error Actual saved configuration or denied invalid mapping.
	 */
	public static function vwv_configure_notices( array $configuration, $expected_revision = null ) {
		if ( get_current_user_id() < 1 || ! current_user_can( 'manage_vwv' ) || array_diff( array_keys( $configuration ), array( 'enabled', 'rules' ) ) || ( null !== $expected_revision && ( ! is_string( $expected_revision ) || ! preg_match( '/^[a-f0-9]{64}$/D', $expected_revision ) ) ) || ! is_bool( $configuration['enabled'] ?? null ) || ! is_array( $configuration['rules'] ?? null ) || ! array_is_list( $configuration['rules'] ) || count( $configuration['rules'] ) > 20 ) {
			return self::vwv_error();
		}
		foreach ( $configuration['rules'] as $rule ) {
			if ( ! is_array( $rule ) || count( $rule ) !== 6 || array_diff( array_keys( $rule ), array( 'kinds', 'files', 'categories', 'users', 'roles', 'owner' ) ) || ! is_bool( $rule['owner'] ?? null ) ) {
				return self::vwv_error();
			}
			foreach ( array( 'kinds', 'files', 'categories', 'users', 'roles' ) as $key ) {
				if ( ! is_array( $rule[ $key ] ?? null ) || ! array_is_list( $rule[ $key ] ) || count( $rule[ $key ] ) > 100 ) {
					return self::vwv_error();
				}
				foreach ( $rule[ $key ] as $value ) {
					$valid = false;
					if ( 'kinds' === $key ) {
						$valid = in_array( $value, array( 'assignment', 'upload', 'edit', 'delete', 'download' ), true );
					} elseif ( 'roles' === $key ) {
						$valid = is_string( $value ) && null !== get_role( $value );
					} elseif ( is_int( $value ) && $value > 0 ) {
						if ( 'users' === $key ) {
							$valid = (bool) get_userdata( $value );
						} elseif ( 'files' === $key ) {
							$valid = ! is_wp_error( VWV_Store::vwv_record( $value ) );
						} else {
							$term  = get_term( $value, 'vwv_category' );
							$valid = $term && ! is_wp_error( $term );
						}
					}
					if ( ! $valid ) {
						return self::vwv_error();
					}
				}
				if ( count( array_unique( $rule[ $key ] ) ) !== count( $rule[ $key ] ) ) {
					return self::vwv_error();
				}
			}
			if ( ! $rule['kinds'] || ( ! $rule['users'] && ! $rule['roles'] && ! $rule['owner'] ) ) {
				return self::vwv_error();
			}
		}
		return VWV_Workflows::vwv_notice_configure( $configuration, $expected_revision );
	}

	/**
	 * Registers additive native notice/review jobs without altering mail handlers.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register_notice_jobs() {
		VWV_Jobs::vwv_register_handler(
			'reader_notice',
			static function ( $payload ) {
				return self::vwv_prepare_notice( $payload );
			},
			static function ( $prepared, $payload, $id ) {
				return self::vwv_send_notice( $prepared, $payload, $id );
			}
		);
		VWV_Jobs::vwv_register_handler(
			'document_review',
			static function ( $payload ) {
				return self::vwv_prepare_review( $payload );
			},
			static function ( $prepared, $payload, $id ) {
				return self::vwv_review_fanout( $prepared, $payload, $id );
			},
			true
		);
		VWV_Jobs::vwv_register_handler(
			'document_review_email',
			static function ( $payload ) {
				return self::vwv_prepare_review( $payload );
			},
			static function ( $prepared, $payload, $id ) {
				return self::vwv_send_review( $prepared, $payload, $id );
			}
		);
	}

	/**
	 * Prepares only one exact current persisted notice receipt.
	 *
	 * @since 1.0.0
	 * @param array $payload Native reader_notice job payload.
	 * @return array|WP_Error Current safe mail model or quiet result.
	 */
	private static function vwv_prepare_notice( array $payload ) {
		if ( count( $payload ) !== 2 || ! is_string( $payload['notice'] ?? null ) || ! is_string( $payload['revision'] ?? null ) ) {
			return self::vwv_error();
		}
		return VWV_Workflows::vwv_notice_mail_payload( $payload['notice'], $payload['revision'] );
	}

	/**
	 * Sends current safe event text under exact native non-idempotent job identity.
	 *
	 * @throws RuntimeException When accepted transport cannot be acknowledged.
	 * @since 1.0.0
	 * @param array $prepared Actual native prepared model.
	 * @param array $payload Exact native persisted payload.
	 * @param int   $id Exact native executing job ID.
	 * @return true|WP_Error Actual transport acknowledgement or retained failure.
	 */
	private static function vwv_send_notice( array $prepared, array $payload, $id ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'reader_notice', $id, $payload ) ) {
			return self::vwv_error();
		}
		$fresh = self::vwv_prepare_notice( $payload );
		if ( is_wp_error( $fresh ) || $fresh !== $prepared ) {
			return self::vwv_error();
		}
		if ( true === $fresh['quiet'] ) {
			return true;
		}
		$labels = array(
			'assignment' => __( 'File assigned', 'vaultweave' ),
			'upload'     => __( 'File uploaded', 'vaultweave' ),
			'edit'       => __( 'File updated', 'vaultweave' ),
			'delete'     => __( 'An assigned file was removed', 'vaultweave' ),
			'download'   => __( 'Download response recorded', 'vaultweave' ),
		);
		$body   = $labels[ $fresh['kind'] ] . "\n";
		if ( 'delete' !== $fresh['kind'] ) {
			$body .= $fresh['title'] . "\n" . esc_url_raw( $fresh['url'] ) . "\n" . __( 'Current access requirements still apply when you open the file.', 'vaultweave' );
		}
		$message = self::vwv_template_message( 'reader_notice', $fresh, $payload, $id, $body );
		if ( is_wp_error( $message ) ) {
			return $message;
		}
		$attempt = VWV_Workflows::vwv_notice_mail_attempt( $payload['notice'], $id, $payload );
		if ( is_wp_error( $attempt ) ) {
			return $attempt;
		}
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'reader_notice', $id, $payload ) || self::vwv_prepare_notice( $payload ) !== $fresh ) {
			return self::vwv_error();
		}
		$sent = $message['html'] ? self::vwv_mail_html( 'reader_notice', $fresh, $payload, $id, __( 'Your file notice', 'vaultweave' ), $message['body'], $body ) : wp_mail( $fresh['recipient'], __( 'Your file notice', 'vaultweave' ), $body );
		if ( true !== $sent ) {
			return self::vwv_error();
		}
		$acknowledged = VWV_Workflows::vwv_notice_mail_complete( $payload['notice'], $id, $payload );
		if ( true !== $acknowledged ) {
			throw new RuntimeException( 'The accepted notice transport could not be acknowledged under its exact current job.' );
		}
		return true;
	}

	/**
	 * Prepares a current due review and an optional exact assigned recipient.
	 *
	 * @since 1.0.0
	 * @param array $payload Native review or review_email job payload.
	 * @return array|WP_Error Safe current due model or quiet stale assignment.
	 */
	private static function vwv_prepare_review( array $payload ) {
		if ( ! is_int( $payload['file'] ?? null ) || ! is_string( $payload['revision'] ?? null ) || array_diff( array_keys( $payload ), array( 'file', 'reviewer', 'revision', 'user' ) ) ) {
			return self::vwv_error();
		}
		$data = VWV_Documents::vwv_review_payload( $payload['file'], $payload['revision'] );
		if ( is_wp_error( $data ) || true === $data['quiet'] ) {
			return $data;
		}
		if ( isset( $payload['user'] ) ) {
			if ( ! is_int( $payload['user'] ) || $payload['user'] < 1 ) {
				return self::vwv_error();
			}
			foreach ( $data['recipients'] as $recipient ) {
				if ( $recipient['user'] === $payload['user'] ) {
					return array_merge(
						array(
							'quiet'   => false,
							'binding' => $data['binding'],
							'date'    => $data['date'],
						),
						$recipient
					);
				}
			}
			return array( 'quiet' => true );
		}
		return $data;
	}

	/**
	 * Fans out a due review into independently deduplicated native mail jobs.
	 *
	 * @since 1.0.0
	 * @param array $prepared Actual current due model.
	 * @param array $payload Exact native review payload.
	 * @param int   $id Exact current native parent job.
	 * @return true|WP_Error Actual child queue receipts, never claimed mail delivery.
	 */
	private static function vwv_review_fanout( array $prepared, array $payload, $id ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'document_review', $id, $payload ) || self::vwv_prepare_review( $payload ) !== $prepared ) {
			return self::vwv_error();
		}
		if ( true === $prepared['quiet'] ) {
			return true;
		}
		foreach ( $prepared['recipients'] as $recipient ) {
			$child = array(
				'file'     => $payload['file'],
				'revision' => $payload['revision'],
				'user'     => $recipient['user'],
			);
			if ( ! VWV_Jobs::vwv_is_executing_identity( 'document_review', $id, $payload ) || self::vwv_prepare_review( $payload ) !== $prepared ) {
				return self::vwv_error();
			}
			$job    = VWV_Store::vwv_job( 'document_review_email', $child, 'review:' . $payload['file'] . ':' . $payload['revision'] . ':' . $recipient['user'] );
			$status = is_wp_error( $job ) ? $job : VWV_Jobs::vwv_status( $job, 'document_review_email', $child );
			if ( is_wp_error( $status ) ) {
				return $status;
			}
		}
		return true;
	}

	/**
	 * Sends one current assigned reminder without replaying another recipient.
	 *
	 * @throws RuntimeException When accepted transport cannot be acknowledged.
	 * @since 1.0.0
	 * @param array $prepared Current safe assigned recipient.
	 * @param array $payload Exact native recipient job payload.
	 * @param int   $id Exact native executing mail job ID.
	 * @return true|WP_Error Actual transport acceptance or retained ambiguous effect.
	 */
	private static function vwv_send_review( array $prepared, array $payload, $id ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'document_review_email', $id, $payload ) || self::vwv_prepare_review( $payload ) !== $prepared ) {
			return self::vwv_error();
		}
		if ( true === $prepared['quiet'] ) {
			return true;
		}
		$body = __( 'A document review assigned to you is due.', 'vaultweave' ) . "\n" . $prepared['date'];
		if ( '' !== $prepared['title'] ) {
			$body .= "\n" . $prepared['title'] . "\n" . esc_url_raw( $prepared['url'] );
		}
		$message = self::vwv_template_message( 'document_review_email', $prepared, $payload, $id, $body );
		if ( is_wp_error( $message ) ) {
			return $message;
		}
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'document_review_email', $id, $payload ) || self::vwv_prepare_review( $payload ) !== $prepared ) {
			return self::vwv_error();
		}
		$sent = $message['html'] ? self::vwv_mail_html( 'document_review_email', $prepared, $payload, $id, __( 'Document review due', 'vaultweave' ), $message['body'], $body ) : wp_mail( $prepared['recipient'], __( 'Document review due', 'vaultweave' ), $body );
		if ( true !== $sent ) {
			return self::vwv_error();
		}
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'document_review_email', $id, $payload ) ) {
			throw new RuntimeException( 'The accepted review transport lost its exact current job claim.' );
		}
		return true;
	}
	/**
	 * Executes one exact native form-link mail without exposing its private model.
	 *
	 * @throws RuntimeException When accepted transport cannot be acknowledged.
	 * @since 1.0.0
	 * @param array $prepared Native request-local prepared payload.
	 * @param array $payload Immutable job payload.
	 * @param int   $id Actual executing native job.
	 * @return true|WP_Error Actual transport acceptance and durable acknowledgement.
	 */
	private static function vwv_form_send( array $prepared, array $payload, $id ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'form_link_email', $id, $payload ) || ! is_callable( array( 'VWV_Forms_Runtime', 'vwv_mail_payload' ) ) || ! is_callable( array( 'VWV_Forms_Runtime', 'vwv_mail_ack' ) ) ) {
			return self::vwv_error(); }
		$current = VWV_Forms_Runtime::vwv_mail_payload( $payload, $id, true );
		if ( is_wp_error( $current ) || $current !== $prepared || ! is_email( $current['recipient'] ?? '' ) || ! is_array( $current['links'] ?? null ) || ! $current['links'] || count( $current['links'] ) > 200 ) {
			return self::vwv_error(); }
		$lines = array( __( 'Your form submission completed its configured protected-file workflow.', 'vaultweave' ), '', __( 'Open only the scoped private links you intended to request:', 'vaultweave' ) );
		foreach ( $current['links'] as $link ) {
			$lines[] = sanitize_text_field( $link['label'] ) . "\n" . esc_url_raw( $link['url'] );
		}
		$lines[] = '';
		$lines[] = __( 'Keep these links private. Current account, password, verification, terms, expiry and download allowances still apply. A submitted email address does not verify an identity.', 'vaultweave' );
		$body    = implode( "\n\n", $lines );
		$message = self::vwv_template_message( 'form_link_email', $current, $payload, $id, $body );
		if ( is_wp_error( $message ) ) {
			return $message;
		}
		if ( strlen( $body ) > 131072 || ! VWV_Jobs::vwv_is_executing_identity( 'form_link_email', $id, $payload ) || VWV_Forms_Runtime::vwv_mail_payload( $payload, $id, true ) !== $current ) {
			return self::vwv_error(); }
		$accepted     = true === ( $message['html'] ? self::vwv_mail_html( 'form_link_email', $current, $payload, $id, __( 'Your scoped VaultWeave private links', 'vaultweave' ), $message['body'], $body ) : wp_mail( $current['recipient'], __( 'Your scoped VaultWeave private links', 'vaultweave' ), $message['body'], array( 'Content-Type: text/plain; charset=UTF-8' ) ) );
		$acknowledged = VWV_Forms_Runtime::vwv_mail_ack( $payload, $id, $current, $accepted );
		if ( $accepted && true !== $acknowledged ) {
			throw new RuntimeException( 'The accepted form-link transport could not be acknowledged under its exact current job.' ); }
		return $accepted && true === $acknowledged ? true : self::vwv_error();
	}

	/**
	 * Counts active installed WordPress mail hooks without retaining call arguments.
	 *
	 * A nested wp_mail call retains its outer mail hook until it returns. Counting
	 * these core boundaries rejects entry from an already active mail callback.
	 *
	 * @since 1.0.0
	 * @return int Active core mail callback boundaries.
	 */
	private static function vwv_mail_depth() {
		global $wp_current_filter;
		$hooks = array( 'wp_mail', 'pre_wp_mail', 'wp_mail_from', 'wp_mail_from_name', 'wp_mail_content_type', 'wp_mail_charset', 'wp_mail_embed_args', 'phpmailer_init', 'wp_mail_succeeded', 'wp_mail_failed' );
		return count( array_intersect( $wp_current_filter, $hooks ) );
	}

	/**
	 * Rechecks the unchanged native model at the selected HTML transport boundary.
	 *
	 * @since 1.0.0
	 * @param string $type Exact native notification type.
	 * @param array  $current Previously validated native mail model.
	 * @param array  $payload Immutable executing job payload.
	 * @param int    $id Exact executing job identifier.
	 * @return bool Whether the same job still owns the same current model.
	 */
	private static function vwv_mail_current( $type, array $current, array $payload, $id ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( $type, $id, $payload ) ) {
			return false;
		}
		if ( 'reader_notice' === $type ) {
			$fresh = self::vwv_prepare_notice( $payload );
		} elseif ( 'document_review_email' === $type ) {
			$fresh = self::vwv_prepare_review( $payload );
		} elseif ( 'form_link_email' === $type ) {
			$fresh = VWV_Forms_Runtime::vwv_mail_payload( $payload, $id, true );
		} else {
			$fresh = self::vwv_prepare( $type, $payload, $id );
		}
		return $fresh === $current && VWV_Jobs::vwv_is_executing_identity( $type, $id, $payload );
	}

	/**
	 * Supplies original plaintext to one selected HTML message through wp_mail.
	 *
	 * The installed core hook stack excludes nested mail, including an identical
	 * message. Other callbacks remain installed and the real result is unchanged.
	 *
	 * @throws RuntimeException When the intended message changes before transport.
	 * @since 1.0.0
	 * @param string $type Exact native notification type.
	 * @param array  $current Previously validated native mail model.
	 * @param array  $payload Immutable executing job payload.
	 * @param int    $id Exact executing job identifier.
	 * @param string $subject Original message subject.
	 * @param string $html Complete selected HTML, including mandatory information.
	 * @param string $plain Original complete plaintext, including controlled actions.
	 * @return bool Unchanged wp_mail result, or false before unsafe preparation.
	 */
	private static function vwv_mail_html( $type, array $current, array $payload, $id, $subject, $html, $plain ) {
		global $wp_current_filter;
		static $active = false;
		if ( $active || 0 !== self::vwv_mail_depth() || ! is_string( $plain ) || '' === $plain || strlen( $plain ) > 131072 || ! is_string( $html ) || '' === $html || strlen( $html ) > 131072 ) {
			return false;
		}
		$active   = true;
		$callback = null;
		try {
			if ( ! self::vwv_mail_current( $type, $current, $payload, $id ) ) {
				return false;
			}
			$origin   = array_merge( $wp_current_filter, array( 'phpmailer_init' ) );
			$used     = false;
			$callback = static function ( $mailer ) use ( $type, $current, $payload, $id, $subject, $html, $plain, $origin, &$used ) {
				global $wp_current_filter, $phpmailer;
				if ( $origin !== $wp_current_filter ) {
					return;
				}
				if ( ! $mailer instanceof \PHPMailer\PHPMailer\PHPMailer ) {
					throw new RuntimeException( 'The selected HTML mailer is unavailable before transport.' );
				}
				if ( $used || ! self::vwv_mail_current( $type, $current, $payload, $id ) || $phpmailer !== $mailer ) {
					throw new RuntimeException( 'The selected HTML job changed before transport.' );
				}
				$fields = array_intersect_key(
					get_object_vars( $mailer ),
					array(
						'Subject'     => true,
						'Body'        => true,
						'ContentType' => true,
					)
				);
				$to     = $mailer->getToAddresses();
				if ( 1 !== count( $to ) || $current['recipient'] !== $to[0][0] || ! is_string( $fields['Subject'] ?? null ) || $subject !== $fields['Subject'] || ! is_string( $fields['Body'] ?? null ) || $html !== $fields['Body'] || ! is_string( $fields['ContentType'] ?? null ) || 'text/html' !== $fields['ContentType'] || $mailer->getCcAddresses() || $mailer->getBccAddresses() || $mailer->getAttachments() || ! $mailer->set( 'AltBody', $plain ) ) {
					throw new RuntimeException( 'The selected HTML message changed before transport.' );
				}
				$used = true;
			};
			add_action( 'phpmailer_init', $callback, PHP_INT_MAX );
			return wp_mail( $current['recipient'], $subject, $html, array( 'Content-Type: text/html; charset=UTF-8' ) );
		} finally {
			if ( null !== $callback ) {
				remove_action( 'phpmailer_init', $callback, PHP_INT_MAX );
			}
			$active = false;
		}
	}

	/**
	 * Resolves presentation subjects through the current native mail model.
	 *
	 * @since 1.0.0
	 * @param string $type Fixed notification type.
	 * @param array  $current Fresh validated mail model.
	 * @param array  $payload Original job payload.
	 * @param int    $id Exact native job identifier.
	 * @return array|WP_Error Private destination and native subjects.
	 */
	private static function vwv_template_subject( $type, array $current, array $payload, $id ) {
		if ( 'activity_summary_email' === $type ) {
			return array(
				'recipient' => $current['recipient'],
				'parts'     => array(),
			);
		}
		if ( 'document_review_email' === $type ) {
			$user    = $payload['user'] ?? null;
			$file    = $payload['file'] ?? null;
			$account = is_int( $user ) && $user > 0 ? get_userdata( $user ) : false;
			if ( ! $account || ( $current['recipient'] ?? null ) !== $account->user_email || ! is_int( $file ) || $file < 1 || 'vwv_file' !== get_post_type( $file ) || is_wp_error( VWV_Store::vwv_record( $file ) ) || self::vwv_prepare_review( $payload ) !== $current ) {
				return self::vwv_error();
			}
			return array(
				'recipient' => $current['recipient'],
				'parts'     => array(
					array(
						'file'    => $file,
						'user'    => $user,
						'url'     => $current['url'],
						'message' => $current['title'] . "\n" . $current['date'],
					),
				),
			);
		}
		if ( 'form_link_email' === $type ) {
			return is_callable( array( 'VWV_Forms_Runtime', 'vwv_template_mail_subject' ) ) ? VWV_Forms_Runtime::vwv_template_mail_subject( $payload, $id, $current ) : self::vwv_error();
		}
		if ( 'access_link_email' === $type ) {
			return is_callable( array( 'VWV_Access_Runtime', 'vwv_template_mail_subject' ) ) ? VWV_Access_Runtime::vwv_template_mail_subject( $payload, $current ) : self::vwv_error();
		}
		if ( in_array( $type, array( 'workflow_email', 'subscription_confirm', 'reader_digest', 'reader_notice' ), true ) && is_callable( array( 'VWV_Workflows', 'vwv_template_mail_subject' ) ) ) {
			return VWV_Workflows::vwv_template_mail_subject( $type, $payload, $current );
		}
		return self::vwv_error();
	}

	/**
	 * Composes selected pending confirmation HTML and its original plain text.
	 *
	 * Only the fixed subscription/revision renderer supplies the fragment. No
	 * pending download URL is composed; the original AltBody remains unchanged.
	 *
	 * @since 1.0.0
	 * @param array  $current Original current workflow mail model.
	 * @param array  $payload Original opaque confirmation job payload.
	 * @param string $plain Complete original confirmation information.
	 * @return array|WP_Error HTML message or refusal.
	 */
	private static function vwv_pending_template_message( array $current, array $payload, $plain ) {
		if ( ! is_string( $payload['subscription'] ?? null ) || ! is_string( $payload['revision'] ?? null ) || ! is_callable( array( 'VWV_Template_Runtime', 'vwv_publication_consent' ) ) || VWV_Workflows::vwv_subscription_payload( $payload['subscription'], $payload['revision'] ) !== $current ) {
			return self::vwv_error();
		}
		$html = VWV_Template_Runtime::vwv_publication_consent( $payload['subscription'], $payload['revision'] );
		if ( ! is_string( $html ) || VWV_Workflows::vwv_subscription_payload( $payload['subscription'], $payload['revision'] ) !== $current ) {
			return self::vwv_error();
		}
		$html .= '<section><h2>' . esc_html__( 'Required workflow information', 'vaultweave' ) . '</h2><pre style="white-space:pre-wrap;">' . esc_html( $plain ) . '</pre></section>';
		return strlen( $html ) <= 131072 ? array(
			'body' => $html,
			'html' => true,
		) : self::vwv_error();
	}

	/**
	 * Composes optional fragments while retaining all original workflow text.
	 *
	 * This method runs outside metadata callbacks and stores no private DTO.
	 *
	 * @since 1.0.0
	 * @param string $type Fixed notification type.
	 * @param array  $current Fresh validated mail model.
	 * @param array  $payload Original job payload.
	 * @param int    $id Exact native job identifier.
	 * @param string $plain Original complete plain message.
	 * @return array|WP_Error Body and per-message HTML choice, or denial.
	 */
	private static function vwv_template_message( $type, array $current, array $payload, $id, $plain ) {
		$subjects = self::vwv_template_subject( $type, $current, $payload, $id );
		if ( is_wp_error( $subjects ) || ( $subjects['recipient'] ?? null ) !== ( $current['recipient'] ?? null ) || ! is_array( $subjects['parts'] ?? null ) || ! array_is_list( $subjects['parts'] ) || count( $subjects['parts'] ) > 200 ) {
			return self::vwv_error();
		}
		$parts = $subjects['parts'];
		if ( ! $parts ) {
			return array(
				'body' => $plain,
				'html' => false,
			);
		}
		if ( ! is_callable( array( 'VWV_Template_Runtime', 'vwv_has_assignment' ) ) || ! is_callable( array( 'VWV_Template_Runtime', 'vwv_render' ) ) ) {
			return self::vwv_error();
		}
		$choices = array();
		foreach ( $parts as $part ) {
			if ( ! is_array( $part ) || count( $part ) !== 4 || array_diff( array_keys( $part ), array( 'file', 'user', 'url', 'message' ) ) || ! is_int( $part['file'] ?? null ) || $part['file'] < 1 || ! is_int( $part['user'] ?? null ) || $part['user'] < 0 || ! is_string( $part['url'] ?? null ) || ! is_string( $part['message'] ?? null ) ) {
				return self::vwv_error();
			}
			$choice = VWV_Template_Runtime::vwv_has_assignment( 'email', $part['file'] );
			if ( is_wp_error( $choice ) || ! is_bool( $choice ) ) {
				return self::vwv_error();
			}
			$choices[] = $choice;
		}
		if ( ! in_array( true, $choices, true ) ) {
			return array(
				'body' => $plain,
				'html' => false,
			);
		}
		if ( 'subscription_confirm' === $type && 1 === count( $parts ) ) {
			$record = VWV_Store::vwv_record( $parts[0]['file'] );
			if ( ! is_wp_error( $record ) && 'pending_review' === ( $record['status'] ?? null ) ) {
				return self::vwv_pending_template_message( $current, $payload, $plain );
			}
		}

		$html  = '';
		$links = array();
		foreach ( $parts as $index => $part ) {
			if ( $choices[ $index ] ) {
				$account = $part['user'] > 0 ? get_userdata( $part['user'] ) : false;
				if ( $part['user'] > 0 && ! $account ) {
					return self::vwv_error();
				}
				$name     = $account ? $account->display_name : __( 'Recipient', 'vaultweave' );
				$fragment = VWV_Template_Runtime::vwv_render(
					'email',
					$part['file'],
					$part['user'],
					static function () use ( $part, $name ) {
						return array(
							'context'        => array(),
							'url'            => $part['url'],
							'recipient_name' => $name,
							'message'        => $part['message'],
						);
					}
				);
				if ( is_wp_error( $fragment ) || ! is_string( $fragment ) ) {
					return self::vwv_error();
				}
				$html .= $fragment;
			} else {
				$html .= '<p>' . nl2br( esc_html( $part['message'] ) ) . '</p>';
			}
			$links[ $part['url'] ] = $part['url'];
			if ( strlen( $html ) > 131072 ) {
				return self::vwv_error();
			}
		}
		$html .= '<section><h2>' . esc_html__( 'Required workflow information', 'vaultweave' ) . '</h2><pre style="white-space:pre-wrap;">' . esc_html( $plain ) . '</pre>';
		foreach ( $links as $url ) {
			$html .= '<p><a href="' . esc_url( $url ) . '">' . esc_html__( 'Open private file', 'vaultweave' ) . '</a></p>';
		}
		$html .= '</section>';
		return strlen( $html ) <= 131072 ? array(
			'body' => $html,
			'html' => true,
		) : self::vwv_error();
	}
}
