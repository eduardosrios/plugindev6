<?php
/**
 * Consented, scoped audience transfer receipts and native provider adapters.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Keeps consent separate from access, account identity and remote subscription.
 *
 * @since 1.0.0
 */
final class VWV_Audience {

	/**
	 * Pure current setup and privacy observer installed by the shipped runtime.
	 *
	 * @var callable|null
	 */
	private static $vwv_boundary = null;

	/**
	 * Private current credential resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_credentials = null;
	/**
	 * Trusted verified subject resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_context = null;
	/**
	 * Scoped marketing confirmation verifier.
	 *
	 * @var callable|null
	 */
	private static $vwv_confirmation = null;

	/**
	 * Returns selected numbered provider identities; status defaults to disabled.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_controls() {
		return array(
			'mailchimp'      => 41,
			'brevo'          => 42,
			'activecampaign' => 46,
			'kit'            => 50,
			'hubspot'        => 101,
			'zoho'           => 104,
			'mailerlite'     => 49,
		);
	}

	/**
	 * Injects the private resolver; OAuth refresh/rotation belongs to main.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Receives provider and nonsecret connection config.
	 * @return void
	 */
	public static function vwv_set_credentials( callable $resolver ) {
		self::$vwv_credentials = $resolver;
	}

	/**
	 * Injects actual server-verified subject/email and browser session context.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Returns user/session/email/verified and optional names.
	 * @return void
	 */
	public static function vwv_set_context( callable $resolver ) {
		self::$vwv_context = $resolver;
	}

	/**
	 * Injects a pure verifier of the exact receipt's actual marketing confirmation.
	 *
	 * @since 1.0.0
	 * @param callable $verifier Receives immutable consent receipt; strict true only.
	 * @return void
	 */
	public static function vwv_set_confirmation( callable $verifier ) {
		self::$vwv_confirmation = $verifier;
	}

	/**
	 * Saves one administrator-controlled nonsecret connection configuration.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider key.
	 * @param array  $settings Strict enabled/account/origin values.
	 * @return array|WP_Error
	 */
	public static function vwv_configure( $provider, array $settings ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( array_key_exists( 'revision', $settings ) ) {
			return self::vwv_error( 'configuration' );
		}
		$settings['revision'] = bin2hex( random_bytes( 16 ) );
		$actor                = self::vwv_actor();
		$initial              = VWV_Admission::vwv_read();
		$data                 = is_wp_error( $initial ) ? $initial : self::vwv_namespace( $initial );
		if ( is_wp_error( $data ) || ! is_string( $provider ) ) {
			return self::vwv_error( 'configuration' );
		}
		$expected = $data['providers'][ $provider ] ?? null;
		$boundary = self::vwv_boundary( $initial, 'configure', array( $provider, $expected, $settings ), $actor );
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $provider, $settings, $expected, $actor, $boundary ) {
				$current = self::vwv_boundary( $state, 'configure', array( $provider, $expected, $settings ), $actor );
				if ( is_wp_error( $current ) || $current !== $boundary ) {
					return self::vwv_error( 'boundary' );
				}
				return self::vwv_configure_candidate( $state, $provider, $settings, $expected, $actor, false );
			}
		);
	}

	/**
	 * Saves explicit per-file targets and the exact consent purpose revision.
	 *
	 * @since 1.0.0
	 * @param int    $file Existing protected file.
	 * @param array  $targets Provider to lists/tags mapping.
	 * @param string $purpose Exact displayed purpose/text version identifier.
	 * @param bool   $double Whether local marketing confirmation is required.
	 * @return array|WP_Error
	 */
	public static function vwv_assign( $file, array $targets, $purpose, $double = true ) {
		$targets = self::vwv_targets( $targets );
		if ( is_wp_error( $targets ) || ! self::vwv_identifier( $purpose ) || ! is_bool( $double ) ) {
			return self::vwv_error( 'assignment' );
		}
		$assignment = array(
			'targets'  => $targets,
			'purpose'  => $purpose,
			'double'   => $double,
			'revision' => bin2hex( random_bytes( 16 ) ),
		);
		$initial    = VWV_Admission::vwv_read();
		$data       = is_wp_error( $initial ) ? $initial : self::vwv_namespace( $initial );
		if ( is_wp_error( $data ) || ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'assignment' );
		}
		$actor    = self::vwv_actor();
		$expected = $data['files'][ $file ] ?? null;
		$boundary = self::vwv_boundary( $initial, 'assign', array( $file, $expected, $assignment ), $actor );
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $assignment, $expected, $actor, $boundary ) {
				$current = self::vwv_boundary( $state, 'assign', array( $file, $expected, $assignment ), $actor );
				if ( is_wp_error( $current ) || $current !== $boundary ) {
					return self::vwv_error( 'boundary' );
				}
				return self::vwv_assign_candidate( $state, $file, $assignment, $expected, $actor, false );
			}
		);
	}

	/**
	 * Reads a typed same-candidate assignment without changing policy.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @param int   $file Protected file ID.
	 * @return array|WP_Error
	 */
	public static function vwv_assignments( array $state, $file ) {
		$data = self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ! is_int( $file ) || 1 > $file ) {
			return is_wp_error( $data ) ? $data : self::vwv_error( 'assignment' );
		}
		$row = $data['files'][ $file ] ?? array();
		if ( array() === $row ) {
			return $row;
		}
		if ( ! is_array( $row ) || ! self::vwv_identifier( $row['purpose'] ?? null ) || ! is_bool( $row['double'] ?? null ) || ! self::vwv_digest( $row['revision'] ?? null, 32 ) || ! is_array( $row['targets'] ?? null ) || is_wp_error( self::vwv_targets( $row['targets'] ) ) ) {
			return self::vwv_error( 'assignment' );
		}
		return $row;
	}

	/**
	 * Describes real disabled/missing-setup states without provider traffic.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected connector.
	 * @return array|WP_Error
	 */
	public static function vwv_status( $provider ) {
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ! is_string( $provider ) || ! isset( self::vwv_controls()[ $provider ] ) ) {
			return self::vwv_error( 'configuration' );
		}
		$config = $data['providers'][ $provider ] ?? null;
		$status = ! is_array( $config ) || empty( $config['enabled'] ) ? 'disabled' : 'configuration_required';
		if ( 'disabled' !== $status && ! is_wp_error( self::vwv_connection( $provider, $config ) ) ) {
			$status = 'ready';
		}
		return array(
			'provider'      => self::vwv_controls()[ $provider ],
			'status'        => $status,
			'live_verified' => false,
			'csv_only'      => 'mailerlite' === $provider,
			'warning'       => 'configuration_required' === $status ? __( 'Configure this provider account, credentials and selected targets before transferring consented contacts.', 'vaultweave' ) : '',
		);
	}

	/**
	 * Performs a real bounded read-only authentication probe, never a subscription.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider key.
	 * @return array|WP_Error Sanitized probe outcome without contact data.
	 */
	public static function vwv_test( $provider ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) || ! is_string( $provider ) || ! isset( self::vwv_controls()[ $provider ] ) ) {
			return self::vwv_error( 'permission' );
		}
		$state  = VWV_Admission::vwv_read();
		$data   = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		$config = is_array( $data ) ? ( $data['providers'][ $provider ] ?? null ) : null;
		if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) ) {
			return self::vwv_error( 'disabled' );
		}
		if ( 'mailerlite' === $provider ) {
			return array(
				'status'      => 'csv_only',
				'remote_test' => false,
			);
		}
		$paths = array(
			'mailchimp'      => array( '/lists?count=1', 'lists' ),
			'brevo'          => array( '/contacts/lists?limit=1&offset=0', 'lists' ),
			'activecampaign' => array( '/lists?limit=1&offset=0', 'lists' ),
			'kit'            => array( '/tags?per_page=1', 'tags' ),
			'hubspot'        => array( '/crm/lists/2026-09/all', 'lists' ),
			'zoho'           => array( '/Contacts/search?email=', 'data' ),
		);
		$path  = $paths[ $provider ][0];
		if ( 'zoho' === $provider ) {
			$person = self::vwv_subject();
			if ( is_wp_error( $person ) ) {
				return $person;
			}
			$path .= rawurlencode( $person['email'] );
		}
		$result = self::vwv_request(
			$provider,
			$config,
			'hubspot' === $provider ? 'POST' : 'GET',
			$path,
			'hubspot' === $provider ? array(
				'objectTypeId'    => '0-1',
				'processingTypes' => array( 'MANUAL' ),
				'count'           => 1,
			) : null
		);
		if ( is_wp_error( $result ) || ( array() !== $result && ! is_array( $result[ $paths[ $provider ][1] ] ?? null ) ) || ( array() === $result && 'zoho' !== $provider ) ) {
			return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
		}
		return array(
			'status'      => 'authenticated_read',
			'remote_test' => true,
			'tested'      => time(),
			'revision'    => $config['revision'],
		);
	}

	/**
	 * Captures explicit consent and durable transfer receipts; never sends inline.
	 *
	 * @since 1.0.0
	 * @param int    $file Intended file.
	 * @param bool   $affirmative Actual unchecked-by-default affirmative choice.
	 * @param string $operation Stable server/request operation identifier.
	 * @return array|WP_Error
	 */
	public static function vwv_submit( $file, $affirmative, $operation ) {
		$subject = self::vwv_subject();
		if ( true !== $affirmative || is_wp_error( $subject ) || ! self::vwv_digest( $operation, 64 ) ) {
			return self::vwv_error( 'consent' );
		}
		$initial    = VWV_Admission::vwv_read();
		$assignment = is_wp_error( $initial ) ? $initial : self::vwv_assignments( $initial, $file );
		$actor      = array(
			'user'    => $subject['user'],
			'session' => $subject['session'],
		);
		$binding    = array( $file, $operation, $subject, $assignment );
		$boundary   = is_wp_error( $initial ) ? $initial : self::vwv_boundary( $initial, 'submit', $binding, $actor );
		if ( is_wp_error( $assignment ) || ! $assignment || is_wp_error( $boundary ) ) {
			return self::vwv_error( 'consent' );
		}
		$id = self::vwv_intended_receipt( $file, $operation, $subject['user'], $subject['session'] );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$now   = time();
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $subject, $id, $now, $assignment, $actor, $binding, $boundary ) {
				$before = $state;
				if ( self::vwv_subject() !== $subject || self::vwv_assignments( $state, $file ) !== $assignment || self::vwv_boundary( $state, 'submit', $binding, $actor ) !== $boundary ) {
					return self::vwv_error( 'consent' );
				}
				$data       = self::vwv_namespace( $state );
				$assignment = self::vwv_assignments( $state, $file );
				if ( is_wp_error( $data ) || is_wp_error( $assignment ) || ! $assignment ) {
					return self::vwv_error( 'assignment' );
				}
				if ( isset( $data['receipts'][ $id ] ) ) {
					$previous = $data['receipts'][ $id ];
					return is_array( $previous ) && ( $previous['subject'] ?? null ) === $subject && ( $previous['assignment'] ?? null ) === $assignment ? $state : self::vwv_error( 'operation' );
				}
				if ( count( $data['receipts'] ) >= 10000 ) {
					return self::vwv_error( 'capacity' );
				}
				$deliveries = array();
				foreach ( $assignment['targets'] as $provider => $target ) {
					$config = $data['providers'][ $provider ] ?? null;
					if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) ) {
						continue;
					}
					$deliveries[ $provider ] = array(
						'revision' => $config['revision'],
						'status'   => 'queued',
						'remote'   => '',
						'steps'    => array(),
						'lease'    => '',
						'until'    => 0,
						'attempts' => 0,
						'retry'    => 0,
						'error'    => '',
					);
				}
				if ( ! $deliveries ) {
					return self::vwv_error( 'disabled' );
				}
				$scope                      = hash( 'sha256', $file . ':' . $subject['email'] . ':' . $assignment['purpose'] );
				$data['consents'][ $scope ] = $id;
				$data['receipts'][ $id ]    = array(
					'id'         => $id,
					'file'       => $file,
					'subject'    => $subject,
					'assignment' => $assignment,
					'scope'      => $scope,
					'created'    => $now,
					'confirmed'  => $assignment['double'] ? 0 : $now,
					'withdrawn'  => false,
					'deliveries' => $deliveries,
				);
				$state['audience']          = $data;
				return self::vwv_privacy_publish( $before, $state );
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$row = $saved['audience']['receipts'][ $id ];
		if ( $row['confirmed'] && ! isset( $initial['audience']['receipts'][ $id ] ) ) {
			self::vwv_queue_verified_lead( $id, $file );
		}
		return array(
			'receipt'   => $id,
			'status'    => $row['confirmed'] ? 'queued' : 'confirmation_required',
			'providers' => array_keys( $row['deliveries'] ),
		);
	}

	/**
	 * Confirms only server-verified marketing purpose/target/subject proof.
	 *
	 * @since 1.0.0
	 * @param string $id Consent receipt.
	 * @return array|WP_Error
	 */
	public static function vwv_confirm( $id ) {
		$row = self::vwv_owned( $id );
		if ( is_wp_error( $row ) || ! is_callable( self::$vwv_confirmation ) || true !== call_user_func( self::$vwv_confirmation, $row ) ) {
			return self::vwv_error( 'confirmation' );
		}
		$subject = self::vwv_subject();
		$initial = VWV_Admission::vwv_read();
		if ( is_wp_error( $subject ) || is_wp_error( $initial ) ) {
			return self::vwv_error( 'consent' );
		}
		$actor    = array(
			'user'    => $subject['user'],
			'session' => $subject['session'],
		);
		$binding  = array( $id, $row, $subject );
		$boundary = self::vwv_boundary( $initial, 'confirm', $binding, $actor );
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		$now   = time();
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $row, $now, $subject, $actor, $binding, $boundary ) {
				$before = $state;
				if ( self::vwv_subject() !== $subject || self::vwv_boundary( $state, 'confirm', $binding, $actor ) !== $boundary ) {
					return self::vwv_error( 'consent' );
				}
				$data    = self::vwv_namespace( $state );
				$current = self::vwv_current( $data, $id );
				if ( is_wp_error( $current ) || $current['assignment'] !== $row['assignment'] || $current['subject'] !== $row['subject'] || ! self::vwv_owner_current( $current, $subject ) ) {
					return self::vwv_error( 'consent' );
				}
				$data['receipts'][ $id ]['confirmed'] = $current['confirmed'] ? $current['confirmed'] : $now;
				$state['audience']                    = $data;
				return self::vwv_privacy_publish( $before, $state );
			}
		);
		if ( ! is_wp_error( $saved ) && ! $row['confirmed'] ) {
			self::vwv_queue_verified_lead( $id, $row['file'] );
		}
		return $saved;
	}

	/**
	 * Confirms a lead is still current for an outgoing webhook job.
	 *
	 * @since 1.0.0
	 * @param string $id Private consent receipt identity.
	 * @param int    $file Scoped protected file or package.
	 * @return bool Whether the verified, nonwithdrawn consent remains current.
	 */
	public static function vwv_webhook_lead_current( string $id, int $file ): bool {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || is_wp_error( VWV_Reports::vwv_email_purpose_privacy( $state, 'audience_email' ) ) ) {
			return false;
		}
		$row = self::vwv_current( self::vwv_namespace( $state ), $id );
		return ! is_wp_error( $row ) && $row['file'] === $file && $row['confirmed'] > 0;
	}

	/**
	 * Queues the safe event after persisting the first affirmative confirmation.
	 *
	 * @since 1.0.0
	 * @param string $id Private consent receipt identity.
	 * @param int    $file Scoped protected file or package.
	 * @return void
	 */
	private static function vwv_queue_verified_lead( string $id, int $file ): void {
		if ( is_callable( array( 'VWV_Operator_UI', 'vwv_queue_event' ) ) ) {
			VWV_Operator_UI::vwv_queue_event(
				'lead',
				$file,
				hash( 'sha256', 'lead:' . $id ),
				array(
					'outcome'   => 'verified',
					'consented' => true,
				),
				$id
			);
		}
	}

	/**
	 * Withdraws locally without clearing any provider suppression or opt-out.
	 *
	 * @since 1.0.0
	 * @param string $id Owned consent receipt.
	 * @return array|WP_Error
	 */
	public static function vwv_withdraw( $id ) {
		$row = self::vwv_owned( $id );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$subject = self::vwv_subject();
		$initial = VWV_Admission::vwv_read();
		if ( is_wp_error( $subject ) || is_wp_error( $initial ) ) {
			return self::vwv_error( 'consent' );
		}
		$actor    = array(
			'user'    => $subject['user'],
			'session' => $subject['session'],
		);
		$binding  = array( $id, $row, $subject );
		$boundary = self::vwv_boundary( $initial, 'withdraw', $binding, $actor );
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $row, $subject, $actor, $binding, $boundary ) {
				$before = $state;
				if ( self::vwv_subject() !== $subject || self::vwv_boundary( $state, 'withdraw', $binding, $actor ) !== $boundary ) {
					return self::vwv_error( 'consent' );
				}
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) || ! isset( $data['receipts'][ $id ] ) || $data['receipts'][ $id ] !== $row || ! self::vwv_owner_current( $row, $subject ) ) {
					return self::vwv_error( 'consent' );
				}
				$data['receipts'][ $id ]['withdrawn'] = true;
				$state['audience']                    = $data;
				return self::vwv_privacy_publish( $before, $state );
			}
		);
	}

	/**
	 * Returns bounded pending receipt/provider pairs for main-owned scheduling.
	 *
	 * @since 1.0.0
	 * @param int $limit Maximum pairs, 1 through 100.
	 * @return array|WP_Error
	 */
	public static function vwv_pending( $limit = 25 ) {
		if ( ! is_int( $limit ) || 1 > $limit || 100 < $limit ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		$result = array();
		foreach ( $data['receipts'] as $id => $unused ) {
			$row = self::vwv_current( $data, $id );
			if ( is_wp_error( $row ) || ! $row['confirmed'] ) {
				continue;
			}
			foreach ( $row['deliveries'] as $provider => $delivery ) {
				if ( 'mailerlite' !== $provider && ! is_wp_error( self::vwv_current( $data, $id, $provider ) ) && in_array( $delivery['status'], array( 'queued', 'retry', 'partial' ), true ) && $delivery['retry'] <= time() && $delivery['until'] <= time() ) {
					$result[] = array(
						'receipt'  => $id,
						'provider' => $provider,
					);
					if ( count( $result ) >= $limit ) {
						return $result;
					}
				}
			}
		}
		return $result;
	}

	/**
	 * Executes one durable receipt's provider delivery outside every CAS callback.
	 *
	 * Main's internal worker owns scheduling/authorization; no public route exists.
	 *
	 * @since 1.0.0
	 * @param string $id Persisted consent receipt.
	 * @param string $provider Intended configured provider.
	 * @return array|WP_Error
	 */
	public static function vwv_process( $id, $provider ) {
		if ( ! self::vwv_digest( $id, 64 ) || ! is_string( $provider ) || 'mailerlite' === $provider || ! isset( self::vwv_controls()[ $provider ] ) ) {
			return self::vwv_error( 'receipt' );
		}
		$lease = bin2hex( random_bytes( 16 ) );
		$now   = time();
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $provider, $lease, $now ) {
				$before = $state;
				$data   = self::vwv_namespace( $state );
				$row    = self::vwv_current( $data, $id, $provider );
				if ( is_wp_error( $row ) || ! $row['confirmed'] ) {
					return self::vwv_error( 'consent' );
				}
				$delivery = $row['deliveries'][ $provider ];
				if ( ! in_array( $delivery['status'], array( 'queued', 'retry', 'partial' ), true ) ) {
					return self::vwv_privacy_publish( $before, $state );
				}
				if ( 12 <= $delivery['attempts'] ) {
					$delivery['status']                                 = 'error';
					$delivery['error']                                  = 'vwv_audience_attempts_exhausted';
					$delivery['lease']                                  = '';
					$delivery['until']                                  = 0;
					$data['receipts'][ $id ]['deliveries'][ $provider ] = $delivery;
					$state['audience']                                  = $data;
					return self::vwv_privacy_publish( $before, $state );
				}
				if ( $delivery['until'] > $now || $delivery['retry'] > $now ) {
					return self::vwv_error( 'busy', true );
				}
				$delivery['lease'] = $lease;
				$delivery['until'] = $now + 30;
				++$delivery['attempts'];
				$data['receipts'][ $id ]['deliveries'][ $provider ] = $delivery;
				$state['audience']                                  = $data;
				return self::vwv_privacy_publish( $before, $state );
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$delivery = $saved['audience']['receipts'][ $id ]['deliveries'][ $provider ];
		if ( $delivery['lease'] !== $lease ) {
			return array(
				'receipt'  => $id,
				'provider' => $provider,
				'status'   => $delivery['status'],
			);
		}
		$result = self::vwv_deliver( $id, $provider, $lease );
		$latest = VWV_Admission::vwv_read();
		if ( ! is_wp_error( $latest ) ) {
			$delivery = $latest['audience']['receipts'][ $id ]['deliveries'][ $provider ] ?? $delivery;
		}
		$patch = is_wp_error( $result ) ? array(
			'status' => $delivery['remote'] ? 'partial' : 'retry',
			'error'  => $result->get_error_code(),
			'retry'  => time() + min( 3600, max( (int) ( $result->get_error_data()['retry_after'] ?? 0 ), 30 * ( 2 ** min( 7, $delivery['attempts'] ) ) ) ),
		) : array(
			'status' => $result['status'],
			'error'  => '',
			'retry'  => 0,
		);
		if ( is_wp_error( $result ) && ( 12 <= $delivery['attempts'] || ! ( $result->get_error_data()['retryable'] ?? false ) ) ) {
			$patch['status'] = 'error';
		}
		$patch['lease'] = '';
		$patch['until'] = 0;
		$updated        = self::vwv_checkpoint( $id, $provider, $lease, $patch );
		return is_wp_error( $updated ) ? $updated : ( is_wp_error( $result ) ? $result : array(
			'receipt'  => $id,
			'provider' => $provider,
			'status'   => $result['status'],
		) );
	}

	/**
	 * Exports MailerLite-shaped consented rows; no MailerLite transport exists.
	 *
	 * @since 1.0.0
	 * @param int $file Actual owned file.
	 * @return string|WP_Error CSV with quoted email/name columns.
	 */
	public static function vwv_csv( $file ) {
		$record = is_int( $file ) && 0 < $file ? VWV_Store::vwv_record( $file ) : null;
		if ( ! is_array( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== (int) ( $record['owner'] ?? 0 ) ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || true !== ( $data['providers']['mailerlite']['enabled'] ?? false ) ) {
			return self::vwv_error( 'disabled' );
		}
		$csv  = '"email","name"' . "\r\n";
		$seen = array();
		foreach ( $data['receipts'] as $id => $unused ) {
			$row = self::vwv_current( $data, $id, 'mailerlite' );
			if ( is_wp_error( $row ) || $row['file'] !== $file || ! $row['confirmed'] || isset( $seen[ $row['subject']['email'] ] ) ) {
				continue;
			}
			$values = array( $row['subject']['email'], trim( $row['subject']['first'] . ' ' . $row['subject']['last'] ) );
			foreach ( $values as &$value ) {
				$value = preg_match( '/^[=+@\-\t\r]/', $value ) ? "'" . $value : $value;
				$value = '"' . str_replace( '"', '""', $value ) . '"';
			}
			unset( $value );
			$csv                             .= implode( ',', $values ) . "\r\n";
			$seen[ $row['subject']['email'] ] = true;
		}
		return $csv;
	}

	/**
	 * Runs provider-specific native upserts and idempotent selected associations.
	 *
	 * @since 1.0.0
	 * @param string $id Receipt identifier.
	 * @param string $provider Provider key.
	 * @param string $lease Current worker lease.
	 * @return array|WP_Error
	 */
	private static function vwv_deliver( $id, $provider, $lease ) {
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		$row   = self::vwv_current( $data, $id, $provider );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$person = $row['subject'];
		$target = $row['assignment']['targets'][ $provider ];
		$email  = rawurlencode( $person['email'] );
		$remote = $row['deliveries'][ $provider ]['remote'];
		if ( 'mailchimp' === $provider ) {
			$pending = false;
			foreach ( $target['lists'] as $list ) {
				$path  = '/lists/' . rawurlencode( $list ) . '/members/' . md5( $person['email'] );
				$found = self::vwv_http( $id, $provider, $lease, 'GET', $path, null, true );
				if ( is_wp_error( $found ) ) {
					return $found;
				}
				if ( $found && ! in_array( $found['status'] ?? null, array( 'subscribed', 'pending' ), true ) ) {
					return array( 'status' => 'suppressed' );
				}
				$result = self::vwv_http(
					$id,
					$provider,
					$lease,
					'PUT',
					$path,
					array(
						'email_address' => $person['email'],
						'status_if_new' => 'pending',
						'tags'          => $target['tags'],
					)
				);
				if ( is_wp_error( $result ) || ! self::vwv_identifier( $result['id'] ?? null ) || ! in_array( $result['status'] ?? null, array( 'subscribed', 'pending' ), true ) ) {
					return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
				}
				$recorded = self::vwv_checkpoint(
					$id,
					$provider,
					$lease,
					array(
						'remote' => $result['id'],
						'step'   => 'list:' . $list,
					)
				);
				if ( is_wp_error( $recorded ) ) {
					return $recorded;
				}
				if ( 'pending' === $result['status'] ) {
					$pending = true;
				}
			}
			return array( 'status' => empty( $pending ) ? 'synced' : 'provider_pending' );
		}
		if ( 'brevo' === $provider ) {
			$found = self::vwv_http( $id, $provider, $lease, 'GET', '/contacts/' . $email, null, true );
			if ( is_wp_error( $found ) ) {
				return $found;
			}
			if ( $found && ( ! is_bool( $found['emailBlacklisted'] ?? null ) || true === $found['emailBlacklisted'] ) ) {
				return array( 'status' => 'suppressed' );
			}
			$result = self::vwv_http(
				$id,
				$provider,
				$lease,
				'POST',
				'/contacts',
				array(
					'email'         => $person['email'],
					'listIds'       => array_map( 'intval', $target['lists'] ),
					'updateEnabled' => true,
				)
			);
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$contact = $result['id'] ?? ( $found['id'] ?? null );
			if ( ! self::vwv_native_id( $contact ) ) {
				return self::vwv_error( 'response', true );
			}
			$result = self::vwv_checkpoint( $id, $provider, $lease, array( 'remote' => (string) $contact ) );
			return is_wp_error( $result ) ? $result : array( 'status' => 'contact_synced' );
		}
		if ( 'activecampaign' === $provider ) {
			$result = self::vwv_http(
				$id,
				$provider,
				$lease,
				'POST',
				'/contact/sync',
				array(
					'contact' => array(
						'email'     => $person['email'],
						'firstName' => $person['first'],
						'lastName'  => $person['last'],
					),
				)
			);
			$remote = is_array( $result ) ? ( $result['contact']['id'] ?? null ) : null;
			if ( is_wp_error( $result ) || ! self::vwv_native_id( $remote ) ) {
				return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
			}
			$result = self::vwv_checkpoint( $id, $provider, $lease, array( 'remote' => (string) $remote ) );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$found = self::vwv_http( $id, $provider, $lease, 'GET', '/contacts/' . $remote . '/contactLists' );
			if ( is_wp_error( $found ) || ! is_array( $found['contactLists'] ?? null ) || count( $found['contactLists'] ) > 1000 || ( isset( $found['meta']['total'] ) && ( ! ctype_digit( (string) $found['meta']['total'] ) || (int) $found['meta']['total'] > count( $found['contactLists'] ) ) ) ) {
				return is_wp_error( $found ) ? $found : self::vwv_error( 'response' );
			}
			foreach ( $target['lists'] as $list ) {
				$existing = null;
				foreach ( $found['contactLists'] as $membership ) {
					if ( ! is_array( $membership ) || ! self::vwv_native_id( $membership['list'] ?? null ) || ! in_array( (string) ( $membership['status'] ?? '' ), array( '0', '1', '2', '3' ), true ) ) {
						return self::vwv_error( 'membership_coverage' );
					}
					if ( (string) ( $membership['list'] ?? '' ) === $list ) {
						$existing = (string) ( $membership['status'] ?? '' );
					}
				}
				if ( null !== $existing && '1' !== $existing ) {
					return array( 'status' => 'suppressed' );
				}
				if ( null === $existing ) {
					$result = self::vwv_http(
						$id,
						$provider,
						$lease,
						'POST',
						'/contactLists',
						array(
							'contactList' => array(
								'contact' => $remote,
								'list'    => $list,
								'status'  => 1,
							),
						)
					);
					if ( is_wp_error( $result ) || ! self::vwv_native_id( $result['contactList']['id'] ?? null ) ) {
						return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
					}
				}
			}
		}
		if ( 'kit' === $provider ) {
			$result = self::vwv_http(
				$id,
				$provider,
				$lease,
				'POST',
				'/subscribers',
				array(
					'email_address' => $person['email'],
					'first_name'    => $person['first'],
					'state'         => 'active',
				)
			);
			$remote = is_array( $result ) ? ( $result['subscriber']['id'] ?? null ) : null;
			if ( is_wp_error( $result ) || ! self::vwv_native_id( $remote ) || ! is_string( $result['subscriber']['state'] ?? null ) ) {
				return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
			}
			if ( 'active' !== $result['subscriber']['state'] ) {
				return array( 'status' => 'suppressed' );
			}
		}
		if ( 'hubspot' === $provider ) {
			$result = self::vwv_http( $id, $provider, $lease, 'GET', '/crm/objects/2026-09/contacts/' . $email . '?idProperty=email', null, true );
			if ( array() === $result ) {
				$result = self::vwv_http(
					$id,
					$provider,
					$lease,
					'POST',
					'/crm/objects/2026-09/contacts',
					array(
						'properties' => array(
							'email'     => $person['email'],
							'firstname' => $person['first'],
							'lastname'  => $person['last'],
						),
					)
				);
				if ( is_wp_error( $result ) && 409 === ( $result->get_error_data()['status'] ?? 0 ) ) {
					$result = self::vwv_http( $id, $provider, $lease, 'GET', '/crm/objects/2026-09/contacts/' . $email . '?idProperty=email' );
				}
			}
			$remote = is_array( $result ) ? ( $result['id'] ?? null ) : null;
			if ( is_wp_error( $result ) || ! self::vwv_native_id( $remote ) ) {
				return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
			}
			$checkpoint = self::vwv_checkpoint( $id, $provider, $lease, array( 'remote' => (string) $remote ) );
			if ( is_wp_error( $checkpoint ) ) {
				return $checkpoint;
			}
			foreach ( $target['lists'] as $list ) {
				$definition = self::vwv_http( $id, $provider, $lease, 'GET', '/crm/lists/2026-09/' . $list );
				if ( is_wp_error( $definition ) || (string) ( $definition['list']['listId'] ?? '' ) !== $list || '0-1' !== ( $definition['list']['objectTypeId'] ?? null ) || 'MANUAL' !== ( $definition['list']['processingType'] ?? null ) ) {
					return is_wp_error( $definition ) ? $definition : self::vwv_error( 'manual_contact_list' );
				}
				$result = self::vwv_http( $id, $provider, $lease, 'PUT', '/crm/lists/2026-09/' . $list . '/memberships/add', array( (string) $remote ) );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$membership = self::vwv_http( $id, $provider, $lease, 'GET', '/crm/lists/2026-09/records/0-1/' . $remote . '/memberships' );
				if ( is_wp_error( $membership ) || ! is_array( $membership['results'] ?? null ) || ! in_array( $list, array_map( 'strval', array_column( $membership['results'], 'listId' ) ), true ) ) {
					return is_wp_error( $membership ) ? $membership : self::vwv_error( 'membership_unconfirmed', true );
				}
			}
		}
		if ( 'zoho' === $provider ) {
			$result = self::vwv_http( $id, $provider, $lease, 'GET', '/Contacts/search?email=' . $email );
			if ( is_wp_error( $result ) || ( array() !== $result && ! is_array( $result['data'] ?? null ) ) ) {
				return is_wp_error( $result ) ? $result : self::vwv_error( 'response' );
			}
			$matches = $result['data'] ?? array();
			if ( count( $matches ) > 1 || ( $matches && ! is_bool( $matches[0]['Email_Opt_Out'] ?? null ) ) ) {
				return self::vwv_error( 'response' );
			}
			if ( $matches && true === $matches[0]['Email_Opt_Out'] ) {
				return array( 'status' => 'suppressed' );
			}
			if ( '' === $person['last'] ) {
				return self::vwv_error( 'required_surname' );
			}
			$result = self::vwv_http(
				$id,
				$provider,
				$lease,
				'POST',
				'/Contacts/upsert',
				array(
					'data'                   => array(
						array(
							'Last_Name' => $person['last'],
							'Email'     => $person['email'],
						),
					),
					'duplicate_check_fields' => array( 'Email' ),
				)
			);
			$native = self::vwv_zoho_result( $result );
			if ( is_wp_error( $native ) ) {
				return $native;
			}
			$remote = $native['details']['id'] ?? null;
			if ( ! self::vwv_native_id( $remote ) ) {
				return self::vwv_error( 'response' );
			}
		}
		if ( ! self::vwv_native_id( $remote ) ) {
			return self::vwv_error( 'response' );
		}
		$result = self::vwv_checkpoint( $id, $provider, $lease, array( 'remote' => (string) $remote ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		foreach ( $target['tags'] as $tag ) {
			if ( 'activecampaign' === $provider ) {
				$result = self::vwv_http(
					$id,
					$provider,
					$lease,
					'POST',
					'/contactTags',
					array(
						'contactTag' => array(
							'contact' => (string) $remote,
							'tag'     => $tag,
						),
					)
				);
				if ( ! is_wp_error( $result ) && ! self::vwv_native_id( $result['contactTag']['id'] ?? null ) ) {
					$result = self::vwv_error( 'response' );
				}
			} elseif ( 'kit' === $provider ) {
				$result = self::vwv_http( $id, $provider, $lease, 'POST', '/tags/' . $tag . '/subscribers/' . $remote, new stdClass() );
				if ( ! is_wp_error( $result ) && (string) ( $result['subscriber']['id'] ?? '' ) !== (string) $remote ) {
					$result = self::vwv_error( 'response' );
				}
				if ( ! is_wp_error( $result ) && 'active' !== ( $result['subscriber']['state'] ?? null ) ) {
					return array( 'status' => 'suppressed' );
				}
			} elseif ( 'zoho' === $provider ) {
				$result = self::vwv_http(
					$id,
					$provider,
					$lease,
					'POST',
					'/Contacts/actions/add_tags',
					array(
						'tags'       => array( array( 'id' => $tag ) ),
						'ids'        => array( (string) $remote ),
						'over_write' => false,
					)
				);
				$result = self::vwv_zoho_result( $result );
			}
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$result = self::vwv_checkpoint( $id, $provider, $lease, array( 'step' => 'tag:' . $tag ) );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return array( 'status' => in_array( $provider, array( 'hubspot', 'zoho' ), true ) ? 'contact_synced' : 'synced' );
	}

	/**
	 * Checks each Zoho record instead of trusting an HTTP-success envelope.
	 *
	 * @since 1.0.0
	 * @param mixed $result Parsed provider response.
	 * @return array|WP_Error
	 */
	private static function vwv_zoho_result( $result ) {
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$record = $result['data'][0] ?? null;
		return is_array( $result['data'] ?? null ) && 1 === count( $result['data'] ) && is_array( $record ) && 'SUCCESS' === ( $record['code'] ?? null ) && 'success' === ( $record['status'] ?? null ) ? $record : self::vwv_error( 'record' );
	}

	/**
	 * Uses bounded native HTTP only after renewing current consent/worker lease.
	 *
	 * @since 1.0.0
	 * @param string $id Receipt ID.
	 * @param string $provider Provider key.
	 * @param string $lease Worker lease.
	 * @param string $method Native HTTP method.
	 * @param string $path Authored provider path.
	 * @param mixed  $body JSON body or null.
	 * @param bool   $missing Whether native 404 means absent contact.
	 * @return array|WP_Error
	 */
	private static function vwv_http( $id, $provider, $lease, $method, $path, $body = null, $missing = false ) {
		$state = self::vwv_checkpoint( $id, $provider, $lease, array() );
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		return self::vwv_request( $provider, $state['audience']['providers'][ $provider ], $method, $path, $body, $missing );
	}

	/**
	 * Sends a fixed authored provider request with private native authentication.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $config Current approved configuration.
	 * @param string $method Native method.
	 * @param string $path Authored relative path.
	 * @param mixed  $body Optional native JSON body.
	 * @param bool   $missing Whether 404 means absence.
	 * @return array|WP_Error
	 */
	private static function vwv_request( $provider, array $config, $method, $path, $body = null, $missing = false ) {
		$connection = self::vwv_connection( $provider, $config );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		$headers = array(
			'Accept'       => 'application/json',
			'Content-Type' => 'application/json',
		);
		if ( 'brevo' === $provider ) {
			$headers['api-key'] = $connection['token'];
		} elseif ( 'activecampaign' === $provider ) {
			$headers['Api-Token'] = $connection['token'];
		} else {
			$headers['Authorization'] = ( 'zoho' === $provider ? 'Zoho-oauthtoken ' : 'Bearer ' ) . $connection['token'];
		}
		$args = array(
			'method'              => $method,
			'headers'             => $headers,
			'timeout'             => 10,
			'redirection'         => 0,
			'sslverify'           => true,
			'reject_unsafe_urls'  => true,
			'limit_response_size' => 262144,
		);
		if ( null !== $body ) {
			$args['body'] = wp_json_encode( $body );
		}
		$response = wp_safe_remote_request( $config['origin'] . $path, $args );
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'transport', true );
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( 404 === $status && $missing ) {
			return array();
		}
		if ( 200 > $status || 300 <= $status ) {
			$error = self::vwv_error( 'http_' . $status, 429 === $status || 500 <= $status );
			$error->add_data(
				array(
					'retryable'   => 429 === $status || 500 <= $status,
					'status'      => $status,
					'retry_after' => min( 3600, max( 0, (int) wp_remote_retrieve_header( $response, 'retry-after' ) ) ),
				)
			);
			return $error;
		}
		$raw = wp_remote_retrieve_body( $response );
		if ( 204 === $status && '' === $raw ) {
			return array();
		}
		$result = json_decode( $raw, true, 32 );
		return is_array( $result ) && strlen( $raw ) < 262144 ? $result : self::vwv_error( 'response' );
	}

	/**
	 * Persists a delivery step while rechecking exact consent/configuration.
	 *
	 * @since 1.0.0
	 * @param string $id Receipt ID.
	 * @param string $provider Provider key.
	 * @param string $lease Worker lease.
	 * @param array  $patch Internal bounded step/status patch.
	 * @return array|WP_Error
	 */
	private static function vwv_checkpoint( $id, $provider, $lease, array $patch ) {
		$now = time();
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $provider, $lease, $patch, $now ) {
				$before = $state;
				$data   = self::vwv_namespace( $state );
				$row    = self::vwv_current( $data, $id, $provider );
				if ( is_wp_error( $row ) || ! $row['confirmed'] ) {
					return self::vwv_error( 'consent' );
				}
				$delivery = $row['deliveries'][ $provider ];
				if ( ! hash_equals( $delivery['lease'], $lease ) || $delivery['until'] <= $now ) {
					return self::vwv_error( 'lease', true );
				}
				$delivery['until'] = $now + 30;
				if ( isset( $patch['step'] ) ) {
					$delivery['steps'][ $patch['step'] ] = true;
					unset( $patch['step'] );
				}
				$data['receipts'][ $id ]['deliveries'][ $provider ] = array_merge( $delivery, $patch );
				$state['audience']                                  = $data;
				return self::vwv_privacy_publish( $before, $state );
			}
		);
	}

	/**
	 * Rejects withdrawn, superseded, malformed or reconfigured consent receipts.
	 *
	 * @since 1.0.0
	 * @param mixed  $data Parsed namespace.
	 * @param string $id Receipt ID.
	 * @param string $provider Optional intended provider.
	 * @return array|WP_Error
	 */
	private static function vwv_current( $data, $id, $provider = '' ) {
		if ( is_wp_error( $data ) || ! is_array( $data ) || ! self::vwv_digest( $id, 64 ) ) {
			return self::vwv_error( 'receipt' );
		}
		$row = $data['receipts'][ $id ] ?? null;
		if ( ! is_array( $row ) || ( $row['id'] ?? null ) !== $id || ! is_int( $row['file'] ?? null ) || 1 > $row['file'] || ! is_array( $row['assignment'] ?? null ) || ! self::vwv_person( $row['subject'] ?? null ) || ! self::vwv_digest( $row['scope'] ?? null, 64 ) || ! is_array( $row['deliveries'] ?? null ) || ! is_bool( $row['withdrawn'] ?? null ) || $row['withdrawn'] || ! is_int( $row['confirmed'] ?? null ) || 0 > $row['confirmed'] || ! is_int( $row['created'] ?? null ) || 1 > $row['created'] || ( $data['files'][ $row['file'] ] ?? null ) !== $row['assignment'] || ( $data['consents'][ $row['scope'] ] ?? null ) !== $id || ! is_array( $row['assignment']['targets'] ?? null ) || is_wp_error( self::vwv_targets( $row['assignment']['targets'] ) ) ) {
			return self::vwv_error( 'consent' );
		}
		foreach ( $row['deliveries'] as $key => $value ) {
			if ( ! is_string( $key ) || ! isset( self::vwv_controls()[ $key ], $row['assignment']['targets'][ $key ] ) || ! is_array( $value ) || ! self::vwv_digest( $value['revision'] ?? null, 32 ) || ! in_array( $value['status'] ?? null, array( 'queued', 'retry', 'partial', 'synced', 'provider_pending', 'contact_synced', 'suppressed', 'error' ), true ) || ! is_string( $value['lease'] ?? null ) || ( '' !== $value['lease'] && ! self::vwv_digest( $value['lease'], 32 ) ) || ! is_int( $value['until'] ?? null ) || ! is_int( $value['attempts'] ?? null ) || 0 > $value['attempts'] || 12 < $value['attempts'] || ! is_int( $value['retry'] ?? null ) || ! is_array( $value['steps'] ?? null ) || ! is_string( $value['remote'] ?? null ) || ! is_string( $value['error'] ?? null ) ) {
				return self::vwv_error( 'receipt' );
			}
		}
		if ( '' !== $provider ) {
			$config   = $data['providers'][ $provider ] ?? null;
			$delivery = $row['deliveries'][ $provider ] ?? null;
			if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) || ! is_array( $delivery ) || ( $delivery['revision'] ?? null ) !== ( $config['revision'] ?? null ) || ! is_string( $delivery['lease'] ?? null ) || ! is_int( $delivery['until'] ?? null ) || ! is_int( $delivery['attempts'] ?? null ) || ! is_int( $delivery['retry'] ?? null ) || ! is_string( $delivery['status'] ?? null ) || ! is_array( $delivery['steps'] ?? null ) || ! is_string( $delivery['remote'] ?? null ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		return $row;
	}

	/**
	 * Reads the actual owning subject without taking email from a request.
	 *
	 * @since 1.0.0
	 * @param string $id Consent receipt.
	 * @return array|WP_Error
	 */
	private static function vwv_owned( $id ) {
		$subject = self::vwv_subject();
		$state   = VWV_Admission::vwv_read();
		$data    = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		$row     = is_array( $data ) && self::vwv_digest( $id, 64 ) ? ( $data['receipts'][ $id ] ?? null ) : null;
		return ! is_wp_error( $subject ) && is_array( $row ) && self::vwv_owner_current( $row, $subject ) ? $row : self::vwv_error( 'subject' );
	}

	/**
	 * Validates persisted contact values without trusting request claims.
	 *
	 * @since 1.0.0
	 * @param mixed $person Persisted person.
	 * @return bool
	 */
	private static function vwv_person( $person ) {
		if ( ! is_array( $person ) || ! is_int( $person['user'] ?? null ) || 0 > $person['user'] || ! self::vwv_digest( $person['session'] ?? null, 64 ) || ! is_string( $person['email'] ?? null ) || ! is_email( $person['email'] ) || strtolower( $person['email'] ) !== $person['email'] ) {
			return false;
		}
		foreach ( array( 'first', 'last' ) as $key ) {
			if ( ! is_string( $person[ $key ] ?? null ) || 100 < strlen( $person[ $key ] ) || preg_match( '/[\x00-\x1f\x7f]/', $person[ $key ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Validates the trusted main identity attestation, never a posted contact.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	private static function vwv_subject() {
		$subject = is_callable( self::$vwv_context ) ? call_user_func( self::$vwv_context ) : null;
		if ( ! is_array( $subject ) || ! is_int( $subject['user'] ?? null ) || $subject['user'] < 0 || get_current_user_id() !== $subject['user'] || ! self::vwv_digest( $subject['session'] ?? null, 64 ) || true !== ( $subject['verified'] ?? null ) || ! is_string( $subject['email'] ?? null ) || ! is_email( $subject['email'] ) ) {
			return self::vwv_error( 'subject' );
		}
		$clean = array(
			'user'    => $subject['user'],
			'session' => $subject['session'],
			'email'   => strtolower( $subject['email'] ),
			'first'   => $subject['first'] ?? '',
			'last'    => $subject['last'] ?? '',
		);
		foreach ( array( 'first', 'last' ) as $key ) {
			if ( ! is_string( $clean[ $key ] ) || strlen( $clean[ $key ] ) > 100 || preg_match( '/[\x00-\x1f\x7f]/', $clean[ $key ] ) ) {
				return self::vwv_error( 'subject' );
			}
		}
		return $clean;
	}

	/**
	 * Reads only the separate namespace of the existing admission system row.
	 *
	 * @since 1.0.0
	 * @param array $state Existing state.
	 * @return array|WP_Error
	 */
	private static function vwv_namespace( array $state ) {
		$data = array_key_exists( 'audience', $state ) ? $state['audience'] : array(
			'providers' => array(),
			'files'     => array(),
			'consents'  => array(),
			'receipts'  => array(),
		);
		if ( ! is_array( $data ) || array_diff( array_keys( $data ), array( 'providers', 'files', 'consents', 'receipts' ) ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array( 'providers', 'files', 'consents', 'receipts' ) as $key ) {
			if ( ! is_array( $data[ $key ] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $data;
	}

	/**
	 * Validates explicit existing native target IDs without account-wide crawling.
	 *
	 * @since 1.0.0
	 * @param array $targets Provider target map.
	 * @return array|WP_Error
	 */
	private static function vwv_targets( array $targets ) {
		if ( ! $targets || count( $targets ) > 7 || array_diff( array_keys( $targets ), array_keys( self::vwv_controls() ) ) ) {
			return self::vwv_error( 'targets' );
		}
		foreach ( $targets as $provider => &$target ) {
			if ( ! is_array( $target ) || array_diff( array_keys( $target ), array( 'lists', 'tags' ) ) ) {
				return self::vwv_error( 'targets' );
			}
			$target = array_merge(
				array(
					'lists' => array(),
					'tags'  => array(),
				),
				$target
			);
			foreach ( array( 'lists', 'tags' ) as $type ) {
				if ( ! is_array( $target[ $type ] ) || ! array_is_list( $target[ $type ] ) || count( $target[ $type ] ) > 10 ) {
					return self::vwv_error( 'targets' );
				}
				foreach ( $target[ $type ] as $value ) {
					if ( ! self::vwv_identifier( $value ) || ( 'mailchimp' !== $provider && ! preg_match( '/^[1-9][0-9]{0,29}$/D', $value ) ) ) {
						return self::vwv_error( 'targets' );
					}
				}
				$target[ $type ] = array_values( array_unique( $target[ $type ] ) );
				sort( $target[ $type ], SORT_STRING );
			}
			if ( ( in_array( $provider, array( 'mailchimp', 'brevo', 'hubspot' ), true ) && ! $target['lists'] ) || ( in_array( $provider, array( 'kit', 'zoho' ), true ) && ! $target['tags'] ) || ( in_array( $provider, array( 'brevo', 'hubspot' ), true ) && $target['tags'] ) || ( in_array( $provider, array( 'kit', 'zoho' ), true ) && $target['lists'] ) || ( 'activecampaign' === $provider && ! $target['lists'] && ! $target['tags'] ) ) {
				return self::vwv_error( 'targets' );
			}
		}
		unset( $target );
		ksort( $targets, SORT_STRING );
		return $targets;
	}

	/**
	 * Requires exact configured account identity and approved native credential.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider key.
	 * @param array  $config Nonsecret connection configuration.
	 * @return array|WP_Error
	 */
	private static function vwv_connection( $provider, array $config ) {
		if ( true !== ( $config['enabled'] ?? null ) || ! self::vwv_origin( $provider, $config['origin'] ?? null ) || ! self::vwv_identifier( $config['account'] ?? null ) || ! self::vwv_digest( $config['revision'] ?? null, 32 ) ) {
			return self::vwv_error( 'configuration' );
		}
		if ( 'mailerlite' === $provider ) {
			return array();
		}
		$credentials = is_callable( self::$vwv_credentials ) ? call_user_func( self::$vwv_credentials, $provider, $config ) : null;
		if ( ! is_array( $credentials ) || ( $credentials['account'] ?? null ) !== $config['account'] || ( $credentials['origin'] ?? null ) !== $config['origin'] || ! is_string( $credentials['token'] ?? null ) || '' === $credentials['token'] || strlen( $credentials['token'] ) > 4096 || preg_match( '/[\x00-\x20\x7f]/', $credentials['token'] ) || ( 'kit' === $provider && 'oauth' !== ( $credentials['auth'] ?? null ) ) ) {
			return self::vwv_error( 'credentials' );
		}
		return $credentials;
	}

	/**
	 * Restricts configured API roots to evidenced native provider domains.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider key.
	 * @param mixed  $origin Exact API base.
	 * @return bool
	 */
	private static function vwv_origin( $provider, $origin ) {
		if ( ! is_string( $origin ) ) {
			return false;
		}
		$fixed = array(
			'brevo'      => 'https://api.brevo.com/v3',
			'kit'        => 'https://api.kit.com/v4',
			'hubspot'    => 'https://api.hubapi.com',
			'mailerlite' => '',
		);
		if ( isset( $fixed[ $provider ] ) ) {
			return $origin === $fixed[ $provider ];
		}
		if ( 'mailchimp' === $provider ) {
			return 1 === preg_match( '#^https://(?:[a-z]{2}[0-9]{1,3}\.)?api\.mailchimp\.com/3\.0$#D', $origin );
		}
		if ( 'activecampaign' === $provider ) {
			return 1 === preg_match( '#^https://[a-z0-9][a-z0-9-]{0,62}\.(?:api-us1\.com|activehosted\.com)/api/3$#D', $origin );
		}
		if ( 'zoho' === $provider ) {
			return 1 === preg_match( '#^https://(?:www|sandbox|developer)\.zohoapis\.(?:com|eu|in|com\.au|jp|ca|com\.cn|sa)/crm/v8$#D', $origin );
		}
		return false;
	}

	/**
	 * Validates safe bounded existing target/purpose identifiers.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @return bool
	 */
	private static function vwv_identifier( $value ) {
		return is_string( $value ) && 0 < strlen( $value ) && strlen( $value ) <= 128 && ! preg_match( '/[\x00-\x1f\x7f]/', $value );
	}

	/**
	 * Validates native numeric contact identity without lossy integer coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native ID.
	 * @return bool
	 */
	private static function vwv_native_id( $value ) {
		return ( is_string( $value ) || is_int( $value ) ) && 1 === preg_match( '/^[1-9][0-9]{0,29}$/D', (string) $value );
	}

	/**
	 * Checks fixed-length lowercase random IDs.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate value.
	 * @param int   $length Required length.
	 * @return bool
	 */
	private static function vwv_digest( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Produces safe actionable errors without remote contact/credential bodies.
	 *
	 * @since 1.0.0
	 * @param string $code Internal safe code.
	 * @param bool   $retryable Whether an actual retry may recover.
	 * @return WP_Error
	 */
	private static function vwv_error( $code, $retryable = false ) {
		return new WP_Error( 'vwv_audience_' . $code, __( 'The audience transfer needs attention. Check consent, selected targets and provider setup.', 'vaultweave' ), array( 'retryable' => $retryable ) );
	}

	/**
	 * Installs the pure current setup and privacy observation bridge.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Receives candidate state, operation and exact binding.
	 */
	public static function vwv_set_boundary( callable $bridge ) {
		self::$vwv_boundary = $bridge;
	}

	/**
	 * Captures the actual management account and native session.
	 *
	 * @since 1.0.0
	 * @return array Current account and session digest, or an empty legacy session.
	 */
	private static function vwv_actor() {
		$token = function_exists( 'wp_get_session_token' ) ? wp_get_session_token() : '';
		return array(
			'user'    => get_current_user_id(),
			'session' => '' === $token ? '' : hash( 'sha256', $token ),
		);
	}

	/**
	 * Checks the actual current actor without replacing native identity.
	 *
	 * @since 1.0.0
	 * @param array $actor Previously observed account and session.
	 * @return bool Whether the actual actor still matches.
	 */
	private static function vwv_actor_current( array $actor ) {
		if ( array_keys( $actor ) !== array( 'user', 'session' ) || ! is_int( $actor['user'] ) || $actor['user'] < 0 || ! is_string( $actor['session'] ) || get_current_user_id() !== $actor['user'] ) {
			return false;
		}
		if ( $actor['user'] ) {
			return get_userdata( $actor['user'] ) && ( null === self::$vwv_boundary || self::vwv_actor() === $actor );
		}
		$subject = self::vwv_subject();
		return ! is_wp_error( $subject ) && $actor['session'] === $subject['session'];
	}

	/**
	 * Validates a typed pure observation of this exact candidate and operation.
	 *
	 * @since 1.0.0
	 * @param array  $state Candidate admission state.
	 * @param string $operation Exact operation name.
	 * @param array  $binding Immutable operation facts.
	 * @param array  $actor Actual account and session snapshot.
	 * @return array|null|WP_Error Typed observation, legacy absence or rejection.
	 */
	private static function vwv_boundary( array $state, $operation, array $binding, array $actor ) {
		if ( ! self::vwv_actor_current( $actor ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( null === self::$vwv_boundary ) {
			return null;
		}
		$data = self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ! preg_match( '/^[a-f0-9]{64}$/D', $actor['session'] ) ) {
			return self::vwv_error( 'boundary' );
		}
		try {
			$observation = call_user_func( self::$vwv_boundary, $state, $operation, $binding );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'boundary' );
		}
		$namespace = hash( 'sha256', wp_json_encode( $data ) );
		$digest    = hash( 'sha256', wp_json_encode( $binding ) );
		if ( is_wp_error( $observation ) ) {
			return $observation;
		}
		if ( ! is_array( $observation ) || array_diff( array_keys( $observation ), array( 'schema', 'namespace', 'epoch', 'binding', 'actor', 'session' ) ) || 1 !== ( $observation['schema'] ?? null ) || ! is_int( $observation['epoch'] ?? null ) || $observation['epoch'] < 0 || ( $observation['namespace'] ?? null ) !== $namespace || ( $observation['binding'] ?? null ) !== $digest || ( $observation['actor'] ?? null ) !== $actor['user'] || ( $observation['session'] ?? null ) !== $actor['session'] ) {
			return self::vwv_error( 'boundary' );
		}
		return $observation;
	}


	/**
	 * Applies an exact prepared configuration inside the caller's existing CAS.
	 *
	 * @since 1.0.0
	 * @param array      $state Candidate admission state.
	 * @param string     $provider Selected provider identifier.
	 * @param array      $settings Validated public configuration with prepared revision.
	 * @param array|null $expected Exact old configuration, or null for an absent row.
	 * @param array      $actor Actual native account and session snapshot.
	 * @return array|WP_Error Next whole state or rejection; no persistence is performed.
	 */
	public static function vwv_configure_state( array $state, $provider, array $settings, $expected, array $actor ) {
		return self::vwv_configure_candidate( $state, $provider, $settings, $expected, $actor, true );
	}

	/**
	 * Shares configuration validation with the unchanged public wrapper contract.
	 *
	 * @since 1.0.0
	 * @param array      $state Candidate admission state.
	 * @param string     $provider Selected provider.
	 * @param array      $settings Prepared configuration including revision.
	 * @param array|null $expected Exact previous row or absence.
	 * @param array      $actor Actual initiating actor.
	 * @param bool       $required Whether the runtime boundary is mandatory.
	 * @return array|WP_Error Next whole candidate or rejection.
	 */
	private static function vwv_configure_candidate( array $state, $provider, array $settings, $expected, array $actor, $required ) {
		$before = $state;
		if ( ! self::vwv_actor_current( $actor ) || $actor['user'] < 1 || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) || ( null !== $expected && ! is_array( $expected ) ) || ! is_string( $settings['revision'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $settings['revision'] ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( ! is_string( $provider ) || ! isset( self::vwv_controls()[ $provider ] ) || array_diff( array_keys( $settings ), array( 'enabled', 'account', 'origin', 'revision' ) ) || ! is_bool( $settings['enabled'] ?? null ) || ! self::vwv_identifier( $settings['account'] ?? null ) || ! self::vwv_origin( $provider, $settings['origin'] ?? null ) ) {
			return self::vwv_error( 'configuration' );
		}
		$data = self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ( $data['providers'][ $provider ] ?? null ) !== $expected ) {
			return self::vwv_error( 'configuration' );
		}
		$observation = self::vwv_boundary( $state, 'configure', array( $provider, $expected, $settings ), $actor );
		if ( is_wp_error( $observation ) || ( $required && null === $observation ) ) {
			return is_wp_error( $observation ) ? $observation : self::vwv_error( 'boundary' );
		}
		$data['providers'][ $provider ] = $settings;
		$state['audience']              = $data;
		return self::vwv_privacy_publish( $before, $state );
	}


	/**
	 * Applies an exact prepared file assignment in the caller's candidate.
	 *
	 * @since 1.0.0
	 * @param array      $state Candidate admission state.
	 * @param int        $file Existing native file ID.
	 * @param array      $assignment Prepared targets, purpose, double flag and revision.
	 * @param array|null $expected Exact previous assignment, or null for absence.
	 * @param array      $actor Actual native account and session snapshot.
	 * @return array|WP_Error Next whole state or rejection without persistence.
	 */
	public static function vwv_assign_state( array $state, $file, array $assignment, $expected, array $actor ) {
		return self::vwv_assign_candidate( $state, $file, $assignment, $expected, $actor, true );
	}

	/**
	 * Shares assignment validation and fresh native ownership checks.
	 *
	 * @since 1.0.0
	 * @param array      $state Candidate admission state.
	 * @param int        $file Existing file ID.
	 * @param array      $assignment Prepared immutable assignment.
	 * @param array|null $expected Exact previous assignment or absence.
	 * @param array      $actor Actual initiating account and session.
	 * @param bool       $required Whether a typed boundary is mandatory.
	 * @return array|WP_Error Next whole candidate or rejection.
	 */
	private static function vwv_assign_candidate( array $state, $file, array $assignment, $expected, array $actor, $required ) {
		$before = $state;
		$record = is_int( $file ) && $file > 0 ? VWV_Store::vwv_record( $file ) : null;
		if ( ! self::vwv_actor_current( $actor ) || ! is_array( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || ( $record['owner'] ?? null ) !== $actor['user'] ) ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( array_diff( array_keys( $assignment ), array( 'targets', 'purpose', 'double', 'revision' ) ) || ! is_array( $assignment['targets'] ?? null ) || ! self::vwv_identifier( $assignment['purpose'] ?? null ) || ! is_bool( $assignment['double'] ?? null ) || ! is_string( $assignment['revision'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $assignment['revision'] ) || ( null !== $expected && ! is_array( $expected ) ) ) {
			return self::vwv_error( 'assignment' );
		}
		$targets = self::vwv_targets( $assignment['targets'] );
		$data    = self::vwv_namespace( $state );
		if ( is_wp_error( $targets ) || $targets !== $assignment['targets'] || is_wp_error( $data ) || ( $data['files'][ $file ] ?? null ) !== $expected ) {
			return self::vwv_error( 'assignment' );
		}
		$boundary = self::vwv_boundary( $state, 'assign', array( $file, $expected, $assignment ), $actor );
		if ( is_wp_error( $boundary ) || ( $required && null === $boundary ) ) {
			return is_wp_error( $boundary ) ? $boundary : self::vwv_error( 'boundary' );
		}
		$data['files'][ $file ] = $assignment;
		$state['audience']      = $data;
		return self::vwv_privacy_publish( $before, $state );
	}

	/**
	 * Matches a current verified subject to an existing consent owner.
	 *
	 * @since 1.0.0
	 * @param array $row Existing consent receipt.
	 * @param array $subject Actual current verified subject.
	 * @return bool Whether the same account or exact guest continuity owns it.
	 */
	private static function vwv_owner_current( array $row, array $subject ) {
		$owner = $row['subject'] ?? null;
		return self::vwv_person( $owner ) && $owner['user'] === $subject['user'] && $owner['email'] === $subject['email'] && ( $subject['user'] > 0 ? (bool) get_userdata( $subject['user'] ) : $owner['session'] === $subject['session'] );
	}
	/**
	 * Computes the original intended receipt without recording consent.
	 *
	 * @since 1.0.0
	 * @param int    $file Native file ID.
	 * @param string $operation Server operation digest.
	 * @param int    $user Actual subject ID, zero for a guest.
	 * @param string $session Native continuity digest.
	 * @return string|WP_Error Intended ID or invalid input.
	 */
	public static function vwv_intended_receipt( int $file, string $operation, int $user, string $session ) {
		if ( $file < 1 || $user < 0 || ! self::vwv_digest( $operation, 64 ) || ! self::vwv_digest( $session, 64 ) ) {
			return self::vwv_error( 'consent' );
		}
		return hash( 'sha256', $session . ':' . $user . ':' . $file . ':' . $operation );
	}

	/**
	 * Publishes a strict candidate through the genuine privacy barrier.
	 *
	 * @since 1.0.0
	 * @param array $before Original candidate.
	 * @param array $next Authorized domain candidate.
	 * @return array|WP_Error Candidate or unavailable privacy integration.
	 */
	private static function vwv_privacy_publish( array $before, array $next ) {
		if ( null === self::$vwv_boundary ) {
			return $next;
		}
		if ( ! is_callable( array( 'VWV_Reports', 'vwv_audience_write' ) ) ) {
			return self::vwv_error( 'boundary' );
		}
		return VWV_Reports::vwv_audience_write( $before, $next, 'audience' );
	}
}
