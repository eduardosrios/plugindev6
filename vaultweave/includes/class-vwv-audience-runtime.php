<?php
/**
 * Native composition of consent, scoped email proofs and social accounts.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Keeps provider identities, consent and file permissions independent.
 *
 * @since 1.0.0
 */
final class VWV_Audience_Runtime {

	/**
	 * Actual request-local native browser observation.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_native = null;
	/**
	 * Narrow current domain operation, restored after nesting.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_scope = null;
	/**
	 * Exact-generation plaintext prepared outside candidate callbacks.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_secrets = array();
	/**
	 * Actual request-local local-password reauthentication.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_reauth = null;
	/**
	 * Exact native registration currently being observed.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_registration = null;
	/**
	 * Native cookie filter observation, never an override.
	 *
	 * @since 1.0.0
	 * @var bool|null
	 */
	private static $vwv_cookie = null;

	/** Exact synchronous external-authentication invocation.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_signon = null;
	/**
	 * Whether this request installed its genuine engine bridges.
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private static $vwv_registered = false;

	/**
	 * Installs the actual domain, purpose and durable Jobs composition.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error Registration result without external effects.
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return true;
		}
		foreach ( array( 'VWV_Audience', 'VWV_Social', 'VWV_Workflows', 'VWV_Reports', 'VWV_Jobs', 'VWV_Store', 'VWV_Admission' ) as $class ) {
			if ( ! class_exists( $class ) ) {
				return self::vwv_error( 'dependency' );
			}
		}
		$registered = VWV_Jobs::vwv_register_handler( 'vwv_audience_sync', array( __CLASS__, 'vwv_prepare' ), array( __CLASS__, 'vwv_execute' ), false );
		if ( is_wp_error( $registered ) ) {
			return $registered;
		}
		VWV_Audience::vwv_set_credentials( array( __CLASS__, 'vwv_credentials' ) );
		VWV_Audience::vwv_set_context( array( __CLASS__, 'vwv_subject' ) );
		VWV_Audience::vwv_set_confirmation( array( __CLASS__, 'vwv_confirmation' ) );
		VWV_Audience::vwv_set_boundary( array( __CLASS__, 'vwv_audience_boundary' ) );
		VWV_Social::vwv_set_credentials( array( __CLASS__, 'vwv_social_credentials' ) );
		VWV_Social::vwv_set_context( array( __CLASS__, 'vwv_social_subject' ) );
		VWV_Social::vwv_set_bridge( array( __CLASS__, 'vwv_social_account' ) );
		VWV_Social::vwv_set_boundary( array( __CLASS__, 'vwv_social_boundary' ) );
		VWV_Workflows::vwv_set_email_purpose( array( __CLASS__, 'vwv_purpose' ) );
		self::$vwv_registered = true;
		return true;
	}

	/**
	 * Returns current nonsecret setup to a native manager.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe configuration without private envelopes.
	 */
	public static function vwv_read() {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		$ui    = is_wp_error( $state ) ? $state : self::vwv_ui( $state );
		if ( is_wp_error( $ui ) ) {
			return $ui;
		}
		$result = array(
			'revision'  => $ui['revision'],
			'providers' => array(),
			'warnings'  => self::vwv_warnings(),
		);
		foreach ( array(
			'audience' => VWV_Audience::vwv_controls(),
			'social'   => VWV_Social::vwv_controls(),
		) as $family => $providers ) {
			foreach ( $providers as $provider => $unused ) {
				$config                                      = $state[ $family ]['providers'][ $provider ] ?? null;
				$result['providers'][ $family ][ $provider ] = array(
					'configuration' => $config,
					'enabled'       => true === ( $config['enabled'] ?? false ),
					'configured'    => is_array( $config ) && ( 'mailerlite' === $provider || isset( $ui['envelopes'][ $family . ':' . $provider ] ) ),
					'live_verified' => false,
				);
			}
		}
		return $result;
	}

	/**
	 * Describes missing native prerequisites without claiming a live connection.
	 *
	 * @since 1.0.0
	 * @return array Actionable safe warning messages.
	 */
	public static function vwv_warnings() {
		$warnings = array();
		if ( ! function_exists( 'sodium_crypto_secretbox' ) || ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
			$warnings[] = __( 'Enable Sodium before saving private connection credentials.', 'vaultweave' );
		}
		if ( false === has_filter( 'wp_privacy_personal_data_exporters', array( 'VWV_Reports', 'vwv_exporters' ) ) || false === has_filter( 'wp_privacy_personal_data_erasers', array( 'VWV_Reports', 'vwv_erasers' ) ) ) {
			$warnings[] = __( 'Register the VaultWeave privacy handlers before enabling audience or social workflows.', 'vaultweave' );
		}
		$warnings[] = __( 'Connections start disabled. Configure the selected service and validate its callback, permissions and account before live use.', 'vaultweave' );
		return $warnings;
	}

	/**
	 * Atomically saves exact domain configuration and its private generation.
	 *
	 * @since 1.0.0
	 * @param string     $family Audience or social.
	 * @param string     $provider Approved native provider.
	 * @param array      $settings Nonsecret domain settings, without revision.
	 * @param array|null $credentials Null preserves; empty explicitly clears.
	 * @param int        $expected_revision Displayed composition revision.
	 * @param array|null $expected_domain Exact displayed prior domain row.
	 * @return array|WP_Error Safe saved revision.
	 */
	public static function vwv_save( $family, $provider, array $settings, ?array $credentials, $expected_revision, ?array $expected_domain ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$ui    = is_wp_error( $state ) ? $state : self::vwv_ui( $state );
		if ( is_wp_error( $actor ) || is_wp_error( $ui ) || ! self::vwv_manager() || ! self::vwv_provider( $family, $provider ) || ! is_int( $expected_revision ) || $expected_revision !== $ui['revision'] || ( $state[ $family ]['providers'][ $provider ] ?? null ) !== $expected_domain || array_key_exists( 'revision', $settings ) ) {
			return self::vwv_error( 'configuration' );
		}
		if ( 'social' === $family ) {
			$settings = array_merge( array( 'version' => '' ), $settings );
		}
		$settings['revision'] = bin2hex( random_bytes( 16 ) );
		$key                  = $family . ':' . $provider;
		$old                  = $ui['envelopes'][ $key ] ?? null;
		$reconnect            = 'audience' === $family && 'started' === ( $ui['oauth'][ $provider ]['status'] ?? null );
		if ( $reconnect && ( ! is_array( $credentials ) || false !== ( $settings['enabled'] ?? null ) || '' !== ( $credentials['token'] ?? null ) || '' !== ( $credentials['refresh_token'] ?? null ) || 0 !== ( $credentials['expires'] ?? null ) || count( $ui['oauth'] ) >= 1000 ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		if ( null === $credentials && null !== $old ) {
			$credentials = self::vwv_open( $family, $provider, $expected_domain, $old );
			if ( is_wp_error( $credentials ) ) {
				return $credentials;
			}
		}
		if ( 'audience' === $family && in_array( $provider, array( 'kit', 'zoho' ), true ) && true === ( $settings['enabled'] ?? null ) && ( ! is_array( $credentials ) || ! self::vwv_token( $credentials['token'] ?? null ) || ! self::vwv_token( $credentials['refresh_token'] ?? null ) || ( $credentials['expires'] ?? 0 ) <= time() + 30 ) ) {
			return self::vwv_error( 'oauth_expired' );
		}
		$envelope = ! $credentials ? null : self::vwv_seal( $family, $provider, $settings, $credentials );
		if ( is_wp_error( $envelope ) || ( true === ( $settings['enabled'] ?? false ) && 'mailerlite' !== $provider && null === $envelope ) ) {
			return self::vwv_error( 'credentials' );
		}
		$saved = self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'save',
			),
			static function () use ( $family, $provider, $settings, $expected_domain, $expected_revision, $ui, $envelope, $key, $actor, $reconnect ) {
				return VWV_Admission::vwv_change(
					static function ( $candidate ) use ( $family, $provider, $settings, $expected_domain, $expected_revision, $ui, $envelope, $key, $actor, $reconnect ) {
						if ( ! self::vwv_current( $candidate, $actor ) || ! self::vwv_manager() || self::vwv_ui( $candidate ) !== $ui || $expected_revision >= PHP_INT_MAX - 1 ) {
							return self::vwv_error( 'stale' );
						}
						$native = array(
							'user'    => $actor['user'],
							'session' => $actor['session'],
						);
						$next   = 'audience' === $family ? VWV_Audience::vwv_configure_state( $candidate, $provider, $settings, $expected_domain, $native ) : VWV_Social::vwv_configure_state( $candidate, $provider, $settings, $expected_domain, $native );
						if ( is_wp_error( $next ) ) {
							return $next;
						}
						$updated = $ui;
						if ( $reconnect ) {
							$updated['oauth'][ self::vwv_hash( array( $provider, $ui['envelopes'][ $key ]['generation'] ) ) ] = $updated['oauth'][ $provider ];
							unset( $updated['oauth'][ $provider ] );
						}
						++$updated['revision'];
						if ( null === $envelope ) {
							unset( $updated['envelopes'][ $key ] );
						} else {
							$updated['envelopes'][ $key ] = $envelope;
						}
						$next['audience_ui'] = $updated;
						return $next;
					}
				);
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'revision'      => $saved['audience_ui']['revision'],
			'configuration' => $saved[ $family ]['providers'][ $provider ],
		);
	}

	/**
	 * Saves actual target selection and its immutable displayed consent text.
	 *
	 * @since 1.0.0
	 * @param int        $file Current owned file.
	 * @param array      $targets Actual selected provider targets.
	 * @param array      $definition Exact id, version and text.
	 * @param bool       $double Require exact purpose confirmation.
	 * @param array|null $expected Exact displayed prior assignment.
	 * @return array|WP_Error Actual saved assignment.
	 */
	public static function vwv_assign( $file, array $targets, array $definition, $double, ?array $expected ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$ui    = is_wp_error( $state ) ? $state : self::vwv_ui( $state );
		if ( is_wp_error( $actor ) || is_wp_error( $ui ) || ! self::vwv_definition( $definition ) || ! is_bool( $double ) || ! is_int( $file ) || $file < 1 || ( ! isset( $ui['definitions'][ $file ] ) && count( $ui['definitions'] ) >= 10000 ) ) {
			return self::vwv_error( 'assignment' );
		}
		$assignment = array(
			'targets'  => $targets,
			'purpose'  => self::vwv_hash( $definition ),
			'double'   => $double,
			'revision' => bin2hex( random_bytes( 16 ) ),
		);
		$saved      = self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'assign',
			),
			static function () use ( $file, $assignment, $expected, $actor, $ui, $definition ) {
				return VWV_Admission::vwv_change(
					static function ( $candidate ) use ( $file, $assignment, $expected, $actor, $ui, $definition ) {
						if ( ! self::vwv_current( $candidate, $actor ) || self::vwv_ui( $candidate ) !== $ui || $ui['revision'] >= PHP_INT_MAX - 1 ) {
							return self::vwv_error( 'stale' );
						}
						$next = VWV_Audience::vwv_assign_state(
							$candidate,
							$file,
							$assignment,
							$expected,
							array(
								'user'    => $actor['user'],
								'session' => $actor['session'],
							)
						);
						if ( is_wp_error( $next ) ) {
							return $next;
						}
						$updated                         = $ui;
						$updated['definitions'][ $file ] = $definition;
						++$updated['revision'];
						$next['audience_ui'] = $updated;
						return $next;
					}
				);
			}
		);
		return is_wp_error( $saved ) ? $saved : $saved['audience']['files'][ $file ];
	}

	/**
	 * Starts explicit native guest continuity without choosing an identity.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error Actual cookie issuance, not browser acceptance.
	 */
	public static function vwv_guest_begin() {
		if ( ! is_ssl() || get_current_user_id() || headers_sent() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return self::vwv_error( 'session' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$existing = self::vwv_observe( $state );
		if ( ! is_wp_error( $existing ) ) {
			return true;
		}
		$ui = self::vwv_ui( $state );
		if ( is_wp_error( $ui ) || count( $ui['sessions'] ) >= 5000 ) {
			return self::vwv_error( 'capacity' );
		}
		$token   = bin2hex( random_bytes( 32 ) );
		$digest  = hash( 'sha256', $token );
		$expires = time() + 900;
		$saved   = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $ui, $digest, $expires ) {
				if ( get_current_user_id() || ! is_ssl() || self::vwv_ui( $candidate ) !== $ui ) {
					return self::vwv_error( 'stale' );
				}
				$updated                        = $ui;
				$updated['sessions'][ $digest ] = array( 'expires' => $expires );
				$candidate['audience_ui']       = $updated;
				return self::vwv_advance( $candidate, 'audience_email' );
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$sent = setcookie(
			'vwv_audience_session',
			$token,
			array(
				'expires'  => $expires,
				'path'     => self::vwv_cookie_path(),
				'secure'   => true,
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
		return $sent ? true : self::vwv_error( 'cookie' );
	}

	/**
	 * Requests the existing engine's exact email and consent-purpose proof.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual file.
	 * @param string $email Requested guest address; account address stays native.
	 * @param string $operation Server-created immutable operation identifier.
	 * @param array  $displayed Exact displayed definition.
	 * @return array|WP_Error Existing challenge and mail job.
	 */
	public static function vwv_request_email( $file, $email, $operation, array $displayed ) {
		$state   = VWV_Admission::vwv_read();
		$actor   = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$subject = is_wp_error( $actor ) ? $actor : self::vwv_email_subject( $actor, $email );
		$binding = is_wp_error( $subject ) ? $subject : self::vwv_audience_binding( $state, $file, $operation, $subject, $displayed );
		if ( is_wp_error( $binding ) ) {
			return $binding;
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'purpose',
				'subject'   => $subject,
				'binding'   => $binding,
			),
			static function () use ( $binding, $subject ) {
				return VWV_Workflows::vwv_email_purpose_request( 'audience_email', $binding, $subject['email'] );
			}
		);
	}

	/**
	 * Confirms only an actual current purpose challenge through Workflows.
	 *
	 * @since 1.0.0
	 * @param string $challenge Actual challenge identifier.
	 * @param string $code Transient submitted code.
	 * @return mixed Actual engine result.
	 */
	public static function vwv_confirm_email( $challenge, $code ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$row   = is_array( $state ) && is_string( $challenge ) ? ( $state['workflows']['challenges'][ $challenge ] ?? null ) : null;
		if ( is_wp_error( $actor ) || ! is_array( $row ) || ! in_array( $row['kind'] ?? null, array( 'audience_email', 'social_registration' ), true ) ) {
			return self::vwv_error( 'challenge' );
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'purpose',
			),
			static function () use ( $challenge, $code ) {
				return VWV_Workflows::vwv_confirm_email( $challenge, $code );
			}
		);
	}

	/**
	 * Publishes explicit current consent using the existing domain only.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual file.
	 * @param bool   $affirmative Explicit unchecked-by-default consent choice.
	 * @param string $operation Exact email-purpose operation.
	 * @param array  $displayed Exact displayed immutable definition.
	 * @param array  $contact Optional actual first and last contact names.
	 * @return array|WP_Error Actual domain receipt.
	 */
	public static function vwv_consent( $file, $affirmative, $operation, array $displayed, array $contact = array() ) {
		if ( array_diff( array_keys( $contact ), array( 'first', 'last' ) ) ) {
			return self::vwv_error( 'contact' );
		}
		$names = array(
			'first' => '',
			'last'  => '',
		);
		foreach ( $contact as $key => $value ) {
			if ( ! is_string( $value ) || mb_strlen( $value ) > 100 || preg_match( '/[\x00-\x1f\x7f<>]/u', $value ) || ! mb_check_encoding( $value, 'UTF-8' ) ) {
				return self::vwv_error( 'contact' );
			}
			$names[ $key ] = trim( $value );
		}
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$proof = is_wp_error( $actor ) ? $actor : self::vwv_find_purpose( $state, 'audience_email', $file, $operation, $actor );
		if ( true !== $affirmative || is_wp_error( $proof ) ) {
			return self::vwv_error( 'consent' );
		}
		$binding = self::vwv_audience_binding( $state, $file, $operation, $proof['subject'], $displayed );
		if ( is_wp_error( $binding ) || $binding !== $proof['binding'] ) {
			return self::vwv_error( 'purpose' );
		}
		$assignment = VWV_Audience::vwv_assignments( $state, $file );
		if ( isset( $assignment['targets']['zoho'] ) && '' === $names['last'] ) {
			return new WP_Error( 'vwv_audience_last_name', __( 'Enter the contact last name required by the selected Zoho destination.', 'vaultweave' ) );
		}
		$result = self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'consent',
				'subject'   => $proof['subject'],
				'binding'   => $binding,
				'contact'   => $names,
			),
			static function () use ( $file, $operation ) {
				$result = VWV_Audience::vwv_submit( $file, true, $operation );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				if ( 'confirmation_required' === $result['status'] ) {
					$confirmed = VWV_Audience::vwv_confirm( $result['receipt'] );
					if ( is_wp_error( $confirmed ) ) {
						return $confirmed;
					}
					$result['status'] = 'queued';
				}
				return $result;
			}
		);
		if ( ! is_wp_error( $result ) ) {
			$queued = self::vwv_queue_receipt( $result['receipt'] );
			if ( is_wp_error( $queued ) ) {
				return $queued;
			}
		}
		return $result;
	}

	/**
	 * Confirms an owned existing consent using the genuine scoped proof.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual consent identifier.
	 * @return mixed Actual domain result.
	 */
	public static function vwv_confirm( $receipt ) {
		return self::vwv_owned_operation( $receipt, false );
	}

	/**
	 * Withdraws current account-owned or exact guest consent without a file grant.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual consent identifier.
	 * @return mixed Actual domain result; no remote erasure claim.
	 */
	public static function vwv_withdraw( $receipt ) {
		return self::vwv_owned_operation( $receipt, true );
	}

	/**
	 * Supplies only currently proof-verified Audience context to the domain.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual subject, never caller flags.
	 */
	public static function vwv_subject() {
		$scope = self::$vwv_scope;
		$state = VWV_Admission::vwv_read();
		if ( ! is_array( $scope ) || ! isset( $scope['subject'], $scope['actor'] ) || is_wp_error( $state ) || ! self::vwv_current( $state, $scope['actor'] ) ) {
			return self::vwv_error( 'subject' );
		}
		$subject = $scope['subject'];
		if ( 'withdraw' !== $scope['operation'] ) {
			$proof = VWV_Workflows::vwv_email_purpose_verified( $state, 'audience_email', $scope['binding'], $subject );
			if ( is_wp_error( $proof ) ) {
				return $proof;
			}
		}
		return array(
			'user'     => $subject['user'],
			'session'  => $subject['session'],
			'email'    => $subject['email'],
			'verified' => true,
			'first'    => $scope['contact']['first'] ?? '',
			'last'     => $scope['contact']['last'] ?? '',
		);
	}

	/**
	 * Verifies current exact double opt-in without accepting an email flag.
	 *
	 * @since 1.0.0
	 * @param array $row Actual immutable consent.
	 * @return bool Whether its current exact purpose proof is valid.
	 */
	public static function vwv_confirmation( array $row ) {
		$scope = self::$vwv_scope;
		$state = VWV_Admission::vwv_read();
		return is_array( $scope ) && isset( $scope['binding'], $scope['subject'] ) && ! is_wp_error( $state ) && ( $row['id'] ?? null ) === $scope['binding']['receipt'] && ! is_wp_error( VWV_Workflows::vwv_email_purpose_verified( $state, 'audience_email', $scope['binding'], $scope['subject'] ) );
	}

	/**
	 * Attests current Audience privacy using the genuine Reports validator.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual supplied candidate.
	 * @param string $operation Actual domain operation.
	 * @param array  $binding Exact domain facts.
	 * @return array|WP_Error Genuine observation.
	 */
	public static function vwv_audience_boundary( array $state, $operation, array $binding ) {
		return self::vwv_domain_boundary( $state, 'audience', $operation, $binding );
	}

	/**
	 * Attests current Social privacy using the genuine Reports validator.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual supplied candidate.
	 * @param string $operation Actual domain operation.
	 * @param array  $binding Exact domain facts.
	 * @return array|WP_Error Genuine observation.
	 */
	public static function vwv_social_boundary( array $state, $operation, array $binding ) {
		return self::vwv_domain_boundary( $state, 'social', $operation, $binding );
	}

	/**
	 * Supplies the exact mandatory Workflows purpose and privacy observation.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual supplied candidate.
	 * @param string $phase Existing purpose phase.
	 * @param string $kind Audience email or social registration.
	 * @param array  $binding Exact fixed-order hash-only binding.
	 * @param array  $subject Original current account or prepared guest subject.
	 * @return array|WP_Error Actual current purpose/privacy facts.
	 */
	public static function vwv_purpose( array $state, $phase, $kind, array $binding, array $subject ) {
		if ( array_keys( $subject ) !== array( 'user', 'email', 'session' ) || ! is_int( $subject['user'] ) || $subject['user'] < 0 || ! is_string( $subject['email'] ) || ! is_email( $subject['email'] ) || strtolower( $subject['email'] ) !== $subject['email'] || ! is_string( $subject['session'] ) || array_keys( $binding ) !== array( 'schema', 'file', 'receipt', 'purpose', 'targets', 'configuration', 'operation' ) || 1 !== $binding['schema'] || ! is_int( $binding['file'] ) || $binding['file'] < 0 ) {
			return self::vwv_error( 'purpose' );
		}
		foreach ( array( 'receipt', 'purpose', 'targets', 'configuration', 'operation' ) as $field ) {
			if ( ! self::vwv_digest( $binding[ $field ] ) ) {
				return self::vwv_error( 'purpose' );
			}
		}
		if ( $subject['user'] > 0 && ( ! get_userdata( $subject['user'] ) || strtolower( get_userdata( $subject['user'] )->user_email ) !== $subject['email'] ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( ! in_array( $kind, array( 'audience_email', 'social_registration' ), true ) || ! in_array( $phase, array( 'request', 'resend', 'confirm', 'proof', 'mail' ), true ) ) {
			return self::vwv_error( 'purpose' );
		}
		if ( 'mail' !== $phase ) {
			$actor = self::$vwv_native;
			if ( ! is_array( $actor ) || ! self::vwv_current( $state, $actor ) || $subject['user'] !== $actor['user'] ) {
				return self::vwv_error( 'subject' );
			}
			if ( 'request' === $phase && 0 === $subject['user'] && '' === $subject['session'] ) {
				$subject['session'] = $actor['session'];
			}
			if ( $subject['session'] !== $actor['session'] ) {
				return self::vwv_error( 'session' );
			}
		} elseif ( ! self::vwv_stored_subject( $state, $subject ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( 'audience_email' === $kind ) {
			$ui       = self::vwv_ui( $state );
			$expected = is_wp_error( $ui ) ? $ui : self::vwv_audience_binding( $state, $binding['file'], $binding['operation'], $subject, $ui['definitions'][ $binding['file'] ] ?? array() );
			$old      = $state['audience']['receipts'][ $binding['receipt'] ] ?? null;
			if ( is_wp_error( $expected ) || $expected !== $binding || ( is_array( $old ) && ( true === ( $old['withdrawn'] ?? null ) || ( $state['audience']['consents'][ $old['scope'] ] ?? null ) !== $binding['receipt'] ) ) ) {
				return self::vwv_error( 'purpose' );
			}
		} else {
			$row      = $state['social']['receipts'][ $binding['receipt'] ] ?? null;
			$expected = is_array( $row ) ? self::vwv_social_binding( $state, $row, $binding['targets'], $binding['operation'] ) : self::vwv_error( 'receipt' );
			if ( 0 !== $subject['user'] || is_wp_error( $expected ) || $expected !== $binding || $row['session'] !== $subject['session'] ) {
				return self::vwv_error( 'purpose' );
			}
		}
		$privacy = VWV_Reports::vwv_email_purpose_privacy( $state, $kind );
		if ( is_wp_error( $privacy ) ) {
			return $privacy;
		}
		return array(
			'schema'        => 1,
			'kind'          => $kind,
			'binding'       => self::vwv_hash( $binding ),
			'user'          => $subject['user'],
			'email'         => $subject['email'],
			'session'       => $subject['session'],
			'configuration' => $binding['configuration'],
			'privacy'       => $privacy,
		);
	}

	/**
	 * Returns exact-generation Audience credentials only to a genuine operation.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected native provider.
	 * @param array  $config Exact current domain configuration.
	 * @return array|WP_Error Private credentials, never a public DTO.
	 */
	public static function vwv_credentials( $provider, array $config ) {
		return self::vwv_resolve( 'audience', $provider, $config );
	}

	/**
	 * Returns exact-generation Social app credentials to its current operation.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected native provider.
	 * @param array  $config Exact current domain configuration.
	 * @return array|WP_Error Private app credentials.
	 */
	public static function vwv_social_credentials( $provider, array $config ) {
		return self::vwv_resolve( 'social', $provider, $config );
	}

	/**
	 * Prepares immutable current consent without claiming a worker identity.
	 *
	 * @since 1.0.0
	 * @param array $payload Exact canonical job input.
	 * @param int   $id Native canonical job ID.
	 * @return array|WP_Error Exact private preparation.
	 */
	public static function vwv_prepare( array $payload, $id ) {
		$state = VWV_Admission::vwv_read();
		$row   = is_wp_error( $state ) ? $state : self::vwv_job_row( $state, $payload );
		if ( ! is_int( $id ) || $id < 1 || is_wp_error( $row ) ) {
			return self::vwv_error( 'job' );
		}
		$config = $state['audience']['providers'][ $payload['provider'] ];
		$prime  = self::vwv_prime( $state, 'audience', $payload['provider'], $config );
		if ( is_wp_error( $prime ) ) {
			return $prime;
		}
		return array(
			'id'         => $id,
			'payload'    => $payload,
			'subject'    => $row['subject'],
			'assignment' => $row['assignment'],
			'config'     => $config,
			'deadline'   => microtime( true ) + 30,
		);
	}

	/**
	 * Executes only the actual current claimed Jobs effect and domain delivery.
	 *
	 * @since 1.0.0
	 * @param array $prepared Request-local preparation.
	 * @param array $payload Exact immutable input.
	 * @param int   $id Actual canonical job ID.
	 * @return true|WP_Error Confirmed domain result, never exactly-once transport.
	 */
	public static function vwv_execute( array $prepared, array $payload, $id ) {
		if ( ( $prepared['id'] ?? null ) !== $id || ( $prepared['payload'] ?? null ) !== $payload || ( $prepared['deadline'] ?? 0 ) <= microtime( true ) || ! VWV_Jobs::vwv_is_executing_identity( 'vwv_audience_sync', $id, $payload ) ) {
			return self::vwv_error( 'job' );
		}
		return self::vwv_with(
			array(
				'operation' => 'job',
				'job'       => $prepared,
			),
			static function () use ( $prepared, $payload, $id ) {
				$state = VWV_Admission::vwv_read();
				$row   = is_wp_error( $state ) ? $state : self::vwv_job_row( $state, $payload );
				if ( is_wp_error( $row ) || $row['subject'] !== $prepared['subject'] || $row['assignment'] !== $prepared['assignment'] || $state['audience']['providers'][ $payload['provider'] ] !== $prepared['config'] ) {
					return self::vwv_error( 'stale' );
				}
				if ( in_array( $payload['provider'], array( 'kit', 'zoho' ), true ) ) {
					$cached = self::$vwv_secrets[ 'audience:' . $payload['provider'] ];
					if ( $cached['credentials']['expires'] <= time() + 30 ) {
						$refreshed = self::vwv_oauth_refresh( $payload['provider'] );
						if ( is_wp_error( $refreshed ) ) {
							return $refreshed;
						}
						$fresh = VWV_Admission::vwv_read();
						$prime = is_wp_error( $fresh ) ? $fresh : self::vwv_prime( $fresh, 'audience', $payload['provider'], $prepared['config'] );
						if ( is_wp_error( $prime ) ) {
							return $prime;
						}
					}
				}
				$result = VWV_Audience::vwv_process( $payload['receipt'], $payload['provider'] );
				if ( ! VWV_Jobs::vwv_is_executing_identity( 'vwv_audience_sync', $id, $payload ) ) {
					return self::vwv_error( 'effect_uncertain' );
				}
				return is_wp_error( $result ) ? $result : true;
			}
		);
	}

	/**
	 * Queues only actual due domain continuations through the existing job store.
	 *
	 * @since 1.0.0
	 * @param int $limit Maximum actual pending deliveries, default25.
	 * @return array|WP_Error Actual created or deduplicated job IDs.
	 */
	public static function vwv_reconcile( $limit = 25 ) {
		if ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return self::vwv_error( 'permission' );
		}
		$pending = VWV_Audience::vwv_pending( $limit );
		if ( is_wp_error( $pending ) ) {
			return $pending;
		}
		$result = array();
		foreach ( $pending as $row ) {
			$queued = self::vwv_queue_receipt( $row['receipt'], $row['provider'] );
			if ( is_wp_error( $queued ) ) {
				return $queued;
			}
			$result = array_merge( $result, $queued );
		}
		return $result;
	}

	/**
	 * Starts actual provider onboarding under current native continuity.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved social provider.
	 * @param string $intent Explicit login, register or link.
	 * @param string $return_path Actual configured local return.
	 * @return array|WP_Error Actual native authorization URL.
	 */
	public static function vwv_social_begin( $provider, $intent, $return_path ) {
		if ( 'register' === $intent && ! self::vwv_registration_available() ) {
			return self::vwv_error( 'registration' );
		}
		return self::vwv_social_operation( 'begin', $provider, array( $intent, $return_path ) );
	}

	/**
	 * Completes actual provider state/code verification without authenticating PHP.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $state Actual native OAuth state.
	 * @param string $code Transient native authorization code.
	 * @return array|WP_Error Actual verified receipt, not a local login.
	 */
	public static function vwv_social_complete( $provider, $state, $code ) {
		return self::vwv_social_operation( 'complete', $provider, array( $state, $code ) );
	}

	/**
	 * Requests exact local email proof for a genuine social registration receipt.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual verified provider receipt.
	 * @param string $username Deliberately chosen native username.
	 * @param string $email Deliberately chosen local email.
	 * @return array|WP_Error Existing challenge and mail job.
	 */
	public static function vwv_registration_request( $receipt, $username, $email ) {
		if ( ! self::vwv_registration_available() ) {
			return self::vwv_error( 'registration' );
		}
		$state   = VWV_Admission::vwv_read();
		$actor   = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$subject = is_wp_error( $actor ) ? $actor : self::vwv_email_subject( $actor, $email );
		$row     = is_array( $state ) && is_string( $receipt ) ? ( $state['social']['receipts'][ $receipt ] ?? null ) : null;
		if ( is_wp_error( $subject ) || 0 !== $actor['user'] || ! self::vwv_username( $username ) || ! is_array( $row ) || $row['session'] !== $actor['session'] ) {
			return self::vwv_error( 'registration' );
		}
		$binding = self::vwv_social_binding( $state, $row, self::vwv_hash( array( $username ) ), self::vwv_hash( array( $receipt, $username, $subject['email'] ) ) );
		if ( is_wp_error( $binding ) ) {
			return $binding;
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'purpose',
			),
			static function () use ( $binding, $subject ) {
				return VWV_Workflows::vwv_email_purpose_request( 'social_registration', $binding, $subject['email'] );
			}
		);
	}

	/**
	 * Performs only the actual domain's explicit local account intent.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual verified provider receipt.
	 * @param string $username Optional. Deliberate new username, default empty.
	 * @param string $email Optional. Local registration address, default empty.
	 * @return array|WP_Error Committed mapping, without cookie issuance.
	 */
	public static function vwv_social_process( $receipt, $username = '', $email = '' ) {
		if ( ! is_string( $receipt ) || ! is_string( $username ) || ! is_string( $email ) || strlen( $username ) > 60 || strlen( $email ) > 254 ) {
			return self::vwv_error( 'receipt' );
		}
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$row   = is_array( $state ) && is_string( $receipt ) ? ( $state['social']['receipts'][ $receipt ] ?? null ) : null;
		if ( is_wp_error( $actor ) || ! is_array( $row ) || ! self::vwv_provider( 'social', $row['provider'] ?? null ) ) {
			return self::vwv_error( 'receipt' );
		}
		$prime = self::vwv_prime( $state, 'social', $row['provider'], $row['config'] );
		if ( is_wp_error( $prime ) ) {
			return $prime;
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'social',
				'username'  => $username,
				'email'     => strtolower( $email ),
				'receipt'   => $receipt,
			),
			static function () use ( $receipt ) {
				return VWV_Social::vwv_process( $receipt );
			}
		);
	}

	/**
	 * Returns only genuine current native continuity and local reauthentication.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Existing domain subject shape.
	 */
	public static function vwv_social_subject() {
		$state = VWV_Admission::vwv_read();
		$actor = self::$vwv_scope['actor'] ?? null;
		if ( is_wp_error( $state ) || ! is_array( $actor ) || ! self::vwv_current( $state, $actor ) ) {
			return self::vwv_error( 'subject' );
		}
		$reauth = self::$vwv_reauth;
		return array(
			'user'            => $actor['user'],
			'session'         => $actor['session'],
			'reauthenticated' => is_array( $reauth ) && $reauth['actor'] === $actor && $reauth['time'] > time() - 300 ? $reauth['time'] : 0,
		);
	}

	/**
	 * Requires a fresh actual same-account native local authentication result.
	 *
	 * @since 1.0.0
	 * @param string $password Transient submitted native password.
	 * @return true|WP_Error No password is retained.
	 */
	public static function vwv_reauthenticate( $password ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$user  = is_array( $actor ) && $actor['user'] > 0 ? get_userdata( $actor['user'] ) : false;
		if ( ! $user || ! is_string( $password ) || '' === $password || strlen( $password ) > 4096 ) {
			return self::vwv_error( 'reauthentication' );
		}
		$actual = wp_authenticate( $user->user_login, $password );
		$fresh  = VWV_Admission::vwv_read();
		if ( ! $actual instanceof WP_User || $actual->ID !== $actor['user'] || is_wp_error( $fresh ) || ! self::vwv_current( $fresh, $actor ) ) {
			return self::vwv_error( 'reauthentication' );
		}
		self::$vwv_reauth = array(
			'actor' => $actor,
			'time'  => time(),
		);
		return true;
	}

	/**
	 * Retires only the current reauthenticated owner's exact native identity.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved social provider.
	 * @param string $key Actual native identity key.
	 * @param array  $expected Exact displayed current domain binding.
	 * @return mixed Actual strict domain retirement.
	 */
	public static function vwv_unlink( $provider, $key, array $expected ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		if ( is_wp_error( $actor ) ) {
			return $actor;
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'social',
			),
			static function () use ( $provider, $key, $expected ) {
				return VWV_Social::vwv_unlink( $provider, $key, $expected );
			}
		);
	}

	/**
	 * Reads an exact identity binding owned by the actual current native account.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved Social provider.
	 * @param string $key Existing opaque identity key.
	 * @return array|WP_Error Current native domain binding, without credentials.
	 */
	public static function vwv_identity_binding( $provider, $key ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		if ( is_wp_error( $actor ) || $actor['user'] < 1 ) {
			return self::vwv_error( 'subject' );
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'social',
			),
			static function () use ( $provider, $key ) {
				return VWV_Social::vwv_binding( $provider, $key );
			}
		);
	}

	/**
	 * Issues a native cookie only after a completed current mapping and own claim.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual completed provider receipt.
	 * @return array|WP_Error Local return with transport-only cookie observation.
	 */
	public static function vwv_finish_login( $receipt ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$row   = is_array( $state ) && is_string( $receipt ) ? ( $state['social']['receipts'][ $receipt ] ?? null ) : null;
		$ui    = is_array( $state ) ? self::vwv_ui( $state ) : $state;
		if ( is_wp_error( $actor ) || is_wp_error( $ui ) || ! is_array( $row ) || headers_sent() || ! self::vwv_login_current( $state, $row, $actor ) || isset( $ui['cookies'][ $receipt ] ) || count( $ui['cookies'] ) >= 10000 ) {
			return self::vwv_error( 'login' );
		}
		$claim = array(
			'binding' => self::vwv_hash( $row ),
			'status'  => 'started',
			'expires' => $row['expires'],
		);
		$saved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $row, $actor, $receipt, $ui, $claim ) {
				if ( self::vwv_ui( $candidate ) !== $ui || ! self::vwv_login_current( $candidate, $row, $actor ) ) {
					return self::vwv_error( 'stale' );
				}
				$updated                        = $ui;
				$updated['cookies'][ $receipt ] = $claim;
				$candidate['audience_ui']       = $updated;
				return self::vwv_advance( $candidate, 'social_registration' );
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$user  = get_userdata( $row['local_user'] );
		$fresh = VWV_Admission::vwv_read();
		if ( ! $user instanceof WP_User || is_wp_error( $fresh ) || headers_sent() || ! self::vwv_login_current( $fresh, $row, $actor ) || ( $fresh['audience_ui']['cookies'][ $receipt ] ?? null ) !== $claim || null !== self::$vwv_signon ) {
			return self::vwv_error( 'cookie_not_issued' );
		}
		self::$vwv_signon = array(
			'row'   => $row,
			'actor' => $actor,
			'claim' => $claim,
			'user'  => $user,
		);
		self::$vwv_cookie = null;
		add_filter( 'authenticate', array( __CLASS__, 'vwv_authenticate' ), -1000, 3 );
		add_filter( 'authenticate', array( __CLASS__, 'vwv_authenticate_current' ), PHP_INT_MAX, 3 );
		add_filter( 'send_auth_cookies', array( __CLASS__, 'vwv_cookie_observe' ), PHP_INT_MAX, 6 );
		try {
			$authenticated = wp_signon(
				array(
					'user_login'    => $user->user_login,
					'user_password' => '',
					'remember'      => false,
				),
				true
			);
			$sent          = $authenticated instanceof WP_User && $authenticated->ID === $user->ID && true === self::$vwv_cookie;
		} finally {
			remove_filter( 'authenticate', array( __CLASS__, 'vwv_authenticate' ), -1000 );
			remove_filter( 'authenticate', array( __CLASS__, 'vwv_authenticate_current' ), PHP_INT_MAX );
			remove_filter( 'send_auth_cookies', array( __CLASS__, 'vwv_cookie_observe' ), PHP_INT_MAX );
			self::$vwv_cookie = null;
			self::$vwv_signon = null;
		}
		if ( ! $sent ) {
			return self::vwv_error( 'cookie_not_issued' );
		}
		$acked = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $receipt, $claim, $row, $actor ) {
				if ( ( $candidate['audience_ui']['cookies'][ $receipt ] ?? null ) !== $claim || ! self::vwv_login_current( $candidate, $row, $actor ) ) {
					return self::vwv_error( 'cookie_effect_uncertain' );
				}
				$candidate['audience_ui']['cookies'][ $receipt ]['status'] = 'issued';
				return self::vwv_advance( $candidate, 'social_registration' );
			}
		);
		if ( is_wp_error( $acked ) ) {
			return self::vwv_error( 'cookie_effect_uncertain' );
		}
		return array(
			'return'                => $row['return'],
			'cookie_sent'           => true,
			'browser_authenticated' => false,
		);
	}

	/**
	 * Observes the native cookie veto without overriding it.
	 *
	 * @since 1.0.0
	 * @param bool   $send Existing native cookie decision.
	 * @param int    $expire Native expiration.
	 * @param int    $expiration Native cookie expiration.
	 * @param int    $user Native account ID.
	 * @param string $scheme Native authentication scheme.
	 * @param string $token Native session token, never retained.
	 * @return bool Unchanged native decision.
	 */
	public static function vwv_cookie_observe( $send, $expire, $expiration, $user, $scheme, $token ) {
		self::$vwv_cookie = self::vwv_signon_current() && true === $send && is_int( $user ) && $user === self::$vwv_signon['user']->ID && is_int( $expire ) && is_int( $expiration ) && is_string( $scheme ) && is_string( $token ) && '' !== $token && ! headers_sent();
		return true === self::$vwv_cookie ? $send : false;
	}

	/**
	 * Performs native account effects only under the strict domain's live claim.
	 *
	 * @since 1.0.0
	 * @param array $receipt Actual claimed immutable domain receipt.
	 * @return array|WP_Error Actual native account ID without a cookie.
	 */
	public static function vwv_social_account( array $receipt ) {
		$state = VWV_Admission::vwv_read();
		$scope = self::$vwv_scope;
		$row   = is_array( $state ) ? ( $state['social']['receipts'][ $receipt['id'] ?? '' ] ?? null ) : null;
		$plain = $receipt;
		unset( $plain['mapped_user'], $plain['idempotency_key'] );
		if ( ! is_array( $scope ) || 'social' !== $scope['operation'] || is_wp_error( $state ) || $row !== $plain || ! self::vwv_current( $state, $scope['actor'] ) || 'started' !== ( $row['effect']['status'] ?? null ) || ( $row['effect']['id'] ?? null ) !== ( $receipt['idempotency_key'] ?? null ) || ( $row['until'] ?? 0 ) <= time() || ( $state['social']['providers'][ $row['provider'] ] ?? null ) !== $row['config'] || is_wp_error( self::vwv_social_boundary( $state, 'fulfill', array( $row['id'], $row, $row['effect']['binding'] ) ) ) ) {
			return self::vwv_error( 'account' );
		}
		if ( 'register' !== $row['intent'] ) {
			$id   = 'link' === $row['intent'] ? $row['user'] : ( $receipt['mapped_user'] ?? 0 );
			$user = is_int( $id ) && $id > 0 ? get_userdata( $id ) : false;
			$test = $user;
			return $test instanceof WP_User && $test->ID === $id ? array( 'user' => $id ) : self::vwv_error( 'account' );
		}
		$username = $scope['username'];
		$email    = $scope['email'];
		if ( ! self::vwv_registration_available() || ! self::vwv_username( $username ) || ! is_email( $email ) || username_exists( $username ) || email_exists( $email ) ) {
			return self::vwv_error( 'registration' );
		}
		$subject = array(
			'user'    => 0,
			'email'   => $email,
			'session' => $scope['actor']['session'],
		);
		$binding = self::vwv_social_binding( $state, $row, self::vwv_hash( array( $username ) ), self::vwv_hash( array( $row['id'], $username, $email ) ) );
		$proof   = is_wp_error( $binding ) ? $binding : VWV_Workflows::vwv_email_purpose_verified( $state, 'social_registration', $binding, $subject );
		$native  = true === $row['identity']['email_verified'] && strtolower( $row['identity']['email'] ) === $email;
		if ( ! $native && is_wp_error( $proof ) ) {
			return self::vwv_error( 'email' );
		}
		self::$vwv_registration = array(
			'effect'   => $receipt['idempotency_key'],
			'username' => $username,
			'user'     => 0,
		);
		add_action( 'user_register', array( __CLASS__, 'vwv_registered_user' ), 1, 1 );
		try {
			$user = register_new_user( $username, $email );
			$seen = self::$vwv_registration;
		} finally {
			remove_action( 'user_register', array( __CLASS__, 'vwv_registered_user' ), 1 );
			self::$vwv_registration = null;
		}
		if ( is_wp_error( $user ) || ! is_int( $user ) || $user < 1 || $seen['user'] !== $user || ! get_userdata( $user ) || get_userdata( $user )->user_login !== $username || strtolower( get_userdata( $user )->user_email ) !== $email || get_user_meta( $user, '_vwv_social_effect', true ) !== $receipt['idempotency_key'] || user_can( $user, 'manage_options' ) || user_can( $user, 'manage_vwv' ) ) {
			return self::vwv_error( 'effect_uncertain' );
		}
		return array( 'user' => $user );
	}

	/**
	 * Adds exact effect provenance only to the actual in-flight native creation.
	 *
	 * @since 1.0.0
	 * @param int $user Newly inserted native account.
	 * @return void
	 */
	public static function vwv_registered_user( $user ) {
		$claim  = self::$vwv_registration;
		$native = is_int( $user ) && $user > 0 ? get_userdata( $user ) : false;
		if ( is_array( $claim ) && 0 === $claim['user'] && $native && $native->user_login === $claim['username'] && add_user_meta( $user, '_vwv_social_effect', $claim['effect'], true ) ) {
			self::$vwv_registration['user'] = $user;
		}
	}

	/**
	 * Returns a uniform safe unavailable/error result without private details.
	 *
	 * @since 1.0.0
	 * @param string $code Bounded internal reason.
	 * @return WP_Error Safe public error.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_audience_runtime_' . $code, __( 'This audience or sign-in operation is unavailable or changed. Review its setup and current account, then try the intended action again.', 'vaultweave' ) );
	}

	/**
	 * Checks an approved existing domain/provider pair.
	 *
	 * @since 1.0.0
	 * @param string $family Actual domain family.
	 * @param string $provider Existing provider key.
	 * @return bool Whether the existing domain declares it.
	 */
	private static function vwv_provider( $family, $provider ) {
		return is_string( $provider ) && ( ( 'audience' === $family && isset( VWV_Audience::vwv_controls()[ $provider ] ) ) || ( 'social' === $family && isset( VWV_Social::vwv_controls()[ $provider ] ) ) );
	}

	/**
	 * Hashes a native immutable value without changing its order or meaning.
	 *
	 * @since 1.0.0
	 * @param mixed $value Actual typed value.
	 * @return string SHA256 binding.
	 */
	private static function vwv_hash( $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Checks a lowercase SHA256 identity.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @return bool Whether valid.
	 */
	private static function vwv_digest( $value ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $value );
	}

	/**
	 * Reads bounded private composition metadata without granting authority.
	 *
	 * @since 1.0.0
	 * @param array $state Actual candidate.
	 * @return array|WP_Error Valid metadata or explicit corruption.
	 */
	private static function vwv_ui( array $state ) {
		$ui = $state['audience_ui'] ?? array(
			'schema'      => 1,
			'revision'    => 0,
			'envelopes'   => array(),
			'definitions' => array(),
			'sessions'    => array(),
			'cookies'     => array(),
			'oauth'       => array(),
		);
		if ( ! is_array( $ui ) || array_keys( $ui ) !== array( 'schema', 'revision', 'envelopes', 'definitions', 'sessions', 'cookies', 'oauth' ) || 1 !== $ui['schema'] || ! is_int( $ui['revision'] ) || $ui['revision'] < 0 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array(
			'envelopes'   => 10,
			'definitions' => 10000,
			'sessions'    => 5000,
			'cookies'     => 10000,
			'oauth'       => 1000,
		) as $key => $limit ) {
			if ( ! is_array( $ui[ $key ] ) || count( $ui[ $key ] ) > $limit ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $ui['sessions'] as $key => $session ) {
			if ( ! self::vwv_digest( $key ) || ! is_array( $session ) || array_keys( $session ) !== array( 'expires' ) || ! is_int( $session['expires'] ) || $session['expires'] < 1 ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $ui['cookies'] as $key => $claim ) {
			if ( ! self::vwv_digest( $key ) || ! is_array( $claim ) || array_keys( $claim ) !== array( 'binding', 'status', 'expires' ) || ! self::vwv_digest( $claim['binding'] ) || ! in_array( $claim['status'], array( 'started', 'issued' ), true ) || ! is_int( $claim['expires'] ) || $claim['expires'] < 1 ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $ui['oauth'] as $provider => $operation ) {
			if ( ( ! in_array( $provider, array( 'kit', 'zoho' ), true ) && ! self::vwv_digest( $provider ) ) || ! is_array( $operation ) || ! in_array( array_keys( $operation ), array( array( 'binding', 'state', 'status', 'expires' ), array( 'binding', 'state', 'status', 'expires', 'owner' ) ), true ) || ( array_key_exists( 'owner', $operation ) && ( ! is_int( $operation['owner'] ) || $operation['owner'] < 0 ) ) || ! self::vwv_digest( $operation['binding'] ) || ! self::vwv_digest( $operation['state'] ) || ! in_array( $operation['status'], array( 'pending', 'started', 'complete' ), true ) || ! is_int( $operation['expires'] ) || $operation['expires'] < 1 ) {
				return self::vwv_error( 'state' );
			}
		}
		return $ui;
	}

	/**
	 * Checks an immutable customer consent definition.
	 *
	 * @since 1.0.0
	 * @param array $definition Exact displayed values.
	 * @return bool Whether bounded and plain text.
	 */
	private static function vwv_definition( array $definition ) {
		if ( array_keys( $definition ) !== array( 'id', 'version', 'text' ) ) {
			return false;
		}
		foreach ( array(
			'id'      => 128,
			'version' => 128,
			'text'    => 4000,
		) as $key => $length ) {
			if ( ! is_string( $definition[ $key ] ) || '' === $definition[ $key ] || strlen( $definition[ $key ] ) > $length || preg_match( '/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $definition[ $key ] ) || wp_strip_all_tags( $definition[ $key ] ) !== $definition[ $key ] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Requires both actual native management capabilities.
	 *
	 * @since 1.0.0
	 * @return bool Current native manager.
	 */
	private static function vwv_manager() {
		return get_current_user_id() > 0 && current_user_can( 'manage_vwv' ) && current_user_can( 'manage_options' );
	}

	/**
	 * Captures genuine native browser authentication outside retryable candidates.
	 *
	 * @since 1.0.0
	 * @param array $state Actual current state.
	 * @return array|WP_Error Current request-local native observation.
	 */
	private static function vwv_observe( array $state ) {
		if ( is_array( self::$vwv_native ) && self::vwv_current( $state, self::$vwv_native ) ) {
			return self::$vwv_native;
		}
		if ( ! is_ssl() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return self::vwv_error( 'session' );
		}
		$user  = wp_get_current_user();
		$token = $user->ID ? wp_get_session_token() : self::vwv_guest_cookie();
		if ( ! is_string( $token ) || '' === $token || ( $user->ID && wp_validate_auth_cookie( '', 'logged_in' ) !== $user->ID ) ) {
			return self::vwv_error( 'session' );
		}
		$actor            = array(
			'user'     => $user->ID,
			'session'  => hash( 'sha256', $token ),
			'native'   => $user,
			'token'    => $token,
			'deadline' => microtime( true ) + 30,
		);
		self::$vwv_native = $actor;
		return self::vwv_current( $state, $actor ) ? $actor : self::vwv_error( 'session' );
	}

	/**
	 * Rechecks native identity and exact existing continuity without minting it.
	 *
	 * @since 1.0.0
	 * @param array $state Actual candidate.
	 * @param array $actor Genuine request-local observation.
	 * @return bool Whether the same native identity still exists.
	 */
	private static function vwv_current( array $state, array $actor ) {
		if ( $actor !== self::$vwv_native || ( $actor['deadline'] ?? 0 ) <= microtime( true ) || ! is_ssl() || get_current_user_id() !== $actor['user'] || wp_get_current_user() !== $actor['native'] ) {
			return false;
		}
		if ( $actor['user'] ) {
			return get_userdata( $actor['user'] ) && wp_get_session_token() === $actor['token'] && wp_validate_auth_cookie( '', 'logged_in' ) === $actor['user'];
		}
		$ui = self::vwv_ui( $state );
		return ! is_wp_error( $ui ) && self::vwv_guest_cookie() === $actor['token'] && ( $ui['sessions'][ $actor['session'] ]['expires'] ?? 0 ) > time();
	}

	/**
	 * Reads a typed secure guest cookie without trusting it as an account.
	 *
	 * @since 1.0.0
	 * @return string Exact token or empty.
	 */
	private static function vwv_guest_cookie() {
		$token = isset( $_COOKIE['vwv_audience_session'] ) && is_string( $_COOKIE['vwv_audience_session'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['vwv_audience_session'] ) ) : '';
		return self::vwv_digest( $token ) ? $token : '';
	}

	/**
	 * Uses the exact native installation path for the private continuity cookie.
	 *
	 * @since 1.0.0
	 * @return string Cookie path.
	 */
	private static function vwv_cookie_path() {
		$path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		return is_string( $path ) && str_starts_with( $path, '/' ) ? $path : '/';
	}

	/**
	 * Preserves nested private operation lifetimes.
	 *
	 * @since 1.0.0
	 * @param array    $scope Trusted server-created facts.
	 * @param callable $operation Actual composition operation.
	 * @return mixed Actual result.
	 */
	private static function vwv_with( array $scope, callable $operation ) {
		$previous        = self::$vwv_scope;
		self::$vwv_scope = $scope;
		try {
			return $operation();
		} finally {
			self::$vwv_scope = $previous;
		}
	}

	/**
	 * Reuses the actual native account address without calling it verified.
	 *
	 * @since 1.0.0
	 * @param array  $actor Genuine native observation.
	 * @param string $email Requested guest address.
	 * @return array|WP_Error Exact purpose subject.
	 */
	private static function vwv_email_subject( array $actor, $email ) {
		$account = $actor['user'] ? get_userdata( $actor['user'] ) : false;
		$email   = $account ? strtolower( $account->user_email ) : ( is_string( $email ) ? strtolower( $email ) : '' );
		return is_email( $email ) && strlen( $email ) <= 254 ? array(
			'user'    => $actor['user'],
			'email'   => $email,
			'session' => $actor['session'],
		) : self::vwv_error( 'email' );
	}

	/**
	 * Builds exact intended consent identity through the actual domain algorithm.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current candidate.
	 * @param int    $file Actual file.
	 * @param string $operation Exact immutable operation.
	 * @param array  $subject Actual native purpose subject.
	 * @param array  $displayed Exact displayed definition.
	 * @return array|WP_Error Existing Workflows fixed binding.
	 */
	private static function vwv_audience_binding( array $state, $file, $operation, array $subject, array $displayed ) {
		if ( ! is_int( $file ) || $file < 1 || ! self::vwv_digest( $operation ) ) {
			return self::vwv_error( 'assignment' );
		}
		$ui         = self::vwv_ui( $state );
		$assignment = VWV_Audience::vwv_assignments( $state, $file );
		$receipt    = VWV_Audience::vwv_intended_receipt( $file, $operation, $subject['user'], $subject['session'] );
		if ( is_wp_error( $ui ) || is_wp_error( $assignment ) || ! $assignment || is_wp_error( $receipt ) || ! self::vwv_definition( $displayed ) || ( $ui['definitions'][ $file ] ?? null ) !== $displayed || self::vwv_hash( $displayed ) !== $assignment['purpose'] ) {
			return self::vwv_error( 'assignment' );
		}
		$configs = array();
		foreach ( $assignment['targets'] as $provider => $unused ) {
			$config = $state['audience']['providers'][ $provider ] ?? null;
			if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) || ( 'mailerlite' !== $provider && ! isset( $ui['envelopes'][ 'audience:' . $provider ] ) ) ) {
				return self::vwv_error( 'configuration' );
			}
			$configs[ $provider ] = array( $config, $ui['envelopes'][ 'audience:' . $provider ] ?? null );
		}
		return array(
			'schema'        => 1,
			'file'          => $file,
			'receipt'       => $receipt,
			'purpose'       => self::vwv_hash( $displayed ),
			'targets'       => self::vwv_hash( $assignment ),
			'configuration' => self::vwv_hash( $configs ),
			'operation'     => $operation,
		);
	}

	/**
	 * Binds a real provider-verified registration receipt, never a profile email.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current state.
	 * @param array  $row Actual verified provider receipt.
	 * @param string $targets Exact deliberate username digest.
	 * @param string $operation Exact intended operation digest.
	 * @return array|WP_Error Fixed purpose binding.
	 */
	private static function vwv_social_binding( array $state, array $row, $targets, $operation ) {
		$ui = self::vwv_ui( $state );
		if ( is_wp_error( $ui ) || ! self::vwv_digest( $targets ) || ! self::vwv_digest( $operation ) || 'register' !== ( $row['intent'] ?? null ) || 0 !== ( $row['user'] ?? null ) || 'verified' !== ( $row['status'] ?? null ) || ( $row['expires'] ?? 0 ) <= time() || ( $state['social']['providers'][ $row['provider'] ] ?? null ) !== $row['config'] || true !== $row['config']['enabled'] || ! isset( $ui['envelopes'][ 'social:' . $row['provider'] ] ) || isset( $state['social']['identities'][ $row['key'] ] ) || ( $row['key'] ?? null ) !== hash( 'sha256', $row['provider'] . ':' . $row['config']['client'] . ':' . $row['identity']['sub'] ) ) {
			return self::vwv_error( 'registration' );
		}
		return array(
			'schema'        => 1,
			'file'          => 0,
			'receipt'       => $row['id'],
			'purpose'       => self::vwv_hash( array( $row['key'], $row['config']['client'], 'register' ) ),
			'targets'       => $targets,
			'configuration' => self::vwv_hash( array( $row['config'], $ui['envelopes'][ 'social:' . $row['provider'] ] ) ),
			'operation'     => $operation,
		);
	}

	/**
	 * Finds only an actual stored same-operation challenge and verifies its proof.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual state.
	 * @param string $kind Exact purpose kind.
	 * @param int    $file Exact file.
	 * @param string $operation Exact intended operation.
	 * @param array  $actor Current native observation.
	 * @return array|WP_Error Exact binding and verified subject.
	 */
	private static function vwv_find_purpose( array $state, $kind, $file, $operation, array $actor ) {
		foreach ( $state['workflows']['challenges'] ?? array() as $row ) {
			$binding = is_array( $row ) ? ( $row['purpose'] ?? null ) : null;
			if ( ! is_array( $binding ) || ( $row['kind'] ?? null ) !== $kind || $binding['file'] !== $file || $binding['operation'] !== $operation || $row['user'] !== $actor['user'] || $row['session'] !== $actor['session'] ) {
				continue;
			}
			$subject = array(
				'user'    => $row['user'],
				'email'   => $row['email'],
				'session' => $row['session'],
			);
			$proof   = VWV_Workflows::vwv_email_purpose_verified( $state, $kind, $binding, $subject );
			if ( ! is_wp_error( $proof ) ) {
				return array(
					'binding' => $binding,
					'subject' => $subject,
				);
			}
		}
		return self::vwv_error( 'email' );
	}

	/**
	 * Rechecks original mail subjects without impersonating a worker's browser.
	 *
	 * @since 1.0.0
	 * @param array $state Actual candidate.
	 * @param array $subject Original stored subject.
	 * @return bool Whether the original native association remains current.
	 */
	private static function vwv_stored_subject( array $state, array $subject ) {
		if ( ! is_int( $subject['user'] ?? null ) || ! self::vwv_digest( $subject['session'] ?? null ) || ! is_string( $subject['email'] ?? null ) || ! is_email( $subject['email'] ) ) {
			return false;
		}
		if ( $subject['user'] > 0 ) {
			$user = get_userdata( $subject['user'] );
			return $user && strtolower( $user->user_email ) === $subject['email'];
		}
		$ui = self::vwv_ui( $state );
		return ! is_wp_error( $ui ) && ( $ui['sessions'][ $subject['session'] ]['expires'] ?? 0 ) > time();
	}

	/**
	 * Calls genuine Reports only after exact current native operation checks.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual candidate.
	 * @param string $family Actual domain.
	 * @param string $operation Actual domain operation.
	 * @param array  $binding Actual immutable domain facts.
	 * @return array|WP_Error Genuine Reports observation.
	 */
	private static function vwv_domain_boundary( array $state, $family, $operation, array $binding ) {
		$scope = self::$vwv_scope;
		$actor = is_array( $scope ) ? ( $scope['actor'] ?? null ) : null;
		if ( ! is_array( $actor ) || ! self::vwv_current( $state, $actor ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( 'audience' === $family && in_array( $operation, array( 'submit', 'confirm' ), true ) ) {
			if ( ! isset( $scope['binding'], $scope['subject'] ) || is_wp_error( VWV_Workflows::vwv_email_purpose_verified( $state, 'audience_email', $scope['binding'], $scope['subject'] ) ) ) {
				return self::vwv_error( 'purpose' );
			}
		}
		return VWV_Reports::vwv_audience_privacy(
			$state,
			$family,
			$operation,
			$binding,
			array(
				'user'    => $actor['user'],
				'session' => $actor['session'],
			)
		);
	}

	/**
	 * Advances the genuine existing privacy epoch for composition metadata only.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual candidate including composition change.
	 * @param string $kind Existing purpose family.
	 * @return array|WP_Error Valid candidate with one epoch advance.
	 */
	private static function vwv_advance( array $state, $kind ) {
		$privacy = VWV_Reports::vwv_email_purpose_privacy( $state, $kind );
		if ( is_wp_error( $privacy ) || $privacy['epoch'] >= PHP_INT_MAX - 1 ) {
			return self::vwv_error( 'privacy' );
		}
		$work                             = $state['reports']['privacy_work'] ?? array(
			'schema' => 1,
			'epoch'  => 0,
			'lease'  => null,
			'runs'   => array(),
		);
		$work['epoch']                    = $privacy['epoch'] + 1;
		$state['reports']['privacy_work'] = $work;
		return $state;
	}

	/**
	 * Derives a provider-bound private credential key outside candidates.
	 *
	 * @since 1.0.0
	 * @param string $family Exact domain family.
	 * @param string $provider Exact provider.
	 * @return string|WP_Error Private binary key.
	 */
	private static function vwv_key( $family, $provider ) {
		if ( ! function_exists( 'sodium_crypto_secretbox' ) || ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
			return self::vwv_error( 'sodium' );
		}
		return hash_hkdf( 'sha256', wp_salt( 'auth' ), SODIUM_CRYPTO_SECRETBOX_KEYBYTES, 'vaultweave:audience-ui:' . $family . ':' . $provider );
	}

	/**
	 * Seals exact credentials without duplicating an OAuth or provider engine.
	 *
	 * @since 1.0.0
	 * @param string $family Exact domain.
	 * @param string $provider Exact provider.
	 * @param array  $config Exact nonsecret configuration.
	 * @param array  $credentials Private typed credentials.
	 * @return array|WP_Error Bound private envelope.
	 */
	private static function vwv_seal( $family, $provider, array $config, array $credentials ) {
		$key = self::vwv_key( $family, $provider );
		if ( is_wp_error( $key ) || ! self::vwv_credentials_valid( $family, $provider, $config, $credentials ) ) {
			return self::vwv_error( 'credentials' );
		}
		$generation = bin2hex( random_bytes( 16 ) );
		$nonce      = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$binding    = self::vwv_hash( $config );
		$raw        = wp_json_encode(
			array(
				'family'      => $family,
				'provider'    => $provider,
				'config'      => $binding,
				'generation'  => $generation,
				'credentials' => $credentials,
			)
		);
		return array(
			'config'     => $binding,
			'generation' => $generation,
			'nonce'      => bin2hex( $nonce ),
			'ciphertext' => bin2hex( sodium_crypto_secretbox( $raw, $nonce, $key ) ),
		);
	}

	/**
	 * Opens only the exact current credential generation outside candidates.
	 *
	 * @since 1.0.0
	 * @param string $family Exact family.
	 * @param string $provider Exact provider.
	 * @param array  $config Exact current domain config.
	 * @param array  $envelope Actual stored private envelope.
	 * @return array|WP_Error Exact private credentials.
	 */
	private static function vwv_open( $family, $provider, array $config, array $envelope ) {
		$key = self::vwv_key( $family, $provider );
		if ( is_wp_error( $key ) || array_keys( $envelope ) !== array( 'config', 'generation', 'nonce', 'ciphertext' ) || self::vwv_hash( $config ) !== $envelope['config'] || ! is_string( $envelope['generation'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $envelope['generation'] ) || ! is_string( $envelope['nonce'] ) || ! is_string( $envelope['ciphertext'] ) || strlen( $envelope['ciphertext'] ) > 32768 || ! preg_match( '/^[a-f0-9]{48}$/D', $envelope['nonce'] ) || ! preg_match( '/^(?:[a-f0-9]{2})+$/D', $envelope['ciphertext'] ) ) {
			return self::vwv_error( 'credentials' );
		}
		$nonce      = hex2bin( $envelope['nonce'] );
		$ciphertext = hex2bin( $envelope['ciphertext'] );
		if ( false === $nonce || strlen( $nonce ) !== SODIUM_CRYPTO_SECRETBOX_NONCEBYTES || false === $ciphertext || strlen( $ciphertext ) < SODIUM_CRYPTO_SECRETBOX_MACBYTES ) {
			return self::vwv_error( 'credentials' );
		}
		$raw  = sodium_crypto_secretbox_open( $ciphertext, $nonce, $key );
		$data = false === $raw ? null : json_decode( $raw, true, 16 );
		if ( ! is_array( $data ) || array_keys( $data ) !== array( 'family', 'provider', 'config', 'generation', 'credentials' ) || $data['family'] !== $family || $data['provider'] !== $provider || $data['config'] !== $envelope['config'] || $data['generation'] !== $envelope['generation'] || ! is_array( $data['credentials'] ) || ! self::vwv_credentials_valid( $family, $provider, $config, $data['credentials'] ) ) {
			return self::vwv_error( 'credentials' );
		}
		return $data['credentials'];
	}

	/**
	 * Validates only the existing domain's actual credential interface.
	 *
	 * @since 1.0.0
	 * @param string $family Actual domain.
	 * @param string $provider Actual provider.
	 * @param array  $config Actual configuration.
	 * @param array  $credentials Actual private values.
	 * @return bool Whether compatible and bounded.
	 */
	private static function vwv_credentials_valid( $family, $provider, array $config, array $credentials ) {
		$keys  = 'social' === $family ? array( 'client', 'secret' ) : array( 'account', 'origin', 'token', 'auth' );
		$oauth = 'audience' === $family && in_array( $provider, array( 'kit', 'zoho' ), true );
		if ( $oauth ) {
			$keys = array_merge( $keys, array( 'client_id', 'client_secret', 'redirect_uri', 'refresh_token', 'expires', 'accounts' ) );
		}
		if ( array_diff( array_keys( $credentials ), $keys ) ) {
			return false;
		}
		if ( 'social' === $family ) {
			return ( $credentials['client'] ?? null ) === ( $config['client'] ?? null ) && self::vwv_token( $credentials['secret'] ?? null );
		}
		return ( $credentials['account'] ?? null ) === ( $config['account'] ?? null ) && ( $credentials['origin'] ?? null ) === ( $config['origin'] ?? null ) && ( $oauth ? self::vwv_oauth_valid( $provider, $config, $credentials ) : self::vwv_token( $credentials['token'] ?? null ) );
	}

	/**
	 * Checks a bounded native credential string without logging its value.
	 *
	 * @since 1.0.0
	 * @param mixed $token Private token.
	 * @return bool Whether acceptable.
	 */
	private static function vwv_token( $token ) {
		return is_string( $token ) && '' !== $token && strlen( $token ) <= 4096 && ! preg_match( '/[\x00-\x20\x7f]/', $token );
	}

	/**
	 * Prepares exact-generation private credentials outside any domain candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual state.
	 * @param string $family Actual domain.
	 * @param string $provider Approved provider.
	 * @param array  $config Current exact configuration.
	 * @return true|WP_Error Preparation result.
	 */
	private static function vwv_prime( array $state, $family, $provider, array $config ) {
		$ui       = self::vwv_ui( $state );
		$envelope = is_array( $ui ) ? ( $ui['envelopes'][ $family . ':' . $provider ] ?? null ) : null;
		if ( is_wp_error( $ui ) || ! is_array( $envelope ) || ( $state[ $family ]['providers'][ $provider ] ?? null ) !== $config || true !== ( $config['enabled'] ?? null ) ) {
			return self::vwv_error( 'credentials' );
		}
		$credentials = self::vwv_open( $family, $provider, $config, $envelope );
		if ( is_wp_error( $credentials ) ) {
			return $credentials;
		}
		self::$vwv_secrets[ $family . ':' . $provider ] = array(
			'config'      => $config,
			'envelope'    => $envelope,
			'credentials' => $credentials,
			'deadline'    => microtime( true ) + 30,
		);
		return true;
	}

	/**
	 * Rechecks exact config/privacy and actual executor before private release.
	 *
	 * @since 1.0.0
	 * @param string $family Actual domain.
	 * @param string $provider Actual approved provider.
	 * @param array  $config Actual requested configuration.
	 * @return array|WP_Error Private credentials.
	 */
	private static function vwv_resolve( $family, $provider, array $config ) {
		$state  = VWV_Admission::vwv_read();
		$cached = self::$vwv_secrets[ $family . ':' . $provider ] ?? null;
		$ui     = is_wp_error( $state ) ? $state : self::vwv_ui( $state );
		$scope  = self::$vwv_scope;
		if ( is_wp_error( $ui ) || ! is_array( $cached ) || $cached['deadline'] <= microtime( true ) || $cached['config'] !== $config || ( $ui['envelopes'][ $family . ':' . $provider ] ?? null ) !== $cached['envelope'] || ( $state[ $family ]['providers'][ $provider ] ?? null ) !== $config || true !== ( $config['enabled'] ?? null ) || ! is_array( $scope ) || is_wp_error( VWV_Reports::vwv_email_purpose_privacy( $state, 'audience' === $family ? 'audience_email' : 'social_registration' ) ) ) {
			return self::vwv_error( 'credentials' );
		}
		if ( 'job' === $scope['operation'] ) {
			$job = $scope['job'];
			$row = self::vwv_job_row( $state, $job['payload'], true );
			if ( 'audience' !== $family || $job['payload']['provider'] !== $provider || $job['deadline'] <= microtime( true ) || ! VWV_Jobs::vwv_is_executing_identity( 'vwv_audience_sync', $job['id'], $job['payload'] ) || is_wp_error( $row ) || $row['subject'] !== $job['subject'] || $row['assignment'] !== $job['assignment'] ) {
				return self::vwv_error( 'job' );
			}
		} elseif ( ! isset( $scope['actor'] ) || ! self::vwv_current( $state, $scope['actor'] ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( 'audience' === $family && in_array( $provider, array( 'kit', 'zoho' ), true ) && ( $cached['credentials']['expires'] <= time() + 30 || ! self::vwv_token( $cached['credentials']['token'] ) ) ) {
			return self::vwv_error( 'oauth_expired' );
		}
		return $cached['credentials'];
	}

	/**
	 * Validates the current exact consent, delivery and immutable job tuple.
	 *
	 * @since 1.0.0
	 * @param array $state Actual state.
	 * @param array $payload Exact canonical input.
	 * @param bool  $running Optional. Current process already incremented attempts.
	 * @return array|WP_Error Actual eligible receipt.
	 */
	private static function vwv_job_row( array $state, array $payload, $running = false ) {
		if ( array_keys( $payload ) !== array( 'receipt', 'provider', 'revision', 'attempt' ) || ! self::vwv_digest( $payload['receipt'] ) || ! self::vwv_provider( 'audience', $payload['provider'] ) || 'mailerlite' === $payload['provider'] || ! is_string( $payload['revision'] ) || ! is_int( $payload['attempt'] ) ) {
			return self::vwv_error( 'job' );
		}
		$row      = $state['audience']['receipts'][ $payload['receipt'] ] ?? null;
		$delivery = is_array( $row ) ? ( $row['deliveries'][ $payload['provider'] ] ?? null ) : null;
		$config   = $state['audience']['providers'][ $payload['provider'] ] ?? null;
		if ( ! is_array( $row ) || ! is_array( $delivery ) || ! is_array( $config ) || true === ( $row['withdrawn'] ?? null ) || ! ( $row['confirmed'] ?? 0 ) || ( $state['audience']['consents'][ $row['scope'] ] ?? null ) !== $payload['receipt'] || ( $state['audience']['files'][ $row['file'] ] ?? null ) !== $row['assignment'] || true !== $config['enabled'] || $config['revision'] !== $payload['revision'] || $delivery['revision'] !== $payload['revision'] || $delivery['attempts'] !== $payload['attempt'] + ( $running ? 1 : 0 ) || ! in_array( $delivery['status'], array( 'queued', 'retry', 'partial' ), true ) || ( ! $running && ( $delivery['until'] > time() || $delivery['retry'] > time() ) ) || is_wp_error( VWV_Reports::vwv_email_purpose_privacy( $state, 'audience_email' ) ) ) {
			return self::vwv_error( 'job' );
		}
		return $row;
	}

	/**
	 * Schedules only existing domain receipt continuations, never a second queue.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual receipt ID.
	 * @param string $only Optional. One existing provider, default empty.
	 * @return array|WP_Error Actual canonical job IDs.
	 */
	private static function vwv_queue_receipt( $receipt, $only = '' ) {
		$state = VWV_Admission::vwv_read();
		$row   = is_array( $state ) ? ( $state['audience']['receipts'][ $receipt ] ?? null ) : null;
		if ( ! is_array( $row ) || $row['withdrawn'] || ! $row['confirmed'] ) {
			return self::vwv_error( 'consent' );
		}
		$result = array();
		foreach ( $row['deliveries'] as $provider => $delivery ) {
			if ( 'mailerlite' === $provider || ( '' !== $only && $only !== $provider ) || ! in_array( $delivery['status'], array( 'queued', 'retry', 'partial' ), true ) || $delivery['until'] > time() ) {
				continue;
			}
			$payload = array(
				'receipt'  => $receipt,
				'provider' => $provider,
				'revision' => $delivery['revision'],
				'attempt'  => $delivery['attempts'],
			);
			$job     = VWV_Store::vwv_job( 'vwv_audience_sync', $payload, self::vwv_hash( $payload ), max( time(), $delivery['retry'] ) );
			if ( is_wp_error( $job ) ) {
				return $job;
			}
			$result[] = $job;
		}
		return $result;
	}

	/**
	 * Composes current ownership and proof for actual consent controls.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual receipt.
	 * @param bool   $withdraw Whether this operation withdraws.
	 * @return mixed Actual domain result.
	 */
	private static function vwv_owned_operation( $receipt, $withdraw ) {
		$state = VWV_Admission::vwv_read();
		$actor = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$row   = is_array( $state ) && is_string( $receipt ) ? ( $state['audience']['receipts'][ $receipt ] ?? null ) : null;
		if ( is_wp_error( $actor ) || ! is_array( $row ) ) {
			return self::vwv_error( 'subject' );
		}
		$subject = self::vwv_email_subject( $actor, $row['subject']['email'] );
		if ( is_wp_error( $subject ) || $subject['user'] !== $row['subject']['user'] || $subject['email'] !== $row['subject']['email'] || ( 0 === $actor['user'] && $subject['session'] !== $row['subject']['session'] ) ) {
			return self::vwv_error( 'subject' );
		}
		$proof = self::vwv_find_purpose( $state, 'audience_email', $row['file'], self::vwv_operation_for( $state, $receipt ), $actor );
		if ( ! $withdraw && is_wp_error( $proof ) ) {
			return $proof;
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => $withdraw ? 'withdraw' : 'confirm',
				'subject'   => $subject,
				'binding'   => is_array( $proof ) ? $proof['binding'] : array(),
			),
			static function () use ( $receipt, $withdraw ) {
				return $withdraw ? VWV_Audience::vwv_withdraw( $receipt ) : VWV_Audience::vwv_confirm( $receipt );
			}
		);
	}

	/**
	 * Reads the original hash-only operation from actual stored challenges.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual state.
	 * @param string $receipt Actual receipt.
	 * @return string Original operation or empty.
	 */
	private static function vwv_operation_for( array $state, $receipt ) {
		foreach ( $state['workflows']['challenges'] ?? array() as $row ) {
			if ( is_array( $row ) && ( $row['purpose']['receipt'] ?? null ) === $receipt ) {
				return $row['purpose']['operation'];
			}
		}
		return '';
	}

	/**
	 * Composes actual Social provider algorithms with current native context.
	 *
	 * @since 1.0.0
	 * @param string $operation Begin or complete.
	 * @param string $provider Approved provider.
	 * @param array  $arguments Exact native domain arguments.
	 * @return array|WP_Error Actual domain result.
	 */
	private static function vwv_social_operation( $operation, $provider, array $arguments ) {
		$state  = VWV_Admission::vwv_read();
		$actor  = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$config = is_array( $state ) && is_string( $provider ) ? ( $state['social']['providers'][ $provider ] ?? null ) : null;
		if ( is_wp_error( $actor ) || ! is_array( $config ) || ! self::vwv_provider( 'social', $provider ) ) {
			return self::vwv_error( 'configuration' );
		}
		$prime = self::vwv_prime( $state, 'social', $provider, $config );
		if ( is_wp_error( $prime ) ) {
			return $prime;
		}
		return self::vwv_with(
			array(
				'actor'     => $actor,
				'operation' => 'social',
			),
			static function () use ( $operation, $provider, $arguments ) {
				return 'begin' === $operation ? VWV_Social::vwv_begin( $provider, $arguments[0], $arguments[1] ) : VWV_Social::vwv_complete( $provider, $arguments[0], $arguments[1] );
			}
		);
	}

	/**
	 * Checks the actual native username without inventing a local account.
	 *
	 * @since 1.0.0
	 * @param mixed $username Deliberately chosen username.
	 * @return bool Whether native-valid and bounded.
	 */
	private static function vwv_username( $username ) {
		return is_string( $username ) && '' !== $username && strlen( $username ) <= 60 && sanitize_user( $username, true ) === $username && validate_username( $username );
	}

	/**
	 * Checks whether this site allows social account registration.
	 *
	 * @since 1.0.0
	 * @return bool Whether native registration is enabled with a nonprivileged default role.
	 */
	public static function vwv_registration_available(): bool {
		return (bool) get_option( 'users_can_register' ) && self::vwv_safe_role();
	}

	/**
	 * Rejects a configured registration role with account or plugin management.
	 *
	 * @since 1.0.0
	 * @return bool Actual native role is available and nonprivileged.
	 */
	private static function vwv_safe_role() {
		$role = get_role( get_option( 'default_role' ) );
		if ( ! $role ) {
			return false;
		}
		foreach ( array( 'manage_options', 'manage_vwv', 'edit_users', 'promote_users', 'activate_plugins' ) as $capability ) {
			if ( ! empty( $role->capabilities[ $capability ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Rechecks exact committed mapping and original browser before a cookie effect.
	 *
	 * @since 1.0.0
	 * @param array $state Actual current candidate.
	 * @param array $row Exact completed domain receipt.
	 * @param array $actor Genuine original native browser observation.
	 * @return bool Whether every current native binding remains intact.
	 */
	private static function vwv_login_current( array $state, array $row, array $actor ) {
		$user    = is_int( $row['local_user'] ?? null ) && $row['local_user'] > 0 ? get_userdata( $row['local_user'] ) : false;
		$retired = $state['social']['receipts'][ hash( 'sha256', 'retired:' . ( $row['key'] ?? '' ) ) ] ?? null;
		return self::vwv_current( $state, $actor ) && $user && 0 === $actor['user'] && in_array( $row['intent'] ?? null, array( 'login', 'register' ), true ) && 'complete' === ( $row['status'] ?? null ) && 'complete' === ( $row['effect']['status'] ?? null ) && ( $row['expires'] ?? 0 ) > time() && ( $row['session'] ?? null ) === $actor['session'] && ( $state['social']['receipts'][ $row['id'] ] ?? null ) === $row && ( $state['social']['identities'][ $row['key'] ] ?? null ) === $row['local_user'] && ( $state['social']['providers'][ $row['provider'] ] ?? null ) === $row['config'] && true === $row['config']['enabled'] && true !== ( $retired['active'] ?? false ) && ! is_wp_error( VWV_Reports::vwv_email_purpose_privacy( $state, 'social_registration' ) );
	}
	/**
	 * Starts an exact current-manager authorization on an existing private app.
	 *
	 * @since 1.0.0
	 * @param string $provider Kit or Zoho.
	 * @param int    $expected_revision Displayed configuration revision.
	 * @return array|WP_Error Fixed authorization URL, never credentials.
	 */
	public static function vwv_oauth_begin( $provider, $expected_revision ) {
		$prepared = self::vwv_oauth_prepare( $provider, true );
		if ( is_wp_error( $prepared ) || ! is_int( $expected_revision ) || $prepared['ui']['revision'] !== $expected_revision ) {
			return self::vwv_error( 'oauth' );
		}
		$token = bin2hex( random_bytes( 32 ) );
		$row   = array(
			'binding' => $prepared['binding'],
			'state'   => hash( 'sha256', $token ),
			'status'  => 'pending',
			'expires' => time() + 600,
			'owner'   => $prepared['actor']['user'],
		);
		$old   = $prepared['ui']['oauth'][ $provider ] ?? null;
		if ( 'started' === ( $old['status'] ?? null ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		$saved = self::vwv_oauth_write( $prepared, $old, $row, null );
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$credentials = $prepared['credentials'];
		$args        = array(
			'client_id'     => $credentials['client_id'],
			'response_type' => 'code',
			'redirect_uri'  => $credentials['redirect_uri'],
			'state'         => $token,
		);
		$endpoint    = 'https://api.kit.com/v4/oauth/authorize';
		if ( 'zoho' === $provider ) {
			$endpoint            = $credentials['accounts'] . '/oauth/v2/auth';
			$args['scope']       = 'ZohoCRM.modules.contacts.ALL,ZohoCRM.settings.tags.ALL';
			$args['access_type'] = 'offline';
		}
		return array(
			'url'     => $endpoint . '?' . http_build_query( $args, '', '&', PHP_QUERY_RFC3986 ),
			'expires' => $row['expires'],
		);
	}

	/**
	 * Consumes the genuine manager state before a native one-use code exchange.
	 *
	 * @since 1.0.0
	 * @param string $provider Kit or Zoho.
	 * @param string $state Actual callback state, transient only.
	 * @param string $code Actual callback code, transient only.
	 * @return true|WP_Error Exact installed credential acknowledgement.
	 */
	public static function vwv_oauth_complete( $provider, $state, $code ) {
		$prepared = self::vwv_oauth_prepare( $provider, true );
		$row      = is_array( $prepared ) ? ( $prepared['ui']['oauth'][ $provider ] ?? null ) : null;
		if ( is_wp_error( $prepared ) || ! self::vwv_digest( $state ) || ! self::vwv_token( $code ) || ! is_array( $row ) || 'pending' !== $row['status'] || $row['expires'] <= time() || $row['binding'] !== $prepared['binding'] || ! hash_equals( $row['state'], hash( 'sha256', $state ) ) ) {
			return self::vwv_error( 'oauth' );
		}
		return self::vwv_oauth_exchange( $prepared, $row, $code );
	}

	/**
	 * Rotates only a genuine current generation under manager or exact Jobs proof.
	 *
	 * @since 1.0.0
	 * @param string $provider Kit or Zoho.
	 * @return true|WP_Error Exact committed rotation, or retained uncertainty.
	 */
	public static function vwv_oauth_refresh( $provider ) {
		$prepared = self::vwv_oauth_prepare( $provider, false );
		if ( is_wp_error( $prepared ) || ! self::vwv_token( $prepared['credentials']['refresh_token'] ?? null ) ) {
			return self::vwv_error( 'oauth' );
		}
		$row = $prepared['ui']['oauth'][ $provider ] ?? null;
		if ( 'started' === ( $row['status'] ?? null ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		return self::vwv_oauth_exchange( $prepared, $row, null );
	}

	/**
	 * Prepares decrypted configuration and actual authority outside all candidates.
	 *
	 * @since 1.0.0
	 * @param string $provider Exact approved OAuth provider.
	 * @param bool   $manager Whether an interactive manager is mandatory.
	 * @return array|WP_Error Exact request-local operation facts.
	 */
	private static function vwv_oauth_prepare( $provider, $manager ) {
		$state = VWV_Admission::vwv_read();
		$ui    = is_wp_error( $state ) ? $state : self::vwv_ui( $state );
		if ( is_wp_error( $ui ) || ! in_array( $provider, array( 'kit', 'zoho' ), true ) || ! isset( $state['audience']['providers'][ $provider ], $ui['envelopes'][ 'audience:' . $provider ] ) ) {
			return self::vwv_error( 'oauth' );
		}
		$config = $state['audience']['providers'][ $provider ];
		$actor  = null;
		$job    = null;
		if ( ! $manager && 'job' === ( self::$vwv_scope['operation'] ?? null ) ) {
			$job = self::$vwv_scope['job'];
			if ( ! self::vwv_oauth_job( $state, $provider, $job ) ) {
				return self::vwv_error( 'job' );
			}
		} else {
			$actor = self::vwv_observe( $state );
			if ( is_wp_error( $actor ) || ! self::vwv_manager() ) {
				return self::vwv_error( 'permission' );
			}
		}
		$envelope    = $ui['envelopes'][ 'audience:' . $provider ];
		$credentials = self::vwv_open( 'audience', $provider, $config, $envelope );
		if ( is_wp_error( $credentials ) || ! isset( $credentials['client_id'], $credentials['client_secret'], $credentials['redirect_uri'], $credentials['expires'] ) ) {
			return self::vwv_error( 'oauth' );
		}
		return array(
			'provider'    => $provider,
			'ui'          => $ui,
			'config'      => $config,
			'envelope'    => $envelope,
			'credentials' => $credentials,
			'actor'       => $actor,
			'job'         => $job,
			'binding'     => self::vwv_hash( array( $provider, $config, $envelope, is_array( $actor ) ? array( $actor['user'], $actor['session'] ) : $job['payload'] ) ),
			'deadline'    => microtime( true ) + 30,
		);
	}

	/**
	 * Rechecks only the genuine current Jobs execution and original consent tuple.
	 *
	 * @since 1.0.0
	 * @param array  $state Current candidate.
	 * @param string $provider Exact selected provider.
	 * @param array  $job Actual execution preparation.
	 * @return bool Whether this same executor still owns the intended operation.
	 */
	private static function vwv_oauth_job( array $state, $provider, array $job ) {
		$row = self::vwv_job_row( $state, $job['payload'] );
		return $job['deadline'] > microtime( true ) && $job['payload']['provider'] === $provider && VWV_Jobs::vwv_is_executing_identity( 'vwv_audience_sync', $job['id'], $job['payload'] ) && ! is_wp_error( $row ) && $row['subject'] === $job['subject'] && $row['assignment'] === $job['assignment'];
	}

	/**
	 * Commits only exact opaque operation facts under the genuine privacy barrier.
	 *
	 * @since 1.0.0
	 * @param array      $prepared Original outside-candidate preparation.
	 * @param array|null $expected Exact old operation, including absence.
	 * @param array      $row Exact next operation receipt.
	 * @param array|null $envelope Optional replacement private generation.
	 * @return array|WP_Error Published whole state, never an external transaction.
	 */
	private static function vwv_oauth_write( array $prepared, ?array $expected, array $row, ?array $envelope ) {
		return VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $prepared, $expected, $row, $envelope ) {
				$ui       = self::vwv_ui( $candidate );
				$provider = $prepared['provider'];
				if ( is_wp_error( $ui ) || $prepared['deadline'] <= microtime( true ) || ( $candidate['audience']['providers'][ $provider ] ?? null ) !== $prepared['config'] || ( $ui['envelopes'][ 'audience:' . $provider ] ?? null ) !== $prepared['envelope'] || ( $ui['oauth'][ $provider ] ?? null ) !== $expected || ( is_array( $prepared['actor'] ) ? ( ! self::vwv_manager() || ! self::vwv_current( $candidate, $prepared['actor'] ) ) : ! self::vwv_oauth_job( $candidate, $provider, $prepared['job'] ) ) ) {
					return self::vwv_error( 'oauth_stale' );
				}
				if ( $ui['revision'] >= PHP_INT_MAX - 1 || ( ! isset( $ui['oauth'][ $provider ] ) && count( $ui['oauth'] ) >= 1000 ) ) {
					return self::vwv_error( 'capacity' );
				}
				++$ui['revision'];
				$ui['oauth'][ $provider ] = $row;
				if ( null !== $envelope ) {
					$ui['envelopes'][ 'audience:' . $provider ] = $envelope;
				}
				$candidate['audience_ui'] = $ui;
				return self::vwv_advance( $candidate, 'audience_email' );
			}
		);
	}

	/**
	 * Performs one claimed token request; all ambiguous effects remain started.
	 *
	 * @since 1.0.0
	 * @param array       $prepared Original current authority and private app.
	 * @param array|null  $old Original opaque operation row.
	 * @param string|null $code Actual transient code, or null for refresh.
	 * @return true|WP_Error Exact replacement acknowledgement or uncertainty.
	 */
	private static function vwv_oauth_exchange( array $prepared, ?array $old, $code ) {
		$provider = $prepared['provider'];
		$claim    = array(
			'binding' => $prepared['binding'],
			'state'   => hash( 'sha256', random_bytes( 32 ) ),
			'status'  => 'started',
			'expires' => time() + 600,
			'owner'   => null !== $old ? ( $old['owner'] ?? 0 ) : ( $prepared['actor']['user'] ?? 0 ),
		);
		$saved    = self::vwv_oauth_write( $prepared, $old, $claim, null );
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$credentials = $prepared['credentials'];
		$body        = array(
			'client_id'  => $credentials['client_id'],
			'grant_type' => null === $code ? 'refresh_token' : 'authorization_code',
		);
		if ( null === $code ) {
			$body['refresh_token'] = $credentials['refresh_token'];
		} else {
			$body['code']         = $code;
			$body['redirect_uri'] = $credentials['redirect_uri'];
		}
		if ( 'zoho' === $provider || null !== $code ) {
			$body['client_secret'] = $credentials['client_secret'];
		}
		$endpoint = 'kit' === $provider ? 'https://api.kit.com/v4/oauth/token' : $credentials['accounts'] . '/oauth/v2/token';
		$response = wp_safe_remote_request(
			$endpoint,
			array(
				'method'              => 'POST',
				'timeout'             => 10,
				'redirection'         => 0,
				'sslverify'           => true,
				'limit_response_size' => 32768,
				'headers'             => array(
					'Accept'       => 'application/json',
					'Content-Type' => 'kit' === $provider ? 'application/json' : 'application/x-www-form-urlencoded',
				),
				'body'                => 'kit' === $provider ? wp_json_encode( $body ) : http_build_query( $body, '', '&', PHP_QUERY_RFC3986 ),
			)
		);
		if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		$raw  = wp_remote_retrieve_body( $response );
		$data = is_string( $raw ) && strlen( $raw ) <= 32768 ? json_decode( $raw, true, 8 ) : null;
		if ( ! is_array( $data ) || ! self::vwv_token( $data['access_token'] ?? null ) || 'Bearer' !== ( $data['token_type'] ?? null ) || ! is_int( $data['expires_in'] ?? null ) || $data['expires_in'] < 60 || $data['expires_in'] > 604800 || ( 'kit' === $provider && ! self::vwv_token( $data['refresh_token'] ?? null ) ) || ( 'zoho' === $provider && ( $data['api_domain'] ?? null ) . '/crm/v8' !== $prepared['config']['origin'] ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		$credentials['token']         = $data['access_token'];
		$credentials['refresh_token'] = $data['refresh_token'] ?? $credentials['refresh_token'];
		$credentials['expires']       = time() + $data['expires_in'];
		if ( ! self::vwv_token( $credentials['refresh_token'] ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		$envelope = self::vwv_seal( 'audience', $provider, $prepared['config'], $credentials );
		if ( is_wp_error( $envelope ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		$complete           = $claim;
		$complete['status'] = 'complete';
		$committed          = self::vwv_oauth_write( $prepared, $claim, $complete, $envelope );
		if ( is_wp_error( $committed ) ) {
			return self::vwv_error( 'oauth_uncertain' );
		}
		return true;
	}

	/**
	 * Accepts only a native HTTPS callback and exact regional accounts authority.
	 *
	 * @since 1.0.0
	 * @param string $provider Exact OAuth provider.
	 * @param array  $config Exact API configuration.
	 * @param array  $credentials Exact decrypted app fields.
	 * @return bool Whether callback, region, environment and token fields agree.
	 */
	private static function vwv_oauth_valid( $provider, array $config, array $credentials ) {
		$uri  = is_string( $credentials['redirect_uri'] ?? null ) ? wp_parse_url( $credentials['redirect_uri'] ) : false;
		$home = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $uri ) || ! is_array( $home ) || 'https' !== ( $uri['scheme'] ?? null ) || ( $uri['host'] ?? null ) !== ( $home['host'] ?? null ) || ( $uri['port'] ?? 443 ) !== ( $home['port'] ?? 443 ) || array_intersect( array_keys( $uri ), array( 'user', 'pass', 'query', 'fragment' ) ) || ! self::vwv_token( $credentials['client_id'] ?? null ) || ! self::vwv_token( $credentials['client_secret'] ?? null ) || ! is_int( $credentials['expires'] ?? null ) || $credentials['expires'] < 0 || ! is_string( $credentials['refresh_token'] ?? null ) || ( '' !== $credentials['refresh_token'] && ! self::vwv_token( $credentials['refresh_token'] ) ) || ! is_string( $credentials['token'] ?? null ) || ( '' !== $credentials['token'] && ! self::vwv_token( $credentials['token'] ) ) || ( '' === $credentials['token'] && ( '' !== $credentials['refresh_token'] || 0 !== $credentials['expires'] ) ) ) {
			return false;
		}
		if ( 'kit' === $provider ) {
			return 'oauth' === ( $credentials['auth'] ?? null ) && ! isset( $credentials['accounts'] );
		}
		$regions = array(
			'com'    => 'https://accounts.zoho.com',
			'eu'     => 'https://accounts.zoho.eu',
			'in'     => 'https://accounts.zoho.in',
			'com.au' => 'https://accounts.zoho.com.au',
			'jp'     => 'https://accounts.zoho.jp',
			'ca'     => 'https://accounts.zohocloud.ca',
			'com.cn' => 'https://accounts.zoho.com.cn',
			'sa'     => 'https://accounts.zoho.sa',
		);
		foreach ( $regions as $suffix => $accounts ) {
			if ( str_ends_with( $config['origin'], '.zohoapis.' . $suffix . '/crm/v8' ) ) {
				return ( $credentials['accounts'] ?? null ) === $accounts;
			}
		}
		return false;
	}
	/**
	 * Supplies only the genuine mapped account to this one native sign-on call.
	 *
	 * @since 1.0.0
	 * @param WP_User|WP_Error|null $user Earlier native authentication decision.
	 * @param string                $username Actual native sign-on input.
	 * @param string                $password Empty for external authentication.
	 * @return WP_User|WP_Error Exact mapped user or denial, never a replaced veto.
	 */
	public static function vwv_authenticate( $user, $username, $password ) {
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		$invocation = self::$vwv_signon;
		if ( null !== $user || ! is_array( $invocation ) || $username !== $invocation['user']->user_login || '' !== $password || ! self::vwv_signon_current() ) {
			return self::vwv_error( 'authentication' );
		}
		return $invocation['user'];
	}

	/**
	 * Preserves later native vetoes and denies account or invocation replacement.
	 *
	 * @since 1.0.0
	 * @param WP_User|WP_Error|null $user Current native authentication decision.
	 * @param string                $username Actual native sign-on input.
	 * @param string                $password Empty external-authentication input.
	 * @return WP_User|WP_Error Current same mapped native account or rejection.
	 */
	public static function vwv_authenticate_current( $user, $username, $password ) {
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		$invocation = self::$vwv_signon;
		return is_array( $invocation ) && $user === $invocation['user'] && $username === $user->user_login && '' === $password && self::vwv_signon_current() ? $user : self::vwv_error( 'authentication' );
	}

	/**
	 * Rechecks current committed mapping, privacy and exact native cookie claim.
	 *
	 * @since 1.0.0
	 * @return bool Whether the synchronous invocation still owns its effect.
	 */
	private static function vwv_signon_current() {
		$invocation = self::$vwv_signon;
		$state      = VWV_Admission::vwv_read();
		return is_array( $invocation ) && ! is_wp_error( $state ) && ! headers_sent() && get_userdata( $invocation['user']->ID ) === $invocation['user'] && ( $state['audience_ui']['cookies'][ $invocation['row']['id'] ] ?? null ) === $invocation['claim'] && self::vwv_login_current( $state, $invocation['row'], $invocation['actor'] );
	}
	/**
	 * Tests the current manager connection through the original provider engine.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected approved audience provider.
	 * @param int    $file Genuine verified-email purpose file, required for Zoho.
	 * @param string $operation Existing purpose operation selector, never authority.
	 * @return array|WP_Error Nonsecret actual read result or setup/currentness error.
	 */
	public static function vwv_test( string $provider, int $file = 0, string $operation = '' ): array|WP_Error {
		$state   = VWV_Admission::vwv_read();
		$actor   = is_wp_error( $state ) ? $state : self::vwv_observe( $state );
		$ui      = is_wp_error( $state ) ? $state : self::vwv_ui( $state );
		$privacy = is_wp_error( $state ) ? $state : VWV_Reports::vwv_email_purpose_privacy( $state, 'audience_email' );
		$config  = is_array( $state ) ? ( $state['audience']['providers'][ $provider ] ?? null ) : null;
		if ( ! self::vwv_manager() || ! self::vwv_provider( 'audience', $provider ) || is_wp_error( $actor ) || is_wp_error( $ui ) || is_wp_error( $privacy ) || ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) ) {
			return self::vwv_error( 'test_setup' );
		}
		$scope = array(
			'actor'     => $actor,
			'operation' => 'test',
		);
		if ( 'zoho' === $provider ) {
			$proof      = $file > 0 && self::vwv_digest( $operation ) ? self::vwv_find_purpose( $state, 'audience_email', $file, $operation, $actor ) : self::vwv_error( 'email' );
			$definition = $ui['definitions'][ $file ] ?? null;
			if ( is_wp_error( $proof ) || ! is_array( $definition ) || self::vwv_audience_binding( $state, $file, $operation, $proof['subject'], $definition ) !== $proof['binding'] ) {
				return new WP_Error( 'vwv_audience_test_email', __( 'Verify your email using this file consent workflow, then test Zoho from that same verified flow.', 'vaultweave' ) );
			}
			$scope['subject'] = $proof['subject'];
			$scope['binding'] = $proof['binding'];
		}
		$envelope = $ui['envelopes'][ 'audience:' . $provider ] ?? null;
		if ( 'mailerlite' !== $provider ) {
			$prime = self::vwv_prime( $state, 'audience', $provider, $config );
			if ( is_wp_error( $prime ) ) {
				return $prime;
			}
		}
		$result = self::vwv_with(
			$scope,
			static function () use ( $provider ) {
				return VWV_Audience::vwv_test( $provider );
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$fresh   = VWV_Admission::vwv_read();
		$current = is_wp_error( $fresh ) ? $fresh : self::vwv_ui( $fresh );
		if ( is_wp_error( $fresh ) || is_wp_error( $current ) || ! self::vwv_manager() || ! self::vwv_current( $fresh, $actor ) || ( $fresh['audience']['providers'][ $provider ] ?? null ) !== $config || ( $current['envelopes'][ 'audience:' . $provider ] ?? null ) !== $envelope || VWV_Reports::vwv_email_purpose_privacy( $fresh, 'audience_email' ) !== $privacy ) {
			return self::vwv_error( 'test_changed' );
		}
		return $result;
	}
}
