<?php
/**
 * Typed, conjunctive access policies and request-scoped verified proofs.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Evaluates current admission-state policies without issuing download grants.
 *
 * The context seal prevents accidental forwarding of browser flags. It is not
 * protection against arbitrary malicious PHP running in the same request.
 *
 * @since 1.0.0
 */
final class VWV_Policy {

	/**
	 * Ordinary file count subjects.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VWV_COUNT_SCOPES = array( 'file', 'user', 'role', 'ip', 'password' );

	/**
	 * Prefix identifying exact-byte file password hashes.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const VWV_PASSWORD_HASH_PREFIX = 'vwv1:';

	/**
	 * Prepares actual native entitlement observations outside every mutation.
	 *
	 * This supplies binding facts only. The consumer still executes the original
	 * Policy, source, grant, quota and native effect checks.
	 *
	 * @since 1.0.0
	 * @param array    $state Actual outside Admission snapshot.
	 * @param array    $targets Exact server-selected file and user pairs.
	 * @param callable $consume Synchronous outside consumer.
	 * @return mixed Consumer result or preparation error.
	 */
	public static function vwv_with_entitlements( array $state, array $targets, callable $consume ): mixed {
		if ( ! array_is_list( $targets ) ) {
			return self::vwv_entitlement_denied();
		}
		$checks = array();
		foreach ( $targets as $target ) {
			if ( ! is_array( $target ) || array_keys( $target ) !== array( 'file', 'user' ) || ! is_int( $target['file'] ) || $target['file'] < 1 || ! is_int( $target['user'] ) || $target['user'] < 0 ) {
				return self::vwv_entitlement_denied();
			}
			$record   = VWV_Store::vwv_record( $target['file'] );
			$policies = self::vwv_policies( $state, $target['file'] );
			$assigned = VWV_Entitlements::vwv_assignments( $state, $target['file'] );
			foreach ( array( $record, $policies, $assigned ) as $value ) {
				if ( $value instanceof WP_Error ) {
					return $value;
				}
			}
			$rules = array();
			foreach ( $policies as $policy ) {
				$rules = array_merge( $rules, $policy['entitlements'] );
			}
			foreach ( $assigned as $assignment ) {
				$rules[] = array(
					'adapter' => $assignment['adapter'],
					'rule'    => $state['entitlements']['files'][ $target['file'] ][ $assignment['adapter'] ],
				);
			}
			foreach ( $rules as $rule ) {
				$checks[] = array(
					'adapter' => $rule['adapter'],
					'user'    => $target['user'],
					'file'    => $target['file'],
					'rule'    => $rule['rule'],
					'record'  => $record,
				);
			}
		}
		return VWV_Entitlements::vwv_with_observation( $state, $checks, $consume );
	}

	/**
	 * Prepares only the workflow proofs required by a controlled transfer.
	 *
	 * @since 1.0.0
	 * @param array    $state Current outside Admission snapshot.
	 * @param int      $user Actual requesting user.
	 * @param array    $contexts File IDs mapped to sealed Policy contexts.
	 * @param callable $consume Original reservation receiving an opaque workflow observation.
	 * @return mixed Original result.
	 */
	public static function vwv_with_transfer_gates( array $state, int $user, array $contexts, callable $consume ) {
		$targets = array();
		foreach ( $contexts as $file => $context ) {
			$claims   = self::vwv_open( $file, $user, $context );
			$policies = self::vwv_policies( $state, $file );
			if ( is_wp_error( $claims ) || is_wp_error( $policies ) ) {
				continue;
			}
			foreach ( $policies as $scope => $policy ) {
				foreach ( array( 'terms', 'factor', 'form' ) as $kind ) {
					$required = $policy[ $kind ];
					if ( '' !== $required && ( $claims[ $kind ][ $scope ] ?? '' ) === $required ) {
						$targets[ $file . ':' . $kind . ':' . $required ] = array( $kind, $file, $user, $required, $claims['grant_id'] );
					}
				}
			}
		}
		return VWV_Workflows::vwv_with_transfer_gates( $state, array_values( $targets ), $consume );
	}

	/**
	 * Constructs an entitlement denial without invoking translation or hooks.
	 *
	 * @since 1.0.0
	 * @return WP_Error Fixed candidate failure for outside presentation.
	 */
	private static function vwv_entitlement_denied(): WP_Error {
		$error         = new WP_Error();
		$error->errors = array( 'vwv_policy_entitlement' => array( '' ) );
		return $error;
	}


	/**
	 * Request-local secret, never persisted, returned or logged.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private static $vwv_request_key = '';

	/**
	 * Returns secure defaults for a newly registered file policy.
	 *
	 * @since 1.0.0
	 * @return array Owner audience and login required; no anonymous bearer access.
	 */
	public static function vwv_defaults() {
		return array(
			'schema'                => 1,
			'audience'              => 'owner',
			'login_required'        => true,
			'allow_bearer'          => false,
			'users'                 => array(),
			'roles'                 => array(),
			'groups'                => array(),
			'verified_domains'      => array(),
			'ip_allow'              => array(),
			'ip_deny'               => array(),
			'starts'                => 0,
			'expires'               => 0,
			'referrers'             => array(),
			'allow_empty_referrer'  => false,
			'passwords'             => array(),
			'password_attempts'     => 5,
			'password_lock_seconds' => 900,
			'terms'                 => '',
			'factor'                => '',
			'form'                  => '',
			'entitlements'          => array(),
			'visibility'            => 'restricted',
			'quotas'                => array(),
			'delivery_rate'         => 0,
		);
	}

	/**
	 * Validates recognized policy fields and fills safe missing defaults.
	 *
	 * Passwords are keyed by opaque IDs and contain hash/starts/expires/max_uses.
	 *
	 * @since 1.0.0
	 * @param array $input Already unslashed policy values, never raw request data.
	 * @return array|WP_Error Complete normalized policy, or the invalid field.
	 */
	public static function vwv_validate( array $input ) {
		$policy = self::vwv_defaults();
		foreach ( $input as $key => $value ) {
			if ( ! array_key_exists( $key, $policy ) ) {
				return self::vwv_invalid( 'unknown_field' );
			}
			$policy[ $key ] = $value;
		}
		if ( 1 !== $policy['schema'] || ! in_array( $policy['audience'], array( 'owner', 'selected', 'authenticated', 'public', 'bearer' ), true ) || ! in_array( $policy['visibility'], array( 'restricted', 'public', 'hidden' ), true ) ) {
			return self::vwv_invalid( 'audience' );
		}
		foreach ( array( 'login_required', 'allow_bearer', 'allow_empty_referrer' ) as $key ) {
			if ( ! is_bool( $policy[ $key ] ) ) {
				return self::vwv_invalid( $key );
			}
		}
		foreach ( array( 'starts', 'expires', 'password_attempts', 'password_lock_seconds', 'delivery_rate' ) as $key ) {
			if ( ! is_int( $policy[ $key ] ) || 0 > $policy[ $key ] ) {
				return self::vwv_invalid( $key );
			}
		}
		if ( 1 > $policy['password_attempts'] || 1 > $policy['password_lock_seconds'] || ( 0 < $policy['expires'] && $policy['starts'] >= $policy['expires'] ) ) {
			return self::vwv_invalid( 'window' );
		}
		foreach ( array( 'users', 'groups', 'roles', 'verified_domains', 'ip_allow', 'ip_deny', 'referrers' ) as $key ) {
			if ( ! is_array( $policy[ $key ] ) || ! array_is_list( $policy[ $key ] ) ) {
				return self::vwv_invalid( $key );
			}
			foreach ( $policy[ $key ] as $index => $value ) {
				if ( in_array( $key, array( 'users', 'groups' ), true ) ) {
					if ( ! is_int( $value ) || 1 > $value ) {
						return self::vwv_invalid( $key );
					}
				} elseif ( 'roles' === $key ) {
					if ( ! self::vwv_identifier( $value ) ) {
						return self::vwv_invalid( $key );
					}
				} elseif ( in_array( $key, array( 'ip_allow', 'ip_deny' ), true ) ) {
					$value = self::vwv_network( $value );
					if ( false === $value ) {
						return self::vwv_invalid( $key );
					}
				} else {
					$value = self::vwv_host( $value, 'referrers' === $key );
					if ( false === $value ) {
						return self::vwv_invalid( $key );
					}
				}
				$policy[ $key ][ $index ] = $value;
			}
			$policy[ $key ] = array_values( array_unique( $policy[ $key ], SORT_REGULAR ) );
		}
		if ( 'selected' === $policy['audience'] && ! $policy['users'] && ! $policy['roles'] && ! $policy['groups'] && ! $policy['verified_domains'] ) {
			return self::vwv_invalid( 'selected_audience' );
		}
		foreach ( array( 'terms', 'factor', 'form' ) as $key ) {
			if ( ! is_string( $policy[ $key ] ) || ( '' !== $policy[ $key ] && ! self::vwv_identifier( $policy[ $key ] ) ) ) {
				return self::vwv_invalid( $key );
			}
		}
		if ( ! is_array( $policy['passwords'] ) ) {
			return self::vwv_invalid( 'passwords' );
		}
		foreach ( $policy['passwords'] as $id => $password ) {
			if ( ! self::vwv_identifier( $id ) || ! is_array( $password ) || array_diff( array_keys( $password ), array( 'hash', 'starts', 'expires', 'max_uses' ) ) || ! self::vwv_valid_password_hash( $password['hash'] ?? null ) ) {
				return self::vwv_invalid( 'passwords' );
			}
			foreach ( array( 'starts', 'expires', 'max_uses' ) as $key ) {
				if ( ! isset( $password[ $key ] ) || ! is_int( $password[ $key ] ) || 0 > $password[ $key ] ) {
					return self::vwv_invalid( 'passwords' );
				}
			}
			if ( 0 < $password['expires'] && $password['starts'] >= $password['expires'] ) {
				return self::vwv_invalid( 'passwords' );
			}
		}
		if ( ! is_array( $policy['entitlements'] ) || ! array_is_list( $policy['entitlements'] ) ) {
			return self::vwv_invalid( 'entitlements' );
		}
		foreach ( $policy['entitlements'] as $rule ) {
			if ( ! is_array( $rule ) || array_diff( array_keys( $rule ), array( 'adapter', 'rule' ) ) || ! self::vwv_identifier( $rule['adapter'] ?? null ) || ! is_array( $rule['rule'] ?? null ) || ! self::vwv_rule( $rule['rule'] ) ) {
				return self::vwv_invalid( 'entitlements' );
			}
		}
		$quotas = self::vwv_quotas( $policy['quotas'] );
		if ( is_wp_error( $quotas ) ) {
			return $quotas;
		}
		foreach ( $quotas as $quota ) {
			if ( ! empty( $quota['count_only'] ) && 'password' === $quota['scope'] && ! $policy['passwords'] ) {
				return self::vwv_invalid( 'quotas' );
			}
		}
		$policy['quotas'] = $quotas;
		return $policy;
	}

	/**
	 * Returns the ordinary file allowance and its current accounting status.
	 *
	 * @since 1.0.0
	 * @param array    $state Observed Admission state.
	 * @param int      $id Ordinary file ID.
	 * @param int|null $now Optional observation time. Default current time.
	 * @return array|WP_Error Local allowance view, or invalid file policy.
	 */
	public static function vwv_file_allowance( array $state, int $id, ?int $now = null ): array|WP_Error {
		$policy = self::vwv_file_allowance_policy( $state, $id );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		$rule = self::vwv_file_allowance_rule( $policy['quotas'], $id );
		return self::vwv_file_allowance_view( $state, $id, $rule, $now ?? time() );
	}

	/**
	 * Saves or removes one ordinary file allowance without rebuilding other rules.
	 *
	 * The native entry point verifies its own nonce. The expected rule fingerprint
	 * lets a manager safely submit while unrelated admissions or policy edits occur.
	 *
	 * @since 1.0.0
	 * @param int    $id Ordinary file ID.
	 * @param int    $actor Actual manager's user ID.
	 * @param string $mode Limit or inherit.
	 * @param int    $bytes Maximum bytes per window, zero for concurrency only.
	 * @param int    $period Window in seconds, zero for concurrency only.
	 * @param int    $concurrent Simultaneous downloads, zero for no local ceiling.
	 * @param string $expected Fingerprint of the selected local rule.
	 * @return array|WP_Error Saved allowance view, or validation/authority/state error.
	 */
	public static function vwv_save_file_allowance( int $id, int $actor, string $mode, int $bytes, int $period, int $concurrent, string $expected ): array|WP_Error {
		$allowed = self::vwv_file_allowance_authority( $id, $actor );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$inherit = 'inherit' === $mode;
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/D', $expected ) || ( $inherit ? ( 0 !== $bytes || 0 !== $period || 0 !== $concurrent ) : ( 'limit' !== $mode || ! self::vwv_file_allowance_limits( $bytes, $period, $concurrent ) ) ) ) {
			return self::vwv_invalid( 'file_allowance' );
		}
		$row = $inherit ? null : array(
			'scope'      => 'file',
			'subject'    => '',
			'count'      => 0,
			'bytes'      => $bytes,
			'period'     => $period,
			'concurrent' => $concurrent,
		);
		// Admission advances the revision on success. A read-only result skips CAS.
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $actor, $expected, $row ) {
				$allowed = self::vwv_file_allowance_authority( $id, $actor );
				if ( is_wp_error( $allowed ) ) {
					return $allowed;
				}
				$policy = self::vwv_file_allowance_policy( $state, $id );
				if ( is_wp_error( $policy ) ) {
					return $policy;
				}
				$rule = self::vwv_file_allowance_rule( $policy['quotas'], $id );
				if ( 'custom' === $rule['mode'] ) {
					return new WP_Error( 'vwv_file_allowance_custom', __( 'Existing download rules must be preserved. This editor cannot change them.', 'vaultweave' ) );
				}
				if ( ! hash_equals( $rule['expected'], $expected ) ) {
					return new WP_Error( 'vwv_file_allowance_changed', __( 'The download allowance changed. Reload the file and try again.', 'vaultweave' ) );
				}
				if ( $row === $rule['row'] ) {
					return new WP_Error( 'vwv_file_allowance_unchanged', '', self::vwv_file_allowance_view( $state, $id, $rule, time() ) );
				}
				$keys = array();
				foreach ( array( $rule['row'], $row ) as $candidate ) {
					if ( null !== $candidate ) {
						$keys[] = self::vwv_quota_key( 'file:' . $id, 'file', (string) $id, $candidate['period'] );
					}
				}
				$active = self::vwv_file_allowance_active( $state, $keys, $id );
				if ( is_wp_error( $active ) ) {
					return $active;
				}
				if ( 0 < $active ) {
					return new WP_Error( 'vwv_file_allowance_active', __( 'Wait for the file’s current downloads to finish before changing its allowance.', 'vaultweave' ) );
				}
				$saved = $state['policies'][ $id ] ?? self::vwv_defaults();
				$rules = $saved['quotas'] ?? array();
				if ( null === $row ) {
					unset( $rules[ $rule['index'] ] );
				} elseif ( null === $rule['index'] ) {
					$rules[] = $row;
				} else {
					$rules[ $rule['index'] ] = $row;
				}
				$saved['quotas'] = array_values( $rules );
				$validated       = self::vwv_quotas( $saved['quotas'] );
				if ( is_wp_error( $validated ) ) {
					return $validated;
				}
				$state['policies'][ $id ] = $saved;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return 'vwv_file_allowance_unchanged' === $result->get_error_code() ? $result->get_error_data() : $result;
		}
		return self::vwv_file_allowance( $result, $id );
	}


	/**
	 * Reads the manager-editable count slots and safe password references.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission state.
	 * @param int   $file Ordinary protected file ID.
	 * @return array|WP_Error Visible local slots and password metadata.
	 */
	public static function vwv_file_download_quotas( array $state, int $file ): array|WP_Error {
		$allowed = self::vwv_file_allowance_authority( $file, get_current_user_id() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$policy = self::vwv_file_allowance_policy( $state, $file );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		$rules = array();
		foreach ( self::VWV_COUNT_SCOPES as $scope ) {
			foreach ( array( 'total', 'period' ) as $window ) {
				$slot    = self::vwv_count_slot( $policy['quotas'], $file, $scope, $window );
				$rules[] = array(
					'scope'    => $scope,
					'window'   => $window,
					'count'    => $slot['row']['count'] ?? 0,
					'period'   => $slot['row']['period'] ?? 0,
					'expected' => $slot['expected'],
				);
			}
		}
		$passwords = array();
		foreach ( $policy['passwords'] as $reference => $password ) {
			$passwords[] = array(
				'reference' => (string) $reference,
				'expires'   => $password['expires'],
				'max_uses'  => $password['max_uses'],
			);
		}
		return compact( 'rules', 'passwords' );
	}

	/**
	 * Saves one marked count rule while preserving the raw remainder of policy.
	 *
	 * @since 1.0.0
	 * @param int    $file Ordinary protected file ID.
	 * @param int    $actor Actual manager account ID.
	 * @param string $scope One supported count scope.
	 * @param string $window Total or recurring count slot.
	 * @param string $mode Set or remove the slot.
	 * @param int    $count Maximum qualifying downloads.
	 * @param int    $period Seconds per recurring window, or zero.
	 * @param string $expected Fingerprint of the exact observed slot.
	 * @return array|WP_Error Current editable slots or safe failure.
	 */
	public static function vwv_save_file_download_quota( int $file, int $actor, string $scope, string $window, string $mode, int $count, int $period, string $expected ): array|WP_Error {
		$allowed = self::vwv_file_allowance_authority( $file, $actor );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! in_array( $scope, self::VWV_COUNT_SCOPES, true ) || ! in_array( $window, array( 'total', 'period' ), true ) || ! self::vwv_count_fingerprint( $expected ) ) {
			return self::vwv_invalid( 'download_count' );
		}
		if ( 'remove' === $mode && 0 === $count && 0 === $period ) {
			$row = null;
		} elseif ( 'set' === $mode && 0 < $count && PHP_INT_MAX > $count && ( 'total' === $window ? 0 === $period : 0 < $period ) ) {
			$row = array(
				'scope'      => $scope,
				'subject'    => '',
				'count'      => $count,
				'bytes'      => 0,
				'period'     => $period,
				'concurrent' => 0,
				'count_only' => true,
			);
		} else {
			return self::vwv_invalid( 'download_count' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $actor, $scope, $window, $row, $expected ) {
				$allowed = self::vwv_file_allowance_authority( $file, $actor );
				$policy  = is_wp_error( $allowed ) ? $allowed : self::vwv_file_allowance_policy( $state, $file );
				if ( is_wp_error( $policy ) ) {
					return $policy;
				}
				$slot = self::vwv_count_slot( $policy['quotas'], $file, $scope, $window );
				if ( ! hash_equals( $slot['expected'], $expected ) ) {
					return self::vwv_count_changed();
				}
				if ( $slot['row'] === $row ) {
					return new WP_Error( 'vwv_download_count_unchanged', '', $state );
				}
				if ( null !== $row && 'password' === $scope && ! $policy['passwords'] ) {
					return new WP_Error( 'vwv_download_count_password', __( 'Add an independent password before setting a per-password quota.', 'vaultweave' ) );
				}
				$active = self::vwv_count_edit_active( $state, $file, $scope, array( $slot['row'], $row ) );
				if ( is_wp_error( $active ) || $active ) {
					return is_wp_error( $active ) ? $active : self::vwv_count_busy();
				}
				$saved = $state['policies'][ $file ] ?? self::vwv_defaults();
				$rules = $saved['quotas'] ?? array();
				if ( null === $row ) {
					unset( $rules[ $slot['index'] ] );
				} elseif ( null === $slot['index'] ) {
					$rules[] = $row;
				} else {
					$rules[ $slot['index'] ] = $row;
				}
				$saved['quotas']            = array_values( $rules );
				$state['policies'][ $file ] = $saved;
				return $state;
			}
		);
		if ( is_wp_error( $result ) && 'vwv_download_count_unchanged' === $result->get_error_code() ) {
			$result = $result->get_error_data();
		}
		return is_wp_error( $result ) ? $result : self::vwv_file_download_quotas( $result, $file );
	}

	/**
	 * Reviews one named current subject without starting a window or reserving.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param int    $file Ordinary protected file ID.
	 * @param int    $actor Actual manager account ID.
	 * @param string $scope One supported count scope.
	 * @param string $window Total, recurring or native password-use slot.
	 * @param string $subject Native identity entered or selected by the manager.
	 * @return array|WP_Error Safe status and exact confirmation inputs.
	 */
	public static function vwv_review_file_download_count_reset( array $state, int $file, int $actor, string $scope, string $window, string $subject ): array|WP_Error {
		$allowed = self::vwv_file_allowance_authority( $file, $actor );
		$policy  = is_wp_error( $allowed ) ? $allowed : self::vwv_file_allowance_policy( $state, $file );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		$rule = self::vwv_count_reset_rule( $policy, $file, $scope, $window, $subject );
		if ( is_wp_error( $rule ) ) {
			return $rule;
		}
		if ( 'password_uses' === $window ) {
			$target  = $subject;
			$display = $subject;
		} else {
			$identity = self::vwv_count_subject( $policy, $file, $scope, $subject );
			if ( is_wp_error( $identity ) ) {
				return $identity;
			}
			$target  = self::vwv_count_key( $file, $scope, $rule['period'], $identity );
			$display = 'file' === $scope ? '' : $identity;
			if ( 'ip' === $scope ) {
				$display = self::vwv_network( $identity . ( str_contains( $identity, ':' ) ? '/64' : '/24' ) );
				if ( false === $display ) {
					return self::vwv_invalid( 'download_count_subject' );
				}
			}
		}
		$observed = self::vwv_count_reset_snapshot( $state, $file, $scope, $window, $target, $rule );
		return is_wp_error( $observed ) ? $observed : $observed['view'] + compact( 'display' );
	}

	/**
	 * Clears only the confirmed count after checking its current exact state.
	 *
	 * @since 1.0.0
	 * @param int    $file Ordinary protected file ID.
	 * @param int    $actor Actual manager account ID.
	 * @param string $scope One supported count scope.
	 * @param string $window Total, recurring or native password-use slot.
	 * @param string $target Manager-reviewed accounting identity.
	 * @param string $expected Fingerprint of the exact selected counter and rule.
	 * @return array|WP_Error Reset counter status or safe refusal.
	 */
	public static function vwv_reset_file_download_count( int $file, int $actor, string $scope, string $window, string $target, string $expected ): array|WP_Error {
		$allowed = self::vwv_file_allowance_authority( $file, $actor );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! self::vwv_count_fingerprint( $expected ) ) {
			return self::vwv_invalid( 'download_count' );
		}
		$view   = array();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $actor, $scope, $window, $target, $expected, &$view ) {
				$allowed = self::vwv_file_allowance_authority( $file, $actor );
				$policy  = is_wp_error( $allowed ) ? $allowed : self::vwv_file_allowance_policy( $state, $file );
				if ( is_wp_error( $policy ) ) {
					return $policy;
				}
				$rule = self::vwv_count_reset_rule( $policy, $file, $scope, $window, $target );
				if ( is_wp_error( $rule ) ) {
					return $rule;
				}
				$observed = self::vwv_count_reset_snapshot( $state, $file, $scope, $window, $target, $rule );
				if ( is_wp_error( $observed ) ) {
					return $observed;
				}
				$view = $observed['view'];
				if ( null === $view['expected'] || ! hash_equals( $view['expected'], $expected ) ) {
					return self::vwv_count_changed();
				}
				if ( $view['active'] ) {
					return self::vwv_count_busy();
				}
				unset( $state['usage']['scopes'][ $observed['key'] ] );
				if ( 'password_uses' === $window ) {
					unset( $state['usage']['passwords'][ 'file:' . $file ][ $target ] );
				}
				$view['expected']  = null;
				$view['used']      = 0;
				$view['status']    = 'period' === $window ? 'waiting' : 'total';
				$view['renews_in'] = null;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $view;
	}

	/**
	 * Selects one editable marked quota slot and its settings fingerprint.
	 *
	 * @since 1.0.0
	 * @param array  $rows Normalized quota rows.
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param string $window Total or recurring slot.
	 * @return array Row location, value and fingerprint.
	 */
	private static function vwv_count_slot( array $rows, int $file, string $scope, string $window ): array {
		$index = null;
		$row   = null;
		foreach ( $rows as $position => $quota ) {
			if ( ! empty( $quota['count_only'] ) && $scope === $quota['scope'] && ( 'total' === $window ) === ( 0 === $quota['period'] ) ) {
				$index = $position;
				$row   = $quota;
				break;
			}
		}
		return array(
			'index'    => $index,
			'row'      => $row,
			'expected' => self::vwv_fingerprint( array( $file, $scope, $window, $row ) ),
		);
	}

	/**
	 * Checks whether editing a slot would alter a reservation's current plan.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param array  $rows Previous and proposed marked rows.
	 * @return bool|WP_Error Whether an affected plan is currently reserved.
	 */
	private static function vwv_count_edit_active( array $state, int $file, string $scope, array $rows ): bool|WP_Error {
		$prefixes = array();
		foreach ( $rows as $row ) {
			if ( null !== $row ) {
				$prefixes[] = self::vwv_count_prefix( $file, $scope, $row['period'] );
			}
		}
		foreach ( $state['sessions'] as $session ) {
			if ( ! is_array( $session ) || ! is_int( $session['file'] ?? null ) || ! is_array( $session['scopes'] ?? null ) ) {
				return self::vwv_deny( 'download_count_state' );
			}
			if ( $file === $session['file'] ) {
				return true;
			}
			foreach ( array_keys( $session['scopes'] ) as $key ) {
				foreach ( $prefixes as $prefix ) {
					if ( is_string( $key ) && str_starts_with( $key, $prefix ) ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Resolves the configured rule governing a selected counter.
	 *
	 * @since 1.0.0
	 * @param array  $policy Current normalized local policy.
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param string $window Total, recurring or native password-use slot.
	 * @param string $target Password reference for a native use count.
	 * @return array|WP_Error Current rule or password descriptor.
	 */
	private static function vwv_count_reset_rule( array $policy, int $file, string $scope, string $window, string $target ): array|WP_Error {
		if ( 'password_uses' === $window ) {
			$password = 'password' === $scope && self::vwv_identifier( $target ) ? ( $policy['passwords'][ $target ] ?? null ) : null;
			return null !== $password && 0 < $password['max_uses'] ? $password : self::vwv_invalid( 'download_count' );
		}
		if ( ! in_array( $scope, self::VWV_COUNT_SCOPES, true ) || ! in_array( $window, array( 'total', 'period' ), true ) ) {
			return self::vwv_invalid( 'download_count' );
		}
		$slot = self::vwv_count_slot( $policy['quotas'], $file, $scope, $window );
		return $slot['row'] ?? self::vwv_count_changed();
	}

	/**
	 * Resolves a manager-entered subject using the normal accounting identity.
	 *
	 * @since 1.0.0
	 * @param array  $policy Current normalized local policy.
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param string $subject Explicit selected subject.
	 * @return string|WP_Error Canonical subject or invalid input.
	 */
	private static function vwv_count_subject( array $policy, int $file, string $scope, string $subject ): string|WP_Error {
		$identity = match ( $scope ) {
			'file'     => '' === $subject ? (string) $file : false,
			'user'     => preg_match( '/^[1-9][0-9]*$/D', $subject ) && (string) (int) $subject === $subject && get_userdata( (int) $subject ) ? $subject : false,
			'role'     => self::vwv_identifier( $subject ) && wp_roles()->is_role( $subject ) ? $subject : false,
			'ip'       => self::vwv_address( $subject ),
			'password' => self::vwv_identifier( $subject ) && isset( $policy['passwords'][ $subject ] ) ? $subject : false,
			default    => false,
		};
		return false === $identity ? self::vwv_invalid( 'download_count_subject' ) : $identity;
	}

	/**
	 * Reads and validates the exact selected count and its reservation references.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param string $window Total, recurring or native password-use slot.
	 * @param string $target Confirmed accounting identity.
	 * @param array  $rule Current exact rule or password descriptor.
	 * @return array|WP_Error Internal key and safe confirmation status.
	 */
	private static function vwv_count_reset_snapshot( array $state, int $file, string $scope, string $window, string $target, array $rule ): array|WP_Error {
		$native = 'password_uses' === $window;
		$period = $native ? 0 : $rule['period'];
		$limit  = $native ? $rule['max_uses'] : $rule['count'];
		$owner  = 'file:' . $file;
		$key    = $native ? self::vwv_password_total_key( $owner, $target ) : $target;
		if ( ! $native ) {
			$prefix = self::vwv_count_prefix( $file, $scope, $period );
			if ( ! str_starts_with( $key, $prefix ) || ! self::vwv_count_fingerprint( substr( $key, strlen( $prefix ) ) ) || ( 'file' === $scope && self::vwv_count_key( $file, $scope, $period, (string) $file ) !== $key ) ) {
				return self::vwv_invalid( 'download_count_subject' );
			}
		}
		if ( ! is_array( $state['usage'] ?? null ) || ! is_array( $state['sessions'] ?? null ) ) {
			return self::vwv_deny( 'download_count_state' );
		}
		$scopes = array_key_exists( 'scopes', $state['usage'] ) ? $state['usage']['scopes'] : array();
		if ( ! is_array( $scopes ) ) {
			return self::vwv_deny( 'download_count_state' );
		}
		$row = $scopes[ $key ] ?? null;
		if ( array_key_exists( $key, $scopes ) ) {
			if ( ! is_array( $row ) || ( $row['period'] ?? null ) !== $period ) {
				return self::vwv_deny( 'download_count_state' );
			}
			$minimums = array(
				'count'   => 0,
				'bytes'   => 0,
				'started' => 1,
			);
			foreach ( $minimums as $field => $minimum ) {
				if ( ! is_int( $row[ $field ] ?? null ) || $minimum > $row[ $field ] ) {
					return self::vwv_deny( 'download_count_state' );
				}
			}
			$has_generation = array_key_exists( 'generation', $row );
			if ( $has_generation ? ( ! is_int( $row['generation'] ) || 1 > $row['generation'] ) : ! $native ) {
				return self::vwv_deny( 'download_count_state' );
			}
		}
		$password_usage = null;
		if ( $native ) {
			$password_usage = self::vwv_count_password_usage( $state, $owner, $target, $row );
			if ( is_wp_error( $password_usage ) ) {
				return $password_usage;
			}
		}
		$active = self::vwv_count_reset_active( $state, $key, $native ? $owner : '', $target );
		if ( is_wp_error( $active ) ) {
			return $active;
		}
		$expected  = null === $row ? null : self::vwv_fingerprint( array( $file, $scope, $window, $target, $rule, $row, $password_usage ) );
		$used      = $row['count'] ?? 0;
		$renews_in = 0 < $period && null !== $row ? max( 0, $period - max( 0, time() - $row['started'] ) ) : null;
		$status    = 0 === $period ? 'total' : ( null === $row ? 'waiting' : ( 0 === $renews_in ? 'elapsed' : 'current' ) );
		$view      = compact( 'file', 'scope', 'window', 'target', 'expected', 'used', 'limit', 'status', 'renews_in', 'active' );
		return compact( 'key', 'view' );
	}

	/**
	 * Validates the two durable mirrors for a native finite password.
	 *
	 * @since 1.0.0
	 * @param array      $state Current Admission state.
	 * @param string     $owner Local password policy scope.
	 * @param string     $target Configured opaque password reference.
	 * @param array|null $row Corresponding Admission usage row.
	 * @return array|null|WP_Error Exact independent password count.
	 */
	private static function vwv_count_password_usage( array $state, string $owner, string $target, ?array $row ): array|null|WP_Error {
		$passwords = array_key_exists( 'passwords', $state['usage'] ) ? $state['usage']['passwords'] : array();
		$local     = is_array( $passwords ) && array_key_exists( $owner, $passwords ) ? $passwords[ $owner ] : array();
		if ( ! is_array( $passwords ) || ! is_array( $local ) ) {
			return self::vwv_deny( 'download_count_state' );
		}
		if ( null === $row && ! array_key_exists( $target, $local ) ) {
			return null;
		}
		$usage = $local[ $target ] ?? null;
		if ( null === $row || ! is_array( $usage ) || ! is_int( $usage['uses'] ?? null ) || $row['count'] !== $usage['uses'] || ( array_key_exists( 'generation', $usage ) && ( ! is_int( $usage['generation'] ) || 1 > $usage['generation'] ) ) ) {
			return self::vwv_deny( 'download_count_state' );
		}
		return $usage;
	}

	/**
	 * Checks exact count and native password holds without altering capacity.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param string $key Exact selected accounting key.
	 * @param string $owner Optional native password scope.
	 * @param string $target Native password reference when scope is supplied.
	 * @return bool|WP_Error Whether this counter is held by a session.
	 */
	private static function vwv_count_reset_active( array $state, string $key, string $owner, string $target ): bool|WP_Error {
		foreach ( $state['sessions'] as $session ) {
			if ( ! is_array( $session ) || ! is_array( $session['scopes'] ?? null ) || ( array_key_exists( 'passwords', $session ) && ! is_array( $session['passwords'] ) ) ) {
				return self::vwv_deny( 'download_count_state' );
			}
			if ( array_key_exists( $key, $session['scopes'] ) ) {
				return true;
			}
			if ( '' !== $owner ) {
				foreach ( $session['passwords'] ?? array() as $password ) {
					if ( ! is_array( $password ) ) {
						return self::vwv_deny( 'download_count_state' );
					}
					if ( ( $password['scope'] ?? null ) === $owner && ( $password['id'] ?? null ) === $target ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Returns the namespace for one local scope and period.
	 *
	 * @since 1.0.0
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param int    $period Seconds or zero for total.
	 * @return string Prefix of the internal counting key.
	 */
	private static function vwv_count_prefix( int $file, string $scope, int $period ): string {
		return 'download-count:' . $file . ':' . $scope . ':' . $period . ':';
	}

	/**
	 * Generates one count-only usage key without storing raw subject identities.
	 *
	 * @since 1.0.0
	 * @param int    $file Ordinary protected file ID.
	 * @param string $scope Count scope.
	 * @param int    $period Seconds or zero for total.
	 * @param string $subject Canonical resolved identity.
	 * @return string Stable count-only key.
	 */
	private static function vwv_count_key( int $file, string $scope, int $period, string $subject ): string {
		$prefix = self::vwv_count_prefix( $file, $scope, $period );
		return $prefix . hash( 'sha256', $prefix . $subject );
	}

	/**
	 * Uses the exact existing native password total accounting identity.
	 *
	 * @since 1.0.0
	 * @param string $scope Password policy scope.
	 * @param string $reference Opaque password reference.
	 * @return string Existing native total key.
	 */
	private static function vwv_password_total_key( string $scope, string $reference ): string {
		return hash( 'sha256', $scope . ':password-total:' . $reference );
	}

	/**
	 * Checks a canonical settings or counter fingerprint.
	 *
	 * @since 1.0.0
	 * @param string $fingerprint Submitted or derived value.
	 * @return bool Whether the fingerprint is a lowercase SHA-256 digest.
	 */
	private static function vwv_count_fingerprint( string $fingerprint ): bool {
		return 1 === preg_match( '/^[a-f0-9]{64}$/D', $fingerprint );
	}

	/**
	 * Reports a stale or missing count without exposing internal state.
	 *
	 * @since 1.0.0
	 * @return WP_Error Manager-facing confirmation error.
	 */
	private static function vwv_count_changed(): WP_Error {
		return new WP_Error( 'vwv_download_count_changed', __( 'The download quota or selected count changed. Review it again.', 'vaultweave' ) );
	}

	/**
	 * Reports an affected transfer hold without changing it.
	 *
	 * @since 1.0.0
	 * @return WP_Error Manager-facing wait error.
	 */
	private static function vwv_count_busy(): WP_Error {
		return new WP_Error( 'vwv_download_count_busy', __( 'Wait for the affected downloads to finish before changing this quota or count.', 'vaultweave' ) );
	}

	/**
	 * Confirms this request can change the allowance for this ordinary file.
	 *
	 * @since 1.0.0
	 * @param int $id Ordinary file ID.
	 * @param int $actor Actual manager's user ID.
	 * @return true|WP_Error Current authority, or a safe error.
	 */
	private static function vwv_file_allowance_authority( int $id, int $actor ): true|WP_Error {
		if ( 1 > $id || 1 > $actor || get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) ) {
			return self::vwv_deny( 'policy_authority' );
		}
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( ( $record['id'] ?? null ) !== $id || ! in_array( $record['status'] ?? null, array( 'protected', 'pending_review' ), true ) || isset( $record['integration']['package'] ) || ! empty( $record['integration']['import_pending'] ) ) {
			return self::vwv_deny( 'policy_authority' );
		}
		return true;
	}

	/**
	 * Reads and validates the local policy without applying inherited or draft rules.
	 *
	 * @since 1.0.0
	 * @param array $state Observed Admission state.
	 * @param int   $id Ordinary file ID.
	 * @return array|WP_Error Normalized local policy or invalid state.
	 */
	private static function vwv_file_allowance_policy( array $state, int $id ): array|WP_Error {
		if ( 1 > $id || 1 !== ( $state['schema'] ?? null ) || ! is_array( $state['policies'] ?? null ) ) {
			return self::vwv_deny( 'policy_state' );
		}
		$policy = array_key_exists( $id, $state['policies'] ) ? $state['policies'][ $id ] : self::vwv_defaults();
		return ! is_array( $policy ) || array() === $policy ? self::vwv_deny( 'policy_state' ) : self::vwv_validate( $policy );
	}

	/**
	 * Finds a single supported local rule without adopting advanced rules.
	 *
	 * @since 1.0.0
	 * @param array $quotas Normalized local quota list.
	 * @param int   $id Ordinary file ID.
	 * @return array Current mode, editable row index, rule and fingerprint.
	 */
	private static function vwv_file_allowance_rule( array $quotas, int $id ): array {
		$index = null;
		$row   = null;
		foreach ( $quotas as $position => $quota ) {
			if ( 'file' !== $quota['scope'] || ! empty( $quota['count_only'] ) ) {
				continue;
			}
			if ( null !== $index || '' !== $quota['subject'] || 0 !== $quota['count'] || ! self::vwv_file_allowance_limits( $quota['bytes'], $quota['period'], $quota['concurrent'] ) ) {
				return array(
					'mode'     => 'custom',
					'index'    => null,
					'row'      => null,
					'expected' => '',
				);
			}
			$index = $position;
			$row   = $quota;
		}
		return array(
			'mode'     => null === $index ? 'inherit' : 'limit',
			'index'    => $index,
			'row'      => $row,
			'expected' => self::vwv_fingerprint( array( $id, $row ) ),
		);
	}

	/**
	 * Checks the supported byte-window and concurrency-only combinations.
	 *
	 * @since 1.0.0
	 * @param int $bytes Maximum bytes per window.
	 * @param int $period Window in seconds.
	 * @param int $concurrent Simultaneous downloads.
	 * @return bool Valid bounded bytes or concurrency-only mode.
	 */
	private static function vwv_file_allowance_limits( int $bytes, int $period, int $concurrent ): bool {
		return ( 0 < $bytes && 0 < $period && 0 <= $concurrent ) || ( 0 === $bytes && 0 === $period && 0 < $concurrent );
	}

	/**
	 * Counts each held session once across the supplied ordinary file and keys.
	 *
	 * @since 1.0.0
	 * @param array    $state Observed Admission state.
	 * @param array    $keys Local quota keys.
	 * @param int|null $id Optional ordinary file. Default no extra file match.
	 * @return int|WP_Error Count across generations, or unavailable accounting.
	 */
	private static function vwv_file_allowance_active( array $state, array $keys, ?int $id = null ): int|WP_Error {
		if ( ! is_array( $state['sessions'] ?? null ) ) {
			return self::vwv_deny( 'file_allowance_state' );
		}
		$active = 0;
		foreach ( $state['sessions'] as $session ) {
			if ( ! is_int( $session['file'] ?? null ) || ! is_array( $session['scopes'] ?? null ) ) {
				return self::vwv_deny( 'file_allowance_state' );
			}
			if ( $id === $session['file'] ) {
				++$active;
				continue;
			}
			foreach ( $keys as $key ) {
				if ( isset( $session['scopes'][ $key ] ) ) {
					++$active;
					break;
				}
			}
		}
		return $active;
	}

	/**
	 * Projects the current window and occupied slots without changing accounting.
	 *
	 * @since 1.0.0
	 * @param array $state Observed Admission state.
	 * @param int   $id Ordinary file ID.
	 * @param array $rule Local allowance selection.
	 * @param int   $now Observation time.
	 * @return array Local settings and current or unavailable accounting.
	 */
	private static function vwv_file_allowance_view( array $state, int $id, array $rule, int $now ): array {
		$row  = $rule['row'];
		$view = array(
			'mode'            => $rule['mode'],
			'bytes'           => $row['bytes'] ?? 0,
			'period'          => $row['period'] ?? 0,
			'concurrent'      => $row['concurrent'] ?? 0,
			'expected'        => $rule['expected'],
			'window'          => 'none',
			'used_bytes'      => null,
			'remaining_bytes' => null,
			'renews_in'       => null,
			'active'          => 0,
		);
		if ( null === $row ) {
			return $view;
		}
		$key    = self::vwv_quota_key( 'file:' . $id, 'file', (string) $id, $row['period'] );
		$active = self::vwv_file_allowance_active( $state, array( $key ) );
		if ( is_wp_error( $active ) ) {
			$view['window'] = 'unavailable';
			$view['active'] = null;
			return $view;
		}
		$view['active'] = $active;
		if ( 0 === $row['bytes'] ) {
			return $view;
		}
		if ( ! is_array( $state['usage'] ?? null ) ) {
			$view['window'] = 'unavailable';
			return $view;
		}
		$scopes = array_key_exists( 'scopes', $state['usage'] ) ? $state['usage']['scopes'] : array();
		if ( ! is_array( $scopes ) ) {
			$view['window'] = 'unavailable';
			return $view;
		}
		if ( ! array_key_exists( $key, $scopes ) ) {
			$view['window']          = 0 === $active ? 'waiting' : 'unavailable';
			$view['remaining_bytes'] = 0 === $active ? $row['bytes'] : null;
			return $view;
		}
		$usage = $scopes[ $key ];
		if ( ! is_array( $usage ) || ! is_int( $usage['count'] ?? null ) || 0 > $usage['count'] || ! is_int( $usage['bytes'] ?? null ) || 0 > $usage['bytes'] || ! is_int( $usage['started'] ?? null ) || 0 > $usage['started'] || $now < $usage['started'] || ( $usage['period'] ?? null ) !== $row['period'] || ( isset( $usage['generation'] ) && ( ! is_int( $usage['generation'] ) || 1 > $usage['generation'] ) ) ) {
			$view['window'] = 'unavailable';
			return $view;
		}
		$elapsed = $now - $usage['started'];
		if ( $row['period'] <= $elapsed ) {
			$view['window']          = 'elapsed';
			$view['remaining_bytes'] = $row['bytes'];
			return $view;
		}
		$view['window']          = 'current';
		$view['used_bytes']      = $usage['bytes'];
		$view['remaining_bytes'] = max( 0, $row['bytes'] - $usage['bytes'] );
		$view['renews_in']       = $row['period'] - $elapsed;
		return $view;
	}

	/**
	 * Builds the existing private identity for one resolved quota subject.
	 *
	 * @since 1.0.0
	 * @param string $scope Policy owner scope.
	 * @param string $kind Quota subject kind.
	 * @param string $subject Resolved subject.
	 * @param int    $period Window in seconds.
	 * @return string Existing stable usage and session key.
	 */
	private static function vwv_quota_key( string $scope, string $kind, string $subject, int $period ): string {
		return hash( 'sha256', $scope . ':' . $kind . ':' . $subject . ':' . $period );
	}

	/**
	 * Updates one file policy through the shared conditional admission boundary.
	 *
	 * Entry points additionally verify their browser nonce or API authentication.
	 *
	 * @since 1.0.0
	 * @param int       $id Existing file ID.
	 * @param array     $patch Recognized policy fields; missing fields are preserved.
	 * @param int       $actor Actual authenticated current WordPress user ID.
	 * @param array     $passwords_to_add Optional. Validated opaque password descriptors to append atomically.
	 * @param bool|null $move_to_draft Optional draft-on-expiry option. Default null preserves the current choice.
	 * @param bool      $restore_draft Optional explicit restoration. Default false.
	 * @return array|WP_Error Saved policy, or authorization/validation/CAS error.
	 */
	public static function vwv_update( $id, array $patch, $actor, array $passwords_to_add = array(), ?bool $move_to_draft = null, bool $restore_draft = false ) {
		return self::vwv_update_scope( 'file', $id, $patch, $actor, $passwords_to_add, $move_to_draft, $restore_draft );
	}

	/**
	 * Updates a file, global, category or folder policy without another store.
	 *
	 * Only managers may edit inherited policies. File owners need manage_own_vwv.
	 *
	 * @since 1.0.0
	 * @param string     $scope File, global, category or folder scope.
	 * @param int        $id File/term ID; zero only for global.
	 * @param array|null $patch Recognized field patch, or null to remove an inherited rule.
	 * @param int        $actor Actual current user, never a browser-selected authority.
	 * @param array      $passwords_to_add Optional. Opaque password descriptors merged into the fresh policy.
	 * @param bool|null  $move_to_draft Optional file-only draft-on-expiry option. Default null preserves the choice.
	 * @param bool       $restore_draft Optional file-only restoration. Default false.
	 * @return array|WP_Error Complete saved policy, empty array after removal, or an error.
	 */
	public static function vwv_update_scope( $scope, $id, ?array $patch, $actor, array $passwords_to_add = array(), ?bool $move_to_draft = null, bool $restore_draft = false ) {
		return self::vwv_write_scope( $scope, $id, $patch, $actor, $passwords_to_add, $move_to_draft, $restore_draft );
	}

	/**
	 * Writes one policy edit, append or password replacement at the admission boundary.
	 *
	 * @since 1.0.0
	 * @param string     $scope File, global, category or folder scope.
	 * @param int        $id File or term ID; zero only for global.
	 * @param array|null $patch Ordinary policy patch or inherited removal.
	 * @param int        $actor Actual current user ID.
	 * @param array      $passwords_to_add Validated opaque passwords to append.
	 * @param bool|null  $move_to_draft Optional file-only expiry behavior.
	 * @param bool       $restore_draft Whether the editor requested restoration.
	 * @param array|null $rotation Optional file-only selection and replacement text. Default null.
	 * @return array|WP_Error Complete saved policy, empty array after removal, or an error.
	 */
	private static function vwv_write_scope( $scope, $id, ?array $patch, $actor, array $passwords_to_add, ?bool $move_to_draft, bool $restore_draft, ?array $rotation = null ) {
		if ( ! is_int( $actor ) || 1 > $actor || get_current_user_id() !== $actor || ! is_int( $id ) || ! in_array( $scope, array( 'file', 'global', 'category', 'folder' ), true ) || ( 'global' === $scope ? 0 !== $id : 1 > $id ) ) {
			return self::vwv_deny( 'policy_authority' );
		}
		if ( 'file' !== $scope && ( null !== $move_to_draft || $restore_draft ) ) {
			return self::vwv_invalid( 'draft' );
		}
		if ( null === $patch && ( 'file' === $scope || $passwords_to_add ) ) {
			return self::vwv_invalid( 'policy_clear' );
		}
		$manager = user_can( $actor, 'manage_vwv' );
		if ( 'file' === $scope ) {
			$record = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
			if ( ! $manager && ( $actor !== $record['owner'] || ! user_can( $actor, 'manage_own_vwv' ) ) ) {
				return self::vwv_deny( 'policy_authority' );
			}
		} elseif ( ! $manager ) {
			return self::vwv_deny( 'policy_authority' );
		} elseif ( 'global' !== $scope ) {
			$term = get_term( $id, 'vwv_' . $scope );
			if ( ! $term || is_wp_error( $term ) ) {
				return self::vwv_invalid( 'policy_parent' );
			}
		}
		if ( $passwords_to_add && ( array_key_exists( 'passwords', $patch ) || is_wp_error( self::vwv_validate( array( 'passwords' => $passwords_to_add ) ) ) ) ) {
			return self::vwv_invalid( 'passwords' );
		}
		if ( null !== $rotation ) {
			$rotation = self::vwv_prepare_password_rotation( $id, $rotation['selection'], $rotation['password'] );
			if ( is_wp_error( $rotation ) ) {
				return $rotation;
			}
		}
		$key              = 'file' === $scope ? $id : ( 'global' === $scope ? 'global' : $scope . ':' . $id );
		$notice_operation = wp_generate_uuid4();
		$result           = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $patch, $passwords_to_add, $scope, $id, $notice_operation, $actor, $move_to_draft, $restore_draft, $rotation ) {
				$record = 'file' === $scope ? VWV_Store::vwv_record( $id ) : null;
				if ( get_current_user_id() !== $actor || ( ! user_can( $actor, 'manage_vwv' ) && ( 'file' !== $scope || is_wp_error( $record ) || $record['owner'] !== $actor || ! user_can( $actor, 'manage_own_vwv' ) ) ) ) {
					return self::vwv_deny( 'policy_authority' );
				}
				if ( ! isset( $state['policies'] ) || ! is_array( $state['policies'] ) ) {
					return self::vwv_deny( 'policy_state' );
				}
				if ( 'category' === $scope || 'folder' === $scope ) {
					$term = get_term( $id, 'vwv_' . $scope );
					if ( ! $term || is_wp_error( $term ) ) {
						return self::vwv_invalid( 'policy_parent' );
					}
				}
				if ( null === $patch ) {
					unset( $state['policies'][ $key ] );
					return $state;
				}
				$current = array_key_exists( $key, $state['policies'] ) ? $state['policies'][ $key ] : self::vwv_defaults();
				if ( ! is_array( $current ) || array() === $current ) {
					return self::vwv_deny( 'policy_state' );
				}
				$current = self::vwv_validate( $current );
				if ( is_wp_error( $current ) ) {
					return $current;
				}
				if ( null !== $rotation ) {
					if ( is_wp_error( $record ) ) {
						return $record;
					}
					$reference = $rotation['reference'];
					if ( ( $current['passwords'][ $reference ] ?? null ) !== $rotation['expected'] ) {
						return self::vwv_password_rotation_changed();
					}
					$state['policies'][ $key ]['passwords'][ $reference ]['hash'] = $rotation['hash'];
					return $state;
				}
				foreach ( $passwords_to_add as $password_id => $password ) {
					if ( isset( $current['passwords'][ $password_id ] ) && $current['passwords'][ $password_id ] !== $password ) {
						return self::vwv_deny( 'password_changed' );
					}
					$current['passwords'][ $password_id ] = $password;
				}
				$next = self::vwv_validate( array_merge( $current, $patch ) );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				if ( array_key_exists( 'quotas', $patch ) ) {
					$is_count       = static fn( $quota ) => ! empty( $quota['count_only'] );
					$current_counts = array_values( array_filter( $current['quotas'], $is_count ) );
					$next_counts    = array_values( array_filter( $next['quotas'], $is_count ) );
					if ( $current_counts !== $next_counts || ( 'file' !== $scope && $next_counts ) ) {
						return self::vwv_invalid( 'quotas' );
					}
				}
				if ( 'file' === $scope ) {
					$draft = self::vwv_file_draft( $state, $id );
					if ( is_wp_error( $draft ) ) {
						return $draft;
					}
					$now = time();
					if ( $restore_draft && 0 < $next['expires'] && $now >= $next['expires'] ) {
						return new WP_Error( 'vwv_draft_expired', __( 'Clear the file expiry or choose a future date before restoring it from draft.', 'vaultweave' ) );
					}
					$enabled = $move_to_draft ?? $draft['enabled'];
					$cutoff  = $draft['cutoff'];
					// A prior cutoff still holds after an ordinary change to the editable expiry.
					if ( $restore_draft || 0 === $cutoff || $now < $cutoff ) {
						$cutoff = $enabled ? $next['expires'] : 0;
					}
					if ( $enabled || 0 < $cutoff ) {
						$state['file_drafts'][ $id ] = array(
							'enabled' => $enabled,
							'cutoff'  => $cutoff,
						);
					} else {
						unset( $state['file_drafts'][ $id ] );
						if ( empty( $state['file_drafts'] ) ) {
							unset( $state['file_drafts'] );
						}
					}
				}
				$state['policies'][ $key ] = $next;
				if ( 'selected' === $next['audience'] && class_exists( 'VWV_Workflows' ) ) {
					$users = array_values( array_diff( $next['users'], 'selected' === $current['audience'] ? $current['users'] : array() ) );
					$roles = array_values( array_diff( $next['roles'], 'selected' === $current['audience'] ? $current['roles'] : array() ) );
					if ( $users || $roles ) {
						return VWV_Workflows::vwv_notice_candidate(
							$state,
							array(
								'kind'      => 'assignment',
								'file'      => 'file' === $scope ? $id : 0,
								'scope'     => $scope,
								'target'    => $id,
								'operation' => $notice_operation,
								'grant'     => 0,
								'users'     => $users,
								'roles'     => $roles,
							)
						);
					}
				}
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return null === $patch ? array() : $result['policies'][ $key ];
	}

	/**
	 * Reads the optional file-only draft option and its effective cutoff.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission state.
	 * @param int   $id Existing file ID.
	 * @return array|WP_Error Draft settings or an invalid state error.
	 */
	public static function vwv_file_draft( array $state, int $id ) {
		$rows = array_key_exists( 'file_drafts', $state ) ? $state['file_drafts'] : array();
		if ( ! is_array( $rows ) ) {
			return self::vwv_invalid( 'draft' );
		}
		if ( ! array_key_exists( $id, $rows ) ) {
			return array(
				'enabled' => false,
				'cutoff'  => 0,
			);
		}
		$draft = $rows[ $id ];
		if ( ! is_array( $draft ) || 2 !== count( $draft ) || ! is_bool( $draft['enabled'] ?? null ) || ! is_int( $draft['cutoff'] ?? null ) || 0 > $draft['cutoff'] ) {
			return self::vwv_invalid( 'draft' );
		}
		return $draft;
	}

	/**
	 * Seals server-verified claims for this request, exact file and actual user.
	 *
	 * Delivery calls this only after genuine grant-token verification. Browser
	 * arrays must never be forwarded to this internal factory. Groups, email,
	 * roles, address and referrer are derived independently on the server.
	 *
	 * @since 1.0.0
	 * @param int         $id Existing file ID.
	 * @param int         $user_id Actual authenticated user, or zero for a guest.
	 * @param array       $claims Internal grant_id/bearer/passwords/terms/factor/form claims.
	 * @param string|null $verified_grant Fingerprint of the already verified grant. Default null.
	 * @return array|WP_Error Opaque sealed context, or invalid identity/claim state.
	 */
	public static function vwv_context( $id, $user_id, array $claims = array(), ?string $verified_grant = null ) {
		return self::vwv_build_context( $id, $user_id, $claims, $verified_grant );
	}

	/**
	 * Builds the original sealed context with optionally supplied metadata state.
	 *
	 * The package claim supplies its state for ordinary grant-free visibility.
	 *
	 * @since 1.0.0
	 * @param int         $id File ID.
	 * @param int         $user_id Actual current user.
	 * @param array       $claims Ordinary verified native input.
	 * @param string|null $verified_grant Exact previously verified grant fingerprint.
	 * @param array|null  $metadata_state Current claim state for metadata verification.
	 * @return array|WP_Error Sealed context or denial.
	 */
	private static function vwv_build_context( $id, $user_id, array $claims, ?string $verified_grant, ?array $metadata_state = null ) {
		if ( ! is_int( $id ) || 1 > $id || ! is_int( $user_id ) || 0 > $user_id || array_diff( array_keys( $claims ), array( 'grant_id', 'bearer', 'password_id', 'passwords', 'terms', 'factor', 'form' ) ) ) {
			return self::vwv_deny( 'context' );
		}
		$user = 0 < $user_id ? get_userdata( $user_id ) : false;
		if ( 0 < $user_id && ! $user ) {
			return self::vwv_deny( 'identity' );
		}
		$claims = array_merge(
			array(
				'grant_id'    => '',
				'bearer'      => false,
				'password_id' => '',
				'passwords'   => array(),
				'terms'       => array(),
				'factor'      => array(),
				'form'        => array(),
			),
			$claims
		);
		if ( is_int( $claims['grant_id'] ) && 0 < $claims['grant_id'] ) {
			$claims['grant_id'] = (string) $claims['grant_id'];
		}
		if ( ! is_string( $claims['grant_id'] ) || ( '' !== $claims['grant_id'] && ! self::vwv_identifier( $claims['grant_id'] ) ) || ! is_bool( $claims['bearer'] ) || ! is_string( $claims['password_id'] ) || ( '' !== $claims['password_id'] && ! self::vwv_identifier( $claims['password_id'] ) ) ) {
			return self::vwv_deny( 'context' );
		}
		foreach ( array( 'passwords', 'terms', 'factor', 'form' ) as $kind ) {
			if ( ! is_array( $claims[ $kind ] ) ) {
				return self::vwv_deny( 'context' );
			}
			foreach ( $claims[ $kind ] as $scope => $value ) {
				if ( ! is_string( $scope ) || ! preg_match( '/^(?:global|(?:file|category|folder):[1-9][0-9]*)$/D', $scope ) ) {
					return self::vwv_deny( 'context' );
				}
				if ( 'passwords' === $kind ) {
					if ( ! is_array( $value ) || array_diff( array_keys( $value ), array( 'id', 'fingerprint' ) ) || ! self::vwv_identifier( $value['id'] ?? null ) || ! is_string( $value['fingerprint'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $value['fingerprint'] ) ) {
						return self::vwv_deny( 'context' );
					}
				} elseif ( ! self::vwv_identifier( $value ) ) {
					return self::vwv_deny( 'context' );
				}
			}
		}
		$claims['file']   = $id;
		$claims['user']   = $user_id;
		$claims['roles']  = $user && is_array( $user->roles ) ? array_values( $user->roles ) : array();
		$claims['groups'] = 0 < $user_id ? get_user_meta( $user_id, '_vwv_groups', true ) : array();
		$claims['groups'] = is_array( $claims['groups'] ) && array_is_list( $claims['groups'] ) ? $claims['groups'] : array();
		foreach ( $claims['groups'] as $group ) {
			if ( ! is_int( $group ) || 1 > $group ) {
				return self::vwv_deny( 'identity' );
			}
		}
		$claims['email'] = '';
		$verified_email  = $user ? get_user_meta( $user_id, '_vwv_verified_email', true ) : '';
		if ( $user && is_string( $verified_email ) && is_email( $verified_email ) && strtolower( $verified_email ) === strtolower( $user->user_email ) ) {
			$claims['email'] = strtolower( $verified_email );
		} elseif ( is_callable( array( 'VWV_Workflows', 'vwv_verified_email' ) ) ) {
			$verified_email = null === $metadata_state
				? VWV_Workflows::vwv_verified_email( $id, $user_id, $claims['grant_id'] )
				: VWV_Workflows::vwv_verified_email_state( $metadata_state, $id, $user_id );
			if ( is_string( $verified_email ) && is_email( $verified_email ) ) {
				$claims['email'] = strtolower( $verified_email );
			}
		}
		// Only the actual server peer is used; forwarded headers are not authority.
		$peer               = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$claims['ip']       = self::vwv_address( $peer );
		$referrer           = isset( $_SERVER['HTTP_REFERER'] ) && is_string( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		$claims['referrer'] = '';
		if ( '' !== $referrer && in_array( wp_parse_url( $referrer, PHP_URL_SCHEME ), array( 'http', 'https' ), true ) ) {
			$host               = self::vwv_host( wp_parse_url( $referrer, PHP_URL_HOST ) );
			$claims['referrer'] = false === $host ? '' : $host;
		}
		$claims['grant_fingerprint'] = '';
		if ( '' !== $claims['grant_id'] ) {
			$state = VWV_Admission::vwv_read();
			if ( is_wp_error( $state ) ) {
				return $state;
			}
			$grant = $state['grants'][ $claims['grant_id'] ] ?? null;
			if ( ! self::vwv_grant_valid( $grant, $id, $user_id, $claims['ip'] ) || ( $claims['bearer'] && 'bearer' !== $grant['mode'] ) ) {
				return self::vwv_deny( 'grant' );
			}
			$claims['grant_fingerprint'] = self::vwv_fingerprint( $grant );
			if ( '' === $claims['grant_fingerprint'] || ( null !== $verified_grant && ! hash_equals( $verified_grant, $claims['grant_fingerprint'] ) ) ) {
				return self::vwv_deny( 'grant' );
			}
		} elseif ( $claims['bearer'] || null !== $verified_grant ) {
			return self::vwv_deny( 'grant' );
		}
		if ( '' === self::$vwv_request_key ) {
			try {
				self::$vwv_request_key = bin2hex( random_bytes( 32 ) );
			} catch ( Exception $exception ) {
				return self::vwv_deny( 'context' );
			}
		}
		$fingerprint = self::vwv_fingerprint( $claims );
		if ( '' === $fingerprint ) {
			return self::vwv_deny( 'context' );
		}
		return array(
			'claims' => $claims,
			'seal'   => hash_hmac( 'sha256', $fingerprint, self::$vwv_request_key ),
		);
	}

	/**
	 * Checks current state without reserving any uses, bytes or sessions.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param int   $user_id Actual authenticated user, or zero.
	 * @param array $context Optional sealed server context. Default no proofs.
	 * @return true|WP_Error Whether all current policy layers permit delivery.
	 */
	public static function vwv_check( $id, $user_id, array $context = array() ) {
		$state = VWV_Admission::vwv_read();
		return is_wp_error( $state ) ? $state : self::vwv_evaluate( $state, $id, $user_id, $context, false );
	}

	/**
	 * Checks the exact state candidate used by the admission CAS callback.
	 *
	 * @since 1.0.0
	 * @param array       $state Validated existing admission singleton candidate.
	 * @param int         $id Existing file ID.
	 * @param int         $user_id Actual authenticated user, or zero.
	 * @param array       $context Optional sealed server proofs. Default no proofs.
	 * @param object|null $gates Prepared workflow observations for a controlled transfer.
	 * @return true|WP_Error Strict permission without any counter mutation.
	 */
	public static function vwv_check_state( array $state, $id, $user_id, array $context = array(), ?object $gates = null ) {
		return self::vwv_evaluate( $state, $id, $user_id, $context, false, false, true, $gates );
	}

	/**
	 * Tests metadata discovery without bypassing the download lock workflow.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $user_id Actual viewer, or zero.
	 * @return bool Whether this viewer may discover this file's safe metadata.
	 */
	public static function vwv_visible( $id, $user_id ) {
		$state = VWV_Admission::vwv_read();
		return ! is_wp_error( $state ) && true === self::vwv_evaluate( $state, $id, $user_id, array(), true );
	}

	/**
	 * Returns a bounded public DTO containing no grant, hash or private path.
	 *
	 * @since 1.0.0
	 * @param int  $id File ID.
	 * @param int  $user_id Actual viewer, or zero.
	 * @param bool $include_facets Optional. Include Library field labels, types and values. Default false.
	 * @param bool $include_file_details Optional. Include stored single-file type and size. Default false.
	 * @return array|WP_Error Access-filtered display data, or denied/unavailable.
	 */
	public static function vwv_public_record( $id, $user_id, bool $include_facets = false, bool $include_file_details = false ) {
		if ( ! self::vwv_visible( $id, $user_id ) ) {
			return self::vwv_deny( 'visibility' );
		}
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$owner      = get_userdata( $record['owner'] );
		$categories = wp_get_object_terms( $id, 'vwv_category' );
		if ( is_wp_error( $categories ) ) {
			return self::vwv_deny( 'metadata' );
		}
		$category_data = array();
		foreach ( $categories as $category ) {
			$category_data[] = array(
				'id'   => (int) $category->term_id,
				'name' => sanitize_text_field( $category->name ),
			);
		}
		$fields = $record['fields'] ?? array();
		if ( ! is_array( $fields ) ) {
			return self::vwv_deny( 'metadata' );
		}
		$metadata  = array();
		$facets    = array();
		$approvals = $record['library_fields'] ?? array();
		if ( is_array( $approvals ) && count( $approvals ) <= 40 ) {
			foreach ( $approvals as $name => $stored ) {
				if ( ! is_string( $name ) || ! is_string( $stored ) ) {
					continue;
				}
				$field    = $fields[ $name ] ?? null;
				$approval = VWV_Documents::vwv_library_field_approval( $id, $name, $field );
				if ( '' === $approval || ! hash_equals( $approval, $stored ) ) {
					continue;
				}
				$value             = is_string( $field['value'] ) ? sanitize_text_field( $field['value'] ) : $field['value'];
				$metadata[ $name ] = is_float( $value ) ? VWV_Documents::vwv_library_number_text( $value ) : $value;
				if ( $include_facets ) {
					$facets[ $name ] = array(
						'label' => sanitize_text_field( $field['label'] ),
						'type'  => $field['type'],
						'value' => $value,
					);
				}
			}
		}
		$current = $record['current'] ?? '';
		$url     = is_callable( array( 'VWV_Delivery', 'vwv_url' ) ) ? VWV_Delivery::vwv_url( $id ) : '';
		$display = array(
			'id'          => $id,
			'title'       => sanitize_text_field( $record['title'] ),
			'description' => wp_kses_post( $record['description'] ),
			'owner'       => $owner ? sanitize_text_field( $owner->display_name ) : '',
			'version'     => self::vwv_identifier( $current ) ? $current : '',
			'status'      => sanitize_key( $record['status'] ?? 'unavailable' ),
			'metadata'    => $metadata,
			'categories'  => $category_data,
			'actions'     => array( 'download' => true === self::vwv_check( $id, $user_id ) ),
			'url'         => is_string( $url ) ? esc_url_raw( $url ) : '',
		);
		if ( $include_facets ) {
			$display['facets'] = $facets;
		}
		if ( $include_file_details ) {
			$display['file_details'] = self::vwv_public_file_details( $record, $display['version'] );
		}
		return $display;
	}

	/**
	 * Projects public facts for the current single member of a visible file.
	 *
	 * @since 1.0.0
	 * @param array  $record Already authorized file record.
	 * @param string $version Current version from the public projection.
	 * @return array Empty or the stored MIME type and exact bytes.
	 */
	private static function vwv_public_file_details( array $record, string $version ): array {
		if ( '' === $version || isset( $record['integration']['package'] ) ) {
			return array();
		}
		$members = $record['versions'][ $version ]['members'] ?? null;
		if ( ! is_array( $members ) || array_keys( $members ) !== array( 0 ) || ! VWV_Vault::vwv_valid_member( $members[0] ) || ! str_starts_with( $members[0]['path'], $version . '/' ) ) {
			return array();
		}
		return array(
			'type' => $members[0]['mime'],
			'size' => $members[0]['size'],
		);
	}

	/**
	 * Verifies one inherited password lock with atomic attempt/lockout tracking.
	 *
	 * A successful check returns a request-local proof, not a reusable session.
	 * Admission separately increments usage.passwords[scope][password_id].uses.
	 *
	 * @since 1.0.0
	 * @param int    $id File ID.
	 * @param string $scope Exact global/category:ID/folder:ID/file:ID policy scope.
	 * @param string $password Exact unslashed plaintext; never stored or trimmed.
	 * @param int    $user_id Actual user, or zero.
	 * @param array  $context Optional existing sealed proofs. Default empty.
	 * @return array|WP_Error Updated sealed context, or failed/locked/busy result.
	 */
	public static function vwv_verify_password( $id, $scope, $password, $user_id, array $context = array() ) {
		if ( ! is_string( $password ) || '' === $password || 4096 < strlen( $password ) || ! is_string( $scope ) ) {
			return self::vwv_deny( 'password' );
		}
		$claims = self::vwv_open( $id, $user_id, $context );
		if ( is_wp_error( $claims ) ) {
			return $claims;
		}
		$subject = hash( 'sha256', $scope . ':' . $user_id . ':' . $claims['ip'] );
		$matched = '';
		$proof   = '';
		$failure = '';
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $scope, $password, $subject, $claims, &$matched, &$proof, &$failure ) {
				if ( '' !== $claims['grant_id'] ) {
					$grant = $state['grants'][ $claims['grant_id'] ] ?? null;
					if ( ! is_array( $grant ) || ! hash_equals( $claims['grant_fingerprint'], self::vwv_fingerprint( $grant ) ) ) {
						return self::vwv_deny( 'grant' );
					}
				}
				$matched  = '';
				$proof    = '';
				$failure  = '';
				$policies = self::vwv_policies( $state, $id );
				if ( is_wp_error( $policies ) || ! isset( $policies[ $scope ] ) || ! $policies[ $scope ]['passwords'] ) {
					return self::vwv_deny( 'password' );
				}
				$policy = $policies[ $scope ];
				$lock   = self::vwv_password_lock( $state, $id, $subject );
				if ( is_wp_error( $lock ) ) {
					return $lock;
				}
				$now = time();
				if ( $lock['locked_until'] > $now ) {
					return self::vwv_deny( 'password_locked' );
				}
				if ( 0 < $lock['locked_until'] ) {
					$lock = array(
						'attempts'     => 0,
						'locked_until' => 0,
					);
				}
				foreach ( $policy['passwords'] as $password_id => $entry ) {
					$uses = self::vwv_password_uses( $state, $scope, $password_id );
					if ( is_wp_error( $uses ) ) {
						return $uses;
					}
					if ( self::vwv_password_active( $entry, $uses ) && self::vwv_password_matches( $password, $entry['hash'] ) ) {
						$matched = $password_id;
						$proof   = self::vwv_fingerprint( $entry );
						break;
					}
				}
				if ( '' === $matched ) {
					$failure = 'password';
					if ( PHP_INT_MAX === $lock['attempts'] || PHP_INT_MAX - $policy['password_lock_seconds'] < $now ) {
						return self::vwv_deny( 'password_state' );
					}
					++$lock['attempts'];
					if ( $lock['attempts'] >= $policy['password_attempts'] ) {
						$lock['locked_until'] = $now + $policy['password_lock_seconds'];
					}
				} else {
					$lock = array(
						'attempts'     => 0,
						'locked_until' => 0,
					);
				}
				$state['usage']['password_attempts'][ $id ][ $subject ] = $lock;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( '' !== $failure || '' === $matched ) {
			return self::vwv_deny( 'password' );
		}
		$claims['passwords'][ $scope ] = array(
			'id'          => $matched,
			'fingerprint' => $proof,
		);
		if ( 'file:' . $id === $scope ) {
			$claims['password_id'] = $matched;
		}
		return self::vwv_context(
			$id,
			$user_id,
			array_intersect_key( $claims, array_flip( array( 'grant_id', 'bearer', 'password_id', 'passwords', 'terms', 'factor', 'form' ) ) ),
			'' === $claims['grant_id'] ? null : $claims['grant_fingerprint']
		);
	}

	/**
	 * Binds one editor choice to its exact current password descriptor.
	 *
	 * @since 1.0.0
	 * @param int    $file Current file ID.
	 * @param string $reference Nonsecret password ID.
	 * @param array  $descriptor Validated descriptor.
	 * @return string Opaque choice for the authorized editor.
	 */
	public static function vwv_password_rotation_choice( int $file, string $reference, array $descriptor ): string {
		$stamp = hash_hmac( 'sha256', 'vwv-password-rotation:' . $file . ':' . $reference . ':' . self::vwv_fingerprint( $descriptor ), wp_salt( 'nonce' ) );
		return $reference . ':' . $stamp;
	}

	/**
	 * Rotates one password through the normal authorized file-policy write.
	 *
	 * @since 1.0.0
	 * @param int    $file Current file ID.
	 * @param int    $actor Actual authenticated editor ID.
	 * @param string $selection Opaque choice from the authorized editor.
	 * @param string $password Exact replacement password.
	 * @return true|WP_Error Rotation result without exposing a descriptor.
	 */
	public static function vwv_rotate_password( int $file, int $actor, string $selection, string $password ): true|WP_Error {
		$rotation = array(
			'selection' => $selection,
			'password'  => $password,
		);
		$result   = self::vwv_write_scope( 'file', $file, array(), $actor, array(), null, false, $rotation );
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Verifies the selected revision and prepares a hash before retryable writes.
	 *
	 * @since 1.0.0
	 * @param int    $file Authorized file ID.
	 * @param string $selection Opaque choice from the file editor.
	 * @param string $password Exact replacement password.
	 * @return array|WP_Error Guarded replacement with opaque hashes only.
	 */
	private static function vwv_prepare_password_rotation( int $file, string $selection, string $password ): array|WP_Error {
		if ( '' === $password || 1024 < strlen( $password ) || ! preg_match( '/\A([a-z0-9][a-z0-9_-]{0,127}):[a-f0-9]{64}\z/', $selection, $parts ) ) {
			return new WP_Error( 'vwv_password_input', __( 'Choose a password reference and enter its replacement.', 'vaultweave' ) );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$policy = $state['policies'][ $file ] ?? null;
		if ( ! is_array( $policy ) ) {
			return self::vwv_password_rotation_changed();
		}
		$policy = self::vwv_validate( $policy );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		$reference = $parts[1];
		$expected  = $policy['passwords'][ $reference ] ?? null;
		if ( null === $expected || ! hash_equals( self::vwv_password_rotation_choice( $file, $reference, $expected ), $selection ) ) {
			return self::vwv_password_rotation_changed();
		}
		if ( self::vwv_password_matches( $password, $expected['hash'] ) ) {
			return new WP_Error( 'vwv_password_unchanged', __( 'Enter a password different from the current one.', 'vaultweave' ) );
		}
		$hash = self::vwv_password_hash( $password );
		return is_wp_error( $hash ) ? $hash : compact( 'reference', 'expected', 'hash' );
	}

	/**
	 * Returns the safe feedback for a missing or changed rotation selection.
	 *
	 * @since 1.0.0
	 * @return WP_Error Stale editor selection error.
	 */
	private static function vwv_password_rotation_changed(): WP_Error {
		return new WP_Error( 'vwv_password_changed', __( 'This password changed. Reload the file and choose its current reference.', 'vaultweave' ) );
	}

	/**
	 * Hashes an exact-byte file password using WordPress’s password algorithm.
	 *
	 * WordPress trims input before hashing. The fixed-length digest preserves
	 * significant whitespace and the full byte length of the original password.
	 *
	 * @since 1.0.0
	 * @param string $password Exact nonempty unslashed plaintext, maximum 4096 bytes.
	 * @return string|WP_Error Versioned stored hash or validation error.
	 */
	public static function vwv_password_hash( string $password ): string|WP_Error {
		if ( '' === $password || 4096 < strlen( $password ) || str_contains( $password, "\0" ) ) {
			return self::vwv_invalid( 'password' );
		}
		$hash = self::VWV_PASSWORD_HASH_PREFIX . wp_hash_password( self::vwv_password_material( $password ) );
		if ( ! self::vwv_valid_password_hash( $hash ) || ! self::vwv_password_matches( $password, $hash ) ) {
			return self::vwv_invalid( 'password' );
		}
		return $hash;
	}

	/**
	 * Recognizes supported WordPress hashes with or without the current prefix.
	 *
	 * @since 1.0.0
	 * @param mixed $hash Stored hash candidate.
	 * @return bool Whether the hash uses a recognized format within the storage bound.
	 */
	private static function vwv_valid_password_hash( mixed $hash ): bool {
		if ( ! is_string( $hash ) || 255 < strlen( $hash ) ) {
			return false;
		}
		if ( str_starts_with( $hash, self::VWV_PASSWORD_HASH_PREFIX ) ) {
			$hash = substr( $hash, strlen( self::VWV_PASSWORD_HASH_PREFIX ) );
			return 1 === preg_match(
				'/\A(?: (?:\$wp)?\$2[aby]\$[0-9]{2}\$[.\/A-Za-z0-9]{53} | \$[PH]\$[.\/A-Za-z0-9]{31} | \$argon2(?:id|i)\$(?:v=[0-9]+\$)?m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+\/]+\$[A-Za-z0-9+\/]+ )\z/x',
				$hash
			);
		}
		return 1 === preg_match( '/^\$(?:wp\$2[aby]\$|2[aby]\$|P\$|H\$|argon2(?:id|i)\$)/', $hash );
	}

	/**
	 * Verifies a file password using its stored format.
	 *
	 * @since 1.0.0
	 * @param string $password Exact unslashed plaintext.
	 * @param string $hash Stored hash.
	 * @return bool Whether the password matches.
	 */
	private static function vwv_password_matches( string $password, string $hash ): bool {
		if ( str_starts_with( $hash, self::VWV_PASSWORD_HASH_PREFIX ) ) {
			$password = self::vwv_password_material( $password );
			$hash     = substr( $hash, strlen( self::VWV_PASSWORD_HASH_PREFIX ) );
		}
		return true === wp_check_password( $password, $hash );
	}

	/**
	 * Encodes the exact bytes for the stock WordPress hasher.
	 *
	 * @since 1.0.0
	 * @param string $password Exact unslashed plaintext.
	 * @return string Fixed-length ASCII input scoped to VaultWeave file passwords.
	 */
	private static function vwv_password_material( string $password ): string {
		return hash( 'sha256', 'VaultWeave protected file password v1:' . $password );
	}

	/**
	 * Creates one independently identified, strictly hashed password definition.
	 *
	 * @since 1.0.0
	 * @param string $password Exact nonempty unslashed plaintext, maximum4096 bytes.
	 * @param int    $expires Optional UTC expiry, zero for none. Default0.
	 * @param int    $max_uses Optional admitted-use ceiling, zero unlimited. Default0.
	 * @return array|WP_Error ID-keyed definition; never contains the plaintext.
	 */
	public static function vwv_password_entry( $password, $expires = 0, $max_uses = 0 ) {
		if ( ! is_string( $password ) || '' === $password || 4096 < strlen( $password ) || ! is_int( $expires ) || 0 > $expires || ! is_int( $max_uses ) || 0 > $max_uses ) {
			return self::vwv_invalid( 'password' );
		}
		$hash = self::vwv_password_hash( $password );
		if ( is_wp_error( $hash ) ) {
			return $hash;
		}
		try {
			$id = bin2hex( random_bytes( 16 ) );
		} catch ( Exception $exception ) {
			return self::vwv_deny( 'password' );
		}
		return array(
			$id => array(
				'hash'     => $hash,
				'starts'   => 0,
				'expires'  => $expires,
				'max_uses' => $max_uses,
			),
		);
	}

	/**
	 * Resolves scoped workflow requirement IDs against an exact state candidate.
	 *
	 * Workflow modules use the same inherited chain as delivery. This method does
	 * not authorize a request or turn unverified browser answers into proof.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact admission candidate containing policies.
	 * @param int    $id File ID.
	 * @param string $kind One of terms, factor or form.
	 * @return array|WP_Error Scope-to-requirement map, or invalid policy state.
	 */
	public static function vwv_requirements( array $state, $id, $kind ) {
		if ( ! in_array( $kind, array( 'terms', 'factor', 'form' ), true ) ) {
			return self::vwv_invalid( 'gate' );
		}
		$policies = self::vwv_policies( $state, $id );
		if ( is_wp_error( $policies ) ) {
			return $policies;
		}
		return self::vwv_gate_requirements( $policies, $kind );
	}

	/**
	 * Reads the scoped requirements from already resolved file policies.
	 *
	 * @since 1.0.0
	 * @param array  $policies Resolved and validated current file policies.
	 * @param string $kind Existing workflow requirement kind.
	 * @return array Scope keys mapped to nonempty requirement IDs.
	 */
	private static function vwv_gate_requirements( array $policies, string $kind ): array {
		$required = array();
		foreach ( $policies as $scope => $policy ) {
			if ( '' !== $policy[ $kind ] ) {
				$required[ $scope ] = $policy[ $kind ];
			}
		}
		ksort( $required, SORT_STRING );
		return $required;
	}

	/**
	 * Fingerprints effective workflow requirements without unrelated policy edits.
	 *
	 * Audience, passwords, addresses and limits are still checked independently
	 * against the current candidate. This value is not a credential or a grant.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact admission candidate containing policies.
	 * @param int    $id File ID.
	 * @param string $kind One of terms, factor or form.
	 * @return string|WP_Error SHA256 of file/kind/scoped requirements, or error.
	 */
	public static function vwv_gate_fingerprint( array $state, $id, $kind ) {
		$required = self::vwv_requirements( $state, $id, $kind );
		if ( is_wp_error( $required ) ) {
			return $required;
		}
		return self::vwv_fingerprint(
			array(
				'file'         => $id,
				'kind'         => $kind,
				'requirements' => $required,
			)
		);
	}

	/**
	 * Returns all conjunctive generic reservation limits for one CAS candidate.
	 *
	 * This resolves limits; it does not authorize or mutate counters. Admission
	 * must first call vwv_check_state against the same state and sealed context.
	 *
	 * @since 1.0.0
	 * @param array $state Exact admission candidate.
	 * @param int   $id File ID.
	 * @param int   $user_id Actual user, or zero.
	 * @param array $context Optional sealed context. Default no proofs.
	 * @return array|WP_Error Records keyed by stable hashes, or malformed state.
	 */
	public static function vwv_limits( array $state, $id, $user_id, array $context = array() ) {
		$policies = self::vwv_policies( $state, $id );
		$claims   = self::vwv_open( $id, $user_id, $context );
		if ( is_wp_error( $policies ) || is_wp_error( $claims ) ) {
			return is_wp_error( $policies ) ? $policies : $claims;
		}
		$limits = array();
		foreach ( $policies as $scope => $policy ) {
			foreach ( $policy['passwords'] as $password_id => $password ) {
				if ( ( $claims['passwords'][ $scope ]['id'] ?? '' ) === $password_id ) {
					$key            = self::vwv_password_total_key( $scope, (string) $password_id );
					$limits[ $key ] = array(
						'key'            => $key,
						'count'          => $password['max_uses'],
						'bytes'          => 0,
						'period'         => 0,
						'concurrent'     => 0,
						'password_scope' => $scope,
						'password_id'    => $password_id,
					);
				}
			}
			foreach ( $policy['quotas'] as $quota ) {
				$subjects = self::vwv_subjects( $quota, $id, $user_id, $claims, $scope );
				if ( is_wp_error( $subjects ) ) {
					return $subjects;
				}
				foreach ( $subjects as $subject ) {
					$key = empty( $quota['count_only'] ) ? self::vwv_quota_key( $scope, $quota['scope'], $subject, $quota['period'] ) : self::vwv_count_key( $id, $quota['scope'], $quota['period'], $subject );
					$row = array(
						'key'        => $key,
						'count'      => $quota['count'],
						'bytes'      => $quota['bytes'],
						'period'     => $quota['period'],
						'concurrent' => $quota['concurrent'],
					);
					if ( isset( $limits[ $key ] ) ) {
						foreach ( array( 'count', 'bytes', 'concurrent' ) as $field ) {
							$row[ $field ] = self::vwv_minimum( $limits[ $key ][ $field ], $row[ $field ] );
						}
					}
					$limits[ $key ] = $row;
				}
			}
		}
		$grant_id = $claims['grant_id'];
		$grant    = $state['grants'][ $grant_id ] ?? null;
		if ( is_array( $grant ) && 'shared' === ( $grant['mode'] ?? null ) ) {
			if ( ! self::vwv_grant_valid( $grant, $id, $user_id, $claims['ip'] ) || ! hash_equals( $claims['grant_fingerprint'], self::vwv_fingerprint( $grant ) ) ) {
				return self::vwv_deny( 'grant' );
			}
			$limit = self::vwv_shared_link_limit( $state, $grant_id, $user_id, $grant['shared_use'] );
			if ( is_wp_error( $limit ) ) {
				return $limit;
			}
			$limits[ $limit['key'] ] = $limit;
		}
		$purchases = self::vwv_purchase_limits( $state, $id, $user_id );
		if ( $purchases instanceof WP_Error ) {
			return $purchases;
		}
		foreach ( $purchases as $purchase ) {
			if ( ! is_array( $purchase ) || count( $purchase ) !== 5 || array_diff( array_keys( $purchase ), array( 'key', 'count', 'bytes', 'period', 'concurrent' ) ) || ! is_string( $purchase['key'] ?? null ) || 1 !== preg_match( '/^[a-z0-9:_-]{1,160}$/D', $purchase['key'] ) ) {
				return self::vwv_purchase_error();
			}
			foreach ( array( 'count', 'bytes', 'period', 'concurrent' ) as $field ) {
				if ( ! is_int( $purchase[ $field ] ?? null ) || $purchase[ $field ] < 0 ) {
					return self::vwv_purchase_error();
				}
			}
			$key = $purchase['key'];
			if ( isset( $limits[ $key ] ) ) {
				if ( $limits[ $key ]['period'] !== $purchase['period'] ) {
					return self::vwv_purchase_error();
				}
				foreach ( array( 'count', 'bytes', 'concurrent' ) as $field ) {
					$limits[ $key ][ $field ] = self::vwv_minimum( $limits[ $key ][ $field ], $purchase[ $field ] );
				}
			} else {
				$limits[ $key ] = $purchase;
			}
		}
		return array_values( $limits );
	}

	/**
	 * Returns the strictest inherited delivery rate in bytes per second.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current state candidate.
	 * @param int   $id File ID.
	 * @return int|WP_Error Zero means unlimited; errors must not become unlimited.
	 */
	public static function vwv_rate( array $state, $id ) {
		$policies = self::vwv_policies( $state, $id );
		if ( is_wp_error( $policies ) ) {
			return $policies;
		}
		$rate = 0;
		foreach ( $policies as $policy ) {
			$rate = self::vwv_minimum( $rate, $policy['delivery_rate'] );
		}
		return $rate;
	}

	/**
	 * Evaluates every applicable layer as an intersection, without manager bypass.
	 *
	 * @since 1.0.0
	 * @param array       $state Exact validated admission candidate.
	 * @param int         $id File ID.
	 * @param int         $user_id Actual viewer.
	 * @param array       $context Sealed proofs, or empty for none.
	 * @param bool        $metadata Whether only metadata discovery is requested.
	 * @param bool        $checkout Private checkout-only purpose; default false.
	 * @param bool        $entitlement_candidate Whether native observations must already be held.
	 * @param object|null $gates Prepared workflow observations for a controlled transfer.
	 * @return true|WP_Error Strict permission or the first denied requirement.
	 */
	private static function vwv_evaluate( array $state, $id, $user_id, array $context, $metadata, $checkout = false, $entitlement_candidate = false, ?object $gates = null ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? '' ) ) {
			return self::vwv_deny( 'lifecycle' );
		}
		return self::vwv_rules( $state, $id, $user_id, $context, $metadata, $checkout, $entitlement_candidate, $record, $gates );
	}


	/**
	 * Applies the original common rules after an entry-specific lifecycle gate.
	 *
	 * The record is loaded internally by the calling Policy entry, never supplied
	 * as a public permission override. Native getter and hook behavior is retained.
	 *
	 * @since 1.0.0
	 * @param array       $state Exact supplied Admission state.
	 * @param int         $id Actual file ID.
	 * @param int         $user_id Actual permission subject.
	 * @param array       $context Original sealed proofs, or empty for none.
	 * @param bool        $metadata Whether metadata rules are requested.
	 * @param bool        $checkout Whether checkout rules are requested.
	 * @param bool        $entitlement_candidate Whether original observations are required.
	 * @param array       $record Actual internally loaded native file record.
	 * @param object|null $gates Prepared workflow observations for a controlled transfer.
	 * @return true|WP_Error Original common permission result.
	 */
	private static function vwv_rules( array $state, $id, $user_id, array $context, $metadata, $checkout, $entitlement_candidate, array $record, ?object $gates = null ) {
		$policies = self::vwv_policies( $state, $id );
		$claims   = self::vwv_open( $id, $user_id, $context );
		foreach ( array( $record, $policies, $claims ) as $value ) {
			if ( is_wp_error( $value ) ) {
				return $value;
			}
		}
		if ( '' !== $claims['grant_id'] ) {
			$grant = $state['grants'][ $claims['grant_id'] ] ?? null;
			if ( ! self::vwv_grant_valid( $grant, $id, $user_id, $claims['ip'] ) || ! hash_equals( $claims['grant_fingerprint'], self::vwv_fingerprint( $grant ) ) ) {
				return self::vwv_deny( 'grant' );
			}
			if ( 'shared' === $grant['mode'] ) {
				$limit = self::vwv_shared_link_limit( $state, $claims['grant_id'], $user_id, $grant['shared_use'] );
				if ( is_wp_error( $limit ) ) {
					return $limit;
				}
			}
			if ( array_key_exists( 'paypal', $grant ) && ( ! is_callable( array( 'VWV_PayPal', 'vwv_payment_evidence' ) ) || VWV_PayPal::vwv_payment_evidence( $state, (int) $claims['grant_id'] ) instanceof WP_Error ) ) {
				return self::vwv_deny( 'grant_payment' );
			}
			if ( '' !== $grant['password_id'] && ( ( $claims['passwords'][ 'file:' . $id ]['id'] ?? '' ) !== $grant['password_id'] || ! isset( $policies[ 'file:' . $id ]['passwords'][ $grant['password_id'] ] ) ) ) {
				return self::vwv_deny( 'grant_password' );
			}
		}
		$observe = $entitlement_candidate || ( class_exists( 'VWV_Entitlements', false ) && VWV_Entitlements::vwv_observation_active() );
		$now     = time();
		foreach ( $policies as $scope => $policy ) {
			if ( 0 < $policy['starts'] && $now < $policy['starts'] ) {
				return self::vwv_deny( 'window' );
			}
			if ( 0 < $policy['expires'] && $now >= $policy['expires'] ) {
				return self::vwv_deny( 'expired' );
			}
			if ( $metadata && 'hidden' === $policy['visibility'] ) {
				return self::vwv_deny( 'visibility' );
			}
			$public_metadata = $metadata && ! $checkout && 'public' === $policy['visibility'];
			if ( ! $public_metadata && ( ( $policy['login_required'] && 0 === $user_id ) || ! self::vwv_audience( $policy, $record['owner'], $user_id, $claims, 'file:' . $id === $scope ) ) ) {
				return self::vwv_deny( 'audience' );
			}
			if ( ( $policy['ip_allow'] || $policy['ip_deny'] ) && ( false === $claims['ip'] || self::vwv_any_network( $claims['ip'], $policy['ip_deny'] ) || ( $policy['ip_allow'] && ! self::vwv_any_network( $claims['ip'], $policy['ip_allow'] ) ) ) ) {
				return self::vwv_deny( 'address' );
			}
			if ( $metadata ) {
				foreach ( $policy['entitlements'] as $rule ) {
					if ( $observe ? ( ! class_exists( 'VWV_Integrations', false ) || ! VWV_Integrations::vwv_observed( $state, $rule['adapter'], $user_id, $id, $rule['rule'], $record ) ) : ( ! is_callable( array( 'VWV_Integrations', 'vwv_entitled' ) ) || true !== VWV_Integrations::vwv_entitled( $rule['adapter'], $user_id, $id, $rule['rule'] ) ) ) {
						return $observe ? self::vwv_entitlement_denied() : self::vwv_deny( 'entitlement' );
					}
				}
				continue;
			}
			if ( $policy['referrers'] && ! self::vwv_referrer( $claims['referrer'], $policy['referrers'], $policy['allow_empty_referrer'] ) ) {
				return self::vwv_deny( 'referrer' );
			}
			if ( $policy['passwords'] ) {
				$subject = hash( 'sha256', $scope . ':' . $user_id . ':' . $claims['ip'] );
				$lock    = self::vwv_password_lock( $state, $id, $subject );
				if ( is_wp_error( $lock ) || $lock['locked_until'] > $now ) {
					return self::vwv_deny( 'password_locked' );
				}
				$password_id = $claims['passwords'][ $scope ]['id'] ?? '';
				$entry       = $policy['passwords'][ $password_id ] ?? null;
				$uses        = self::vwv_password_uses( $state, $scope, $password_id );
				if ( ! is_array( $entry ) || is_wp_error( $uses ) || ! self::vwv_password_active( $entry, $uses ) || ! hash_equals( self::vwv_fingerprint( $entry ), $claims['passwords'][ $scope ]['fingerprint'] ?? '' ) ) {
					return self::vwv_deny( 'password' );
				}
			}
			foreach ( array( 'terms', 'factor', 'form' ) as $kind ) {
				$required = $policy[ $kind ];
				if ( '' === $required ) {
					continue;
				}
				if ( ( $claims[ $kind ][ $scope ] ?? '' ) !== $required || ! class_exists( 'VWV_Workflows', false ) ) {
					return self::vwv_deny( $kind );
				}
				$verified = null === $gates
					? VWV_Workflows::vwv_verified_gate_in_state( $state, $kind, $id, $user_id, $required, $claims['grant_id'] )
					: VWV_Workflows::vwv_verified_transfer_gate_state( $state, $kind, $id, $user_id, $required, $claims['grant_id'], self::vwv_gate_requirements( $policies, $kind ), $gates );
				if ( ! $verified ) {
					return self::vwv_deny( $kind );
				}
			}
			foreach ( $policy['entitlements'] as $rule ) {
				if ( $observe ? ( ! class_exists( 'VWV_Integrations', false ) || ! VWV_Integrations::vwv_observed( $state, $rule['adapter'], $user_id, $id, $rule['rule'], $record ) ) : ( ! is_callable( array( 'VWV_Integrations', 'vwv_entitled' ) ) || true !== VWV_Integrations::vwv_entitled( $rule['adapter'], $user_id, $id, $rule['rule'] ) ) ) {
					return $observe ? self::vwv_entitlement_denied() : self::vwv_deny( 'entitlement' );
				}
			}
		}
		$assigned = $observe ? ( class_exists( 'VWV_Integrations', false ) ? VWV_Integrations::vwv_observed_assignments( $state, $id, $user_id, $record ) : ! array_key_exists( 'entitlements', $state ) ) : ( is_callable( array( 'VWV_Integrations', 'vwv_check_assignments' ) ) ? VWV_Integrations::vwv_check_assignments( $state, $id, $user_id ) : ! array_key_exists( 'entitlements', $state ) );
		if ( true !== $assigned ) {
			return $observe ? self::vwv_entitlement_denied() : ( $assigned instanceof WP_Error ? $assigned : self::vwv_deny( 'entitlement' ) );
		}
		$purchases = self::vwv_purchase_limits( $state, $id, $user_id, $checkout );
		return $purchases instanceof WP_Error ? $purchases : true;
	}

	/**
	 * Resolves global, category/folder ancestors and leaf from authoritative state.
	 *
	 * Missing optional inherited rules add no restriction; stored empty/malformed
	 * rules fail closed. A missing leaf uses the safe owner/login defaults.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate containing policies.
	 * @param int   $id Positive file ID.
	 * @return array|WP_Error Ordered scope-to-policy map or invalid state.
	 */
	private static function vwv_policies( array $state, $id ) {
		if ( ! is_int( $id ) || 1 > $id || 1 !== ( $state['schema'] ?? null ) || ! isset( $state['policies'] ) || ! is_array( $state['policies'] ) ) {
			return self::vwv_deny( 'policy_state' );
		}
		$keys = array( 'global' => 'global' );
		foreach ( array( 'category', 'folder' ) as $kind ) {
			$terms = wp_get_object_terms( $id, 'vwv_' . $kind, array( 'fields' => 'ids' ) );
			if ( is_wp_error( $terms ) || ! is_array( $terms ) ) {
				return self::vwv_deny( 'policy_parent' );
			}
			foreach ( $terms as $term_id ) {
				if ( ! is_int( $term_id ) || 1 > $term_id ) {
					return self::vwv_deny( 'policy_parent' );
				}
				$ancestors = get_ancestors( $term_id, 'vwv_' . $kind, 'taxonomy' );
				if ( ! is_array( $ancestors ) ) {
					return self::vwv_deny( 'policy_parent' );
				}
				foreach ( array_merge( array_reverse( $ancestors ), array( $term_id ) ) as $parent ) {
					if ( ! is_int( $parent ) || 1 > $parent ) {
						return self::vwv_deny( 'policy_parent' );
					}
					$keys[ $kind . ':' . $parent ] = $kind . ':' . $parent;
				}
			}
		}
		$keys[ 'file:' . $id ] = $id;
		$policies              = array();
		foreach ( $keys as $scope => $key ) {
			if ( ! array_key_exists( $key, $state['policies'] ) ) {
				if ( 'file:' . $id === $scope ) {
					$policies[ $scope ] = self::vwv_defaults();
				}
				continue;
			}
			$policy = $state['policies'][ $key ];
			if ( ! is_array( $policy ) || array() === $policy ) {
				return self::vwv_deny( 'policy_state' );
			}
			$policy = self::vwv_validate( $policy );
			if ( is_wp_error( $policy ) ) {
				return $policy;
			}
			if ( 'file:' . $id !== $scope && in_array( true, array_column( $policy['quotas'], 'count_only' ), true ) ) {
				return self::vwv_invalid( 'quotas' );
			}
			$policies[ $scope ] = $policy;
		}
		$draft = self::vwv_file_draft( $state, $id );
		if ( is_wp_error( $draft ) ) {
			return $draft;
		}
		$scope                         = 'file:' . $id;
		$policies[ $scope ]['expires'] = self::vwv_minimum( $policies[ $scope ]['expires'], $draft['cutoff'] );
		return $policies;
	}

	/**
	 * Opens only intact request-local proofs bound to the exact file/user.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param int   $user_id Actual user.
	 * @param array $context Opaque sealed context, or empty for no verified claims.
	 * @return array|WP_Error Server-derived claims or tampering error.
	 */
	private static function vwv_open( $id, $user_id, array $context ) {
		if ( array() === $context ) {
			$context = self::vwv_context( $id, $user_id );
			if ( is_wp_error( $context ) ) {
				return $context;
			}
		}
		if ( '' === self::$vwv_request_key || array_diff( array_keys( $context ), array( 'claims', 'seal' ) ) || ! is_array( $context['claims'] ?? null ) || ! is_string( $context['seal'] ?? null ) || ! hash_equals( hash_hmac( 'sha256', self::vwv_fingerprint( $context['claims'] ), self::$vwv_request_key ), $context['seal'] ) || ( $context['claims']['file'] ?? null ) !== $id || ( $context['claims']['user'] ?? null ) !== $user_id ) {
			return self::vwv_deny( 'context' );
		}
		return $context['claims'];
	}

	/**
	 * Checks strict stable grant constraints independently of separate usage.
	 *
	 * @since 1.0.0
	 * @param mixed        $grant Candidate grant value.
	 * @param int          $id Exact file ID.
	 * @param int          $user_id Actual user.
	 * @param string|false $peer Canonical address of the actual request peer.
	 * @return bool Whether the stable grant remains valid now.
	 */
	private static function vwv_grant_valid( $grant, $id, $user_id, string|false $peer ) {
		if ( is_array( $grant ) && array_key_exists( 'bound_ip', $grant ) && ( ! is_string( $peer ) || $peer !== $grant['bound_ip'] || ! in_array( $grant['mode'] ?? null, array( 'recipient', 'bearer' ), true ) ) ) {
			return false;
		}
		if ( is_array( $grant ) && 'shared' === ( $grant['mode'] ?? null ) && ( 0 !== ( $grant['user'] ?? null ) || 0 !== ( $grant['max_uses'] ?? null ) || 0 === ( $grant['expires'] ?? null ) || ! self::vwv_valid_shared_use( $grant['shared_use'] ?? null ) ) ) {
			return false;
		}
		return is_array( $grant ) && self::vwv_rule( $grant ) && ( $grant['file'] ?? null ) === $id && is_int( $grant['user'] ?? null ) && 0 <= $grant['user'] && ( 0 === $grant['user'] || $user_id === $grant['user'] ) && false === ( $grant['revoked'] ?? null ) && is_int( $grant['expires'] ?? null ) && 0 <= $grant['expires'] && ( 0 === $grant['expires'] || time() < $grant['expires'] ) && is_int( $grant['starts'] ?? null ) && 0 <= $grant['starts'] && $grant['starts'] <= time() && is_int( $grant['max_uses'] ?? null ) && 0 <= $grant['max_uses'] && is_string( $grant['token_digest'] ?? null ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $grant['token_digest'] ) && is_string( $grant['password_id'] ?? null ) && ( '' === $grant['password_id'] || self::vwv_identifier( $grant['password_id'] ) ) && in_array( $grant['mode'] ?? null, array( 'bearer', 'recipient', 'shared' ), true ) && ( 'bearer' === $grant['mode'] || 0 < $user_id );
	}

	/**
	 * Validates an authenticated shared link's fixed duration and per-account allowance.
	 *
	 * @since 1.0.0
	 * @param mixed $settings Candidate shared-use settings.
	 * @return bool Whether both settings have their exact supported types.
	 */
	public static function vwv_valid_shared_use( $settings ): bool {
		return is_array( $settings ) && 2 === count( $settings ) && is_int( $settings['minutes'] ?? null ) && 0 < $settings['minutes'] && is_int( $settings['max_uses'] ?? null ) && 0 <= $settings['max_uses'];
	}

	/**
	 * Returns the same account's nonrenewing allowance for the current shared link.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact Admission candidate.
	 * @param string $grant_id Current authenticated link identifier.
	 * @param int    $user_id Current reader identifier.
	 * @param array  $settings Checked shared-use settings.
	 * @return array|WP_Error Ordinary allowance or a fixed-window denial.
	 */
	private static function vwv_shared_link_limit( array $state, string $grant_id, int $user_id, array $settings ): array|WP_Error {
		$prefix = 'shared-link:' . $grant_id . ':';
		$key    = $prefix . hash( 'sha256', $prefix . $user_id );
		$scopes = $state['usage']['scopes'] ?? null;
		if ( ! is_array( $scopes ) ) {
			return self::vwv_deny( 'grant' );
		}
		$now = time();
		if ( array_key_exists( $key, $scopes ) ) {
			$usage = $scopes[ $key ];
			if ( ! is_array( $usage ) || ! is_int( $usage['count'] ?? null ) || 0 > $usage['count'] || ! is_int( $usage['started'] ?? null ) || 0 >= $usage['started'] || $usage['started'] > $now || 0 !== ( $usage['period'] ?? null ) ) {
				return self::vwv_deny( 'grant' );
			}
			if ( 0 < $usage['count'] && intdiv( $now - $usage['started'], MINUTE_IN_SECONDS ) >= $settings['minutes'] ) {
				return self::vwv_deny( 'expired' );
			}
		}
		return array(
			'key'        => $key,
			'count'      => $settings['max_uses'],
			'bytes'      => 0,
			'period'     => 0,
			'concurrent' => 0,
		);
	}

	/**
	 * Checks one audience; bearer overrides only an explicitly enabled leaf.
	 *
	 * @since 1.0.0
	 * @param array $policy Validated layer.
	 * @param int   $owner File owner ID.
	 * @param int   $user_id Actual viewer.
	 * @param array $claims Sealed server claims.
	 * @param bool  $leaf Whether this is the file policy.
	 * @return bool Whether this layer's audience matches.
	 */
	private static function vwv_audience( array $policy, $owner, $user_id, array $claims, $leaf ) {
		if ( $leaf && $policy['allow_bearer'] && $claims['bearer'] ) {
			return true;
		}
		switch ( $policy['audience'] ) {
			case 'public':
				return true;
			case 'authenticated':
				return 0 < $user_id;
			case 'owner':
				return 0 < $user_id && ( $owner === $user_id || user_can( $user_id, 'manage_vwv' ) );
			case 'bearer':
				return $leaf && $policy['allow_bearer'] && $claims['bearer'];
			case 'selected':
				$domain = '' !== $claims['email'] ? substr( strrchr( $claims['email'], '@' ), 1 ) : '';
				return in_array( $user_id, $policy['users'], true ) || (bool) array_intersect( $policy['roles'], $claims['roles'] ) || (bool) array_intersect( $policy['groups'], $claims['groups'] ) || ( '' !== $domain && in_array( $domain, $policy['verified_domains'], true ) );
		}
		return false;
	}

	/**
	 * Normalizes a configured or actual address, including IPv4-mapped IPv6.
	 *
	 * @since 1.0.0
	 * @param mixed $address Bare IPv4/IPv6 string.
	 * @return string|false Canonical peer, or invalid address.
	 */
	public static function vwv_address( $address ): string|false {
		if ( ! is_string( $address ) || false === filter_var( $address, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$packed = inet_pton( $address );
		if ( 16 === strlen( $packed ) && substr( $packed, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" ) {
			$packed = substr( $packed, 12 );
		}
		return inet_ntop( $packed );
	}

	/**
	 * Canonicalizes a bounded IPv4/IPv6 network with masked host bits.
	 *
	 * @since 1.0.0
	 * @param mixed $network Bare address or CIDR string.
	 * @return string|false Canonical network/prefix, or malformed CIDR.
	 */
	private static function vwv_network( $network ) {
		if ( ! is_string( $network ) ) {
			return false;
		}
		$parts = explode( '/', $network );
		if ( 2 < count( $parts ) || false === filter_var( $parts[0], FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$packed = inet_pton( $parts[0] );
		$bits   = strlen( $packed ) * 8;
		$prefix = $parts[1] ?? (string) $bits;
		if ( ! preg_match( '/^(?:0|[1-9][0-9]{0,2})$/D', $prefix ) || (int) $prefix > $bits ) {
			return false;
		}
		$prefix = (int) $prefix;
		if ( 128 === $bits && substr( $packed, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" && 96 <= $prefix ) {
			$packed  = substr( $packed, 12 );
			$prefix -= 96;
		}
		$length = strlen( $packed );
		for ( $index = 0; $index < $length; ++$index ) {
			$remaining        = max( 0, min( 8, $prefix - $index * 8 ) );
			$mask             = 0 === $remaining ? 0 : ( 255 << ( 8 - $remaining ) ) & 255;
			$packed[ $index ] = chr( ord( $packed[ $index ] ) & $mask );
		}
		return inet_ntop( $packed ) . '/' . $prefix;
	}

	/**
	 * Tests address membership without numeric IP conversion or overflow.
	 *
	 * @since 1.0.0
	 * @param string $address Canonical peer address.
	 * @param array  $networks Canonical CIDR strings.
	 * @return bool Whether any same-family network contains the address.
	 */
	private static function vwv_any_network( $address, array $networks ) {
		foreach ( $networks as $network ) {
			$parts  = explode( '/', $network );
			$prefix = inet_pton( $parts[0] );
			$peer   = inet_pton( $address );
			if ( false === $peer || strlen( $peer ) !== strlen( $prefix ) ) {
				continue;
			}
			$whole     = intdiv( (int) $parts[1], 8 );
			$remaining = (int) $parts[1] % 8;
			if ( substr( $peer, 0, $whole ) === substr( $prefix, 0, $whole ) && ( 0 === $remaining || ( ord( $peer[ $whole ] ) & ( 255 << ( 8 - $remaining ) ) ) === ord( $prefix[ $whole ] ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Normalizes an exact host or explicitly requested wildcard host.
	 *
	 * @since 1.0.0
	 * @param mixed $host Host string, never a URL.
	 * @param bool  $wildcard Optional wildcard permission. Default false.
	 * @return string|false Canonical host, or invalid input.
	 */
	private static function vwv_host( $host, $wildcard = false ) {
		if ( ! is_string( $host ) || '' === $host || 253 < strlen( $host ) || trim( $host ) !== $host ) {
			return false;
		}
		$host   = strtolower( rtrim( $host, '.' ) );
		$prefix = '';
		if ( $wildcard && str_starts_with( $host, '*.' ) ) {
			$prefix = '*.';
			$host   = substr( $host, 2 );
		}
		if ( false === filter_var( $host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME ) ) {
			return false;
		}
		return $prefix . $host;
	}

	/**
	 * Checks complementary referrer rules with an explicit empty-header decision.
	 *
	 * @since 1.0.0
	 * @param string $host Actual referrer host, or empty.
	 * @param array  $allowed Exact hosts and explicit wildcard hosts.
	 * @param bool   $allow_empty Whether an absent/invalid referrer is allowed.
	 * @return bool Whether the complementary rule matches.
	 */
	private static function vwv_referrer( $host, array $allowed, $allow_empty ) {
		if ( '' === $host ) {
			return $allow_empty;
		}
		foreach ( $allowed as $candidate ) {
			if ( $host === $candidate || ( str_starts_with( $candidate, '*.' ) && str_ends_with( $host, substr( $candidate, 1 ) ) && strlen( $host ) > strlen( substr( $candidate, 1 ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Validates quota definitions, preserving zero as explicitly unlimited.
	 *
	 * @since 1.0.0
	 * @param mixed $rows List of policy/file/user/role/IP/password quota records.
	 * @return array|WP_Error Normalized quota list or invalid field error.
	 */
	private static function vwv_quotas( $rows ) {
		if ( ! is_array( $rows ) || ! array_is_list( $rows ) ) {
			return self::vwv_invalid( 'quotas' );
		}
		$count_slots = array();
		foreach ( $rows as $index => $row ) {
			$defaults = array(
				'scope'      => 'file',
				'subject'    => '',
				'count'      => 0,
				'bytes'      => 0,
				'period'     => 0,
				'concurrent' => 0,
			);
			if ( ! is_array( $row ) || array_diff( array_keys( $row ), array_merge( array_keys( $defaults ), array( 'count_only' ) ) ) ) {
				return self::vwv_invalid( 'quotas' );
			}
			$row = array_merge( $defaults, $row );
			if ( ! in_array( $row['scope'], array( 'policy', 'file', 'user', 'role', 'ip', 'password' ), true ) || ! is_string( $row['subject'] ) ) {
				return self::vwv_invalid( 'quotas' );
			}
			foreach ( array( 'count', 'bytes', 'period', 'concurrent' ) as $key ) {
				if ( ! is_int( $row[ $key ] ) || 0 > $row[ $key ] ) {
					return self::vwv_invalid( 'quotas' );
				}
			}
			if ( array_key_exists( 'count_only', $row ) ) {
				$slot = $row['scope'] . ':' . ( 0 === $row['period'] ? 'total' : 'period' );
				if ( true !== $row['count_only'] || ! in_array( $row['scope'], self::VWV_COUNT_SCOPES, true ) || '' !== $row['subject'] || 1 > $row['count'] || PHP_INT_MAX === $row['count'] || 0 !== $row['bytes'] || 0 !== $row['concurrent'] || isset( $count_slots[ $slot ] ) ) {
					return self::vwv_invalid( 'quotas' );
				}
				$count_slots[ $slot ] = true;
			}
			if ( '' !== $row['subject'] ) {
				if ( 'ip' === $row['scope'] ) {
					$subject = self::vwv_network( $row['subject'] );
					if ( false === $subject ) {
						return self::vwv_invalid( 'quotas' );
					}
					$row['subject'] = $subject;
				} elseif ( 'user' === $row['scope'] ) {
					if ( ! preg_match( '/^[1-9][0-9]*$/D', $row['subject'] ) || (string) (int) $row['subject'] !== $row['subject'] ) {
						return self::vwv_invalid( 'quotas' );
					}
				} elseif ( ! in_array( $row['scope'], array( 'role', 'password' ), true ) || ! self::vwv_identifier( $row['subject'] ) ) {
					return self::vwv_invalid( 'quotas' );
				}
			}
			$rows[ $index ] = $row;
		}
		return $rows;
	}

	/**
	 * Resolves current identities for one quota, without trusting browser flags.
	 *
	 * @since 1.0.0
	 * @param array  $quota Validated quota.
	 * @param int    $id File ID.
	 * @param int    $user_id Actual user, or zero.
	 * @param array  $claims Sealed claims.
	 * @param string $scope Policy scope identity.
	 * @return array|WP_Error Applicable canonical identities, or missing authority.
	 */
	private static function vwv_subjects( array $quota, $id, $user_id, array $claims, $scope ) {
		switch ( $quota['scope'] ) {
			case 'policy':
				return array( 'all' );
			case 'file':
				return array( (string) $id );
			case 'user':
				if ( 0 === $user_id ) {
					return self::vwv_deny( 'quota_identity' );
				}
				return '' === $quota['subject'] || (string) $user_id === $quota['subject'] ? array( (string) $user_id ) : array();
			case 'role':
				return '' === $quota['subject'] ? $claims['roles'] : array_values( array_intersect( $claims['roles'], array( $quota['subject'] ) ) );
			case 'ip':
				if ( false === $claims['ip'] ) {
					return self::vwv_deny( 'quota_identity' );
				}
				return '' === $quota['subject'] || self::vwv_any_network( $claims['ip'], array( $quota['subject'] ) ) ? array( $claims['ip'] ) : array();
			case 'password':
				$password_id = $claims['passwords'][ $scope ]['id'] ?? '';
				if ( '' === $password_id ) {
					return self::vwv_deny( 'quota_identity' );
				}
				return '' === $quota['subject'] || $password_id === $quota['subject'] ? array( $password_id ) : array();
		}
		return self::vwv_invalid( 'quotas' );
	}

	/**
	 * Reads an independent password's admitted-use count, rejecting corrupt state.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact admission candidate.
	 * @param string $scope Policy scope.
	 * @param string $id Opaque password ID.
	 * @return int|WP_Error Current admitted uses, initially zero, or corrupt usage.
	 */
	private static function vwv_password_uses( array $state, $scope, $id ) {
		$entry = $state;
		foreach ( array( 'usage', 'passwords', $scope, $id ) as $key ) {
			if ( ! is_array( $entry ) ) {
				return self::vwv_deny( 'password_state' );
			}
			if ( ! array_key_exists( $key, $entry ) ) {
				return 0;
			}
			$entry = $entry[ $key ];
		}
		if ( ! is_array( $entry ) || ! isset( $entry['uses'] ) || ! is_int( $entry['uses'] ) || 0 > $entry['uses'] ) {
			return self::vwv_deny( 'password_state' );
		}
		return $entry['uses'];
	}

	/**
	 * Reads the subject lock without treating corrupt ancestors as missing state.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact admission candidate.
	 * @param int    $id File ID.
	 * @param string $subject SHA256 of policy scope, actual user and server peer.
	 * @return array|WP_Error Typed attempts/locked_until, or corrupt state.
	 */
	private static function vwv_password_lock( array $state, $id, $subject ) {
		$entry = $state;
		foreach ( array( 'usage', 'password_attempts', $id, $subject ) as $key ) {
			if ( ! is_array( $entry ) ) {
				return self::vwv_deny( 'password_state' );
			}
			if ( ! array_key_exists( $key, $entry ) ) {
				return array(
					'attempts'     => 0,
					'locked_until' => 0,
				);
			}
			$entry = $entry[ $key ];
		}
		if ( ! is_array( $entry ) || ! isset( $entry['attempts'], $entry['locked_until'] ) || ! is_int( $entry['attempts'] ) || ! is_int( $entry['locked_until'] ) || 0 > $entry['attempts'] || 0 > $entry['locked_until'] ) {
			return self::vwv_deny( 'password_state' );
		}
		return $entry;
	}

	/**
	 * Checks a password's explicit time and independent admitted-use bounds.
	 *
	 * @since 1.0.0
	 * @param array $entry Validated hashed password definition.
	 * @param int   $uses Admitted uses in the current candidate.
	 * @return bool Whether this password remains usable.
	 */
	private static function vwv_password_active( array $entry, $uses ) {
		return $entry['starts'] <= time() && ( 0 === $entry['expires'] || time() < $entry['expires'] ) && ( 0 === $entry['max_uses'] || $uses < $entry['max_uses'] );
	}

	/**
	 * Validates bounded typed integration-rule data without interpreting it.
	 *
	 * @since 1.0.0
	 * @param array $rule Integration-owned typed rule data.
	 * @param int   $depth Optional current nesting depth. Default0.
	 * @return bool Whether the data contains supported scalar/array values only.
	 */
	private static function vwv_rule( array $rule, $depth = 0 ) {
		if ( 8 < $depth ) {
			return false;
		}
		foreach ( $rule as $key => $value ) {
			if ( ( ! is_int( $key ) && ! self::vwv_identifier( $key ) ) || ( is_array( $value ) ? ! self::vwv_rule( $value, $depth + 1 ) : ! is_string( $value ) && ! is_int( $value ) && ! is_bool( $value ) && null !== $value ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Tests a canonical lower-case identifier without coercing arbitrary data.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate opaque ID, role or rule name.
	 * @return bool Whether the string is a bounded canonical identifier.
	 */
	private static function vwv_identifier( $value ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $value );
	}

	/**
	 * Fingerprints typed data without PHP serialization or object reconstruction.
	 *
	 * @since 1.0.0
	 * @param array $data Stable typed policy, grant or server-claim values.
	 * @return string SHA256, or empty when the values cannot be encoded safely.
	 */
	public static function vwv_fingerprint( array $data ) {
		$json = wp_json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		return is_string( $json ) ? hash( 'sha256', $json ) : '';
	}

	/**
	 * Intersects nonnegative limits, where zero denotes unlimited.
	 *
	 * @since 1.0.0
	 * @param int $first First validated nonnegative limit.
	 * @param int $second Second validated nonnegative limit.
	 * @return int Strictest positive limit, or zero when both are unlimited.
	 */
	private static function vwv_minimum( $first, $second ) {
		return 0 === $first ? $second : ( 0 === $second ? $first : min( $first, $second ) );
	}

	/**
	 * Returns a localized validation error without reflecting unsafe input.
	 *
	 * @since 1.0.0
	 * @param string $field Internal recognized field label.
	 * @return WP_Error Safe field-specific validation result.
	 */
	private static function vwv_invalid( $field ) {
		return new WP_Error( 'vwv_policy_invalid', __( 'Review the access policy values.', 'vaultweave' ), array( 'field' => $field ) );
	}

	/**
	 * Returns a non-disclosing access error with a machine-readable reason.
	 *
	 * @since 1.0.0
	 * @param string $reason Internal denial reason, never private input.
	 * @return WP_Error Localized denial without tokens or private paths.
	 */
	private static function vwv_deny( $reason ) {
		return new WP_Error( 'vwv_policy_' . $reason, __( 'Access to this file is not permitted.', 'vaultweave' ) );
	}
	/**
	 * Installs only a newly imported file's policy under genuine native authority.
	 *
	 * This does not grant inherited-policy management or replace the native user.
	 * Existing policies cannot be overwritten by a replayed import request.
	 *
	 * @since 1.0.0
	 * @param int    $id Exact initial private pending native file.
	 * @param object $proof Opaque request-local Source Runtime import proof.
	 * @return array|WP_Error Actual normalized saved file policy.
	 */
	public static function vwv_import_policy( $id, object $proof ) {
		$request = VWV_Source_Runtime::vwv_verify_import( $proof );
		$record  = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $request ) || ! is_int( $id ) || $id < 1 || ! is_array( $record ) || 'private' !== get_post_status( $id ) || 'pending' !== ( $record['status'] ?? null ) || ( $record['owner'] ?? null ) !== $request['row']['owner'] || ( $record['integration']['import']['operation'] ?? null ) !== $request['operation'] || false !== ( $record['integration']['import']['complete'] ?? null ) || ! empty( $request['context']['target'] ) ) {
			return self::vwv_deny( 'import_authority' );
		}
		$policy = self::vwv_validate( $request['row']['policy']['file'] );
		if ( is_wp_error( $policy ) || $policy !== $request['row']['policy']['file'] ) {
			return self::vwv_invalid( 'import_policy' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $proof, $record, $policy ) {
				if ( is_wp_error( VWV_Source_Runtime::vwv_import_authority( $proof, $state, $id ) ) || VWV_Store::vwv_record( $id ) !== $record || ! is_array( $state['policies'] ?? null ) || array_key_exists( $id, $state['policies'] ) ) {
					return self::vwv_deny( 'import_changed' );
				}
				$state['policies'][ $id ] = $policy;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['policies'][ $id ];
	}

	/**
	 * Returns inherited password scope names for currently visible metadata.
	 *
	 * @since 1.0.0
	 * @param int $file Exact protected file ID.
	 * @return array|WP_Error Scope names only, or unavailable current metadata.
	 */
	public static function vwv_password_scopes( $file ) {
		if ( ! is_int( $file ) || $file < 1 || true !== self::vwv_visible( $file, get_current_user_id() ) ) {
			return self::vwv_deny( 'visibility' );
		}
		$state    = VWV_Admission::vwv_read();
		$policies = is_wp_error( $state ) ? $state : self::vwv_policies( $state, $file );
		if ( is_wp_error( $policies ) ) {
			return $policies;
		}
		$scopes = array();
		foreach ( $policies as $scope => $policy ) {
			if ( array() !== $policy['passwords'] ) {
				$scopes[] = $scope;
			}
		}
		return count( $scopes ) > 16 ? self::vwv_deny( 'password_scopes' ) : $scopes;
	}
	/**
	 * Resolves eligibility for an explicitly weaker transferable provider URL.
	 *
	 * This checks permission at issuance only. A returned fingerprint is not a
	 * grant, continuing authorization, byte reservation or remote-object proof.
	 * The trusted caller must supply fresh Admission state and recheck it after
	 * transport. Native identity/audience changes cannot revoke an issued URL.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current authoritative Admission snapshot.
	 * @param int   $file Protected native file ID.
	 * @param int   $user Actual current native user, or zero for a public request.
	 * @param array $sealed_context Existing sealed server context, or no proofs.
	 * @param int   $ttl Requested positive lifetime, clamped to 300 seconds.
	 * @return array|WP_Error Expiry/fingerprint only, or controlled-only denial.
	 */
	public static function vwv_signed_delivery( array $state, int $file, int $user, array $sealed_context, int $ttl = 300 ): array|WP_Error {
		if ( $file < 1 || $user < 0 || get_current_user_id() !== $user || $ttl < 1 ) {
			return self::vwv_deny( 'signed_context' );
		}
		$gate_present   = array_key_exists( 'gate_configuration', $state );
		$gate_namespace = $gate_present ? $state['gate_configuration'] : null;
		$gate_selection = 'none';
		if ( is_callable( array( 'VWV_Gate_Configuration', 'vwv_selection' ) ) ) {
			$gate_selection = VWV_Gate_Configuration::vwv_selection( $state, $file );
		} elseif ( $gate_present ) {
			return self::vwv_deny( 'signed_dependency' );
		}
		if ( 'none' !== $gate_selection ) {
			return self::vwv_deny( 'signed_controlled' );
		}
		$allowed = self::vwv_evaluate( $state, $file, $user, $sealed_context, false );
		if ( true !== $allowed ) {
			return is_wp_error( $allowed ) ? $allowed : self::vwv_deny( 'signed_permission' );
		}
		$purchases = self::vwv_purchase_requirements( $state, $file );
		if ( $purchases instanceof WP_Error || $purchases['commerce'] || $purchases['paypal'] ) {
			return self::vwv_purchase_error();
		}
		$claims   = self::vwv_open( $file, $user, $sealed_context );
		$policies = self::vwv_policies( $state, $file );
		$record   = VWV_Store::vwv_record( $file );
		foreach ( array( $claims, $policies, $record ) as $value ) {
			if ( is_wp_error( $value ) ) {
				return $value;
			}
		}
		$known_claims = array( 'grant_id', 'bearer', 'password_id', 'passwords', 'terms', 'factor', 'form', 'file', 'user', 'roles', 'groups', 'email', 'ip', 'referrer', 'grant_fingerprint' );
		if ( count( $known_claims ) !== count( $claims ) || array_diff( array_keys( $claims ), $known_claims ) ) {
			return self::vwv_deny( 'signed_controlled' );
		}
		if ( '' !== $claims['grant_id'] || true === $claims['bearer'] || '' !== $claims['password_id'] || array() !== $claims['passwords'] || array() !== $claims['terms'] || array() !== $claims['factor'] || array() !== $claims['form'] ) {
			return self::vwv_deny( 'signed_controlled' );
		}
		$fresh = self::vwv_open( $file, $user, array() );
		if ( is_wp_error( $fresh ) || $fresh !== $claims ) {
			return self::vwv_deny( 'signed_identity' );
		}
		if ( ! is_callable( array( 'VWV_Entitlements', 'vwv_assignments' ) ) || ! is_callable( array( 'VWV_File_Services', 'vwv_settings' ) ) ) {
			return self::vwv_deny( 'signed_dependency' );
		}
		$assignments = VWV_Entitlements::vwv_assignments( $state, $file );
		$settings    = VWV_File_Services::vwv_settings( $file );
		if ( is_wp_error( $assignments ) || is_wp_error( $settings ) ) {
			return is_wp_error( $assignments ) ? $assignments : $settings;
		}
		if ( array() !== $assignments || ! self::vwv_signed_settings( $settings ) ) {
			return self::vwv_deny( 'signed_controlled' );
		}
		$now     = time();
		$expires = $now + min( 300, $ttl );
		foreach ( $policies as $policy ) {
			if ( ! self::vwv_signed_policy( $policy ) ) {
				return self::vwv_deny( 'signed_controlled' );
			}
			if ( 0 < $policy['expires'] ) {
				$expires = min( $expires, $policy['expires'] );
			}
		}
		if ( $expires <= time() || get_current_user_id() !== $user ) {
			return self::vwv_deny( 'signed_window' );
		}
		$fingerprint = self::vwv_fingerprint(
			array(
				'kind'        => 'provider_signed_issuance_v1',
				'file'        => $file,
				'user'        => $user,
				'policies'    => $policies,
				'claims'      => $claims,
				'record'      => $record,
				'settings'    => $settings,
				'assignments' => $assignments,
				'gate'        => array(
					'present'   => $gate_present,
					'namespace' => $gate_namespace,
					'selection' => $gate_selection,
				),
			)
		);
		if ( '' === $fingerprint ) {
			return self::vwv_deny( 'signed_fingerprint' );
		}
		return array(
			'expires_at'  => $expires,
			'fingerprint' => $fingerprint,
		);
	}

	/**
	 * Keeps continuing and unrecognized future requirements on controlled delivery.
	 *
	 * @since 1.0.0
	 * @param array $policy One normalized effective inherited policy layer.
	 * @return bool Whether the known layer needs only issuance-time authorization.
	 */
	private static function vwv_signed_policy( array $policy ): bool {
		$known = array( 'schema', 'audience', 'login_required', 'allow_bearer', 'users', 'roles', 'groups', 'verified_domains', 'ip_allow', 'ip_deny', 'starts', 'expires', 'referrers', 'allow_empty_referrer', 'passwords', 'password_attempts', 'password_lock_seconds', 'terms', 'factor', 'form', 'entitlements', 'visibility', 'quotas', 'delivery_rate' );
		if ( count( $known ) !== count( $policy ) || array_diff( array_keys( $policy ), $known ) || 0 !== $policy['delivery_rate'] || '' !== $policy['terms'] || '' !== $policy['factor'] || '' !== $policy['form'] ) {
			return false;
		}
		foreach ( array( 'passwords', 'ip_allow', 'ip_deny', 'referrers', 'entitlements' ) as $field ) {
			if ( array() !== $policy[ $field ] ) {
				return false;
			}
		}
		foreach ( $policy['quotas'] as $quota ) {
			if ( 0 !== $quota['count'] || 0 !== $quota['bytes'] || 0 !== $quota['concurrent'] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Requires the actual known unchanged-byte download presentation settings.
	 *
	 * At-rest encryption alone does not classify an acknowledged plaintext mirror.
	 * Exact remote/native member identity is checked independently by its Host.
	 *
	 * @since 1.0.0
	 * @param array $settings Current validated File Services per-file settings.
	 * @return bool Whether no view, preview, stamp or watermark is configured.
	 */
	private static function vwv_signed_settings( array $settings ): bool {
		$known = array( 'revision', 'view_only', 'preview_seconds', 'stamp', 'image', 'watermark', 'image_sha256' );
		return count( $known ) === count( $settings ) && ! array_diff( array_keys( $settings ), $known ) && false === $settings['view_only'] && 0 === $settings['preview_seconds'] && false === $settings['stamp'] && 0 === $settings['image'] && '' === $settings['watermark'] && '' === $settings['image_sha256'];
	}
	/**
	 * Checks metadata against the exact supplied admission candidate.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @param int   $file Protected file ID.
	 * @param int   $user Actual server subject.
	 * @return bool Whether current metadata is visible.
	 */
	public static function vwv_visible_state( array $state, int $file, int $user ): bool {
		return true === self::vwv_evaluate( $state, $file, $user, array(), true );
	}

	/**
	 * Checks ordinary package visibility with the original claim's email proofs.
	 *
	 * @since 1.0.0
	 * @param array $state Original Admission claim candidate.
	 * @param int   $file Exact parent or held child file.
	 * @param int   $user Actual requesting user.
	 * @return bool Whether current metadata is visible.
	 */
	public static function vwv_transfer_visible_state( array $state, int $file, int $user ): bool {
		if ( '' === self::$vwv_request_key ) {
			return false;
		}
		$context = self::vwv_build_context( $file, $user, array(), null, $state );
		return ! is_wp_error( $context ) && true === self::vwv_evaluate( $state, $file, $user, $context, true );
	}


	/**
	 * Checks named-reader consent before the first publication of a pending file.
	 *
	 * Call outside CAS, synchronously inside vwv_with_entitlements even without
	 * rules. Native account, post, metadata, taxonomy and context getters retain
	 * their hooks and caches. This is neither an atomic nor an uncached read.
	 * Callers bind their prepared state and refresh native facts before reporting
	 * success. This fixed purpose grants no ordinary discovery or byte authority.
	 * Unsupported recipient/provider contexts fail through the original rules.
	 *
	 * @since 1.0.0
	 * @param array $state Actual outside Admission state, including publication events.
	 * @param int   $file Actual private pending-review file ID.
	 * @param int   $reader Explicitly selected existing reader account.
	 * @return bool Whether first-publication consent is currently eligible.
	 */
	public static function vwv_publication_consent_state( array $state, int $file, int $reader ): bool {
		if ( $file < 1 || $reader < 1 || 1 !== ( $state['schema'] ?? null ) || ! is_array( $state['policies'] ?? null ) || ! is_array( $state['workflows'] ?? null ) || ! is_array( $state['workflows']['events'] ?? null ) || array_key_exists( $file, $state['workflows']['events'] ) || ! class_exists( 'VWV_Entitlements', false ) || ! class_exists( 'VWV_Integrations', false ) || ! class_exists( 'VWV_Vault', false ) || ! VWV_Entitlements::vwv_observation_active() ) {
			return false;
		}
		$account = get_userdata( $reader );
		$post    = get_post( $file );
		$record  = VWV_Store::vwv_record( $file );
		if ( ! $account instanceof WP_User || $reader !== $account->ID || ! user_can( $account, 'read' ) || ! $post || (int) $post->ID !== $file || 'vwv_file' !== $post->post_type || 'private' !== $post->post_status || ! is_array( $record ) || 1 !== ( $record['schema'] ?? null ) || ( $record['id'] ?? null ) !== $file || ! is_int( $record['owner'] ?? null ) || $record['owner'] < 1 || 'pending_review' !== ( $record['status'] ?? null ) || ! is_string( $record['current'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}$/D', $record['current'] ) || ! is_array( $record['versions'] ?? null ) ) {
			return false;
		}
		$version = $record['versions'][ $record['current'] ] ?? null;
		if ( ! is_array( $version ) || ( $version['id'] ?? null ) !== $record['current'] || ! is_array( $version['members'] ?? null ) || ! $version['members'] || ! array_is_list( $version['members'] ) ) {
			return false;
		}
		foreach ( $version['members'] as $member ) {
			if ( ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $record['current'] . '/' ) ) {
				return false;
			}
		}
		if ( array_key_exists( 'integration', $record ) ) {
			if ( ! is_array( $record['integration'] ) ) {
				return false;
			}
			if ( array_key_exists( 'notices', $record['integration'] ) ) {
				$notices = $record['integration']['notices'];
				if ( ! is_array( $notices ) || ! array_key_exists( 'first', $notices ) || null !== $notices['first'] || ! is_array( $notices['operations'] ?? null ) || $notices['operations'] ) {
					return false;
				}
			}
		}
		$leaf = $state['policies'][ $file ] ?? null;
		if ( ! is_array( $leaf ) || ! $leaf ) {
			return false;
		}
		$leaf = self::vwv_validate( $leaf );
		if ( is_wp_error( $leaf ) || 'selected' !== $leaf['audience'] || ! in_array( $reader, $leaf['users'], true ) ) {
			return false;
		}
		return true === self::vwv_rules( $state, $file, $reader, array(), true, false, true, $record );
	}

	/**
	 * Checks a current offer without granting file or byte authority.
	 *
	 * Only this server entry can omit the unpaid PayPal prerequisite. Native
	 * purchase facts remain required through purpose-separated preparation.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @param int   $file Protected file ID.
	 * @param int   $user Actual current signed-in buyer.
	 * @param array $sealed_context Existing sealed policy context; default empty.
	 * @return true|WP_Error Current checkout eligibility or denial.
	 */
	public static function vwv_checkout_state( array $state, int $file, int $user, array $sealed_context = array() ) {
		if ( $file < 1 || $user < 1 ) {
			return self::vwv_purchase_error();
		}
		return self::vwv_evaluate( $state, $file, $user, $sealed_context, true, true );
	}

	/**
	 * Reads exact purchase requirements without preparation or native effects.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @param int   $file Protected file ID.
	 * @return array|WP_Error Validated assignments or unavailable dependency.
	 */
	private static function vwv_purchase_requirements( array $state, int $file ) {
		if ( is_callable( array( 'VWV_Commerce_Runtime', 'vwv_requirements' ) ) ) {
			return VWV_Commerce_Runtime::vwv_requirements( $state, $file );
		}
		if ( array_key_exists( 'commerce', $state ) || array_key_exists( 'paypal', $state ) ) {
			return self::vwv_purchase_error();
		}
		return array(
			'commerce' => array(),
			'paypal'   => array(),
		);
	}

	/**
	 * Consumes only genuinely prepared current-candidate purchase evidence.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @param int   $file Protected file ID.
	 * @param int   $user Actual current buyer.
	 * @param bool  $checkout Private checkout-only purpose; default false.
	 * @return array|WP_Error Existing shared quota descriptors or denial.
	 */
	private static function vwv_purchase_limits( array $state, int $file, int $user, bool $checkout = false ) {
		$requirements = self::vwv_purchase_requirements( $state, $file );
		if ( $requirements instanceof WP_Error ) {
			return $requirements;
		}
		if ( $checkout ) {
			if ( empty( $requirements['paypal'] ) || ! is_callable( array( 'VWV_Commerce_Runtime', 'vwv_checkout_candidate' ) ) ) {
				return self::vwv_purchase_error();
			}
			$allowed = VWV_Commerce_Runtime::vwv_checkout_candidate( $state, $file, $user );
			return true === $allowed ? array() : ( $allowed instanceof WP_Error ? $allowed : self::vwv_purchase_error() );
		}
		if ( ! $requirements['commerce'] && ! $requirements['paypal'] ) {
			return array();
		}
		if ( ! is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepared_context' ) ) || ! is_callable( array( 'VWV_Commerce_Runtime', 'vwv_limits_candidate' ) ) ) {
			return self::vwv_purchase_error();
		}
		$prepared = VWV_Commerce_Runtime::vwv_prepared_context( $file );
		return $prepared instanceof WP_Error ? $prepared : VWV_Commerce_Runtime::vwv_limits_candidate( $state, $file, $user, $prepared );
	}

	/**
	 * Creates a callback-free denial inside a retryable candidate evaluation.
	 *
	 * Callers present their existing localized access-denied feedback. No
	 * translation or native error observer runs while constructing this value.
	 *
	 * @since 1.0.0
	 * @return WP_Error Genuine typed denial without callback effects.
	 */
	private static function vwv_purchase_error(): WP_Error {
		$error         = new WP_Error();
		$error->errors = array( 'vwv_policy_purchase' => array( '' ) );
		return $error;
	}

	/**
	 * Genuine request-local bot binding observations, never a permission cache.
	 *
	 * @var array<int,array>
	 */
	private static array $vwv_bot_scopes = array();

	/**
	 * Creates a fixed hook-free binding error.
	 *
	 * @since 1.0.0
	 * @param string $reason Nonsecret fixed reason.
	 * @return WP_Error Safe binding denial.
	 */
	private static function vwv_bot_error( string $reason ): WP_Error {
		$error                                       = new WP_Error();
		$error->errors[ 'vwv_bot_scope_' . $reason ] = array( '' );
		return $error;
	}

	/**
	 * Checks immutable native scalar trees without changing Admission limits.
	 *
	 * @since 1.0.0
	 * @param array $value Relevant native projection.
	 * @return bool Whether hashing cannot traverse mutable aliases or objects.
	 */
	private static function vwv_bot_tree( array $value ): bool {
		$stack = array( $value );
		while ( $stack ) {
			$row = array_pop( $stack );
			foreach ( array_keys( $row ) as $key ) {
				if ( null !== ReflectionReference::fromArrayElement( $row, $key ) ) {
					return false;
				}
				$item = $row[ $key ];
				if ( is_array( $item ) ) {
					$stack[] = $item;
				} elseif ( ! is_null( $item ) && ! is_bool( $item ) && ! is_int( $item ) && ! is_string( $item ) && ! ( is_float( $item ) && is_finite( $item ) ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Pins only existing relevant authority namespaces, without reading storage.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied actual Admission state.
	 * @return array|WP_Error Exact presence/value observations.
	 */
	private static function vwv_bot_pins( array $state ): array|WP_Error {
		$values = array();
		foreach ( array( 'policies', 'grants', 'workflows', 'entitlements', 'commerce', 'paypal', 'payment_credentials', 'gate_configuration', 'uploads' ) as $key ) {
			$present = array_key_exists( $key, $state );
			if ( $present && null !== ReflectionReference::fromArrayElement( $state, $key ) ) {
				return self::vwv_bot_error( 'state' );
			}
			$values[ $key ] = array( $present, $present ? $state[ $key ] : null );
		}
		return self::vwv_bot_tree( $values ) ? $values : self::vwv_bot_error( 'state' );
	}

	/**
	 * Observes exact native cookies without invoking native identity callbacks.
	 *
	 * @since 1.0.0
	 * @param int $file Optional existing per-file guest continuity cookie.
	 * @return array|WP_Error Current raw private observations.
	 */
	private static function vwv_bot_cookies( int $file ): array|WP_Error {
		$cookies = $_COOKIE;
		if ( ! is_array( $cookies ) ) {
			return self::vwv_bot_error( 'cookie' );
		}
		$keys = defined( 'LOGGED_IN_COOKIE' ) ? array( LOGGED_IN_COOKIE ) : array();
		if ( $file > 0 ) {
			$keys[] = 'vwv_package_' . $file;
		}
		$result = array();
		foreach ( $keys as $key ) {
			$present = array_key_exists( $key, $cookies );
			$value   = $present ? $cookies[ $key ] : null;
			if ( $present && ( null !== ReflectionReference::fromArrayElement( $cookies, $key ) || ! is_string( $value ) || 8192 < strlen( $value ) ) ) {
				return self::vwv_bot_error( 'cookie' );
			}
			$result[ $key ] = array( $present, $value );
		}
		return $result;
	}

	/**
	 * Captures actual request identity before any original native validation.
	 *
	 * This is outside-only preparation, not a permission or session issuer.
	 *
	 * @since 1.0.0
	 * @return array Exact request identity, including raw private native observations.
	 */
	private static function vwv_bot_native(): array {
		$user = wp_get_current_user();
		return array(
			'user'        => $user,
			'actor'       => get_current_user_id(),
			'session'     => wp_get_session_token(),
			'data_object' => $user instanceof WP_User && is_object( $user->data ) ? $user->data : null,
			'data'        => $user instanceof WP_User && is_object( $user->data ) ? get_object_vars( $user->data ) : null,
			'roles'       => $user instanceof WP_User ? $user->roles : null,
			'cookies'     => self::vwv_bot_cookies( 0 ),
		);
	}

	/**
	 * Retains an actual outside observation under an unforgeable object.
	 *
	 * @since 1.0.0
	 * @param array  $opening Exact native identity captured before original validation.
	 * @param array  $state Actual outside native state.
	 * @param string $surface Native surface.
	 * @param array  $source Current verified source projection, never a path DTO.
	 * @param array  $selection Exact server-validated operation selection.
	 * @param array  $files Unique current file IDs.
	 * @param int    $file Primary file or genuine non-file zero.
	 * @param string $guest Verified native continuity, never account authority.
	 * @param int    $deadline Existing native deadline or zero.
	 * @param array  $download_intent Optional private ordinary Download hold observation.
	 * @return object|WP_Error Genuine bounded request-local scope.
	 */
	private static function vwv_bot_keep( array $opening, array $state, string $surface, array $source, array $selection, array $files, int $file, string $guest = '', int $deadline = 0, array $download_intent = array() ): object {
		$user    = wp_get_current_user();
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		$cookies = self::vwv_bot_cookies( $file );
		$pins    = self::vwv_bot_pins( $state );
		if ( self::vwv_bot_native() !== $opening || 16 <= count( self::$vwv_bot_scopes ) || ! $user instanceof WP_User || ! is_object( $user->data ) || ! is_array( $user->roles ) || ( $GLOBALS['current_user'] ?? null ) !== $user || $user->ID !== $actor || ! is_string( $session ) || ( $actor > 0 ? '' === $session || '' !== $guest : 32 > strlen( $guest ) || 512 < strlen( $guest ) ) || $cookies instanceof WP_Error || $pins instanceof WP_Error || ! self::vwv_bot_tree( array( $source, $selection, $user->roles, get_object_vars( $user->data ) ) ) ) {
			return self::vwv_bot_error( 'native' );
		}
		$expires = $deadline > 0 ? min( time() + 60, $deadline ) : time() + 60;
		if ( $expires <= time() ) {
			return self::vwv_bot_error( 'expired' );
		}
		$subject_fields = array( $actor, $session, $guest, $surface, $file );
		if ( $download_intent ) {
			$subject_fields[] = $download_intent;
		}
		$subject = hash_hmac( 'sha256', maybe_serialize( $subject_fields ), wp_salt( 'nonce' ) );
		$object  = new stdClass();
		self::$vwv_bot_scopes[ spl_object_id( $object ) ] = array(
			'object'      => $object,
			'user'        => $user,
			'actor'       => $actor,
			'data_object' => $user->data,
			'data'        => get_object_vars( $user->data ),
			'roles'       => $user->roles,
			'cookies'     => $cookies,
			'pins'        => $pins,
			'expires'     => $expires,
			'dto'         => array(
				'surface' => $surface,
				'action'  => 'upload' === $surface ? 'intake' : $surface,
				'subject' => $subject,
				'binding' => array(
					'scope'     => hash( 'sha256', maybe_serialize( array( $surface, $subject, $file, $files ) ) ),
					'source'    => hash( 'sha256', maybe_serialize( $source ) ),
					'selection' => hash( 'sha256', maybe_serialize( array( $selection, $pins['gate_configuration'] ) ) ),
				),
				'guest'   => $guest,
				'files'   => $files,
				'file'    => $file,
			),
		);
		if ( $download_intent ) {
			self::$vwv_bot_scopes[ spl_object_id( $object ) ]['download_intent'] = $download_intent;
		}
		return $object;
	}

	/**
	 * Validates native binding only; the consumer retains all permission checks.
	 *
	 * @since 1.0.0
	 * @param array  $state Supplied current Admission candidate.
	 * @param object $native_scope Exact issuer-owned request-local object.
	 * @return array|WP_Error Internal pathless binding or safe denial.
	 */
	public static function vwv_bot_candidate( array $state, object $native_scope ): array|WP_Error {
		$row = self::$vwv_bot_scopes[ spl_object_id( $native_scope ) ] ?? null;
		if ( ! is_array( $row ) || $row['object'] !== $native_scope || time() >= $row['expires'] || ( $GLOBALS['current_user'] ?? null ) !== $row['user'] || $row['user']->ID !== $row['actor'] || $row['user']->data !== $row['data_object'] || ! is_object( $row['user']->data ) || get_object_vars( $row['user']->data ) !== $row['data'] || $row['user']->roles !== $row['roles'] || self::vwv_bot_cookies( $row['dto']['file'] ) !== $row['cookies'] || self::vwv_bot_pins( $state ) !== $row['pins'] ) {
			return self::vwv_bot_error( 'changed' );
		}
		if ( isset( $row['package'] ) && ( ! class_exists( 'VWV_Package_Host', false ) || ! is_callable( array( 'VWV_Package_Host', 'vwv_bot_candidate' ) ) || VWV_Package_Host::vwv_bot_candidate( $state, $row['package']['object'] ) !== $row['package']['binding'] ) ) {
			return self::vwv_bot_error( 'changed' );
		}
		return $row['dto'];
	}

	/**
	 * Releases only the exact issuer-owned request-local scope.
	 *
	 * @since 1.0.0
	 * @param object $native_scope Previously prepared genuine object.
	 */
	public static function vwv_bot_forget( object $native_scope ): void {
		$id = spl_object_id( $native_scope );
		if ( isset( self::$vwv_bot_scopes[ $id ] ) && self::$vwv_bot_scopes[ $id ]['object'] === $native_scope ) {
			unset( self::$vwv_bot_scopes[ $id ] );
		}
	}

	/**
	 * Prepares a real native download binding without granting byte authority.
	 *
	 * @since 1.0.0
	 * @param int    $file Current protected file.
	 * @param string $version Native immutable version or default empty.
	 * @param string $member Native immutable member or default empty.
	 * @param array  $sealed Actual existing sealed Policy context.
	 * @param array  $selection Exact server-native kind, entries and access map.
	 * @param string $download_browser Private first-party attempt, for ordinary holds only.
	 * @return object|WP_Error Genuine native binding or missing prerequisite.
	 */
	public static function vwv_bot_scope( int $file, string $version, string $member, array $sealed, array $selection, string $download_browser = '' ): object {
		$opening = self::vwv_bot_native();
		if ( $file < 1 || ! self::vwv_bot_tree( $selection ) || array_keys( $selection ) !== array( 'kind', 'entries', 'access' ) || ! in_array( $selection['kind'], array( 'file', 'package' ), true ) || ! is_array( $selection['entries'] ) || ! array_is_list( $selection['entries'] ) || count( $selection['entries'] ) > 100 || ! is_array( $selection['access'] ) ) {
			return self::vwv_bot_error( 'selection' );
		}
		$state  = VWV_Admission::vwv_read();
		$actor  = get_current_user_id();
		$claims = self::vwv_open( $file, $actor, $sealed );
		$record = VWV_Store::vwv_record( $file );
		if ( $state instanceof WP_Error || $claims instanceof WP_Error || $record instanceof WP_Error || true !== self::vwv_check_state( $state, $file, $actor, $sealed ) ) {
			return self::vwv_bot_error( 'permission' );
		}
		$browser = '' === $download_browser ? null : self::vwv_download_browser( $download_browser );
		if ( $browser instanceof WP_Error ) {
			return $browser;
		}
		if ( 'package' === $selection['kind'] ) {
			return null === $browser && '' === $version && '' === $member ? self::vwv_bot_package( $opening, $state, $file, $actor, $sealed, $selection, $record ) : self::vwv_bot_error( 'selection' );
		}
		if ( $selection['entries'] || ! is_callable( array( 'VWV_File_Runtime', 'vwv_identity' ) ) || ! is_callable( array( 'VWV_File_Services', 'vwv_settings' ) ) ) {
			return self::vwv_bot_error( 'source_unavailable' );
		}
		$guest    = '';
		$deadline = 0;
		if ( '' !== $claims['grant_id'] ) {
			$access = $selection['access'][ $file ] ?? null;
			if ( count( $selection['access'] ) !== 1 || ! is_array( $access ) || array_keys( $access ) !== array( 'grant', 'token' ) || $access['grant'] !== $claims['grant_id'] || ! is_string( $access['token'] ) || ! is_callable( array( 'VWV_Access_UI', 'vwv_entry_subject' ) ) || true !== VWV_Access_UI::vwv_entry_subject( $file, $access['grant'], $access['token'] ) ) {
				return self::vwv_bot_error( 'grant' );
			}
			$grant = $state['grants'][ $claims['grant_id'] ];
			if ( null !== $browser && ( ! in_array( $grant['mode'], array( 'bearer', 'recipient' ), true ) || array_key_exists( 'paypal', $grant ) ) ) {
				return self::vwv_bot_error( 'selection' );
			}
			$deadline = $grant['expires'];
			$guest    = 0 === $actor && null === $browser ? hash_hmac( 'sha256', $file . ':' . $claims['grant_id'] . ':' . $grant['token_digest'], wp_salt( 'nonce' ) ) : '';
		} elseif ( $selection['access'] ) {
			return self::vwv_bot_error( 'grant' );
		} elseif ( 0 === $actor && null === $browser ) {
			if ( ! is_callable( array( 'VWV_Package_Host', 'vwv_guest_session' ) ) ) {
				return self::vwv_bot_error( 'guest_unavailable' );
			}
			$guest = VWV_Package_Host::vwv_guest_session( $file );
			if ( ! is_string( $guest ) || ! preg_match( '/^[a-f0-9]{64}$/D', $guest ) ) {
				return self::vwv_bot_error( 'guest' );
			}
			$native_cookies = self::vwv_bot_cookies( $file );
			$cookie         = $native_cookies instanceof WP_Error ? '' : ( $native_cookies[ 'vwv_package_' . $file ][1] ?? '' );
			if ( ! is_string( $cookie ) || ! preg_match( '/^[a-f0-9]{64}\.([0-9]{1,12})\.[a-f0-9]{64}$/D', $cookie, $matches ) ) {
				return self::vwv_bot_error( 'guest' );
			}
			$deadline = (int) $matches[1];
		}
		if ( null !== $browser ) {
			return self::vwv_download_keep( $opening, $state, $file, $version, $member, $claims, $browser, $deadline, $sealed['seal'] );
		}
		$identity = VWV_File_Runtime::vwv_identity( $file, $version, $member );
		$settings = VWV_File_Services::vwv_settings( $file );
		$policies = self::vwv_policies( $state, $file );
		if ( $identity instanceof WP_Error || $settings instanceof WP_Error || $policies instanceof WP_Error || ( $identity['file'] ?? null ) !== $file || ! is_string( $identity['version'] ?? null ) || ! is_string( $identity['id'] ?? null ) || ! is_string( $identity['sha256'] ?? null ) || ! is_int( $identity['size'] ?? null ) ) {
			return self::vwv_bot_error( 'source' );
		}
		foreach ( $policies as $policy ) {
			if ( $policy['expires'] > 0 ) {
				$deadline = $deadline > 0 ? min( $deadline, $policy['expires'] ) : $policy['expires'];
			}
		}
		$native_selection = array(
			'kind'    => 'file',
			'version' => $identity['version'],
			'member'  => $identity['id'],
			'grant'   => $claims['grant_id'],
		);
		return self::vwv_bot_keep( $opening, $state, 'download', array( $record, $identity, $settings, $claims ), $native_selection, array( $file ), $file, $guest, $deadline );
	}

	/**
	 * Binds only the genuine selected package frame and existing native sources.
	 *
	 * All original permissions and source checks run outside candidate mutation.
	 * The actual consumer still owns current byte, quota and publication authority.
	 *
	 * @since 1.0.0
	 * @param array $opening Actual identity before original native validation.
	 * @param array $state Current authoritative Admission snapshot.
	 * @param int   $file Current package ID.
	 * @param int   $actor Actual current native account or genuine guest zero.
	 * @param array $sealed Genuine original sealed package context.
	 * @param array $selection Exact server-native selection and access tokens.
	 * @param array $record Actual current native package record.
	 * @return object|WP_Error Genuine private binding or missing current frame.
	 */
	private static function vwv_bot_package( array $opening, array $state, int $file, int $actor, array $sealed, array $selection, array $record ): object {
		if ( ! class_exists( 'VWV_Package_Host', false ) || ! is_callable( array( 'VWV_Package_Host', 'vwv_bot_scope' ) ) || ! is_callable( array( 'VWV_Package_Host', 'vwv_bot_candidate' ) ) || ! is_callable( array( 'VWV_File_Runtime', 'vwv_identity' ) ) || ! is_callable( array( 'VWV_File_Services', 'vwv_settings' ) ) ) {
			return self::vwv_bot_error( 'package_current_unavailable' );
		}
		$frame = VWV_Package_Host::vwv_bot_scope( $file, $actor, $selection['entries'] );
		$held  = $frame instanceof WP_Error ? $frame : VWV_Package_Host::vwv_bot_candidate( $state, $frame );
		if ( $held instanceof WP_Error || ( $held['package'] ?? null ) !== $file || ( $held['actor'] ?? null ) !== $actor || ( $record['integration']['package'] ?? null ) !== $held['definition'] || ( $held['contexts'][ $file ] ?? null ) !== $sealed ) {
			return self::vwv_bot_error( 'package' );
		}
		$grants   = array();
		$sources  = array();
		$deadline = $held['expires'];
		foreach ( $held['files'] as $native_file ) {
			$claims = $held['contexts'][ $native_file ]['claims'];
			if ( '' !== $claims['grant_id'] ) {
				$access = $selection['access'][ $native_file ] ?? null;
				if ( ! is_array( $access ) || array_keys( $access ) !== array( 'grant', 'token' ) || ! is_string( $access['grant'] ) || $access['grant'] !== $claims['grant_id'] || ! is_string( $access['token'] ) || ! is_callable( array( 'VWV_Access_UI', 'vwv_entry_subject' ) ) || true !== VWV_Access_UI::vwv_entry_subject( $native_file, $access['grant'], $access['token'] ) ) {
					return self::vwv_bot_error( 'grant' );
				}
				$grants[ $native_file ] = $claims['grant_id'];
			}
			$policies = self::vwv_policies( $state, $native_file );
			if ( $policies instanceof WP_Error ) {
				return self::vwv_bot_error( 'permission' );
			}
			foreach ( $policies as $policy ) {
				if ( $policy['expires'] > 0 ) {
					$deadline = min( $deadline, $policy['expires'] );
				}
			}
		}
		if ( count( $grants ) !== count( $selection['access'] ) ) {
			return self::vwv_bot_error( 'grant' );
		}
		foreach ( $held['definition']['members'] as $entry ) {
			if ( ! in_array( $entry['id'], $held['selection'], true ) ) {
				continue;
			}
			$identity = VWV_File_Runtime::vwv_identity( $entry['file'], $entry['version'], $entry['member'] );
			$settings = VWV_File_Services::vwv_settings( $entry['file'] );
			if ( $identity instanceof WP_Error || $settings instanceof WP_Error || ( $identity['file'] ?? null ) !== $entry['file'] || ! is_string( $identity['version'] ?? null ) || ! is_string( $identity['id'] ?? null ) || ! is_string( $identity['sha256'] ?? null ) || ! is_int( $identity['size'] ?? null ) ) {
				return self::vwv_bot_error( 'source' );
			}
			$sources[ $entry['id'] ] = array( $identity, $settings );
		}
		if ( VWV_Package_Host::vwv_bot_candidate( $state, $frame ) !== $held ) {
			return self::vwv_bot_error( 'changed' );
		}
		$object = self::vwv_bot_keep(
			$opening,
			$state,
			'download',
			array( $record, $held, $sources ),
			array(
				'kind'    => 'package',
				'entries' => $held['selection'],
				'grants'  => $grants,
			),
			$held['files'],
			$file,
			$held['guest'],
			$deadline
		);
		if ( ! $object instanceof WP_Error ) {
			self::$vwv_bot_scopes[ spl_object_id( $object ) ]['package'] = array(
				'object'  => $frame,
				'binding' => $held,
			);
		}
		return $object;
	}

	/**
	 * Resolve validated policies applying to one file from supplied current state.
	 *
	 * This snapshot binds review input; it does not authorize viewing or changing a file.
	 *
	 * @param array $state Current Admission state.
	 * @param int   $file  Native file identifier.
	 * @return array|WP_Error Validated applicable scope policies or a safe error.
	 */
	public static function vwv_snapshot( array $state, int $file ): array|WP_Error {
		return self::vwv_policies( $state, $file );
	}

	/**
	 * Checks a storage-only candidate without issuing reader authority.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual Admission candidate including inherited Policy.
	 * @param int    $file Actual protected file.
	 * @param array  $record Actual native record candidate.
	 * @param array  $claim Exact privately allocated storage claim.
	 * @param object $proof Genuine Source storage child.
	 * @param string $purpose Effect or metadata finalization.
	 * @return array|WP_Error Storage authority, never reader permission.
	 */
	public static function vwv_storage_authority_state( array $state, int $file, array $record, array $claim, object $proof, string $purpose ) {
		return VWV_Source_Runtime::vwv_storage_authority( $proof, $state, $file, $record, $claim, $purpose );
	}

	/**
	 * Derives hold continuity from the exact browser attempt and native session.
	 *
	 * @since 1.0.0
	 * @param string $browser Opaque value from the private first-party attempt cookie.
	 * @return array|WP_Error Keyed browser identity and optional bot guest continuity.
	 */
	public static function vwv_download_browser( string $browser ): array|WP_Error {
		$user    = wp_get_current_user();
		$actor   = get_current_user_id();
		$site    = get_current_blog_id();
		$session = wp_get_session_token();
		if ( ! preg_match( '/^[a-f0-9]{64}$/D', $browser ) || ! $user instanceof WP_User || $user->ID !== $actor || $actor < 0 || $site < 1 || ! is_string( $session ) || ( $actor > 0 ? 32 > strlen( $session ) || 512 < strlen( $session ) : '' !== $session ) ) {
			return self::vwv_bot_error( 'native' );
		}
		$key = hash_hmac( 'sha256', maybe_serialize( array( 'vwv_download_browser', $site, $actor, $session, $browser ) ), wp_salt( 'nonce' ) );
		return array(
			'key'   => $key,
			'guest' => 0 === $actor ? hash_hmac( 'sha256', 'vwv_download_guest:' . $key, wp_salt( 'nonce' ) ) : '',
		);
	}

	/**
	 * Uses only current unpriced rules without fresh membership observations.
	 *
	 * @since 1.0.0
	 * @param array    $state Current authoritative Admission snapshot.
	 * @param int      $id Actual eligible file.
	 * @param callable $consume Native Policy consumer for this request.
	 * @return mixed Consumer result or private denial.
	 */
	public static function vwv_download_observe( array $state, int $id, callable $consume ): mixed {
		$rules    = self::vwv_snapshot( $state, $id );
		$assigned = VWV_Entitlements::vwv_assignments( $state, $id );
		$purchase = VWV_Commerce_Runtime::vwv_requirements( $state, $id );
		if ( is_wp_error( $rules ) || array() !== $assigned || ! is_array( $purchase ) || array() !== ( $purchase['commerce'] ?? null ) || array() !== ( $purchase['paypal'] ?? null ) ) {
			return self::vwv_bot_error( 'source' );
		}
		foreach ( $rules as $rule ) {
			if ( $rule['passwords'] || $rule['entitlements'] ) {
				return self::vwv_bot_error( 'source' );
			}
		}
		return VWV_Entitlements::vwv_with_observation( $state, array(), $consume );
	}

	/**
	 * Resolves the current ordinary representation and effective rules for a hold.
	 *
	 * Authorization remains with the actual native request. A challenge page
	 * uses this observation only to avoid presenting a stale attempt.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual Admission snapshot.
	 * @param int    $file Native regular file ID.
	 * @param string $version Requested immutable version or current.
	 * @param string $member Requested immutable member or primary.
	 * @return array|WP_Error Internal target IDs, deadline and keyed source fingerprint.
	 */
	public static function vwv_download_target( array $state, int $file, string $version, string $member ): array|WP_Error {
		$record = VWV_Store::vwv_record( $file );
		if ( $file < 1 || $record instanceof WP_Error || 'protected' !== ( $record['status'] ?? null ) || ! is_array( $record['integration'] ?? array() ) || array_key_exists( 'package', $record['integration'] ?? array() ) || ! is_callable( array( 'VWV_File_Runtime', 'vwv_download_identity' ) ) ) {
			return self::vwv_bot_error( 'source' );
		}
		foreach ( array( $version, $member ) as $requested ) {
			if ( '' !== $requested && ! preg_match( '/^[a-f0-9]{24}$/D', $requested ) ) {
				return self::vwv_bot_error( 'source' );
			}
		}
		$identity = VWV_File_Runtime::vwv_download_identity( $record, $file, $version, $member );
		$policies = self::vwv_policies( $state, $file );
		if ( $identity instanceof WP_Error || $policies instanceof WP_Error || ( $identity['file'] ?? null ) !== $file || ! is_string( $identity['version'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}$/D', $identity['version'] ) || ! is_string( $identity['id'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}$/D', $identity['id'] ) || ! is_string( $identity['sha256'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $identity['sha256'] ) || ! is_int( $identity['size'] ?? null ) || 0 > $identity['size'] || ! self::vwv_bot_tree( array( $identity, $policies ) ) ) {
			return self::vwv_bot_error( 'source' );
		}
		$deadline = 0;
		foreach ( $policies as $policy ) {
			if ( 0 < $policy['expires'] ) {
				$deadline = self::vwv_minimum( $deadline, $policy['expires'] );
			}
		}
		return array(
			'file'              => $file,
			'requested_version' => $version,
			'requested_member'  => $member,
			'version'           => $identity['version'],
			'member'            => $identity['id'],
			'fingerprint'       => hash_hmac( 'sha256', maybe_serialize( array( $identity, $policies, $record['owner'] ) ), wp_salt( 'nonce' ) ),
			'deadline'          => $deadline,
		);
	}

	/**
	 * Retrieves the ordinary hold intent from a genuine current native scope.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot.
	 * @param object $scope Genuine scope from the native regular-file route.
	 * @return array|WP_Error Internal hold projection or refusal.
	 */
	public static function vwv_download_intent( array $state, object $scope ): array|WP_Error {
		$current = self::vwv_bot_candidate( $state, $scope );
		$intent  = self::$vwv_bot_scopes[ spl_object_id( $scope ) ]['download_intent'] ?? null;
		return $current instanceof WP_Error || ! is_array( $intent ) ? self::vwv_bot_error( 'selection' ) : $intent;
	}

	/**
	 * Matches the planned regular-file representation and the original Policy context.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot.
	 * @param object $scope Genuine native scope for the fresh request.
	 * @param array  $context Exact sealed context used for the native request.
	 * @param array  $representation Resolved version and member from the ordinary stream plan.
	 * @return array|WP_Error Private original native operation or refusal.
	 */
	public static function vwv_download_reservation( array $state, object $scope, array $context, array $representation ): array|WP_Error {
		$intent = self::vwv_download_intent( $state, $scope );
		$native = self::$vwv_bot_scopes[ spl_object_id( $scope ) ]['download_native'] ?? null;
		if ( $intent instanceof WP_Error || ! is_array( $native ) || array_keys( $representation ) !== array( 'version', 'member' ) || $representation['version'] !== $intent['target']['version'] || $representation['member'] !== $intent['target']['member'] || ( $context['seal'] ?? null ) !== $native['seal'] ) {
			return self::vwv_bot_error( 'selection' );
		}
		$claims = self::vwv_open( $intent['target']['file'], $native['actor'], $context );
		return $claims instanceof WP_Error ? $claims : $native;
	}

	/**
	 * Captures the pathless target and verified native credential selection.
	 *
	 * @since 1.0.0
	 * @param array  $opening Native opening identity.
	 * @param array  $state Actual Admission snapshot.
	 * @param int    $file Exact regular file.
	 * @param string $version Requested immutable version or current.
	 * @param string $member Requested immutable member or primary.
	 * @param array  $claims Already sealed current Policy claims.
	 * @param array  $browser Exact native browser observation.
	 * @param int    $deadline Native grant deadline or zero.
	 * @param string $context_seal Exact native Policy seal, retained only in this request.
	 * @return object|WP_Error Request-local scope bound to this private hold.
	 */
	private static function vwv_download_keep( array $opening, array $state, int $file, string $version, string $member, array $claims, array $browser, int $deadline, string $context_seal ): object {
		$target = self::vwv_download_target( $state, $file, $version, $member );
		if ( $target instanceof WP_Error ) {
			return $target;
		}
		$credentials = array(
			$claims['grant_id'],
			$claims['grant_fingerprint'],
			$claims['bearer'],
			$claims['password_id'],
			$claims['passwords'],
		);
		$intent      = array(
			'browser'     => $browser['key'],
			'target'      => $target,
			'credentials' => hash_hmac( 'sha256', maybe_serialize( $credentials ), wp_salt( 'nonce' ) ),
			'deadline'    => self::vwv_minimum( $deadline, $target['deadline'] ),
		);
		$scope       = self::vwv_bot_keep( $opening, $state, 'download', array( $target['fingerprint'] ), array( $file, $target['version'], $target['member'] ), array( $file ), $file, $browser['guest'], $intent['deadline'], $intent );
		if ( ! $scope instanceof WP_Error ) {
			self::$vwv_bot_scopes[ spl_object_id( $scope ) ]['download_native'] = array(
				'actor' => $claims['user'],
				'grant' => $claims['grant_id'],
				'seal'  => $context_seal,
			);
		}
		return $scope;
	}
}
