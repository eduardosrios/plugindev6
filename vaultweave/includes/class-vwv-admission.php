<?php
/**
 * Atomic permission, count, byte and active-transfer admission.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Serializes admission through one existing revisioned metadata value.
 *
 * @since 1.0.0
 */
final class VWV_Admission {

	/**
	 * Exact successful settlement facts. No factory accepts caller-provided proof.
	 *
	 * @var array
	 */
	private readonly array $vwv_completion;

	/**
	 * Prevents reuse of an already inspected completion.
	 *
	 * @var bool
	 */
	private bool $vwv_completion_used = false;

	/**
	 * Retains only facts from an actual successful settlement CAS.
	 *
	 * @param array $facts Private original settlement facts.
	 */
	private function __construct( array $facts ) {
		$this->vwv_completion = $facts;
	}

	/** Prevents cloning a completion object. */
	private function __clone() {}

	/**
	 * Rejects serialization of request-local completion authority.
	 *
	 * @return array Never returns.
	 * @throws RuntimeException Always, because completion is request-local.
	 */
	public function __serialize(): array {
		return throw new RuntimeException( 'Private delivery completion cannot be serialized.' );
	}

	/**
	 * Rejects reconstitution of completion authority.
	 *
	 * @param array $data Untrusted serialized input.
	 * @return void Never returns.
	 * @throws RuntimeException Always, because no serialized proof is valid.
	 */
	public function __unserialize( array $data ): void {
		throw new RuntimeException( 'Private delivery completion cannot be restored.' );
	}

	/**
	 * Projects exactly the completed transfer's own password uses locally.
	 *
	 * This does not grant access. The caller must evaluate the current Policy
	 * under a fresh entitlement observation and retain every physical check.
	 *
	 * @param mixed $completion Actual native successful settlement object.
	 * @param array $state Fresh current Admission state.
	 * @param mixed $binding Exact original outer callback object identity.
	 * @param int   $file Original native file.
	 * @param int   $user_id Original actual actor.
	 * @return array|WP_Error Local candidate projection or denial.
	 */
	public static function vwv_completion_state( $completion, array $state, $binding, $file, $user_id ) {
		if ( ! $completion instanceof self || ! isset( $completion->vwv_completion ) || $completion->vwv_completion_used ) {
			return self::vwv_completion_error();
		}
		$facts = $completion->vwv_completion;
		if ( $facts['binding'] !== $binding || $facts['session']['file'] !== $file || $facts['session']['user'] !== $user_id ) {
			return self::vwv_completion_error();
		}
		$completion->vwv_completion_used = true;
		if ( ! self::vwv_valid( $state ) || $state['revision'] < $facts['revision'] || array_key_exists( $facts['request'], $state['sessions'] ) || ! self::vwv_completion_accounting( $state, $facts['session'] ) || $facts['emitted'] !== $facts['session']['bytes'] ) {
			return self::vwv_completion_error();
		}
		foreach ( $facts['session']['passwords'] as $password ) {
			--$state['usage']['passwords'][ $password['scope'] ][ $password['id'] ]['uses'];
		}
		return $state;
	}

	/**
	 * Checks that exact original allocations remain charged in their generations.
	 *
	 * @param array $state Current candidate or post-settlement state.
	 * @param array $session Exact native original reservation.
	 * @return bool Whether a full completed transfer has intact accounting.
	 */
	private static function vwv_completion_accounting( array $state, array $session ) {
		foreach ( array( 'file', 'user', 'bytes', 'started', 'rate' ) as $field ) {
			if ( ! is_int( $session[ $field ] ?? null ) || $session[ $field ] < 0 ) {
				return false;
			}
		}
		if ( $session['file'] < 1 || ! is_string( $session['grant'] ?? null ) || ! is_array( $session['scopes'] ?? null ) || ! is_array( $session['passwords'] ?? null ) || ( isset( $session['kind'] ) && 'operator_zip' !== $session['kind'] ) ) {
			return false;
		}
		foreach ( $session['scopes'] as $key => $identity ) {
			$usage    = $state['usage']['scopes'][ $key ] ?? null;
			$reserved = 'operator_zip' === ( $session['kind'] ?? '' ) ? ( $identity['bytes'] ?? null ) : $session['bytes'];
			if ( ! is_int( $reserved ) || $reserved < 0 || $reserved > $session['bytes'] || ! is_array( $identity ) || ! is_array( $usage ) || ! is_int( $identity['generation'] ?? null ) || $identity['generation'] < 1 || ( $usage['generation'] ?? null ) !== $identity['generation'] || ( $usage['started'] ?? null ) !== ( $identity['started'] ?? null ) || ! is_int( $usage['count'] ?? null ) || $usage['count'] < 1 || ! is_int( $usage['bytes'] ?? null ) || $usage['bytes'] < $reserved ) {
				return false;
			}
		}
		$seen = array();
		foreach ( $session['passwords'] as $password ) {
			if ( ! is_array( $password ) || ! is_string( $password['scope'] ?? null ) || ! is_string( $password['id'] ?? null ) || ! is_int( $password['generation'] ?? null ) || $password['generation'] < 1 ) {
				return false;
			}
			$key   = $password['scope'] . ':' . $password['id'];
			$usage = $state['usage']['passwords'][ $password['scope'] ][ $password['id'] ] ?? null;
			if ( isset( $seen[ $key ] ) || ! is_array( $usage ) || ( $usage['generation'] ?? null ) !== $password['generation'] || ! is_int( $usage['uses'] ?? null ) || $usage['uses'] < 1 ) {
				return false;
			}
			$seen[ $key ] = true;
		}
		return true;
	}

	/**
	 * Reports invalid or uncertain completion without exposing private facts.
	 *
	 * @return WP_Error Current completion denial.
	 */
	private static function vwv_completion_error() {
		return new WP_Error( 'vwv_completion_invalid', __( 'The completed transfer could not be verified safely.', 'vaultweave' ) );
	}


	/**
	 * Reads exactly one valid existing state, never initializes during admission.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	public static function vwv_read() {
		$id = VWV_Store::vwv_system_id();
		if ( ! $id || 'vwv_system' !== get_post_type( $id ) ) {
			return new WP_Error( 'vwv_admission_missing', __( 'Protected delivery state is unavailable.', 'vaultweave' ) );
		}
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, '_vwv_admission', false );
		if ( 1 !== count( $rows ) || ! self::vwv_valid( $rows[0] ) ) {
			return new WP_Error( 'vwv_admission_invalid', __( 'Protected delivery state needs recovery. Access was denied safely.', 'vaultweave' ) );
		}
		return $rows[0];
	}

	/**
	 * Validates the outer state without coercing corrupted values.
	 *
	 * @since 1.0.0
	 * @param mixed $state Candidate state.
	 * @return bool
	 */
	private static function vwv_valid( $state ) {
		if ( ! is_array( $state ) || 1 !== ( $state['schema'] ?? null ) || ! is_int( $state['revision'] ?? null ) || $state['revision'] < 1 || $state['revision'] >= PHP_INT_MAX ) {
			return false;
		}
		foreach ( array( 'policies', 'grants', 'usage', 'sessions' ) as $key ) {
			if ( ! isset( $state[ $key ] ) || ! is_array( $state[ $key ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Applies a bounded strict compare-and-swap state transition.
	 *
	 * The callback may be retried and must have no external side effects.
	 *
	 * @since 1.0.0
	 * @param callable $callback Pure candidate transition.
	 * @return array|WP_Error
	 */
	public static function vwv_change( $callback ) {
		if ( ! is_callable( $callback ) ) {
			return new WP_Error( 'vwv_transition', __( 'The delivery operation is invalid.', 'vaultweave' ) );
		}
		for ( $attempt = 0; $attempt < 16; ++$attempt ) {
			$previous = self::vwv_read();
			if ( is_wp_error( $previous ) ) {
				return $previous;
			}
			$next = call_user_func( $callback, $previous );
			if ( is_wp_error( $next ) ) {
				return $next;
			}
			if ( ! self::vwv_valid( $next ) ) {
				return new WP_Error( 'vwv_transition_state', __( 'The delivery operation produced invalid state.', 'vaultweave' ) );
			}
			$next['revision'] = $previous['revision'] + 1;
			if ( VWV_Store::vwv_compare_metadata( VWV_Store::vwv_system_id(), '_vwv_admission', $next, $previous ) ) {
				return $next;
			}
		}
		return new WP_Error( 'vwv_admission_busy', __( 'Delivery is busy. Please try again.', 'vaultweave' ) );
	}

	/**
	 * Atomically reserves all effective budgets before emitting payload.
	 *
	 * @since 1.0.0
	 * @param int         $id Protected file ID.
	 * @param int         $user_id Actual requester.
	 * @param int         $bytes Normalized response bytes.
	 * @param string      $grant_id Validated optional private grant ID.
	 * @param array       $context Verified policy context.
	 * @param string      $request_id Unique internal transfer identifier.
	 * @param array       $operator Optional exact REST operator download.
	 * @param object|null $download Optional exact ordinary Download verification proof.
	 * @return array|WP_Error
	 */
	public static function vwv_reserve( $id, $user_id, $bytes, $grant_id, array $context, $request_id, array $operator = array(), ?object $download = null ) {
		if ( ! is_int( $bytes ) || $bytes < 0 || ! preg_match( '/^[a-f0-9]{32}$/D', $request_id ) || ( null !== $download && ( $operator || ! $context || ! is_int( $id ) || ! is_int( $user_id ) || ! is_string( $grant_id ) || ! is_string( $request_id ) ) ) ) {
			return new WP_Error( 'vwv_reservation', __( 'The transfer reservation is invalid.', 'vaultweave' ) );
		}
		$context = $context ? $context : VWV_Policy::vwv_context( $id, $user_id );
		if ( is_wp_error( $context ) ) {
			return $context;
		}
		$state = self::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$reserve = static function () use ( $state, $id, $user_id, $bytes, $grant_id, $context, $request_id, $operator, $download ) {
			return VWV_Policy::vwv_with_transfer_gates(
				$state,
				$user_id,
				array( $id => $context ),
				static function ( object $gates ) use ( $id, $user_id, $bytes, $grant_id, $context, $request_id, $operator, $download ) {
					return self::vwv_reserve_file( $id, $user_id, $bytes, $grant_id, $context, $request_id, $gates, $operator, $download );
				}
			);
		};
		if ( null !== $download ) {
			return VWV_Policy::vwv_download_observe( $state, $id, $reserve );
		}
		return VWV_Policy::vwv_with_entitlements(
			$state,
			array(
				array(
					'file' => $id,
					'user' => $user_id,
				),
			),
			$reserve
		);
	}

	/**
	 * Reserves file usage after current workflow observations have been prepared.
	 *
	 * @since 1.0.0
	 * @param int         $id Actual protected file.
	 * @param int         $user_id Actual download actor.
	 * @param int         $bytes Normalized planned bytes.
	 * @param string      $grant_id Validated optional private grant ID.
	 * @param array       $context Existing sealed Policy context.
	 * @param string      $request_id Unique internal transfer ID.
	 * @param object      $gates Exact request-owned workflow observations.
	 * @param array       $operator Optional exact REST operator download.
	 * @param object|null $download Optional exact ordinary Download verification proof.
	 * @return array|WP_Error Updated Admission state or denial.
	 */
	private static function vwv_reserve_file( $id, $user_id, $bytes, $grant_id, array $context, $request_id, object $gates, array $operator, ?object $download ) {
		return self::vwv_change(
			static function ( $state ) use ( $id, $user_id, $bytes, $grant_id, $context, $request_id, $gates, $operator, $download ) {
				$permission = VWV_Policy::vwv_check_state( $state, $id, $user_id, $context, $gates );
				if ( is_wp_error( $permission ) ) {
					return $permission;
				}
				if ( null !== $download ) {
					$state = VWV_Gate_Runtime::vwv_download_reservation_state( $state, $download, $id, $user_id, $bytes, $grant_id, $context, $request_id );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				$rate = VWV_Policy::vwv_rate( $state, $id );
				if ( is_wp_error( $rate ) ) {
					return $rate;
				}
				$limits = VWV_Policy::vwv_limits( $state, $id, $user_id, $context );
				if ( is_wp_error( $limits ) ) {
					return $limits;
				}
				if ( $grant_id ) {
					$grant = $state['grants'][ $grant_id ] ?? null;
					if ( ! is_array( $grant ) || ! is_int( $grant['max_uses'] ?? null ) || $grant['max_uses'] < 0 ) {
						return new WP_Error( 'vwv_grant_state', __( 'The private link is unavailable.', 'vaultweave' ) );
					}
					$limits[] = array(
						'key'        => 'link:' . $grant_id,
						'count'      => $grant['max_uses'],
						'bytes'      => 0,
						'period'     => 0,
						'concurrent' => 0,
					);
				}
				if ( $operator ) {
					$state = '' === $grant_id && ( $operator['principal']['user'] ?? null ) === $user_id ? VWV_API::vwv_download_charge( $state, $operator, $id ) : self::vwv_accounting_error();
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				return self::vwv_charge_state(
					$state,
					array(
						'file'   => $id,
						'user'   => $user_id,
						'grant'  => $grant_id,
						'bytes'  => $bytes,
						'rate'   => $rate,
						'limits' => $limits,
					),
					$request_id
				);
			}
		);
	}

	/**
	 * Releases finished capacity, retaining uncertain or emitted byte charges.
	 *
	 * @since 1.0.0
	 * @param string $request_id Internal transfer identifier.
	 * @param int    $emitted Bytes known written to the response stream.
	 * @param bool   $known_finished Whether this worker has stopped emitting.
	 * @param array  $completion Optional exact outer binding and original session.
	 * @return array|self|WP_Error Original state, verified completion or denial.
	 */
	public static function vwv_finish( $request_id, $emitted, $known_finished = true, array $completion = array() ) {
		if ( ! $known_finished || ! is_int( $emitted ) || $emitted < 0 ) {
			return new WP_Error( 'vwv_uncertain_transfer', __( 'The unfinished transfer remains reserved safely.', 'vaultweave' ) );
		}
		if ( $completion && ( array_keys( $completion ) !== array( 'binding', 'session' ) || ! $completion['binding'] instanceof stdClass || get_object_vars( $completion['binding'] ) || ! is_array( $completion['session'] ) ) ) {
			return self::vwv_completion_error();
		}
		$facts  = null;
		$result = self::vwv_change(
			static function ( $state ) use ( $request_id, $emitted, $completion, &$facts ) {
				$facts   = null;
				$session = $state['sessions'][ $request_id ] ?? null;
				if ( $completion && ( $session !== $completion['session'] || ! is_array( $session ) || ! self::vwv_completion_accounting( $state, $session ) || $emitted !== $session['bytes'] ) ) {
					return self::vwv_completion_error();
				}
				if ( ! is_array( $session ) ) {
					return $state;
				}
				if ( $emitted > $session['bytes'] ) {
					return new WP_Error( 'vwv_transfer_bytes', __( 'The transfer byte report is invalid.', 'vaultweave' ) );
				}
				$refunds = self::vwv_refunds( $session, $emitted );
				if ( is_wp_error( $refunds ) ) {
					return $refunds;
				}
				foreach ( $session['scopes'] as $key => $identity ) {
					$usage           = $state['usage']['scopes'][ $key ] ?? null;
					$same_generation = is_array( $identity ) ? ( $usage['generation'] ?? null ) === $identity['generation'] : ! isset( $usage['generation'] ) && ( $usage['started'] ?? null ) === $identity;
					if ( is_array( $usage ) && $same_generation ) {
						$usage['bytes'] = max( 0, $usage['bytes'] - $refunds[ $key ] );
						if ( 0 === $emitted && $session['bytes'] > 0 ) {
							$usage['count'] = max( 0, $usage['count'] - 1 );
						}
						$state['usage']['scopes'][ $key ] = $usage;
					}
				}
				if ( 0 === $emitted && $session['bytes'] > 0 ) {
					foreach ( $session['passwords'] ?? array() as $password ) {
						$scope = $password['scope'];
						$id    = $password['id'];
						if ( isset( $state['usage']['passwords'][ $scope ][ $id ]['uses'] ) && ( $state['usage']['passwords'][ $scope ][ $id ]['generation'] ?? null ) === ( $password['generation'] ?? null ) ) {
							$state['usage']['passwords'][ $scope ][ $id ]['uses'] = max( 0, $state['usage']['passwords'][ $scope ][ $id ]['uses'] - 1 );
						}
					}
				}
				unset( $state['sessions'][ $request_id ] );
				if ( $completion ) {
					$facts = array(
						'request' => $request_id,
						'session' => $session,
						'emitted' => $emitted,
						'binding' => $completion['binding'],
					);
				}
				return $state;
			}
		);

		if ( ! $completion || is_wp_error( $result ) ) {
			return $result;
		}
		if ( ! is_array( $facts ) ) {
			return self::vwv_completion_error();
		}
		$facts['revision'] = $result['revision'];
		return new self( $facts );
	}

	/**
	 * Resets explicit allowance scopes without releasing active transfer capacity.
	 *
	 * @since 1.0.0
	 * @param array $keys Existing allowance identifiers selected by a manager, excluding managed counts.
	 * @return array|WP_Error Updated state or denied invalid reset.
	 */
	public static function vwv_reset( array $keys ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! $keys || count( $keys ) > 100 ) {
			return new WP_Error( 'vwv_reset_forbidden', __( 'Select up to 100 existing allowances as an administrator.', 'vaultweave' ) );
		}
		foreach ( $keys as $key ) {
			if ( ! is_string( $key ) || str_starts_with( $key, 'download-count:' ) || str_starts_with( $key, 'shared-link:' ) || ! preg_match( '/^[a-z0-9:_-]{1,160}$/D', $key ) ) {
				return new WP_Error( 'vwv_reset_scope', __( 'An allowance identifier is invalid.', 'vaultweave' ) );
			}
		}
		return self::vwv_change(
			static function ( $state ) use ( $keys ) {
				foreach ( array_unique( $keys ) as $key ) {
					$usage = $state['usage']['scopes'][ $key ] ?? null;
					if ( ! is_array( $usage ) || ! is_int( $usage['period'] ?? null ) || $usage['period'] < 0 ) {
						return new WP_Error( 'vwv_reset_scope', __( 'The selected allowance is missing or needs recovery.', 'vaultweave' ) );
					}
					$usage['count']                   = 0;
					$usage['bytes']                   = 0;
					$usage['started']                 = time();
					$usage['generation']              = $state['revision'] + 1;
					$state['usage']['scopes'][ $key ] = $usage;
				}
				return $state;
			}
		);
	}

	/**
	 * Reserves one current package and all selected child budgets atomically.
	 *
	 * @since 1.0.0
	 * @param int         $package Native package ID.
	 * @param int         $actor Actual current user.
	 * @param array       $proof Request-local package proof.
	 * @param array       $range Normalized response offset and length.
	 * @param string      $request_id Unique internal transfer ID.
	 * @param object|null $raw Optional exact verified raw-package bot preparation.
	 * @return array|WP_Error Updated admission state or safe denial.
	 */
	public static function vwv_reserve_package( $package, $actor, array $proof, array $range, $request_id, ?object $raw = null ) {
		if ( ! is_int( $package ) || $package < 1 || ! is_int( $actor ) || get_current_user_id() !== $actor || ! is_string( $request_id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $request_id ) ) {
			return self::vwv_accounting_error();
		}
		return VWV_Packages::vwv_with_entitlements(
			$proof,
			$actor,
			static function ( object $gates ) use ( $package, $actor, $proof, $range, $request_id, $raw ) {
				return self::vwv_change(
					static function ( $state ) use ( $package, $actor, $proof, $range, $request_id, $gates, $raw ) {
						$plan = VWV_Packages::vwv_admission( $proof, $state, $actor, $range, $gates );
						if ( is_wp_error( $plan ) || $plan['file'] !== $package ) {
							return is_wp_error( $plan ) ? $plan : self::vwv_accounting_error();
						}
						if ( null !== $raw ) {
							$state = VWV_Gate_Runtime::vwv_package_raw_reservation_state( $state, $raw, $package, $actor, $proof, $range, $request_id );
							if ( is_wp_error( $state ) ) {
								return $state;
							}
						}
						return self::vwv_charge_state( $state, $plan, $request_id );
					}
				);
			},
			true
		);
	}

	/**
	 * Reserves one verified native ZIP and all of its existing allowances in one CAS.
	 *
	 * @since 1.0.0
	 * @param int    $package Actual current native package.
	 * @param int    $actor Actual signed-in requester.
	 * @param array  $proof Existing live archive proof.
	 * @param array  $range Exact full attachment response.
	 * @param string $request_id Unique internal transfer ID.
	 * @param object $zip Exact verified native ZIP hold preparation.
	 * @return array|WP_Error Committed state or safe refusal.
	 */
	public static function vwv_reserve_package_zip( int $package, int $actor, array $proof, array $range, string $request_id, object $zip ): array|WP_Error {
		if ( 1 > $package || 1 > $actor || get_current_user_id() !== $actor || ! preg_match( '/^[a-f0-9]{32}$/D', $request_id ) ) {
			return self::vwv_accounting_error();
		}
		return VWV_Packages::vwv_with_package_zip_reservation(
			$proof,
			$actor,
			$range,
			$zip,
			static function ( callable $candidate ) use ( $package, $request_id ) {
				return self::vwv_change(
					static function ( $state ) use ( $candidate, $package, $request_id ) {
						$proposed = $candidate( $state );
						if ( is_wp_error( $proposed ) || $package !== $proposed['plan']['file'] ) {
							return is_wp_error( $proposed ) ? $proposed : self::vwv_accounting_error();
						}
						return self::vwv_charge_state( $proposed['state'], $proposed['plan'], $request_id );
					}
				);
			}
		);
	}

	/**
	 * Reserves all direct archive allowances and one operator attempt together.
	 *
	 * @since 1.0.0
	 * @param object $proof Exact callback-owned archive authority.
	 * @param array  $range Full binary response.
	 * @param string $request_id Internal delivery reservation identifier.
	 * @return array|WP_Error Committed state or safe refusal.
	 */
	public static function vwv_reserve_zip( object $proof, array $range, string $request_id ) {
		if ( ! preg_match( '/^[a-f0-9]{32}$/D', $request_id ) ) {
			return self::vwv_accounting_error();
		}
		return VWV_Packages::vwv_zip_entitlements(
			$proof,
			static function ( object $gates ) use ( $proof, $range, $request_id ) {
				return self::vwv_change(
					static function ( $state ) use ( $proof, $range, $request_id, $gates ) {
						$plan = VWV_Packages::vwv_zip_admission( $proof, $state, $range, $gates );
						if ( is_wp_error( $plan ) ) {
							return $plan;
						}
						$state = VWV_Packages::vwv_zip_charge( $proof, $state );
						return is_wp_error( $state ) ? $state : self::vwv_charge_state( $state, $plan, $request_id );
					}
				);
			}
		);
	}

	/**
	 * Validates and unions bounded half-open response byte intervals.
	 *
	 * @since 1.0.0
	 * @param array $rows Two-integer half-open intervals.
	 * @param int   $start Lower inclusive clipping boundary.
	 * @param int   $end Upper exclusive clipping boundary.
	 * @return array|WP_Error Ordered disjoint intervals or malformed input.
	 */
	private static function vwv_intervals( array $rows, $start, $end ) {
		if ( ! is_int( $start ) || ! is_int( $end ) || $start < 0 || $end < $start || count( $rows ) > 101 ) {
			return self::vwv_accounting_error();
		}
		$valid = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || array_keys( $row ) !== array( 0, 1 ) || ! is_int( $row[0] ) || ! is_int( $row[1] ) || $row[0] < 0 || $row[1] < $row[0] ) {
				return self::vwv_accounting_error();
			}
			$left  = max( $start, $row[0] );
			$right = min( $end, $row[1] );
			if ( $left < $right ) {
				$valid[] = array( $left, $right );
			}
		}
		usort(
			$valid,
			static function ( $first, $second ) {
				return $first[0] <=> $second[0];
			}
		);
		$union = array();
		foreach ( $valid as $row ) {
			$last = count( $union ) - 1;
			if ( $last >= 0 && $row[0] <= $union[ $last ][1] ) {
				$union[ $last ][1] = max( $union[ $last ][1], $row[1] );
			} else {
				$union[] = $row;
			}
		}
		return $union;
	}

	/**
	 * Applies the existing allowance machinery once to a complete current plan.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact candidate state.
	 * @param array  $plan Authorized single-file or package plan.
	 * @param string $request_id Internal transfer ID.
	 * @return array|WP_Error Updated candidate or denial without persistence.
	 */
	private static function vwv_charge_state( array $state, array $plan, $request_id ) {
		if ( isset( $state['sessions'][ $request_id ] ) ) {
			return new WP_Error( 'vwv_duplicate_transfer', __( 'This transfer has already started.', 'vaultweave' ) );
		}
		$archive = in_array( $plan['kind'] ?? '', array( 'package', 'operator_zip' ), true );
		$bytes   = $plan['bytes'];
		if ( ! is_int( $bytes ) || $bytes < 0 || ( $archive && count( $plan['limits'] ) > 2048 ) ) {
			return self::vwv_accounting_error();
		}
		$now       = time();
		$scopes    = array();
		$passwords = array();
		foreach ( $plan['limits'] as $limit ) {
			if ( ! is_array( $limit ) || ! is_string( $limit['key'] ?? null ) || ! preg_match( '/^[a-z0-9:_-]{1,160}$/D', $limit['key'] ) || isset( $scopes[ $limit['key'] ] ) ) {
				return self::vwv_accounting_error();
			}
			foreach ( array( 'count', 'bytes', 'period', 'concurrent' ) as $field ) {
				if ( ! is_int( $limit[ $field ] ?? null ) || $limit[ $field ] < 0 ) {
					return self::vwv_accounting_error();
				}
			}
			$key       = $limit['key'];
			$intervals = $archive ? self::vwv_intervals( $limit['intervals'], 0, $bytes ) : array( array( 0, $bytes ) );
			if ( is_wp_error( $intervals ) ) {
				return $intervals;
			}
			$reserved = 0;
			foreach ( $intervals as $interval ) {
				$reserved += $interval[1] - $interval[0];
			}
			if ( isset( $limit['password_scope'], $limit['password_id'] ) ) {
				$scope        = $limit['password_scope'];
				$password_id  = $limit['password_id'];
				$password_key = $scope . ':' . $password_id;
				if ( ! isset( $passwords[ $password_key ] ) ) {
					$usage = $state['usage']['passwords'][ $scope ][ $password_id ] ?? array( 'uses' => 0 );
					if ( ! is_array( $usage ) || ! is_int( $usage['uses'] ?? null ) || $usage['uses'] < 0 || $usage['uses'] >= PHP_INT_MAX - 1 ) {
						return self::vwv_accounting_error();
					}
					$usage['generation'] = $usage['generation'] ?? $state['revision'] + 1;
					if ( ! is_int( $usage['generation'] ) || $usage['generation'] < 1 ) {
						return self::vwv_accounting_error();
					}
					++$usage['uses'];
					$state['usage']['passwords'][ $scope ][ $password_id ] = $usage;
					$passwords[ $password_key ]                            = array(
						'scope'      => $scope,
						'id'         => $password_id,
						'generation' => $usage['generation'],
					);
				}
			}
			$usage = $state['usage']['scopes'][ $key ] ?? array(
				'count'      => 0,
				'bytes'      => 0,
				'started'    => $now,
				'period'     => $limit['period'],
				'generation' => $state['revision'] + 1,
			);
			if ( ! is_array( $usage ) || ! is_int( $usage['count'] ?? null ) || ! is_int( $usage['bytes'] ?? null ) || ! is_int( $usage['started'] ?? null ) || $usage['count'] < 0 || $usage['bytes'] < 0 || ( $usage['period'] ?? null ) !== $limit['period'] ) {
				return self::vwv_accounting_error();
			}
			$active = 0;
			foreach ( $state['sessions'] as $session ) {
				if ( isset( $session['scopes'][ $key ] ) ) {
					++$active;
				}
			}
			if ( 0 === $usage['count'] && 0 === $active && str_starts_with( $key, 'shared-link:' ) ) {
				// A completely refunded first transfer leaves the account's window unstarted.
				$usage['started']    = $now;
				$usage['generation'] = $state['revision'] + 1;
			}
			if ( $limit['period'] && $now - $usage['started'] >= $limit['period'] ) {
				if ( $active && str_starts_with( $key, 'download-count:' ) ) {
					return new WP_Error( 'vwv_download_count_renewal', __( 'The download count will renew after the current downloads finish.', 'vaultweave' ) );
				}
				$usage = array(
					'count'      => 0,
					'bytes'      => 0,
					'started'    => $now,
					'period'     => $limit['period'],
					'generation' => $state['revision'] + 1,
				);
			}
			if ( ! isset( $usage['generation'] ) ) {
				$usage['generation'] = $state['revision'] + 1;
			}
			if ( ! is_int( $usage['generation'] ) || $usage['generation'] < 1 ) {
				return new WP_Error( 'vwv_budget_generation', __( 'The delivery allowance generation needs recovery.', 'vaultweave' ) );
			}
			if ( $usage['count'] >= PHP_INT_MAX - 1 || $reserved > PHP_INT_MAX - $usage['bytes'] || ( $limit['count'] && $usage['count'] >= $limit['count'] ) || ( $limit['bytes'] && ( $reserved > $limit['bytes'] || $usage['bytes'] > $limit['bytes'] - $reserved ) ) ) {
				return new WP_Error( 'vwv_allowance_exhausted', __( 'The download allowance is exhausted.', 'vaultweave' ) );
			}
			if ( $limit['concurrent'] && $active >= $limit['concurrent'] ) {
				return new WP_Error( 'vwv_transfer_limit', __( 'The active download limit has been reached.', 'vaultweave' ) );
			}
			++$usage['count'];
			$usage['bytes']                  += $reserved;
			$state['usage']['scopes'][ $key ] = $usage;
			$scopes[ $key ]                   = array(
				'generation' => $usage['generation'],
				'started'    => $usage['started'],
			);
			if ( $archive ) {
				$scopes[ $key ]['bytes']     = $reserved;
				$scopes[ $key ]['intervals'] = $intervals;
			}
		}
		$session = array(
			'file'      => (int) $plan['file'],
			'user'      => (int) $plan['user'],
			'grant'     => (string) $plan['grant'],
			'bytes'     => $bytes,
			'started'   => $now,
			'scopes'    => $scopes,
			'passwords' => $passwords,
			'rate'      => $plan['rate'],
		);
		if ( $archive ) {
			$session['kind']        = $plan['kind'];
			$session['fingerprint'] = $plan['fingerprint'];
			if ( strlen( maybe_serialize( $session ) ) > 262144 ) {
				return self::vwv_accounting_error();
			}
		}
		$state['sessions'][ $request_id ] = $session;
		return $state;
	}

	/**
	 * Reports malformed accounting without disclosing private identities.
	 *
	 * @since 1.0.0
	 * @return WP_Error Safe recovery-required failure.
	 */
	private static function vwv_accounting_error() {
		return new WP_Error( 'vwv_budget_state', __( 'The delivery allowance needs recovery. Access was denied safely.', 'vaultweave' ) );
	}

	/**
	 * Computes exact per-scope byte refunds without mutating counters.
	 *
	 * @since 1.0.0
	 * @param array $session Existing unique transfer session.
	 * @param int   $emitted Known written response prefix length.
	 * @return array|WP_Error Refund by scope or conservative recovery failure.
	 */
	private static function vwv_refunds( array $session, $emitted ) {
		$refunds = array();
		foreach ( $session['scopes'] as $key => $identity ) {
			if ( ! in_array( $session['kind'] ?? '', array( 'package', 'operator_zip' ), true ) ) {
				$refunds[ $key ] = $session['bytes'] - $emitted;
				continue;
			}
			if ( ! is_array( $identity ) || ! is_int( $identity['bytes'] ?? null ) || $identity['bytes'] < 0 || ! is_array( $identity['intervals'] ?? null ) ) {
				return self::vwv_accounting_error();
			}
			$union = self::vwv_intervals( $identity['intervals'], 0, $session['bytes'] );
			if ( is_wp_error( $union ) || $union !== $identity['intervals'] ) {
				return self::vwv_accounting_error();
			}
			$planned = 0;
			$actual  = 0;
			foreach ( $union as $span ) {
				$planned += $span[1] - $span[0];
				$actual  += max( 0, min( $span[1], $emitted ) - $span[0] );
			}
			if ( $planned !== $identity['bytes'] ) {
				return self::vwv_accounting_error();
			}
			$refunds[ $key ] = $planned - $actual;
		}
		return $refunds;
	}
}
