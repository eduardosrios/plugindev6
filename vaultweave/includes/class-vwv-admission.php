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
			if ( true === update_metadata( 'post', VWV_Store::vwv_system_id(), '_vwv_admission', wp_slash( $next ), $previous ) ) {
				return $next;
			}
		}
		return new WP_Error( 'vwv_admission_busy', __( 'Delivery is busy. Please try again.', 'vaultweave' ) );
	}

	/**
	 * Atomically reserves all effective budgets before emitting payload.
	 *
	 * @since 1.0.0
	 * @param int    $id Protected file ID.
	 * @param int    $user_id Actual requester.
	 * @param int    $bytes Normalized response bytes.
	 * @param string $grant_id Validated optional private grant ID.
	 * @param array  $context Verified policy context.
	 * @param string $request_id Unique internal transfer identifier.
	 * @return array|WP_Error
	 */
	public static function vwv_reserve( $id, $user_id, $bytes, $grant_id, array $context, $request_id ) {
		if ( ! is_int( $bytes ) || $bytes < 0 || ! preg_match( '/^[a-f0-9]{32}$/D', $request_id ) ) {
			return new WP_Error( 'vwv_reservation', __( 'The transfer reservation is invalid.', 'vaultweave' ) );
		}
		return self::vwv_change(
			static function ( $state ) use ( $id, $user_id, $bytes, $grant_id, $context, $request_id ) {
				$permission = VWV_Policy::vwv_check_state( $state, $id, $user_id, $context );
				if ( is_wp_error( $permission ) ) {
					return $permission;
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
				if ( isset( $state['sessions'][ $request_id ] ) ) {
					return new WP_Error( 'vwv_duplicate_transfer', __( 'This transfer has already started.', 'vaultweave' ) );
				}
				$now       = time();
				$scopes    = array();
				$passwords = array();
				foreach ( $limits as $limit ) {
					if ( ! is_array( $limit ) || ! is_string( $limit['key'] ?? null ) || ! preg_match( '/^[a-z0-9:_-]{1,160}$/D', $limit['key'] ) ) {
						return new WP_Error( 'vwv_budget_state', __( 'A delivery allowance is invalid.', 'vaultweave' ) );
					}
					foreach ( array( 'count', 'bytes', 'period', 'concurrent' ) as $number ) {
						if ( ! is_int( $limit[ $number ] ?? null ) || $limit[ $number ] < 0 ) {
							return new WP_Error( 'vwv_budget_state', __( 'A delivery allowance is invalid.', 'vaultweave' ) );
						}
					}
					$key = $limit['key'];
					if ( isset( $limit['password_scope'], $limit['password_id'] ) ) {
						$password_scope = $limit['password_scope'];
						$password_id    = $limit['password_id'];
						$password_key   = $password_scope . ':' . $password_id;
						if ( ! isset( $passwords[ $password_key ] ) ) {
							$password_usage = $state['usage']['passwords'][ $password_scope ][ $password_id ] ?? array( 'uses' => 0 );
							if ( ! is_array( $password_usage ) || ! is_int( $password_usage['uses'] ?? null ) || $password_usage['uses'] < 0 || $password_usage['uses'] >= PHP_INT_MAX - 1 ) {
								return new WP_Error( 'vwv_password_usage', __( 'The password allowance needs recovery.', 'vaultweave' ) );
							}
							++$password_usage['uses'];
							$state['usage']['passwords'][ $password_scope ][ $password_id ] = $password_usage;
							$passwords[ $password_key ]                                     = array(
								'scope' => $password_scope,
								'id'    => $password_id,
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
					if ( ! is_array( $usage ) || ! is_int( $usage['count'] ?? null ) || ! is_int( $usage['bytes'] ?? null ) || ! is_int( $usage['started'] ?? null ) || $usage['count'] < 0 || $usage['bytes'] < 0 || $usage['period'] !== $limit['period'] ) {
						return new WP_Error( 'vwv_budget_state', __( 'The saved delivery allowance needs recovery.', 'vaultweave' ) );
					}
					if ( $limit['period'] && $now - $usage['started'] >= $limit['period'] ) {
						$usage = array(
							'count'      => 0,
							'bytes'      => 0,
							'started'    => $now,
							'period'     => $limit['period'],
							'generation' => $state['revision'] + 1,
						);
					}
					if ( ! isset( $usage['generation'] ) ) {
						// Legacy outstanding transfers retain conservative charges on migration.
						$usage['generation'] = $state['revision'] + 1;
					}
					if ( ! is_int( $usage['generation'] ) || $usage['generation'] < 1 ) {
						return new WP_Error( 'vwv_budget_generation', __( 'The delivery allowance generation needs recovery.', 'vaultweave' ) );
					}
					if ( $usage['count'] >= PHP_INT_MAX - 1 || $bytes > PHP_INT_MAX - $usage['bytes'] || ( $limit['count'] && $usage['count'] >= $limit['count'] ) || ( $limit['bytes'] && ( $bytes > $limit['bytes'] || $usage['bytes'] > $limit['bytes'] - $bytes ) ) ) {
						return new WP_Error( 'vwv_allowance_exhausted', __( 'The download allowance is exhausted.', 'vaultweave' ) );
					}
					$active = 0;
					foreach ( $state['sessions'] as $session ) {
						if ( isset( $session['scopes'][ $key ] ) ) {
							++$active;
						}
					}
					if ( $limit['concurrent'] && $active >= $limit['concurrent'] ) {
						return new WP_Error( 'vwv_transfer_limit', __( 'The active download limit has been reached.', 'vaultweave' ) );
					}
					++$usage['count'];
					$usage['bytes']                  += $bytes;
					$state['usage']['scopes'][ $key ] = $usage;
					$scopes[ $key ]                   = array(
						'generation' => $usage['generation'],
						'started'    => $usage['started'],
					);
				}
				$state['sessions'][ $request_id ] = array(
					'file'      => (int) $id,
					'user'      => (int) $user_id,
					'grant'     => (string) $grant_id,
					'bytes'     => $bytes,
					'started'   => $now,
					'scopes'    => $scopes,
					'passwords' => $passwords,
					'rate'      => $rate,
				);
				return $state;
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
	 * @return array|WP_Error
	 */
	public static function vwv_finish( $request_id, $emitted, $known_finished = true ) {
		if ( ! $known_finished || ! is_int( $emitted ) || $emitted < 0 ) {
			return new WP_Error( 'vwv_uncertain_transfer', __( 'The unfinished transfer remains reserved safely.', 'vaultweave' ) );
		}
		return self::vwv_change(
			static function ( $state ) use ( $request_id, $emitted ) {
				$session = $state['sessions'][ $request_id ] ?? null;
				if ( ! is_array( $session ) ) {
					return $state;
				}
				if ( $emitted > $session['bytes'] ) {
					return new WP_Error( 'vwv_transfer_bytes', __( 'The transfer byte report is invalid.', 'vaultweave' ) );
				}
				foreach ( $session['scopes'] as $key => $identity ) {
					$usage           = $state['usage']['scopes'][ $key ] ?? null;
					$same_generation = is_array( $identity ) ? ( $usage['generation'] ?? null ) === $identity['generation'] : ! isset( $usage['generation'] ) && ( $usage['started'] ?? null ) === $identity;
					if ( is_array( $usage ) && $same_generation ) {
						$usage['bytes'] = max( 0, $usage['bytes'] - ( $session['bytes'] - $emitted ) );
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
						if ( isset( $state['usage']['passwords'][ $scope ][ $id ]['uses'] ) ) {
							$state['usage']['passwords'][ $scope ][ $id ]['uses'] = max( 0, $state['usage']['passwords'][ $scope ][ $id ]['uses'] - 1 );
						}
					}
				}
				unset( $state['sessions'][ $request_id ] );
				return $state;
			}
		);
	}

	/**
	 * Resets explicit allowance scopes without releasing active transfer capacity.
	 *
	 * @since 1.0.0
	 * @param array $keys Existing allowance identifiers selected by a manager.
	 * @return array|WP_Error Updated state or denied invalid reset.
	 */
	public static function vwv_reset( array $keys ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! $keys || count( $keys ) > 100 ) {
			return new WP_Error( 'vwv_reset_forbidden', __( 'Select up to 100 existing allowances as an administrator.', 'vaultweave' ) );
		}
		foreach ( $keys as $key ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-z0-9:_-]{1,160}$/D', $key ) ) {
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
}
