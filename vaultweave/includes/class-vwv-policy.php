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
			if ( ! self::vwv_identifier( $id ) || ! is_array( $password ) || array_diff( array_keys( $password ), array( 'hash', 'starts', 'expires', 'max_uses' ) ) || ! is_string( $password['hash'] ?? null ) || ! preg_match( '/^\$(?:wp\$2[aby]\$|2[aby]\$|P\$|H\$|argon2(?:id|i)\$)/', $password['hash'] ) || 255 < strlen( $password['hash'] ) ) {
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
		$policy['quotas'] = $quotas;
		return $policy;
	}

	/**
	 * Updates one file policy through the shared conditional admission boundary.
	 *
	 * Entry points additionally verify their browser nonce or API authentication.
	 *
	 * @since 1.0.0
	 * @param int   $id Existing file ID.
	 * @param array $patch Recognized policy fields; missing fields are preserved.
	 * @param int   $actor Actual authenticated current WordPress user ID.
	 * @param array $passwords_to_add Optional. Validated opaque password descriptors to append atomically.
	 * @return array|WP_Error Saved policy, or authorization/validation/CAS error.
	 */
	public static function vwv_update( $id, array $patch, $actor, array $passwords_to_add = array() ) {
		return self::vwv_update_scope( 'file', $id, $patch, $actor, $passwords_to_add );
	}

	/**
	 * Updates a file, global, category or folder policy without another store.
	 *
	 * Only managers may edit inherited policies. File owners need manage_own_vwv.
	 *
	 * @since 1.0.0
	 * @param string $scope File, global, category or folder scope.
	 * @param int    $id File/term ID; zero only for global.
	 * @param array  $patch Recognized field patch.
	 * @param int    $actor Actual current user, never a browser-selected authority.
	 * @param array  $passwords_to_add Optional. Opaque password descriptors merged into the fresh policy.
	 * @return array|WP_Error Complete saved policy or an error.
	 */
	public static function vwv_update_scope( $scope, $id, array $patch, $actor, array $passwords_to_add = array() ) {
		if ( ! is_int( $actor ) || 1 > $actor || get_current_user_id() !== $actor || ! is_int( $id ) || ! in_array( $scope, array( 'file', 'global', 'category', 'folder' ), true ) || ( 'global' === $scope ? 0 !== $id : 1 > $id ) ) {
			return self::vwv_deny( 'policy_authority' );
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
		$key              = 'file' === $scope ? $id : ( 'global' === $scope ? 'global' : $scope . ':' . $id );
		$notice_operation = wp_generate_uuid4();
		$result           = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $patch, $passwords_to_add, $scope, $id, $notice_operation, $actor ) {
				$record = 'file' === $scope ? VWV_Store::vwv_record( $id ) : null;
				if ( get_current_user_id() !== $actor || ( ! user_can( $actor, 'manage_vwv' ) && ( 'file' !== $scope || is_wp_error( $record ) || $record['owner'] !== $actor || ! user_can( $actor, 'manage_own_vwv' ) ) ) ) {
					return self::vwv_deny( 'policy_authority' );
				}
				if ( ! isset( $state['policies'] ) || ! is_array( $state['policies'] ) ) {
					return self::vwv_deny( 'policy_state' );
				}
				$current = array_key_exists( $key, $state['policies'] ) ? $state['policies'][ $key ] : self::vwv_defaults();
				if ( ! is_array( $current ) || array() === $current ) {
					return self::vwv_deny( 'policy_state' );
				}
				$current = self::vwv_validate( $current );
				if ( is_wp_error( $current ) ) {
					return $current;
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
		return is_wp_error( $result ) ? $result : $result['policies'][ $key ];
	}

	/**
	 * Seals server-verified claims for this request, exact file and actual user.
	 *
	 * Delivery calls this only after genuine grant-token verification. Browser
	 * arrays must never be forwarded to this internal factory. Groups, email,
	 * roles, address and referrer are derived independently on the server.
	 *
	 * @since 1.0.0
	 * @param int   $id Existing file ID.
	 * @param int   $user_id Actual authenticated user, or zero for a guest.
	 * @param array $claims Internal grant_id/bearer/passwords/terms/factor/form claims.
	 * @return array|WP_Error Opaque sealed context, or invalid identity/claim state.
	 */
	public static function vwv_context( $id, $user_id, array $claims = array() ) {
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
			$verified_email = VWV_Workflows::vwv_verified_email( $id, $user_id, $claims['grant_id'] );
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
			if ( ! self::vwv_grant_valid( $grant, $id, $user_id ) || ( $claims['bearer'] && 'bearer' !== $grant['mode'] ) ) {
				return self::vwv_deny( 'grant' );
			}
			$claims['grant_fingerprint'] = self::vwv_fingerprint( $grant );
			if ( '' === $claims['grant_fingerprint'] ) {
				return self::vwv_deny( 'grant' );
			}
		} elseif ( $claims['bearer'] ) {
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
	 * @param array $state Validated existing admission singleton candidate.
	 * @param int   $id Existing file ID.
	 * @param int   $user_id Actual authenticated user, or zero.
	 * @param array $context Optional sealed server proofs. Default no proofs.
	 * @return true|WP_Error Strict permission without any counter mutation.
	 */
	public static function vwv_check_state( array $state, $id, $user_id, array $context = array() ) {
		return self::vwv_evaluate( $state, $id, $user_id, $context, false, false, true );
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
	 * @param int $id File ID.
	 * @param int $user_id Actual viewer, or zero.
	 * @return array|WP_Error Access-filtered display data, or denied/unavailable.
	 */
	public static function vwv_public_record( $id, $user_id ) {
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
		$metadata = array();
		$fields   = $record['fields'] ?? array();
		if ( ! is_array( $fields ) ) {
			return self::vwv_deny( 'metadata' );
		}
		foreach ( $fields as $name => $field ) {
			if ( self::vwv_identifier( $name ) && is_array( $field ) && true === ( $field['public'] ?? false ) && ( is_string( $field['value'] ?? null ) || is_int( $field['value'] ?? null ) || is_bool( $field['value'] ?? null ) ) ) {
				$metadata[ $name ] = is_string( $field['value'] ) ? sanitize_text_field( $field['value'] ) : $field['value'];
			}
		}
		$current = $record['current'] ?? '';
		$url     = is_callable( array( 'VWV_Delivery', 'vwv_url' ) ) ? VWV_Delivery::vwv_url( $id ) : '';
		return array(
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
			static function ( $state ) use ( $id, $scope, $password, $subject, &$matched, &$proof, &$failure ) {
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
					if ( self::vwv_password_active( $entry, $uses ) && true === wp_check_password( $password, $entry['hash'] ) ) {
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
		return self::vwv_context( $id, $user_id, array_intersect_key( $claims, array_flip( array( 'grant_id', 'bearer', 'password_id', 'passwords', 'terms', 'factor', 'form' ) ) ) );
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
		$hash = wp_hash_password( $password );
		if ( ! is_string( $hash ) || true !== wp_check_password( $password, $hash ) ) {
			return self::vwv_invalid( 'password' );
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
					$key            = hash( 'sha256', $scope . ':password-total:' . $password_id );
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
					$key = hash( 'sha256', $scope . ':' . $quota['scope'] . ':' . $subject . ':' . $quota['period'] );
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
	 * @param array $state Exact validated admission candidate.
	 * @param int   $id File ID.
	 * @param int   $user_id Actual viewer.
	 * @param array $context Sealed proofs, or empty for none.
	 * @param bool  $metadata Whether only metadata discovery is requested.
	 * @param bool  $checkout Private checkout-only purpose; default false.
	 * @param bool  $entitlement_candidate Whether native observations must already be held.
	 * @return true|WP_Error Strict permission or the first denied requirement.
	 */
	private static function vwv_evaluate( array $state, $id, $user_id, array $context, $metadata, $checkout = false, $entitlement_candidate = false ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? '' ) ) {
			return self::vwv_deny( 'lifecycle' );
		}
		return self::vwv_rules( $state, $id, $user_id, $context, $metadata, $checkout, $entitlement_candidate, $record );
	}


	/**
	 * Applies the original common rules after an entry-specific lifecycle gate.
	 *
	 * The record is loaded internally by the calling Policy entry, never supplied
	 * as a public permission override. Native getter and hook behavior is retained.
	 *
	 * @since 1.0.0
	 * @param array $state Exact supplied Admission state.
	 * @param int   $id Actual file ID.
	 * @param int   $user_id Actual permission subject.
	 * @param array $context Original sealed proofs, or empty for none.
	 * @param bool  $metadata Whether metadata rules are requested.
	 * @param bool  $checkout Whether checkout rules are requested.
	 * @param bool  $entitlement_candidate Whether original observations are required.
	 * @param array $record Actual internally loaded native file record.
	 * @return true|WP_Error Original common permission result.
	 */
	private static function vwv_rules( array $state, $id, $user_id, array $context, $metadata, $checkout, $entitlement_candidate, array $record ) {
		$policies = self::vwv_policies( $state, $id );
		$claims   = self::vwv_open( $id, $user_id, $context );
		foreach ( array( $record, $policies, $claims ) as $value ) {
			if ( is_wp_error( $value ) ) {
				return $value;
			}
		}
		if ( '' !== $claims['grant_id'] ) {
			$grant = $state['grants'][ $claims['grant_id'] ] ?? null;
			if ( ! self::vwv_grant_valid( $grant, $id, $user_id ) || ! hash_equals( $claims['grant_fingerprint'], self::vwv_fingerprint( $grant ) ) ) {
				return self::vwv_deny( 'grant' );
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
			if ( ( 0 < $policy['starts'] && $now < $policy['starts'] ) || ( 0 < $policy['expires'] && $now >= $policy['expires'] ) ) {
				return self::vwv_deny( 'window' );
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
				if ( '' !== $policy[ $kind ] && ( ( $claims[ $kind ][ $scope ] ?? '' ) !== $policy[ $kind ] || ! is_callable( array( 'VWV_Workflows', 'vwv_verified_gate' ) ) || true !== VWV_Workflows::vwv_verified_gate( $kind, $id, $user_id, $policy[ $kind ], $claims['grant_id'] ) ) ) {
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
			$policies[ $scope ] = $policy;
		}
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
	 * @param mixed $grant Candidate grant value.
	 * @param int   $id Exact file ID.
	 * @param int   $user_id Actual user.
	 * @return bool Whether the stable grant remains valid now.
	 */
	private static function vwv_grant_valid( $grant, $id, $user_id ) {
		return is_array( $grant ) && self::vwv_rule( $grant ) && ( $grant['file'] ?? null ) === $id && is_int( $grant['user'] ?? null ) && 0 <= $grant['user'] && ( 0 === $grant['user'] || $user_id === $grant['user'] ) && false === ( $grant['revoked'] ?? null ) && is_int( $grant['expires'] ?? null ) && 0 <= $grant['expires'] && ( 0 === $grant['expires'] || time() < $grant['expires'] ) && is_int( $grant['starts'] ?? null ) && 0 <= $grant['starts'] && $grant['starts'] <= time() && is_int( $grant['max_uses'] ?? null ) && 0 <= $grant['max_uses'] && is_string( $grant['token_digest'] ?? null ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $grant['token_digest'] ) && is_string( $grant['password_id'] ?? null ) && ( '' === $grant['password_id'] || self::vwv_identifier( $grant['password_id'] ) ) && in_array( $grant['mode'] ?? null, array( 'bearer', 'recipient' ), true ) && ( 'recipient' !== $grant['mode'] || 0 < $user_id );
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
	 * Normalizes the actual peer address, including IPv4-mapped IPv6 peers.
	 *
	 * @since 1.0.0
	 * @param mixed $address Bare IPv4/IPv6 string.
	 * @return string|false Canonical peer, or invalid address.
	 */
	private static function vwv_address( $address ) {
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
		foreach ( $rows as $index => $row ) {
			$defaults = array(
				'scope'      => 'file',
				'subject'    => '',
				'count'      => 0,
				'bytes'      => 0,
				'period'     => 0,
				'concurrent' => 0,
			);
			if ( ! is_array( $row ) || array_diff( array_keys( $row ), array_keys( $defaults ) ) ) {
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
	private static function vwv_fingerprint( array $data ) {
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
	 * @return object|WP_Error Genuine bounded request-local scope.
	 */
	private static function vwv_bot_keep( array $opening, array $state, string $surface, array $source, array $selection, array $files, int $file, string $guest = '', int $deadline = 0 ): object {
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
		$subject = hash_hmac( 'sha256', maybe_serialize( array( $actor, $session, $guest, $surface, $file ) ), wp_salt( 'nonce' ) );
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
	 * @return object|WP_Error Genuine native binding or missing prerequisite.
	 */
	public static function vwv_bot_scope( int $file, string $version, string $member, array $sealed, array $selection ): object {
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
		if ( 'package' === $selection['kind'] ) {
			return '' === $version && '' === $member ? self::vwv_bot_package( $opening, $state, $file, $actor, $sealed, $selection, $record ) : self::vwv_bot_error( 'selection' );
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
			$grant    = $state['grants'][ $claims['grant_id'] ];
			$deadline = $grant['expires'];
			$guest    = 0 === $actor ? hash_hmac( 'sha256', $file . ':' . $claims['grant_id'] . ':' . $grant['token_digest'], wp_salt( 'nonce' ) ) : '';
		} elseif ( $selection['access'] ) {
			return self::vwv_bot_error( 'grant' );
		} elseif ( 0 === $actor ) {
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
}
