<?php
/**
 * Scoped verification, terms, second factors and reader digest workflows.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Persists proofs and workflow cursors through the shared admission boundary.
 *
 * @since 1.0.0
 */
final class VWV_Workflows {

	/**
	 * Builds a localized domain error without exposing secrets.
	 *
	 * @since 1.0.0
	 * @param string $code Machine-readable error suffix.
	 * @return WP_Error Safe workflow failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_workflow_' . $code, __( 'This verification or subscription operation is unavailable, invalid or expired.', 'vaultweave' ) );
	}

	/**
	 * Recognizes canonical configured requirement identifiers.
	 *
	 * @since 1.0.0
	 * @param mixed $id Candidate identifier.
	 * @return bool Whether the identifier is canonical.
	 */
	private static function vwv_identifier( $id ) {
		return is_string( $id ) && 1 === preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $id );
	}

	/**
	 * Authorizes a publisher, preserving the distinction from delivery access.
	 *
	 * @since 1.0.0
	 * @param int $file File ID.
	 * @return true|WP_Error Actual management permission.
	 */
	private static function vwv_manage( $file ) {
		if ( ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'scope' );
		}
		$record = VWV_Store::vwv_record( $file );
		$user   = get_current_user_id();
		if ( is_wp_error( $record ) || ! $user || ( ! user_can( $user, 'manage_vwv' ) && ( $record['owner'] !== $user || ! user_can( $user, 'manage_own_vwv' ) ) ) ) {
			return self::vwv_error( 'permission' );
		}
		return true;
	}

	/**
	 * Configures one file's workflow without changing its authoritative policy.
	 *
	 * Terms use text; form uses manual approval; factor uses email or totp.
	 * Main must separately set the same requirement ID in the policy layer.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $kind Terms, factor or form email gate.
	 * @param string $required Canonical requirement ID.
	 * @param array  $options Optional. Enabled/mode/manual/text/trust_seconds patch.
	 * @return array|WP_Error Saved requirement definition.
	 */
	public static function vwv_configure( $file, $kind, $required, array $options = array() ) {
		$permission = self::vwv_manage( $file );
		if ( is_wp_error( $permission ) ) {
			return $permission;
		}
		if ( ! in_array( $kind, array( 'terms', 'factor', 'form' ), true ) || ! self::vwv_identifier( $required ) || array_diff( array_keys( $options ), array( 'enabled', 'mode', 'manual', 'text', 'trust_seconds' ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$config = array_merge(
			array(
				'enabled'       => true,
				'mode'          => 'email',
				'manual'        => false,
				'text'          => '',
				'trust_seconds' => 'terms' === $kind ? DAY_IN_SECONDS : 900,
			),
			$options
		);
		if ( ! is_bool( $config['enabled'] ) || ! is_bool( $config['manual'] ) || ! in_array( $config['mode'], array( 'email', 'totp' ), true ) || ! is_string( $config['text'] ) || strlen( $config['text'] ) > 32768 || ! is_int( $config['trust_seconds'] ) || $config['trust_seconds'] < 60 || $config['trust_seconds'] > 30 * DAY_IN_SECONDS || ( 'factor' !== $kind && 'email' !== $config['mode'] ) || ( 'terms' === $kind && '' === trim( $config['text'] ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$config['text']     = wp_kses_post( $config['text'] );
		$config['id']       = $required;
		$config['revision'] = bin2hex( random_bytes( 16 ) );
		$result             = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $kind, $config ) {
				$requirements = VWV_Policy::vwv_requirements( $state, $file, $kind );
				if ( is_wp_error( $requirements ) ) {
					return $requirements;
				}
				foreach ( $requirements as $scope => $required ) {
					if ( $required === $config['id'] && 'file:' . $file !== $scope && ! current_user_can( 'manage_vwv' ) ) {
						return self::vwv_error( 'permission' );
					}
				}
				$state['workflows']['requirements'][ $file ][ $kind ][ $config['id'] ] = $config;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $config;
	}

	/**
	 * Resolves exact server scope and the active workflow requirement.
	 *
	 * A guest must already have a server-validated scoped private grant.
	 * This does not itself authorize payload or bypass any policy condition.
	 *
	 * @since 1.0.0
	 * @param array  $state Existing admission state.
	 * @param string $kind Requirement kind.
	 * @param int    $file File ID.
	 * @param int    $user Actual subject ID, or zero with a private grant.
	 * @param string $required Current configured requirement ID.
	 * @param string $grant Existing grant ID, or empty for an account subject.
	 * @return array|WP_Error Config and stable effective-scope fingerprint.
	 */
	private static function vwv_scope( array $state, $kind, $file, $user, $required, $grant ) {
		if ( ! is_int( $file ) || $file < 1 || ! is_int( $user ) || $user < 0 || ! is_string( $grant ) || ( '' !== $grant && ! self::vwv_identifier( $grant ) ) || ! in_array( $kind, array( 'terms', 'factor', 'form' ), true ) || ! self::vwv_identifier( $required ) || ( ! $user && '' === $grant ) ) {
			return self::vwv_error( 'scope' );
		}
		$config = $state['workflows']['requirements'][ $file ][ $kind ][ $required ] ?? null;
		if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) || ( $config['id'] ?? null ) !== $required ) {
			return self::vwv_error( 'disabled' );
		}
		$requirements = VWV_Policy::vwv_requirements( $state, $file, $kind );
		$fingerprint  = VWV_Policy::vwv_gate_fingerprint( $state, $file, $kind );
		if ( is_wp_error( $requirements ) || is_wp_error( $fingerprint ) || ! in_array( $required, $requirements, true ) ) {
			return self::vwv_error( 'revision' );
		}
		$grant_data = array();
		if ( '' !== $grant ) {
			$grant_data = $state['grants'][ $grant ] ?? null;
			if ( ! is_array( $grant_data ) || ( $grant_data['file'] ?? null ) !== $file || false !== ( $grant_data['revoked'] ?? null ) || ! is_int( $grant_data['user'] ?? null ) || ( $grant_data['user'] && $user !== $grant_data['user'] ) || ! is_int( $grant_data['expires'] ?? null ) || ( $grant_data['expires'] && $grant_data['expires'] <= time() ) ) {
				return self::vwv_error( 'grant' );
			}
		}
		$factor_revision       = 'factor' === $kind && 'totp' === $config['mode'] ? ( $state['workflows']['factors'][ $user ]['revision'] ?? '' ) : '';
		$stable_grant          = array_intersect_key( $grant_data, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
		$config['fingerprint'] = hash( 'sha256', wp_json_encode( array( $fingerprint, $config['revision'], $stable_grant, $factor_revision ) ) );
		return $config;
	}

	/**
	 * Constructs a stable file/user/requirement/grant proof identity.
	 *
	 * @since 1.0.0
	 * @param string $kind Gate kind.
	 * @param int    $file File ID.
	 * @param int    $user Subject ID.
	 * @param string $required Requirement ID.
	 * @param string $grant Grant ID.
	 * @return string Opaque internal lookup key.
	 */
	private static function vwv_key( $kind, $file, $user, $required, $grant ) {
		return hash( 'sha256', wp_json_encode( array( $kind, $file, $user, $required, $grant ) ) );
	}

	/**
	 * Adds a scoped proof only inside an authorized successful CAS transition.
	 *
	 * @since 1.0.0
	 * @param array  $state Candidate state.
	 * @param array  $subject File/user/required/grant/kind values.
	 * @param array  $config Current validated workflow definition.
	 * @param string $email Optional. Server-verified matching email. Default empty.
	 * @return array Candidate state with a time-bounded proof.
	 */
	private static function vwv_prove( array $state, array $subject, array $config, $email = '' ) {
		$key                                  = self::vwv_key( $subject['kind'], $subject['file'], $subject['user'], $subject['required'], $subject['grant'] );
		$state['workflows']['proofs'][ $key ] = array_merge(
			array_intersect_key( $subject, array_flip( array( 'kind', 'file', 'user', 'required', 'grant' ) ) ),
			array(
				'fingerprint' => $config['fingerprint'],
				'accepted'    => time(),
				'expires'     => time() + $config['trust_seconds'],
				'email'       => $email,
			)
		);
		return $state;
	}

	/**
	 * Checks a server-persisted proof for the sealed policy evaluator.
	 *
	 * @since 1.0.0
	 * @param string $kind Terms, factor or form.
	 * @param int    $file File ID.
	 * @param int    $user Server subject ID.
	 * @param string $required Required revision identifier.
	 * @param string $grant Server-validated grant ID.
	 * @return bool Strict current scoped proof result.
	 */
	public static function vwv_verified_gate( $kind, $file, $user, $required, $grant ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return false;
		}
		$config = self::vwv_scope( $state, $kind, $file, $user, $required, $grant );
		if ( is_wp_error( $config ) ) {
			return false;
		}
		$key   = self::vwv_key( $kind, $file, $user, $required, $grant );
		$proof = $state['workflows']['proofs'][ $key ] ?? null;
		if ( is_array( $proof ) && $user && '' !== ( $proof['email'] ?? '' ) ) {
			$account = get_userdata( $user );
			if ( ! $account || strtolower( $account->user_email ) !== $proof['email'] ) {
				return false;
			}
		}
		return is_array( $proof ) && is_int( $proof['expires'] ?? null ) && $proof['expires'] > time() && is_string( $proof['fingerprint'] ?? null ) && hash_equals( $config['fingerprint'], $proof['fingerprint'] );
	}

	/**
	 * Returns only a currently verified matching email for the exact scope.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param int    $user Subject ID.
	 * @param string $grant Server-validated grant ID.
	 * @return string Verified email, or empty when unverified or changed.
	 */
	public static function vwv_verified_email( $file, $user, $grant ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return '';
		}
		$requirements = VWV_Policy::vwv_requirements( $state, $file, 'form' );
		if ( is_wp_error( $requirements ) ) {
			return '';
		}
		foreach ( array_unique( $requirements ) as $required ) {
			if ( ! self::vwv_verified_gate( 'form', $file, $user, $required, $grant ) ) {
				continue;
			}
			$key   = self::vwv_key( 'form', $file, $user, $required, $grant );
			$email = $state['workflows']['proofs'][ $key ]['email'] ?? '';
			$actor = $user ? get_userdata( $user ) : false;
			if ( is_string( $email ) && is_email( $email ) && ( ! $user || ( $actor && strtolower( $actor->user_email ) === $email ) ) ) {
				return $email;
			}
		}
		return '';
	}

	/**
	 * Accepts the actual current terms revision without bypassing other gates.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $required Current terms requirement ID.
	 * @param string $grant Optional. Scoped private grant. Default empty.
	 * @return true|WP_Error Recorded current acceptance or error.
	 */
	public static function vwv_accept_terms( $file, $required, $grant = '' ) {
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $required, $grant, $user ) {
				$config = self::vwv_scope( $state, 'terms', $file, $user, $required, $grant );
				if ( is_wp_error( $config ) ) {
					return $config;
				}
				return self::vwv_prove(
					$state,
					array(
						'kind'     => 'terms',
						'file'     => $file,
						'user'     => $user,
						'required' => $required,
						'grant'    => $grant,
					),
					$config
				);
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Derives an email code from an opaque reference and the private site key.
	 *
	 * @since 1.0.0
	 * @param string $id Random challenge ID.
	 * @return string Six-digit code; never persisted in jobs or logs.
	 */
	private static function vwv_code( $id ) {
		return str_pad( (string) ( hexdec( substr( hash_hmac( 'sha256', 'email:' . $id, wp_salt( 'auth' ) ), 0, 8 ) ) % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Hashes exact secrets using the private site key.
	 *
	 * @since 1.0.0
	 * @param string $secret Exact secret.
	 * @return string Secret digest.
	 */
	private static function vwv_digest( $secret ) {
		return hash_hmac( 'sha256', $secret, wp_salt( 'auth' ) );
	}

	/**
	 * Requests scoped email verification or an email second factor.
	 *
	 * Account addresses derive from WordPress; guests use an explicit submitted
	 * email and an existing private grant. Verification never trusts that claim.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $required Form/factor requirement ID.
	 * @param string $grant Optional. Existing grant ID. Default empty.
	 * @param string $email Optional. Guest-only submitted email. Default empty.
	 * @param string $kind Optional. Form email gate or factor. Default form.
	 * @return array|WP_Error Opaque challenge/job IDs; no usable unverified proof.
	 */
	public static function vwv_email_request( $file, $required, $grant = '', $email = '', $kind = 'form' ) {
		$user = get_current_user_id();
		if ( ! in_array( $kind, array( 'form', 'factor' ), true ) || ! is_string( $email ) ) {
			return self::vwv_error( 'email' );
		}
		$account = $user ? get_userdata( $user ) : false;
		$email   = $account ? strtolower( $account->user_email ) : strtolower( $email );
		if ( 'factor' === $kind && ! $user ) {
			$email = self::vwv_verified_email( $file, $user, $grant );
		}
		if ( ! is_email( $email ) || strlen( $email ) > 254 ) {
			return self::vwv_error( 'email' );
		}
		$id     = bin2hex( random_bytes( 16 ) );
		$hash   = self::vwv_digest( self::vwv_code( $id ) );
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $required, $grant, $kind, $user, $email, $id, $hash ) {
				$config = self::vwv_scope( $state, $kind, $file, $user, $required, $grant );
				if ( is_wp_error( $config ) || 'email' !== ( $config['mode'] ?? '' ) ) {
					return self::vwv_error( 'disabled' );
				}
				$key  = self::vwv_key( $kind, $file, $user, $required, $grant );
				$rate = $state['workflows']['rates'][ $key ] ?? array(
					'started' => time(),
					'count'   => 0,
				);
				if ( time() - $rate['started'] >= 900 ) {
					$rate = array(
						'started' => time(),
						'count'   => 0,
					);
				}
				if ( $rate['count'] >= 5 ) {
					return self::vwv_error( 'rate' );
				}
				foreach ( $state['workflows']['challenges'] ?? array() as $previous => $challenge ) {
					if ( ( $challenge['key'] ?? '' ) === $key ) {
						unset( $state['workflows']['challenges'][ $previous ] );
					}
				}
				++$rate['count'];
				$state['workflows']['rates'][ $key ]     = $rate;
				$state['workflows']['challenges'][ $id ] = array(
					'key'         => $key,
					'kind'        => $kind,
					'file'        => $file,
					'user'        => $user,
					'required'    => $required,
					'grant'       => $grant,
					'email'       => $email,
					'hash'        => $hash,
					'fingerprint' => $config['fingerprint'],
					'expires'     => time() + 600,
					'attempts'    => 0,
					'verified'    => false,
					'approved'    => ! $config['manual'],
					'declined'    => false,
					'resends'     => 0,
					'last_mail'   => time(),
				);
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_queue_challenge( $id );
	}

	/**
	 * Enqueues a reference-only mail job and reports its actual persistence.
	 *
	 * @since 1.0.0
	 * @param string $id Existing opaque challenge ID.
	 * @return array|WP_Error Challenge and durable job identifiers.
	 */
	public static function vwv_queue_challenge( $id ) {
		if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) ) {
			return self::vwv_error( 'challenge' );
		}
		$state     = VWV_Admission::vwv_read();
		$challenge = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $id ] ?? null );
		if ( ! is_array( $challenge ) || $challenge['expires'] <= time() || $challenge['verified'] || $challenge['declined'] ) {
			return self::vwv_error( 'challenge' );
		}
		$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $challenge['user'], $challenge['required'], $challenge['grant'] );
		if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
			return self::vwv_error( 'disabled' );
		}
		$job = VWV_Store::vwv_job(
			'workflow_email',
			array(
				'challenge' => $id,
				'resend'    => $challenge['resends'],
			),
			$id . ':' . $challenge['resends']
		);
		return is_wp_error( $job ) ? $job : array(
			'challenge' => $id,
			'job'       => $job,
		);
	}

	/**
	 * Resends a challenge with bounded cooldown and no duplicate grant.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque challenge ID.
	 * @return array|WP_Error Actual new mail job or throttled/invalid result.
	 */
	public static function vwv_resend( $id ) {
		if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) ) {
			return self::vwv_error( 'challenge' );
		}
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $user ) {
				$challenge = $state['workflows']['challenges'][ $id ] ?? null;
				if ( ! is_array( $challenge ) || $challenge['user'] !== $user || $challenge['verified'] || $challenge['declined'] || $challenge['expires'] <= time() || $challenge['last_mail'] > time() - 60 || $challenge['resends'] >= 3 ) {
					return self::vwv_error( 'resend' );
				}
				++$challenge['resends'];
				$challenge['last_mail']                  = time();
				$state['workflows']['challenges'][ $id ] = $challenge;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_queue_challenge( $id );
	}

	/**
	 * Atomically consumes a correct email code or persists a failed attempt.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque challenge ID.
	 * @param string $code Exact six-digit submitted code.
	 * @return string|WP_Error Verified, pending_approval, or failure.
	 */
	public static function vwv_confirm_email( $id, $code ) {
		if ( ! is_string( $id ) || ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/D', $code ) ) {
			return self::vwv_error( 'code' );
		}
		$user   = get_current_user_id();
		$digest = self::vwv_digest( $code );
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $user, $digest ) {
				$challenge = $state['workflows']['challenges'][ $id ] ?? null;
				if ( ! is_array( $challenge ) || $user !== $challenge['user'] || $challenge['verified'] || $challenge['declined'] || $challenge['expires'] <= time() || $challenge['attempts'] >= 5 ) {
					return self::vwv_error( 'challenge' );
				}
				$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $user, $challenge['required'], $challenge['grant'] );
				if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
					return self::vwv_error( 'revision' );
				}
				$account = $user ? get_userdata( $user ) : false;
				if ( $user && ( ! $account || strtolower( $account->user_email ) !== $challenge['email'] ) ) {
					return self::vwv_error( 'identity' );
				}
				++$challenge['attempts'];
				$challenge['verified'] = hash_equals( $challenge['hash'], $digest );
				if ( $challenge['verified'] ) {
					$challenge['verified_at'] = time();
				}
				$state['workflows']['challenges'][ $id ] = $challenge;
				if ( $challenge['verified'] && $challenge['approved'] ) {
					$state = self::vwv_prove( $state, $challenge, $config, $challenge['email'] );
				}
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$challenge = $result['workflows']['challenges'][ $id ];
		return $challenge['verified'] ? ( $challenge['approved'] ? 'verified' : 'pending_approval' ) : self::vwv_error( 'code' );
	}

	/**
	 * Approves or declines an existing verified request for an owned file.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $id Opaque challenge ID.
	 * @param bool   $approve Explicit approval or decline.
	 * @return true|WP_Error Recorded decision, without automatic payload bypass.
	 */
	public static function vwv_approve( $file, $id, $approve ) {
		$permission = self::vwv_manage( $file );
		if ( is_wp_error( $permission ) || ! is_bool( $approve ) || ! is_string( $id ) ) {
			return self::vwv_error( 'permission' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $id, $approve ) {
				$challenge = $state['workflows']['challenges'][ $id ] ?? null;
				if ( ! is_array( $challenge ) || $file !== $challenge['file'] || ! $challenge['verified'] || ( $challenge['verified_at'] ?? 0 ) <= time() - 7 * DAY_IN_SECONDS ) {
					return self::vwv_error( 'approval' );
				}
				$config = self::vwv_scope( $state, $challenge['kind'], $file, $challenge['user'], $challenge['required'], $challenge['grant'] );
				if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
					return self::vwv_error( 'revision' );
				}
				if ( $challenge['approved'] === $approve && $challenge['declined'] !== $approve ) {
					return $state;
				}
				$challenge['approved'] = $approve;
				$challenge['declined'] = ! $approve;
				unset( $state['workflows']['proofs'][ $challenge['key'] ] );
				if ( $approve ) {
					$state = self::vwv_prove( $state, $challenge, $config, $challenge['email'] );
				}
				$state['workflows']['challenges'][ $id ] = $challenge;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Exports authorized email request status without codes, hashes or grants.
	 *
	 * @since 1.0.0
	 * @param int $file File ID.
	 * @return array|WP_Error Safe request rows for publisher CSV formatting.
	 */
	public static function vwv_email_export( $file ) {
		$permission = self::vwv_manage( $file );
		$state      = VWV_Admission::vwv_read();
		if ( is_wp_error( $permission ) || is_wp_error( $state ) ) {
			return self::vwv_error( 'permission' );
		}
		$rows = array();
		foreach ( $state['workflows']['challenges'] ?? array() as $challenge ) {
			if ( $file === $challenge['file'] && 'form' === $challenge['kind'] ) {
				$rows[] = array(
					'email'    => $challenge['email'],
					'verified' => $challenge['verified'],
					'approved' => $challenge['approved'],
					'declined' => $challenge['declined'],
				);
			}
		}
		return $rows;
	}

	/**
	 * Allows secret material only to the real local mail executor.
	 *
	 * @since 1.0.0
	 * @return bool Whether this is an administrator, cron or CLI context.
	 */
	private static function vwv_executor() {
		return current_user_can( 'manage_vwv' ) || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Resolves an opaque challenge job into its current private mail payload.
	 *
	 * @since 1.0.0
	 * @param string $id Challenge ID from an internal durable job.
	 * @param int    $resend Optional. Exact persisted job resend counter. Default zero.
	 * @return array|WP_Error Current recipient/code, never an assertion of send.
	 */
	public static function vwv_mail_payload( $id, $resend = 0 ) {
		if ( ! self::vwv_executor() || ! is_string( $id ) || ! is_int( $resend ) ) {
			return self::vwv_error( 'permission' );
		}
		$state     = VWV_Admission::vwv_read();
		$challenge = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $id ] ?? null );
		if ( ! is_array( $challenge ) || $challenge['resends'] !== $resend || $challenge['expires'] <= time() || $challenge['attempts'] >= 5 || $challenge['verified'] || $challenge['declined'] ) {
			return self::vwv_error( 'challenge' );
		}
		$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $challenge['user'], $challenge['required'], $challenge['grant'] );
		if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
			return self::vwv_error( 'disabled' );
		}
		$account = $challenge['user'] ? get_userdata( $challenge['user'] ) : false;
		if ( $challenge['user'] && ( ! $account || strtolower( $account->user_email ) !== $challenge['email'] ) ) {
			return self::vwv_error( 'identity' );
		}
		return array(
			'recipient' => $challenge['email'],
			'code'      => self::vwv_code( $id ),
			'expires'   => $challenge['expires'],
		);
	}

	/**
	 * Encrypts or authenticates a TOTP seed using the private site key.
	 *
	 * TOTP seeds must be recoverable for HMAC verification; recovery codes and
	 * one-time email secrets are hashed. Seeds use authenticated AES-256-GCM.
	 *
	 * @since 1.0.0
	 * @param string $value Plain seed or hexadecimal encrypted envelope.
	 * @param bool   $decrypt Optional. Decrypt instead of encrypt. Default false.
	 * @return string|WP_Error Encrypted envelope/plain seed or dependency error.
	 */
	private static function vwv_seed( $value, $decrypt = false ) {
		if ( ! function_exists( 'openssl_encrypt' ) || ! function_exists( 'openssl_decrypt' ) || ! in_array( 'aes-256-gcm', openssl_get_cipher_methods(), true ) ) {
			return self::vwv_error( 'crypto' );
		}
		$key = hash( 'sha256', wp_salt( 'auth' ), true );
		if ( $decrypt ) {
			if ( ! is_string( $value ) || ! preg_match( '/^[a-f0-9]{96}$/D', $value ) ) {
				return self::vwv_error( 'crypto' );
			}
			$bytes = hex2bin( $value );
			if ( ! is_string( $bytes ) || strlen( $bytes ) < 29 ) {
				return self::vwv_error( 'crypto' );
			}
			$plain = openssl_decrypt( substr( $bytes, 28 ), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr( $bytes, 0, 12 ), substr( $bytes, 12, 16 ), 'vaultweave-totp' );
			return is_string( $plain ) && 20 === strlen( $plain ) ? $plain : self::vwv_error( 'crypto' );
		}
		$nonce  = random_bytes( 12 );
		$tag    = '';
		$cipher = openssl_encrypt( $value, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, 'vaultweave-totp' );
		return is_string( $cipher ) ? bin2hex( $nonce . $tag . $cipher ) : self::vwv_error( 'crypto' );
	}

	/**
	 * Encodes a raw TOTP seed for standard authenticator enrollment.
	 *
	 * @since 1.0.0
	 * @param string $seed Twenty random bytes.
	 * @return string Standard base32 secret.
	 */
	private static function vwv_base32( $seed ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits     = '';
		$result   = '';
		foreach ( str_split( $seed ) as $byte ) {
			$bits .= str_pad( decbin( ord( $byte ) ), 8, '0', STR_PAD_LEFT );
		}
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$result .= $alphabet[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $result;
	}

	/**
	 * Computes an RFC6238 six-digit SHA1 TOTP for a known counter.
	 *
	 * @since 1.0.0
	 * @param string $seed Raw secret bytes.
	 * @param int    $counter Thirty-second counter.
	 * @return string Six-digit code.
	 */
	private static function vwv_totp( $seed, $counter ) {
		$binary = pack( 'N2', intdiv( $counter, 4294967296 ), $counter % 4294967296 );
		$hash   = hash_hmac( 'sha1', $binary, $seed, true );
		$offset = ord( $hash[19] ) & 15;
		$number = unpack( 'Nvalue', substr( $hash, $offset, 4 ) );
		return str_pad( (string) ( ( $number['value'] & 2147483647 ) % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Begins account-owned TOTP enrollment and returns secrets exactly once.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Base32 seed/recovery codes and enrollment expiry.
	 */
	public static function vwv_totp_begin() {
		$user = get_current_user_id();
		if ( ! $user || ! get_userdata( $user ) ) {
			return self::vwv_error( 'identity' );
		}
		$seed      = random_bytes( 20 );
		$encrypted = self::vwv_seed( $seed );
		if ( is_wp_error( $encrypted ) ) {
			return $encrypted;
		}
		$codes  = array();
		$hashes = array();
		for ( $i = 0; $i < 8; ++$i ) {
			$codes[]  = bin2hex( random_bytes( 8 ) );
			$hashes[] = self::vwv_digest( $codes[ $i ] );
		}
		$pending = array(
			'seed'     => $encrypted,
			'recovery' => $hashes,
			'expires'  => time() + 600,
			'attempts' => 0,
		);
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $user, $pending ) {
				$active = $state['workflows']['factors'][ $user ] ?? array();
				if ( isset( $active['seed'] ) && ( $active['verified_at'] ?? 0 ) < time() - 300 ) {
					return self::vwv_error( 'reauthenticate' );
				}
				$state['workflows']['factors'][ $user ]['pending'] = $pending;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'secret'   => self::vwv_base32( $seed ),
			'recovery' => $codes,
			'expires'  => $pending['expires'],
		);
	}

	/**
	 * Finds one fresh TOTP counter within one adjacent time step.
	 *
	 * @since 1.0.0
	 * @param string $seed Raw seed.
	 * @param string $code Submitted code.
	 * @param int    $last Highest previously consumed counter.
	 * @return int Matching counter, or minus one.
	 */
	private static function vwv_totp_counter( $seed, $code, $last ) {
		$now = intdiv( time(), 30 );
		for ( $counter = $now - 1; $counter <= $now + 1; ++$counter ) {
			if ( $counter > $last && hash_equals( self::vwv_totp( $seed, $counter ), $code ) ) {
				return $counter;
			}
		}
		return -1;
	}

	/**
	 * Confirms the pending seed before replacing an active authenticator.
	 *
	 * @since 1.0.0
	 * @param string $code Current six-digit TOTP.
	 * @return true|WP_Error Activated enrollment or persisted attempt failure.
	 */
	public static function vwv_totp_activate( $code ) {
		if ( ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/D', $code ) || ! get_current_user_id() ) {
			return self::vwv_error( 'code' );
		}
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $user, $code ) {
				$pending = $state['workflows']['factors'][ $user ]['pending'] ?? null;
				if ( ! is_array( $pending ) || $pending['expires'] <= time() || $pending['attempts'] >= 5 ) {
					return self::vwv_error( 'enrollment' );
				}
				$seed = self::vwv_seed( $pending['seed'], true );
				if ( is_wp_error( $seed ) ) {
					return $seed;
				}
				$counter = self::vwv_totp_counter( $seed, $code, -1 );
				++$pending['attempts'];
				if ( $counter >= 0 ) {
					$state['workflows']['factors'][ $user ] = array(
						'seed'         => $pending['seed'],
						'recovery'     => $pending['recovery'],
						'last_counter' => $counter,
						'revision'     => hash( 'sha256', $pending['seed'] ),
						'attempts'     => 0,
						'window'       => time(),
					);
				} else {
					$state['workflows']['factors'][ $user ]['pending'] = $pending;
				}
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : ( isset( $result['workflows']['factors'][ $user ]['pending'] ) ? self::vwv_error( 'code' ) : true );
	}

	/**
	 * Consumes a fresh TOTP or one recovery code for one exact requirement.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $required Factor requirement ID.
	 * @param string $code Exact TOTP/recovery code.
	 * @param string $grant Optional. Scoped grant. Default empty.
	 * @param bool   $recovery Optional. Use recovery code. Default false.
	 * @return true|WP_Error Scoped trusted proof or persisted failure.
	 */
	public static function vwv_factor_verify( $file, $required, $code, $grant = '', $recovery = false ) {
		$user = get_current_user_id();
		if ( ! $user || ! is_string( $code ) || ! is_bool( $recovery ) || ! preg_match( $recovery ? '/^[a-f0-9]{16}$/D' : '/^[0-9]{6}$/D', $code ) ) {
			return self::vwv_error( 'code' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $required, $code, $grant, $recovery, $user ) {
				$config = self::vwv_scope( $state, 'factor', $file, $user, $required, $grant );
				$factor = $state['workflows']['factors'][ $user ] ?? null;
				if ( is_wp_error( $config ) || 'totp' !== $config['mode'] || ! is_array( $factor ) || ! isset( $factor['seed'], $factor['window'], $factor['last_counter'] ) ) {
					return self::vwv_error( 'factor' );
				}
				if ( time() - $factor['window'] >= 900 ) {
					$factor['attempts'] = 0;
					$factor['window']   = time();
				}
				if ( $factor['attempts'] >= 5 ) {
					return self::vwv_error( 'locked' );
				}
				$valid = false;
				if ( $recovery ) {
					$digest = self::vwv_digest( $code );
					foreach ( $factor['recovery'] as $index => $hash ) {
						if ( hash_equals( $hash, $digest ) ) {
							unset( $factor['recovery'][ $index ] );
							$valid = true;
							break;
						}
					}
				} else {
					$seed = self::vwv_seed( $factor['seed'], true );
					if ( is_wp_error( $seed ) ) {
						return $seed;
					}
					$counter = self::vwv_totp_counter( $seed, $code, $factor['last_counter'] );
					if ( $counter >= 0 ) {
						$factor['last_counter'] = $counter;
						$valid                  = true;
					}
				}
				$factor['attempts'] = $valid ? 0 : $factor['attempts'] + 1;
				if ( $valid ) {
					$factor['verified_at'] = time();
				}
				$factor['last_valid']                   = $valid;
				$state['workflows']['factors'][ $user ] = $factor;
				if ( $valid ) {
					$state = self::vwv_prove(
						$state,
						array(
							'kind'     => 'factor',
							'file'     => $file,
							'user'     => $user,
							'required' => $required,
							'grant'    => $grant,
						),
						$config
					);
				}
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : ( true === $result['workflows']['factors'][ $user ]['last_valid'] ? true : self::vwv_error( 'code' ) );
	}

	/**
	 * Requests reader-owned file/category subscription with double opt-in.
	 *
	 * @since 1.0.0
	 * @param string $kind File or category.
	 * @param int    $target Existing resource ID.
	 * @param string $frequency Optional. Daily or weekly. Default daily.
	 * @return array|WP_Error Opaque confirmation reference and persisted job ID.
	 */
	public static function vwv_subscribe( $kind, $target, $frequency = 'daily' ) {
		$user    = get_current_user_id();
		$account = $user ? get_userdata( $user ) : false;
		if ( ! $account || ! is_email( $account->user_email ) || ! is_int( $target ) || $target < 1 || ! in_array( $kind, array( 'file', 'category' ), true ) || ! in_array( $frequency, array( 'daily', 'weekly' ), true ) ) {
			return self::vwv_error( 'subscription' );
		}
		if ( 'file' === $kind ) {
			if ( ! VWV_Policy::vwv_visible( $target, $user ) ) {
				return self::vwv_error( 'permission' );
			}
		} else {
			$term = get_term( $target, 'vwv_category' );
			if ( ! $term || is_wp_error( $term ) ) {
				return self::vwv_error( 'subscription' );
			}
		}
		$id       = hash( 'sha256', $user . ':' . $kind . ':' . $target );
		$revision = bin2hex( random_bytes( 16 ) );
		$email    = strtolower( $account->user_email );
		$result   = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $user, $kind, $target, $frequency, $revision, $email ) {
				$existing = $state['workflows']['subscriptions'][ $id ] ?? null;
				if ( is_array( $existing ) && $existing['email'] === $email && 'active' === $existing['status'] ) {
					$existing['frequency']                      = $frequency;
					$state['workflows']['subscriptions'][ $id ] = $existing;
					return $state;
				}
				if ( is_array( $existing ) && $existing['email'] === $email && 'pending' === $existing['status'] && $existing['expires'] > time() && $existing['attempts'] < 5 ) {
					$state['workflows']['subscriptions'][ $id ]['frequency'] = $frequency;
					return $state;
				}
				$rate = $state['workflows']['subscription_rates'][ $id ] ?? array(
					'started' => time(),
					'count'   => 0,
				);
				if ( time() - $rate['started'] >= 900 ) {
					$rate = array(
						'started' => time(),
						'count'   => 0,
					);
				}
				if ( $rate['count'] >= 5 || ( is_array( $existing ) && 'pending' === $existing['status'] && $existing['attempts'] >= 5 && time() - ( $existing['expires'] - DAY_IN_SECONDS ) < 900 ) ) {
					return self::vwv_error( 'rate' );
				}
				++$rate['count'];
				$state['workflows']['subscription_rates'][ $id ] = $rate;
				$state['workflows']['subscriptions'][ $id ]      = array(
					'user'      => $user,
					'kind'      => $kind,
					'target'    => $target,
					'frequency' => $frequency,
					'email'     => $email,
					'revision'  => $revision,
					'hash'      => self::vwv_digest( self::vwv_code( $revision ) ),
					'expires'   => time() + DAY_IN_SECONDS,
					'attempts'  => 0,
					'status'    => 'pending',
					'cursor'    => $state['workflows']['sequence'] ?? 0,
					'next_due'  => time() + ( 'daily' === $frequency ? DAY_IN_SECONDS : 7 * DAY_IN_SECONDS ),
				);
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$subscription = $result['workflows']['subscriptions'][ $id ];
		if ( 'active' === $subscription['status'] ) {
			return array(
				'subscription' => $id,
				'status'       => 'active',
				'job'          => 0,
			);
		}
		$job = VWV_Store::vwv_job(
			'subscription_confirm',
			array(
				'subscription' => $id,
				'revision'     => $subscription['revision'],
			),
			$id . ':' . $subscription['revision']
		);
		return is_wp_error( $job ) ? $job : array(
			'subscription' => $id,
			'status'       => 'pending',
			'job'          => $job,
		);
	}

	/**
	 * Confirms only the current account's subscription and one-time code.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque subscription ID.
	 * @param string $code Six-digit confirmation code.
	 * @return true|WP_Error Active subscription or persisted attempt failure.
	 */
	public static function vwv_confirm_subscription( $id, $code ) {
		if ( ! is_string( $id ) || ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/D', $code ) ) {
			return self::vwv_error( 'code' );
		}
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $code, $user ) {
				$sub     = $state['workflows']['subscriptions'][ $id ] ?? null;
				$account = $user ? get_userdata( $user ) : false;
				if ( ! is_array( $sub ) || ! $account || $user !== $sub['user'] || strtolower( $account->user_email ) !== $sub['email'] || 'pending' !== $sub['status'] || $sub['expires'] <= time() || $sub['attempts'] >= 5 ) {
					return self::vwv_error( 'subscription' );
				}
				++$sub['attempts'];
				if ( hash_equals( $sub['hash'], self::vwv_digest( $code ) ) ) {
					$sub['status'] = 'active';
				}
				$state['workflows']['subscriptions'][ $id ] = $sub;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : ( 'active' === $result['workflows']['subscriptions'][ $id ]['status'] ? true : self::vwv_error( 'code' ) );
	}

	/**
	 * Resolves confirmation or digest data for the private mail executor.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque subscription ID.
	 * @param string $revision Exact revision from the persisted job.
	 * @param string $operation Optional. Exact digest operation, empty for confirmation.
	 * @return array|WP_Error Actual current safe recipient/data, never send success.
	 */
	public static function vwv_subscription_payload( $id, $revision, $operation = '' ) {
		if ( ! self::vwv_executor() || ! is_string( $id ) || ! is_string( $revision ) || ! is_string( $operation ) ) {
			return self::vwv_error( 'permission' );
		}
		$state   = VWV_Admission::vwv_read();
		$sub     = is_wp_error( $state ) ? null : ( $state['workflows']['subscriptions'][ $id ] ?? null );
		$account = is_array( $sub ) ? get_userdata( $sub['user'] ) : false;
		if ( ! $account || strtolower( $account->user_email ) !== $sub['email'] || $sub['revision'] !== $revision || ! in_array( $sub['status'], array( 'pending', 'active' ), true ) ) {
			return self::vwv_error( 'subscription' );
		}
		$data = array(
			'recipient'   => $sub['email'],
			'revision'    => $sub['revision'],
			'unsubscribe' => hash_hmac( 'sha256', 'unsubscribe:' . $id . ':' . $sub['revision'], wp_salt( 'auth' ) ),
		);
		if ( 'pending' === $sub['status'] ) {
			if ( '' !== $operation || $sub['expires'] <= time() || $sub['attempts'] >= 5 ) {
				return self::vwv_error( 'expired' );
			}
			$data['code'] = self::vwv_code( $sub['revision'] );
		} else {
			if ( '' === $operation || ( $sub['digest']['id'] ?? '' ) !== $operation || ( $sub['digest']['revision'] ?? '' ) !== $revision ) {
				return self::vwv_error( 'completion' );
			}
			$data['files'] = array();
			foreach ( $sub['digest']['files'] ?? array() as $file ) {
				if ( VWV_Policy::vwv_visible( $file, $sub['user'] ) && true === VWV_Policy::vwv_check( $file, $sub['user'] ) ) {
					$public = VWV_Policy::vwv_public_record( $file, $sub['user'] );
					if ( ! is_wp_error( $public ) ) {
						$data['files'][] = $public;
					}
				}
			}
		}
		return $data;
	}

	/**
	 * Unsubscribes the owner or a current one-click opaque email token.
	 *
	 * @since 1.0.0
	 * @param string $id Subscription ID.
	 * @param string $token Optional. Exact one-click token. Default empty.
	 * @return true|WP_Error Recorded opt-out; no pending digest remains valid.
	 */
	public static function vwv_unsubscribe( $id, $token = '' ) {
		if ( ! is_string( $id ) || ! is_string( $token ) ) {
			return self::vwv_error( 'subscription' );
		}
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $token, $user ) {
				$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
				if ( ! is_array( $sub ) || ( $user !== $sub['user'] && ! hash_equals( hash_hmac( 'sha256', 'unsubscribe:' . $id . ':' . $sub['revision'], wp_salt( 'auth' ) ), $token ) ) ) {
					return self::vwv_error( 'permission' );
				}
				$sub['status'] = 'unsubscribed';
				unset( $sub['digest'] );
				$state['workflows']['subscriptions'][ $id ] = $sub;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Records one actual newly published protected file transition once.
	 *
	 * @since 1.0.0
	 * @param int $file Existing protected file ID.
	 * @return int|WP_Error Actual event sequence, reused on republish/import retry.
	 */
	public static function vwv_new_file_event( $file ) {
		$record     = VWV_Store::vwv_record( $file );
		$permission = self::vwv_manage( $file );
		if ( is_wp_error( $record ) || ( is_wp_error( $permission ) && ! self::vwv_executor() ) || 'protected' !== ( $record['status'] ?? '' ) ) {
			return self::vwv_error( 'event' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file ) {
				if ( isset( $state['workflows']['events'][ $file ] ) ) {
					return $state;
				}
				$sequence = $state['workflows']['sequence'] ?? 0;
				if ( ! is_int( $sequence ) || $sequence < 0 || $sequence >= PHP_INT_MAX - 1 ) {
					return self::vwv_error( 'cursor' );
				}
				++$sequence;
				$state['workflows']['sequence']        = $sequence;
				$state['workflows']['events'][ $file ] = array(
					'file'     => $file,
					'sequence' => $sequence,
					'created'  => time(),
				);
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['workflows']['events'][ $file ]['sequence'];
	}

	/**
	 * Queues due reader digests from actual events, with quiet empty intervals.
	 *
	 * Pending cursors advance only after the real executor acknowledges success.
	 * Existing pending operations reuse the same durable job key on retry.
	 *
	 * @since 1.0.0
	 * @param array $ids Explicit subscription IDs, at most100 per scheduler batch.
	 * @return array|WP_Error Actual subscription-to-job IDs; empty means quiet.
	 */
	public static function vwv_digest_jobs( array $ids ) {
		if ( ! self::vwv_executor() || count( $ids ) > 100 ) {
			return self::vwv_error( 'permission' );
		}
		$jobs = array();
		foreach ( $ids as $id ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $id ) ) {
				return self::vwv_error( 'subscription' );
			}
			$operation = bin2hex( random_bytes( 16 ) );
			$result    = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $operation ) {
					$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
					if ( ! is_array( $sub ) || 'active' !== $sub['status'] || isset( $sub['digest'] ) || $sub['next_due'] > time() ) {
						return $state;
					}
					$files   = array();
					$cursor  = $sub['cursor'];
					$scanned = 0;
					foreach ( $state['workflows']['events'] ?? array() as $event ) {
						if ( $event['sequence'] <= $sub['cursor'] ) {
							continue;
						}
						$cursor = max( $cursor, $event['sequence'] );
						++$scanned;
						$file  = $event['file'];
						$match = 'file' === $sub['kind'] ? $file === $sub['target'] : has_term( $sub['target'], 'vwv_category', $file );
						if ( $match && VWV_Policy::vwv_visible( $file, $sub['user'] ) && true === VWV_Policy::vwv_check( $file, $sub['user'] ) ) {
							$files[] = $file;
						}
						if ( count( $files ) >= 50 || $scanned >= 200 ) {
							break;
						}
					}
					if ( $files ) {
						$sub['digest'] = array(
							'id'       => $operation,
							'cursor'   => $cursor,
							'files'    => $files,
							'revision' => $sub['revision'],
							'more'     => $cursor < ( $state['workflows']['sequence'] ?? 0 ),
						);
					} else {
						$sub['cursor']   = $cursor;
						$sub['next_due'] = $cursor < ( $state['workflows']['sequence'] ?? 0 ) ? time() : time() + ( 'daily' === $sub['frequency'] ? DAY_IN_SECONDS : 7 * DAY_IN_SECONDS );
					}
					$state['workflows']['subscriptions'][ $id ] = $sub;
					return $state;
				}
			);
			if ( is_wp_error( $result ) ) {
				$jobs[ $id ] = $result;
				continue;
			}
			$sub = $result['workflows']['subscriptions'][ $id ] ?? null;
			if ( is_array( $sub ) && isset( $sub['digest'] ) ) {
				$jobs[ $id ] = VWV_Store::vwv_job(
					'reader_digest',
					array(
						'subscription' => $id,
						'operation'    => $sub['digest']['id'],
						'revision'     => $sub['revision'],
					),
					$id . ':' . $sub['digest']['id']
				);
			}
		}
		return $jobs;
	}

	/**
	 * Advances one pending digest only after actual executor success or quiet.
	 *
	 * @since 1.0.0
	 * @param string $id Subscription ID.
	 * @param string $operation Exact pending operation ID.
	 * @param bool   $completed Real successful send or rechecked empty payload.
	 * @return true|WP_Error Recorded acknowledgement; failure keeps retry state.
	 */
	public static function vwv_digest_complete( $id, $operation, $completed ) {
		if ( ! self::vwv_executor() || ! is_string( $id ) || ! is_string( $operation ) || true !== $completed ) {
			return self::vwv_error( 'completion' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $operation ) {
				$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
				if ( ! is_array( $sub ) || 'active' !== $sub['status'] || ( $sub['digest']['id'] ?? '' ) !== $operation || $sub['revision'] !== $sub['digest']['revision'] ) {
					return self::vwv_error( 'completion' );
				}
				$sub['cursor']   = $sub['digest']['cursor'];
				$sub['next_due'] = ( $sub['digest']['more'] ?? false ) ? time() : time() + ( 'daily' === $sub['frequency'] ? DAY_IN_SECONDS : 7 * DAY_IN_SECONDS );
				unset( $sub['digest'] );
				$state['workflows']['subscriptions'][ $id ] = $sub;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}
}
