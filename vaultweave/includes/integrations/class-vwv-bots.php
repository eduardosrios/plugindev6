<?php
/**
 * Current-session bot challenges and single-use server verification evidence.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Verifies approved challenge protocols without granting protected access.
 *
 * @since 1.0.0
 */
final class VWV_Bots {

	/**
	 * Returns a safe setup status and Dashboard warning without service requests.
	 *
	 * @since 1.0.0
	 * @param string $provider Turnstile or recaptcha.
	 * @param array  $config Trusted server configuration, disabled by default.
	 * @return array Safe provider status, never keys or credentials.
	 */
	public static function vwv_status( string $provider, array $config ): array {
		$checked = self::vwv_config( $provider, $config );
		$enabled = true === ( $config['enabled'] ?? false );
		$status  = ! $enabled ? 'disabled' : ( is_wp_error( $checked ) ? 'setup_required' : 'configured_unverified' );
		return array(
			'provider'           => $provider,
			'status'             => $status,
			'live_validation'    => 'DEFERRED-EXTERNAL-VALIDATION',
			'dashboard_warning'  => $enabled ? __( 'VaultWeave needs configured bot-verification access for selected forms and downloads. Configure the keys in Advanced. Live connectivity awaits manual verification.', 'vaultweave' ) : '',
			'configuration_page' => 'advanced',
			'dismissible'        => true,
		);
	}

	/**
	 * Creates one actor/session/action/subject-bound challenge for a real surface.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved bot provider.
	 * @param string $action Download, intake or account operation.
	 * @param string $subject Server-resolved file/form/account operation identity.
	 * @param array  $config Trusted current server configuration and secrets.
	 * @param string $guest_session Optional main-owned opaque guest context, default empty.
	 * @return array|WP_Error Public widget fields or safe disabled/setup/session error.
	 */
	public static function vwv_begin( string $provider, string $action, string $subject, array $config, string $guest_session = '' ): array|WP_Error {
		$config = self::vwv_config( $provider, $config );
		if ( is_wp_error( $config ) || ! $config['enabled'] ) {
			return is_wp_error( $config ) ? $config : self::vwv_disabled( $provider );
		}
		$actor = self::vwv_actor( $guest_session );
		if ( is_wp_error( $actor ) || ! in_array( $action, array( 'download', 'intake', 'account' ), true ) || ! self::vwv_text( $subject, 128 ) ) {
			return is_wp_error( $actor ) ? $actor : self::vwv_error( 'input' );
		}
		$challenge = bin2hex( random_bytes( 32 ) );
		$key       = hash( 'sha256', $challenge );
		$entry     = array_merge(
			$actor,
			array(
				'provider' => $provider,
				'action'   => $action,
				'subject'  => $subject,
				'config'   => self::vwv_fingerprint( $provider, $config ),
				'created'  => time(),
				'expires'  => time() + ( 'turnstile' === $provider ? 300 : 120 ),
				'phase'    => 'issued',
			)
		);
		$saved     = self::vwv_change(
			static function ( $bots ) use ( $key, $entry ) {
				if ( 512 <= count( $bots['challenges'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$bots['challenges'][ $key ] = $entry;
				return $bots;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$action_supported = 'turnstile' === $provider || ( 'enterprise' === $config['mode'] && 'score' === $config['key_type'] );
		return array(
			'required'       => true,
			'provider'       => $provider,
			'challenge'      => $challenge,
			'site_key'       => $config['site_key'],
			'mode'           => $config['mode'],
			'key_type'       => $config['key_type'],
			'action'         => $action_supported ? 'vwv_' . $action : '',
			'cdata'          => 'turnstile' === $provider ? $challenge : '',
			'expires'        => $entry['expires'],
			'action_binding' => $action_supported ? 'provider_and_local' : 'local_context_only',
		);
	}

	/**
	 * Spends a token before HTTP and records only current scoped server evidence.
	 *
	 * An uncertain provider result requires a fresh challenge and token.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $challenge Opaque challenge returned by begin.
	 * @param string $token Untrusted widget response, never persisted raw.
	 * @param array  $config Trusted current configuration and secrets.
	 * @param string $guest_session Optional main-owned guest context, default empty.
	 * @return array|WP_Error Scoped evidence only, never a file grant.
	 */
	public static function vwv_verify( string $provider, string $challenge, string $token, array $config, string $guest_session = '' ): array|WP_Error {
		$config = self::vwv_config( $provider, $config );
		if ( is_wp_error( $config ) || ! $config['enabled'] ) {
			return is_wp_error( $config ) ? $config : self::vwv_disabled( $provider );
		}
		$entry = self::vwv_entry( $provider, $challenge, $config, $guest_session );
		if ( is_wp_error( $entry ) || ! self::vwv_text( $token, 'turnstile' === $provider ? 2048 : 16384 ) || 'issued' !== $entry['phase'] ) {
			return is_wp_error( $entry ) ? $entry : self::vwv_error( 'token' );
		}
		$key       = hash( 'sha256', $challenge );
		$token_key = hash_hmac( 'sha256', $provider . ':' . $token, wp_salt( 'auth' ) );
		$claimed   = self::vwv_change(
			static function ( $bots ) use ( $key, $entry, $token_key ) {
				if ( ( $bots['challenges'][ $key ] ?? null ) !== $entry || isset( $bots['tokens'][ $token_key ] ) ) {
					return self::vwv_error( 'replay' );
				}
				if ( 1024 <= count( $bots['tokens'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$bots['tokens'][ $token_key ]        = time() + 600;
				$bots['challenges'][ $key ]['phase'] = 'verifying';
				return $bots;
			}
		);
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		$reply = self::vwv_assess( $provider, $challenge, $token, $entry, $config );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$current = self::vwv_entry( $provider, $challenge, $config, $guest_session );
		if ( is_wp_error( $current ) || 'verifying' !== $current['phase'] ) {
			return self::vwv_error( 'stale' );
		}
		$saved = self::vwv_change(
			static function ( $bots ) use ( $key, $current ) {
				if ( ( $bots['challenges'][ $key ] ?? null ) !== $current || time() >= $current['expires'] ) {
					return self::vwv_error( 'stale' );
				}
				$bots['challenges'][ $key ]['phase']   = 'verified';
				$bots['challenges'][ $key ]['expires'] = min( $current['expires'], time() + 60 );
				return $bots;
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'verified'                => true,
			'provider'                => $provider,
			'challenge'               => $challenge,
			'requires_current_policy' => true,
		);
	}

	/**
	 * Consumes bot evidence once for its exact current actor and intended operation.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $challenge Exact verified challenge.
	 * @param string $action Server-resolved current action.
	 * @param string $subject Server-resolved current subject.
	 * @param array  $config Trusted current server configuration.
	 * @param string $guest_session Optional main-owned guest context, default empty.
	 * @return array|WP_Error Consumed evidence; current Policy and Admission still apply.
	 */
	public static function vwv_consume( string $provider, string $challenge, string $action, string $subject, array $config, string $guest_session = '' ): array|WP_Error {
		$config = self::vwv_config( $provider, $config );
		if ( is_wp_error( $config ) || ! $config['enabled'] ) {
			return is_wp_error( $config ) ? $config : self::vwv_disabled( $provider );
		}
		$entry = self::vwv_entry( $provider, $challenge, $config, $guest_session );
		if ( is_wp_error( $entry ) || 'verified' !== $entry['phase'] || $action !== $entry['action'] || $subject !== $entry['subject'] ) {
			return is_wp_error( $entry ) ? $entry : self::vwv_error( 'scope' );
		}
		$key   = hash( 'sha256', $challenge );
		$saved = self::vwv_change(
			static function ( $bots ) use ( $key, $entry ) {
				if ( ( $bots['challenges'][ $key ] ?? null ) !== $entry || time() >= $entry['expires'] ) {
					return self::vwv_error( 'replay' );
				}
				$bots['challenges'][ $key ]['phase'] = 'consumed';
				return $bots;
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'verified'                => true,
			'consumed'                => true,
			'provider'                => $provider,
			'action'                  => $action,
			'subject'                 => $subject,
			'requires_current_policy' => true,
		);
	}

	/**
	 * Resolves one checked challenge against the current trusted actor/configuration.
	 *
	 * @since 1.0.0
	 * @param string $provider Intended provider.
	 * @param string $challenge Untrusted opaque challenge.
	 * @param array  $config Checked current configuration.
	 * @param string $guest_session Trusted guest context or empty for logged-in user.
	 * @return array|WP_Error Current nonexpired entry or safe failure.
	 */
	private static function vwv_entry( string $provider, string $challenge, array $config, string $guest_session ): array|WP_Error {
		$actor = self::vwv_actor( $guest_session );
		if ( is_wp_error( $actor ) || ! preg_match( '/^[a-f0-9]{64}$/D', $challenge ) ) {
			return self::vwv_error( 'session' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$entry = $state['challenges'][ hash( 'sha256', $challenge ) ] ?? null;
		if ( ! is_array( $entry ) || ( $entry['provider'] ?? null ) !== $provider || ( $entry['actor'] ?? null ) !== $actor['actor'] || ( $entry['session'] ?? null ) !== $actor['session'] || self::vwv_fingerprint( $provider, $config ) !== ( $entry['config'] ?? null ) || ! is_int( $entry['expires'] ?? null ) || time() >= $entry['expires'] || ! is_int( $entry['created'] ?? null ) || ! is_string( $entry['phase'] ?? null ) ) {
			return self::vwv_error( 'session' );
		}
		return $entry;
	}

	/**
	 * Checks actual provider fields without inventing score/action fields for v2.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $challenge Expected Turnstile cData.
	 * @param string $token Single-use widget response.
	 * @param array  $entry Bound challenge entry.
	 * @param array  $config Checked private server configuration.
	 * @return true|WP_Error Valid protocol evidence or safe denial.
	 */
	private static function vwv_assess( string $provider, string $challenge, string $token, array $entry, array $config ): true|WP_Error {
		$enterprise = 'recaptcha' === $provider && 'enterprise' === $config['mode'];
		$headers    = array( 'content-type' => 'application/x-www-form-urlencoded' );
		$payload    = array(
			'secret'   => $config['secret'],
			'response' => $token,
		);
		$url        = 'turnstile' === $provider ? 'https://challenges.cloudflare.com/turnstile/v0/siteverify' : 'https://www.google.com/recaptcha/api/siteverify';
		if ( $enterprise ) {
			$url                     = 'https://recaptchaenterprise.googleapis.com/v1/projects/' . rawurlencode( $config['project_id'] ) . '/assessments';
			$headers['content-type'] = 'application/json';
			$payload                 = array(
				'event' => array(
					'token'   => $token,
					'siteKey' => $config['site_key'],
				),
			);
			if ( 'score' === $config['key_type'] ) {
				$payload['event']['expectedAction'] = 'vwv_' . $entry['action'];
			}
			if ( '' !== $config['api_key'] ) {
				$url .= '?key=' . rawurlencode( $config['api_key'] );
			} else {
				$headers['authorization'] = 'Bearer ' . $config['access_token'];
			}
		}
		$body = $enterprise ? wp_json_encode( $payload ) : http_build_query( $payload, '', '&', PHP_QUERY_RFC3986 );
		if ( ! is_string( $body ) ) {
			return self::vwv_error( 'input' );
		}
		$response = wp_safe_remote_request(
			$url,
			array(
				'method'              => 'POST',
				'headers'             => $headers,
				'body'                => $body,
				'timeout'             => 15,
				'redirection'         => 0,
				'sslverify'           => true,
				'decompress'          => false,
				'limit_response_size' => 65537,
			)
		);
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'unavailable' );
		}
		$status = wp_remote_retrieve_response_code( $response );
		$raw    = wp_remote_retrieve_body( $response );
		if ( 200 !== $status || ! is_string( $raw ) || 65536 < strlen( $raw ) ) {
			return self::vwv_error( in_array( $status, array( 401, 403 ), true ) ? 'setup' : ( 429 === $status ? 'throttled' : 'unavailable' ) );
		}
		$data = json_decode( $raw, true, 16 );
		if ( ! is_array( $data ) ) {
			return self::vwv_error( 'response' );
		}
		$properties = $enterprise ? ( $data['tokenProperties'] ?? array() ) : $data;
		$valid      = $enterprise ? ( $properties['valid'] ?? null ) : ( $data['success'] ?? null );
		$stamp      = $enterprise ? ( $properties['createTime'] ?? null ) : ( $data['challenge_ts'] ?? null );
		$created    = is_string( $stamp ) && 64 >= strlen( $stamp ) ? strtotime( $stamp ) : false;
		$max_age    = 'turnstile' === $provider ? 300 : 120;
		if ( true !== $valid || ( $properties['hostname'] ?? null ) !== $config['hostname'] || ! is_int( $created ) || time() + 30 < $created || time() - $max_age > $created || $entry['created'] - 30 > $created ) {
			return self::vwv_error( 'verification' );
		}
		if ( 'turnstile' === $provider && ( ( $data['action'] ?? null ) !== 'vwv_' . $entry['action'] || ( $data['cdata'] ?? null ) !== $challenge ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( $enterprise && 'score' === $config['key_type'] ) {
			$score = $data['riskAnalysis']['score'] ?? null;
			if ( ( $properties['action'] ?? null ) !== 'vwv_' . $entry['action'] || ( ! is_int( $score ) && ! is_float( $score ) ) || ! is_finite( (float) $score ) || 0 > $score || 1 < $score || $config['min_score'] > $score ) {
				return self::vwv_error( 'scope' );
			}
		}
		return true;
	}

	/**
	 * Validates only selected protocol fields and independently disabled defaults.
	 *
	 * @since 1.0.0
	 * @param string $provider Turnstile or recaptcha.
	 * @param array  $config Trusted server configuration, never browser settings.
	 * @return array|WP_Error Complete typed private configuration or safe setup error.
	 */
	private static function vwv_config( string $provider, array $config ): array|WP_Error {
		if ( ! in_array( $provider, array( 'turnstile', 'recaptcha' ), true ) || ! is_bool( $config['enabled'] ?? false ) ) {
			return self::vwv_error( 'config' );
		}
		$defaults = array(
			'enabled'      => false,
			'site_key'     => '',
			'secret'       => '',
			'hostname'     => '',
			'mode'         => 'turnstile' === $provider ? 'turnstile' : 'v2',
			'key_type'     => 'checkbox',
			'project_id'   => '',
			'api_key'      => '',
			'access_token' => '',
			'expires_at'   => 0,
			'min_score'    => 0.5,
		);
		if ( array_diff_key( $config, $defaults ) ) {
			return self::vwv_error( 'config' );
		}
		$config = array_merge( $defaults, $config );
		if ( ! $config['enabled'] ) {
			return $config;
		}
		foreach ( array( 'site_key', 'hostname', 'mode', 'key_type' ) as $name ) {
			if ( ! self::vwv_text( $config[ $name ], 256 ) ) {
				return self::vwv_error( 'setup' );
			}
		}
		foreach ( array( 'secret', 'api_key', 'access_token', 'project_id' ) as $name ) {
			if ( ! is_string( $config[ $name ] ) || 8192 < strlen( $config[ $name ] ) || preg_match( '/[\x00-\x20\x7f]/', $config[ $name ] ) ) {
				return self::vwv_error( 'setup' );
			}
		}
		if ( ! preg_match( '/^(?=.{1,253}$)[a-z0-9]+(?:[a-z0-9.-]*[a-z0-9])?$/D', $config['hostname'] ) || ( 'turnstile' === $provider && 'turnstile' !== $config['mode'] ) || ( 'recaptcha' === $provider && ! in_array( $config['mode'], array( 'v2', 'enterprise' ), true ) ) || ! in_array( $config['key_type'], array( 'checkbox', 'score' ), true ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( ( 'enterprise' !== $config['mode'] && 'checkbox' !== $config['key_type'] ) || ( 'enterprise' !== $config['mode'] && '' === $config['secret'] ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( 'enterprise' === $config['mode'] && ( ! preg_match( '/^[a-z][a-z0-9-]{4,62}$/D', $config['project_id'] ) || ( '' === $config['api_key'] ) === ( '' === $config['access_token'] ) || ( '' !== $config['access_token'] && ( ! is_int( $config['expires_at'] ) || time() + 30 >= $config['expires_at'] ) ) ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( ( ! is_int( $config['min_score'] ) && ! is_float( $config['min_score'] ) ) || ! is_finite( (float) $config['min_score'] ) || 0 > $config['min_score'] || 1 < $config['min_score'] ) {
			return self::vwv_error( 'setup' );
		}
		return $config;
	}

	/**
	 * Binds current WordPress identity and a server-owned session without new cookies.
	 *
	 * @since 1.0.0
	 * @param string $guest_session Main-owned opaque guest context, not an identity assertion.
	 * @return array|WP_Error Integer actor and nonreversible session fingerprint.
	 */
	private static function vwv_actor( string $guest_session ): array|WP_Error {
		$user    = get_current_user_id();
		$session = 0 < $user ? wp_get_session_token() : $guest_session;
		if ( ! is_int( $user ) || 0 > $user || ! self::vwv_text( $session, 512 ) || 32 > strlen( $session ) ) {
			return self::vwv_error( 'session' );
		}
		return array(
			'actor'   => $user,
			'session' => hash_hmac( 'sha256', $user . ':' . $session, wp_salt( 'auth' ) ),
		);
	}

	/**
	 * Fingerprints exact trusted configuration, including secret rotation, without storage.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param array  $config Checked private configuration.
	 * @return string One-way keyed configuration fingerprint.
	 */
	private static function vwv_fingerprint( string $provider, array $config ): string {
		ksort( $config );
		return hash_hmac( 'sha256', $provider . ':' . wp_json_encode( $config ), wp_salt( 'auth' ) );
	}

	/**
	 * Reads the existing Admission namespace, never initializes shared state.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Typed local challenge/replay state.
	 */
	private static function vwv_state(): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$bots = $state['bots'] ?? array(
			'schema'     => 1,
			'challenges' => array(),
			'tokens'     => array(),
		);
		return is_array( $bots ) && 1 === ( $bots['schema'] ?? null ) && is_array( $bots['challenges'] ?? null ) && is_array( $bots['tokens'] ?? null ) ? $bots : self::vwv_error( 'state' );
	}

	/**
	 * Applies side-effect-free bounded challenge transitions through shared CAS.
	 *
	 * @since 1.0.0
	 * @param callable $callback Pure namespace transition.
	 * @return array|WP_Error Accepted challenge namespace or failure.
	 */
	private static function vwv_change( callable $callback ): array|WP_Error {
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $callback ) {
				$bots = $state['bots'] ?? array(
					'schema'     => 1,
					'challenges' => array(),
					'tokens'     => array(),
				);
				if ( ! is_array( $bots ) || 1 !== ( $bots['schema'] ?? null ) || ! is_array( $bots['challenges'] ?? null ) || ! is_array( $bots['tokens'] ?? null ) ) {
					return self::vwv_error( 'state' );
				}
				foreach ( array( 'challenges', 'tokens' ) as $group ) {
					foreach ( $bots[ $group ] as $key => $value ) {
						$expires = 'tokens' === $group ? $value : ( is_array( $value ) ? ( $value['expires'] ?? null ) : null );
						if ( ! is_int( $expires ) ) {
							return self::vwv_error( 'state' );
						}
						if ( time() >= $expires ) {
							unset( $bots[ $group ][ $key ] );
						}
					}
				}
				$next = $callback( $bots );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				$state['bots'] = $next;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['bots'];
	}

	/**
	 * Checks bounded nonempty strings without changing token/secret bytes.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate string.
	 * @param int   $maximum Maximum bytes.
	 * @return bool Whether the exact bytes are acceptable.
	 */
	private static function vwv_text( mixed $value, int $maximum ): bool {
		return is_string( $value ) && '' !== $value && $maximum >= strlen( $value ) && ! preg_match( '/[\x00-\x1f\x7f]/', $value );
	}

	/**
	 * Distinguishes disabled ordinary policy from successful bot verification.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved disabled provider.
	 * @return array No evidence and no remote request.
	 */
	private static function vwv_disabled( string $provider ): array {
		return array(
			'provider'                => $provider,
			'required'                => false,
			'verified'                => false,
			'requires_current_policy' => true,
		);
	}

	/**
	 * Returns a redacted bot-gate denial without keys, tokens or provider payloads.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable safe recovery reason.
	 * @return WP_Error No protected grant is authorized.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error(
			'vwv_bot_' . $reason,
			__( 'Bot verification could not be completed. Refresh the challenge and try again. Protected access remains subject to its normal rules.', 'vaultweave' ),
			array(
				'reason'                  => $reason,
				'requires_current_policy' => true,
			)
		);
	}
}
