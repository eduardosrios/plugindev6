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
	 * Private request-local preparations, never persisted or exported.
	 *
	 * @var array<string,array>
	 */
	private static $vwv_preparations = array();

	/**
	 * Error text translated before entering a pure candidate.
	 *
	 * @var string
	 */
	private static $vwv_candidate_message = '';

	/**
	 * Prepares actual native identity and verified evidence outside admission CAS.
	 *
	 * The returned continuation is private server data. Publish it only after the
	 * composed candidate and ordinary permission/accounting commit successfully.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $challenge Existing verified or consumed challenge.
	 * @param string $action Genuine server-resolved action.
	 * @param string $subject Genuine server-resolved subject.
	 * @param array  $config Current trusted provider configuration.
	 * @param array  $binding Exact scope, source and selection digests.
	 * @param string $guest_session Existing trusted guest context, default empty.
	 * @param string $continuation Existing transfer secret, default empty for initial consumption.
	 * @return array|WP_Error Private handle, continuation and original expiry or denial.
	 */
	public static function vwv_prepare( string $provider, string $challenge, string $action, string $subject, array $config, array $binding, string $guest_session = '', string $continuation = '' ): array|WP_Error {
		return self::vwv_prepare_entry( $provider, $challenge, $action, $subject, $config, $binding, $guest_session, $continuation, false );
	}

	/**
	 * Consumes one prepared challenge in a supplied candidate without committing it.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current Admission candidate.
	 * @param string $handle Genuine request-local preparation handle.
	 * @param array  $config Current server configuration resolved from that candidate.
	 * @param array  $binding Current server scope, source and selection digests.
	 * @param string $guest_session Current existing trusted guest context, default empty.
	 * @return array|WP_Error Candidate changing only one bot challenge or safe denial.
	 */
	public static function vwv_consume_state( array $state, string $handle, array $config, array $binding, string $guest_session = '' ): array|WP_Error {
		$prepared = self::vwv_candidate( $state, $handle, $config, $binding, $guest_session, false );
		if ( $prepared instanceof WP_Error ) {
			return $prepared;
		}
		$key = $prepared['key'];
		$state['bots']['challenges'][ $key ]['phase'] = 'consumed';
		if ( 'download' === $prepared['entry']['action'] ) {
			$state['bots']['challenges'][ $key ]['transfer'] = array(
				'schema'    => 1,
				'digest'    => $prepared['digest'],
				'scope'     => $binding['scope'],
				'source'    => $binding['source'],
				'selection' => $binding['selection'],
				'expires'   => $prepared['entry']['expires'],
			);
		}
		return $state;
	}

	/**
	 * Checks a prepared consumed transfer without granting permission or charging use.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current Admission candidate.
	 * @param string $handle Genuine request-local continuation preparation.
	 * @param array  $config Current server configuration resolved from that candidate.
	 * @param array  $binding Current scope, source and selection digests.
	 * @param string $guest_session Current existing trusted guest context, default empty.
	 * @return true|WP_Error Matching nonexpired local bot continuity or denial.
	 */
	public static function vwv_continuation_state( array $state, string $handle, array $config, array $binding, string $guest_session = '' ): true|WP_Error {
		$prepared = self::vwv_candidate( $state, $handle, $config, $binding, $guest_session, true );
		return $prepared instanceof WP_Error ? $prepared : true;
	}

	/**
	 * Releases only a request-local preparation, including after a failed final CAS.
	 *
	 * @since 1.0.0
	 * @param string $handle Preparation returned by this request.
	 * @return void
	 */
	public static function vwv_forget( string $handle ): void {
		unset( self::$vwv_preparations[ $handle ] );
	}

	/**
	 * Rechecks private preparation and current candidate using native scalar operations.
	 *
	 * No WordPress identity/salt callback, HTTP, random, or persistence call is made.
	 * The caller remains responsible for genuine current native permission and bytes.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current Admission candidate.
	 * @param string $handle Request-local opaque handle.
	 * @param array  $config Current trusted provider configuration.
	 * @param array  $binding Current trusted logical operation digests.
	 * @param string $guest_session Current genuine guest context or empty.
	 * @param bool   $continuing Whether only consumed transfer evidence is intended.
	 * @param bool   $read_only Whether this is the non-consuming HEAD check.
	 * @return array|WP_Error Private matched preparation or denial.
	 */
	private static function vwv_candidate( array $state, string $handle, array $config, array $binding, string $guest_session, bool $continuing, bool $read_only = false ): array|WP_Error {
		$prepared = self::$vwv_preparations[ $handle ] ?? null;
		if ( ! is_array( $prepared ) || ( array_key_exists( 'bots', $state ) && null !== ReflectionReference::fromArrayElement( $state, 'bots' ) ) || ! self::vwv_binding( $binding ) || ! self::vwv_scalars( $config ) || ! self::vwv_namespace( $state['bots'] ?? null ) || $continuing !== $prepared['continuing'] || $read_only !== $prepared['read_only'] ) {
			return self::vwv_candidate_error( 'preparation' );
		}
		$user   = $GLOBALS['current_user'] ?? null;
		$cookie = self::vwv_cookie();
		if ( $config !== $prepared['config'] || $binding !== $prepared['binding'] || ! $user instanceof WP_User || $user !== $prepared['user'] || $user->ID !== $prepared['actor']['actor'] || $cookie instanceof WP_Error || $cookie !== $prepared['cookie'] ) {
			return self::vwv_candidate_error( 'stale' );
		}
		if ( 0 === $user->ID && ( ! self::vwv_text( $guest_session, 512 ) || 32 > strlen( $guest_session ) || ! hash_equals( $prepared['actor']['session'], hash_hmac( 'sha256', '0:' . $guest_session, $prepared['salt'] ) ) ) ) {
			return self::vwv_candidate_error( 'session' );
		}
		$entry = self::vwv_checked_entry( $state['bots'], $prepared['key'], $prepared['provider'], $prepared['actor'], $prepared['entry']['config'] );
		if ( $entry instanceof WP_Error || $entry !== $prepared['entry'] || ( $continuing ? 'consumed' : 'verified' ) !== $entry['phase'] ) {
			return self::vwv_candidate_error( 'replay' );
		}
		if ( $continuing && ! self::vwv_transfer( $entry, $binding, $prepared['digest'] ) ) {
			return self::vwv_candidate_error( 'continuation' );
		}
		return $prepared;
	}

	/**
	 * Validates one exact entry without refreshing Admission or resolving identity.
	 *
	 * @since 1.0.0
	 * @param array  $bots Existing challenge namespace.
	 * @param string $key Challenge SHA256.
	 * @param string $provider Expected provider.
	 * @param array  $actor Actual prepared actor and session digest.
	 * @param string $fingerprint Current prepared private configuration fingerprint.
	 * @return array|WP_Error Current strict nonexpired entry or denial.
	 */
	private static function vwv_checked_entry( array $bots, string $key, string $provider, array $actor, string $fingerprint ): array|WP_Error {
		$entry = $bots['challenges'][ $key ] ?? null;
		if ( ! is_array( $entry ) || ! self::vwv_challenge( $entry ) || $entry['provider'] !== $provider || $entry['actor'] !== $actor['actor'] || $entry['session'] !== $actor['session'] || $entry['config'] !== $fingerprint || time() >= $entry['expires'] ) {
			return self::vwv_candidate_error( 'session' );
		}
		return $entry;
	}

	/**
	 * Checks bounded existing bot namespace data without callbacks or serialization.
	 *
	 * @since 1.0.0
	 * @param mixed $bots Current candidate namespace.
	 * @return bool Whether all owned rows have a supported immutable shape.
	 */
	private static function vwv_namespace( mixed $bots ): bool {
		if ( ! is_array( $bots ) || ! self::vwv_unreferenced( $bots ) || 1 !== ( $bots['schema'] ?? null ) || array_diff( array_keys( $bots ), array( 'schema', 'challenges', 'tokens' ) ) || ! is_array( $bots['challenges'] ?? null ) || ! is_array( $bots['tokens'] ?? null ) || 512 < count( $bots['challenges'] ) || 1024 < count( $bots['tokens'] ) || ! self::vwv_unreferenced( $bots['challenges'] ) || ! self::vwv_unreferenced( $bots['tokens'] ) ) {
			return false;
		}
		foreach ( $bots['challenges'] as $key => $entry ) {
			if ( ! self::vwv_hex( $key, 64 ) || ! is_array( $entry ) || ! self::vwv_challenge( $entry ) ) {
				return false;
			}
		}
		foreach ( $bots['tokens'] as $key => $expires ) {
			if ( ! self::vwv_hex( $key, 64 ) || ! is_int( $expires ) || 0 >= $expires ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Checks the original challenge shape and an optional exact consumed transfer.
	 *
	 * @since 1.0.0
	 * @param array $entry Candidate challenge.
	 * @return bool Whether the exact challenge has a supported shape.
	 */
	private static function vwv_challenge( array $entry ): bool {
		$keys = array( 'actor', 'session', 'provider', 'action', 'subject', 'config', 'created', 'expires', 'phase' );
		if ( ! self::vwv_unreferenced( $entry ) || array_diff( $keys, array_keys( $entry ) ) || array_diff( array_keys( $entry ), array_merge( $keys, array( 'transfer' ) ) ) || ! is_int( $entry['actor'] ) || 0 > $entry['actor'] || ! self::vwv_hex( $entry['session'], 64 ) || ! self::vwv_hex( $entry['config'], 64 ) || ! in_array( $entry['provider'], array( 'turnstile', 'recaptcha' ), true ) || ! in_array( $entry['action'], array( 'download', 'intake', 'account' ), true ) || ! self::vwv_text( $entry['subject'], 128 ) || ! is_int( $entry['created'] ) || 0 >= $entry['created'] || PHP_INT_MAX - 300 < $entry['created'] || ! is_int( $entry['expires'] ) || $entry['expires'] <= $entry['created'] || $entry['expires'] > $entry['created'] + ( 'turnstile' === $entry['provider'] ? 300 : 120 ) || ! in_array( $entry['phase'], array( 'issued', 'verifying', 'verified', 'consumed' ), true ) ) {
			return false;
		}
		if ( array_key_exists( 'transfer', $entry ) ) {
			$transfer = $entry['transfer'];
			if ( ! is_array( $transfer ) || ! self::vwv_unreferenced( $transfer ) || 6 !== count( $transfer ) || array_diff( array_keys( $transfer ), array( 'schema', 'digest', 'scope', 'source', 'selection', 'expires' ) ) || 1 !== ( $transfer['schema'] ?? null ) || 'consumed' !== $entry['phase'] || 'download' !== $entry['action'] || ( $transfer['expires'] ?? null ) !== $entry['expires'] ) {
				return false;
			}
			foreach ( array( 'digest', 'scope', 'source', 'selection' ) as $name ) {
				if ( ! self::vwv_hex( $transfer[ $name ] ?? null, 64 ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Checks exact transfer continuity, never file authority or grant lifetime.
	 *
	 * @since 1.0.0
	 * @param array  $entry Current strict consumed challenge.
	 * @param array  $binding Trusted current logical operation.
	 * @param string $digest Presented continuation SHA256.
	 * @return bool Whether the nonexpired transfer matches every original binding.
	 */
	private static function vwv_transfer( array $entry, array $binding, string $digest ): bool {
		return self::vwv_challenge( $entry ) && isset( $entry['transfer'] ) && self::vwv_binding( $binding ) && hash_equals( $entry['transfer']['digest'], $digest ) && $entry['transfer']['scope'] === $binding['scope'] && $entry['transfer']['source'] === $binding['source'] && $entry['transfer']['selection'] === $binding['selection'] && time() < $entry['transfer']['expires'];
	}

	/**
	 * Checks exact native operation digest fields without accepting authority flags.
	 *
	 * @since 1.0.0
	 * @param array $binding Current server-owned operation digests.
	 * @return bool Whether all three immutable bindings are present.
	 */
	private static function vwv_binding( array $binding ): bool {
		if ( 3 !== count( $binding ) || array_diff( array_keys( $binding ), array( 'scope', 'source', 'selection' ) ) || ! self::vwv_unreferenced( $binding ) ) {
			return false;
		}
		foreach ( $binding as $value ) {
			if ( ! self::vwv_hex( $value, 64 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Rejects mutable array aliases before storing or examining an owned record.
	 *
	 * @since 1.0.0
	 * @param array $value One known flat domain container.
	 * @return bool Whether no element is a PHP reference.
	 */
	private static function vwv_unreferenced( array $value ): bool {
		foreach ( array_keys( $value ) as $key ) {
			if ( null !== ReflectionReference::fromArrayElement( $value, $key ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Compares the real native cookie without invoking authentication filters in CAS.
	 *
	 * Encoding is injective for the exact once-unslashed native cookie bytes. Only
	 * its hash remains in private request-local preparation, never persistent data.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Current native cookie digest or a malformed-input denial.
	 */
	private static function vwv_cookie(): string|WP_Error {
		if ( ! defined( 'LOGGED_IN_COOKIE' ) || ! isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return hash( 'sha256', '' );
		}
		if ( ! is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return self::vwv_candidate_error( 'session' );
		}
		$value = filter_var( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ), FILTER_SANITIZE_ENCODED );
		return is_string( $value ) && 8192 >= strlen( $value ) ? hash( 'sha256', $value ) : self::vwv_candidate_error( 'session' );
	}

	/**
	 * Checks an exact lowercase hexadecimal string without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate scalar.
	 * @param int   $length Exact character count.
	 * @return bool Whether the scalar is exact lowercase hexadecimal.
	 */
	private static function vwv_hex( mixed $value, int $length ): bool {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}


	/**
	 * Builds a native error without running constructor/add/translation hooks in CAS.
	 *
	 * WP_Error documents public errors and error_data containers. Its empty native
	 * constructor has no effects; this method invokes no registration or callbacks.
	 * Text is translated during preparation. Before preparation only a code is set.
	 *
	 * @since 1.0.0
	 * @param string $reason Safe fixed domain failure reason.
	 * @return WP_Error Independent native error with no mutable shared error object.
	 */
	private static function vwv_candidate_error( string $reason ): WP_Error {
		$error                      = new WP_Error();
		$code                       = 'vwv_bot_' . $reason;
		$error->errors[ $code ]     = array( self::$vwv_candidate_message );
		$error->error_data[ $code ] = array(
			'reason'                  => $reason,
			'requires_current_policy' => true,
		);
		return $error;
	}

	/**
	 * Checks immutable known flat configuration scalars without serialization.
	 *
	 * @since 1.0.0
	 * @param array $value Private provider configuration.
	 * @return bool Whether no reference, object, resource or nonfinite value exists.
	 */
	private static function vwv_scalars( array $value ): bool {
		if ( ! self::vwv_unreferenced( $value ) ) {
			return false;
		}
		foreach ( $value as $scalar ) {
			if ( ! is_string( $scalar ) && ! is_bool( $scalar ) && ! is_int( $scalar ) && ( ! is_float( $scalar ) || ! is_finite( $scalar ) ) ) {
				return false;
			}
		}
		return true;
	}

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
	 * @param array  $expected Optional exact native action and subject.
	 * @return array|WP_Error Scoped evidence only, never a file grant.
	 */
	public static function vwv_verify( string $provider, string $challenge, string $token, array $config, string $guest_session = '', array $expected = array() ): array|WP_Error {
		$config = self::vwv_config( $provider, $config );
		if ( is_wp_error( $config ) || ! $config['enabled'] ) {
			return is_wp_error( $config ) ? $config : self::vwv_disabled( $provider );
		}
		$entry = self::vwv_entry( $provider, $challenge, $config, $guest_session );
		if ( is_wp_error( $entry ) || ! self::vwv_text( $token, 'turnstile' === $provider ? 2048 : 16384 ) || 'issued' !== $entry['phase'] ) {
			return is_wp_error( $entry ) ? $entry : self::vwv_error( 'token' );
		}
		if ( $expected && ( array_keys( $expected ) !== array( 'action', 'subject' ) || $entry['action'] !== $expected['action'] || $entry['subject'] !== $expected['subject'] ) ) {
			return self::vwv_error( 'stale' );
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
		$bots = self::vwv_state();
		if ( is_wp_error( $bots ) ) {
			return $bots;
		}
		$entry = self::vwv_checked_entry( $bots, hash( 'sha256', $challenge ), $provider, $actor, self::vwv_fingerprint( $provider, $config ) );
		return $entry instanceof WP_Error ? self::vwv_error( 'session' ) : $entry;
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
	/**
	 * Reads one genuine consumed intake challenge without native callbacks.
	 *
	 * @since 1.0.0
	 * @param array $state Actual current Admission candidate.
	 * @param array $expected Exact original challenge and native binding fields.
	 * @return array|WP_Error Live spent row, never file or account authority.
	 */
	public static function vwv_consumed_receipt_state( array $state, array $expected ): array|WP_Error {
		$keys = array( 'challenge', 'actor', 'session', 'provider', 'subject', 'config', 'created', 'expires' );
		if ( array_keys( $expected ) !== $keys || ! self::vwv_unreferenced( $expected ) || ! self::vwv_hex( $expected['challenge'], 64 ) || ! is_int( $expected['actor'] ) || 1 > $expected['actor'] || ! self::vwv_hex( $expected['session'], 64 ) || ! self::vwv_hex( $expected['config'], 64 ) || ! is_string( $expected['provider'] ) || ! in_array( $expected['provider'], array( 'turnstile', 'recaptcha' ), true ) || ! is_string( $expected['subject'] ) || ! is_int( $expected['created'] ) || ! is_int( $expected['expires'] ) || ! self::vwv_namespace( $state['bots'] ?? null ) ) {
			return self::vwv_candidate_error( 'receipt' );
		}
		$entry = self::vwv_checked_entry(
			$state['bots'],
			$expected['challenge'],
			$expected['provider'],
			array(
				'actor'   => $expected['actor'],
				'session' => $expected['session'],
			),
			$expected['config']
		);
		if ( $entry instanceof WP_Error || 'consumed' !== $entry['phase'] || 'intake' !== $entry['action'] || isset( $entry['transfer'] ) ) {
			return self::vwv_candidate_error( 'receipt' );
		}
		foreach ( array( 'subject', 'created', 'expires' ) as $key ) {
			if ( $entry[ $key ] !== $expected[ $key ] ) {
				return self::vwv_candidate_error( 'receipt' );
			}
		}
		return $entry;
	}

	/**
	 * Prepares already verified evidence for a non-consuming download HEAD.
	 *
	 * @since 1.0.0
	 * @param string $provider Current provider.
	 * @param string $challenge Exact held challenge.
	 * @param string $subject Exact current subject.
	 * @param array  $config Trusted current provider configuration.
	 * @param array  $binding Exact native scope, source and selection digests.
	 * @param string $guest_session Current native guest continuity, when applicable.
	 * @return string|WP_Error Request-local read-only handle or denial.
	 */
	public static function vwv_prepare_head( string $provider, string $challenge, string $subject, array $config, array $binding, string $guest_session = '' ): string|WP_Error {
		$prepared = self::vwv_prepare_entry( $provider, $challenge, 'download', $subject, $config, $binding, $guest_session, '', true );
		return $prepared instanceof WP_Error ? $prepared : $prepared['handle'];
	}

	/**
	 * Captures the exact verified entry for the requested operation mode.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $challenge Existing verified or consumed challenge.
	 * @param string $action Current native action.
	 * @param string $subject Current native subject.
	 * @param array  $config Trusted current provider configuration.
	 * @param array  $binding Exact native scope, source and selection digests.
	 * @param string $guest_session Current native guest continuity, when applicable.
	 * @param string $continuation Existing secret for an ordinary continuing transfer.
	 * @param bool   $read_only Whether this handle is restricted to download HEAD.
	 * @return array|WP_Error Request-local preparation or denial.
	 */
	private static function vwv_prepare_entry( string $provider, string $challenge, string $action, string $subject, array $config, array $binding, string $guest_session, string $continuation, bool $read_only ): array|WP_Error {
		self::$vwv_candidate_message = __( 'Bot verification could not be completed. Refresh the challenge and try again. Protected access remains subject to its normal rules.', 'vaultweave' );
		$input_config                = $config;
		if ( ! self::vwv_scalars( $config ) || ! self::vwv_binding( $binding ) || 16 <= count( self::$vwv_preparations ) ) {
			return self::vwv_error( 'preparation' );
		}
		$config = self::vwv_config( $provider, $config );
		if ( is_wp_error( $config ) || ! $config['enabled'] ) {
			return is_wp_error( $config ) ? $config : self::vwv_error( 'disabled' );
		}
		$entry = self::vwv_entry( $provider, $challenge, $config, $guest_session );
		$user  = wp_get_current_user();
		$actor = self::vwv_actor( $guest_session );
		if ( is_wp_error( $entry ) || is_wp_error( $actor ) || ! $user instanceof WP_User || ( $GLOBALS['current_user'] ?? null ) !== $user || $user->ID !== $actor['actor'] || $action !== $entry['action'] || $subject !== $entry['subject'] || time() + 60 < $entry['expires'] ) {
			return self::vwv_error( 'preparation' );
		}
		$cookie = self::vwv_cookie();
		if ( is_wp_error( $cookie ) ) {
			return $cookie;
		}
		$continuing = '' !== $continuation;
		if ( $continuing ) {
			if ( 'download' !== $action || 'consumed' !== $entry['phase'] || ! self::vwv_hex( $continuation, 64 ) || ! self::vwv_transfer( $entry, $binding, hash( 'sha256', $continuation ) ) ) {
				return self::vwv_error( 'continuation' );
			}
		} elseif ( 'verified' !== $entry['phase'] || isset( $entry['transfer'] ) ) {
			return self::vwv_error( 'replay' );
		} elseif ( 'download' === $action && ! $read_only ) {
			$continuation = bin2hex( random_bytes( 32 ) );
		}
		$handle = bin2hex( random_bytes( 16 ) );

		self::$vwv_preparations[ $handle ] = array(
			'provider'   => $provider,
			'key'        => hash( 'sha256', $challenge ),
			'entry'      => $entry,
			'config'     => $input_config,
			'binding'    => $binding,
			'user'       => $user,
			'actor'      => $actor,
			'cookie'     => $cookie,
			'salt'       => wp_salt( 'auth' ),
			'continuing' => $continuing,
			'read_only'  => $read_only,
			'digest'     => '' === $continuation ? '' : hash( 'sha256', $continuation ),
		);
		return array(
			'handle'                  => $handle,
			'continuation'            => $continuation,
			'expires'                 => $entry['expires'],
			'requires_current_policy' => true,
		);
	}

	/**
	 * Checks verified download HEAD evidence against the supplied Admission state.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot.
	 * @param string $handle Exact request-local HEAD preparation.
	 * @param array  $config Current trusted provider configuration.
	 * @param array  $binding Current native scope, source and selection digests.
	 * @param string $guest_session Current native guest continuity, when applicable.
	 * @return true|WP_Error Current evidence or denial. No state is proposed.
	 */
	public static function vwv_verified_state( array $state, string $handle, array $config, array $binding, string $guest_session = '' ): true|WP_Error {
		$prepared = self::vwv_candidate( $state, $handle, $config, $binding, $guest_session, false, true );
		return $prepared instanceof WP_Error ? $prepared : true;
	}

	/**
	 * Observes one exact signed-in Download challenge without provider or state writes.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param string $provider Current native provider.
	 * @param string $challenge Exact held native challenge.
	 * @param string $subject Exact server-owned Download subject.
	 * @param array  $config Current trusted provider configuration.
	 * @return array|WP_Error Pending or ready until native expiry, with public widget only when pending.
	 */
	public static function vwv_download_observe_state( array $state, string $provider, string $challenge, string $subject, array $config ): array|WP_Error {
		$config = self::vwv_config( $provider, $config );
		$actor  = self::vwv_actor( '' );
		$bots   = $state['bots'] ?? null;
		if ( $config instanceof WP_Error || ! $config['enabled'] || $actor instanceof WP_Error || 0 >= $actor['actor'] || ! self::vwv_hex( $challenge, 64 ) || ! self::vwv_namespace( $bots ) ) {
			return self::vwv_candidate_error( 'session' );
		}
		$entry = self::vwv_checked_entry( $bots, hash( 'sha256', $challenge ), $provider, $actor, self::vwv_fingerprint( $provider, $config ) );
		if ( $entry instanceof WP_Error || 'download' !== $entry['action'] || $subject !== $entry['subject'] || ! in_array( $entry['phase'], array( 'issued', 'verified' ), true ) ) {
			return self::vwv_candidate_error( 'session' );
		}
		$pending = 'issued' === $entry['phase'];
		return array(
			'status'  => $pending ? 'pending' : 'ready',
			'expires' => $entry['expires'],
			'widget'  => $pending ? self::vwv_widget( $provider, 'download', $challenge, $config ) : null,
		);
	}

	/**
	 * Projects only the public fields for an existing native provider widget.
	 *
	 * @since 1.0.0
	 * @param string $provider Exact provider.
	 * @param string $action Exact native action.
	 * @param string $challenge Exact native challenge.
	 * @param array  $config Checked provider configuration.
	 * @return array Exact public widget fields.
	 */
	private static function vwv_widget( string $provider, string $action, string $challenge, array $config ): array {
		$action_supported = 'turnstile' === $provider || ( 'enterprise' === $config['mode'] && 'score' === $config['key_type'] );
		return array(
			'provider' => $provider,
			'site_key' => $config['site_key'],
			'mode'     => $config['mode'],
			'key_type' => $config['key_type'],
			'action'   => $action_supported ? 'vwv_' . $action : '',
			'cdata'    => 'turnstile' === $provider ? $challenge : '',
		);
	}
}
