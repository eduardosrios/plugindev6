<?php
/**
 * Approved provider notifications with bounded, signed metadata transport.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Notifications never authorize file bytes or change the current user. */
final class VWV_Webhooks {

	/**
	 * Routine background jobs whose effect has started in this PHP request.
	 *
	 * @since 1.0.0
	 * @var array<int, bool>
	 */
	private static array $vwv_dispatched_jobs = array();

	/**
	 * Returns independent disabled provider defaults.
	 *
	 * @since 1.0.0
	 * @return array Configuration.
	 */
	public static function vwv_defaults() {
		return array(
			'enabled'  => false,
			'events'   => array(),
			'files'    => array(),
			'subject'  => 0,
			'revision' => 1,
		);
	}

	/**
	 * Creates a secret-free error.
	 *
	 * @since 1.0.0
	 * @param string $code Fixed suffix.
	 * @return WP_Error Error.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_webhook_' . $code, __( 'The approved notification is unavailable or not permitted.', 'vaultweave' ) );
	}

	/**
	 * Validates server-owned provider configuration.
	 *
	 * @since 1.0.0
	 * @param int $provider Approved numbered provider.
	 * @return array|WP_Error Configuration.
	 */
	public static function vwv_configuration( $provider ) {
		if ( ! is_int( $provider ) || ! in_array( $provider, array( 13, 202, 203 ), true ) ) {
			return self::vwv_error( 'provider' );
		}
		$config = apply_filters( 'vwv_webhook_configuration', self::vwv_defaults(), $provider );
		if ( ! is_array( $config ) || count( $config ) !== count( self::vwv_defaults() ) || array_diff( array_keys( $config ), array_keys( self::vwv_defaults() ) ) || ! is_bool( $config['enabled'] ?? null ) || ! is_array( $config['events'] ?? null ) || ! array_is_list( $config['events'] ) || count( $config['events'] ) > 3 || ! is_array( $config['files'] ?? null ) || ! array_is_list( $config['files'] ) || count( $config['files'] ) > 100 || ! is_int( $config['subject'] ?? null ) || $config['subject'] < 0 || ! is_int( $config['revision'] ?? null ) || $config['revision'] < 1 ) {
			return self::vwv_error( 'configuration' );
		}
		foreach ( $config['events'] as $kind ) {
			if ( ! is_string( $kind ) || ! in_array( $kind, array( 'download', 'lead', 'test' ), true ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		foreach ( $config['files'] as $file ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				return self::vwv_error( 'configuration' );
			}
		}
		return $config;
	}

	/**
	 * Checks the exact approved vendor host and path without returning secrets.
	 *
	 * @since 1.0.0
	 * @param int    $provider Provider.
	 * @param string $url Private URL.
	 * @return bool Whether the URL matches a fixed approved vendor pattern.
	 */
	private static function vwv_url( $provider, $url ) {
		if ( ! is_string( $url ) || strlen( $url ) > 512 || preg_match( '/[\x00-\x20\\\\]/', $url ) ) {
			return false;
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || isset( $parts['port'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
			return false;
		}
		$host = $parts['host'] ?? '';
		$path = $parts['path'] ?? '';
		if ( 13 === $provider ) {
			return 'hooks.slack.com' === $host && 1 === preg_match( '#^/services/T[A-Z0-9]{2,64}/B[A-Z0-9]{2,64}/[A-Za-z0-9_-]{16,128}$#D', $path );
		}
		if ( 202 === $provider ) {
			return 'hooks.zapier.com' === $host && 1 === preg_match( '#^/hooks/catch/[0-9]{1,20}/[A-Za-z0-9_-]{3,128}/?$#D', $path );
		}
		return 203 === $provider && 1 === preg_match( '/^hook(?:\.(?:eu[12]|us[12]))?\.make\.com$/D', $host ) && 1 === preg_match( '#^/[a-z0-9]{16,128}$#D', $path );
	}

	/**
	 * Resolves and validates credentials without exposing them to status or logs.
	 *
	 * @since 1.0.0
	 * @param int $provider Provider.
	 * @return array|WP_Error Private credentials.
	 */
	private static function vwv_credentials( $provider ) {
		$credentials = apply_filters( 'vwv_webhook_credentials', array(), $provider );
		if ( ! is_array( $credentials ) || array_diff( array_keys( $credentials ), array( 'url', 'signing_secret', 'api_key' ) ) || ! self::vwv_url( $provider, $credentials['url'] ?? null ) || ! is_string( $credentials['signing_secret'] ?? null ) || strlen( $credentials['signing_secret'] ) < 32 || strlen( $credentials['signing_secret'] ) > 256 ) {
			return self::vwv_error( 'credentials' );
		}
		$key = $credentials['api_key'] ?? '';
		if ( ! is_string( $key ) || strlen( $key ) > 512 || ( '' !== $key && ( 203 !== $provider || preg_match( '/[^\x21-\x7e]/', $key ) ) ) ) {
			return self::vwv_error( 'credentials' );
		}
		$credentials['api_key'] = $key;
		return $credentials;
	}

	/**
	 * Returns truthful configuration warnings without private endpoint details.
	 *
	 * @since 1.0.0
	 * @param int $provider Provider.
	 * @return array|WP_Error Safe status.
	 */
	public static function vwv_status( $provider ) {
		$config = self::vwv_configuration( $provider );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		if ( ! $config['enabled'] ) {
			return array(
				'enabled' => false,
				'ready'   => false,
				'warning' => '',
			);
		}
		$credentials = self::vwv_credentials( $provider );
		$subject     = get_userdata( $config['subject'] );
		$ready       = ! is_wp_error( $credentials ) && $subject && user_can( $config['subject'], 'manage_vwv' ) && $config['files'] && $config['events'];
		$warning     = 13 === $provider ? __( 'Direct Slack incoming webhooks do not verify the outbound signature. A received response confirms transport only, not workflow completion.', 'vaultweave' ) : __( 'Live provider delivery requires your configured account and receiving workflow. A received response does not prove workflow completion.', 'vaultweave' );
		return array(
			'enabled' => true,
			'ready'   => (bool) $ready,
			'warning' => $ready ? $warning : __( 'Configure the approved notification endpoint, signing secret, permitted files and current authorized manager before sending.', 'vaultweave' ),
		);
	}

	/**
	 * Validates the fixed safe metadata allowlist.
	 *
	 * @since 1.0.0
	 * @param array $metadata Candidate values.
	 * @return array|WP_Error Safe values.
	 */
	private static function vwv_metadata( array $metadata ) {
		if ( array_diff( array_keys( $metadata ), array( 'event_id', 'link_id', 'version', 'outcome', 'bytes', 'consented' ) ) ) {
			return self::vwv_error( 'metadata' );
		}
		foreach ( array( 'event_id', 'link_id', 'bytes' ) as $key ) {
			if ( array_key_exists( $key, $metadata ) && ( ! is_int( $metadata[ $key ] ) || $metadata[ $key ] < 0 ) ) {
				return self::vwv_error( 'metadata' );
			}
		}
		if ( array_key_exists( 'version', $metadata ) && ( ! is_string( $metadata['version'] ) || ! preg_match( '/^[A-Za-z0-9_-]{1,64}$/D', $metadata['version'] ) ) ) {
			return self::vwv_error( 'metadata' );
		}
		if ( array_key_exists( 'outcome', $metadata ) && ( ! is_string( $metadata['outcome'] ) || ! in_array( $metadata['outcome'], array( 'completed', 'denied', 'aborted', 'failed', 'verified', 'test' ), true ) ) ) {
			return self::vwv_error( 'metadata' );
		}
		if ( array_key_exists( 'consented', $metadata ) && ! is_bool( $metadata['consented'] ) ) {
			return self::vwv_error( 'metadata' );
		}
		return $metadata;
	}

	/**
	 * Rechecks configured service authority without ambient impersonation.
	 *
	 * @since 1.0.0
	 * @param array  $config Current configuration.
	 * @param int    $file Exact file.
	 * @param string $kind Event kind.
	 * @return array|WP_Error Current policy state.
	 */
	private static function vwv_authorize( array $config, $file, $kind ) {
		if ( ! $config['enabled'] || ! in_array( $kind, $config['events'], true ) || ! in_array( $file, $config['files'], true ) || ! get_userdata( $config['subject'] ) || ! user_can( $config['subject'], 'manage_vwv' ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$record = VWV_Policy::vwv_public_record( $file, $config['subject'] );
		$state  = VWV_Admission::vwv_read();
		return is_wp_error( $record ) || is_wp_error( $state ) ? self::vwv_error( 'forbidden' ) : $state;
	}

	/**
	 * Claims a unique delivery before transport; uncertain sends are not retried.
	 *
	 * @since 1.0.0
	 * @param string $id Provider-specific hashed delivery key.
	 * @param array  $receipt Secret-free pending receipt.
	 * @return array|WP_Error CAS state.
	 */
	private static function vwv_claim( $id, array $receipt ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $receipt ) {
				$receipts = $state['webhooks'] ?? array();
				if ( ! is_array( $receipts ) || isset( $receipts[ $id ] ) || count( $receipts ) >= 1000 ) {
					return self::vwv_error( 'duplicate_or_full' );
				}
				$receipts[ $id ]   = $receipt;
				$state['webhooks'] = $receipts;
				return $state;
			}
		);
	}

	/**
	 * Records the actual bounded transport outcome.
	 *
	 * @since 1.0.0
	 * @param string $id Hashed delivery key.
	 * @param array  $receipt Safe result.
	 * @return array|WP_Error CAS state.
	 */
	private static function vwv_finish( $id, array $receipt ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $receipt ) {
				if ( ! is_array( $state['webhooks'] ?? null ) || ! isset( $state['webhooks'][ $id ] ) || 'pending' !== ( $state['webhooks'][ $id ]['outcome'] ?? '' ) ) {
					return self::vwv_error( 'state' );
				}
				$state['webhooks'][ $id ] = $receipt;
				return $state;
			}
		);
	}

	/**
	 * Sends trusted retained event metadata to one approved configured endpoint.
	 *
	 * @since 1.0.0
	 * @param int    $provider Approved provider 13, 202 or 203.
	 * @param string $kind Download, lead or authorized test event.
	 * @param int    $file Exact file ID.
	 * @param array  $metadata Fixed safe metadata allowlist.
	 * @param string $delivery_id Durable caller-owned opaque hex ID.
	 * @return array|WP_Error Safe transport receipt; never downstream completion.
	 */
	public static function vwv_send( $provider, $kind, $file, array $metadata, $delivery_id ) {
		return self::vwv_deliver( $provider, $kind, $file, $metadata, $delivery_id );
	}

	/**
	 * Sends one routine event under its durable, non-retryable native job claim.
	 *
	 * @since 1.0.0
	 * @param int   $id Exact claimed native job ID.
	 * @param array $payload The job's immutable private input.
	 * @return array|WP_Error Safe transport result.
	 */
	public static function vwv_send_job( int $id, array $payload ) {
		if ( ! in_array( $payload['kind'] ?? null, array( 'download', 'lead' ), true ) || ! is_array( $payload['metadata'] ?? null ) || ! VWV_Jobs::vwv_is_executing_identity( 'operator_webhook', $id, $payload ) ) {
			return self::vwv_error( 'job' );
		}
		$start_job = static function () use ( $id, $payload ): bool {
			if ( isset( self::$vwv_dispatched_jobs[ $id ] ) || ! VWV_Jobs::vwv_is_executing_identity( 'operator_webhook', $id, $payload ) || is_wp_error( VWV_Operator_UI::vwv_prepare( $payload, $id ) ) || ! VWV_Jobs::vwv_is_executing_identity( 'operator_webhook', $id, $payload ) ) {
				return false;
			}
			$job = VWV_Jobs::vwv_status( $id, 'operator_webhook', $payload );
			if ( is_wp_error( $job ) || 1 !== $job['attempts'] || ! VWV_Jobs::vwv_is_executing_identity( 'operator_webhook', $id, $payload ) ) {
				return false;
			}

			self::$vwv_dispatched_jobs[ $id ] = true;
			return true;
		};
		return self::vwv_deliver( $payload['provider'] ?? null, $payload['kind'], $payload['file'] ?? null, $payload['metadata'], $payload['delivery'] ?? null, $start_job );
	}

	/**
	 * Builds and sends the same scoped payload for manual and native-job events.
	 *
	 * @since 1.0.0
	 * @param int           $provider Approved provider number.
	 * @param string        $kind Download, lead or authorized test.
	 * @param int           $file Exact file ID.
	 * @param array         $metadata Fixed safe metadata.
	 * @param string        $delivery_id Durable caller-owned delivery ID.
	 * @param callable|null $start_job Optional. Current exclusive job effect, or null for legacy receipts.
	 * @return array|WP_Error Safe transport result.
	 */
	private static function vwv_deliver( $provider, $kind, $file, array $metadata, $delivery_id, ?callable $start_job = null ) {
		$config = self::vwv_configuration( $provider );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		if ( ! $config['enabled'] ) {
			return array(
				'provider' => $provider,
				'outcome'  => 'disabled',
				'status'   => null,
			);
		}
		if ( ! is_string( $kind ) || ! in_array( $kind, array( 'download', 'lead', 'test' ), true ) || ! is_int( $file ) || $file < 1 || ! is_string( $delivery_id ) || ! preg_match( '/^[a-f0-9]{32,64}$/D', $delivery_id ) ) {
			return self::vwv_error( 'input' );
		}
		$metadata    = self::vwv_metadata( $metadata );
		$credentials = self::vwv_credentials( $provider );
		$state       = self::vwv_authorize( $config, $file, $kind );
		if ( is_wp_error( $metadata ) || is_wp_error( $credentials ) || is_wp_error( $state ) ) {
			return self::vwv_error( 'configuration_or_permission' );
		}
		$timestamp = time();
		$payload   = array(
			'schema'      => 1,
			'delivery_id' => $delivery_id,
			'timestamp'   => $timestamp,
			'event'       => $kind,
			'file'        => $file,
			'metadata'    => $metadata,
		);
		$body      = wp_json_encode(
			13 === $provider ? array(
				'text'         => wp_json_encode( $payload ),
				'mrkdwn'       => false,
				'unfurl_links' => false,
				'unfurl_media' => false,
			) : $payload
		);
		if ( ! is_string( $body ) || strlen( $body ) > 8192 ) {
			return self::vwv_error( 'payload' );
		}
		$headers = array(
			'Content-Type'           => 'application/json; charset=utf-8',
			'X-VaultWeave-Timestamp' => (string) $timestamp,
			'X-VaultWeave-Delivery'  => $delivery_id,
			'X-VaultWeave-Signature' => 'sha256=' . hash_hmac( 'sha256', $timestamp . '.' . $delivery_id . '.' . $body, $credentials['signing_secret'] ),
		);
		if ( '' !== $credentials['api_key'] ) {
			$headers['x-make-apikey'] = $credentials['api_key'];
		}
		$id      = hash( 'sha256', $provider . ':' . $delivery_id );
		$receipt = array(
			'provider'               => $provider,
			'file'                   => $file,
			'time'                   => $timestamp,
			'configuration_revision' => $config['revision'],
			'policy_revision'        => $state['revision'],
			'outcome'                => 'pending',
			'status'                 => null,
		);
		if ( null === $start_job ) {
			$claimed = self::vwv_claim( $id, $receipt );
			if ( is_wp_error( $claimed ) ) {
				return $claimed;
			}
		}
		$fresh = self::vwv_configuration( $provider );
		$proof = is_wp_error( $fresh ) ? $fresh : self::vwv_authorize( $fresh, $file, $kind );
		if ( is_wp_error( $fresh ) || $fresh !== $config || is_wp_error( $proof ) || ( $proof['policies'] ?? null ) !== ( $state['policies'] ?? null ) || self::vwv_credentials( $provider ) !== $credentials ) {
			$receipt['outcome'] = 'cancelled';
			if ( null === $start_job ) {
				self::vwv_finish( $id, $receipt );
			}
			return self::vwv_error( 'stale' );
		}
		if ( null !== $start_job && ! $start_job() ) {
			return self::vwv_error( 'job' );
		}
		$receipt['policy_revision'] = $proof['revision'];
		try {
			$response           = wp_safe_remote_post(
				$credentials['url'],
				array(
					'headers'             => $headers,
					'body'                => $body,
					'timeout'             => 10,
					'redirection'         => 0,
					'sslverify'           => true,
					'reject_unsafe_urls'  => true,
					'blocking'            => true,
					'limit_response_size' => 4096,
					'cookies'             => array(),
					'data_format'         => 'body',
				)
			);
			$status             = is_wp_error( $response ) ? 0 : wp_remote_retrieve_response_code( $response );
			$receipt['status']  = $status > 0 ? $status : null;
			$receipt['outcome'] = $status >= 200 && $status < 300 ? 'received' : ( $status >= 400 && $status < 500 ? 'rejected' : 'uncertain' );
		} catch ( Throwable $exception ) {
			$receipt['outcome'] = 'uncertain';
		}
		if ( null !== $start_job ) {
			return $receipt;
		}
		$result = self::vwv_finish( $id, $receipt );
		return is_wp_error( $result ) ? self::vwv_error( 'receipt_uncertain' ) : $receipt;
	}
}
