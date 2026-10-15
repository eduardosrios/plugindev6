<?php
/**
 * Bounded Cloudflare cache-rule ownership and nonsecret targeted purging.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Manages only the site's owned bypass rule through approved provider APIs.
 *
 * @since 1.0.0
 */
final class VWV_Cloudflare {

	/**
	 * Reports setup without sending credentials or making service calls.
	 *
	 * @since 1.0.0
	 * @param array $config Trusted private configuration.
	 * @return array Safe status and dismissible Dashboard warning.
	 */
	public static function vwv_status( array $config ): array {
		$checked = self::vwv_config( $config );
		$enabled = true === ( $config['enabled'] ?? false );
		return array(
			'status'             => ! $enabled ? 'disabled' : ( is_wp_error( $checked ) ? 'setup_required' : 'configured_unverified' ),
			'live_validation'    => 'DEFERRED-EXTERNAL-VALIDATION',
			'configuration_page' => 'advanced',
			'dismissible'        => true,
			'dashboard_warning'  => $enabled ? __( 'VaultWeave needs verified Cloudflare zone access and a protected-route cache rule. Configure the connection in Advanced. Confirm actual cache behavior before relying on it.', 'vaultweave' ) : '',
		);
	}

	/**
	 * Reads the actual zone and current rule configuration without edge-cache claims.
	 *
	 * @since 1.0.0
	 * @param array $config Trusted private configuration.
	 * @param array $scope Server-approved exact host, protected paths and query names.
	 * @return array|WP_Error Safe observed rule status or failure.
	 */
	public static function vwv_inspect( array $config, array $scope ): array|WP_Error {
		$context = self::vwv_context( $config, $scope );
		if ( is_wp_error( $context ) || isset( $context['disabled'] ) ) {
			return $context;
		}
		$current = self::vwv_snapshot( $context );
		if ( is_wp_error( $current ) ) {
			return $current;
		}
		return self::vwv_observation( $context, $current );
	}

	/**
	 * Adds or patches one owned rule, then verifies its definition and final ordering.
	 *
	 * @since 1.0.0
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Server-approved protected route scope.
	 * @param string $nonce Current administrator mutation nonce.
	 * @return array|WP_Error Observed provider configuration, never cache-proof evidence.
	 */
	public static function vwv_apply( array $config, array $scope, string $nonce ): array|WP_Error {
		return self::vwv_mutate( 'apply', $config, $scope, $nonce );
	}

	/**
	 * Deletes only the exact site-owned rule and verifies unrelated rules survive.
	 *
	 * @since 1.0.0
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Server-approved protected route scope.
	 * @param string $nonce Current administrator mutation nonce.
	 * @return array|WP_Error Observed removal status.
	 */
	public static function vwv_remove( array $config, array $scope, string $nonce ): array|WP_Error {
		return self::vwv_mutate( 'remove', $config, $scope, $nonce );
	}

	/**
	 * Purges only canonical controlled-resource URLs without private query values.
	 *
	 * @since 1.0.0
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Server-approved protected route scope.
	 * @param array  $urls Canonical HTTPS resource URLs, never presented grant URLs.
	 * @param string $nonce Current administrator mutation nonce.
	 * @return array|WP_Error Provider acknowledgement, not proof of every cache-key variant.
	 */
	public static function vwv_purge( array $config, array $scope, array $urls, string $nonce ): array|WP_Error {
		$context = self::vwv_context( $config, $scope, $nonce );
		if ( is_wp_error( $context ) || isset( $context['disabled'] ) ) {
			return $context;
		}
		$checked = self::vwv_urls( $urls, $context['scope'] );
		if ( is_wp_error( $checked ) ) {
			return $checked;
		}
		$zone = self::vwv_zone( $context );
		if ( is_wp_error( $zone ) ) {
			return $zone;
		}
		$result = self::vwv_http( $context, 'POST', '/purge_cache', array( 'files' => $checked ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( ! self::vwv_id( $result['id'] ?? null ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'status'          => 'purge_acknowledged',
			'receipt'         => $result['id'],
			'url_count'       => count( $checked ),
			'edge_validation' => 'DEFERRED-EXTERNAL-VALIDATION',
		);
	}

	/**
	 * Serializes a bounded site-owned provider mutation with existing Admission CAS.
	 *
	 * @since 1.0.0
	 * @param string $operation Apply or remove.
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Server-approved protected route scope.
	 * @param string $nonce Current administrator mutation nonce.
	 * @return array|WP_Error Reconciled observed result or explicit uncertainty.
	 */
	private static function vwv_mutate( string $operation, array $config, array $scope, string $nonce ): array|WP_Error {
		$context = self::vwv_context( $config, $scope, $nonce );
		if ( is_wp_error( $context ) || isset( $context['disabled'] ) ) {
			return $context;
		}
		$ticket = bin2hex( random_bytes( 24 ) );
		$leased = self::vwv_change(
			static function ( $space ) use ( $context, $ticket ) {
				$entry = $space['sites'][ $context['key'] ] ?? array();
				if ( ! is_array( $entry ) || ( isset( $entry['lease'] ) && ( ! is_array( $entry['lease'] ) || ! is_int( $entry['lease']['expires'] ?? null ) ) ) ) {
					return self::vwv_error( 'state' );
				}
				if ( ( $entry['lease']['expires'] ?? 0 ) > time() ) {
					return self::vwv_error( 'busy' );
				}
				if ( ! isset( $space['sites'][ $context['key'] ] ) && 16 <= count( $space['sites'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$entry['lease']                    = array(
					'ticket'  => $ticket,
					'expires' => time() + 180,
					'binding' => $context['binding'],
				);
				$space['sites'][ $context['key'] ] = $entry;
				return $space;
			}
		);
		if ( is_wp_error( $leased ) ) {
			return $leased;
		}
		$outcome  = self::vwv_execute( $operation, $context );
		$released = self::vwv_change(
			static function ( $space ) use ( $context, $ticket, $outcome ) {
				$entry = $space['sites'][ $context['key'] ] ?? array();
				if ( ! is_array( $entry ) || ( $entry['lease']['ticket'] ?? null ) !== $ticket || ( $entry['lease']['binding'] ?? null ) !== $context['binding'] || time() >= ( $entry['lease']['expires'] ?? 0 ) ) {
					return self::vwv_error( 'stale' );
				}
				unset( $entry['lease'] );
				if ( ! is_wp_error( $outcome ) ) {
					$entry['observed'] = array(
						'status'     => $outcome['status'],
						'rule_id'    => $outcome['rule_id'],
						'ruleset_id' => $outcome['ruleset_id'],
						'binding'    => $context['binding'],
						'at'         => time(),
					);
				}
				$space['sites'][ $context['key'] ] = $entry;
				return $space;
			}
		);
		return is_wp_error( $released ) ? $released : $outcome;
	}

	/**
	 * Uses single-rule operations and re-reads after ambiguous transport outcomes.
	 *
	 * @since 1.0.0
	 * @param string $operation Apply or remove.
	 * @param array  $context Checked private context.
	 * @return array|WP_Error Final observed definition or uncertainty.
	 */
	private static function vwv_execute( string $operation, array $context ): array|WP_Error {
		$before = self::vwv_snapshot( $context );
		if ( is_wp_error( $before ) ) {
			return $before;
		}
		$owned = self::vwv_owned( $before, $context['ref'] );
		if ( is_wp_error( $owned ) ) {
			return $owned;
		}
		$desired = self::vwv_rule( $context );
		if ( 'remove' === $operation && null === $owned ) {
			return self::vwv_observation( $context, $before );
		}
		if ( 'apply' === $operation && self::vwv_matches( $before, $owned, $desired ) ) {
			return self::vwv_observation( $context, $before );
		}
		if ( 'remove' === $operation ) {
			$result = self::vwv_http( $context, 'DELETE', '/rulesets/' . $before['id'] . '/rules/' . $owned['id'] );
		} elseif ( '' === $before['id'] ) {
			$result = self::vwv_http(
				$context,
				'POST',
				'/rulesets',
				array(
					'name'  => 'VaultWeave protected routes',
					'kind'  => 'zone',
					'phase' => 'http_request_cache_settings',
					'rules' => array( $desired ),
				)
			);
		} else {
			$desired['position'] = array( 'after' => '' );
			$result              = self::vwv_http( $context, null === $owned ? 'POST' : 'PATCH', '/rulesets/' . $before['id'] . '/rules' . ( null === $owned ? '' : '/' . $owned['id'] ), $desired );
		}
		if ( is_wp_error( $result ) && ! in_array( $result->get_error_code(), array( 'vwv_cf_unavailable', 'vwv_cf_response' ), true ) ) {
			return $result;
		}
		$after = self::vwv_snapshot( $context );
		if ( is_wp_error( $after ) ) {
			return self::vwv_error( 'uncertain' );
		}
		$next_owned = self::vwv_owned( $after, $context['ref'] );
		if ( is_wp_error( $next_owned ) || self::vwv_unrelated( $before, $context['ref'] ) !== self::vwv_unrelated( $after, $context['ref'] ) ) {
			return self::vwv_error( 'conflict' );
		}
		if ( ( 'remove' === $operation && null !== $next_owned ) || ( 'apply' === $operation && ! self::vwv_matches( $after, $next_owned, self::vwv_rule( $context ) ) ) ) {
			return self::vwv_error( 'uncertain' );
		}
		return self::vwv_observation( $context, $after );
	}

	/**
	 * Validates authorization, exact site scope and private credentials before HTTP.
	 *
	 * @since 1.0.0
	 * @param array       $config Trusted private configuration.
	 * @param array       $scope Server-approved route scope.
	 * @param string|null $nonce Mutation nonce, null for a read.
	 * @return array|WP_Error Checked context, disabled DTO or failure.
	 */
	private static function vwv_context( array $config, array $scope, ?string $nonce = null ): array|WP_Error {
		if ( ! current_user_can( 'manage_vwv' ) || ( null !== $nonce && ! wp_verify_nonce( $nonce, 'vwv_cloudflare' ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$config = self::vwv_config( $config );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		if ( ! $config['enabled'] ) {
			return array(
				'disabled'        => true,
				'status'          => 'disabled',
				'edge_validation' => 'not_requested',
			);
		}
		if ( array_diff( array_keys( $scope ), array( 'hostname', 'paths', 'query_names' ) ) || ! self::vwv_host( $scope['hostname'] ?? null ) || wp_parse_url( home_url( '/' ), PHP_URL_HOST ) !== $scope['hostname'] || ! is_array( $scope['paths'] ?? null ) || ! array_is_list( $scope['paths'] ) || 20 < count( $scope['paths'] ) || ! is_array( $scope['query_names'] ?? null ) || ! array_is_list( $scope['query_names'] ) || 10 < count( $scope['query_names'] ) || ! in_array( 'vwv_download', $scope['query_names'], true ) ) {
			return self::vwv_error( 'scope' );
		}
		foreach ( $scope['paths'] as $path ) {
			if ( ! is_string( $path ) || ! preg_match( '#^/[A-Za-z0-9/_-]{1,254}/$#D', $path ) || str_contains( $path, '//' ) || str_contains( $path, '..' ) ) {
				return self::vwv_error( 'scope' );
			}
		}
		foreach ( $scope['query_names'] as $name ) {
			if ( ! is_string( $name ) || ! preg_match( '/^vwv_[a-z_]{1,40}$/D', $name ) ) {
				return self::vwv_error( 'scope' );
			}
		}
		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) && '' !== $home_path ? $home_path : '/';
		if ( ! preg_match( '#^/[A-Za-z0-9/_.-]*$#D', $home_path ) ) {
			return self::vwv_error( 'scope' );
		}
		$scope['home_path']   = $home_path;
		$scope['paths']       = array_values( array_unique( $scope['paths'] ) );
		$scope['query_names'] = array_values( array_unique( $scope['query_names'] ) );
		sort( $scope['paths'] );
		sort( $scope['query_names'] );
		$key = hash( 'sha256', $config['zone_id'] . ':' . home_url( '/' ) );
		return array(
			'config'  => $config,
			'scope'   => $scope,
			'key'     => $key,
			'ref'     => 'vwv_private_' . substr( hash( 'sha256', home_url( '/' ) ), 0, 24 ),
			'binding' => hash_hmac( 'sha256', wp_json_encode( array( $config, $scope ) ), wp_salt( 'auth' ) ),
		);
	}

	/**
	 * Checks disabled-default typed configuration without persisting secrets.
	 *
	 * @since 1.0.0
	 * @param array $config Trusted private configuration.
	 * @return array|WP_Error Normalized private configuration.
	 */
	private static function vwv_config( array $config ): array|WP_Error {
		if ( array_diff( array_keys( $config ), array( 'enabled', 'zone_id', 'api_token', 'revision' ) ) || ( isset( $config['enabled'] ) && ! is_bool( $config['enabled'] ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$config = array_merge(
			array(
				'enabled'   => false,
				'zone_id'   => '',
				'api_token' => '',
				'revision'  => 1,
			),
			$config
		);
		if ( ! $config['enabled'] ) {
			return $config;
		}
		if ( ! self::vwv_id( $config['zone_id'] ) || ! is_string( $config['api_token'] ) || ! preg_match( '/^[A-Za-z0-9_-]{20,256}$/D', $config['api_token'] ) || ! is_int( $config['revision'] ) || 1 > $config['revision'] ) {
			return self::vwv_error( 'setup' );
		}
		return $config;
	}

	/**
	 * Reads a verified active zone followed by its cache-rule entrypoint.
	 *
	 * @since 1.0.0
	 * @param array $context Checked private context.
	 * @return array|WP_Error Bounded ruleset, including a genuinely missing entrypoint.
	 */
	private static function vwv_snapshot( array $context ): array|WP_Error {
		$zone = self::vwv_zone( $context );
		if ( is_wp_error( $zone ) ) {
			return $zone;
		}
		$result = self::vwv_http( $context, 'GET', '/rulesets/phases/http_request_cache_settings/entrypoint' );
		if ( is_wp_error( $result ) ) {
			return 'vwv_cf_missing' === $result->get_error_code() ? array(
				'id'    => '',
				'rules' => array(),
			) : $result;
		}
		if ( ! self::vwv_id( $result['id'] ?? null ) || 'zone' !== ( $result['kind'] ?? null ) || 'http_request_cache_settings' !== ( $result['phase'] ?? null ) || ! is_array( $result['rules'] ?? null ) || ! array_is_list( $result['rules'] ) || 1000 < count( $result['rules'] ) ) {
			return self::vwv_error( 'response' );
		}
		foreach ( $result['rules'] as $rule ) {
			if ( ! is_array( $rule ) || ! self::vwv_id( $rule['id'] ?? null ) || ! is_string( $rule['ref'] ?? '' ) || ! is_string( $rule['expression'] ?? null ) || ! is_string( $rule['action'] ?? null ) ) {
				return self::vwv_error( 'response' );
			}
		}
		return $result;
	}

	/**
	 * Confirms exact token-authorized zone ownership and current hostname membership.
	 *
	 * @since 1.0.0
	 * @param array $context Checked private context.
	 * @return array|WP_Error Actual active zone or failure.
	 */
	private static function vwv_zone( array $context ): array|WP_Error {
		$zone = self::vwv_http( $context, 'GET', '' );
		if ( is_wp_error( $zone ) ) {
			return $zone;
		}
		$host = $context['scope']['hostname'];
		if ( ( $zone['id'] ?? null ) !== $context['config']['zone_id'] || 'active' !== ( $zone['status'] ?? null ) || ! self::vwv_host( $zone['name'] ?? null ) || ( $host !== $zone['name'] && ! str_ends_with( $host, '.' . $zone['name'] ) ) ) {
			return self::vwv_error( 'zone' );
		}
		return $zone;
	}

	/**
	 * Builds a precise bypass expression including the actual query download route.
	 *
	 * @since 1.0.0
	 * @param array $context Checked private context.
	 * @return array Owned provider rule fields only.
	 */
	private static function vwv_rule( array $context ): array {
		$conditions   = array();
		$conditions[] = '(http.request.uri.path eq "' . $context['scope']['home_path'] . '" and http.request.uri.query ne "")';
		foreach ( $context['scope']['query_names'] as $name ) {
			$conditions[] = 'any(http.request.uri.args.names[*] eq "' . $name . '")';
		}
		foreach ( $context['scope']['paths'] as $path ) {
			$conditions[] = 'starts_with(http.request.uri.path, "' . $path . '")';
		}
		return array(
			'ref'               => $context['ref'],
			'description'       => 'VaultWeave protected routes: bypass cache',
			'expression'        => 'http.host eq "' . $context['scope']['hostname'] . '" and (' . implode( ' or ', $conditions ) . ')',
			'action'            => 'set_cache_settings',
			'action_parameters' => array( 'cache' => false ),
			'enabled'           => true,
		);
	}

	/**
	 * Finds exactly one owned reference without adopting unrelated provider rules.
	 *
	 * @since 1.0.0
	 * @param array  $snapshot Actual bounded ruleset.
	 * @param string $reference Exact site-specific reference.
	 * @return array|WP_Error|null Single owned rule, missing rule or ambiguity.
	 */
	private static function vwv_owned( array $snapshot, string $reference ): array|WP_Error|null {
		$found = null;
		foreach ( $snapshot['rules'] as $rule ) {
			if ( ( $rule['ref'] ?? null ) === $reference ) {
				if ( null !== $found ) {
					return self::vwv_error( 'ownership' );
				}
				$found = $rule;
			}
		}
		return $found;
	}

	/**
	 * Requires the owned cache bypass to be enabled and last in the actual phase.
	 *
	 * @since 1.0.0
	 * @param array      $snapshot Actual bounded ruleset.
	 * @param array|null $owned Located owned rule.
	 * @param array      $desired Exact expected owned definition.
	 * @return bool Whether the observed configuration has the required final ordering.
	 */
	private static function vwv_matches( array $snapshot, ?array $owned, array $desired ): bool {
		if ( null === $owned || ! $snapshot['rules'] || ( $snapshot['rules'][ count( $snapshot['rules'] ) - 1 ]['id'] ?? null ) !== $owned['id'] ) {
			return false;
		}
		foreach ( array( 'ref', 'expression', 'action', 'action_parameters', 'enabled' ) as $field ) {
			if ( ( $owned[ $field ] ?? null ) !== $desired[ $field ] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Compares unrelated rule definitions and order while ignoring provider timestamps.
	 *
	 * @since 1.0.0
	 * @param array  $snapshot Actual bounded ruleset.
	 * @param string $reference Exact owned reference.
	 * @return array Unrelated definitions in actual order.
	 */
	private static function vwv_unrelated( array $snapshot, string $reference ): array {
		$rules = array();
		foreach ( $snapshot['rules'] as $rule ) {
			if ( ( $rule['ref'] ?? null ) !== $reference ) {
				unset( $rule['version'], $rule['last_updated'] );
				$rules[] = $rule;
			}
		}
		return $rules;
	}

	/**
	 * Returns safe observed configuration without credentials or optimistic edge claims.
	 *
	 * @since 1.0.0
	 * @param array $context Checked private context.
	 * @param array $snapshot Actual bounded ruleset.
	 * @return array|WP_Error Safe observed configuration or reference ambiguity.
	 */
	private static function vwv_observation( array $context, array $snapshot ): array|WP_Error {
		$owned = self::vwv_owned( $snapshot, $context['ref'] );
		if ( is_wp_error( $owned ) ) {
			return $owned;
		}
		return array(
			'status'                 => null === $owned ? 'rule_missing' : ( self::vwv_matches( $snapshot, $owned, self::vwv_rule( $context ) ) ? 'rule_configuration_verified' : 'rule_conflict' ),
			'rule_id'                => $owned['id'] ?? '',
			'ruleset_id'             => $snapshot['id'],
			'reference'              => $context['ref'],
			'configuration_revision' => $context['config']['revision'],
			'scope_fingerprint'      => hash( 'sha256', wp_json_encode( $context['scope'] ) ),
			'edge_validation'        => 'DEFERRED-EXTERNAL-VALIDATION',
		);
	}

	/**
	 * Rejects secrets and ambiguous encodings before any purge or zone request.
	 *
	 * @since 1.0.0
	 * @param array $urls Main-created canonical nonsecret URLs.
	 * @param array $scope Checked protected scope.
	 * @return array|WP_Error Canonical bounded URLs or failure.
	 */
	private static function vwv_urls( array $urls, array $scope ): array|WP_Error {
		if ( ! array_is_list( $urls ) || ! $urls || 30 < count( $urls ) ) {
			return self::vwv_error( 'purge_scope' );
		}
		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) && '' !== $home_path ? $home_path : '/';
		foreach ( $urls as $url ) {
			if ( ! is_string( $url ) || 2048 < strlen( $url ) || preg_match( '/[^\x21-\x7e]/', $url ) ) {
				return self::vwv_error( 'purge_scope' );
			}
			$parts = wp_parse_url( $url );
			if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? null ) || ( $parts['host'] ?? null ) !== $scope['hostname'] || array_intersect( array_keys( $parts ), array( 'user', 'pass', 'port', 'fragment' ) ) || ( $parts['path'] ?? '/' ) !== $home_path || ! is_string( $parts['query'] ?? null ) ) {
				return self::vwv_error( 'purge_scope' );
			}
			$query = array();
			foreach ( explode( '&', $parts['query'] ) as $pair ) {
				$bits    = explode( '=', $pair, 2 );
				$name    = $bits[0];
				$value   = $bits[1] ?? '';
				$pattern = match ( $name ) {
					'vwv_download' => '/^[1-9][0-9]{0,18}$/D',
					'vwv_member', 'vwv_version' => '/^[a-f0-9]{32,64}$/D',
					'vwv_inline' => '/^[01]$/D',
					default => '',
				};
				if ( '' === $pattern || isset( $query[ $name ] ) || ! preg_match( $pattern, $value ) ) {
					return self::vwv_error( 'purge_scope' );
				}
				$query[ $name ] = $value;
			}
			if ( ! isset( $query['vwv_download'] ) ) {
				return self::vwv_error( 'purge_scope' );
			}
		}
		return array_values( array_unique( $urls ) );
	}

	/**
	 * Calls only the fixed approved API origin with a bounded verified JSON response.
	 *
	 * @since 1.0.0
	 * @param array  $context Checked private context.
	 * @param string $method Explicit supported provider operation.
	 * @param string $path Internal zone-relative API path.
	 * @param array  $body Internal bounded provider fields.
	 * @return array|WP_Error Provider result or redacted failure.
	 */
	private static function vwv_http( array $context, string $method, string $path, array $body = array() ): array|WP_Error {
		$url  = 'https://api.cloudflare.com/client/v4/zones/' . $context['config']['zone_id'] . $path;
		$args = array(
			'method'              => $method,
			'timeout'             => 20,
			'redirection'         => 0,
			'sslverify'           => true,
			'decompress'          => false,
			'limit_response_size' => 262145,
			'headers'             => array(
				'Authorization' => 'Bearer ' . $context['config']['api_token'],
				'Accept'        => 'application/json',
			),
		);
		if ( $body ) {
			$args['headers']['Content-Type'] = 'application/json';
			$args['body']                    = wp_json_encode( $body );
		}
		$response = wp_safe_remote_request( $url, $args );
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'unavailable' );
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( 200 > $status || 300 <= $status ) {
			$reason = match ( $status ) {
				401, 403 => 'setup',
				404 => 'missing',
				429 => 'throttled',
				default => 'unavailable',
			};
			return self::vwv_error( $reason );
		}
		$raw  = wp_remote_retrieve_body( $response );
		$data = 262144 >= strlen( $raw ) ? json_decode( $raw, true, 32 ) : null;
		if ( ! is_array( $data ) || true !== ( $data['success'] ?? null ) || ! is_array( $data['result'] ?? null ) || ! empty( $data['errors'] ) ) {
			return self::vwv_error( 'response' );
		}
		return $data['result'];
	}

	/**
	 * Updates only its private bounded namespace through the shared CAS engine.
	 *
	 * @since 1.0.0
	 * @param callable $callback Pure namespace transition.
	 * @return array|WP_Error Accepted namespace or failure.
	 */
	private static function vwv_change( callable $callback ): array|WP_Error {
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $callback ) {
				$space = $state['cloudflare'] ?? array(
					'schema' => 1,
					'sites'  => array(),
				);
				if ( ! is_array( $space ) || 1 !== ( $space['schema'] ?? null ) || ! is_array( $space['sites'] ?? null ) ) {
					return self::vwv_error( 'state' );
				}
				$next = $callback( $space );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				$state['cloudflare'] = $next;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['cloudflare'];
	}

	/**
	 * Checks exact provider identifiers without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate provider identifier.
	 * @return bool Whether the identifier is a lowercase provider ID.
	 */
	private static function vwv_id( mixed $value ): bool {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{32}$/D', $value );
	}

	/**
	 * Accepts bounded canonical ASCII DNS hosts only.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate exact hostname.
	 * @return bool Whether the hostname is canonical and safe in a provider expression.
	 */
	private static function vwv_host( mixed $value ): bool {
		return is_string( $value ) && 253 >= strlen( $value ) && 1 === preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $value );
	}

	/**
	 * Returns a credential-free failure with a truthful cache-validation boundary.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable safe failure reason.
	 * @return WP_Error Safe failure without provider payload or submitted URL.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error(
			'vwv_cf_' . $reason,
			__( 'Cloudflare cache protection could not be verified. Review the connection and protected routes in Advanced.', 'vaultweave' ),
			array(
				'reason'          => $reason,
				'edge_validation' => 'DEFERRED-EXTERNAL-VALIDATION',
			)
		);
	}
}
