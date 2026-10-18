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
	 * @param array  $guard Trusted exact gate namespace capture; empty only for absent legacy setup.
	 * @return array|WP_Error Observed provider configuration, never cache-proof evidence.
	 */
	public static function vwv_apply( array $config, array $scope, string $nonce, array $guard = array() ): array|WP_Error {
		return self::vwv_mutate( 'apply', $config, $scope, $nonce, $guard );
	}

	/**
	 * Deletes only the exact site-owned rule and verifies unrelated rules survive.
	 *
	 * @since 1.0.0
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Server-approved protected route scope.
	 * @param string $nonce Current administrator mutation nonce.
	 * @param array  $guard Trusted exact gate namespace capture; empty only for absent legacy setup.
	 * @return array|WP_Error Observed removal status.
	 */
	public static function vwv_remove( array $config, array $scope, string $nonce, array $guard = array() ): array|WP_Error {
		return self::vwv_mutate( 'remove', $config, $scope, $nonce, $guard );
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
	 * @param array  $guard Trusted exact gate namespace capture; empty only for absent legacy setup.
	 * @return array|WP_Error Reconciled observed result or explicit uncertainty.
	 */
	private static function vwv_mutate( string $operation, array $config, array $scope, string $nonce, array $guard = array() ): array|WP_Error {
		$context = self::vwv_context( $config, $scope, $nonce );
		if ( $context instanceof WP_Error || isset( $context['disabled'] ) ) {
			return $context;
		}
		$state = VWV_Admission::vwv_read();
		if ( $state instanceof WP_Error ) {
			return $state;
		}
		if ( array() === $guard ) {
			if ( array_key_exists( 'gate_configuration', $state ) ) {
				return self::vwv_error( 'configuration_guard' );
			}
			$guard = array(
				'present' => false,
				'value'   => array(),
			);
		}
		if ( ! self::vwv_guard( $guard ) || ! self::vwv_guard_current( $state, $guard ) ) {
			return self::vwv_error( 'configuration_changed' );
		}
		$native = self::vwv_native();
		if ( $native instanceof WP_Error ) {
			return $native;
		}
		$ticket            = bin2hex( random_bytes( 24 ) );
		$context['guard']  = $guard;
		$context['native'] = $native;
		$context['lease']  = array(
			'schema'    => 2,
			'ticket'    => $ticket,
			'binding'   => $context['binding'],
			'revision'  => 1,
			'phase'     => 'claimed',
			'operation' => $operation,
			'at'        => time(),
			'actor'     => $native['actor'],
			'gate'      => array(
				'present' => $guard['present'],
				'digest'  => hash( 'sha256', wp_json_encode( $guard['value'] ) ),
			),
			'before'    => null,
			'intent'    => hash( 'sha256', wp_json_encode( array( $operation, $context['binding'], self::vwv_rule( $context ) ) ) ),
		);
		$leased            = self::vwv_change(
			static function ( $space ) use ( $context ) {
				$entry = $space['sites'][ $context['key'] ] ?? array();
				if ( isset( $entry['lease'] ) ) {
					return self::vwv_candidate_error( 'busy' );
				}
				if ( ! isset( $space['sites'][ $context['key'] ] ) && 16 <= count( $space['sites'] ) ) {
					return self::vwv_candidate_error( 'capacity' );
				}
				$entry['lease']                    = $context['lease'];
				$space['sites'][ $context['key'] ] = $entry;
				return $space;
			},
			$guard,
			$native
		);
		if ( $leased instanceof WP_Error ) {
			return $leased;
		}
		try {
			$execution = self::vwv_execute( $operation, $context );
		} catch ( Throwable ) {
			return self::vwv_error( 'uncertain' );
		}
		if ( $execution instanceof WP_Error ) {
			return $execution;
		}
		$outcome = $execution['outcome'];
		$lease   = $execution['lease'];
		if ( $outcome instanceof WP_Error && $execution['writing'] ) {
			$next          = $lease;
			$next['phase'] = 'uncertain';
			++$next['revision'];
			$changed = self::vwv_transition( $context, $lease, $next );
			return $changed instanceof WP_Error ? $changed : $outcome;
		}
		$at       = time();
		$released = self::vwv_change(
			static function ( $space ) use ( $context, $lease, $outcome, $at ) {
				$entry = $space['sites'][ $context['key'] ] ?? array();
				if ( ( $entry['lease'] ?? null ) !== $lease ) {
					return self::vwv_candidate_error( 'stale' );
				}
				$entry['terminal'] = array(
					'schema'    => 1,
					'ticket'    => $lease['ticket'],
					'binding'   => $lease['binding'],
					'revision'  => $lease['revision'] + 1,
					'operation' => $lease['operation'],
					'phase'     => $outcome instanceof WP_Error ? 'no_write' : 'observed',
					'outcome'   => $outcome instanceof WP_Error ? $outcome->get_error_code() : $outcome['status'],
					'at'        => $at,
					'before'    => $lease['before'],
					'intent'    => $lease['intent'],
				);
				unset( $entry['lease'] );
				if ( ! ( $outcome instanceof WP_Error ) ) {
					$entry['observed'] = array(
						'status'     => $outcome['status'],
						'rule_id'    => $outcome['rule_id'],
						'ruleset_id' => $outcome['ruleset_id'],
						'binding'    => $context['binding'],
						'at'         => $at,
					);
				}
				$space['sites'][ $context['key'] ] = $entry;
				return $space;
			},
			$guard,
			$native
		);
		return $released instanceof WP_Error ? $released : $outcome;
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
		$lease  = $context['lease'];
		$before = self::vwv_snapshot( $context );
		if ( $before instanceof WP_Error ) {
			return array(
				'outcome' => $before,
				'lease'   => $lease,
				'writing' => false,
			);
		}
		$owned = self::vwv_owned( $before, $context['ref'] );
		if ( $owned instanceof WP_Error ) {
			return array(
				'outcome' => $owned,
				'lease'   => $lease,
				'writing' => false,
			);
		}
		$next           = $lease;
		$next['before'] = $before;
		$next['phase']  = 'prepared';
		++$next['revision'];
		$changed = self::vwv_transition( $context, $lease, $next );
		if ( $changed instanceof WP_Error ) {
			return $changed;
		}
		$lease   = $next;
		$desired = self::vwv_rule( $context );
		if ( ( 'remove' === $operation && null === $owned ) || ( 'apply' === $operation && self::vwv_matches( $before, $owned, $desired ) ) ) {
			return array(
				'outcome' => self::vwv_observation( $context, $before ),
				'lease'   => $lease,
				'writing' => false,
			);
		}
		if ( ! self::vwv_native_current( $context['native'] ) ) {
			return array(
				'outcome' => self::vwv_error( 'permission' ),
				'lease'   => $lease,
				'writing' => false,
			);
		}
		$next          = $lease;
		$next['phase'] = 'writing';
		++$next['revision'];
		$changed = self::vwv_transition( $context, $lease, $next );
		if ( $changed instanceof WP_Error ) {
			return $changed;
		}
		$lease = $next;
		if ( ! self::vwv_native_current( $context['native'] ) ) {
			return array(
				'outcome' => self::vwv_error( 'permission' ),
				'lease'   => $lease,
				'writing' => true,
			);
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
		if ( $result instanceof WP_Error && ! in_array( $result->get_error_code(), array( 'vwv_cf_unavailable', 'vwv_cf_response' ), true ) ) {
			return array(
				'outcome' => $result,
				'lease'   => $lease,
				'writing' => true,
			);
		}
		$after = self::vwv_snapshot( $context );
		if ( $after instanceof WP_Error ) {
			return array(
				'outcome' => self::vwv_error( 'uncertain' ),
				'lease'   => $lease,
				'writing' => true,
			);
		}
		$next_owned = self::vwv_owned( $after, $context['ref'] );
		if ( $next_owned instanceof WP_Error || self::vwv_unrelated( $before, $context['ref'] ) !== self::vwv_unrelated( $after, $context['ref'] ) ) {
			return array(
				'outcome' => self::vwv_error( 'conflict' ),
				'lease'   => $lease,
				'writing' => true,
			);
		}
		if ( ( 'remove' === $operation && null !== $next_owned ) || ( 'apply' === $operation && ! self::vwv_matches( $after, $next_owned, self::vwv_rule( $context ) ) ) ) {
			return array(
				'outcome' => self::vwv_error( 'uncertain' ),
				'lease'   => $lease,
				'writing' => true,
			);
		}
		return array(
			'outcome' => self::vwv_observation( $context, $after ),
			'lease'   => $lease,
			'writing' => true,
		);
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
		if ( array_diff( array_keys( $scope ), array( 'hostname', 'paths', 'query_names', 'exact_paths' ) ) || ! self::vwv_host( $scope['hostname'] ?? null ) || wp_parse_url( home_url( '/' ), PHP_URL_HOST ) !== $scope['hostname'] || ! is_array( $scope['paths'] ?? null ) || ! array_is_list( $scope['paths'] ) || 20 < count( $scope['paths'] ) || ! is_array( $scope['query_names'] ?? null ) || ! array_is_list( $scope['query_names'] ) || 10 < count( $scope['query_names'] ) || ! in_array( 'vwv_download', $scope['query_names'], true ) ) {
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
		$exact_paths = array_key_exists( 'exact_paths', $scope ) ? $scope['exact_paths'] : array();
		if ( ! is_array( $exact_paths ) || ! array_is_list( $exact_paths ) || 20 < count( $exact_paths ) ) {
			return self::vwv_error( 'scope' );
		}
		foreach ( $exact_paths as $path ) {
			if ( ! is_string( $path ) || ! preg_match( '#^/[A-Za-z0-9/_.-]{0,254}$#D', $path ) || str_contains( $path, '//' ) || preg_match( '#(?:^|/)\.{1,2}(?:/|$)#D', $path ) ) {
				return self::vwv_error( 'scope' );
			}
		}
		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) && '' !== $home_path ? $home_path : '/';
		if ( ! preg_match( '#^/[A-Za-z0-9/_.-]*$#D', $home_path ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( $exact_paths ) {
			$scope['exact_paths'] = array_values( array_unique( $exact_paths ) );
			sort( $scope['exact_paths'] );
		} else {
			unset( $scope['exact_paths'] );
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
		foreach ( $context['scope']['exact_paths'] ?? array() as $path ) {
			$conditions[] = '(http.request.uri.path eq "' . $path . '")';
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
	 * @param array    $guard Exact prepared gate namespace capture.
	 * @param array    $native Actual request-local manager capture.
	 * @return array|WP_Error Accepted namespace or failure.
	 */
	private static function vwv_change( callable $callback, array $guard = array(), array $native = array() ): array|WP_Error {
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $callback, $guard, $native ) {
				if ( ! self::vwv_guard( $guard ) || ! self::vwv_guard_current( $state, $guard ) || ! self::vwv_native_candidate( $native ) ) {
					return self::vwv_candidate_error( 'configuration_changed' );
				}
				$space = self::vwv_ledger( $state );
				if ( $space instanceof WP_Error ) {
					return $space;
				}
				$next = $callback( $space );
				if ( $next instanceof WP_Error ) {
					return $next;
				}
				$checked = self::vwv_ledger( array( 'cloudflare' => $next ) );
				if ( $checked instanceof WP_Error ) {
					return $checked;
				}
				$state['cloudflare'] = $next;
				return $state;
			}
		);
		if ( $result instanceof WP_Error ) {
			$code = $result->get_error_code();
			return str_starts_with( $code, 'vwv_cf_' ) ? self::vwv_error( substr( $code, 7 ) ) : $result;
		}
		return $result['cloudflare'];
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

	/**
	 * Builds a hook-free candidate error; customer text is prepared outside CAS.
	 *
	 * @since 1.0.0
	 * @param string $reason Fixed internal reason.
	 * @return WP_Error Empty native error container with a stable code.
	 */
	private static function vwv_candidate_error( string $reason ): WP_Error {
		$error                                = new WP_Error();
		$error->errors[ 'vwv_cf_' . $reason ] = array( '' );
		return $error;
	}

	/**
	 * Rejects mutable aliases and nonnative values without calling user code.
	 *
	 * @since 1.0.0
	 * @param mixed $value Private owned data tree.
	 * @return bool Whether the tree contains only immutable native values.
	 */
	private static function vwv_immutable( mixed $value ): bool {
		$queue = array( $value );
		while ( $queue ) {
			$item = array_pop( $queue );
			if ( is_array( $item ) ) {
				foreach ( array_keys( $item ) as $key ) {
					if ( null !== ReflectionReference::fromArrayElement( $item, $key ) ) {
						return false;
					}
					$queue[] = $item[ $key ];
				}
			} elseif ( ! ( null === $item || is_bool( $item ) || is_int( $item ) || is_string( $item ) || ( is_float( $item ) && is_finite( $item ) ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Checks a trusted exact encrypted-namespace capture, never browser authority.
	 *
	 * @since 1.0.0
	 * @param array $guard Prepared namespace presence and value.
	 * @return bool Whether the native immutable guard has its exact schema.
	 */
	private static function vwv_guard( array $guard ): bool {
		return array_keys( $guard ) === array( 'present', 'value' ) && is_bool( $guard['present'] ) && is_array( $guard['value'] ) && ( $guard['present'] || array() === $guard['value'] ) && self::vwv_immutable( $guard );
	}

	/**
	 * Compares current supplied candidate only, without a persistence refresh.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @param array $guard Checked exact namespace capture.
	 * @return bool Whether presence and native value remain identical.
	 */
	private static function vwv_guard_current( array $state, array $guard ): bool {
		return array_key_exists( 'gate_configuration', $state ) === $guard['present'] && ( ! $guard['present'] || $state['gate_configuration'] === $guard['value'] );
	}

	/**
	 * Captures actual current native manager and session outside candidate work.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Request-local native identity or unavailable authority.
	 */
	private static function vwv_native(): array|WP_Error {
		$user    = wp_get_current_user();
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		if ( ! is_object( $user ) || $user->ID !== $actor || 1 > $actor || ! is_string( $session ) || '' === $session || ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		return array(
			'user'    => $user,
			'actor'   => $actor,
			'session' => $session,
			'cookie'  => self::vwv_cookie(),
		);
	}

	/**
	 * Digests exact current cookie bytes without authentication hooks.
	 *
	 * @since 1.0.0
	 * @return string Current request cookie digest or malformed sentinel.
	 */
	private static function vwv_cookie(): string {
		if ( ! defined( 'LOGGED_IN_COOKIE' ) || ! isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return hash( 'sha256', '' );
		}
		if ( ! is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return 'invalid';
		}
		return hash( 'sha256', filter_var( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ), FILTER_SANITIZE_ENCODED ) );
	}

	/**
	 * Rechecks the captured native object and cookie without invoking hooks.
	 *
	 * @since 1.0.0
	 * @param array $native Genuine private native capture.
	 * @return bool Whether the supplied request still has that exact native actor.
	 */
	private static function vwv_native_candidate( array $native ): bool {
		return isset( $native['user'], $native['actor'], $native['cookie'] ) && is_object( $native['user'] ) && is_int( $native['actor'] ) && 0 < $native['actor'] && ( $GLOBALS['current_user'] ?? null ) === $native['user'] && $native['user']->ID === $native['actor'] && self::vwv_cookie() === $native['cookie'];
	}

	/**
	 * Rechecks actual native session and capability outside a candidate callback.
	 *
	 * @since 1.0.0
	 * @param array $native Genuine initial native capture.
	 * @return bool Whether the original manager still owns this request.
	 */
	private static function vwv_native_current( array $native ): bool {
		return self::vwv_native_candidate( $native ) && get_current_user_id() === $native['actor'] && wp_get_session_token() === $native['session'] && current_user_can( 'manage_vwv' );
	}

	/**
	 * Checks the exact bounded provider snapshot without serialization callbacks.
	 *
	 * @since 1.0.0
	 * @param mixed $snapshot Previously validated provider response.
	 * @return bool Whether the private snapshot fits the existing response limits.
	 */
	private static function vwv_before( mixed $snapshot ): bool {
		if ( ! is_array( $snapshot ) || ! self::vwv_immutable( $snapshot ) || ! is_string( $snapshot['id'] ?? null ) || ( '' !== $snapshot['id'] && ! self::vwv_id( $snapshot['id'] ) ) || ! is_array( $snapshot['rules'] ?? null ) || ! array_is_list( $snapshot['rules'] ) || 1000 < count( $snapshot['rules'] ) ) {
			return false;
		}
		if ( '' === $snapshot['id'] ) {
			if ( array_keys( $snapshot ) !== array( 'id', 'rules' ) || array() !== $snapshot['rules'] ) {
				return false;
			}
		} elseif ( 'zone' !== ( $snapshot['kind'] ?? null ) || 'http_request_cache_settings' !== ( $snapshot['phase'] ?? null ) ) {
			return false;
		}
		foreach ( $snapshot['rules'] as $rule ) {
			if ( ! is_array( $rule ) || ! self::vwv_id( $rule['id'] ?? null ) || ! is_string( $rule['ref'] ?? '' ) || ! is_string( $rule['expression'] ?? null ) || ! is_string( $rule['action'] ?? null ) ) {
				return false;
			}
		}
		$encoded = wp_json_encode( $snapshot, 0, 32 );
		return is_string( $encoded ) && 262144 >= strlen( $encoded );
	}

	/**
	 * Validates one bounded nonexpiring ownership record or retained legacy claim.
	 *
	 * @since 1.0.0
	 * @param mixed $lease Existing private operation ownership.
	 * @return bool Whether the record can be preserved without guessing its safety.
	 */
	private static function vwv_lease( mixed $lease ): bool {
		if ( ! is_array( $lease ) || ! self::vwv_immutable( $lease ) ) {
			return false;
		}
		if ( ! isset( $lease['schema'] ) ) {
			return array_keys( $lease ) === array( 'ticket', 'expires', 'binding' ) && is_string( $lease['ticket'] ) && '' !== $lease['ticket'] && 128 >= strlen( $lease['ticket'] ) && is_int( $lease['expires'] ) && is_string( $lease['binding'] ) && 128 >= strlen( $lease['binding'] );
		}
		return array_keys( $lease ) === array( 'schema', 'ticket', 'binding', 'revision', 'phase', 'operation', 'at', 'actor', 'gate', 'before', 'intent' ) && 2 === $lease['schema'] && is_string( $lease['ticket'] ) && 1 === preg_match( '/^[a-f0-9]{48}$/D', $lease['ticket'] ) && self::vwv_digest( $lease['binding'] ) && is_int( $lease['revision'] ) && 1 <= $lease['revision'] && 100 >= $lease['revision'] && in_array( $lease['phase'], array( 'claimed', 'prepared', 'writing', 'uncertain' ), true ) && in_array( $lease['operation'], array( 'apply', 'remove' ), true ) && is_int( $lease['at'] ) && 0 < $lease['at'] && is_int( $lease['actor'] ) && 0 < $lease['actor'] && is_array( $lease['gate'] ) && array_keys( $lease['gate'] ) === array( 'present', 'digest' ) && is_bool( $lease['gate']['present'] ) && self::vwv_digest( $lease['gate']['digest'] ) && ( 'claimed' === $lease['phase'] ? null === $lease['before'] : self::vwv_before( $lease['before'] ) ) && self::vwv_digest( $lease['intent'] );
	}

	/**
	 * Checks a fixed lowercase SHA256 digest.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @return bool Whether its exact native representation is valid.
	 */
	private static function vwv_digest( mixed $value ): bool {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $value );
	}

	/**
	 * Validates the single retained terminal receipt without adding a history engine.
	 *
	 * @since 1.0.0
	 * @param mixed $record Exact last known terminal evidence.
	 * @return bool Whether every bounded terminal field is present and valid.
	 */
	private static function vwv_terminal( mixed $record ): bool {
		return is_array( $record ) && self::vwv_immutable( $record ) && array_keys( $record ) === array( 'schema', 'ticket', 'binding', 'revision', 'operation', 'phase', 'outcome', 'at', 'before', 'intent' ) && 1 === $record['schema'] && is_string( $record['ticket'] ) && 1 === preg_match( '/^[a-f0-9]{48}$/D', $record['ticket'] ) && self::vwv_digest( $record['binding'] ) && is_int( $record['revision'] ) && 1 < $record['revision'] && 100 >= $record['revision'] && in_array( $record['operation'], array( 'apply', 'remove' ), true ) && in_array( $record['phase'], array( 'no_write', 'observed' ), true ) && is_string( $record['outcome'] ) && 1 === preg_match( '/^[a-z_]{1,64}$/D', $record['outcome'] ) && is_int( $record['at'] ) && 0 < $record['at'] && ( null === $record['before'] || self::vwv_before( $record['before'] ) ) && self::vwv_digest( $record['intent'] );
	}

	/**
	 * Validates only the existing private ledger, leaving unrelated state untouched.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied Admission candidate.
	 * @return array|WP_Error Existing bounded ledger or hook-free denial.
	 */
	private static function vwv_ledger( array $state ): array|WP_Error {
		$space = array_key_exists( 'cloudflare', $state ) ? $state['cloudflare'] : array(
			'schema' => 1,
			'sites'  => array(),
		);
		if ( ! is_array( $space ) || ! self::vwv_immutable( $space ) || array_keys( $space ) !== array( 'schema', 'sites' ) || 1 !== $space['schema'] || ! is_array( $space['sites'] ) || 16 < count( $space['sites'] ) ) {
			return self::vwv_candidate_error( 'state' );
		}
		foreach ( $space['sites'] as $key => $entry ) {
			if ( ! self::vwv_digest( $key ) || ! is_array( $entry ) || array_diff( array_keys( $entry ), array( 'lease', 'observed', 'terminal' ) ) || ( array_key_exists( 'lease', $entry ) && ! self::vwv_lease( $entry['lease'] ) ) || ( array_key_exists( 'terminal', $entry ) && ! self::vwv_terminal( $entry['terminal'] ) ) ) {
				return self::vwv_candidate_error( 'state' );
			}
			if ( array_key_exists( 'observed', $entry ) ) {
				$seen = $entry['observed'];
				if ( ! is_array( $seen ) || array_keys( $seen ) !== array( 'status', 'rule_id', 'ruleset_id', 'binding', 'at' ) || ! in_array( $seen['status'], array( 'rule_missing', 'rule_configuration_verified', 'rule_conflict' ), true ) || ! is_string( $seen['rule_id'] ) || ( '' !== $seen['rule_id'] && ! self::vwv_id( $seen['rule_id'] ) ) || ! is_string( $seen['ruleset_id'] ) || ( '' !== $seen['ruleset_id'] && ! self::vwv_id( $seen['ruleset_id'] ) ) || ! self::vwv_digest( $seen['binding'] ) || ! is_int( $seen['at'] ) || 0 >= $seen['at'] ) {
					return self::vwv_candidate_error( 'state' );
				}
			}
		}
		return $space;
	}

	/**
	 * Fences gate revisions against any retained provider operation in the same CAS.
	 *
	 * @since 1.0.0
	 * @param array $candidate Current whole Admission candidate, never reread here.
	 * @return true|WP_Error Pure permission to change config or a retained busy state.
	 */
	public static function vwv_configuration_state( array $candidate ): true|WP_Error {
		$space = self::vwv_ledger( $candidate );
		if ( $space instanceof WP_Error ) {
			return $space;
		}
		foreach ( $space['sites'] as $entry ) {
			if ( array_key_exists( 'lease', $entry ) ) {
				return self::vwv_candidate_error( 'busy' );
			}
		}
		return true;
	}

	/**
	 * Advances only the same exact claim and revision under its original bindings.
	 *
	 * @since 1.0.0
	 * @param array $context Initial private native context.
	 * @param array $before Exact current operation ownership.
	 * @param array $after Next bounded ownership state.
	 * @return array|WP_Error Committed ledger or stale/configuration denial.
	 */
	private static function vwv_transition( array $context, array $before, array $after ): array|WP_Error {
		return self::vwv_change(
			static function ( $space ) use ( $context, $before, $after ) {
				if ( ( $space['sites'][ $context['key'] ]['lease'] ?? null ) !== $before ) {
					return self::vwv_candidate_error( 'stale' );
				}
				$space['sites'][ $context['key'] ]['lease'] = $after;
				return $space;
			},
			$context['guard'],
			$context['native']
		);
	}

	/**
	 * Reports the actual owned operation without exposing private provider snapshots.
	 *
	 * @since 1.0.0
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Current server-approved scope.
	 * @param string $nonce Current manager nonce for vwv_cloudflare.
	 * @return array|WP_Error Safe current operation or native authorization failure.
	 */
	public static function vwv_operation_status( array $config, array $scope, string $nonce ): array|WP_Error {
		$context = self::vwv_context( $config, $scope, $nonce );
		if ( $context instanceof WP_Error || isset( $context['disabled'] ) ) {
			return $context;
		}
		$state = VWV_Admission::vwv_read();
		$space = $state instanceof WP_Error ? $state : self::vwv_ledger( $state );
		if ( $space instanceof WP_Error ) {
			return $space;
		}
		$lease = $space['sites'][ $context['key'] ]['lease'] ?? null;
		return array(
			'status'          => null === $lease ? 'idle' : 'manual_review_required',
			'claim'           => $lease['ticket'] ?? '',
			'revision'        => $lease['revision'] ?? 0,
			'phase'           => $lease['phase'] ?? ( null === $lease ? 'idle' : 'legacy_unknown' ),
			'operation'       => $lease['operation'] ?? '',
			'intent'          => $lease['intent'] ?? '',
			'before_digest'   => isset( $lease['before'] ) ? hash( 'sha256', wp_json_encode( $lease['before'] ) ) : '',
			'recovery'        => 'unavailable',
			'edge_validation' => 'DEFERRED-EXTERNAL-VALIDATION',
		);
	}

	/**
	 * Rejects recovery without a genuine current stopped-worker bridge.
	 *
	 * @since 1.0.0
	 * @param array  $config Trusted private configuration.
	 * @param array  $scope Current server-approved scope.
	 * @param string $nonce Current manager nonce.
	 * @param string $claim Exact retained operation claim.
	 * @param int    $revision Exact retained operation revision.
	 * @param string $recovery_handle Untrusted input, never proof of worker quiescence.
	 * @return WP_Error Stale or explicitly unavailable recovery, with ownership retained.
	 */
	public static function vwv_reconcile( array $config, array $scope, string $nonce, string $claim, int $revision, string $recovery_handle = '' ): WP_Error {
		$status = self::vwv_operation_status( $config, $scope, $nonce );
		if ( $status instanceof WP_Error ) {
			return $status;
		}
		if ( 'manual_review_required' !== ( $status['status'] ?? '' ) || $status['claim'] !== $claim || $status['revision'] !== $revision || '' === $claim ) {
			return self::vwv_error( 'stale' );
		}
		if ( '' !== $recovery_handle && ! preg_match( '/^[a-f0-9]{32,128}$/D', $recovery_handle ) ) {
			return self::vwv_error( 'recovery_unavailable' );
		}
		return self::vwv_error( 'recovery_unavailable' );
	}
}
