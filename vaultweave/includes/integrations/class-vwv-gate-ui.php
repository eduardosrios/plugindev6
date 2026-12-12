<?php
/**
 * Manager controls for optional bot gates and protected-route cache bypass.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes actual domain actions without inventing dependent runtime authority.
 *
 * @since 1.0.0
 */
final class VWV_Gate_UI {

	/**
	 * Registers structural hooks only; configuration and HTTP remain lazy.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register(): void {
		add_action( 'init', array( __CLASS__, 'vwv_assets' ) );
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_integrations' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_notices' ) );
		add_action( 'admin_post_vwv_gates', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'wp_ajax_vwv_gates', array( __CLASS__, 'vwv_ajax' ) );
	}

	/**
	 * Registers assets at the native initialization boundary without eager enqueue.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_assets(): void {
		$base = plugin_dir_url( dirname( __DIR__, 2 ) . '/vaultweave.php' );
		wp_register_script( 'vwv-gates', $base . 'assets/js/gates.js', array(), '1.0.0', true );
		wp_register_style( 'vwv-gates', $base . 'assets/css/gates.css', array(), '1.0.0' );
	}

	/**
	 * Produces a local nonsecret denial outside domain mutation callbacks.
	 *
	 * @since 1.0.0
	 * @param string $reason Fixed safe reason.
	 * @return WP_Error Nondisclosing customer error.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error( 'vwv_gate_ui_' . $reason, __( 'The gate action was not completed. Reload the current setup and review its status before trying a new action. A changed or uncertain remote result requires inspection, not an automatic repeat.', 'vaultweave' ) );
	}

	/**
	 * Returns one native same-host canonical path, never an arbitrary browser path.
	 *
	 * @since 1.0.0
	 * @param string $url Actual native URL.
	 * @param string $host Current exact home hostname.
	 * @return string|WP_Error Canonical path or unavailable mapping.
	 */
	private static function vwv_path( string $url, string $host ): string|WP_Error {
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || ( $parts['host'] ?? '' ) !== $host || ! in_array( $parts['scheme'] ?? '', array( 'http', 'https' ), true ) || ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) || isset( $parts['fragment'] ) || isset( $parts['query'] ) ) {
			return self::vwv_error( 'route_mapping' );
		}
		$path = $parts['path'] ?? '/';
		if ( ! preg_match( '#^/[A-Za-z0-9/_.-]{0,254}$#D', $path ) || str_contains( $path, '//' ) || preg_match( '#(?:^|/)\.{1,2}(?:/|$)#D', $path ) ) {
			return self::vwv_error( 'route_mapping' );
		}
		return $path;
	}

	/**
	 * Derives actual protected route scope from native URLs and selected native pages.
	 *
	 * @since 1.0.0
	 * @param array $private_config Exact internal prepared configuration and selection.
	 * @return array|WP_Error Actual bounded domain scope, never protection proof.
	 */
	public static function vwv_scope( array $private_config ): array|WP_Error {
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		if ( ! is_string( $host ) || ! preg_match( '/^(?=.{1,253}$)[a-z0-9]+(?:[a-z0-9.-]*[a-z0-9])?$/D', $host ) || ! current_user_can( 'manage_vwv' ) || ! is_array( $private_config['selection']['private_pages'] ?? null ) || ! array_is_list( $private_config['selection']['private_pages'] ) || 20 < count( $private_config['selection']['private_pages'] ) ) {
			return self::vwv_error( 'route_mapping' );
		}
		$paths = array();
		$admin = self::vwv_path( admin_url( '/' ), $host );
		$rest  = rest_url( 'vaultweave/v1/' );
		if ( $admin instanceof WP_Error ) {
			return $admin;
		}
		$paths[] = trailingslashit( $admin );
		if ( null === wp_parse_url( $rest, PHP_URL_QUERY ) ) {
			$path = self::vwv_path( $rest, $host );
			if ( $path instanceof WP_Error ) {
				return $path;
			}
			$paths[] = trailingslashit( $path );
		}
		$login = self::vwv_path( site_url( 'wp-login.php', 'login' ), $host );
		if ( $login instanceof WP_Error ) {
			return $login;
		}
		$exact = array( $login );
		foreach ( $private_config['selection']['private_pages'] as $id ) {
			if ( ! is_int( $id ) || 1 > $id ) {
				return self::vwv_error( 'route_mapping' );
			}
			$post = get_post( $id );
			if ( ! is_int( $id ) || ! $post || 'page' !== $post->post_type || ! current_user_can( 'edit_post', $id ) || ! current_user_can( 'read_post', $id ) ) {
				return self::vwv_error( 'route_mapping' );
			}
			$url  = get_permalink( $id );
			$path = is_string( $url ) ? self::vwv_path( $url, $host ) : self::vwv_error( 'route_mapping' );
			if ( $path instanceof WP_Error ) {
				return $path;
			}
			$exact[] = $path;
		}
		$exact = array_values( array_unique( $exact ) );
		if ( 20 < count( $exact ) ) {
			return self::vwv_error( 'scope_capacity' );
		}
		return array(
			'hostname'    => $host,
			'paths'       => $paths,
			'query_names' => array( 'vwv_download' ),
			'exact_paths' => $exact,
		);
	}

	/**
	 * Runs a manager-authorized exact-revision native configuration/domain action.
	 *
	 * @since 1.0.0
	 * @param string $operation Save, inspect, apply, remove, purge, files or pages.
	 * @param array  $input Typed bounded action fields, never URLs or credentials DTOs.
	 * @param string $nonce Native current manager nonce.
	 * @param int    $revision Exact current configuration revision.
	 * @return array|WP_Error Safe result; unknown effects are never blindly repeated.
	 */
	public static function vwv_action( string $operation, array $input, string $nonce, int $revision ): array|WP_Error {
		if ( ! VWV_Gate_Configuration::vwv_admin( $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$status = VWV_Gate_Configuration::vwv_status();
		if ( $status instanceof WP_Error || $revision !== $status['revision'] ) {
			return self::vwv_error( 'stale' );
		}
		if ( 'save' === $operation ) {
			return VWV_Gate_Configuration::vwv_save( $input, $revision, $nonce );
		}
		if ( in_array( $operation, array( 'files', 'pages' ), true ) ) {
			if ( array_keys( $input ) !== array( 'page' ) || ! is_int( $input['page'] ) ) {
				return self::vwv_error( 'input' );
			}
			return 'files' === $operation ? VWV_Gate_Configuration::vwv_files( $input['page'] ) : VWV_Gate_Configuration::vwv_pages( $input['page'] );
		}
		if ( ! in_array( $operation, array( 'inspect', 'apply', 'remove', 'purge' ), true ) || ( 'purge' === $operation ? array_keys( $input ) !== array( 'files' ) : array() !== $input ) ) {
			return self::vwv_error( 'input' );
		}
		$actor    = get_current_user_id();
		$session  = wp_get_session_token();
		$state    = VWV_Admission::vwv_read();
		$prepared = $state instanceof WP_Error ? $state : VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $prepared instanceof WP_Error ) {
			return $prepared;
		}
		try {
			$current = VWV_Gate_Configuration::vwv_candidate( $state, $prepared['handle'] );
			$config  = $current instanceof WP_Error ? $current : $current['configs']['cloudflare'];
			if ( $config instanceof WP_Error || ! $config['enabled'] || ! is_callable( array( 'VWV_Cloudflare', 'vwv_inspect' ) ) ) {
				return self::vwv_error( 'setup_required' );
			}
			$scope = self::vwv_scope( $current );
			if ( $scope instanceof WP_Error ) {
				return $scope;
			}
			$domain_nonce = wp_create_nonce( 'vwv_cloudflare' );
			if ( 'purge' === $operation ) {
				if ( ! is_array( $input['files'] ) || ! array_is_list( $input['files'] ) || ! $input['files'] || 30 < count( $input['files'] ) ) {
					return self::vwv_error( 'input' );
				}
				$urls = array();
				foreach ( $input['files'] as $id ) {
					if ( ! is_int( $id ) || 1 > $id || VWV_Store::vwv_record( $id ) instanceof WP_Error || VWV_Policy::vwv_check( $id, get_current_user_id() ) instanceof WP_Error ) {
						return self::vwv_error( 'permission' );
					}
					$urls[] = add_query_arg( 'vwv_download', $id, home_url( '/' ) );
				}
				$result = VWV_Cloudflare::vwv_purge( $config, $scope, array_values( array_unique( $urls ) ), $domain_nonce );
			} elseif ( 'inspect' === $operation ) {
				$result = VWV_Cloudflare::vwv_inspect( $config, $scope );
			} elseif ( 'apply' === $operation ) {
				$result = VWV_Cloudflare::vwv_apply(
					$config,
					$scope,
					$domain_nonce,
					array(
						'present' => array_key_exists( 'gate_configuration', $state ),
						'value'   => $state['gate_configuration'] ?? array(),
					)
				);
			} else {
				$result = VWV_Cloudflare::vwv_remove(
					$config,
					$scope,
					$domain_nonce,
					array(
						'present' => array_key_exists( 'gate_configuration', $state ),
						'value'   => $state['gate_configuration'] ?? array(),
					)
				);
			}
			$after = VWV_Admission::vwv_read();
			if ( $after instanceof WP_Error || VWV_Gate_Configuration::vwv_candidate( $after, $prepared['handle'] ) instanceof WP_Error || ! VWV_Gate_Configuration::vwv_admin( $nonce ) || get_current_user_id() !== $actor || wp_get_session_token() !== $session || self::vwv_scope( $current ) !== $scope ) {
				return self::vwv_error( 'changed_after_transport' );
			}
			$operation_status = VWV_Cloudflare::vwv_operation_status( $config, $scope, $domain_nonce );
			if ( $operation_status instanceof WP_Error ) {
				return self::vwv_error( 'operation_status_unavailable' );
			}
			if ( $result instanceof WP_Error ) {
				$error = self::vwv_error( 'remote_inspect_required' );
				$error->add_data( array( 'operation' => $operation_status ) );
				return $error;
			}
			return array(
				'status'          => $result['status'] ?? 'observed',
				'edge_validation' => 'DEFERRED-EXTERNAL-VALIDATION',
				'url_count'       => $result['url_count'] ?? 0,
				'operation'       => $operation_status,
			);
		} finally {
			VWV_Gate_Configuration::vwv_forget( $prepared['handle'] );
		}
	}

	/**
	 * Reads a bounded protected scalar from the actual unslashed request.
	 *
	 * @since 1.0.0
	 * @param array  $input Request values.
	 * @param string $key Exact field.
	 * @param int    $limit Byte bound.
	 * @return string|WP_Error String or safe denial.
	 */
	private static function vwv_field( array $input, string $key, int $limit = 8192 ): string|WP_Error {
		$value = $input[ $key ] ?? '';
		return is_string( $value ) && strlen( $value ) <= $limit && ! str_contains( $value, "\0" ) ? $value : self::vwv_error( 'input' );
	}

	/**
	 * Parses the actual small manager form without accepting browser paths/config.
	 *
	 * @since 1.0.0
	 * @param array $raw Unslashed request fields.
	 * @return array|WP_Error Typed controller envelope.
	 */
	private static function vwv_parse( array $raw ): array|WP_Error {
		$allowed = array( 'action', '_wpnonce', '_wp_http_referer', 'operation', 'revision', 'provider', 'enabled', 'site_key', 'mode', 'key_type', 'project_id', 'expires_at', 'min_score', 'zone_id', 'secret', 'api_key', 'access_token', 'api_token', 'clear_secrets', 'downloads', 'files', 'private_pages', 'surfaces', 'page' );
		if ( array_diff( array_keys( $raw ), $allowed ) ) {
			return self::vwv_error( 'input' );
		}
		$operation = self::vwv_field( $raw, 'operation', 20 );
		$nonce     = self::vwv_field( $raw, '_wpnonce', 64 );
		$revision  = self::vwv_field( $raw, 'revision', 18 );
		if ( $operation instanceof WP_Error || $nonce instanceof WP_Error || $revision instanceof WP_Error || ! preg_match( '/^[1-9][0-9]{0,17}$/D', $revision ) ) {
			return self::vwv_error( 'input' );
		}
		$common = array( 'action', '_wpnonce', '_wp_http_referer', 'operation', 'revision' );
		$fields = array();
		if ( 'save_provider' === $operation ) {
			$provider = self::vwv_field( $raw, 'provider', 20 );
			$defaults = VWV_Gate_Configuration::vwv_defaults();
			if ( $provider instanceof WP_Error || ! isset( $defaults['providers'][ $provider ] ) ) {
				return self::vwv_error( 'input' );
			}
			$names  = array(
				'turnstile'  => array( 'secret' ),
				'recaptcha'  => array( 'secret', 'api_key', 'access_token' ),
				'cloudflare' => array( 'api_token' ),
			);
			$fields = array_merge( array( 'provider', 'clear_secrets' ), array_keys( $defaults['providers'][ $provider ]['options'] ), $names[ $provider ] );
		} elseif ( 'save_selection' === $operation ) {
			$fields = array( 'downloads', 'files', 'private_pages', 'surfaces' );
		} elseif ( 'purge' === $operation ) {
			$fields = array( 'files' );
		} elseif ( in_array( $operation, array( 'files', 'pages' ), true ) ) {
			$fields = array( 'page' );
		}
		if ( array_diff( array_keys( $raw ), array_merge( $common, $fields ) ) ) {
			return self::vwv_error( 'input' );
		}
		$input = array();
		if ( in_array( $operation, array( 'files', 'pages' ), true ) ) {
			$page = self::vwv_field( $raw, 'page', 6 );
			if ( $page instanceof WP_Error || ! preg_match( '/^[1-9][0-9]{0,5}$/D', $page ) ) {
				return self::vwv_error( 'input' );
			}
			$input = array( 'page' => (int) $page );
		} elseif ( 'save_provider' === $operation ) {
			$provider = self::vwv_field( $raw, 'provider', 20 );
			$defaults = VWV_Gate_Configuration::vwv_defaults();
			if ( $provider instanceof WP_Error || ! isset( $defaults['providers'][ $provider ] ) ) {
				return self::vwv_error( 'input' );
			}
			$options = $defaults['providers'][ $provider ]['options'];
			foreach ( $options as $key => $default ) {
				$value = self::vwv_field( $raw, $key, 256 );
				if ( $value instanceof WP_Error ) {
					return $value;
				}
				if ( is_bool( $default ) ) {
					if ( ! in_array( $value, array( '', '1' ), true ) ) {
						return self::vwv_error( 'input' );
					}
					$options[ $key ] = '1' === $value;
				} elseif ( is_int( $default ) ) {
					if ( ! preg_match( '/^[0-9]{1,18}$/D', $value ) ) {
						return self::vwv_error( 'input' );
					}
					$options[ $key ] = (int) $value;
				} elseif ( is_float( $default ) ) {
					if ( ! preg_match( '/^(?:0(?:\.[0-9]{1,4})?|1(?:\.0{1,4})?)$/D', $value ) ) {
						return self::vwv_error( 'input' );
					}
					$options[ $key ] = (float) $value;
				} else {
					$options[ $key ] = $value;
				}
			}
			$secrets = array();
			foreach ( array(
				'turnstile'  => array( 'secret' ),
				'recaptcha'  => array( 'secret', 'api_key', 'access_token' ),
				'cloudflare' => array( 'api_token' ),
			)[ $provider ] as $key ) {
				$value = self::vwv_field( $raw, $key );
				if ( $value instanceof WP_Error ) {
					return $value;
				}
				$secrets[ $key ] = $value;
			}
			$input     = array(
				'provider'      => $provider,
				'options'       => $options,
				'secrets'       => $secrets,
				'clear_secrets' => $raw['clear_secrets'] ?? array(),
			);
			$operation = 'save';
		} elseif ( in_array( $operation, array( 'save_selection', 'purge' ), true ) ) {
			foreach ( array( 'files', 'private_pages' ) as $key ) {
				$list = $raw[ $key ] ?? array();
				if ( ! is_array( $list ) || ! array_is_list( $list ) || 100 < count( $list ) ) {
					return self::vwv_error( 'input' );
				}
				$raw[ $key ] = array();
				foreach ( $list as $id ) {
					if ( ! is_string( $id ) || ! preg_match( '/^[1-9][0-9]{0,17}$/D', $id ) ) {
						return self::vwv_error( 'input' );
					}
					$raw[ $key ][] = (int) $id;
				}
			}
			$input = array( 'files' => $raw['files'] );
			if ( 'save_selection' === $operation ) {
				$downloads = self::vwv_field( $raw, 'downloads', 20 );
				if ( $downloads instanceof WP_Error || ! is_array( $raw['surfaces'] ?? null ) ) {
					return self::vwv_error( 'input' );
				}
				$input     = array(
					'selection' => array(
						'downloads'     => $downloads,
						'files'         => $raw['files'],
						'private_pages' => $raw['private_pages'],
						'surfaces'      => $raw['surfaces'],
					),
				);
				$operation = 'save';
			}
		}
		return array(
			'operation' => $operation,
			'input'     => $input,
			'nonce'     => $nonce,
			'revision'  => (int) $revision,
		);
	}

	/**
	 * Projects an authorized Cloudflare action onto the manager feedback fields.
	 *
	 * @since 1.0.0
	 * @param array          $input Parsed native manager action.
	 * @param array|WP_Error $result Existing action result.
	 * @return array Safe feedback or an empty result for other gate actions.
	 */
	private static function vwv_cloudflare_feedback( array $input, array|WP_Error $result ): array {
		$operation = $input['operation'];
		if ( 'save' === $operation ? 'cloudflare' !== ( $input['input']['provider'] ?? '' ) : ! in_array( $operation, array( 'inspect', 'apply', 'remove', 'purge' ), true ) ) {
			return array();
		}

		$count  = 0;
		$status = 'review_required';
		if ( $result instanceof WP_Error ) {
			$status = match ( $result->get_error_code() ) {
				'vwv_gate_setup_required', 'vwv_gate_ui_setup_required' => 'setup_required',
				'vwv_gate_ui_route_mapping', 'vwv_gate_ui_scope_capacity' => 'route_mapping',
				'vwv_gate_stale', 'vwv_gate_ui_stale' => 'stale',
				'vwv_gate_ui_remote_inspect_required' => 'inspect' === $operation && 'idle' === ( $result->get_error_data()['operation']['status'] ?? null ) ? 'inspection_unavailable' : 'review_required',
				'vwv_gate_remote_busy', 'vwv_gate_ui_changed_after_transport', 'vwv_gate_ui_operation_status_unavailable' => 'review_required',
				default => 'not_completed',
			};
		} elseif ( 'save' === $operation ) {
			$saved  = $result['providers']['cloudflare']['state'] ?? '';
			$status = in_array( $saved, array( 'disabled', 'configured_unverified', 'setup_required', 'credentials_unreadable' ), true ) ? $saved : 'not_completed';
		} elseif ( 'idle' === ( $result['operation']['status'] ?? null ) ) {
			$allowed = match ( $operation ) {
				'inspect' => array( 'rule_missing', 'rule_configuration_verified', 'rule_conflict' ),
				'apply'   => array( 'rule_configuration_verified' ),
				'remove'  => array( 'rule_missing' ),
				'purge'   => array( 'purge_acknowledged' ),
			};
			if ( in_array( $result['status'] ?? '', $allowed, true ) ) {
				$status = $result['status'];
				if ( 'purge_acknowledged' === $status ) {
					$count  = $result['url_count'] ?? 0;
					$status = is_int( $count ) && 1 <= $count && 30 >= $count ? $status : 'review_required';
				}
			}
		}

		return array(
			'operation' => $operation,
			'status'    => $status,
			'count'     => 'purge_acknowledged' === $status ? $count : 0,
		);
	}

	/**
	 * Uses the same session-bound feedback pattern as other native manager actions.
	 *
	 * @since 1.0.0
	 * @param string $reference Opaque identifier for this response.
	 * @return string Private transient key.
	 */
	private static function vwv_cloudflare_feedback_key( string $reference ): string {
		return 'vwv_cloudflare_feedback_' . get_current_user_id() . '_' . hash( 'sha256', wp_get_session_token() . ':' . $reference );
	}

	/**
	 * Stores only the bounded outcome for a native manager redirect.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $input Parsed native manager action.
	 * @param array|WP_Error $result Existing action result.
	 * @return string Same-session response reference or an empty value.
	 */
	private static function vwv_cloudflare_feedback_save( array|WP_Error $input, array|WP_Error $result ): string {
		if ( ! is_array( $input ) || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return '';
		}
		$feedback = self::vwv_cloudflare_feedback( $input, $result );
		if ( ! $feedback ) {
			return '';
		}
		$reference = wp_generate_uuid4();
		return set_transient( self::vwv_cloudflare_feedback_key( $reference ), $feedback, 2 * MINUTE_IN_SECONDS ) ? $reference : '';
	}

	/**
	 * Consumes the native redirect feedback only for its authenticated manager.
	 *
	 * @since 1.0.0
	 * @param mixed $reference Opaque identifier from the Integrations URL.
	 * @return array The original safe outcome or an empty result.
	 */
	private static function vwv_cloudflare_feedback_read( $reference ): array {
		if ( ! is_string( $reference ) || ! wp_is_uuid( $reference, 4 ) || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return array();
		}
		$key      = self::vwv_cloudflare_feedback_key( $reference );
		$feedback = get_transient( $key );
		return is_array( $feedback ) && delete_transient( $key ) ? $feedback : array();
	}

	/**
	 * Prints safe action outcomes without exposing provider data or private URLs.
	 *
	 * @since 1.0.0
	 * @param array $feedback Current manager's consumed outcome.
	 * @return void
	 */
	private static function vwv_cloudflare_feedback_render( array $feedback ): void {
		$labels = array(
			'save'    => __( 'Save Cloudflare connection', 'vaultweave' ),
			'inspect' => __( 'Inspect zone and rule', 'vaultweave' ),
			'apply'   => __( 'Apply or update owned bypass', 'vaultweave' ),
			'remove'  => __( 'Remove owned bypass', 'vaultweave' ),
			'purge'   => __( 'Purge selected canonical file URLs', 'vaultweave' ),
		);
		if ( ! isset( $labels[ $feedback['operation'] ?? '' ] ) ) {
			return;
		}
		$count   = $feedback['count'] ?? 0;
		$message = match ( $feedback['status'] ?? '' ) {
			'disabled'                    => __( 'Cloudflare is Off. Existing rules remain in Cloudflare.', 'vaultweave' ),
			'configured_unverified'       => __( 'Cloudflare settings saved. Live cache behavior still needs manual verification.', 'vaultweave' ),
			'setup_required'               => __( 'A valid Cloudflare zone ID and scoped API token are required to enable the connection and use its rule actions.', 'vaultweave' ),
			'credentials_unreadable'      => __( 'The stored Cloudflare token could not be read. Replace it in the Cloudflare connection settings.', 'vaultweave' ),
			'route_mapping'               => __( 'Review the selected WordPress page URLs and protected routes in these settings.', 'vaultweave' ),
			'stale'                       => __( 'Cloudflare settings changed. Review the current settings before submitting another action.', 'vaultweave' ),
			'rule_missing'                => __( 'No owned bypass rule was found in the Cloudflare zone.', 'vaultweave' ),
			'rule_conflict'               => __( 'The owned bypass rule differs from the current protected-route settings. Review the rule before applying an update.', 'vaultweave' ),
			'rule_configuration_verified' => __( 'The owned bypass rule matches the current protected routes. Verify live cache behavior manually.', 'vaultweave' ),
			'purge_acknowledged'          => sprintf(
				/* translators: %d: Number of selected canonical URLs acknowledged by Cloudflare. */
				_n( 'Cloudflare acknowledged the purge for %d canonical URL. Verify the edge cache separately.', 'Cloudflare acknowledged the purge for %d canonical URLs. Verify the edge cache separately.', $count, 'vaultweave' ),
				$count
			),
			'inspection_unavailable'      => __( 'Cloudflare zone or rule status could not be read. Check the connection and zone permissions.', 'vaultweave' ),
			'review_required'              => __( 'The Cloudflare outcome needs review. Inspect the zone before trying another action.', 'vaultweave' ),
			'not_completed'                => __( 'Cloudflare could not complete this action. Review the connection or selected files.', 'vaultweave' ),
			default                        => '',
		};
		if ( '' !== $message ) {
			echo '<p role="status"><strong>' . esc_html( $labels[ $feedback['operation'] ] ) . '</strong> ' . esc_html( $message ) . '</p>';
		}
	}

	/**
	 * Describes the saved Cloudflare setup separately from edge verification.
	 *
	 * @since 1.0.0
	 * @param array $row Safe Cloudflare setup status.
	 * @return string Customer-facing status.
	 */
	private static function vwv_cloudflare_setup( array $row ): string {
		return match ( $row['state'] ) {
			'configured_unverified'  => __( 'Cloudflare is configured. Verify live protected-route cache behavior manually.', 'vaultweave' ),
			'setup_required'         => __( 'Cloudflare needs a valid zone ID and scoped API token. Verify live protected-route cache behavior after setup.', 'vaultweave' ),
			'credentials_unreadable' => __( 'The stored Cloudflare token could not be read. Replace it, then verify live protected-route cache behavior.', 'vaultweave' ),
			default                  => $row['credentials_stored'] && '' !== $row['options']['zone_id']
				? __( 'Cloudflare is Off. Existing rules remain in Cloudflare.', 'vaultweave' )
				: __( 'Cloudflare is Off. To use protected-route cache bypass, enter a zone ID and scoped API token, then verify live cache behavior.', 'vaultweave' ),
		};
	}

	/**
	 * Handles the native protected manager form without retaining submitted secrets.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle(): void {
		check_admin_referer( 'vwv_gates' );
		$raw       = filter_input_array( INPUT_POST, FILTER_UNSAFE_RAW );
		$input     = is_array( $raw ) ? self::vwv_parse( wp_unslash( $raw ) ) : self::vwv_error( 'input' );
		$result    = $input instanceof WP_Error ? $input : self::vwv_action( $input['operation'], $input['input'], $input['nonce'], $input['revision'] );
		$args      = array(
			'page'            => 'vwv-integrations',
			'vwv_gate_result' => $result instanceof WP_Error ? 'not_applied' : 'observed',
		);
		$fragment  = '';
		$reference = self::vwv_cloudflare_feedback_save( $input, $result );
		if ( '' !== $reference ) {
			unset( $args['vwv_gate_result'] );
			$args['vwv_cloudflare_feedback'] = $reference;
			$fragment                        = 'save' === $input['operation'] ? '#vwv-cloudflare' : '#vwv-cloudflare-actions';
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) . $fragment );
		exit;
	}

	/**
	 * Returns only native paged selector data to the actual manager session.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_ajax(): void {
		check_ajax_referer( 'vwv_gates' );
		$raw    = filter_input_array( INPUT_POST, FILTER_UNSAFE_RAW );
		$input  = is_array( $raw ) ? self::vwv_parse( wp_unslash( $raw ) ) : self::vwv_error( 'input' );
		$result = $input instanceof WP_Error || ! in_array( $input['operation'], array( 'files', 'pages' ), true ) ? self::vwv_error( 'input' ) : self::vwv_action( $input['operation'], $input['input'], $input['nonce'], $input['revision'] );
		if ( $result instanceof WP_Error ) {
			wp_send_json_error( array( 'message' => self::vwv_error( 'input' )->get_error_message() ), 400 );
		}
		wp_send_json_success( $result );
	}

	/**
	 * Renders persistent actionable setup warnings without hiding unavailable gates.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_notices(): void {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$status = VWV_Gate_Configuration::vwv_status();
		$warn   = $status instanceof WP_Error;
		if ( ! $warn ) {
			foreach ( $status['providers'] as $provider => $row ) {
				$warn = $warn || ( 'cloudflare' !== $provider && $row['options']['enabled'] );
			}
			$warn = $warn || 'off' !== $status['selection']['downloads'] || count( array_diff( $status['selection']['surfaces'], array( 'none' ) ) );
		}
		if ( $warn ) {
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html__( 'VaultWeave gate setup needs review. Saved selections do not prove active protection. Review each surface current wiring and provider setup; shared protected-effect adapters and native recovery acceptance may still be unavailable. Review Integrations before relying on these settings.', 'vaultweave' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Review gate setup', 'vaultweave' ) . '</a></p></div>';
		}
		$screen = get_current_screen();
		if ( ! $status instanceof WP_Error && $screen && 'dashboard' === $screen->id ) {
			$cloudflare = $status['providers']['cloudflare'];
			if ( 'disabled' !== $cloudflare['state'] || ! $cloudflare['credentials_stored'] || '' === $cloudflare['options']['zone_id'] ) {
				echo '<div class="notice notice-warning is-dismissible"><p><strong>' . esc_html__( 'VaultWeave Cloudflare cache protection', 'vaultweave' ) . '</strong> ' . esc_html( self::vwv_cloudflare_setup( $cloudflare ) ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) . '#vwv-cloudflare' ) . '">' . esc_html__( 'Review Cloudflare setup', 'vaultweave' ) . '</a></p></div>';
			}
		}
	}

	/**
	 * Starts one independent actual manager form.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact native action.
	 * @param int    $revision Displayed configuration revision.
	 * @return void
	 */
	private static function vwv_form( string $operation, int $revision ): void {
		echo '<form class="vwv-gate-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_gates"><input type="hidden" name="operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="revision" value="' . esc_attr( (string) $revision ) . '">';
		wp_nonce_field( 'vwv_gates' );
	}

	/**
	 * Renders one typed nonsecret control with an actual label.
	 *
	 * @since 1.0.0
	 * @param string $name Exact field name.
	 * @param mixed  $value Current nonsecret value.
	 * @param string $provider Scoped ID prefix.
	 * @return void
	 */
	private static function vwv_control( string $name, mixed $value, string $provider ): void {
		$id     = 'vwv-gate-' . $provider . '-' . $name;
		$labels = array(
			'enabled'    => __( 'Enable provider connection', 'vaultweave' ),
			'site_key'   => __( 'Public site key', 'vaultweave' ),
			'zone_id'    => __( 'Cloudflare zone ID', 'vaultweave' ),
			'mode'       => __( 'reCAPTCHA protocol', 'vaultweave' ),
			'key_type'   => __( 'Enterprise key type', 'vaultweave' ),
			'project_id' => __( 'Google Cloud project ID', 'vaultweave' ),
			'expires_at' => __( 'Bearer expiry (Unix timestamp; 0 when unused)', 'vaultweave' ),
			'min_score'  => __( 'Minimum score for score keys', 'vaultweave' ),
		);
		echo '<label for="' . esc_attr( $id ) . '">' . esc_html( $labels[ $name ] ) . '</label>';
		if ( is_bool( $value ) ) {
			echo '<input id="' . esc_attr( $id ) . '" type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( $value, true, false ) . '>';
		} elseif ( in_array( $name, array( 'mode', 'key_type' ), true ) ) {
			$options = 'mode' === $name ? array(
				'v2'         => __( 'Classic v2 checkbox', 'vaultweave' ),
				'enterprise' => __( 'Enterprise', 'vaultweave' ),
			) : array(
				'checkbox' => __( 'Checkbox', 'vaultweave' ),
				'score'    => __( 'Score', 'vaultweave' ),
			);
			echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '">';
			foreach ( $options as $key => $label ) {
				echo '<option value="' . esc_attr( $key ) . '" ' . selected( $value, $key, false ) . '>' . esc_html( $label ) . '</option>';
			}
			echo '</select>';
		} else {
			echo '<input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '" maxlength="256" ' . ( in_array( $name, array( 'expires_at', 'min_score' ), true ) ? 'type="number" min="0" step="' . ( 'min_score' === $name ? '0.0001" max="1' : '1' ) . '"' : 'type="text"' ) . '>';
		}
	}

	/**
	 * Renders existing selections plus one native catalog page without losing choices.
	 *
	 * @since 1.0.0
	 * @param string $kind Files or pages.
	 * @param array  $selected Selected native IDs.
	 * @return void
	 */
	private static function vwv_catalog( string $kind, array $selected ): void {
		$pages = 'pages' === $kind;
		$list  = $pages ? VWV_Gate_Configuration::vwv_pages( 1 ) : VWV_Gate_Configuration::vwv_files( 1 );
		$name  = $pages ? 'private_pages[]' : 'files[]';
		$items = $list instanceof WP_Error ? array() : $list['items'];
		foreach ( $selected as $id ) {
			if ( ! in_array( $id, array_column( $items, 'id' ), true ) ) {
				$items[] = array(
					'id'    => $id,
					'title' => get_the_title( $id ),
				);
			}
		}
		echo '<div data-vwv-gate-catalog="' . esc_attr( $kind ) . '"><div class="vwv-gate-choices">';
		foreach ( $items as $item ) {
			echo '<label><input type="checkbox" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $item['id'] ) . '" ' . checked( in_array( $item['id'], $selected, true ), true, false ) . '> ' . esc_html( $item['title'] ) . '</label>';
		}
		echo '</div>';
		if ( ! $list instanceof WP_Error && $list['next'] ) {
			echo '<button type="button" class="button" data-vwv-gate-next="' . esc_attr( (string) $list['next'] ) . '">' . esc_html__( 'Load next 50 choices', 'vaultweave' ) . '</button>';
		}
		echo '<p role="status" class="vwv-gate-status"></p></div>';
	}

	/**
	 * Renders complete actual connection controls and honest requested-only selection.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_integrations(): void {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$status = VWV_Gate_Configuration::vwv_status();
		if ( $status instanceof WP_Error ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Gate configuration is unreadable. Existing data remains retained; review setup before changing it.', 'vaultweave' ) . '</p>';
			return;
		}
		wp_enqueue_script( 'vwv-gates' );
		wp_enqueue_style( 'vwv-gates' );
		wp_localize_script(
			'vwv-gates',
			'vwvGates',
			array(
				'url'        => admin_url( 'admin-ajax.php' ),
				'nonce'      => wp_create_nonce( 'vwv_gates' ),
				'revision'   => $status['revision'],
				'classic'    => __( 'Classic v2 uses the classic secret and local action binding; Enterprise fields do not apply.', 'vaultweave' ),
				'enterprise' => __( 'Enterprise uses its project and exactly one API key or expiring bearer. Score threshold applies only to score keys.', 'vaultweave' ),
				'failed'     => __( 'Choices could not be loaded. Reload the current settings; your current choices remain in this form.', 'vaultweave' ),
			)
		);
		echo '<section class="vwv-panel vwv-gates"><h2>' . esc_html__( 'Bot gates and cache protection', 'vaultweave' ) . '</h2><p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Saved selections are requested only until their actual runtime is connected and verified. Bot verification never grants file permission. Shared protected-effect adapters and actual native acceptance remain separate requirements.', 'vaultweave' ) . '</p>';
		$cloudflare_feedback = self::vwv_cloudflare_feedback_read( filter_input( INPUT_GET, 'vwv_cloudflare_feedback', FILTER_UNSAFE_RAW ) );
		$feedback            = filter_input( INPUT_GET, 'vwv_gate_result', FILTER_SANITIZE_FULL_SPECIAL_CHARS );
		if ( in_array( $feedback, array( 'observed', 'not_applied' ), true ) ) {
			echo '<p role="status">' . esc_html( 'observed' === $feedback ? __( 'The request completed. Review current configuration; real runtime and edge validation remain required.', 'vaultweave' ) : __( 'The request was not completed. Reload current setup and inspect before retrying a changed or uncertain action.', 'vaultweave' ) ) . '</p>';
		}
		foreach ( array(
			'turnstile'  => __( 'Cloudflare Turnstile', 'vaultweave' ),
			'recaptcha'  => __( 'Google reCAPTCHA', 'vaultweave' ),
			'cloudflare' => __( 'Cloudflare cache bypass', 'vaultweave' ),
		) as $provider => $title ) {
			$row         = $status['providers'][ $provider ];
			$credentials = $row['credentials_stored'] ? __( 'Encrypted credentials are stored. Blank fields preserve them.', 'vaultweave' ) : __( 'No credentials stored.', 'vaultweave' );
			if ( 'cloudflare' === $provider ) {
				echo '<h3 id="vwv-cloudflare">' . esc_html( $title ) . '</h3><p>' . esc_html( self::vwv_cloudflare_setup( $row ) ) . '</p><p>' . esc_html( $credentials ) . '</p>';
				if ( 'save' === ( $cloudflare_feedback['operation'] ?? '' ) ) {
					self::vwv_cloudflare_feedback_render( $cloudflare_feedback );
				}
			} else {
				echo '<h3>' . esc_html( $title ) . '</h3><p>' . esc_html( $row['state'] ) . '. ' . esc_html( $credentials ) . '</p>';
			}
			self::vwv_form( 'save_provider', $status['revision'] );
			echo '<input type="hidden" name="provider" value="' . esc_attr( $provider ) . '"><div class="vwv-gate-fields">';
			foreach ( $row['options'] as $key => $value ) {
				self::vwv_control( $key, $value, $provider );
			}
			$secrets = array(
				'turnstile'  => array( 'secret' => __( 'Turnstile secret', 'vaultweave' ) ),
				'recaptcha'  => array(
					'secret'       => __( 'Classic secret', 'vaultweave' ),
					'api_key'      => __( 'Enterprise API key', 'vaultweave' ),
					'access_token' => __( 'Enterprise expiring bearer', 'vaultweave' ),
				),
				'cloudflare' => array( 'api_token' => __( 'Scoped Cloudflare API token', 'vaultweave' ) ),
			)[ $provider ];
			foreach ( $secrets as $key => $label ) {
				echo '<label for="vwv-gate-' . esc_attr( $provider . '-' . $key ) . '">' . esc_html( $label ) . '</label><div><input id="vwv-gate-' . esc_attr( $provider . '-' . $key ) . '" type="password" autocomplete="new-password" name="' . esc_attr( $key ) . '" value="" maxlength="8192"><label><input type="checkbox" name="clear_secrets[]" value="' . esc_attr( $key ) . '"> ' . esc_html__( 'Explicitly clear stored value', 'vaultweave' ) . '</label></div>';
			}
			echo '</div>';
			if ( 'cloudflare' === $provider ) {
				echo '<p>' . esc_html__( 'Use the active Cloudflare zone for this site. Grant the API token only the permissions needed to read the zone and manage its cache rules. Add purge permission only if you use the purge action.', 'vaultweave' ) . '</p>';
			} else {
				echo '<p>' . esc_html__( 'Hostname comes from this WordPress site. Enabling requires complete protocol credentials. Enterprise needs exactly one API key or unexpired bearer; no automatic bearer refresh is provided. Changed WordPress secrets can make old encrypted values unreadable; fully replace the relevant values or disable the connection. Lost keys cannot be reconstructed.', 'vaultweave' ) . '</p>';
			}
			echo '<button class="button button-primary" type="submit">' . esc_html__( 'Save connection', 'vaultweave' ) . '</button></form>';
		}
		echo '<p id="vwv-gate-protocol-help" data-vwv-protocol-status></p>';
		echo '<h3>' . esc_html__( 'Requested bot surfaces', 'vaultweave' ) . '</h3>';
		self::vwv_form( 'save_selection', $status['revision'] );
		echo '<div class="vwv-gate-fields"><label for="vwv-gate-downloads">' . esc_html__( 'Download selection', 'vaultweave' ) . '</label><select id="vwv-gate-downloads" name="downloads">';
		foreach ( array(
			'off'      => __( 'Off', 'vaultweave' ),
			'all'      => __( 'All protected downloads', 'vaultweave' ),
			'selected' => __( 'Selected files and packages', 'vaultweave' ),
		) as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '" ' . selected( $status['selection']['downloads'], $key, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select>';
		$labels = array(
			'login'        => is_callable( array( 'VWV_Gate_Runtime', 'vwv_native_ready' ) ) && VWV_Gate_Runtime::vwv_native_ready( 'login' ) ? __( 'Native WordPress login', 'vaultweave' ) : __( 'Native WordPress login (unavailable)', 'vaultweave' ),
			'registration' => __( 'Native WordPress registration', 'vaultweave' ),
			'intake'       => __( 'Private requested-file intake', 'vaultweave' ),
			'upload'       => __( 'Owner frontend upload', 'vaultweave' ),
			'account'      => __( 'Account verification', 'vaultweave' ),
			'download'     => __( 'Selected downloads', 'vaultweave' ),
			'private_page' => __( 'Selected WordPress pages', 'vaultweave' ),
		);
		foreach ( $status['selection']['surfaces'] as $surface => $provider ) {
			echo '<label for="vwv-gate-surface-' . esc_attr( $surface ) . '">' . esc_html( $labels[ $surface ] ) . '</label><select id="vwv-gate-surface-' . esc_attr( $surface ) . '" name="surfaces[' . esc_attr( $surface ) . ']">';
			foreach ( array(
				'none'      => __( 'Off', 'vaultweave' ),
				'turnstile' => __( 'Turnstile (requested)', 'vaultweave' ),
				'recaptcha' => __( 'reCAPTCHA (requested)', 'vaultweave' ),
			) as $key => $label ) {
				echo '<option value="' . esc_attr( $key ) . '" ' . selected( $provider, $key, false ) . disabled( 'login' === $surface && 'none' !== $key && ( ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_native_ready' ) ) || ! VWV_Gate_Runtime::vwv_native_ready( 'login' ) ), true, false ) . '>' . esc_html( $label ) . '</option>';
			}
			echo '</select>';
		}
		echo '</div><p>' . esc_html__( 'Emergency native login recovery: on the server, edit this installation’s wp-config.php and add define("VWV_DISABLE_LOGIN_BOT_GATE", true); before the WordPress bootstrap. Sign in using valid WordPress credentials, turn Native WordPress login off here, then remove that constant. It disables only the login bot check; it never changes passwords, file permissions or unresolved Cloudflare ownership. Test failed-provider recovery and restoration before relying on login enforcement.', 'vaultweave' ) . '</p>';
		foreach ( $status['runtime_status']['wiring'] ?? array() as $surface => $wiring ) {
			echo '<p>' . esc_html( $labels[ $surface ] ?? $surface ) . ': ' . esc_html( $wiring ) . '</p>';
		}
		echo '<h4>' . esc_html__( 'Selected files and packages (maximum 100)', 'vaultweave' ) . '</h4>';
		self::vwv_catalog( 'files', $status['selection']['files'] );
		echo '<h4>' . esc_html__( 'Selected WordPress pages and cache bypass', 'vaultweave' ) . '</h4><p>' . esc_html__( 'Choose native pages only. Page bot verification requires the explicit Selected WordPress pages provider above; cache selection alone does not enable it. At most 20 exact paths, including the derived login path, can be applied. Home requests with any query also bypass cache; this covers controlled downloads and query-name normalization.', 'vaultweave' ) . '</p>';
		self::vwv_catalog( 'pages', $status['selection']['private_pages'] );
		echo '<button type="submit" class="button button-primary">' . esc_html__( 'Save requested selections', 'vaultweave' ) . '</button></form><h3 id="vwv-cloudflare-actions">' . esc_html__( 'Cloudflare rule actions', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Saving or enabling never applies a rule. Inspect before retrying an uncertain action. Remove the owned rule while still enabled before disabling if removal is intended. Disabling leaves remote rules intact. Removal withdraws that cache boundary; unrelated rules remain. A provider acknowledgement never proves real guest cache isolation or propagation.', 'vaultweave' ) . '</p>';
		if ( 'save' !== ( $cloudflare_feedback['operation'] ?? '' ) ) {
			self::vwv_cloudflare_feedback_render( $cloudflare_feedback );
		}
		foreach ( array(
			'inspect' => __( 'Inspect zone and rule', 'vaultweave' ),
			'apply'   => __( 'Apply or update owned bypass', 'vaultweave' ),
			'remove'  => __( 'Remove owned bypass', 'vaultweave' ),
		) as $operation => $label ) {
			self::vwv_form( $operation, $status['revision'] );
			echo '<button class="button" type="submit">' . esc_html( $label ) . '</button></form>';
		}
		self::vwv_form( 'purge', $status['revision'] );
		echo '<p>' . esc_html__( 'Purge up to 30 selected current files using canonical file-only URLs. No private grant, token, password or session is sent. This cannot prove every historic private query/cache-key variant was evicted; review existing edge cache before relying on the rule.', 'vaultweave' ) . '</p>';
		self::vwv_catalog( 'files', array() );
		echo '<button class="button" type="submit">' . esc_html__( 'Purge selected canonical file URLs', 'vaultweave' ) . '</button></form></section>';
	}
}
