<?php
/**
 * Native audience consent and social account controls.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Composes the existing Runtime without owning provider or account effects. */
final class VWV_Audience_UI {

	/**
	 * Registers lazy structural hooks without translated bootstrap output.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register(): void {
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_integrations' ) );
		add_action( 'vwv_admin_file_integrations', array( __CLASS__, 'vwv_file' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_notices' ) );
		add_action( 'admin_post_vwv_audience', array( __CLASS__, 'vwv_post' ) );
		add_action( 'admin_post_nopriv_vwv_audience', array( __CLASS__, 'vwv_post' ) );
		add_action( 'template_redirect', array( __CLASS__, 'vwv_route' ), 0 );
		add_action( 'login_footer', array( __CLASS__, 'vwv_login' ) );
		add_action( 'show_user_profile', array( __CLASS__, 'vwv_profile' ) );
	}

	/**
	 * Creates a nondisclosing local validation error.
	 *
	 * @since 1.0.0
	 * @param string $reason Fixed reason.
	 * @return WP_Error Error without submitted secrets.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error( 'vwv_audience_ui_' . $reason, __( 'The action was not completed. Reload this page and review the current connection, consent or account status before trying again.', 'vaultweave' ) );
	}

	/**
	 * Hashes an existing nonsecret snapshot for optimistic browser comparison.
	 *
	 * @since 1.0.0
	 * @param mixed $value Actual native snapshot.
	 * @return string Digest.
	 */
	private static function vwv_hash( $value ): string {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Reads one bounded scalar without coercing arrays or objects.
	 *
	 * @since 1.0.0
	 * @param array  $input Submitted fields.
	 * @param string $key Field key.
	 * @param int    $limit Byte limit.
	 * @return string Scalar or empty invalid value.
	 */
	private static function vwv_text( array $input, string $key, int $limit = 4096 ): string {
		$value = $input[ $key ] ?? '';
		return is_string( $value ) && strlen( $value ) <= $limit && ! str_contains( $value, "\0" ) ? $value : '';
	}

	/**
	 * Resolves an actual manageable native file.
	 *
	 * @since 1.0.0
	 * @param int $file Native file ID.
	 * @return array|WP_Error Current record.
	 */
	private static function vwv_owned( int $file ): array|WP_Error {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || get_current_user_id() < 1 || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || ( $record['owner'] ?? 0 ) !== get_current_user_id() ) ) ) {
			return self::vwv_error( 'owner' );
		}
		return $record;
	}

	/**
	 * Generates the exact local queryless provider callback.
	 *
	 * @since 1.0.0
	 * @param string $family OAuth or social.
	 * @param string $provider Approved provider key.
	 * @return string Native callback URL.
	 */
	public static function vwv_callback( string $family, string $provider ): string {
		return home_url( '/vaultweave-audience/' . $family . '/' . $provider . '/' );
	}

	/**
	 * Binds a native nonce to the exact displayed consent generation.
	 *
	 * @since 1.0.0
	 * @param string $operation Controller operation.
	 * @param array  $input Submitted nonsecret binding.
	 * @return string Native nonce action.
	 */
	private static function vwv_nonce( string $operation, array $input ): string {
		$cookie  = isset( $_COOKIE['vwv_audience_session'] ) && is_string( $_COOKIE['vwv_audience_session'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['vwv_audience_session'] ) ) : '';
		$guest   = 0 === get_current_user_id() && preg_match( '/^[a-f0-9]{64}$/D', $cookie ) ? hash( 'sha256', $cookie ) : '';
		$binding = array( $operation, self::vwv_text( $input, 'file', 20 ), self::vwv_text( $input, 'operation', 64 ), self::vwv_text( $input, 'definition', 64 ), $guest );
		return 'vwv_audience:' . self::vwv_hash( $binding );
	}

	/**
	 * Executes a nonce-protected POST through the actual Runtime.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact action key.
	 * @param array  $input Unslashed submitted fields.
	 * @return array|WP_Error Safe result; no credential disclosure.
	 */
	public static function vwv_execute( string $operation, array $input ): array|WP_Error {
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || ! is_ssl() || ! wp_verify_nonce( self::vwv_text( $input, 'nonce', 128 ), self::vwv_nonce( $operation, $input ) ) ) {
			return self::vwv_error( 'request' );
		}
		if ( count( $input ) > 80 ) {
			return self::vwv_error( 'input' );
		}
		foreach ( $input as $key => $value ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-z_]{1,64}$/D', $key ) || ! is_string( $value ) || strlen( $value ) > 20000 || ! mb_check_encoding( $value, 'UTF-8' ) || str_contains( $value, "\0" ) ) {
				return self::vwv_error( 'input' );
			}
		}
		if ( 'guest' === $operation ) {
			$result = VWV_Audience_Runtime::vwv_guest_begin();
			return is_wp_error( $result ) ? $result : array( 'status' => 'continuity_started' );
		}
		if ( 'save' === $operation ) {
			return self::vwv_save( $input );
		}
		if ( 'assign' === $operation ) {
			return self::vwv_assign( $input );
		}
		if ( 'test' === $operation ) {
			return VWV_Audience_Runtime::vwv_test( self::vwv_text( $input, 'provider', 32 ), absint( self::vwv_text( $input, 'file', 20 ) ), self::vwv_text( $input, 'operation', 64 ) );
		}
		if ( 'csv' === $operation ) {
			$file = absint( self::vwv_text( $input, 'file', 20 ) );
			if ( is_wp_error( self::vwv_owned( $file ) ) ) {
				return self::vwv_error( 'owner' );
			}
			$csv = VWV_Audience::vwv_csv( $file );
			return is_wp_error( $csv ) ? $csv : array( 'csv' => $csv );
		}
		if ( 'oauth' === $operation ) {
			$read = VWV_Audience_Runtime::vwv_read();
			if ( is_wp_error( $read ) || self::vwv_text( $input, 'revision', 20 ) !== (string) $read['revision'] ) {
				return self::vwv_error( 'stale' );
			}
			return VWV_Audience_Runtime::vwv_oauth_begin( self::vwv_text( $input, 'provider', 32 ), $read['revision'] );
		}
		if ( in_array( $operation, array( 'email_request', 'consent' ), true ) ) {
			$file  = absint( self::vwv_text( $input, 'file', 20 ) );
			$state = VWV_Admission::vwv_read();
			$def   = is_array( $state ) ? ( $state['audience_ui']['definitions'][ $file ] ?? null ) : null;
			$token = self::vwv_text( $input, 'operation', 64 );
			if ( ! is_array( $def ) || self::vwv_hash( $def ) !== self::vwv_text( $input, 'definition', 64 ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) || '1' !== self::vwv_text( $input, 'affirmative', 1 ) || ! VWV_Policy::vwv_visible( $file, get_current_user_id() ) ) {
				return self::vwv_error( 'consent' );
			}
			return 'email_request' === $operation ? VWV_Audience_Runtime::vwv_request_email( $file, self::vwv_text( $input, 'email', 254 ), $token, $def ) : VWV_Audience_Runtime::vwv_consent(
				$file,
				true,
				$token,
				$def,
				array(
					'first' => self::vwv_text( $input, 'first', 400 ),
					'last'  => self::vwv_text( $input, 'last', 400 ),
				)
			);
		}
		if ( 'email_confirm' === $operation ) {
			$result = VWV_Audience_Runtime::vwv_confirm_email( self::vwv_text( $input, 'challenge', 64 ), self::vwv_text( $input, 'code', 32 ) );
			return is_wp_error( $result ) ? $result : array( 'status' => $result );
		}
		if ( in_array( $operation, array( 'confirm', 'withdraw' ), true ) ) {
			$result = 'confirm' === $operation ? VWV_Audience_Runtime::vwv_confirm( self::vwv_text( $input, 'receipt', 64 ) ) : VWV_Audience_Runtime::vwv_withdraw( self::vwv_text( $input, 'receipt', 64 ) );
			return is_wp_error( $result ) ? $result : array( 'status' => 'withdraw' === $operation ? 'withdrawn' : 'confirmed' );
		}
		if ( 'registration_request' === $operation ) {
			if ( '1' !== self::vwv_text( $input, 'affirmative', 1 ) ) {
				return self::vwv_error( 'consent' );
			}
			return VWV_Audience_Runtime::vwv_registration_request( self::vwv_text( $input, 'receipt', 64 ), self::vwv_text( $input, 'username', 60 ), self::vwv_text( $input, 'email', 254 ) );
		}
		if ( 'social_begin' === $operation ) {
			$intent = self::vwv_text( $input, 'intent', 16 );
			if ( 'link' === $intent ) {
				$auth = VWV_Audience_Runtime::vwv_reauthenticate( self::vwv_text( $input, 'password', 4096 ) );
				if ( is_wp_error( $auth ) ) {
					return $auth;
				}
			}
			return VWV_Audience_Runtime::vwv_social_begin( self::vwv_text( $input, 'provider', 32 ), $intent, self::vwv_text( $input, 'return', 1024 ) );
		}
		if ( 'social_process' === $operation ) {
			$receipt = self::vwv_text( $input, 'receipt', 64 );
			$state   = VWV_Admission::vwv_read();
			$row     = is_array( $state ) ? ( $state['social']['receipts'][ $receipt ] ?? null ) : null;
			if ( ! is_array( $row ) ) {
				return self::vwv_error( 'receipt' );
			}
			if ( 'link' === $row['intent'] ) {
				$auth = VWV_Audience_Runtime::vwv_reauthenticate( self::vwv_text( $input, 'password', 4096 ) );
				if ( is_wp_error( $auth ) ) {
					return $auth;
				}
			}
			$result = VWV_Audience_Runtime::vwv_social_process( $receipt, self::vwv_text( $input, 'username', 60 ), self::vwv_text( $input, 'email', 254 ) );
			if ( is_wp_error( $result ) || 'link' === $row['intent'] ) {
				return $result;
			}
			return VWV_Audience_Runtime::vwv_finish_login( $receipt );
		}
		if ( 'unlink' === $operation ) {
			$provider = self::vwv_text( $input, 'provider', 32 );
			$key      = self::vwv_text( $input, 'key', 64 );
			$expected = VWV_Audience_Runtime::vwv_identity_binding( $provider, $key );
			if ( is_wp_error( $expected ) || self::vwv_hash( $expected ) !== self::vwv_text( $input, 'expected', 64 ) ) {
				return self::vwv_error( 'stale' );
			}
			$auth = VWV_Audience_Runtime::vwv_reauthenticate( self::vwv_text( $input, 'password', 4096 ) );
			if ( is_wp_error( $auth ) ) {
				return $auth;
			}
			$result = VWV_Audience_Runtime::vwv_unlink( $provider, $key, $expected );
			return is_wp_error( $result ) ? $result : array( 'status' => 'unlinked' );
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Saves a current manager snapshot, preserving secrets unless explicitly changed.
	 *
	 * @since 1.0.0
	 * @param array $input Submitted fields.
	 * @return array|WP_Error Actual save result.
	 */
	private static function vwv_save( array $input ): array|WP_Error {
		$read     = VWV_Audience_Runtime::vwv_read();
		$family   = self::vwv_text( $input, 'family', 16 );
		$provider = self::vwv_text( $input, 'provider', 32 );
		$old      = is_array( $read ) ? ( $read['providers'][ $family ][ $provider ]['configuration'] ?? null ) : null;
		if ( is_wp_error( $read ) || ! isset( $read['providers'][ $family ][ $provider ] ) || self::vwv_text( $input, 'revision', 20 ) !== (string) $read['revision'] || self::vwv_hash( $old ) !== self::vwv_text( $input, 'expected', 64 ) || ! in_array( self::vwv_text( $input, 'enabled', 1 ), array( '', '1' ), true ) ) {
			return self::vwv_error( 'stale' );
		}
		$settings = array( 'enabled' => '1' === self::vwv_text( $input, 'enabled', 1 ) );
		$keys     = 'social' === $family ? array( 'client', 'version' ) : array( 'account', 'origin' );
		foreach ( $keys as $key ) {
			$settings[ $key ] = self::vwv_text( $input, $key, 2048 );
		}
		if ( 'social' === $family ) {
			$settings['redirect'] = self::vwv_callback( 'social', $provider );
			$settings['returns']  = self::vwv_lines( self::vwv_text( $input, 'returns', 20000 ), 20 );
		}
		$mode = self::vwv_text( $input, 'secrets', 16 );
		if ( ! in_array( $mode, array( 'preserve', 'replace', 'clear' ), true ) ) {
			return self::vwv_error( 'credentials' );
		}
		$credentials = null;
		if ( 'clear' === $mode ) {
			$credentials = array();
		} elseif ( 'replace' === $mode ) {
			if ( 'social' === $family ) {
				$credentials = array(
					'client' => $settings['client'],
					'secret' => self::vwv_text( $input, 'secret', 8192 ),
				);
			} else {
				$credentials = array(
					'account' => $settings['account'],
					'origin'  => $settings['origin'],
					'token'   => self::vwv_text( $input, 'token', 8192 ),
				);
				if ( in_array( $provider, array( 'kit', 'zoho' ), true ) ) {
					$credentials['auth']          = 'oauth';
					$credentials['client_id']     = self::vwv_text( $input, 'client_id', 8192 );
					$credentials['client_secret'] = self::vwv_text( $input, 'client_secret', 8192 );
					$credentials['redirect_uri']  = self::vwv_callback( 'oauth', $provider );
					$credentials['token']         = '';
					$credentials['refresh_token'] = '';
					$credentials['expires']       = 0;
					if ( 'zoho' === $provider ) {
						$credentials['accounts'] = self::vwv_text( $input, 'accounts', 2048 );
					}
				}
			}
		}
		return VWV_Audience_Runtime::vwv_save( $family, $provider, $settings, $credentials, $read['revision'], $old );
	}

	/**
	 * Parses bounded explicit newline lists without silently dropping excess values.
	 *
	 * @since 1.0.0
	 * @param string $text Newline values.
	 * @param int    $limit Maximum count.
	 * @return array Exact trimmed values; invalid lists remain invalid for the domain.
	 */
	private static function vwv_lines( string $text, int $limit ): array {
		$values = '' === trim( $text ) ? array() : preg_split( '/\r\n|\r|\n/', trim( $text ) );
		if ( count( $values ) > $limit ) {
			return array_fill( 0, $limit + 1, '' );
		}
		return array_map( 'trim', $values );
	}

	/**
	 * Publishes only an actual current owner assignment through the Runtime.
	 *
	 * @since 1.0.0
	 * @param array $input Submitted assignment.
	 * @return array|WP_Error Domain assignment.
	 */
	private static function vwv_assign( array $input ): array|WP_Error {
		$file  = absint( self::vwv_text( $input, 'file', 20 ) );
		$state = VWV_Admission::vwv_read();
		$old   = is_array( $state ) ? ( $state['audience']['files'][ $file ] ?? null ) : null;
		if ( is_wp_error( self::vwv_owned( $file ) ) || is_wp_error( $state ) || self::vwv_hash( $old ) !== self::vwv_text( $input, 'expected', 64 ) ) {
			return self::vwv_error( 'owner' );
		}
		$targets = array();
		foreach ( VWV_Audience::vwv_controls() as $provider => $unused ) {
			if ( '1' === self::vwv_text( $input, 'target_' . $provider, 1 ) ) {
				$targets[ $provider ] = array(
					'lists' => self::vwv_lines( self::vwv_text( $input, 'lists_' . $provider, 2048 ), 10 ),
					'tags'  => self::vwv_lines( self::vwv_text( $input, 'tags_' . $provider, 2048 ), 10 ),
				);
			}
		}
		return VWV_Audience_Runtime::vwv_assign(
			$file,
			$targets,
			array(
				'id'      => self::vwv_text( $input, 'purpose_id', 128 ),
				'version' => self::vwv_text( $input, 'purpose_version', 128 ),
				'text'    => self::vwv_text( $input, 'purpose_text', 4000 ),
			),
			'1' === self::vwv_text( $input, 'double', 1 ),
			$old
		);
	}

	/**
	 * Begins a separate native action form, never inside a core/profile form.
	 *
	 * @since 1.0.0
	 * @param string $operation Action key.
	 * @param array  $binding Fixed hidden nonsecret fields.
	 * @return void
	 */
	private static function vwv_form( string $operation, array $binding = array() ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="vwv-form">';
		$binding['action']  = 'vwv_audience';
		$binding['command'] = $operation;
		$binding['nonce']   = wp_create_nonce( self::vwv_nonce( $operation, $binding ) );
		foreach ( $binding as $key => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( (string) $value ) . '">';
		}
	}

	/**
	 * Prints one connected native field with an explicit safe value.
	 *
	 * @since 1.0.0
	 * @param string $key Field name.
	 * @param string $label Customer label.
	 * @param string $value Nonsecret current value.
	 * @param string $type Native input type.
	 * @return void
	 */
	private static function vwv_field( string $key, string $label, string $value = '', string $type = 'text' ): void {
		$id = wp_unique_id( 'vwv-audience-' );
		echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><br>';
		if ( 'textarea' === $type ) {
			echo '<textarea id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '" rows="3" class="large-text">' . esc_textarea( $value ) . '</textarea>';
		} else {
			echo '<input id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '" class="regular-text"' . ( 'password' === $type ? ' autocomplete="current-password"' : '' ) . '>';
		}
		echo '</p>';
	}

	/**
	 * Prints an explicit unchecked-or-saved checkbox.
	 *
	 * @since 1.0.0
	 * @param string $key Name.
	 * @param string $label Label.
	 * @param bool   $value Current checked state.
	 * @return void
	 */
	private static function vwv_check( string $key, string $label, bool $value = false ): void {
		echo '<p><label><input type="checkbox" name="' . esc_attr( $key ) . '" value="1"' . checked( $value, true, false ) . '> ' . esc_html( $label ) . '</label></p>';
	}

	/**
	 * Ends an action form.
	 *
	 * @since 1.0.0
	 * @param string $label Actual action label.
	 * @return void
	 */
	private static function vwv_submit( string $label ): void {
		echo '<p><button class="vwv-button" type="submit">' . esc_html( $label ) . '</button></p></form>';
	}

	/**
	 * Renders provider setup through the actual Admin hook.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_integrations(): void {
		$read = VWV_Audience_Runtime::vwv_read();
		if ( is_wp_error( $read ) ) {
			return;
		}
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Audience and social connections', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Save setup separately from connecting an account. Saved credentials are encrypted and never displayed. A configured connection has not been verified live.', 'vaultweave' ) . '</p>';
		foreach ( $read['providers'] as $family => $providers ) {
			foreach ( $providers as $provider => $row ) {
				$config   = $row['configuration'] ?? array();
				$csv_only = 'audience' === $family && 'mailerlite' === $provider;
				$status   = $row['enabled'] ? __( 'Enabled', 'vaultweave' ) : __( 'Disabled', 'vaultweave' );
				if ( $csv_only && $row['enabled'] ) {
					$status = __( 'CSV export enabled', 'vaultweave' );
				}
				echo '<details class="vwv-panel"><summary>' . esc_html( self::vwv_name( $provider ) ) . ' — ' . esc_html( $status ) . '</summary>';
				self::vwv_form(
					'save',
					array(
						'family'   => $family,
						'provider' => $provider,
						'revision' => (string) $read['revision'],
						'expected' => self::vwv_hash( $row['configuration'] ),
					)
				);
				if ( $csv_only ) {
					self::vwv_check( 'enabled', __( 'Enable CSV export', 'vaultweave' ), $row['enabled'] );
					self::vwv_field( 'account', __( 'Export setup ID', 'vaultweave' ), $config['account'] ?? '' );
					echo '<input type="hidden" name="secrets" value="preserve">';
					self::vwv_submit( __( 'Save CSV export settings', 'vaultweave' ) );
					echo '<p>' . esc_html__( 'Export contacts with active consent from the selected file or package. MailerLite export uses no API credentials.', 'vaultweave' ) . '</p></details>';
					continue;
				}
				self::vwv_check( 'enabled', __( 'Enable this connection', 'vaultweave' ), $row['enabled'] );
				if ( 'audience' === $family ) {
					self::vwv_field( 'account', __( 'Service account ID', 'vaultweave' ), $config['account'] ?? '' );
					self::vwv_field( 'origin', __( 'Approved API origin', 'vaultweave' ), $config['origin'] ?? self::vwv_origin( $provider ), 'url' );
					if ( in_array( $provider, array( 'kit', 'zoho' ), true ) ) {
						self::vwv_field( 'client_id', __( 'OAuth client ID (replacement only)', 'vaultweave' ) );
						self::vwv_field( 'client_secret', __( 'OAuth client secret (replacement only)', 'vaultweave' ), '', 'password' );
						if ( 'zoho' === $provider ) {
							self::vwv_field( 'accounts', __( 'Regional Zoho accounts origin (replacement only)', 'vaultweave' ), 'https://accounts.zoho.com', 'url' );
						}
						echo '<p>' . esc_html__( 'Save a new app while disabled, connect it, then enable the connection. Replacing the app clears old tokens and never retries an uncertain token exchange.', 'vaultweave' ) . '</p><p><code>' . esc_html( self::vwv_callback( 'oauth', $provider ) ) . '</code></p>';
					} else {
						self::vwv_field( 'token', __( 'API token (replacement only)', 'vaultweave' ), '', 'password' );
					}
				} else {
					self::vwv_field( 'client', __( 'OAuth client ID', 'vaultweave' ), $config['client'] ?? '' );
					self::vwv_field( 'secret', __( 'OAuth client secret (replacement only)', 'vaultweave' ), '', 'password' );
					self::vwv_field( 'version', __( 'Facebook Graph API version (Facebook only)', 'vaultweave' ), $config['version'] ?? '' );
					self::vwv_field( 'returns', __( 'Allowed local return paths (one per line)', 'vaultweave' ), implode( "\n", $config['returns'] ?? array( '/' ) ), 'textarea' );
					echo '<p>' . esc_html__( 'Register this exact callback with the provider:', 'vaultweave' ) . ' <code>' . esc_html( self::vwv_callback( 'social', $provider ) ) . '</code></p>';
				}
				echo '<p><label>' . esc_html__( 'Saved credentials', 'vaultweave' ) . ' <select name="secrets"><option value="preserve">' . esc_html__( 'Preserve existing secrets', 'vaultweave' ) . '</option><option value="replace">' . esc_html__( 'Replace with entered credentials', 'vaultweave' ) . '</option><option value="clear">' . esc_html__( 'Explicitly clear credentials', 'vaultweave' ) . '</option></select></label></p>';
				self::vwv_submit( __( 'Save connection', 'vaultweave' ) );
				if ( 'audience' === $family && in_array( $provider, array( 'kit', 'zoho' ), true ) && $row['configured'] ) {
					self::vwv_form(
						'oauth',
						array(
							'provider' => $provider,
							'revision' => (string) $read['revision'],
						)
					);
					self::vwv_submit( __( 'Connect OAuth account', 'vaultweave' ) );
				}
				if ( 'audience' === $family ) {
					self::vwv_form( 'test', array( 'provider' => $provider ) );
					self::vwv_submit( __( 'Test current connection', 'vaultweave' ) );
					if ( ! is_callable( array( 'VWV_Audience_Runtime', 'vwv_test' ) ) ) {
						echo '<p>' . esc_html__( 'Connection testing is unavailable until the native Audience Runtime test bridge is installed. Saved setup is not a verified connection.', 'vaultweave' ) . '</p>';
					}
				}
				echo '<p>' . esc_html( $row['configured'] ? __( 'Setup saved; live validation deferred until the service account is available.', 'vaultweave' ) : __( 'Setup required. This connection cannot perform an operation without valid credentials.', 'vaultweave' ) ) . '</p></details>';
			}
		}
		echo '</section>';
	}

	/**
	 * Supplies only actual fixed documented origin defaults.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider key.
	 * @return string Default or empty account-specific origin.
	 */
	private static function vwv_origin( string $provider ): string {
		return array(
			'brevo'     => 'https://api.brevo.com/v3',
			'kit'       => 'https://api.kit.com/v4',
			'hubspot'   => 'https://api.hubapi.com',
			'zoho'      => 'https://www.zohoapis.com/crm/v8',
			'mailchimp' => 'https://api.mailchimp.com/3.0',
		)[ $provider ] ?? '';
	}

	/**
	 * Shows scoped setup warnings without disclosing secrets.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_notices(): void {
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$screen = get_current_screen();
		if ( ! $screen || ( 'dashboard' !== $screen->id && ! str_contains( $screen->id, 'vaultweave' ) ) ) {
			return;
		}
		$read = VWV_Audience_Runtime::vwv_read();
		if ( is_wp_error( $read ) ) {
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html__( 'Audience and social setup is unavailable. Reload Integrations and review its configuration before enabling a connection.', 'vaultweave' ) . '</p><p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Configure integrations', 'vaultweave' ) . '</a></p></div>';
			return;
		}
		foreach ( $read['warnings'] as $warning ) {
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html( $warning ) . '</p><p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Configure integrations', 'vaultweave' ) . '</a></p></div>';
		}
		foreach ( $read['providers'] as $family => $providers ) {
			foreach ( $providers as $provider => $row ) {
				if ( $row['enabled'] && ! ( 'audience' === $family && 'mailerlite' === $provider ) ) {
					echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html( self::vwv_name( $provider ) ) . ': ' . esc_html__( 'Live account, callback and permission validation is required before relying on this enabled connection. Missing setup cannot grant access.', 'vaultweave' ) . '</p><p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Configure integrations', 'vaultweave' ) . '</a></p></div>';
				}
			}
		}
	}

	/**
	 * Renders one owner assignment outside existing editor forms.
	 *
	 * @since 1.0.0
	 * @param int $file Actual native file.
	 * @return void
	 */
	public static function vwv_file( int $file ): void {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( self::vwv_owned( $file ) ) || is_wp_error( $state ) ) {
			return;
		}
		$old = $state['audience']['files'][ $file ] ?? null;
		$def = $state['audience_ui']['definitions'][ $file ] ?? array();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Audience consent', 'vaultweave' ) . '</h3>';
		self::vwv_form(
			'assign',
			array(
				'file'     => (string) $file,
				'expected' => self::vwv_hash( $old ),
			)
		);
		self::vwv_field( 'purpose_id', __( 'Purpose ID', 'vaultweave' ), $def['id'] ?? '' );
		self::vwv_field( 'purpose_version', __( 'Purpose version', 'vaultweave' ), $def['version'] ?? '' );
		self::vwv_field( 'purpose_text', __( 'Consent statement shown to the recipient', 'vaultweave' ), $def['text'] ?? '', 'textarea' );
		self::vwv_check( 'double', __( 'Require double opt-in', 'vaultweave' ), $old['double'] ?? true );
		foreach ( VWV_Audience::vwv_controls() as $provider => $unused ) {
			self::vwv_check( 'target_' . $provider, self::vwv_name( $provider ), isset( $old['targets'][ $provider ] ) );
			self::vwv_field( 'lists_' . $provider, __( 'List IDs (one per line, up to 10)', 'vaultweave' ), implode( "\n", $old['targets'][ $provider ]['lists'] ?? array() ), 'textarea' );
			self::vwv_field( 'tags_' . $provider, __( 'Tag IDs (one per line, up to 10)', 'vaultweave' ), implode( "\n", $old['targets'][ $provider ]['tags'] ?? array() ), 'textarea' );
		}
		self::vwv_submit( __( 'Save audience consent', 'vaultweave' ) );
		self::vwv_form( 'csv', array( 'file' => (string) $file ) );
		self::vwv_submit( __( 'Export consented MailerLite CSV', 'vaultweave' ) );
		echo '<p>' . esc_html__( 'MailerLite is an offline CSV format only; no MailerLite API synchronization is performed.', 'vaultweave' ) . '</p>';
		self::vwv_delivery_status( $state, $file );
		echo '</section>';
	}

	/**
	 * Renders a standalone current authorized consent workflow.
	 *
	 * @since 1.0.0
	 * @param int   $file Actual native file.
	 * @param array $flow Previous nonsecret flow bindings.
	 * @return string|WP_Error HTML intended outside any existing form.
	 */
	public static function vwv_render( int $file, array $flow = array() ): string|WP_Error {
		$state = VWV_Admission::vwv_read();
		$def   = is_array( $state ) ? ( $state['audience_ui']['definitions'][ $file ] ?? null ) : null;
		if ( is_wp_error( $state ) || ! is_array( $def ) || ! VWV_Policy::vwv_visible( $file, get_current_user_id() ) ) {
			return self::vwv_error( 'file' );
		}
		$operation = self::vwv_text( $flow, 'operation', 64 );
		if ( ! preg_match( '/^[a-f0-9]{64}$/D', $operation ) ) {
			$operation = bin2hex( random_bytes( 32 ) );
		}
		$binding = array(
			'file'       => (string) $file,
			'operation'  => $operation,
			'definition' => self::vwv_hash( $def ),
		);
		ob_start();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Email consent', 'vaultweave' ) . '</h3><p>' . esc_html( $def['text'] ) . '</p>';
		if ( 0 === get_current_user_id() ) {
			self::vwv_form( 'guest', $binding );
			self::vwv_submit( __( 'Start secure consent session', 'vaultweave' ) );
		}
		self::vwv_form( 'email_request', $binding );
		self::vwv_field( 'email', __( 'Email address to verify', 'vaultweave' ), '', 'email' );
		self::vwv_check( 'affirmative', $def['text'] );
		self::vwv_submit( __( 'Send verification code', 'vaultweave' ) );
		if ( '' !== self::vwv_text( $flow, 'challenge', 64 ) ) {
			self::vwv_form( 'email_confirm', $binding + array( 'challenge' => self::vwv_text( $flow, 'challenge', 64 ) ) );
			self::vwv_field( 'code', __( 'Email verification code', 'vaultweave' ) );
			self::vwv_submit( __( 'Verify email', 'vaultweave' ) );
		}
		self::vwv_form( 'consent', $binding );
		self::vwv_field( 'first', __( 'First name (optional)', 'vaultweave' ) );
		self::vwv_field( 'last', isset( $state['audience']['files'][ $file ]['targets']['zoho'] ) ? __( 'Last name (required for Zoho)', 'vaultweave' ) : __( 'Last name (optional)', 'vaultweave' ) );
		self::vwv_check( 'affirmative', $def['text'] );
		self::vwv_submit( __( 'Give consent', 'vaultweave' ) );
		if ( current_user_can( 'manage_vwv' ) && current_user_can( 'manage_options' ) && isset( $state['audience']['files'][ $file ]['targets']['zoho'] ) ) {
			self::vwv_form( 'test', $binding + array( 'provider' => 'zoho' ) );
			self::vwv_submit( __( 'Test Zoho connection with this verified email', 'vaultweave' ) );
		}
		$receipt = self::vwv_text( $flow, 'receipt', 64 );
		if ( '' !== $receipt ) {
			foreach ( array(
				'confirm'  => __( 'Confirm consent', 'vaultweave' ),
				'withdraw' => __( 'Withdraw consent', 'vaultweave' ),
			) as $command => $label ) {
				self::vwv_form( $command, $binding + array( 'receipt' => $receipt ) );
				self::vwv_submit( $label );
			}
		}
		echo '</section>';
		return ob_get_clean();
	}

	/**
	 * Adds only a standalone-page link inside the native profile form.
	 *
	 * @since 1.0.0
	 * @param WP_User $user Current displayed native user.
	 * @return void
	 */
	public static function vwv_profile( WP_User $user ): void {
		if ( get_current_user_id() === $user->ID ) {
			echo '<h2>' . esc_html__( 'Connected social accounts', 'vaultweave' ) . '</h2><p><a href="' . esc_url( admin_url( 'admin-post.php?action=vwv_audience' ) ) . '">' . esc_html__( 'Manage your connected accounts', 'vaultweave' ) . '</a></p>';
		}
	}

	/**
	 * Renders separate social controls after the native login or registration form.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_login(): void {
		self::vwv_account();
	}

	/**
	 * Renders owned social actions without accepting an arbitrary target account.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_account(): void {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return;
		}
		$enabled = false;
		foreach ( VWV_Social::vwv_controls() as $provider => $unused ) {
			$enabled = $enabled || true === ( $state['social']['providers'][ $provider ]['enabled'] ?? false );
		}
		if ( ! $enabled && 0 === get_current_user_id() ) {
			return;
		}
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Connected social accounts', 'vaultweave' ) . '</h3>';
		$intents = array( 'link' );
		if ( 0 === get_current_user_id() ) {
			$intents = array( 'login' );
			if ( VWV_Audience_Runtime::vwv_registration_available() ) {
				$intents[] = 'register';
			}
			self::vwv_form( 'guest' );
			self::vwv_submit( __( 'Start secure sign-in session', 'vaultweave' ) );
		}
		foreach ( VWV_Social::vwv_controls() as $provider => $unused ) {
			$config = $state['social']['providers'][ $provider ] ?? null;
			if ( ! is_array( $config ) ) {
				continue;
			}
			foreach ( true === $config['enabled'] ? $intents : array() as $intent ) {
				self::vwv_form(
					'social_begin',
					array(
						'provider' => $provider,
						'intent'   => $intent,
						'return'   => $config['returns'][0],
					)
				);
				if ( 'link' === $intent ) {
					self::vwv_field( 'password', __( 'Current local password', 'vaultweave' ), '', 'password' );
				}
				self::vwv_submit(
					( array(
						'link'     => __( 'Link account', 'vaultweave' ),
						'login'    => __( 'Sign in', 'vaultweave' ),
						'register' => __( 'Create account', 'vaultweave' ),
					)[ $intent ] ) . ' — ' . self::vwv_name( $provider )
				);
			}
			foreach ( $state['social']['identities'] ?? array() as $key => $user ) {
				if ( get_current_user_id() !== $user || $user < 1 ) {
					continue;
				}
				$binding = VWV_Audience_Runtime::vwv_identity_binding( $provider, $key );
				if ( is_wp_error( $binding ) || true === ( $binding['retirement']['active'] ?? false ) || ! self::vwv_linked( $state, $provider, $key ) ) {
					continue;
				}
				self::vwv_form(
					'unlink',
					array(
						'provider' => $provider,
						'key'      => $key,
						'expected' => self::vwv_hash( $binding ),
					)
				);
				self::vwv_field( 'password', __( 'Current local password', 'vaultweave' ), '', 'password' );
				self::vwv_submit( __( 'Unlink account', 'vaultweave' ) . ' — ' . self::vwv_name( $provider ) );
			}
		}
		echo '</section>';
	}

	/**
	 * Accepts native admin-post requests; submitted passwords are never echoed.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_post(): void {
		if ( 'GET' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			$file = filter_input( INPUT_GET, 'file', FILTER_VALIDATE_INT );
			self::vwv_page( array(), array( 'file' => is_int( $file ) && $file > 0 ? (string) $file : '' ) );
			exit;
		}
		$input  = filter_input_array( INPUT_POST, FILTER_UNSAFE_RAW );
		$input  = is_array( $input ) ? $input : array();
		$result = self::vwv_execute( self::vwv_text( $input, 'command', 32 ), $input );
		if ( is_array( $result ) && 'continuity_started' === ( $result['status'] ?? '' ) ) {
			$file = absint( self::vwv_text( $input, 'file', 20 ) );
			wp_safe_redirect( admin_url( 'admin-post.php?action=vwv_audience' . ( $file ? '&file=' . $file : '' ) ), 303 );
			exit;
		}
		if ( ! is_wp_error( $result ) && isset( $result['url'] ) && self::vwv_authorization( $result['url'] ) ) {
			$allowed = wp_parse_url( $result['url'], PHP_URL_HOST );
			$permit  = static function ( $hosts, $host ) use ( $allowed ) {
				if ( $allowed === $host ) {
					$hosts[] = $allowed;
				}
				return $hosts;
			};
			add_filter( 'allowed_redirect_hosts', $permit, 10, 2 );
			try {
				wp_safe_redirect( $result['url'], 303 );
			} finally {
				remove_filter( 'allowed_redirect_hosts', $permit, 10 );
			}
			exit;
		}
		if ( ! is_wp_error( $result ) && isset( $result['return'] ) ) {
			$path = $result['return'];
			if ( is_string( $path ) && str_starts_with( $path, '/' ) && ! str_starts_with( $path, '//' ) && ! preg_match( '/[\\\\\x00-\x20\x7f]/', $path ) ) {
				wp_safe_redirect( home_url( $path ), 303 );
				exit;
			}
		}
		if ( ! wp_verify_nonce( self::vwv_text( $input, 'nonce', 128 ), self::vwv_nonce( self::vwv_text( $input, 'command', 32 ), $input ) ) ) {
			$input = array();
		}
		self::vwv_page( $result, $input );
		exit;
	}

	/**
	 * Checks only fixed actual provider authorization destinations.
	 *
	 * @since 1.0.0
	 * @param string $url Runtime authorization URL.
	 * @return bool Whether the provider route is recognized.
	 */
	private static function vwv_authorization( string $url ): bool {
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? null ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) || isset( $parts['port'] ) ) {
			return false;
		}
		$host = $parts['host'] ?? '';
		$path = $parts['path'] ?? '';
		if ( 'www.facebook.com' === $host ) {
			return 1 === preg_match( '#^/v[1-9][0-9]{0,2}\.[0-9]{1,2}/dialog/oauth$#D', $path );
		}
		$paths = array(
			'x.com'            => '/i/oauth2/authorize',
			'www.linkedin.com' => '/oauth/v2/authorization',
			'api.kit.com'      => '/v4/oauth/authorize',
		);
		if ( isset( $paths[ $host ] ) ) {
			return $paths[ $host ] === $path;
		}
		return '/oauth/v2/auth' === $path && in_array( $host, array( 'accounts.zoho.com', 'accounts.zoho.eu', 'accounts.zoho.in', 'accounts.zoho.com.au', 'accounts.zoho.jp', 'accounts.zohocloud.ca', 'accounts.zoho.com.cn', 'accounts.zoho.sa' ), true );
	}

	/**
	 * Exchanges only exact owned queryless callback paths through native state.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_route(): void {
		$uri  = filter_input( INPUT_SERVER, 'REQUEST_URI', FILTER_UNSAFE_RAW );
		$path = is_string( $uri ) ? wp_parse_url( $uri, PHP_URL_PATH ) : '';
		foreach ( array(
			'oauth'  => array( 'kit', 'zoho' ),
			'social' => array( 'facebook', 'x', 'linkedin' ),
		) as $family => $providers ) {
			foreach ( $providers as $provider ) {
				if ( wp_parse_url( self::vwv_callback( $family, $provider ), PHP_URL_PATH ) !== $path ) {
					continue;
				}
				if ( 'GET' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
					self::vwv_page( self::vwv_error( 'callback' ), array() );
					exit;
				}
				$state  = filter_input( INPUT_GET, 'state', FILTER_UNSAFE_RAW );
				$code   = filter_input( INPUT_GET, 'code', FILTER_UNSAFE_RAW );
				$result = is_string( $state ) && strlen( $state ) <= 256 && is_string( $code ) && strlen( $code ) <= 4096 ? ( 'oauth' === $family ? VWV_Audience_Runtime::vwv_oauth_complete( $provider, $state, $code ) : VWV_Audience_Runtime::vwv_social_complete( $provider, $state, $code ) ) : self::vwv_error( 'callback' );
				self::vwv_page( $result, array( 'social' => 'social' === $family ? '1' : '' ) );
				exit;
			}
		}
	}

	/**
	 * Renders safe local results and the next genuine operation controls.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $result Actual Runtime result.
	 * @param array          $input Prior nonsecret flow fields.
	 * @return void
	 */
	private static function vwv_page( $result, array $input ): void {
		nocache_headers();
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );
		wp_enqueue_style( 'vwv-audience-native', plugins_url( 'assets/css/admin.css', dirname( __DIR__ ) . '/vaultweave.php' ), array(), '1.0.0' );
		echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html__( 'VaultWeave account and consent', 'vaultweave' ) . '</title>';
		wp_print_styles( array( 'vwv-audience-native' ) );
		echo '</head><body class="vwv-admin"><header class="vwv-header"><h1>' . esc_html__( 'VaultWeave account and consent', 'vaultweave' ) . '</h1></header><main class="vwv-content">';
		if ( is_wp_error( $result ) ) {
			echo '<p role="alert">' . esc_html( $result->get_error_message() ) . '</p>';
		} elseif ( is_array( $result ) && 'authenticated_read' === ( $result['status'] ?? '' ) ) {
			echo '<p role="status">' . esc_html__( 'The provider accepted the current credentials for this bounded API read. This does not verify contact synchronization, callback delivery or every service permission.', 'vaultweave' ) . '</p>';
		} elseif ( is_array( $result ) && 'csv_only' === ( $result['status'] ?? '' ) ) {
			echo '<p role="status">' . esc_html__( 'MailerLite uses the offline CSV export. No MailerLite API request was made.', 'vaultweave' ) . '</p>';
		} elseif ( $result ) {
			echo '<p role="status">' . esc_html__( 'The requested step was recorded. Review the next step below. Account cookies must be accepted by your browser on the next request.', 'vaultweave' ) . '</p>';
		}
		if ( is_array( $result ) && is_string( $result['csv'] ?? null ) ) {
			echo '<p><label for="vwv-audience-csv">' . esc_html__( 'Consented contacts CSV', 'vaultweave' ) . '</label><br><textarea id="vwv-audience-csv" name="vwv_audience_csv" readonly>' . esc_textarea( $result['csv'] ) . '</textarea></p>';
			echo '<p>' . esc_html__( 'Save these UTF-8 CSV values for the selected offline import. Only currently confirmed, consented contacts are included.', 'vaultweave' ) . '</p><button type="button" class="vwv-button" data-vwv-audience-download>' . esc_html__( 'Download CSV', 'vaultweave' ) . '</button><p role="status" data-vwv-audience-download-status></p>';
			wp_enqueue_script( 'vwv-audience-csv', plugins_url( 'assets/js/audience.js', dirname( __DIR__ ) . '/vaultweave.php' ), array(), '1.0.0', true );
		}
		$flow = $input;
		foreach ( array( 'challenge', 'receipt' ) as $key ) {
			if ( is_array( $result ) && is_string( $result[ $key ] ?? null ) ) {
				$flow[ $key ] = $result[ $key ];
			}
		}
		$file = absint( self::vwv_text( $input, 'file', 20 ) );
		if ( $file ) {
			$html = self::vwv_render( $file, $flow );
			if ( ! is_wp_error( $html ) ) {
				echo wp_kses( $html, self::vwv_allowed() );
			}
		} elseif ( '1' === ( $input['social'] ?? '' ) || in_array( $input['command'] ?? '', array( 'social_process', 'registration_request', 'email_confirm' ), true ) ) {
			$receipt = self::vwv_text( $flow, 'receipt', 64 );
			if ( '' !== $receipt ) {
				self::vwv_social_review( $receipt, $flow, is_array( $result ) && 'verified' === ( $result['status'] ?? '' ) && 'email_confirm' === ( $input['command'] ?? '' ) );
			}
		}
		self::vwv_account();
		if ( current_user_can( 'manage_vwv' ) ) {
			echo '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Return to Integrations', 'vaultweave' ) . '</a></p>';
		}
		wp_print_scripts( array( 'vwv-audience-csv' ) );
		echo '<p><a href="' . esc_url( home_url( '/' ) ) . '">' . esc_html__( 'Return to the site', 'vaultweave' ) . '</a></p></main></body></html>';
	}

	/**
	 * Renders a genuine native verified receipt review without trusting its ID.
	 *
	 * @since 1.0.0
	 * @param string $receipt Opaque domain receipt.
	 * @param array  $flow Current nonsecret continuation.
	 * @param bool   $verified Actual current controller email-confirm success; display only.
	 * @return void
	 */
	private static function vwv_social_review( string $receipt, array $flow, bool $verified = false ): void {
		$state = VWV_Admission::vwv_read();
		$row   = is_array( $state ) ? ( $state['social']['receipts'][ $receipt ] ?? null ) : null;
		if ( ! is_array( $row ) || ( $row['user'] ?? -1 ) !== get_current_user_id() || ( $row['expires'] ?? 0 ) <= time() ) {
			return;
		}
		$binding = array(
			'receipt'  => $receipt,
			'social'   => '1',
			'username' => self::vwv_text( $flow, 'username', 60 ),
			'email'    => self::vwv_text( $flow, 'email', 254 ),
		);
		if ( 'register' === $row['intent'] ) {
			self::vwv_form( 'registration_request', $binding );
			self::vwv_field( 'username', __( 'New local username', 'vaultweave' ), $binding['username'] );
			self::vwv_field( 'email', __( 'Email address to verify', 'vaultweave' ), $binding['email'], 'email' );
			self::vwv_check( 'affirmative', __( 'I request a new local account using this social identity and verified email.', 'vaultweave' ) );
			self::vwv_submit( __( 'Send registration verification', 'vaultweave' ) );
		}
		if ( '' !== self::vwv_text( $flow, 'challenge', 64 ) ) {
			self::vwv_form( 'email_confirm', $binding + array( 'challenge' => self::vwv_text( $flow, 'challenge', 64 ) ) );
			self::vwv_field( 'code', __( 'Email verification code', 'vaultweave' ) );
			self::vwv_submit( __( 'Verify registration email', 'vaultweave' ) );
		}
		if ( 'register' === $row['intent'] && ! $verified ) {
			return;
		}
		self::vwv_form( 'social_process', $binding );
		if ( 'link' === $row['intent'] ) {
			self::vwv_field( 'password', __( 'Current local password (required again after provider return)', 'vaultweave' ), '', 'password' );
		}
		self::vwv_submit( __( 'Complete reviewed account action', 'vaultweave' ) );
	}
	/**
	 * Recognizes a current native mapping through its actual provider receipt.
	 *
	 * @since 1.0.0
	 * @param array  $state Current state.
	 * @param string $provider Provider key.
	 * @param string $key Native identity key.
	 * @return bool Matching completed provider evidence exists.
	 */
	private static function vwv_linked( array $state, string $provider, string $key ): bool {
		foreach ( $state['social']['receipts'] ?? array() as $row ) {
			if ( ( $row['provider'] ?? '' ) === $provider && ( $row['key'] ?? '' ) === $key && 'complete' === ( $row['status'] ?? '' ) && ( $row['local_user'] ?? 0 ) === get_current_user_id() ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Allows only the authored standalone form markup in a consent fragment.
	 *
	 * @since 1.0.0
	 * @return array Exact safe HTML attributes.
	 */
	private static function vwv_allowed(): array {
		return array(
			'section' => array( 'class' => true ),
			'h3'      => array(),
			'p'       => array(),
			'label'   => array( 'for' => true ),
			'br'      => array(),
			'form'    => array(
				'method' => true,
				'action' => true,
				'class'  => true,
			),
			'input'   => array(
				'type'         => true,
				'id'           => true,
				'name'         => true,
				'value'        => true,
				'class'        => true,
				'autocomplete' => true,
				'checked'      => true,
			),
			'button'  => array(
				'class' => true,
				'type'  => true,
			),
		);
	}
	/**
	 * Shows only the owned file's provider outcomes without contact or remote IDs.
	 *
	 * @since 1.0.0
	 * @param array $state Current state.
	 * @param int   $file Owned file.
	 * @return void
	 */
	private static function vwv_delivery_status( array $state, int $file ): void {
		$counts = array();
		foreach ( $state['audience']['receipts'] ?? array() as $row ) {
			if ( ( $row['file'] ?? 0 ) !== $file ) {
				continue;
			}
			foreach ( $row['deliveries'] ?? array() as $provider => $delivery ) {
				$status = $delivery['status'] ?? '';
				if ( is_string( $provider ) && isset( VWV_Audience::vwv_controls()[ $provider ] ) && is_string( $status ) && in_array( $status, array( 'queued', 'retry', 'partial', 'error', 'synced', 'contact_synced', 'suppressed' ), true ) ) {
					$key            = $provider . ': ' . $status;
					$counts[ $key ] = ( $counts[ $key ] ?? 0 ) + 1;
				}
			}
		}
		if ( $counts ) {
			echo '<h4>' . esc_html__( 'Audience transfer status', 'vaultweave' ) . '</h4><ul>';
			foreach ( $counts as $label => $count ) {
				echo '<li>' . esc_html( $label ) . ': ' . esc_html( (string) $count ) . '</li>';
			}
			echo '</ul><p>' . esc_html__( 'Queued and retrying contacts transfer in the background. Partial transfers retain their completed contact step. Suppressed contacts remain unsubscribed. Errors retain their receipts; saving setup does not replay an unknown provider effect or remove a recipient unsubscribe.', 'vaultweave' ) . '</p>';
		}
	}

	/**
	 * Supplies established provider names without renaming customer workflows.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider key.
	 * @return string Familiar service name.
	 */
	private static function vwv_name( string $provider ): string {
		return array(
			'mailchimp'      => 'Mailchimp',
			'brevo'          => 'Brevo',
			'activecampaign' => 'ActiveCampaign',
			'kit'            => 'Kit',
			'hubspot'        => 'HubSpot',
			'zoho'           => 'Zoho',
			'mailerlite'     => 'MailerLite',
			'facebook'       => 'Facebook',
			'x'              => 'X',
			'linkedin'       => 'LinkedIn',
		)[ $provider ] ?? $provider;
	}
}
