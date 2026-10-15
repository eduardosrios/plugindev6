<?php
/**
 * Server-verified, single-use social onboarding without implicit access grants.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Separates native provider identity from explicit local account authorization.
 *
 * @since 1.0.0
 */
final class VWV_Social {

	/**
	 * Private app credential resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_credentials = null;
	/**
	 * Trusted actual local browser session resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_context = null;
	/**
	 * Idempotent authorized local account bridge.
	 *
	 * @var callable|null
	 */
	private static $vwv_bridge = null;

	/**
	 * Describes selected providers and independently disabled controls.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_controls() {
		return array(
			'facebook' => array(
				'provider' => 2,
				'enabled'  => false,
				'version'  => '',
			),
			'x'        => array(
				'provider' => 3,
				'enabled'  => false,
			),
			'linkedin' => array(
				'provider' => 6,
				'enabled'  => false,
			),
		);
	}

	/**
	 * Injects private client credentials through the trusted main bootstrap.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Receives provider/config; returns client/secret.
	 * @return void
	 */
	public static function vwv_set_credentials( callable $resolver ) {
		self::$vwv_credentials = $resolver;
	}

	/**
	 * Injects actual server session identity and recent reauthentication time.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Returns user/session/reauthenticated timestamp.
	 * @return void
	 */
	public static function vwv_set_context( callable $resolver ) {
		self::$vwv_context = $resolver;
	}

	/**
	 * Injects the explicit local account authorization and idempotency boundary.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Receives verified receipt; returns user ID DTO or error.
	 * @return void
	 */
	public static function vwv_set_bridge( callable $bridge ) {
		self::$vwv_bridge = $bridge;
	}

	/**
	 * Saves one disabled-by-default native app connection without its secret.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider key.
	 * @param array  $settings Enabled/client/redirect/returns and optional version.
	 * @return array|WP_Error
	 */
	public static function vwv_configure( $provider, array $settings ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		$settings = array_merge( array( 'version' => '' ), $settings );
		if ( ! self::vwv_provider( $provider ) || array_diff( array_keys( $settings ), array( 'enabled', 'client', 'redirect', 'returns', 'version' ) ) || ! is_bool( $settings['enabled'] ?? null ) || ! self::vwv_identifier( $settings['client'] ?? null ) || ! self::vwv_redirect( $settings['redirect'] ?? null ) || ! is_array( $settings['returns'] ?? null ) || ! array_is_list( $settings['returns'] ) || ! $settings['returns'] || count( $settings['returns'] ) > 20 || ! is_string( $settings['version'] ) ) {
			return self::vwv_error( 'configuration' );
		}
		foreach ( $settings['returns'] as $path ) {
			if ( ! self::vwv_path( $path ) ) {
				return self::vwv_error( 'redirect' );
			}
		}
		if ( ( 'facebook' === $provider && ! preg_match( '/^v[1-9][0-9]{0,2}\.[0-9]{1,2}$/D', $settings['version'] ) ) || ( 'facebook' !== $provider && '' !== $settings['version'] ) ) {
			return self::vwv_error( 'version' );
		}
		$settings['revision'] = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $provider, $settings ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$data['providers'][ $provider ] = $settings;
				$state['social']                = $data;
				return $state;
			}
		);
	}

	/**
	 * Describes actionable configuration, never a fabricated live sign-in pass.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider key.
	 * @return array|WP_Error
	 */
	public static function vwv_status( $provider ) {
		if ( ! self::vwv_provider( $provider ) ) {
			return self::vwv_error( 'provider' );
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		$config = $data['providers'][ $provider ] ?? null;
		$status = ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) ? 'disabled' : 'configuration_required';
		if ( 'disabled' !== $status && ! is_wp_error( self::vwv_connection( $provider, $config ) ) && function_exists( 'sodium_bin2base64' ) && ( 'linkedin' !== $provider || function_exists( 'openssl_verify' ) ) ) {
			$status = 'ready';
		}
		return array(
			'provider'                     => self::vwv_controls()[ $provider ]['provider'],
			'status'                       => $status,
			'live_verified'                => false,
			'version_conformance_deferred' => 'facebook' === $provider,
			'warning'                      => 'configuration_required' === $status ? __( 'Configure this app, registered callback and permissions before enabling sign-in.', 'vaultweave' ) : '',
		);
	}

	/**
	 * Creates random single-use state bound to actual browser session and intent.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param string $intent Explicit login, register or link intent.
	 * @param string $return_path Exact configured local route.
	 * @return array|WP_Error Authorization URL and expiry; no session/grant mutation.
	 */
	public static function vwv_begin( $provider, $intent, $return_path ) {
		$subject = self::vwv_subject();
		$state   = VWV_Admission::vwv_read();
		$data    = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		$config  = is_array( $data ) && self::vwv_provider( $provider ) ? ( $data['providers'][ $provider ] ?? null ) : null;
		if ( is_wp_error( $subject ) || ! is_array( $config ) || is_wp_error( self::vwv_connection( $provider, $config ) ) || ! in_array( $intent, array( 'login', 'register', 'link' ), true ) || ! in_array( $return_path, $config['returns'] ?? array(), true ) || ! self::vwv_path( $return_path ) || ! self::vwv_intent( $intent, $subject ) || ! function_exists( 'sodium_bin2base64' ) ) {
			return self::vwv_error( 'onboarding' );
		}
		$raw         = bin2hex( random_bytes( 32 ) );
		$id          = hash( 'sha256', $raw );
		$nonce       = bin2hex( random_bytes( 32 ) );
		$verifier    = sodium_bin2base64( random_bytes( 48 ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		$now         = time();
		$transaction = array(
			'provider' => $provider,
			'config'   => $config,
			'user'     => $subject['user'],
			'session'  => $subject['session'],
			'intent'   => $intent,
			'return'   => $return_path,
			'created'  => $now,
			'expires'  => $now + 300,
			'used'     => false,
			'verifier' => $verifier,
			'nonce'    => hash( 'sha256', $nonce ),
		);
		$saved       = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $transaction, $now, $provider, $config ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) || ( $data['providers'][ $provider ] ?? null ) !== $config ) {
					return self::vwv_error( 'configuration' );
				}
				foreach ( $data['transactions'] as $key => $old ) {
					if ( is_array( $old ) && is_int( $old['expires'] ?? null ) && $old['expires'] <= $now ) {
						unset( $data['transactions'][ $key ] );
					}
				}
				if ( count( $data['transactions'] ) >= 5000 ) {
					return self::vwv_error( 'capacity' );
				}
				$data['transactions'][ $id ] = $transaction;
				$state['social']             = $data;
				return $state;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$query = array(
			'response_type' => 'code',
			'client_id'     => $config['client'],
			'redirect_uri'  => $config['redirect'],
			'state'         => $raw,
		);
		if ( 'x' === $provider ) {
			$url                            = 'https://x.com/i/oauth2/authorize';
			$query['scope']                 = 'tweet.read users.read';
			$query['code_challenge_method'] = 'S256';
			$query['code_challenge']        = sodium_bin2base64( hash( 'sha256', $verifier, true ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		} elseif ( 'linkedin' === $provider ) {
			$url            = 'https://www.linkedin.com/oauth/v2/authorization';
			$query['scope'] = 'openid profile email';
			$query['nonce'] = $nonce;
		} else {
			$url            = 'https://www.facebook.com/' . $config['version'] . '/dialog/oauth';
			$query['scope'] = 'public_profile,email';
		}
		return array(
			'url'     => $url . '?' . http_build_query( $query, '', '&', PHP_QUERY_RFC3986 ),
			'expires' => $transaction['expires'],
		);
	}

	/**
	 * Consumes state before native exchange and persists verified subject only.
	 *
	 * @since 1.0.0
	 * @param string $provider Callback provider.
	 * @param string $raw Actual returned opaque state.
	 * @param string $code Actual returned code; empty denial still consumes state.
	 * @return array|WP_Error Opaque verified receipt, never raw provider tokens.
	 */
	public static function vwv_complete( $provider, $raw, $code ) {
		$subject = self::vwv_subject();
		if ( ! self::vwv_provider( $provider ) || is_wp_error( $subject ) || ! self::vwv_digest( $raw, 64 ) || ! is_string( $code ) || strlen( $code ) > 4096 || preg_match( '/[\x00-\x20\x7f]/', $code ) ) {
			return self::vwv_error( 'callback' );
		}
		$id          = hash( 'sha256', $raw );
		$state       = VWV_Admission::vwv_read();
		$data        = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		$transaction = is_array( $data ) ? ( $data['transactions'][ $id ] ?? null ) : null;
		if ( ! self::vwv_transaction( $transaction, $provider, $subject, $data ) ) {
			return self::vwv_error( 'state' );
		}
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $transaction, $provider, $subject ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) || ( $data['transactions'][ $id ] ?? null ) !== $transaction || ! self::vwv_transaction( $transaction, $provider, $subject, $data ) ) {
					return self::vwv_error( 'state' );
				}
				$data['transactions'][ $id ]['used']     = true;
				$data['transactions'][ $id ]['verifier'] = '';
				$data['transactions'][ $id ]['nonce']    = '';
				$state['social']                         = $data;
				return $state;
			}
		);
		if ( is_wp_error( $saved ) || '' === $code ) {
			return is_wp_error( $saved ) ? $saved : self::vwv_error( 'denied' );
		}
		$identity = self::vwv_exchange( $provider, $transaction, $code );
		if ( is_wp_error( $identity ) ) {
			return $identity;
		}
		$key     = hash( 'sha256', $provider . ':' . $transaction['config']['client'] . ':' . $identity['sub'] );
		$receipt = array(
			'id'         => $id,
			'key'        => $key,
			'identity'   => $identity,
			'provider'   => $provider,
			'config'     => $transaction['config'],
			'user'       => $subject['user'],
			'session'    => $subject['session'],
			'intent'     => $transaction['intent'],
			'return'     => $transaction['return'],
			'expires'    => time() + 300,
			'status'     => 'verified',
			'lease'      => '',
			'until'      => 0,
			'local_user' => 0,
		);
		$saved   = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $provider, $transaction, $receipt ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) || ( $data['providers'][ $provider ] ?? null ) !== $transaction['config'] || true !== ( $data['transactions'][ $id ]['used'] ?? null ) || count( $data['receipts'] ) >= 10000 ) {
					return self::vwv_error( 'configuration' );
				}
				$data['receipts'][ $id ] = $receipt;
				$state['social']         = $data;
				return $state;
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'receipt'        => $id,
			'status'         => 'verified',
			'email_required' => '' === $identity['email'],
		);
	}

	/**
	 * Invokes only the explicit authorized local-account bridge, idempotently.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque verified receipt.
	 * @return array|WP_Error Local account result and configured local return path.
	 */
	public static function vwv_process( $id ) {
		$subject = self::vwv_subject();
		if ( is_wp_error( $subject ) || ! self::vwv_digest( $id, 64 ) || ! is_callable( self::$vwv_bridge ) ) {
			return self::vwv_error( 'bridge' );
		}
		$lease = bin2hex( random_bytes( 16 ) );
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $subject, $lease ) {
				$data = self::vwv_namespace( $state );
				$row  = is_array( $data ) ? ( $data['receipts'][ $id ] ?? null ) : null;
				if ( ! self::vwv_receipt( $row, $subject, $data ) ) {
					return self::vwv_error( 'receipt' );
				}
				if ( 'complete' === $row['status'] ) {
					return $state;
				}
				if ( $row['until'] > time() ) {
					return self::vwv_error( 'busy' );
				}
				$mapped = $data['identities'][ $row['key'] ] ?? 0;
				if ( ! is_int( $mapped ) || 0 > $mapped ) {
					return self::vwv_error( 'identity_conflict' );
				}
				foreach ( $data['receipts'] as $other_id => $other ) {
					if ( $other_id !== $id && is_array( $other ) && ( $other['key'] ?? null ) === $row['key'] && is_int( $other['until'] ?? null ) && $other['until'] > time() ) {
						return self::vwv_error( 'busy' );
					}
				}
				if ( ( 'login' === $row['intent'] && ! $mapped ) || ( 'register' === $row['intent'] && $mapped ) || ( 'link' === $row['intent'] && $mapped && $mapped !== $row['user'] ) ) {
					return self::vwv_error( 'account_intent' );
				}
				$row['lease']            = $lease;
				$row['until']            = time() + 30;
				$data['receipts'][ $id ] = $row;
				$state['social']         = $data;
				return $state;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$row = $saved['social']['receipts'][ $id ];
		if ( 'complete' === $row['status'] ) {
			return array(
				'user'   => $row['local_user'],
				'return' => $row['return'],
			);
		}
		$row['mapped_user']     = $saved['social']['identities'][ $row['key'] ] ?? 0;
		$row['idempotency_key'] = hash( 'sha256', 'social:' . $row['key'] . ':' . $row['intent'] . ':' . ( 'login' === $row['intent'] ? $row['session'] : $row['user'] ) );
		$result                 = call_user_func( self::$vwv_bridge, $row );
		$user                   = is_array( $result ) ? ( $result['user'] ?? 0 ) : 0;
		$valid                  = is_int( $user ) && 0 < $user && get_userdata( $user ) && ( 'link' !== $row['intent'] || $user === $row['user'] ) && ( ! $row['mapped_user'] || $user === $row['mapped_user'] ) && ( 'register' !== $row['intent'] || ! user_can( $user, 'manage_options' ) );
		$updated                = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $row, $lease, $subject, $valid, $user ) {
				$data    = self::vwv_namespace( $state );
				$current = is_array( $data ) ? ( $data['receipts'][ $id ] ?? null ) : null;
				if ( ! self::vwv_receipt( $current, $subject, $data ) || $current['lease'] !== $lease || $current['until'] <= time() ) {
					return self::vwv_error( 'receipt' );
				}
				$current['lease'] = '';
				$current['until'] = 0;
				if ( $valid ) {
					$mapped = $data['identities'][ $row['key'] ] ?? 0;
					if ( $mapped && $mapped !== $user ) {
						return self::vwv_error( 'identity_conflict' );
					}
					$data['identities'][ $row['key'] ] = $user;
					$current['local_user']             = $user;
					$current['status']                 = 'complete';
				}
				$data['receipts'][ $id ] = $current;
				$state['social']         = $data;
				return $state;
			}
		);
		return is_wp_error( $updated ) ? $updated : ( $valid ? array(
			'user'   => $user,
			'return' => $row['return'],
		) : ( is_wp_error( $result ) ? $result : self::vwv_error( 'account' ) ) );
	}

	/**
	 * Exchanges code at fixed native endpoints then validates actual subject.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider key.
	 * @param array  $transaction Consumed trusted transaction.
	 * @param string $code Actual authorization code.
	 * @return array|WP_Error Bounded identity hints with stable provider subject.
	 */
	private static function vwv_exchange( $provider, array $transaction, $code ) {
		$config      = $transaction['config'];
		$credentials = self::vwv_connection( $provider, $config );
		if ( is_wp_error( $credentials ) ) {
			return $credentials;
		}
		$form    = array(
			'grant_type'   => 'authorization_code',
			'code'         => $code,
			'redirect_uri' => $config['redirect'],
			'client_id'    => $config['client'],
		);
		$headers = array();
		if ( 'x' === $provider ) {
			$url                      = 'https://api.x.com/2/oauth2/token';
			$form['code_verifier']    = $transaction['verifier'];
			$headers['Authorization'] = 'Basic ' . sodium_bin2base64( rawurlencode( $config['client'] ) . ':' . rawurlencode( $credentials['secret'] ), SODIUM_BASE64_VARIANT_ORIGINAL );
		} elseif ( 'linkedin' === $provider ) {
			$url                   = 'https://www.linkedin.com/oauth/v2/accessToken';
			$form['client_secret'] = $credentials['secret'];
		} else {
			$url                   = 'https://graph.facebook.com/' . $config['version'] . '/oauth/access_token';
			$form['client_secret'] = $credentials['secret'];
		}
		$token = 'facebook' === $provider ? self::vwv_http( $url . '?' . http_build_query( $form, '', '&', PHP_QUERY_RFC3986 ), 'GET', $headers ) : self::vwv_http( $url, 'POST', $headers, $form );
		if ( is_wp_error( $token ) || ! self::vwv_token( $token['access_token'] ?? null ) || ! is_string( $token['token_type'] ?? null ) || 'bearer' !== strtolower( $token['token_type'] ) || ! is_int( $token['expires_in'] ?? null ) || 1 > $token['expires_in'] ) {
			return is_wp_error( $token ) ? $token : self::vwv_error( 'token' );
		}
		$headers = array( 'Authorization' => 'Bearer ' . $token['access_token'] );
		if ( 'x' === $provider ) {
			$scopes = is_string( $token['scope'] ?? null ) ? explode( ' ', $token['scope'] ) : array();
			if ( ! in_array( 'users.read', $scopes, true ) ) {
				return self::vwv_error( 'scope' );
			}
			$profile = self::vwv_http( 'https://api.x.com/2/users/me', 'GET', $headers );
			$native  = is_array( $profile ) ? ( $profile['data'] ?? null ) : null;
			if ( is_wp_error( $profile ) || ! is_array( $native ) || ! self::vwv_identifier( $native['id'] ?? null ) || ! preg_match( '/^[1-9][0-9]{0,29}$/D', $native['id'] ) ) {
				return is_wp_error( $profile ) ? $profile : self::vwv_error( 'profile' );
			}
			return self::vwv_identity( $native['id'], $native['name'] ?? '', '', false );
		}
		if ( 'linkedin' === $provider ) {
			$claims = self::vwv_jwt( $token['id_token'] ?? null, $config['client'], $transaction['nonce'] );
			if ( is_wp_error( $claims ) ) {
				return $claims;
			}
			$profile = self::vwv_http( 'https://api.linkedin.com/v2/userinfo', 'GET', $headers );
			if ( is_wp_error( $profile ) || ( $profile['sub'] ?? null ) !== $claims['sub'] ) {
				return is_wp_error( $profile ) ? $profile : self::vwv_error( 'subject' );
			}
			$verified = $profile['email_verified'] ?? false;
			return self::vwv_identity( $claims['sub'], $profile['name'] ?? '', $profile['email'] ?? '', true === $verified );
		}
		$prefix   = 'https://graph.facebook.com/' . $config['version'];
		$debug    = self::vwv_http( $prefix . '/debug_token?input_token=' . rawurlencode( $token['access_token'] ), 'GET', array( 'Authorization' => 'Bearer ' . $config['client'] . '|' . $credentials['secret'] ) );
		$metadata = is_array( $debug ) ? ( $debug['data'] ?? null ) : null;
		if ( is_wp_error( $debug ) || ! is_array( $metadata ) || true !== ( $metadata['is_valid'] ?? null ) || ( $metadata['app_id'] ?? null ) !== $config['client'] || 'USER' !== ( $metadata['type'] ?? null ) || ! self::vwv_identifier( $metadata['user_id'] ?? null ) || ! is_int( $metadata['expires_at'] ?? null ) || $metadata['expires_at'] <= time() || ( isset( $metadata['data_access_expires_at'] ) && ( ! is_int( $metadata['data_access_expires_at'] ) || ( 0 !== $metadata['data_access_expires_at'] && $metadata['data_access_expires_at'] <= time() ) ) ) ) {
			return is_wp_error( $debug ) ? $debug : self::vwv_error( 'app_subject' );
		}
		$proof   = hash_hmac( 'sha256', $token['access_token'], $credentials['secret'] );
		$profile = self::vwv_http( $prefix . '/me?fields=id,name,email&appsecret_proof=' . $proof, 'GET', $headers );
		if ( is_wp_error( $profile ) || ( $profile['id'] ?? null ) !== $metadata['user_id'] ) {
			return is_wp_error( $profile ) ? $profile : self::vwv_error( 'subject' );
		}
		return self::vwv_identity( $metadata['user_id'], $profile['name'] ?? '', $profile['email'] ?? '', false );
	}

	/**
	 * Validates OIDC signature and all intended claims with native OpenSSL.
	 *
	 * @since 1.0.0
	 * @param mixed  $jwt Actual returned ID token.
	 * @param string $client Intended audience.
	 * @param string $nonce Expected nonce digest.
	 * @return array|WP_Error
	 */
	private static function vwv_jwt( $jwt, $client, $nonce ) {
		if ( ! is_string( $jwt ) || strlen( $jwt ) > 32768 || ! function_exists( 'openssl_verify' ) ) {
			return self::vwv_error( 'id_token' );
		}
		$parts = explode( '.', $jwt );
		if ( 3 !== count( $parts ) ) {
			return self::vwv_error( 'id_token' );
		}
		try {
			$header    = json_decode( sodium_base642bin( $parts[0], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING ), true, 8 );
			$claims    = json_decode( sodium_base642bin( $parts[1], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING ), true, 16 );
			$signature = sodium_base642bin( $parts[2], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		} catch ( SodiumException $exception ) {
			return self::vwv_error( 'id_token' );
		}
		if ( ! is_array( $header ) || 'RS256' !== ( $header['alg'] ?? null ) || ! self::vwv_identifier( $header['kid'] ?? null ) || isset( $header['crit'] ) || ! is_array( $claims ) || 'https://www.linkedin.com' !== ( $claims['iss'] ?? null ) || ! self::vwv_identifier( $claims['sub'] ?? null ) || ! is_int( $claims['exp'] ?? null ) || $claims['exp'] <= time() || ! is_int( $claims['iat'] ?? null ) || $claims['iat'] > time() + 60 || $claims['iat'] < time() - 600 || ! is_string( $claims['nonce'] ?? null ) || ! hash_equals( $nonce, hash( 'sha256', $claims['nonce'] ) ) ) {
			return self::vwv_error( 'claims' );
		}
		$audience = $claims['aud'] ?? null;
		if ( ( ! is_string( $audience ) && ! is_array( $audience ) ) || ( is_string( $audience ) && $audience !== $client ) || ( is_array( $audience ) && ( ! array_is_list( $audience ) || ! in_array( $client, $audience, true ) || ( count( $audience ) > 1 && ( $claims['azp'] ?? null ) !== $client ) ) ) || ( isset( $claims['nbf'] ) && ( ! is_int( $claims['nbf'] ) || $claims['nbf'] > time() ) ) ) {
			return self::vwv_error( 'audience' );
		}
		$keys = self::vwv_http( 'https://www.linkedin.com/oauth/openid/jwks', 'GET', array() );
		if ( is_wp_error( $keys ) || ! is_array( $keys['keys'] ?? null ) || count( $keys['keys'] ) > 25 ) {
			return is_wp_error( $keys ) ? $keys : self::vwv_error( 'signing_key' );
		}
		$matches = array();
		foreach ( $keys['keys'] as $key ) {
			if ( is_array( $key ) && ( $key['kid'] ?? null ) === $header['kid'] ) {
				$matches[] = $key;
			}
		}
		if ( 1 !== count( $matches ) ) {
			return self::vwv_error( 'signing_key' );
		}
		$pem = self::vwv_rsa( $matches[0] );
		if ( is_wp_error( $pem ) ) {
			return $pem;
		}
		return 1 === openssl_verify( $parts[0] . '.' . $parts[1], $signature, $pem, OPENSSL_ALGO_SHA256 ) ? $claims : self::vwv_error( 'signature' );
	}

	/**
	 * Encodes the bounded RSA public JWK for native OpenSSL verification.
	 *
	 * This is public-key representation only; all cryptography uses OpenSSL.
	 *
	 * @since 1.0.0
	 * @param array $key Actual official JWKS key.
	 * @return string|WP_Error
	 */
	private static function vwv_rsa( array $key ) {
		if ( 'RSA' !== ( $key['kty'] ?? null ) || ( isset( $key['alg'] ) && 'RS256' !== $key['alg'] ) || ( isset( $key['use'] ) && 'sig' !== $key['use'] ) || ! is_string( $key['n'] ?? null ) || ! is_string( $key['e'] ?? null ) ) {
			return self::vwv_error( 'signing_key' );
		}
		try {
			$modulus  = sodium_base642bin( $key['n'], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
			$exponent = sodium_base642bin( $key['e'], SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		} catch ( SodiumException $exception ) {
			return self::vwv_error( 'signing_key' );
		}
		if ( strlen( $modulus ) < 256 || strlen( $modulus ) > 512 || '' === $exponent || strlen( $exponent ) > 4 || 0 === ( ord( substr( $exponent, -1 ) ) & 1 ) ) {
			return self::vwv_error( 'signing_key' );
		}
		$modulus   = ( ord( $modulus[0] ) & 128 ) ? "\x00" . $modulus : $modulus;
		$exponent  = ( ord( $exponent[0] ) & 128 ) ? "\x00" . $exponent : $exponent;
		$rsa       = self::vwv_der( 48, self::vwv_der( 2, $modulus ) . self::vwv_der( 2, $exponent ) );
		$algorithm = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
		$public    = self::vwv_der( 48, $algorithm . self::vwv_der( 3, "\x00" . $rsa ) );
		return "-----BEGIN PUBLIC KEY-----\n" . chunk_split( sodium_bin2base64( $public, SODIUM_BASE64_VARIANT_ORIGINAL ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
	}

	/**
	 * Encodes a bounded public ASN.1 element for RSA key representation.
	 *
	 * @since 1.0.0
	 * @param int    $tag Fixed public-key element tag.
	 * @param string $bytes Bounded public-key payload.
	 * @return string
	 */
	private static function vwv_der( $tag, $bytes ) {
		$length  = strlen( $bytes );
		$encoded = 128 > $length ? chr( $length ) : ltrim( pack( 'N', $length ), "\x00" );
		return chr( $tag ) . ( 128 > $length ? $encoded : chr( 128 | strlen( $encoded ) ) . $encoded ) . $bytes;
	}

	/**
	 * Makes only fixed authored native provider calls without redirects or logs.
	 *
	 * @since 1.0.0
	 * @param string $url Authored official origin/path.
	 * @param string $method GET or POST.
	 * @param array  $headers Native authentication headers.
	 * @param array  $form Optional token form.
	 * @return array|WP_Error
	 */
	private static function vwv_http( $url, $method, array $headers, array $form = array() ) {
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? null ) || ! in_array( $parts['host'] ?? null, array( 'api.x.com', 'www.linkedin.com', 'api.linkedin.com', 'graph.facebook.com' ), true ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['port'] ) || isset( $parts['fragment'] ) ) {
			return self::vwv_error( 'endpoint' );
		}
		$args = array(
			'method'              => $method,
			'headers'             => array_merge( array( 'Accept' => 'application/json' ), $headers ),
			'timeout'             => 10,
			'redirection'         => 0,
			'sslverify'           => true,
			'reject_unsafe_urls'  => true,
			'limit_response_size' => 262144,
		);
		if ( 'POST' === $method ) {
			$args['headers']['Content-Type'] = 'application/x-www-form-urlencoded';
			$args['body']                    = http_build_query( $form, '', '&', PHP_QUERY_RFC3986 );
		}
		$response = wp_safe_remote_request( $url, $args );
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'transport' );
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( 200 !== $status ) {
			return new WP_Error( 'vwv_social_http_' . $status, __( 'The identity provider rejected the request. Restart sign-in or check app setup.', 'vaultweave' ), array( 'status' => $status ) );
		}
		$raw    = wp_remote_retrieve_body( $response );
		$result = json_decode( $raw, true, 32 );
		return is_array( $result ) && strlen( $raw ) < 262144 ? $result : self::vwv_error( 'response' );
	}

	/**
	 * Validates exact transaction session/configuration/intent and single use.
	 *
	 * @since 1.0.0
	 * @param mixed  $row Stored transaction.
	 * @param string $provider Callback provider.
	 * @param array  $subject Actual current browser subject.
	 * @param mixed  $data Parsed private namespace.
	 * @return bool
	 */
	private static function vwv_transaction( $row, $provider, array $subject, $data ) {
		return is_array( $row ) && is_array( $data ) && ( $row['provider'] ?? null ) === $provider && is_array( $row['config'] ?? null ) && ( $data['providers'][ $provider ] ?? null ) === $row['config'] && true === ( $row['config']['enabled'] ?? null ) && self::vwv_identifier( $row['config']['client'] ?? null ) && is_array( $row['config']['returns'] ?? null ) && self::vwv_path( $row['return'] ?? null ) && in_array( $row['return'], $row['config']['returns'], true ) && ( $row['user'] ?? null ) === $subject['user'] && ( $row['session'] ?? null ) === $subject['session'] && false === ( $row['used'] ?? null ) && is_int( $row['expires'] ?? null ) && $row['expires'] > time() && is_string( $row['verifier'] ?? null ) && self::vwv_digest( $row['nonce'] ?? null, 64 ) && self::vwv_intent( $row['intent'] ?? null, $subject );
	}

	/**
	 * Validates a verified receipt against current provider and actual subject.
	 *
	 * @since 1.0.0
	 * @param mixed $row Internal receipt.
	 * @param array $subject Actual session subject.
	 * @param mixed $data Parsed private namespace.
	 * @return bool
	 */
	private static function vwv_receipt( $row, array $subject, $data ) {
		if ( ! is_array( $row ) || ! is_array( $data ) || ! self::vwv_provider( $row['provider'] ?? null ) || ! is_array( $row['config'] ?? null ) || ! self::vwv_identifier( $row['config']['client'] ?? null ) || ! is_array( $row['config']['returns'] ?? null ) || ! self::vwv_path( $row['return'] ?? null ) || ! in_array( $row['return'], $row['config']['returns'], true ) || ! self::vwv_digest( $row['id'] ?? null, 64 ) || ! is_array( $row['identity'] ?? null ) || ! is_bool( $row['identity']['email_verified'] ?? null ) || is_wp_error( self::vwv_identity( $row['identity']['sub'] ?? null, $row['identity']['name'] ?? null, $row['identity']['email'] ?? null, $row['identity']['email_verified'] ) ) ) {
			return false;
		}
		return ( $data['providers'][ $row['provider'] ] ?? null ) === $row['config'] && true === ( $row['config']['enabled'] ?? null ) && ( $row['user'] ?? null ) === $subject['user'] && ( $row['session'] ?? null ) === $subject['session'] && ( $row['key'] ?? null ) === hash( 'sha256', $row['provider'] . ':' . $row['config']['client'] . ':' . $row['identity']['sub'] ) && is_int( $row['expires'] ?? null ) && $row['expires'] > time() && is_int( $row['until'] ?? null ) && is_string( $row['lease'] ?? null ) && is_int( $row['local_user'] ?? null ) && in_array( $row['status'] ?? null, array( 'verified', 'complete' ), true ) && self::vwv_intent( $row['intent'] ?? null, $subject );
	}

	/**
	 * Requires explicit reauthentication for linking an actual local account.
	 *
	 * @since 1.0.0
	 * @param mixed $intent Intended login/register/link action.
	 * @param array $subject Actual server subject.
	 * @return bool
	 */
	private static function vwv_intent( $intent, array $subject ) {
		return 'link' === $intent ? $subject['user'] > 0 && $subject['reauthenticated'] > time() - 300 && $subject['reauthenticated'] <= time() : in_array( $intent, array( 'login', 'register' ), true ) && 0 === $subject['user'];
	}

	/**
	 * Obtains actual session identity only from the trusted main resolver.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	private static function vwv_subject() {
		$row = is_callable( self::$vwv_context ) ? call_user_func( self::$vwv_context ) : null;
		if ( ! is_array( $row ) || ! is_int( $row['user'] ?? null ) || $row['user'] < 0 || get_current_user_id() !== $row['user'] || ! self::vwv_digest( $row['session'] ?? null, 64 ) || ! is_int( $row['reauthenticated'] ?? null ) ) {
			return self::vwv_error( 'subject' );
		}
		return array(
			'user'            => $row['user'],
			'session'         => $row['session'],
			'reauthenticated' => $row['reauthenticated'],
		);
	}

	/**
	 * Resolves actual current matching app credentials without exposing secrets.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider key.
	 * @param array  $config Current nonsecret app configuration.
	 * @return array|WP_Error
	 */
	private static function vwv_connection( $provider, array $config ) {
		if ( ! self::vwv_provider( $provider ) || true !== ( $config['enabled'] ?? null ) || ! self::vwv_identifier( $config['client'] ?? null ) || ! self::vwv_redirect( $config['redirect'] ?? null ) || ! is_array( $config['returns'] ?? null ) || ! self::vwv_digest( $config['revision'] ?? null, 32 ) || ( 'facebook' === $provider && ( ! is_string( $config['version'] ?? null ) || ! preg_match( '/^v[1-9][0-9]{0,2}\.[0-9]{1,2}$/D', $config['version'] ) ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$row = is_callable( self::$vwv_credentials ) ? call_user_func( self::$vwv_credentials, $provider, $config ) : null;
		return is_array( $row ) && ( $row['client'] ?? null ) === $config['client'] && self::vwv_token( $row['secret'] ?? null ) ? $row : self::vwv_error( 'credentials' );
	}

	/**
	 * Restricts callbacks to exact local origins; production requires HTTPS.
	 *
	 * @since 1.0.0
	 * @param mixed $url Registered callback URL.
	 * @return bool
	 */
	private static function vwv_redirect( $url ) {
		if ( ! is_string( $url ) || strlen( $url ) > 2048 || preg_match( '/[\x00-\x20\x7f\\\\]/', $url ) ) {
			return false;
		}
		$parts = wp_parse_url( $url );
		$home  = wp_parse_url( home_url( '/' ) );
		return is_array( $parts ) && is_array( $home ) && ( $parts['host'] ?? null ) === ( $home['host'] ?? null ) && ( $parts['port'] ?? null ) === ( $home['port'] ?? null ) && ( 'https' === ( $parts['scheme'] ?? null ) || ( 'http' === ( $parts['scheme'] ?? null ) && in_array( $parts['host'], array( 'localhost', '127.0.0.1' ), true ) ) ) && ! isset( $parts['user'] ) && ! isset( $parts['pass'] ) && ! isset( $parts['query'] ) && ! isset( $parts['fragment'] ) && self::vwv_path( $parts['path'] ?? '' );
	}

	/**
	 * Validates a local route rather than accepting an arbitrary redirect URL.
	 *
	 * @since 1.0.0
	 * @param mixed $path Local path.
	 * @return bool
	 */
	private static function vwv_path( $path ) {
		return is_string( $path ) && strlen( $path ) <= 512 && 1 === preg_match( '#^/(?!/)[A-Za-z0-9/_?=&%.~-]*$#D', $path ) && ! preg_match( '/%(?:0[ad]|25|2f|5c)/i', $path ) && ! str_contains( $path, '..' );
	}

	/**
	 * Produces bounded profile hints; email is never an account linking key.
	 *
	 * @since 1.0.0
	 * @param string $sub Stable native provider subject.
	 * @param mixed  $name Optional display name.
	 * @param mixed  $email Optional email hint.
	 * @param bool   $verified Native verified-email claim only.
	 * @return array|WP_Error
	 */
	private static function vwv_identity( $sub, $name, $email, $verified ) {
		if ( ! self::vwv_identifier( $sub ) || ! is_string( $name ) || strlen( $name ) > 256 || preg_match( '/[\x00-\x1f\x7f]/', $name ) || ! is_string( $email ) || ( '' !== $email && ! is_email( $email ) ) ) {
			return self::vwv_error( 'profile' );
		}
		return array(
			'sub'            => $sub,
			'name'           => $name,
			'email'          => strtolower( $email ),
			'email_verified' => '' !== $email && $verified,
		);
	}

	/**
	 * Reads only this module's separate private admission namespace.
	 *
	 * @since 1.0.0
	 * @param array $state Existing system state.
	 * @return array|WP_Error
	 */
	private static function vwv_namespace( array $state ) {
		$data = array_key_exists( 'social', $state ) ? $state['social'] : array(
			'providers'    => array(),
			'transactions' => array(),
			'identities'   => array(),
			'receipts'     => array(),
		);
		if ( ! is_array( $data ) || array_diff( array_keys( $data ), array( 'providers', 'transactions', 'identities', 'receipts' ) ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array( 'providers', 'transactions', 'identities', 'receipts' ) as $key ) {
			if ( ! is_array( $data[ $key ] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $data;
	}

	/**
	 * Checks the exact selected provider keys.
	 *
	 * @since 1.0.0
	 * @param mixed $provider Candidate provider.
	 * @return bool
	 */
	private static function vwv_provider( $provider ) {
		return is_string( $provider ) && isset( self::vwv_controls()[ $provider ] );
	}

	/**
	 * Validates bounded printable native subject/app identifiers.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @return bool
	 */
	private static function vwv_identifier( $value ) {
		return is_string( $value ) && 0 < strlen( $value ) && strlen( $value ) <= 255 && ! preg_match( '/[\x00-\x20\x7f]/', $value );
	}

	/**
	 * Validates bounded private credential/token strings without logging them.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native token.
	 * @return bool
	 */
	private static function vwv_token( $value ) {
		return is_string( $value ) && '' !== $value && strlen( $value ) <= 8192 && ! preg_match( '/[\x00-\x20\x7f]/', $value );
	}

	/**
	 * Validates lowercase random IDs and hashes.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @param int   $length Required length.
	 * @return bool
	 */
	private static function vwv_digest( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Returns a safe domain error without raw profile, codes or tokens.
	 *
	 * @since 1.0.0
	 * @param string $code Safe internal error code.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_social_' . $code, __( 'Social sign-in was not completed. Check the app setup or restart the intended sign-in action.', 'vaultweave' ) );
	}
}
