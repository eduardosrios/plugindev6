<?php
/**
 * Customer-authorized private file transports and GitHub release reads.
 *
 * The facade owns authorization, credentials, OAuth state, replay admission,
 * serialized refresh, jobs and immutable local publication. This stateless
 * module never changes a local file or grants a recipient access.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Uses the actual approved provider protocols without bundled SDK code.
 *
 * @since 1.0.0
 */
final class VWV_Drive_Adapters {

	/**
	 * Performs one enabled file-provider operation without persistence.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive, dropbox, onedrive, box or github identifier.
	 * @param string $operation Explicit provider operation.
	 * @param array  $input Already unslashed internal operation values.
	 * @param array  $config Server-side connection and authorized root scope.
	 * @return array|WP_Error Internal provider data or redacted failure.
	 */
	public static function vwv_request( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		if ( ! in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 'box', 'github' ), true ) ) {
			return self::vwv_error( 'provider' );
		}
		if ( ! isset( $config['enabled'] ) || true !== $config['enabled'] ) {
			return self::vwv_error( 'disabled' );
		}
		$mode = $config['mode'] ?? 'read_only';
		if ( ! in_array( $mode, array( 'read_only', 'upload', 'bidirectional' ), true ) ) {
			return self::vwv_error( 'setup' );
		}
		$config['mode'] = $mode;
		$limit          = $config['max_bytes'] ?? 8388608;
		if ( ! is_int( $limit ) || 1 > $limit || 33554432 < $limit ) {
			return self::vwv_error( 'input' );
		}
		$config['max_bytes'] = $limit;
		if ( in_array( $operation, array( 'authorize', 'exchange', 'refresh' ), true ) ) {
			return self::vwv_oauth( $provider, $operation, $input, $config );
		}
		if ( 'webhook' === $operation ) {
			return self::vwv_webhook( $provider, $input, $config );
		}
		$operations = match ( $provider ) {
			'drive' => array( 'list', 'metadata', 'get', 'put', 'upload_start', 'upload_part', 'upload_status', 'delete', 'changes_start', 'changes', 'watch', 'watch_stop' ),
			'dropbox' => array( 'list', 'metadata', 'get', 'put', 'upload_start', 'upload_part', 'upload_finish', 'delete', 'changes' ),
			'onedrive' => array( 'list', 'metadata', 'get', 'put', 'upload_start', 'upload_part', 'upload_status', 'upload_abort', 'delete', 'changes', 'watch', 'watch_renew', 'watch_stop' ),
			'box' => array( 'list', 'metadata', 'get' ),
			'github' => array( 'releases', 'release', 'assets', 'metadata', 'get' ),
		};
		if ( ! in_array( $operation, $operations, true ) ) {
			return self::vwv_error( 'operation' );
		}
		if ( 'github' !== $provider && ( ! isset( $config['access_token'] ) || ! self::vwv_text( $config['access_token'], 16384 ) || '' === $config['access_token'] ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( isset( $config['expires_at'] ) && ( ! is_int( $config['expires_at'] ) || time() + 30 >= $config['expires_at'] ) ) {
			return self::vwv_error( 'reconnect' );
		}
		if ( in_array( $operation, array( 'put', 'upload_start', 'upload_part', 'upload_finish', 'upload_abort', 'delete' ), true ) && ( 'read_only' === $mode || in_array( $provider, array( 'box', 'github' ), true ) ) ) {
			return self::vwv_error( 'read_only' );
		}
		if ( 'delete' === $operation && ( 'bidirectional' !== $mode || true !== ( $config['allow_delete'] ?? false ) ) ) {
			return self::vwv_error( 'read_only' );
		}
		return match ( $provider ) {
			'drive' => self::vwv_drive( $operation, $input, $config ),
			'dropbox' => self::vwv_dropbox( $operation, $input, $config ),
			'onedrive' => self::vwv_onedrive( $operation, $input, $config ),
			'box' => self::vwv_box( $operation, $input, $config ),
			'github' => self::vwv_github( $operation, $input, $config ),
		};
	}

	/**
	 * Builds OAuth authorization or exchanges/refreshes confidential app tokens.
	 *
	 * Returned tokens are secrets for serialized facade persistence, never DTOs.
	 * The facade must consume its own bound single-use state before exchange.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected OAuth provider, excluding PAT-only GitHub.
	 * @param string $operation Authorize, exchange or refresh.
	 * @param array  $input Bound state/PKCE challenge or code/verifier.
	 * @param array  $config Customer app and exact registered callback.
	 * @return array|WP_Error Authorization URL or secret token replacement data.
	 */
	private static function vwv_oauth( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		if ( 'github' === $provider ) {
			return self::vwv_error( 'operation' );
		}
		foreach ( array( 'client_id', 'client_secret', 'redirect_uri' ) as $name ) {
			if ( ! isset( $config[ $name ] ) || ! self::vwv_text( $config[ $name ], 4096 ) || '' === $config[ $name ] ) {
				return self::vwv_error( 'setup' );
			}
		}
		$callback = wp_parse_url( $config['redirect_uri'] );
		if ( ! is_array( $callback ) || ! isset( $callback['scheme'], $callback['host'] ) || isset( $callback['user'] ) || isset( $callback['pass'] ) || isset( $callback['fragment'] ) || ( 'https' !== $callback['scheme'] && ! ( 'http' === $callback['scheme'] && in_array( $callback['host'], array( 'localhost', '127.0.0.1', '[::1]' ), true ) ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$write  = 'read_only' !== $config['mode'];
		$scopes = match ( $provider ) {
			'drive' => 'bidirectional' === $config['mode'] ? 'https://www.googleapis.com/auth/drive' : 'https://www.googleapis.com/auth/drive.readonly' . ( $write ? ' https://www.googleapis.com/auth/drive.file' : '' ),
			'dropbox' => 'files.metadata.read files.content.read' . ( $write ? ' files.content.write' : '' ),
			'onedrive' => 'offline_access ' . ( $write ? 'Files.ReadWrite' : 'Files.Read' ),
			'box' => 'root_readonly',
		};
		$tenant = $config['tenant'] ?? 'common';
		if ( 'onedrive' === $provider && ( ! is_string( $tenant ) || ! preg_match( '/^(?:common|organizations|consumers|[a-fA-F0-9-]{36})$/D', $tenant ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$authorize = match ( $provider ) {
			'drive' => 'https://accounts.google.com/o/oauth2/v2/auth',
			'dropbox' => 'https://www.dropbox.com/oauth2/authorize',
			'onedrive' => 'https://login.microsoftonline.com/' . $tenant . '/oauth2/v2.0/authorize',
			'box' => 'https://account.box.com/api/oauth2/authorize',
		};
		$token = match ( $provider ) {
			'drive' => 'https://oauth2.googleapis.com/token',
			'dropbox' => 'https://api.dropboxapi.com/oauth2/token',
			'onedrive' => 'https://login.microsoftonline.com/' . $tenant . '/oauth2/v2.0/token',
			'box' => 'https://api.box.com/oauth2/token',
		};
		if ( 'authorize' === $operation ) {
			$state = $input['state'] ?? null;
			if ( ! self::vwv_text( $state, 512 ) || 32 > strlen( $state ) ) {
				return self::vwv_error( 'input' );
			}
			$query = array(
				'response_type' => 'code',
				'client_id'     => $config['client_id'],
				'redirect_uri'  => $config['redirect_uri'],
				'scope'         => $scopes,
				'state'         => $state,
			);
			if ( 'drive' === $provider ) {
				$query['access_type'] = 'offline';
				$query['prompt']      = 'consent';
			} elseif ( 'dropbox' === $provider ) {
				$query['token_access_type'] = 'offline';
			}
			if ( 'onedrive' === $provider || isset( $input['code_challenge'] ) ) {
				$challenge = $input['code_challenge'] ?? null;
				if ( ! is_string( $challenge ) || ! preg_match( '/^[A-Za-z0-9_-]{43}$/D', $challenge ) || 'box' === $provider ) {
					return self::vwv_error( 'input' );
				}
				$query['code_challenge']        = $challenge;
				$query['code_challenge_method'] = 'S256';
			}
			return array(
				'url'    => $authorize . '?' . http_build_query( $query, '', '&', PHP_QUERY_RFC3986 ),
				'scopes' => $scopes,
			);
		}
		$body = array(
			'client_id'     => $config['client_id'],
			'client_secret' => $config['client_secret'],
		);
		if ( 'refresh' === $operation ) {
			if ( ! isset( $config['refresh_token'] ) || ! self::vwv_text( $config['refresh_token'], 16384 ) || '' === $config['refresh_token'] ) {
				return self::vwv_error( 'setup' );
			}
			$body['grant_type']    = 'refresh_token';
			$body['refresh_token'] = $config['refresh_token'];
		} else {
			if ( ! isset( $input['code'] ) || ! self::vwv_text( $input['code'], 4096 ) || '' === $input['code'] ) {
				return self::vwv_error( 'input' );
			}
			$body['grant_type']   = 'authorization_code';
			$body['code']         = $input['code'];
			$body['redirect_uri'] = $config['redirect_uri'];
			if ( 'onedrive' === $provider || isset( $input['code_verifier'] ) ) {
				$verifier = $input['code_verifier'] ?? null;
				if ( ! is_string( $verifier ) || ! preg_match( '/^[A-Za-z0-9._~-]{43,128}$/D', $verifier ) || 'box' === $provider ) {
					return self::vwv_error( 'input' );
				}
				$body['code_verifier'] = $verifier;
			}
		}
		$response = self::vwv_http( $provider, 'POST', $token, array( 'content-type' => 'application/x-www-form-urlencoded' ), http_build_query( $body, '', '&', PHP_QUERY_RFC3986 ), $config, false, true );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$data    = $response['data'];
		$refresh = $data['refresh_token'] ?? ( $config['refresh_token'] ?? '' );
		if ( ! isset( $data['access_token'], $data['expires_in'] ) || ! self::vwv_text( $data['access_token'], 16384 ) || '' === $data['access_token'] || ! is_int( $data['expires_in'] ) || 0 >= $data['expires_in'] || 31536000 < $data['expires_in'] || ! self::vwv_text( $refresh, 16384 ) || ( isset( $data['token_type'] ) && ( ! is_string( $data['token_type'] ) || 'bearer' !== strtolower( $data['token_type'] ) ) ) || ( 'box' === $provider && ( ! isset( $data['refresh_token'] ) || '' === $refresh ) ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'access_token'                    => $data['access_token'],
			'refresh_token'                   => $refresh,
			'expires_at'                      => time() + $data['expires_in'],
			'scope'                           => isset( $data['scope'] ) && is_string( $data['scope'] ) ? $data['scope'] : '',
			'requires_serialized_persistence' => true,
		);
	}

	/**
	 * Sends bounded provider-owned requests and redacts remote errors.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved operational provider.
	 * @param string $method Explicit internal HTTP method.
	 * @param string $url Provider-owned HTTPS endpoint.
	 * @param array  $headers Validated operation headers.
	 * @param string $body Exact request body.
	 * @param array  $config Connection and response bound.
	 * @param bool   $binary Whether binary response validation is deferred.
	 * @param bool   $no_auth Whether credentials must be omitted, default false.
	 * @return array|WP_Error Response status/headers/body/data or safe failure.
	 */
	private static function vwv_http( string $provider, string $method, string $url, array $headers, string $body, array $config, bool $binary = false, bool $no_auth = false ): array|WP_Error {
		if ( ! self::vwv_url( $url, $provider, $no_auth ) ) {
			return self::vwv_error( 'endpoint' );
		}
		if ( ! $no_auth && isset( $config['access_token'] ) && '' !== $config['access_token'] ) {
			if ( ! self::vwv_text( $config['access_token'], 16384 ) ) {
				return self::vwv_error( 'setup' );
			}
			$headers['authorization'] = 'Bearer ' . $config['access_token'];
		}
		if ( 'github' === $provider && ! $no_auth ) {
			$headers['x-github-api-version'] = '2026-03-10';
			$headers['accept']               = $binary ? 'application/octet-stream' : 'application/vnd.github+json';
			$headers['user-agent']           = 'VaultWeave';
		}
		$limit    = $binary ? $config['max_bytes'] : 2097152;
		$response = wp_safe_remote_request(
			$url,
			array(
				'method'              => $method,
				'headers'             => $headers,
				'body'                => $body,
				'timeout'             => 30,
				'redirection'         => 0,
				'sslverify'           => true,
				'decompress'          => false,
				'limit_response_size' => $limit + 1,
				'data_format'         => 'body',
			)
		);
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'transport', array( 'retryable' => true ) );
		}
		$status  = (int) wp_remote_retrieve_response_code( $response );
		$content = wp_remote_retrieve_body( $response );
		if ( ! is_string( $content ) || $limit < strlen( $content ) ) {
			return self::vwv_error( 'size' );
		}
		$selected = array();
		foreach ( array( 'location', 'content-length', 'content-range', 'content-type', 'etag', 'range', 'link', 'retry-after', 'x-ratelimit-reset', 'x-ratelimit-remaining', 'dropbox-api-result' ) as $name ) {
			$value = wp_remote_retrieve_header( $response, $name );
			if ( is_string( $value ) && self::vwv_text( $value, 16384 ) && '' !== $value ) {
				$selected[ $name ] = $value;
			}
		}
		$data = '' !== $content ? json_decode( $content, true, 64 ) : array();
		if ( 200 > $status || ( 299 < $status && ! in_array( $status, array( 302, 303, 307, 308 ), true ) ) ) {
			$code = '';
			if ( is_array( $data ) ) {
				$code = is_string( $data['error'] ?? null ) ? $data['error'] : ( $data['error']['code'] ?? ( $data['code'] ?? ( $data['error']['.tag'] ?? '' ) ) );
				if ( isset( $data['error']['errors'][0]['reason'] ) ) {
					$code = $data['error']['errors'][0]['reason'];
				}
			}
			if ( ! is_string( $code ) || ! preg_match( '/^[A-Za-z0-9_.-]{1,100}$/D', $code ) ) {
				$code = '';
			}
			$retry  = 429 === $status || 500 <= $status || in_array( $code, array( 'rateLimitExceeded', 'userRateLimitExceeded', 'rate_limit' ), true ) || ( 'github' === $provider && 403 === $status && ( '0' === ( $selected['x-ratelimit-remaining'] ?? null ) || isset( $selected['retry-after'] ) ) );
			$reason = match ( true ) {
				'invalid_grant' === $code, 401 === $status => 'reconnect',
				403 === $status && ! $retry => 'permission',
				404 === $status => 'missing',
				409 === $status, 412 === $status => 'conflict',
				410 === $status => 'reset',
				416 === $status => 'range',
				default => 'remote',
			};
			$after = $selected['retry-after'] ?? '';
			$reset = $selected['x-ratelimit-reset'] ?? '';
			return self::vwv_error(
				$reason,
				array(
					'http_status'   => $status,
					'provider_code' => $code,
					'retryable'     => $retry,
					'retry_after'   => ctype_digit( $after ) ? min( 3600, (int) $after ) : ( ctype_digit( $reset ) ? max( 0, min( 3600, (int) $reset - time() ) ) : 0 ),
				)
			);
		}
		if ( ! $binary && ! is_array( $data ) && 'null' !== trim( $content ) && ! in_array( $status, array( 204, 302, 303, 307, 308 ), true ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'status'  => $status,
			'headers' => $selected,
			'body'    => $content,
			'data'    => is_array( $data ) ? $data : array(),
		);
	}

	/**
	 * Restricts API credentials and preauthenticated URLs to provider origins.
	 *
	 * @since 1.0.0
	 * @param string $url Candidate absolute URL from a provider or internal route.
	 * @param string $provider Expected operational provider.
	 * @param bool   $transfer Whether provider-issued transfer/token hosts may apply.
	 * @return bool Whether the HTTPS URL has a trusted host and safe syntax.
	 */
	private static function vwv_url( string $url, string $provider, bool $transfer ): bool {
		if ( ! self::vwv_text( $url, 16384 ) || preg_match( '/[\\\\\s]/', $url ) ) {
			return false;
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? null ) || ! isset( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) || ( isset( $parts['port'] ) && 443 !== $parts['port'] ) ) {
			return false;
		}
		$host = strtolower( $parts['host'] );
		$api  = match ( $provider ) {
			'drive' => array( 'www.googleapis.com', 'oauth2.googleapis.com' ),
			'dropbox' => array( 'api.dropboxapi.com', 'content.dropboxapi.com' ),
			'onedrive' => array( 'graph.microsoft.com', 'login.microsoftonline.com' ),
			'box' => array( 'api.box.com' ),
			'github' => array( 'api.github.com' ),
		};
		if ( in_array( $host, $api, true ) ) {
			return true;
		}
		if ( ! $transfer ) {
			return false;
		}
		return match ( $provider ) {
			'drive' => (bool) preg_match( '/^[a-z0-9.-]+\.googleusercontent\.com$/D', $host ),
			'onedrive' => (bool) preg_match( '/^[a-z0-9.-]+\.(?:1drv\.com|sharepoint\.com|storage\.live\.com)$/D', $host ),
			'box' => (bool) preg_match( '/^[a-z0-9.-]+\.boxcloud\.com$/D', $host ),
			'github' => in_array( $host, array( 'release-assets.githubusercontent.com', 'objects.githubusercontent.com' ), true ),
			default => false,
		};
	}

	/**
	 * Sends one JSON API request to a fixed provider path.
	 *
	 * @since 1.0.0
	 * @param string     $provider Selected provider.
	 * @param string     $method Internal HTTP method.
	 * @param string     $url Fixed API URL with validated path/query.
	 * @param array|null $data Optional JSON body, null for absent body.
	 * @param array      $config Server-side connection.
	 * @param array      $headers Optional typed operation headers, default empty.
	 * @return array|WP_Error Parsed provider response.
	 */
	private static function vwv_json( string $provider, string $method, string $url, ?array $data, array $config, array $headers = array() ): array|WP_Error {
		$body = null === $data ? '' : wp_json_encode( $data );
		if ( ! is_string( $body ) ) {
			return self::vwv_error( 'input' );
		}
		$headers['content-type'] = 'application/json';
		return self::vwv_http( $provider, $method, $url, $headers, $body, $config );
	}

	/**
	 * Downloads bounded bytes and strips API authorization on a provider redirect.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param string $method Initial HTTP method.
	 * @param string $url Fixed authenticated content endpoint.
	 * @param array  $headers Validated provider/range headers.
	 * @param array  $input Optional range/hash/expected size from trusted metadata.
	 * @param array  $config Private connection.
	 * @return array|WP_Error Validated binary data or safe failure.
	 */
	private static function vwv_download( string $provider, string $method, string $url, array $headers, array $input, array $config ): array|WP_Error {
		$range = $input['range'] ?? null;
		if ( null !== $range ) {
			if ( ! is_string( $range ) || ! preg_match( '/^bytes=(\d{1,18})-(\d{1,18})$/D', $range, $parts ) || (int) $parts[1] > (int) $parts[2] || $config['max_bytes'] < (int) $parts[2] - (int) $parts[1] + 1 ) {
				return self::vwv_error( 'range' );
			}
			$headers['range'] = $range;
		}
		$response = self::vwv_http( $provider, $method, $url, $headers, '', $config, true );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		for ( $hop = 0; $hop < 3; ++$hop ) {
			if ( ! in_array( $response['status'], array( 302, 303, 307 ), true ) ) {
				break;
			}
			$location = $response['headers']['location'] ?? '';
			if ( ! self::vwv_url( $location, $provider, true ) ) {
				return self::vwv_error( 'endpoint' );
			}
			$response = self::vwv_http( $provider, 'GET', $location, null === $range ? array() : array( 'range' => $range ), '', $config, true, true );
			if ( is_wp_error( $response ) ) {
				return $response;
			}
		}
		if ( ! in_array( $response['status'], array( 200, 206 ), true ) ) {
			return self::vwv_error( 'response' );
		}
		$length = strlen( $response['body'] );
		$header = $response['headers']['content-length'] ?? null;
		if ( null !== $header && ( ! ctype_digit( $header ) || 18 < strlen( $header ) || $length !== (int) $header ) ) {
			return self::vwv_error( 'integrity' );
		}
		if ( null !== $range ) {
			$value = $response['headers']['content-range'] ?? '';
			if ( 206 !== $response['status'] || ! preg_match( '/^bytes (\d{1,18})-(\d{1,18})\/(\d{1,18})$/D', $value, $received ) || (int) $received[1] !== (int) $parts[1] || min( (int) $parts[2], (int) $received[3] - 1 ) !== (int) $received[2] || (int) $received[2] < (int) $received[1] || $length !== (int) $received[2] - (int) $received[1] + 1 ) {
				return self::vwv_error( 'range' );
			}
		} elseif ( 200 !== $response['status'] || ( isset( $input['expected_size'] ) && ( ! is_int( $input['expected_size'] ) || $length !== $input['expected_size'] ) ) ) {
			return self::vwv_error( 'integrity' );
		}
		$digest = hash( 'sha256', $response['body'] );
		if ( isset( $input['expected_sha256'] ) && ( ! is_string( $input['expected_sha256'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $input['expected_sha256'] ) || ! hash_equals( $input['expected_sha256'], $digest ) ) ) {
			return self::vwv_error( 'integrity' );
		}
		return array(
			'status'         => $response['status'],
			'body'           => $response['body'],
			'sha256'         => $digest,
			'size'           => $length,
			'headers'        => array_intersect_key( $response['headers'], array_flip( array( 'content-length', 'content-range', 'content-type', 'etag' ) ) ),
			'retained_local' => true,
		);
	}

	/**
	 * Resolves a file's ancestry before exposing bytes or changing remote data.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive or onedrive.
	 * @param string $id Exact item ID; configured roots must use resolved IDs.
	 * @param array  $config Authorized connection and root.
	 * @return array|WP_Error Scoped original metadata or denied ancestry.
	 */
	private static function vwv_scope( string $provider, string $id, array $config ): array|WP_Error {
		$root = $config['root_id'] ?? null;
		if ( ! self::vwv_id( $root ) || ! self::vwv_id( $id ) || 'root' === $root || ( 'onedrive' === $provider && ! self::vwv_id( $config['drive_id'] ?? null ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$seen     = array();
		$original = array();
		for ( $depth = 0; $depth < 32; ++$depth ) {
			if ( isset( $seen[ $id ] ) ) {
				return self::vwv_error( 'scope' );
			}
			$seen[ $id ] = true;
			$url         = 'drive' === $provider ? 'https://www.googleapis.com/drive/v3/files/' . rawurlencode( $id ) . '?supportsAllDrives=true&fields=id,name,mimeType,size,version,parents,driveId,capabilities,trashed,md5Checksum' : 'https://graph.microsoft.com/v1.0/drives/' . rawurlencode( $config['drive_id'] ) . '/items/' . rawurlencode( $id ) . '?$select=id,name,size,eTag,parentReference,file,folder,deleted';
			$response    = self::vwv_json( $provider, 'GET', $url, null, $config );
			if ( is_wp_error( $response ) ) {
				return $response;
			}
			$item = $response['data'];
			if ( ( $item['id'] ?? null ) !== $id || ! empty( $item['trashed'] ) || isset( $item['deleted'] ) || 'application/vnd.google-apps.shortcut' === ( $item['mimeType'] ?? '' ) || ( 'onedrive' === $provider && isset( $item['parentReference']['driveId'] ) && $config['drive_id'] !== $item['parentReference']['driveId'] ) ) {
				return self::vwv_error( 'scope' );
			}
			if ( 0 === $depth ) {
				$original          = $item;
				$original['_etag'] = $response['headers']['etag'] ?? ( $item['eTag'] ?? '' );
			}
			if ( $root === $id ) {
				if ( 'drive' === $provider ? 'application/vnd.google-apps.folder' !== ( $item['mimeType'] ?? '' ) : ! isset( $item['folder'] ) ) {
					return self::vwv_error( 'scope' );
				}
				return $original;
			}
			$parent = 'drive' === $provider ? ( $item['parents'][0] ?? null ) : ( $item['parentReference']['id'] ?? null );
			if ( ! self::vwv_id( $parent ) ) {
				return self::vwv_error( 'scope' );
			}
			$id = $parent;
		}
		return self::vwv_error( 'scope' );
	}

	/**
	 * Performs scoped Drive v3 browse, import, resumable writes and change reads.
	 *
	 * @since 1.0.0
	 * @param string $operation Explicit operation.
	 * @param array  $input Internal item, cursor or upload values.
	 * @param array  $config Private connection.
	 * @return array|WP_Error Provider result or safe failure.
	 */
	private static function vwv_drive( string $operation, array $input, array $config ): array|WP_Error {
		$base = 'https://www.googleapis.com/drive/v3/';
		if ( ! self::vwv_id( $config['root_id'] ?? null ) || 'root' === $config['root_id'] || ( isset( $config['shared_drive_id'] ) && ! self::vwv_id( $config['shared_drive_id'] ) ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( in_array( $operation, array( 'upload_part', 'upload_status' ), true ) ) {
			return self::vwv_session( 'drive', $operation, $input, $config );
		}
		if ( in_array( $operation, array( 'changes_start', 'changes', 'watch', 'watch_stop' ), true ) ) {
			return self::vwv_changes( 'drive', $operation, $input, $config );
		}
		$id = $input['id'] ?? $config['root_id'];
		if ( ! self::vwv_id( $id ) ) {
			return self::vwv_error( 'input' );
		}
		$item = self::vwv_scope( 'drive', $id, $config );
		if ( is_wp_error( $item ) ) {
			return $item;
		}
		if ( 'metadata' === $operation ) {
			return array( 'item' => $item );
		}
		if ( 'list' === $operation ) {
			if ( 'application/vnd.google-apps.folder' !== ( $item['mimeType'] ?? '' ) ) {
				return self::vwv_error( 'input' );
			}
			$cursor = $input['cursor'] ?? '';
			if ( ! self::vwv_text( $cursor, 8192 ) ) {
				return self::vwv_error( 'input' );
			}
			$query = array(
				'q'                         => "'" . $id . "' in parents and trashed = false",
				'pageSize'                  => 100,
				'fields'                    => 'nextPageToken,files(id,name,mimeType,size,version,parents,driveId,capabilities,md5Checksum)',
				'supportsAllDrives'         => 'true',
				'includeItemsFromAllDrives' => 'true',
			);
			if ( '' !== $cursor ) {
				$query['pageToken'] = $cursor;
			}
			$response = self::vwv_json( 'drive', 'GET', $base . 'files?' . http_build_query( $query, '', '&', PHP_QUERY_RFC3986 ), null, $config );
			if ( is_wp_error( $response ) ) {
				return $response;
			}
			return self::vwv_page( $response['data'], 'files', 'nextPageToken', $cursor );
		}
		if ( 'get' === $operation ) {
			if ( true !== ( $item['capabilities']['canDownload'] ?? false ) || 'application/vnd.google-apps.folder' === ( $item['mimeType'] ?? '' ) ) {
				return self::vwv_error( 'permission' );
			}
			$url = $base . 'files/' . rawurlencode( $id ) . '?alt=media&supportsAllDrives=true';
			if ( str_starts_with( $item['mimeType'] ?? '', 'application/vnd.google-apps.' ) ) {
				$mime = $input['export_mime'] ?? 'application/pdf';
				if ( ! in_array( $mime, array( 'application/pdf', 'text/plain', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/vnd.openxmlformats-officedocument.presentationml.presentation' ), true ) ) {
					return self::vwv_error( 'input' );
				}
				$url = $base . 'files/' . rawurlencode( $id ) . '/export?mimeType=' . rawurlencode( $mime );
			} elseif ( isset( $item['size'] ) && ctype_digit( (string) $item['size'] ) ) {
				$input['expected_size'] = (int) $item['size'];
			}
			$headers = '' !== $item['_etag'] ? array( 'if-match' => $item['_etag'] ) : array();
			return self::vwv_download( 'drive', 'GET', $url, $headers, $input, $config );
		}
		if ( 'delete' === $operation ) {
			if ( $id === $config['root_id'] || ! self::vwv_text( $input['expected_etag'] ?? null, 1024 ) || '' === $input['expected_etag'] || 'application/vnd.google-apps.folder' === ( $item['mimeType'] ?? '' ) ) {
				return self::vwv_error( 'input' );
			}
			return self::vwv_json( 'drive', 'PATCH', $base . 'files/' . rawurlencode( $id ) . '?supportsAllDrives=true', array( 'trashed' => true ), $config, array( 'if-match' => $input['expected_etag'] ) );
		}
		if ( 'put' === $operation ) {
			$replace = 'application/vnd.google-apps.folder' !== ( $item['mimeType'] ?? '' );
			$name    = $input['name'] ?? null;
			$mime    = $input['mime'] ?? null;
			if ( '' !== ( $input['body'] ?? null ) || ! self::vwv_filename( $name ) || ! is_string( $mime ) || ! preg_match( '~^[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+$~D', $mime ) || ( $replace && ( 'bidirectional' !== $config['mode'] || str_starts_with( $item['mimeType'] ?? '', 'application/vnd.google-apps.' ) || ! self::vwv_text( $input['expected_etag'] ?? null, 1024 ) || '' === $input['expected_etag'] ) ) ) {
				return self::vwv_error( 'input' );
			}
			$metadata = array(
				'name'     => $name,
				'mimeType' => $mime,
			);
			if ( ! $replace ) {
				$metadata['parents'] = array( $id );
			}
			$boundary = 'vwv-' . bin2hex( random_bytes( 16 ) );
			$body     = '--' . $boundary . "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" . wp_json_encode( $metadata ) . "\r\n--" . $boundary . "\r\nContent-Type: " . $mime . "\r\n\r\n\r\n--" . $boundary . "--\r\n";
			$headers  = array(
				'content-type'   => 'multipart/related; boundary=' . $boundary,
				'content-length' => (string) strlen( $body ),
			);
			if ( $replace ) {
				$headers['if-match'] = $input['expected_etag'];
			}
			return self::vwv_http( 'drive', $replace ? 'PATCH' : 'POST', 'https://www.googleapis.com/upload/drive/v3/files' . ( $replace ? '/' . rawurlencode( $id ) : '' ) . '?uploadType=multipart&supportsAllDrives=true&fields=id,name,mimeType,size', $headers, $body, $config );
		}
		if ( 'upload_start' === $operation ) {
			$name    = $input['name'] ?? null;
			$replace = 'application/vnd.google-apps.folder' !== ( $item['mimeType'] ?? '' );
			if ( ! self::vwv_filename( $name ) || ! self::vwv_text( $input['mime'] ?? null, 255 ) || ! preg_match( '~^[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+$~D', $input['mime'] ) ) {
				return self::vwv_error( 'input' );
			}
			$headers  = array( 'x-upload-content-type' => $input['mime'] );
			$metadata = array(
				'name'     => $name,
				'mimeType' => $input['mime'],
			);
			if ( $replace ) {
				if ( 'bidirectional' !== $config['mode'] || str_starts_with( $item['mimeType'] ?? '', 'application/vnd.google-apps.' ) || ! self::vwv_text( $input['expected_etag'] ?? null, 1024 ) || '' === $input['expected_etag'] ) {
					return self::vwv_error( 'read_only' );
				}
				$headers['if-match'] = $input['expected_etag'];
			} else {
				$metadata['parents'] = array( $id );
			}
			$response = self::vwv_json(
				'drive',
				$replace ? 'PATCH' : 'POST',
				'https://www.googleapis.com/upload/drive/v3/files' . ( $replace ? '/' . rawurlencode( $id ) : '' ) . '?uploadType=resumable&supportsAllDrives=true',
				$metadata,
				$config,
				$headers
			);
			if ( is_wp_error( $response ) ) {
				return $response;
			}
			$session = $response['headers']['location'] ?? '';
			if ( ! self::vwv_session_url( 'drive', $session ) ) {
				return self::vwv_error( 'endpoint' );
			}
			return array(
				'session_url'        => $session,
				'requires_bound_job' => true,
			);
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Performs rooted Dropbox v2 reads, cursor polling and conflict-safe writes.
	 *
	 * @since 1.0.0
	 * @param string $operation Explicit operation.
	 * @param array  $input Bound path, revision or upload session.
	 * @param array  $config Private connection with exact root_path.
	 * @return array|WP_Error Provider result or safe failure.
	 */
	private static function vwv_dropbox( string $operation, array $input, array $config ): array|WP_Error {
		$root = $config['root_path'] ?? null;
		if ( ! is_string( $root ) || ! self::vwv_dropbox_path( $root, '' ) ) {
			return self::vwv_error( 'setup' );
		}
		$api     = 'https://api.dropboxapi.com/2/files/';
		$content = 'https://content.dropboxapi.com/2/files/';
		if ( in_array( $operation, array( 'list', 'changes' ), true ) ) {
			$cursor = $input['cursor'] ?? '';
			if ( ! self::vwv_text( $cursor, 8192 ) ) {
				return self::vwv_error( 'input' );
			}
			$path = $input['path'] ?? $root;
			if ( ! self::vwv_dropbox_path( $path, $root ) ) {
				return self::vwv_error( 'scope' );
			}
			$response = self::vwv_json(
				'dropbox',
				'POST',
				$api . ( '' === $cursor ? 'list_folder' : 'list_folder/continue' ),
				'' === $cursor ? array(
					'path'            => $path,
					'recursive'       => 'changes' === $operation,
					'include_deleted' => true,
					'limit'           => 100,
				) : array( 'cursor' => $cursor ),
				$config
			);
			if ( is_wp_error( $response ) ) {
				return $response;
			}
			$data = $response['data'];
			if ( ! isset( $data['entries'], $data['cursor'], $data['has_more'] ) || ! is_array( $data['entries'] ) || ! array_is_list( $data['entries'] ) || ! self::vwv_text( $data['cursor'], 8192 ) || '' === $data['cursor'] || ! is_bool( $data['has_more'] ) || ( $data['has_more'] && $cursor === $data['cursor'] ) ) {
				return self::vwv_error( 'response' );
			}
			foreach ( $data['entries'] as $item ) {
				if ( ! is_array( $item ) || ! self::vwv_dropbox_path( $item['path_lower'] ?? null, $root ) ) {
					return self::vwv_error( 'scope' );
				}
			}
			return array(
				'items'    => $data['entries'],
				'cursor'   => $data['cursor'],
				'has_more' => $data['has_more'],
			);
		}
		if ( in_array( $operation, array( 'put', 'upload_finish' ), true ) ) {
			$path = $input['path'] ?? null;
			if ( ! self::vwv_dropbox_path( $path, $root ) || $path === $root ) {
				return self::vwv_error( 'scope' );
			}
			$rev = $input['expected_rev'] ?? '';
			if ( ! self::vwv_text( $rev, 256 ) ) {
				return self::vwv_error( 'input' );
			}
			$commit = array(
				'path'            => $path,
				'mode'            => '' === $rev ? 'add' : array(
					'.tag'   => 'update',
					'update' => $rev,
				),
				'autorename'      => false,
				'strict_conflict' => true,
			);
			if ( '' !== $rev && 'bidirectional' !== $config['mode'] ) {
				return self::vwv_error( 'read_only' );
			}
			return self::vwv_dropbox_upload( $operation, $input, $config, $commit );
		}
		if ( in_array( $operation, array( 'upload_start', 'upload_part' ), true ) ) {
			return self::vwv_dropbox_upload( $operation, $input, $config );
		}
		$path = $input['path'] ?? null;
		if ( ! self::vwv_dropbox_path( $path, $root ) || $path === $root ) {
			return self::vwv_error( 'scope' );
		}
		$response = self::vwv_json(
			'dropbox',
			'POST',
			$api . 'get_metadata',
			array(
				'path'            => $path,
				'include_deleted' => false,
			),
			$config
		);
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$item = $response['data'];
		if ( ! self::vwv_dropbox_path( $item['path_lower'] ?? null, $root ) || 'file' !== ( $item['.tag'] ?? '' ) || ! self::vwv_id( $item['id'] ?? null ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( 'metadata' === $operation ) {
			return array( 'item' => $item );
		}
		if ( 'get' === $operation ) {
			$rev = $input['expected_rev'] ?? ( $item['rev'] ?? '' );
			if ( ! self::vwv_text( $rev, 256 ) || '' === $rev ) {
				return self::vwv_error( 'input' );
			}
			$argument = wp_json_encode(
				array(
					'path' => $item['id'],
					'rev'  => $rev,
				)
			);
			if ( ! is_string( $argument ) ) {
				return self::vwv_error( 'input' );
			}
			if ( ( $item['rev'] ?? null ) === $rev && is_int( $item['size'] ?? null ) ) {
				$input['expected_size'] = $item['size'];
			}
			return self::vwv_download( 'dropbox', 'POST', $content . 'download', array( 'dropbox-api-arg' => $argument ), $input, $config );
		}
		if ( 'delete' === $operation ) {
			$rev = $input['expected_rev'] ?? null;
			if ( ! self::vwv_text( $rev, 256 ) || '' === $rev || ( $item['rev'] ?? null ) !== $rev ) {
				return self::vwv_error( 'conflict' );
			}
			return self::vwv_json(
				'dropbox',
				'POST',
				$api . 'delete_v2',
				array(
					'path'       => $item['id'],
					'parent_rev' => $rev,
				),
				$config
			);
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Checks a Dropbox path using exact folder boundaries and no traversal.
	 *
	 * @since 1.0.0
	 * @param mixed  $path Candidate path; empty means the app root.
	 * @param string $root Configured root path.
	 * @return bool Whether the path stays in the configured Dropbox folder.
	 */
	private static function vwv_dropbox_path( mixed $path, string $root ): bool {
		if ( ! self::vwv_text( $path, 2048 ) || ( '' !== $path && ( ! str_starts_with( $path, '/' ) || str_ends_with( $path, '/' ) || str_contains( $path, '//' ) || str_contains( $path, '\\' ) ) ) ) {
			return false;
		}
		foreach ( explode( '/', $path ) as $part ) {
			if ( in_array( $part, array( '.', '..' ), true ) ) {
				return false;
			}
		}
		$path = strtolower( $path );
		$root = strtolower( $root );
		return '' === $root || $root === $path || str_starts_with( $path, $root . '/' );
	}

	/**
	 * Uploads exact Dropbox bytes with revision preconditions and server offsets.
	 *
	 * @since 1.0.0
	 * @param string $operation Put or sequential session operation.
	 * @param array  $input Bound session, offset and exact binary body.
	 * @param array  $config Private connection.
	 * @param array  $commit Optional validated destination, default empty.
	 * @return array|WP_Error Actual session or committed file metadata.
	 */
	private static function vwv_dropbox_upload( string $operation, array $input, array $config, array $commit = array() ): array|WP_Error {
		$body = $input['body'] ?? null;
		if ( ! is_string( $body ) || $config['max_bytes'] < strlen( $body ) ) {
			return self::vwv_error( 'size' );
		}
		if ( 'put' === $operation ) {
			$path     = 'upload';
			$argument = $commit;
		} elseif ( 'upload_start' === $operation ) {
			$path     = 'upload_session/start';
			$argument = array( 'close' => false );
		} else {
			if ( ! self::vwv_text( $input['session_id'] ?? null, 4096 ) || '' === $input['session_id'] || ! is_int( $input['offset'] ?? null ) || 0 > $input['offset'] || PHP_INT_MAX - strlen( $body ) < $input['offset'] ) {
				return self::vwv_error( 'input' );
			}
			$path     = 'upload_finish' === $operation ? 'upload_session/finish' : 'upload_session/append_v2';
			$argument = array(
				'cursor' => array(
					'session_id' => $input['session_id'],
					'offset'     => $input['offset'],
				),
			);
			if ( 'upload_finish' === $operation ) {
				$argument['commit'] = $commit;
			} else {
				$argument['close'] = false;
			}
		}
		$json = wp_json_encode( $argument );
		if ( ! is_string( $json ) ) {
			return self::vwv_error( 'input' );
		}
		$response = self::vwv_http(
			'dropbox',
			'POST',
			'https://content.dropboxapi.com/2/files/' . $path,
			array(
				'content-type'    => 'application/octet-stream',
				'dropbox-api-arg' => $json,
			),
			$body,
			$config
		);
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		if ( 'upload_start' === $operation && ! self::vwv_text( $response['data']['session_id'] ?? null, 4096 ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'data'               => $response['data'],
			'offset'             => ( $input['offset'] ?? 0 ) + strlen( $body ),
			'requires_bound_job' => true,
		);
	}

	/**
	 * Performs Graph v1.0 private file operations inside one configured drive root.
	 *
	 * @since 1.0.0
	 * @param string $operation Explicit operation.
	 * @param array  $input Bound item, cursor or upload values.
	 * @param array  $config Private connection and resolved root/drive IDs.
	 * @return array|WP_Error Actual provider result or safe failure.
	 */
	private static function vwv_onedrive( string $operation, array $input, array $config ): array|WP_Error {
		if ( ! self::vwv_id( $config['root_id'] ?? null ) || 'root' === $config['root_id'] || ! self::vwv_id( $config['drive_id'] ?? null ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( in_array( $operation, array( 'upload_part', 'upload_status', 'upload_abort' ), true ) ) {
			return self::vwv_session( 'onedrive', $operation, $input, $config );
		}
		if ( in_array( $operation, array( 'changes', 'watch', 'watch_renew', 'watch_stop' ), true ) ) {
			return self::vwv_changes( 'onedrive', $operation, $input, $config );
		}
		$id = $input['id'] ?? $config['root_id'];
		if ( ! self::vwv_id( $id ) ) {
			return self::vwv_error( 'input' );
		}
		$item = self::vwv_scope( 'onedrive', $id, $config );
		if ( is_wp_error( $item ) ) {
			return $item;
		}
		$base = 'https://graph.microsoft.com/v1.0/drives/' . rawurlencode( $config['drive_id'] ) . '/items/' . rawurlencode( $id );
		if ( 'metadata' === $operation ) {
			return array( 'item' => $item );
		}
		if ( 'list' === $operation ) {
			if ( ! isset( $item['folder'] ) ) {
				return self::vwv_error( 'input' );
			}
			$url = self::vwv_graph_cursor( $input['cursor'] ?? '', $base . '/children' );
			if ( is_wp_error( $url ) ) {
				return $url;
			}
			$response = self::vwv_json( 'onedrive', 'GET', $url['url'], null, $config );
			if ( is_wp_error( $response ) ) {
				return $response;
			}
			$result = self::vwv_page( $response['data'], 'value', '@odata.nextLink', $input['cursor'] ?? '' );
			if ( ! is_wp_error( $result ) && '' !== $result['cursor'] && is_wp_error( self::vwv_graph_cursor( $result['cursor'], $base . '/children' ) ) ) {
				return self::vwv_error( 'endpoint' );
			}
			return $result;
		}
		if ( 'get' === $operation ) {
			if ( ! isset( $item['file'] ) || ! is_int( $item['size'] ?? null ) ) {
				return self::vwv_error( 'input' );
			}
			$input['expected_size'] = $item['size'];
			$headers                = '' !== $item['_etag'] ? array( 'if-match' => $item['_etag'] ) : array();
			return self::vwv_download( 'onedrive', 'GET', $base . '/content', $headers, $input, $config );
		}
		if ( 'delete' === $operation ) {
			if ( $id === $config['root_id'] || ! isset( $item['file'] ) || ! self::vwv_text( $input['expected_etag'] ?? null, 1024 ) || '' === $input['expected_etag'] ) {
				return self::vwv_error( 'input' );
			}
			return self::vwv_json( 'onedrive', 'DELETE', $base, null, $config, array( 'if-match' => $input['expected_etag'] ) );
		}
		if ( in_array( $operation, array( 'put', 'upload_start' ), true ) ) {
			$replace = isset( $item['file'] );
			$headers = array();
			if ( $replace ) {
				if ( 'bidirectional' !== $config['mode'] || ! self::vwv_text( $input['expected_etag'] ?? null, 1024 ) || '' === $input['expected_etag'] ) {
					return self::vwv_error( 'read_only' );
				}
				$headers['if-match'] = $input['expected_etag'];
				$destination         = $base;
			} else {
				if ( ! isset( $item['folder'] ) || ! self::vwv_filename( $input['name'] ?? null ) ) {
					return self::vwv_error( 'input' );
				}
				$destination = $base . ':/' . rawurlencode( $input['name'] ) . ':';
			}
			if ( 'upload_start' === $operation ) {
				$response = self::vwv_json( 'onedrive', 'POST', $destination . '/createUploadSession', array( 'item' => array( '@microsoft.graph.conflictBehavior' => $replace ? 'replace' : 'fail' ) ), $config, $headers );
				if ( is_wp_error( $response ) ) {
					return $response;
				}
				$session = $response['data']['uploadUrl'] ?? '';
				$expires = $response['data']['expirationDateTime'] ?? '';
				if ( ! self::vwv_session_url( 'onedrive', $session ) || ! is_string( $expires ) || false === strtotime( $expires ) || time() >= strtotime( $expires ) ) {
					return self::vwv_error( 'response' );
				}
				return array(
					'session_url'        => $session,
					'expires_at'         => strtotime( $expires ),
					'requires_bound_job' => true,
				);
			}
			$body = $input['body'] ?? null;
			if ( ! is_string( $body ) || $config['max_bytes'] < strlen( $body ) ) {
				return self::vwv_error( 'size' );
			}
			$headers['content-type'] = 'application/octet-stream';
			return self::vwv_http( 'onedrive', 'PUT', $destination . '/content' . ( $replace ? '' : '?@microsoft.graph.conflictBehavior=fail' ), $headers, $body, $config );
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Restricts opaque Graph pagination URLs to the selected resource path.
	 *
	 * @since 1.0.0
	 * @param mixed  $cursor Provider-issued continuation or empty initial cursor.
	 * @param string $base Exact resource endpoint without query.
	 * @return array|WP_Error Safe URL or denied host/path.
	 */
	private static function vwv_graph_cursor( mixed $cursor, string $base ): array|WP_Error {
		if ( ! self::vwv_text( $cursor, 16384 ) ) {
			return self::vwv_error( 'input' );
		}
		if ( '' === $cursor ) {
			return array( 'url' => $base );
		}
		if ( ! self::vwv_url( $cursor, 'onedrive', false ) || 'graph.microsoft.com' !== wp_parse_url( $cursor, PHP_URL_HOST ) || wp_parse_url( $base, PHP_URL_PATH ) !== wp_parse_url( $cursor, PHP_URL_PATH ) ) {
			return self::vwv_error( 'endpoint' );
		}
		return array( 'url' => $cursor );
	}

	/**
	 * Validates an opaque upload capability returned by the selected provider.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive or onedrive.
	 * @param mixed  $url Provider-issued session URL.
	 * @return bool Whether the capability has an approved session origin/path.
	 */
	private static function vwv_session_url( string $provider, mixed $url ): bool {
		if ( ! is_string( $url ) || ! self::vwv_url( $url, $provider, true ) ) {
			return false;
		}
		$host = wp_parse_url( $url, PHP_URL_HOST );
		return 'drive' === $provider ? 'www.googleapis.com' === $host && (bool) preg_match( '~^/upload/drive/v3/files(?:/[A-Za-z0-9_-]{1,256})?$~D', wp_parse_url( $url, PHP_URL_PATH ) ?? '' ) && str_contains( wp_parse_url( $url, PHP_URL_QUERY ) ?? '', 'upload_id=' ) : ! in_array( $host, array( 'graph.microsoft.com', 'login.microsoftonline.com' ), true );
	}

	/**
	 * Sends sequential resumable chunks or probes without fabricating completion.
	 *
	 * The facade must bind the opaque session to the connection, target and job.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive or onedrive.
	 * @param string $operation Upload part, status or supported abort.
	 * @param array  $input Trusted job URL and byte offsets, never browser input.
	 * @param array  $config Private connection.
	 * @return array|WP_Error Actual offset/status or committed provider metadata.
	 */
	private static function vwv_session( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		$url = $input['session_url'] ?? null;
		if ( ! self::vwv_session_url( $provider, $url ) ) {
			return self::vwv_error( 'endpoint' );
		}
		$headers = array();
		$body    = '';
		$method  = 'onedrive' === $provider ? 'GET' : 'PUT';
		if ( 'upload_abort' === $operation ) {
			$method = 'DELETE';
		} elseif ( 'upload_part' === $operation ) {
			$body   = $input['body'] ?? null;
			$offset = $input['offset'] ?? null;
			$total  = $input['total'] ?? null;
			if ( ! is_string( $body ) || '' === $body || $config['max_bytes'] < strlen( $body ) || ! is_int( $offset ) || ! is_int( $total ) || 0 > $offset || 0 >= $total || $total < $offset || $total - $offset < strlen( $body ) || ( $total > $offset + strlen( $body ) && 0 !== strlen( $body ) % ( 'drive' === $provider ? 262144 : 327680 ) ) ) {
				return self::vwv_error( 'input' );
			}
			$method                   = 'PUT';
			$headers['content-type']  = 'application/octet-stream';
			$headers['content-range'] = 'bytes ' . $offset . '-' . ( $offset + strlen( $body ) - 1 ) . '/' . $total;
		} elseif ( 'drive' === $provider ) {
			if ( ! is_int( $input['total'] ?? null ) || 0 >= $input['total'] ) {
				return self::vwv_error( 'input' );
			}
			$headers['content-range'] = 'bytes */' . $input['total'];
		}
		$response = self::vwv_http( $provider, $method, $url, $headers, $body, $config, false, 'onedrive' === $provider );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		if ( 'upload_abort' === $operation ) {
			return 204 === $response['status'] ? array( 'aborted' => true ) : self::vwv_error( 'response' );
		}
		if ( 'drive' === $provider && 308 === $response['status'] ) {
			$range = $response['headers']['range'] ?? '';
			if ( '' !== $range && ! preg_match( '/^bytes=0-(\d{1,18})$/D', $range, $parts ) ) {
				return self::vwv_error( 'response' );
			}
			return array(
				'complete' => false,
				'offset'   => '' === $range ? 0 : (int) $parts[1] + 1,
			);
		}
		if ( 'onedrive' === $provider && ( 202 === $response['status'] || 'upload_status' === $operation ) ) {
			$ranges = $response['data']['nextExpectedRanges'] ?? null;
			if ( ! is_array( $ranges ) || ! array_is_list( $ranges ) || empty( $ranges ) ) {
				return self::vwv_error( 'response' );
			}
			foreach ( $ranges as $range ) {
				if ( ! is_string( $range ) || ! preg_match( '/^\d{1,18}-\d{0,18}$/D', $range ) ) {
					return self::vwv_error( 'response' );
				}
			}
			return array(
				'complete'    => false,
				'next_ranges' => $ranges,
			);
		}
		if ( ! in_array( $response['status'], array( 200, 201 ), true ) || ! self::vwv_id( $response['data']['id'] ?? null ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'complete' => true,
			'item'     => $response['data'],
		);
	}

	/**
	 * Reads Box folders/files with marker pagination and path-collection scope.
	 *
	 * @since 1.0.0
	 * @param string $operation List, metadata or get.
	 * @param array  $input Exact folder/file/version and marker values.
	 * @param array  $config Read-only connection and root_id, including root 0.
	 * @return array|WP_Error Scoped provider result.
	 */
	private static function vwv_box( string $operation, array $input, array $config ): array|WP_Error {
		$root = $config['root_id'] ?? null;
		$id   = $input['id'] ?? $root;
		if ( ! is_string( $root ) || ! ctype_digit( $root ) || ! is_string( $id ) || ! ctype_digit( $id ) || 32 < strlen( $root ) || 32 < strlen( $id ) ) {
			return self::vwv_error( 'setup' );
		}
		$folder   = 'list' === $operation || 'folder' === ( $input['kind'] ?? '' );
		$base     = 'https://api.box.com/2.0/' . ( $folder ? 'folders/' : 'files/' ) . $id;
		$response = self::vwv_json( 'box', 'GET', $base . '?fields=id,type,name,size,file_version,path_collection,permissions', null, $config );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$item   = $response['data'];
		$scoped = $root === $id;
		foreach ( $item['path_collection']['entries'] ?? array() as $parent ) {
			if ( is_array( $parent ) && ( $parent['id'] ?? null ) === $root ) {
				$scoped = true;
			}
		}
		if ( ! $scoped || ( $item['id'] ?? null ) !== $id || ( $folder ? 'folder' : 'file' ) !== ( $item['type'] ?? null ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( 'metadata' === $operation ) {
			return array( 'item' => $item );
		}
		if ( 'list' === $operation ) {
			$cursor = $input['cursor'] ?? '';
			if ( ! self::vwv_text( $cursor, 8192 ) ) {
				return self::vwv_error( 'input' );
			}
			$response = self::vwv_json( 'box', 'GET', $base . '/items?usemarker=true&limit=100&fields=id,type,name,size,file_version' . ( '' === $cursor ? '' : '&marker=' . rawurlencode( $cursor ) ), null, $config );
			return is_wp_error( $response ) ? $response : self::vwv_page( $response['data'], 'entries', 'next_marker', $cursor );
		}
		if ( 'get' === $operation ) {
			if ( false === ( $item['permissions']['can_download'] ?? true ) ) {
				return self::vwv_error( 'permission' );
			}
			$version = $input['version'] ?? ( $item['file_version']['id'] ?? null );
			if ( ! is_string( $version ) || ! ctype_digit( $version ) || 32 < strlen( $version ) ) {
				return self::vwv_error( 'input' );
			}
			if ( ( $item['file_version']['id'] ?? null ) === $version && is_int( $item['size'] ?? null ) ) {
				$input['expected_size'] = $item['size'];
			}
			return self::vwv_download( 'box', 'GET', $base . '/content?version=' . $version, array(), $input, $config );
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Reads selected GitHub releases and authenticated assets from one repository.
	 *
	 * @since 1.0.0
	 * @param string $operation Releases, release, assets, metadata or get.
	 * @param array  $input Explicit release/asset/page selection.
	 * @param array  $config Owner/repo, optional pinned tag and PAT or public flag.
	 * @return array|WP_Error Repository-bounded result.
	 */
	private static function vwv_github( string $operation, array $input, array $config ): array|WP_Error {
		$owner = $config['owner'] ?? null;
		$repo  = $config['repo'] ?? null;
		if ( ! is_string( $owner ) || ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/D', $owner ) || ! is_string( $repo ) || ! preg_match( '/^[A-Za-z0-9_.-]{1,100}$/D', $repo ) || in_array( $repo, array( '.', '..' ), true ) || ( true !== ( $config['public'] ?? false ) && ( ! self::vwv_text( $config['access_token'] ?? null, 16384 ) || '' === $config['access_token'] ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$repository = 'https://api.github.com/repos/' . rawurlencode( $owner ) . '/' . rawurlencode( $repo );
		$path       = $repository . '/releases';
		$paged      = 'releases' === $operation || 'assets' === $operation;
		$release_id = 0;
		$tag        = '';
		if ( 'assets' === $operation ) {
			if ( ! is_int( $input['release_id'] ?? null ) || 0 >= $input['release_id'] ) {
				return self::vwv_error( 'input' );
			}
			$path .= '/' . $input['release_id'] . '/assets';
		} elseif ( in_array( $operation, array( 'metadata', 'get' ), true ) ) {
			if ( ! is_int( $input['asset_id'] ?? null ) || 0 >= $input['asset_id'] ) {
				return self::vwv_error( 'input' );
			}
			$path .= '/assets/' . $input['asset_id'];
		} elseif ( 'release' === $operation ) {
			$tag = $config['tag'] ?? ( $input['tag'] ?? '' );
			if ( ! self::vwv_text( $tag, 255 ) ) {
				return self::vwv_error( 'input' );
			}
			if ( '' !== $tag ) {
				$path .= '/tags/' . rawurlencode( $tag );
			} elseif ( is_int( $input['release_id'] ?? null ) && 0 < $input['release_id'] ) {
				$release_id = $input['release_id'];
				$path      .= '/' . $release_id;
			} elseif ( true === ( $input['latest'] ?? false ) ) {
				$path .= '/latest';
			} else {
				return self::vwv_error( 'input' );
			}
		} elseif ( ! $paged ) {
			return self::vwv_error( 'operation' );
		}
		$page = $input['page'] ?? 1;
		if ( ! is_int( $page ) || 1 > $page || 100000 < $page ) {
			return self::vwv_error( 'input' );
		}
		// Release responses carry notes and embedded asset metadata.
		$per_page = 'releases' === $operation ? 25 : 100;
		$response = self::vwv_json( 'github', 'GET', $path . ( $paged ? '?per_page=' . $per_page . '&page=' . $page : '' ), null, $config );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		if ( $paged ) {
			if ( ! array_is_list( $response['data'] ) ) {
				return self::vwv_error( 'response' );
			}
			$next = null;
			$link = $response['headers']['link'] ?? '';
			if ( preg_match( '/<([^>]+)>;\s*rel="next"/', $link, $parts ) ) {
				$url   = $parts[1];
				$query = array();
				parse_str( wp_parse_url( $url, PHP_URL_QUERY ) ?? '', $query );
				// GitHub can return a numeric repository path. New requests still use the configured repository.
				$next_path  = wp_parse_url( $url, PHP_URL_PATH );
				$collection = substr( $path, strlen( $repository ) );
				$alias      = is_string( $next_path ) && preg_match( '#\A/repositories/[1-9][0-9]*' . preg_quote( $collection, '#' ) . '\z#', $next_path );
				if ( ! self::vwv_url( $url, 'github', false ) || 'api.github.com' !== wp_parse_url( $url, PHP_URL_HOST ) || ( ! $alias && wp_parse_url( $path, PHP_URL_PATH ) !== $next_path ) || ! isset( $query['page'] ) || ! is_string( $query['page'] ) || ! ctype_digit( $query['page'] ) || $page >= (int) $query['page'] || 100000 < (int) $query['page'] ) {
					return self::vwv_error( 'endpoint' );
				}
				$next = (int) $query['page'];
			}
			return array(
				'items'     => $response['data'],
				'next_page' => $next,
				'has_more'  => null !== $next,
			);
		}
		if ( 'get' === $operation ) {
			$item = $response['data'];
			if ( ( $item['id'] ?? null ) !== $input['asset_id'] || ! is_int( $item['size'] ?? null ) || 'uploaded' !== ( $item['state'] ?? null ) ) {
				return self::vwv_error( 'response' );
			}
			$input['expected_size'] = $item['size'];
			if ( is_string( $item['digest'] ?? null ) && preg_match( '/^sha256:([a-f0-9]{64})$/D', $item['digest'], $parts ) ) {
				$input['expected_sha256'] = $parts[1];
			}
			return self::vwv_download( 'github', 'GET', $path, array(), $input, $config );
		}
		if ( 'release' === $operation ) {
			$resolved_id = $response['data']['id'] ?? null;
			if ( ! is_int( $resolved_id ) || 1 > $resolved_id || ( 0 < $release_id && $release_id !== $resolved_id ) || ( '' !== $tag && ( $response['data']['tag_name'] ?? null ) !== $tag ) ) {
				return self::vwv_error( 'scope' );
			}
		}
		return array( 'item' => $response['data'] );
	}

	/**
	 * Reads authoritative change cursors or creates renewable notification hints.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive or onedrive.
	 * @param string $operation Explicit changes or watch operation.
	 * @param array  $input Bound cursor/channel/subscription values.
	 * @param array  $config Private root, callback and random channel secret.
	 * @return array|WP_Error Cursor page or actual provider channel result.
	 */
	private static function vwv_changes( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		if ( 'drive' === $provider && 'changes_start' === $operation ) {
			if ( isset( $config['shared_drive_id'] ) && ! self::vwv_id( $config['shared_drive_id'] ) ) {
				return self::vwv_error( 'setup' );
			}
			$response = self::vwv_json( 'drive', 'GET', 'https://www.googleapis.com/drive/v3/changes/startPageToken?supportsAllDrives=true' . ( isset( $config['shared_drive_id'] ) ? '&driveId=' . rawurlencode( $config['shared_drive_id'] ) : '' ), null, $config );
			return is_wp_error( $response ) ? $response : ( self::vwv_text( $response['data']['startPageToken'] ?? null, 8192 ) && '' !== $response['data']['startPageToken'] ? array( 'cursor' => $response['data']['startPageToken'] ) : self::vwv_error( 'response' ) );
		}
		if ( 'changes' !== $operation ) {
			return self::vwv_watch( $provider, $operation, $input, $config );
		}
		$cursor = $input['cursor'] ?? '';
		if ( ! self::vwv_text( $cursor, 16384 ) || ( 'drive' === $provider && '' === $cursor ) ) {
			return self::vwv_error( 'input' );
		}
		if ( 'drive' === $provider ) {
			$url = 'https://www.googleapis.com/drive/v3/changes?' . http_build_query(
				array(
					'pageToken'                 => $cursor,
					'pageSize'                  => 100,
					'supportsAllDrives'         => 'true',
					'includeItemsFromAllDrives' => 'true',
					'fields'                    => 'nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,mimeType,parents,trashed))',
				),
				'',
				'&',
				PHP_QUERY_RFC3986
			);
		} else {
			$base      = 'https://graph.microsoft.com/v1.0/drives/' . rawurlencode( $config['drive_id'] ) . '/items/' . rawurlencode( $config['root_id'] ) . '/delta';
			$validated = self::vwv_graph_cursor( $cursor, $base );
			if ( is_wp_error( $validated ) ) {
				return $validated;
			}
			$url = $validated['url'];
		}
		if ( 'drive' === $provider && isset( $config['shared_drive_id'] ) ) {
			if ( ! self::vwv_id( $config['shared_drive_id'] ) ) {
				return self::vwv_error( 'setup' );
			}
			$url .= '&driveId=' . rawurlencode( $config['shared_drive_id'] );
		}
		$response = self::vwv_json( $provider, 'GET', $url, null, $config );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$data     = $response['data'];
		$rows     = $data[ 'drive' === $provider ? 'changes' : 'value' ] ?? null;
		$next     = $data[ 'drive' === $provider ? 'nextPageToken' : '@odata.nextLink' ] ?? '';
		$terminal = $data[ 'drive' === $provider ? 'newStartPageToken' : '@odata.deltaLink' ] ?? '';
		if ( ! is_array( $rows ) || ! array_is_list( $rows ) || ! self::vwv_text( $next, 16384 ) || ! self::vwv_text( $terminal, 16384 ) || ( '' === $next && '' === $terminal ) || ( '' !== $next && $cursor === $next ) || ( '' !== $next && '' !== $terminal ) ) {
			return self::vwv_error( 'response' );
		}
		if ( 'onedrive' === $provider && is_wp_error( self::vwv_graph_cursor( '' !== $next ? $next : $terminal, $base ) ) ) {
			return self::vwv_error( 'endpoint' );
		}
		$items = array();
		$known = $config['known_ids'] ?? array();
		if ( ! is_array( $known ) || 10000 < count( $known ) ) {
			return self::vwv_error( 'setup' );
		}
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) ) {
				return self::vwv_error( 'response' );
			}
			$id = $row[ 'drive' === $provider ? 'fileId' : 'id' ] ?? null;
			if ( ! self::vwv_id( $id ) ) {
				return self::vwv_error( 'response' );
			}
			$removed = 'drive' === $provider ? ! empty( $row['removed'] ) || ! empty( $row['file']['trashed'] ) : isset( $row['deleted'] );
			if ( $removed ) {
				if ( in_array( $id, $known, true ) ) {
					$items[] = array(
						'id'      => $id,
						'removed' => true,
					);
				}
				continue;
			}
			$item = self::vwv_scope( $provider, $id, $config );
			if ( is_wp_error( $item ) ) {
				if ( in_array( $item->get_error_code(), array( 'vwv_remote_scope', 'vwv_remote_missing', 'vwv_remote_permission' ), true ) ) {
					if ( in_array( $id, $known, true ) ) {
						$items[] = array(
							'id'         => $id,
							'scope_lost' => true,
						);
					}
					continue;
				}
				return $item;
			}
			$items[] = array(
				'id'   => $id,
				'item' => $item,
			);
		}
		return array(
			'items'      => $items,
			'cursor'     => '' !== $next ? $next : $terminal,
			'has_more'   => '' !== $next,
			'checkpoint' => '' === $next,
		);
	}

	/**
	 * Creates or stops real Drive channels and Graph root subscriptions.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive or onedrive.
	 * @param string $operation Watch, supported renewal or stop.
	 * @param array  $input Bound channel/subscription IDs and cursor.
	 * @param array  $config HTTPS callback and random channel_token.
	 * @return array|WP_Error Actual provider channel data.
	 */
	private static function vwv_watch( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		if ( 'watch_stop' === $operation ) {
			if ( ! self::vwv_id( $input['channel_id'] ?? null ) ) {
				return self::vwv_error( 'input' );
			}
			if ( 'drive' === $provider ) {
				if ( ! self::vwv_text( $input['resource_id'] ?? null, 1024 ) || '' === $input['resource_id'] ) {
					return self::vwv_error( 'input' );
				}
				return self::vwv_json(
					'drive',
					'POST',
					'https://www.googleapis.com/drive/v3/channels/stop',
					array(
						'id'         => $input['channel_id'],
						'resourceId' => $input['resource_id'],
					),
					$config
				);
			}
			return self::vwv_json( 'onedrive', 'DELETE', 'https://graph.microsoft.com/v1.0/subscriptions/' . rawurlencode( $input['channel_id'] ), null, $config );
		}
		$callback = $config['webhook_url'] ?? null;
		$secret   = $config['channel_token'] ?? null;
		$parts    = is_string( $callback ) ? wp_parse_url( $callback ) : false;
		if ( ! self::vwv_text( $callback, 2048 ) || ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || ! isset( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) || ! self::vwv_text( $secret, 128 ) || 32 > strlen( $secret ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( 'drive' === $provider ) {
			if ( 'watch' !== $operation || ! self::vwv_text( $input['cursor'] ?? null, 8192 ) || '' === $input['cursor'] || ! self::vwv_id( $input['channel_id'] ?? null ) ) {
				return self::vwv_error( 'input' );
			}
			return self::vwv_json(
				'drive',
				'POST',
				'https://www.googleapis.com/drive/v3/changes/watch?supportsAllDrives=true&includeItemsFromAllDrives=true&pageToken=' . rawurlencode( $input['cursor'] ) . ( isset( $config['shared_drive_id'] ) && self::vwv_id( $config['shared_drive_id'] ) ? '&driveId=' . rawurlencode( $config['shared_drive_id'] ) : '' ),
				array(
					'id'      => $input['channel_id'],
					'type'    => 'web_hook',
					'address' => $callback,
					'token'   => $secret,
				),
				$config
			);
		}
		$expires = gmdate( 'Y-m-d\TH:i:s\Z', time() + 3600 );
		if ( 'watch_renew' === $operation ) {
			if ( ! self::vwv_id( $input['channel_id'] ?? null ) ) {
				return self::vwv_error( 'input' );
			}
			return self::vwv_json( 'onedrive', 'PATCH', 'https://graph.microsoft.com/v1.0/subscriptions/' . rawurlencode( $input['channel_id'] ), array( 'expirationDateTime' => $expires ), $config );
		}
		if ( 'watch' !== $operation ) {
			return self::vwv_error( 'operation' );
		}
		return self::vwv_json(
			'onedrive',
			'POST',
			'https://graph.microsoft.com/v1.0/subscriptions',
			array(
				'changeType'         => 'updated',
				'notificationUrl'    => $callback,
				'resource'           => 'drives/' . $config['drive_id'] . '/root',
				'expirationDateTime' => $expires,
				'clientState'        => $secret,
			),
			$config
		);
	}

	/**
	 * Validates provider callback hints; durable replay admission belongs to facade.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param array  $input Exact raw body and lower-case callback headers.
	 * @param array  $config Expected secret, account/repository/channel identifiers.
	 * @return array|WP_Error Verified change hint or rejected callback.
	 */
	private static function vwv_webhook( string $provider, array $input, array $config ): array|WP_Error {
		$body    = $input['body'] ?? '';
		$headers = $input['headers'] ?? array();
		if ( ! is_string( $body ) || 1048576 < strlen( $body ) || ! is_array( $headers ) ) {
			return self::vwv_error( 'input' );
		}
		if ( in_array( $provider, array( 'github', 'dropbox' ), true ) ) {
			$secret    = $config[ 'github' === $provider ? 'webhook_secret' : 'client_secret' ] ?? null;
			$signature = $headers[ 'github' === $provider ? 'x-hub-signature-256' : 'x-dropbox-signature' ] ?? null;
			$prefix    = 'github' === $provider ? 'sha256=' : '';
			if ( ! self::vwv_text( $secret, 4096 ) || '' === $secret || ( 'github' === $provider && 16 > strlen( $secret ) ) || ! is_string( $signature ) || ! hash_equals( $prefix . hash_hmac( 'sha256', $body, $secret ), $signature ) ) {
				return self::vwv_error( 'signature' );
			}
			$data = json_decode( $body, true, 32 );
			if ( ! is_array( $data ) ) {
				return self::vwv_error( 'input' );
			}
			if ( 'dropbox' === $provider ) {
				$account = $config['account_id'] ?? null;
				if ( ! self::vwv_text( $account, 256 ) || '' === $account || ! is_array( $data['list_folder']['accounts'] ?? null ) || ! in_array( $account, $data['list_folder']['accounts'], true ) ) {
					return self::vwv_error( 'scope' );
				}
				return array(
					'refetch_changes' => true,
					'account_id'      => $account,
					'replay_policy'   => 'idempotent_cursor_poll',
				);
			}
			$delivery        = $headers['x-github-delivery'] ?? null;
			$repository      = ( $config['owner'] ?? '' ) . '/' . ( $config['repo'] ?? '' );
			$tag             = $config['tag'] ?? '';
			$release_id      = $config['release_id'] ?? 0;
			$matches_release = '' !== $tag
				? ( $data['release']['tag_name'] ?? null ) === $tag
				: is_int( $release_id ) && 0 < $release_id && ( $data['release']['id'] ?? null ) === $release_id;
			if ( 'release' !== ( $headers['x-github-event'] ?? null ) || ! is_string( $delivery ) || ! preg_match( '/^[a-fA-F0-9-]{36}$/D', $delivery ) || ! is_string( $data['repository']['full_name'] ?? null ) || strtolower( $repository ) !== strtolower( $data['repository']['full_name'] ) || ! in_array( $data['action'] ?? null, array( 'published', 'edited', 'released', 'prereleased', 'deleted' ), true ) || ! $matches_release ) {
				return self::vwv_error( 'scope' );
			}
			return array(
				'refetch_release'           => true,
				'delivery_id'               => $delivery,
				'replay_key'                => 'github:' . $delivery,
				'requires_atomic_admission' => true,
				'action'                    => $data['action'],
			);
		}
		$token   = $config['channel_token'] ?? null;
		$channel = $config['channel_id'] ?? null;
		if ( ! self::vwv_text( $token, 128 ) || 32 > strlen( $token ) || ! self::vwv_id( $channel ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( 'drive' === $provider ) {
			$number = $headers['x-goog-message-number'] ?? null;
			if ( ! is_string( $headers['x-goog-channel-token'] ?? null ) || ! hash_equals( $token, $headers['x-goog-channel-token'] ) || ( $headers['x-goog-channel-id'] ?? null ) !== $channel || ! self::vwv_text( $config['resource_id'] ?? null, 1024 ) || '' === $config['resource_id'] || ( $headers['x-goog-resource-id'] ?? null ) !== $config['resource_id'] || ! is_string( $number ) || ! preg_match( '/^[1-9]\d{0,19}$/D', $number ) || ! in_array( $headers['x-goog-resource-state'] ?? null, array( 'sync', 'change' ), true ) ) {
				return self::vwv_error( 'signature' );
			}
			return array(
				'refetch_changes'           => true,
				'replay_key'                => 'drive:' . $channel . ':' . $number,
				'requires_atomic_admission' => true,
			);
		}
		if ( 'onedrive' === $provider ) {
			$data = json_decode( $body, true, 32 );
			if ( ! is_array( $data['value'] ?? null ) || empty( $data['value'] ) || 100 < count( $data['value'] ) ) {
				return self::vwv_error( 'input' );
			}
			foreach ( $data['value'] as $notice ) {
				if ( ! is_array( $notice ) || ! is_string( $notice['clientState'] ?? null ) || ! hash_equals( $token, $notice['clientState'] ) || ( $notice['subscriptionId'] ?? null ) !== $channel || 'updated' !== ( $notice['changeType'] ?? null ) ) {
					return self::vwv_error( 'signature' );
				}
			}
			return array(
				'refetch_changes' => true,
				'replay_policy'   => 'idempotent_cursor_poll',
			);
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Validates a customer filename as one provider path segment.
	 *
	 * @since 1.0.0
	 * @param mixed $name Exact requested filename.
	 * @return bool Whether no directory or reserved path can be introduced.
	 */
	private static function vwv_filename( mixed $name ): bool {
		return self::vwv_text( $name, 255 ) && '' !== $name && ! in_array( $name, array( '.', '..' ), true ) && ! preg_match( '~[/\\\\:*?"<>|]~', $name ) && ! str_ends_with( $name, '.' ) && ! str_ends_with( $name, ' ' );
	}

	/**
	 * Normalizes an opaque provider cursor without mistaking empty pages for EOF.
	 *
	 * @since 1.0.0
	 * @param array  $data Provider JSON.
	 * @param string $items Item collection key.
	 * @param string $next Next-cursor key.
	 * @param string $previous Previous cursor, default empty.
	 * @return array|WP_Error One page and explicit continuation or malformed reply.
	 */
	private static function vwv_page( array $data, string $items, string $next, string $previous = '' ): array|WP_Error {
		$cursor = $data[ $next ] ?? '';
		if ( ! isset( $data[ $items ] ) || ! is_array( $data[ $items ] ) || ! array_is_list( $data[ $items ] ) || ! self::vwv_text( $cursor, 16384 ) || ( '' !== $cursor && $previous === $cursor ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'items'    => $data[ $items ],
			'cursor'   => $cursor,
			'has_more' => '' !== $cursor,
		);
	}

	/**
	 * Validates a bounded control-free UTF-8 string without changing its bytes.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate scalar.
	 * @param int   $maximum Maximum permitted byte length.
	 * @return bool Whether the exact string is acceptable.
	 */
	private static function vwv_text( mixed $value, int $maximum ): bool {
		return is_string( $value ) && $maximum >= strlen( $value ) && 1 === preg_match( '//u', $value ) && ! preg_match( '/[\x00-\x1f\x7f]/', $value );
	}

	/**
	 * Validates an opaque provider identifier safe as one encoded path segment.
	 *
	 * @since 1.0.0
	 * @param mixed $value Provider identifier.
	 * @return bool Whether the identifier cannot introduce a path alias.
	 */
	private static function vwv_id( mixed $value ): bool {
		return is_string( $value ) && (bool) preg_match( '/^[A-Za-z0-9_!:.=\-]{1,256}$/D', $value ) && ! in_array( $value, array( '.', '..' ), true );
	}

	/**
	 * Returns a redacted recovery error that never claims local data deletion.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable machine reason.
	 * @param array  $data Optional safe status/retry data, default empty.
	 * @return WP_Error Localized failure with retained-local marker.
	 */
	private static function vwv_error( string $reason, array $data = array() ): WP_Error {
		$message = match ( $reason ) {
			'disabled' => __( 'This file integration is disabled.', 'vaultweave' ),
			'setup' => __( 'Complete the selected file connection settings.', 'vaultweave' ),
			'reconnect' => __( 'Reconnect the file provider before retrying.', 'vaultweave' ),
			'permission' => __( 'The file provider denied this operation.', 'vaultweave' ),
			'scope' => __( 'This file is outside the configured remote folder.', 'vaultweave' ),
			'read_only' => __( 'This connection does not permit the requested remote change.', 'vaultweave' ),
			'conflict' => __( 'The remote version changed or the destination exists. Keep the accepted local copy.', 'vaultweave' ),
			'reset' => __( 'The remote cursor or session expired. Reconcile it before restarting.', 'vaultweave' ),
			'integrity' => __( 'The received file bytes could not be verified.', 'vaultweave' ),
			'dependency' => __( 'A required local file-transfer capability is unavailable.', 'vaultweave' ),
			default => __( 'The remote file operation failed. The accepted local copy is retained.', 'vaultweave' ),
		};
		return new WP_Error(
			'vwv_remote_' . $reason,
			$message,
			array_merge(
				$data,
				array(
					'reason'         => $reason,
					'retained_local' => true,
				)
			)
		);
	}
}
