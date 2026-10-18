<?php
/**
 * Private S3-compatible transports and existing CloudFront distribution actions.
 *
 * This module does not authorize users, persist secrets, publish local files or
 * remove originals. Callers must authorize each operation and retain accepted
 * local generations until independently verified remote transfer completion.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Sends bounded private storage requests without provider SDK distributions.
 *
 * @since 1.0.0
 */
final class VWV_Storage_Adapters {

	/**
	 * Performs one enabled, explicitly configured provider operation.
	 *
	 * Signed URLs are reusable bearer credentials, not local one-use grants.
	 * Returned bytes and signed URLs are internal values, never public DTOs.
	 *
	 * @since 1.0.0
	 * @param string $provider One of s3, r2, wasabi, digitalocean or cloudfront.
	 * @param string $operation Operation documented in the integration contract.
	 * @param array  $input Already unslashed operation-specific values.
	 * @param array  $config Server-side enabled flag, scope and credentials.
	 * @return array|WP_Error Typed operation data or a redacted failure.
	 */
	public static function vwv_request( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		if ( ! in_array( $provider, array( 's3', 'r2', 'wasabi', 'digitalocean', 'cloudfront' ), true ) ) {
			return self::vwv_error( 'provider' );
		}
		if ( ! isset( $config['enabled'] ) || true !== $config['enabled'] ) {
			return self::vwv_error( 'disabled' );
		}
		if ( 'cloudfront' === $provider ) {
			return self::vwv_cloudfront( $operation, $input, $config );
		}
		$connection = self::vwv_connection( $provider, $config );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		return self::vwv_storage( $operation, $input, $connection );
	}

	/**
	 * Builds a provider-owned HTTPS endpoint and validates its bucket scope.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved S3-compatible provider identifier.
	 * @param array  $config Server-side connection values.
	 * @return array|WP_Error Validated connection or setup error.
	 */
	private static function vwv_connection( string $provider, array $config ): array|WP_Error {
		foreach ( array( 'bucket', 'region', 'access_key', 'secret_key' ) as $field ) {
			if ( ! isset( $config[ $field ] ) || ! self::vwv_text( $config[ $field ], 4096 ) || '' === $config[ $field ] ) {
				return self::vwv_error( 'setup' );
			}
		}
		$bucket = $config['bucket'];
		$region = $config['region'];
		$prefix = $config['prefix'] ?? '';
		if ( ! preg_match( '/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/D', $bucket ) || str_contains( $bucket, '..' ) || filter_var( $bucket, FILTER_VALIDATE_IP ) || ! self::vwv_key( $prefix, '', true ) || ( '' !== $prefix && ! str_ends_with( $prefix, '/' ) ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( ! preg_match( '/^[A-Za-z0-9]{3,128}$/D', $config['access_key'] ) || ! preg_match( '/^[a-z0-9-]{3,32}$/D', $region ) ) {
			return self::vwv_error( 'setup' );
		}
		$token = $config['session_token'] ?? '';
		if ( ! self::vwv_text( $token, 16384 ) || ( isset( $config['endpoint'] ) && '' !== $config['endpoint'] ) ) {
			return self::vwv_error( 'setup' );
		}
		$host = '';
		if ( 's3' === $provider && preg_match( '/^(?:us|eu|ap|sa|ca|me|af|il|mx)-(?:[a-z]+-)?[a-z]+-\d$/D', $region ) ) {
			$host = 's3.' . $region . '.amazonaws.com';
		} elseif ( 'r2' === $provider ) {
			$account      = $config['account_id'] ?? '';
			$jurisdiction = $config['jurisdiction'] ?? '';
			if ( ! is_string( $account ) || ! preg_match( '/^[a-f0-9]{32}$/D', $account ) || 'auto' !== $region || ! in_array( $jurisdiction, array( '', 'eu', 'fedramp', 'us' ), true ) ) {
				return self::vwv_error( 'setup' );
			}
			$host = $account . ( '' === $jurisdiction ? '' : '.' . $jurisdiction ) . '.r2.cloudflarestorage.com';
		} elseif ( 'wasabi' === $provider && in_array( $region, array( 'us-east-1', 'us-east-2', 'us-central-1', 'us-west-1', 'us-west-2', 'ca-central-1', 'eu-central-1', 'eu-central-2', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-south-1', 'ap-northeast-1', 'ap-northeast-2', 'ap-southeast-1', 'ap-southeast-2' ), true ) ) {
			$host = 'us-east-1' === $region ? 's3.wasabisys.com' : 's3.' . $region . '.wasabisys.com';
		} elseif ( 'digitalocean' === $provider && in_array( $region, array( 'nyc3', 'sfo2', 'sfo3', 'ams3', 'sgp1', 'fra1', 'blr1', 'syd1', 'lon1', 'tor1', 'atl1' ), true ) ) {
			$host = $region . '.digitaloceanspaces.com';
		}
		if ( '' === $host ) {
			return self::vwv_error( 'setup' );
		}
		$limit = $config['max_bytes'] ?? 8388608;
		if ( ! is_int( $limit ) || 1 > $limit || 67108864 < $limit ) {
			return self::vwv_error( 'input' );
		}
		$expires = $config['credentials_expire_at'] ?? null;
		if ( null !== $expires && ( ! is_int( $expires ) || time() + 30 >= $expires ) ) {
			return self::vwv_error( 'reconnect' );
		}
		return array(
			'provider' => $provider,
			'host'     => $host,
			'path'     => '/' . $bucket,
			'prefix'   => $prefix,
			'region'   => $region,
			'service'  => 's3',
			'access'   => $config['access_key'],
			'secret'   => $config['secret_key'],
			'token'    => $token,
			'expires'  => $expires,
			'limit'    => $limit,
		);
	}

	/**
	 * Validates and sends a single object, listing or multipart operation.
	 *
	 * @since 1.0.0
	 * @param string $operation Explicit operation name.
	 * @param array  $input Operation-specific typed values.
	 * @param array  $connection Validated private connection.
	 * @return array|WP_Error Parsed response or private failure.
	 */
	private static function vwv_storage( string $operation, array $input, array $connection ): array|WP_Error {
		$operations = array( 'list', 'list_versions', 'head', 'get', 'put', 'sign', 'multipart_start', 'multipart_part', 'multipart_complete', 'multipart_abort', 'multipart_parts', 'origin_descriptor', 'origin_proof' );
		if ( ! in_array( $operation, $operations, true ) ) {
			return self::vwv_error( 'operation' );
		}
		if ( 'r2' === $connection['provider'] && ( 'list_versions' === $operation || isset( $input['version_id'] ) ) ) {
			return self::vwv_error( 'unsupported' );
		}
		$listing = in_array( $operation, array( 'list', 'list_versions' ), true );
		$key     = $listing ? ( $input['prefix'] ?? $connection['prefix'] ) : ( $input['key'] ?? null );
		if ( ! self::vwv_key( $key, $connection['prefix'], $listing ) ) {
			return self::vwv_error( 'scope' );
		}
		$path = $connection['path'] . ( $listing ? '' : '/' . self::vwv_encode_path( $key ) );
		if ( 'origin_descriptor' === $operation ) {
			return array(
				'provider' => $connection['provider'],
				'host'     => $connection['host'],
				'path'     => $connection['path'],
				'prefix'   => $connection['prefix'],
			);
		}
		$query   = array();
		$headers = array();
		$method  = 'GET';
		$body    = '';
		if ( $listing ) {
			$maximum = $input['max_keys'] ?? 100;
			if ( ! is_int( $maximum ) || 1 > $maximum || 1000 < $maximum ) {
				return self::vwv_error( 'input' );
			}
			$query = array(
				'prefix'   => $key,
				'max-keys' => (string) $maximum,
			);
			if ( 'list' === $operation ) {
				$query['list-type'] = '2';
				$query['delimiter'] = '/';
			} else {
				$query['versions'] = '';
			}
			foreach ( array(
				'cursor'         => 'continuation-token',
				'key_marker'     => 'key-marker',
				'version_marker' => 'version-id-marker',
			) as $field => $parameter ) {
				if ( isset( $input[ $field ] ) ) {
					if ( ! self::vwv_text( $input[ $field ], 4096 ) || '' === $input[ $field ] || ( 'cursor' === $field ) !== ( 'list' === $operation ) ) {
						return self::vwv_error( 'input' );
					}
					$query[ $parameter ] = $input[ $field ];
				}
			}
			if ( isset( $input['version_marker'] ) && ! isset( $input['key_marker'] ) ) {
				return self::vwv_error( 'input' );
			}
		} else {
			if ( isset( $input['version_id'] ) ) {
				if ( ! in_array( $operation, array( 'get', 'head', 'sign', 'origin_proof' ), true ) || ! self::vwv_text( $input['version_id'], 2048 ) || '' === $input['version_id'] ) {
					return self::vwv_error( 'input' );
				}
				$query['versionId'] = $input['version_id'];
			}
			if ( 'origin_proof' === $operation ) {
				$origin  = array(
					'provider' => $connection['provider'],
					'host'     => $connection['host'],
					'path'     => $connection['path'],
					'prefix'   => $connection['prefix'],
				);
				$private = self::vwv_origin_private( $origin, $input );
				return is_wp_error( $private ) ? $private : array(
					'verified'      => true,
					'origin_sha256' => hash( 'sha256', wp_json_encode( $origin ) ),
					'key_sha256'    => hash( 'sha256', $key ),
				);
			}
			if ( 'sign' === $operation ) {
				return self::vwv_presign( $path, $query, $input, $connection );
			}
			if ( 'head' === $operation ) {
				$method = 'HEAD';
			}
			if ( 'get' === $operation && isset( $input['range'] ) ) {
				if ( ! is_string( $input['range'] ) || ! preg_match( '/^bytes=(\d+)-(\d+)$/D', $input['range'], $matches ) || 18 < strlen( $matches[1] ) || 18 < strlen( $matches[2] ) || (int) $matches[2] < (int) $matches[1] || $connection['limit'] < (int) $matches[2] - (int) $matches[1] + 1 ) {
					return self::vwv_error( 'range' );
				}
				$headers['range'] = $input['range'];
			}
			if ( in_array( $operation, array( 'put', 'multipart_part' ), true ) ) {
				if ( ! function_exists( 'sodium_bin2base64' ) ) {
					return self::vwv_error( 'dependency' );
				}
				if ( ! isset( $input['body'] ) || ! is_string( $input['body'] ) || $connection['limit'] < strlen( $input['body'] ) ) {
					return self::vwv_error( 'size' );
				}
				$body                   = $input['body'];
				$method                 = 'PUT';
				$headers['content-md5'] = sodium_bin2base64( md5( $body, true ), SODIUM_BASE64_VARIANT_ORIGINAL );
			}
			if ( in_array( $operation, array( 'put', 'multipart_start' ), true ) ) {
				$content_type = $input['content_type'] ?? 'application/octet-stream';
				if ( ! self::vwv_text( $content_type, 255 ) || ! preg_match( '~^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+$~D', $content_type ) ) {
					return self::vwv_error( 'input' );
				}
				$headers['content-type']  = $content_type;
				$headers['cache-control'] = 'private, no-store';
				if ( isset( $input['download_name'] ) ) {
					$disposition = self::vwv_attachment( $input['download_name'] );
					if ( is_wp_error( $disposition ) ) {
						return $disposition;
					}
					$headers['content-disposition'] = $disposition;
					$headers['content-type']        = 'application/octet-stream';
				}
			}
			if ( 'put' === $operation ) {
				$overwrite = $input['overwrite'] ?? false;
				if ( ! is_bool( $overwrite ) ) {
					return self::vwv_error( 'input' );
				}
				if ( ! $overwrite ) {
					$headers['if-none-match'] = '*';
				}
			}
			if ( str_starts_with( $operation, 'multipart_' ) ) {
				$multipart = self::vwv_multipart( $operation, $input );
				if ( is_wp_error( $multipart ) ) {
					return $multipart;
				}
				$query  = $multipart['query'];
				$method = $multipart['method'];
				if ( isset( $multipart['body'] ) ) {
					$body                    = $multipart['body'];
					$headers['content-type'] = 'application/xml';
				}
				if ( 'multipart_complete' === $operation ) {
					$overwrite = $input['overwrite'] ?? false;
					if ( ! is_bool( $overwrite ) ) {
						return self::vwv_error( 'input' );
					}
					if ( ! $overwrite ) {
						$headers['if-none-match'] = '*';
					}
				}
			}
		}
		$response = self::vwv_send( $method, $path, $query, $headers, $body, $connection, 'get' === $operation ? $connection['limit'] : 2097152 );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		return self::vwv_storage_response( $operation, $input, $connection, $response );
	}

	/**
	 * Builds bounded multipart control requests without deleting local sources.
	 *
	 * @since 1.0.0
	 * @param string $operation Multipart operation identifier.
	 * @param array  $input Upload ID, part number or ordered completion manifest.
	 * @return array|WP_Error Request description or invalid-input failure.
	 */
	private static function vwv_multipart( string $operation, array $input ): array|WP_Error {
		if ( 'multipart_start' === $operation ) {
			return array(
				'method' => 'POST',
				'query'  => array( 'uploads' => '' ),
			);
		}
		if ( ! isset( $input['upload_id'] ) || ! self::vwv_text( $input['upload_id'], 4096 ) || '' === $input['upload_id'] ) {
			return self::vwv_error( 'input' );
		}
		$query = array( 'uploadId' => $input['upload_id'] );
		if ( 'multipart_abort' === $operation ) {
			return array(
				'method' => 'DELETE',
				'query'  => $query,
			);
		}
		if ( 'multipart_part' === $operation ) {
			if ( ! isset( $input['part_number'] ) || ! is_int( $input['part_number'] ) || 1 > $input['part_number'] || 10000 < $input['part_number'] ) {
				return self::vwv_error( 'input' );
			}
			$query['partNumber'] = (string) $input['part_number'];
			return array(
				'method' => 'PUT',
				'query'  => $query,
			);
		}
		if ( 'multipart_parts' === $operation ) {
			$query['max-parts'] = '1000';
			if ( isset( $input['part_marker'] ) ) {
				if ( ! is_int( $input['part_marker'] ) || 0 > $input['part_marker'] || 10000 < $input['part_marker'] ) {
					return self::vwv_error( 'input' );
				}
				$query['part-number-marker'] = (string) $input['part_marker'];
			}
			return array(
				'method' => 'GET',
				'query'  => $query,
			);
		}
		$parts = $input['parts'] ?? null;
		if ( ! is_array( $parts ) || ! array_is_list( $parts ) || 1 > count( $parts ) || 10000 < count( $parts ) ) {
			return self::vwv_error( 'input' );
		}
		$body     = '<CompleteMultipartUpload>';
		$previous = 0;
		foreach ( $parts as $part ) {
			if ( ! is_array( $part ) || ! isset( $part['number'], $part['etag'] ) || ! is_int( $part['number'] ) || $previous >= $part['number'] || 10000 < $part['number'] || ! self::vwv_text( $part['etag'], 256 ) || '' === $part['etag'] ) {
				return self::vwv_error( 'input' );
			}
			$previous = $part['number'];
			$body    .= '<Part><PartNumber>' . $previous . '</PartNumber><ETag>' . self::vwv_xml_text( $part['etag'] ) . '</ETag></Part>';
		}
		$body .= '</CompleteMultipartUpload>';
		return array(
			'method' => 'POST',
			'query'  => $query,
			'body'   => $body,
		);
	}

	/**
	 * Signs one canonical request with the AWS Signature Version 4 algorithm.
	 *
	 * @since 1.0.0
	 * @param string $method HTTP method.
	 * @param string $path Already encoded absolute provider path.
	 * @param array  $query Unencoded scalar query pairs.
	 * @param array  $headers Lowercase signed request headers.
	 * @param string $payload Payload digest or UNSIGNED-PAYLOAD for presigning.
	 * @param array  $connection Validated credentials and signing scope.
	 * @param string $timestamp UTC signing timestamp, YYYYMMDDTHHMMSSZ.
	 * @return array Signature, scope, canonical query and signed header names.
	 */
	private static function vwv_signature( string $method, string $path, array $query, array $headers, string $payload, array $connection, string $timestamp ): array {
		ksort( $headers, SORT_STRING );
		$canonical_headers = '';
		foreach ( $headers as $name => $value ) {
			$canonical_headers .= $name . ':' . preg_replace( '/\s+/', ' ', trim( $value ) ) . "\n";
		}
		$pairs = array();
		foreach ( $query as $name => $value ) {
			$pairs[ rawurlencode( $name ) ] = rawurlencode( $value );
		}
		ksort( $pairs, SORT_STRING );
		$encoded = array();
		foreach ( $pairs as $name => $value ) {
			$encoded[] = $name . '=' . $value;
		}
		$canonical_query = implode( '&', $encoded );
		$signed          = implode( ';', array_keys( $headers ) );
		$canonical       = $method . "\n" . $path . "\n" . $canonical_query . "\n" . $canonical_headers . "\n" . $signed . "\n" . $payload;
		$date            = substr( $timestamp, 0, 8 );
		$scope           = $date . '/' . $connection['region'] . '/' . $connection['service'] . '/aws4_request';
		$to_sign         = 'AWS4-HMAC-SHA256' . "\n" . $timestamp . "\n" . $scope . "\n" . hash( 'sha256', $canonical );
		$key             = hash_hmac( 'sha256', $date, 'AWS4' . $connection['secret'], true );
		$key             = hash_hmac( 'sha256', $connection['region'], $key, true );
		$key             = hash_hmac( 'sha256', $connection['service'], $key, true );
		$key             = hash_hmac( 'sha256', 'aws4_request', $key, true );
		return array(
			'signature' => hash_hmac( 'sha256', $to_sign, $key ),
			'scope'     => $scope,
			'query'     => $canonical_query,
			'signed'    => $signed,
		);
	}

	/**
	 * Sends a signed request using bounded WordPress HTTPS transport.
	 *
	 * Redirects are never followed with credentials. Transport errors are redacted.
	 * The outer job owns retries, avoiding duplicated mutations within this method.
	 *
	 * @since 1.0.0
	 * @param string $method HTTP method.
	 * @param string $path Encoded absolute provider path.
	 * @param array  $query Unencoded query pairs.
	 * @param array  $headers Validated operation headers.
	 * @param string $body Exact request bytes.
	 * @param array  $connection Validated private signing configuration.
	 * @param int    $limit Maximum accepted response bytes.
	 * @return array|WP_Error Internal response or redacted error.
	 */
	private static function vwv_send( string $method, string $path, array $query, array $headers, string $body, array $connection, int $limit ): array|WP_Error {
		$timestamp                       = gmdate( 'Ymd\THis\Z' );
		$headers['host']                 = $connection['host'];
		$headers['x-amz-date']           = $timestamp;
		$headers['x-amz-content-sha256'] = hash( 'sha256', $body );
		if ( '' !== $connection['token'] ) {
			$headers['x-amz-security-token'] = $connection['token'];
		}
		$signature                = self::vwv_signature( $method, $path, $query, $headers, $headers['x-amz-content-sha256'], $connection, $timestamp );
		$headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=' . $connection['access'] . '/' . $signature['scope'] . ', SignedHeaders=' . $signature['signed'] . ', Signature=' . $signature['signature'];
		$url                      = 'https://' . $connection['host'] . $path . ( '' === $signature['query'] ? '' : '?' . $signature['query'] );
		$response                 = wp_safe_remote_request(
			$url,
			array(
				'method'              => $method,
				'headers'             => $headers,
				'body'                => $body,
				'timeout'             => 30,
				'redirection'         => 0,
				'sslverify'           => true,
				'decompress'          => false,
				'compress'            => false,
				'blocking'            => true,
				'limit_response_size' => $limit + 1,
				'data_format'         => 'body',
			)
		);
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'transport', array( 'retryable' => true ) );
		}
		$status = (int) wp_remote_retrieve_response_code( $response );
		$data   = wp_remote_retrieve_body( $response );
		if ( ! is_string( $data ) || $limit < strlen( $data ) ) {
			return self::vwv_error( 'size' );
		}
		if ( 200 > $status || 299 < $status ) {
			$reason = match ( true ) {
				301 === $status, 307 === $status, 308 === $status => 'region',
				401 === $status, 403 === $status => 'reconnect',
				404 === $status => 'missing',
				409 === $status, 412 === $status => 'conflict',
				416 === $status => 'range',
				default => 'remote',
			};
			$retry_after = wp_remote_retrieve_header( $response, 'retry-after' );
			$xml         = self::vwv_xml( $data );
			$remote_code = ! is_wp_error( $xml ) && 'Error' === $xml->getName() ? (string) $xml->{'Code'} : '';
			if ( ! preg_match( '/^[A-Za-z][A-Za-z0-9]{0,79}$/D', $remote_code ) ) {
				$remote_code = '';
			}
			return self::vwv_error(
				$reason,
				array(
					'http_status'   => $status,
					'provider_code' => $remote_code,
					'retryable'     => 429 === $status || 500 <= $status,
					'retry_after'   => is_string( $retry_after ) && ctype_digit( $retry_after ) ? min( 3600, (int) $retry_after ) : 0,
				)
			);
		}
		$values = array();
		foreach ( array( 'content-length', 'content-range', 'content-type', 'etag', 'last-modified', 'x-amz-version-id', 'content-disposition', 'cache-control' ) as $header ) {
			$value = wp_remote_retrieve_header( $response, $header );
			if ( is_string( $value ) && self::vwv_text( $value, 2048 ) ) {
				$values[ $header ] = $value;
			}
		}
		return array(
			'status'  => $status,
			'headers' => $values,
			'body'    => $data,
		);
	}

	/**
	 * Produces a short-lived reusable signed GET without an HTTP request.
	 *
	 * @since 1.0.0
	 * @param string $path Encoded scoped object path.
	 * @param array  $query Optional version query.
	 * @param array  $input Integer TTL in seconds, default 300.
	 * @param array  $connection Validated signing connection.
	 * @return array|WP_Error Signed URL metadata or invalid-expiry failure.
	 */
	private static function vwv_presign( string $path, array $query, array $input, array $connection ): array|WP_Error {
		$ttl = $input['ttl'] ?? 300;
		if ( ! is_int( $ttl ) || 1 > $ttl || 604800 < $ttl ) {
			return self::vwv_error( 'input' );
		}
		if ( isset( $input['download_name'] ) ) {
			$disposition = self::vwv_attachment( $input['download_name'] );
			if ( is_wp_error( $disposition ) ) {
				return $disposition;
			}
			$query['response-content-disposition'] = $disposition;
			$query['response-content-type']        = 'application/octet-stream';
			$query['response-cache-control']       = 'private, no-store';
		}
		$now = time();
		if ( null !== $connection['expires'] ) {
			$ttl = min( $ttl, $connection['expires'] - $now - 30 );
		}
		if ( 1 > $ttl ) {
			return self::vwv_error( 'reconnect' );
		}
		$timestamp                    = gmdate( 'Ymd\THis\Z', $now );
		$scope                        = substr( $timestamp, 0, 8 ) . '/' . $connection['region'] . '/s3/aws4_request';
		$query['X-Amz-Algorithm']     = 'AWS4-HMAC-SHA256';
		$query['X-Amz-Credential']    = $connection['access'] . '/' . $scope;
		$query['X-Amz-Date']          = $timestamp;
		$query['X-Amz-Expires']       = (string) $ttl;
		$query['X-Amz-SignedHeaders'] = 'host';
		if ( '' !== $connection['token'] ) {
			$query['X-Amz-Security-Token'] = $connection['token'];
		}
		$signature = self::vwv_signature( 'GET', $path, $query, array( 'host' => $connection['host'] ), 'UNSIGNED-PAYLOAD', $connection, $timestamp );
		return array(
			'url'        => 'https://' . $connection['host'] . $path . '?' . $signature['query'] . '&X-Amz-Signature=' . $signature['signature'],
			'expires_at' => $now + $ttl,
			'reusable'   => true,
		);
	}

	/**
	 * Parses storage responses and rejects truncated, malformed or foreign data.
	 *
	 * @since 1.0.0
	 * @param string $operation Requested operation.
	 * @param array  $input Original typed operation input.
	 * @param array  $connection Connection including root prefix.
	 * @param array  $response Bounded successful transport response.
	 * @return array|WP_Error Safe internal data or response-validation failure.
	 */
	private static function vwv_storage_response( string $operation, array $input, array $connection, array $response ): array|WP_Error {
		$headers = $response['headers'];
		if ( in_array( $operation, array( 'get', 'head' ), true ) ) {
			$length = $headers['content-length'] ?? '';
			if ( ! ctype_digit( $length ) || 18 < strlen( $length ) || ( 'get' === $operation && strlen( $response['body'] ) !== (int) $length ) ) {
				return self::vwv_error( 'integrity' );
			}
			if ( isset( $input['version_id'] ) && ( $headers['x-amz-version-id'] ?? null ) !== $input['version_id'] ) {
				return self::vwv_error( 'integrity' );
			}
			if ( 'get' === $operation ) {
				if ( isset( $input['range'] ) ) {
					preg_match( '/^bytes=(\d+)-(\d+)$/D', $input['range'], $requested );
					$range = $headers['content-range'] ?? '';
					if ( 206 !== $response['status'] || ! preg_match( '/^bytes (\d+)-(\d+)\/(\d+)$/D', $range, $received ) || 18 < strlen( $received[1] ) || 18 < strlen( $received[2] ) || 18 < strlen( $received[3] ) || (int) $received[1] !== (int) $requested[1] || min( (int) $requested[2], (int) $received[3] - 1 ) !== (int) $received[2] || (int) $received[2] < (int) $received[1] || (int) $received[3] <= (int) $received[2] || (int) $length !== (int) $received[2] - (int) $received[1] + 1 ) {
						return self::vwv_error( 'range' );
					}
				} elseif ( 200 !== $response['status'] ) {
					return self::vwv_error( 'integrity' );
				}
				$digest = hash( 'sha256', $response['body'] );
				if ( isset( $input['expected_sha256'] ) && ( ! is_string( $input['expected_sha256'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $input['expected_sha256'] ) || ! hash_equals( $input['expected_sha256'], $digest ) ) ) {
					return self::vwv_error( 'integrity' );
				}
				$response['sha256'] = $digest;
			}
			return $response;
		}
		if ( in_array( $operation, array( 'put', 'multipart_part', 'multipart_abort' ), true ) ) {
			if ( 'multipart_abort' !== $operation && ( ! isset( $headers['etag'] ) || '' === $headers['etag'] || 200 !== $response['status'] ) ) {
				return self::vwv_error( 'response' );
			}
			return array(
				'status'         => $response['status'],
				'etag'           => $headers['etag'] ?? '',
				'version_id'     => $headers['x-amz-version-id'] ?? '',
				'retained_local' => true,
			);
		}
		$xml = self::vwv_xml( $response['body'] );
		if ( is_wp_error( $xml ) ) {
			return $xml;
		}
		if ( in_array( $operation, array( 'list', 'list_versions' ), true ) ) {
			return self::vwv_listing( $operation, $input, $connection, $xml );
		}
		if ( 'multipart_start' === $operation && 'InitiateMultipartUploadResult' === $xml->getName() && isset( $xml->{'UploadId'} ) && '' !== (string) $xml->{'UploadId'} ) {
			return array(
				'upload_id'      => (string) $xml->{'UploadId'},
				'retained_local' => true,
			);
		}
		if ( 'multipart_complete' === $operation && 'CompleteMultipartUploadResult' === $xml->getName() && isset( $xml->{'ETag'} ) ) {
			return array(
				'etag'           => (string) $xml->{'ETag'},
				'version_id'     => $headers['x-amz-version-id'] ?? '',
				'retained_local' => true,
			);
		}
		if ( 'multipart_parts' === $operation && 'ListPartsResult' === $xml->getName() ) {
			$parts = array();
			foreach ( $xml->{'Part'} as $part ) {
				if ( ! ctype_digit( (string) $part->{'PartNumber'} ) || ! ctype_digit( (string) $part->{'Size'} ) || ! isset( $part->{'ETag'} ) ) {
					return self::vwv_error( 'response' );
				}
				$parts[] = array(
					'number' => (int) $part->{'PartNumber'},
					'size'   => (int) $part->{'Size'},
					'etag'   => (string) $part->{'ETag'},
				);
			}
			$truncated = (string) $xml->{'IsTruncated'};
			$marker    = (string) $xml->{'NextPartNumberMarker'};
			if ( ! in_array( $truncated, array( 'true', 'false' ), true ) || ( 'true' === $truncated && ( ! ctype_digit( $marker ) || (int) $marker <= ( $input['part_marker'] ?? 0 ) ) ) ) {
				return self::vwv_error( 'response' );
			}
			return array(
				'parts'       => $parts,
				'truncated'   => 'true' === $truncated,
				'part_marker' => 'true' === $truncated ? (int) $marker : null,
			);
		}
		return self::vwv_error( 'response' );
	}

	/**
	 * Extracts one scoped listing page with distinct folder and version entries.
	 *
	 * @since 1.0.0
	 * @param string           $operation List or list_versions.
	 * @param array            $input Requested prefix and previous cursor.
	 * @param array            $connection Configured root scope.
	 * @param SimpleXMLElement $xml Parsed bounded response.
	 * @return array|WP_Error Listing page or invalid-response error.
	 */
	private static function vwv_listing( string $operation, array $input, array $connection, SimpleXMLElement $xml ): array|WP_Error {
		$expected = 'list' === $operation ? 'ListBucketResult' : 'ListVersionsResult';
		$prefix   = $input['prefix'] ?? $connection['prefix'];
		if ( $expected !== $xml->getName() || (string) $xml->{'Prefix'} !== $prefix || ! in_array( (string) $xml->{'IsTruncated'}, array( 'true', 'false' ), true ) ) {
			return self::vwv_error( 'response' );
		}
		$items   = array();
		$folders = array();
		foreach ( array( 'Contents', 'Version', 'DeleteMarker' ) as $type ) {
			foreach ( $xml->{$type} as $item ) {
				$key = (string) $item->{'Key'};
				if ( ! self::vwv_key( $key, $prefix, false ) || ( 'DeleteMarker' !== $type && ( ! ctype_digit( (string) $item->{'Size'} ) || 18 < strlen( (string) $item->{'Size'} ) ) ) ) {
					return self::vwv_error( 'response' );
				}
				$items[] = array(
					'key'           => $key,
					'size'          => 'DeleteMarker' === $type ? null : (int) $item->{'Size'},
					'etag'          => (string) $item->{'ETag'},
					'version_id'    => (string) $item->{'VersionId'},
					'delete_marker' => 'DeleteMarker' === $type,
					'latest'        => 'true' === (string) $item->{'IsLatest'},
					'modified'      => (string) $item->{'LastModified'},
				);
			}
		}
		foreach ( $xml->{'CommonPrefixes'} as $folder ) {
			$key = (string) $folder->{'Prefix'};
			if ( ! self::vwv_key( $key, $prefix, false ) ) {
				return self::vwv_error( 'response' );
			}
			$folders[] = $key;
		}
		$truncated = 'true' === (string) $xml->{'IsTruncated'};
		$cursor    = $truncated ? (string) $xml->{'NextContinuationToken'} : null;
		$key_next  = $truncated ? (string) $xml->{'NextKeyMarker'} : null;
		$version   = $truncated ? (string) $xml->{'NextVersionIdMarker'} : null;
		if ( count( $items ) + count( $folders ) > ( $input['max_keys'] ?? 100 ) || ( $truncated && ( 'list' === $operation ? ( ! self::vwv_text( $cursor, 4096 ) || '' === $cursor || ( $input['cursor'] ?? null ) === $cursor ) : ( ! self::vwv_key( $key_next, $prefix, false ) || ! self::vwv_text( $version, 4096 ) || '' === $version || ( ( $input['key_marker'] ?? null ) === $key_next && ( $input['version_marker'] ?? null ) === $version ) ) ) ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'items'          => $items,
			'folders'        => $folders,
			'truncated'      => $truncated,
			'cursor'         => 'list' === $operation ? $cursor : null,
			'key_marker'     => 'list_versions' === $operation ? $key_next : null,
			'version_marker' => 'list_versions' === $operation ? $version : null,
		);
	}

	/**
	 * Signs private edge URLs or invalidates existing CloudFront distributions.
	 *
	 * @since 1.0.0
	 * @param string $operation Sign, invalidate or invalidation_status.
	 * @param array  $input Scoped key/TTL or paths/caller reference/invalidation ID.
	 * @param array  $config Existing distribution, trusted key or IAM credentials.
	 * @return array|WP_Error Signed URL, invalidation state or safe failure.
	 */
	private static function vwv_cloudfront( string $operation, array $input, array $config ): array|WP_Error {
		if ( ! in_array( $operation, array( 'sign', 'invalidate', 'invalidation_status', 'origin_proof' ), true ) ) {
			return self::vwv_error( 'operation' );
		}
		$prefix = $config['prefix'] ?? '';
		if ( ! self::vwv_key( $prefix, '', true ) || ( '' !== $prefix && ! str_ends_with( $prefix, '/' ) ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( 'sign' === $operation ) {
			return self::vwv_cloudfront_sign( $input, $config, $prefix );
		}
		foreach ( array( 'access_key', 'secret_key', 'distribution_id' ) as $field ) {
			if ( ! isset( $config[ $field ] ) || ! self::vwv_text( $config[ $field ], 4096 ) || '' === $config[ $field ] ) {
				return self::vwv_error( 'setup' );
			}
		}
		if ( ! preg_match( '/^[A-Z0-9]{3,64}$/D', $config['distribution_id'] ) || ! preg_match( '/^[A-Za-z0-9]{3,128}$/D', $config['access_key'] ) || ! self::vwv_text( $config['session_token'] ?? '', 16384 ) ) {
			return self::vwv_error( 'setup' );
		}
		if ( isset( $config['credentials_expire_at'] ) && ( ! is_int( $config['credentials_expire_at'] ) || time() + 30 >= $config['credentials_expire_at'] ) ) {
			return self::vwv_error( 'reconnect' );
		}
		$connection = array(
			'host'    => 'cloudfront.global.api.aws',
			'region'  => 'us-east-1',
			'service' => 'cloudfront',
			'access'  => $config['access_key'],
			'secret'  => $config['secret_key'],
			'token'   => $config['session_token'] ?? '',
		);
		if ( 'origin_proof' === $operation ) {
			return self::vwv_cloudfront_origin( $input, $config, $connection );
		}
		$path   = '/2020-05-31/distribution/' . $config['distribution_id'] . '/invalidation';
		$body   = '';
		$method = 'GET';
		if ( 'invalidate' === $operation ) {
			$paths  = $input['paths'] ?? null;
			$caller = $input['caller_reference'] ?? null;
			if ( ! is_array( $paths ) || ! array_is_list( $paths ) || 1 > count( $paths ) || 1000 < count( $paths ) || ! self::vwv_text( $caller, 128 ) || '' === $caller ) {
				return self::vwv_error( 'input' );
			}
			$items = '';
			foreach ( array_unique( $paths, SORT_REGULAR ) as $item ) {
				if ( ! is_string( $item ) || ! str_starts_with( $item, '/' ) || ! self::vwv_key( substr( $item, 1 ), $prefix, false ) || str_contains( $item, '*' ) || str_contains( $item, '?' ) || str_contains( $item, '#' ) || str_contains( $item, '%' ) ) {
					return self::vwv_error( 'scope' );
				}
				$items .= '<Path>/' . self::vwv_xml_text( self::vwv_encode_path( substr( $item, 1 ) ) ) . '</Path>';
			}
			$body   = '<InvalidationBatch xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><CallerReference>' . self::vwv_xml_text( $caller ) . '</CallerReference><Paths><Items>' . $items . '</Items><Quantity>' . count( array_unique( $paths, SORT_REGULAR ) ) . '</Quantity></Paths></InvalidationBatch>';
			$method = 'POST';
		} else {
			$id = $input['invalidation_id'] ?? null;
			if ( ! is_string( $id ) || ! preg_match( '/^[A-Z0-9]{3,128}$/D', $id ) ) {
				return self::vwv_error( 'input' );
			}
			$path .= '/' . $id;
		}
		$response = self::vwv_send( $method, $path, array(), array( 'content-type' => 'application/xml' ), $body, $connection, 2097152 );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$xml = self::vwv_xml( $response['body'] );
		if ( is_wp_error( $xml ) || 'Invalidation' !== $xml->getName() || ! preg_match( '/^[A-Z0-9]{3,128}$/D', (string) $xml->{'Id'} ) || ! in_array( (string) $xml->{'Status'}, array( 'InProgress', 'Completed' ), true ) ) {
			return self::vwv_error( 'response' );
		}
		if ( isset( $input['paths'], $input['caller_reference'] ) ) {
			if ( ! is_array( $input['paths'] ) || ! array_is_list( $input['paths'] ) || 1 > count( $input['paths'] ) || 1000 < count( $input['paths'] ) || ! self::vwv_text( $input['caller_reference'], 128 ) || '' === $input['caller_reference'] ) {
				return self::vwv_error( 'response' );
			}
			$expected_paths = array();
			foreach ( array_unique( $input['paths'], SORT_REGULAR ) as $expected_path ) {
				if ( ! is_string( $expected_path ) || ! str_starts_with( $expected_path, '/' ) || ! self::vwv_key( substr( $expected_path, 1 ), $prefix, false ) ) {
					return self::vwv_error( 'response' );
				}
				$expected_paths[] = '/' . self::vwv_encode_path( substr( $expected_path, 1 ) );
			}
			$batch = $xml->{'InvalidationBatch'};
			if ( (string) $batch->{'CallerReference'} !== $input['caller_reference'] || (string) count( $expected_paths ) !== (string) $batch->{'Paths'}->{'Quantity'} || count( $batch->{'Paths'}->{'Items'}->{'Path'} ) !== count( $expected_paths ) || array_map( 'strval', iterator_to_array( $batch->{'Paths'}->{'Items'}->{'Path'}, false ) ) !== $expected_paths ) {
				return self::vwv_error( 'response' );
			}
		}
		return array(
			'invalidation_id'     => (string) $xml->{'Id'},
			'status'              => (string) $xml->{'Status'},
			'revokes_signed_urls' => false,
		);
	}

	/**
	 * Creates an RSA/SHA-256 canned-policy URL for a configured CloudFront host.
	 *
	 * @since 1.0.0
	 * @param array  $input Object key and optional integer TTL, default 300 seconds.
	 * @param array  $config CloudFront domain, public key ID and private PEM key.
	 * @param string $prefix Validated connection root prefix.
	 * @return array|WP_Error Signed reusable URL metadata or setup failure.
	 */
	private static function vwv_cloudfront_sign( array $input, array $config, string $prefix ): array|WP_Error {
		$host   = $config['domain'] ?? null;
		$key_id = $config['public_key_id'] ?? null;
		$pem    = $config['private_key'] ?? null;
		$key    = $input['key'] ?? null;
		$ttl    = $input['ttl'] ?? 300;
		if ( ! is_string( $host ) || ! preg_match( '/^d[a-z0-9]{5,62}\.cloudfront\.net$/D', $host ) || ! is_string( $key_id ) || ! preg_match( '/^[A-Z0-9]{3,128}$/D', $key_id ) || ! is_string( $pem ) || 32768 < strlen( $pem ) || ! self::vwv_key( $key, $prefix, false ) || ! is_int( $ttl ) || 1 > $ttl || 604800 < $ttl ) {
			return self::vwv_error( 'setup' );
		}
		if ( ! function_exists( 'openssl_pkey_get_private' ) || ! function_exists( 'openssl_sign' ) || ! function_exists( 'sodium_bin2base64' ) ) {
			return self::vwv_error( 'dependency' );
		}
		$private = openssl_pkey_get_private( $pem );
		if ( false === $private ) {
			return self::vwv_error( 'setup' );
		}
		$details = openssl_pkey_get_details( $private );
		if ( false === $details || OPENSSL_KEYTYPE_RSA !== $details['type'] || 2048 !== $details['bits'] ) {
			return self::vwv_error( 'unsupported' );
		}
		$resource  = 'https://' . $host . '/' . self::vwv_encode_path( $key );
		$expires   = time() + $ttl;
		$policy    = wp_json_encode(
			array(
				'Statement' => array(
					array(
						'Resource'  => $resource,
						'Condition' => array( 'DateLessThan' => array( 'AWS:EpochTime' => $expires ) ),
					),
				),
			),
			JSON_UNESCAPED_SLASHES
		);
		$signature = '';
		if ( ! is_string( $policy ) || ! openssl_sign( $policy, $signature, $private, OPENSSL_ALGO_SHA256 ) ) {
			return self::vwv_error( 'signing' );
		}
		$encoded = strtr(
			sodium_bin2base64( $signature, SODIUM_BASE64_VARIANT_ORIGINAL ),
			array(
				'+' => '-',
				'=' => '_',
				'/' => '~',
			)
		);
		return array(
			'url'        => $resource . '?Expires=' . $expires . '&Signature=' . $encoded . '&Key-Pair-Id=' . $key_id . '&Hash-Algorithm=SHA256',
			'expires_at' => $expires,
			'reusable'   => true,
		);
	}

	/**
	 * Parses bounded XML without external entities, DTDs or global error leakage.
	 *
	 * @since 1.0.0
	 * @param string $body Bounded XML response bytes.
	 * @return SimpleXMLElement|WP_Error Parsed document or redacted failure.
	 */
	private static function vwv_xml( string $body ): SimpleXMLElement|WP_Error {
		if ( ! function_exists( 'simplexml_load_string' ) || '' === $body || 2097152 < strlen( $body ) || str_contains( $body, "\0" ) || 1 !== preg_match( '//u', $body ) || preg_match( '/<!\s*(?:DOCTYPE|ENTITY)/i', $body ) ) {
			return self::vwv_error( 'response' );
		}
		$previous = libxml_use_internal_errors( true );
		try {
			$xml = simplexml_load_string( $body, 'SimpleXMLElement', LIBXML_NONET );
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		}
		return false === $xml ? self::vwv_error( 'response' ) : $xml;
	}

	/**
	 * Validates a bounded control-free UTF-8 string without changing its bytes.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate internal scalar.
	 * @param int   $maximum Maximum byte length.
	 * @return bool Whether the exact string is acceptable.
	 */
	private static function vwv_text( mixed $value, int $maximum ): bool {
		return is_string( $value ) && $maximum >= strlen( $value ) && 1 === preg_match( '//u', $value ) && ! preg_match( '/[\x00-\x1f\x7f]/', $value );
	}

	/**
	 * Enforces a literal bucket-prefix scope and rejects normalized path aliases.
	 *
	 * @since 1.0.0
	 * @param mixed  $key Unencoded key or listing prefix.
	 * @param string $prefix Literal configured root prefix.
	 * @param bool   $allow_empty Whether an empty bucket-root prefix is allowed.
	 * @return bool Whether the key remains within the exact configured root.
	 */
	private static function vwv_key( mixed $key, string $prefix, bool $allow_empty ): bool {
		return self::vwv_text( $key, 1024 ) && ( $allow_empty || '' !== $key ) && str_starts_with( $key, $prefix ) && ! str_starts_with( $key, '/' ) && ! str_contains( $key, '\\' ) && ! str_contains( $key, '//' ) && ! preg_match( '~(?:^|/)\.{1,2}(?:/|$)~', $key );
	}

	/**
	 * Encodes object-key segments once while preserving literal separators.
	 *
	 * @since 1.0.0
	 * @param string $key Validated unencoded key.
	 * @return string RFC 3986 encoded path with original slash boundaries.
	 */
	private static function vwv_encode_path( string $key ): string {
		return implode( '/', array_map( 'rawurlencode', explode( '/', $key ) ) );
	}

	/**
	 * Escapes text within an internally constructed provider XML document.
	 *
	 * @since 1.0.0
	 * @param string $value Validated text value.
	 * @return string XML-safe text, without presentation escaping storage data.
	 */
	private static function vwv_xml_text( string $value ): string {
		return htmlspecialchars( $value, ENT_XML1 | ENT_QUOTES, 'UTF-8' );
	}

	/**
	 * Builds a customer-safe error with machine-readable recovery information.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable internal reason without provider response text.
	 * @param array  $data Optional safe status/retry fields, default empty.
	 * @return WP_Error Redacted failure that always preserves local copies.
	 */
	private static function vwv_error( string $reason, array $data = array() ): WP_Error {
		$message = match ( $reason ) {
			'disabled' => __( 'This storage integration is disabled.', 'vaultweave' ),
			'setup' => __( 'Complete the private storage connection settings.', 'vaultweave' ),
			'reconnect' => __( 'Reconnect private storage or check its permissions.', 'vaultweave' ),
			'scope' => __( 'The requested object is outside the configured storage scope.', 'vaultweave' ),
			'conflict' => __( 'The remote object already exists or changed. Keep the local copy and reconcile it.', 'vaultweave' ),
			'region' => __( 'Check the configured storage region. Redirected credentials were not sent.', 'vaultweave' ),
			'missing' => __( 'The private remote object is unavailable.', 'vaultweave' ),
			'size' => __( 'The transfer exceeds the bounded request size. Use controlled parts.', 'vaultweave' ),
			'integrity' => __( 'The received bytes could not be verified. Keep the accepted local copy.', 'vaultweave' ),
			'range' => __( 'The private byte range could not be validated.', 'vaultweave' ),
			'unsupported' => __( 'This storage provider does not support the requested capability.', 'vaultweave' ),
			'dependency' => __( 'The required local signing extension is unavailable.', 'vaultweave' ),
			default => __( 'The private storage operation failed. The local copy is retained.', 'vaultweave' ),
		};
		return new WP_Error(
			'vwv_storage_' . $reason,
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
	/**
	 * Build a safe attachment header from the verified native member name.
	 *
	 * @param mixed $name Native member filename.
	 * @return string|WP_Error Valid attachment header or typed input error.
	 */
	private static function vwv_attachment( mixed $name ): string|WP_Error {
		if ( ! is_string( $name ) || '' === $name || 255 < strlen( $name ) || 1 !== preg_match( '//u', $name ) || preg_match( '/[\x00-\x1f\x7f]/', $name ) ) {
			return self::vwv_error( 'input' );
		}
		$fallback = preg_replace( '/[^\x20-\x7E]|["\\\\]/', '_', $name );
		return 'attachment; filename="' . $fallback . '"; filename*=UTF-8\'\'' . rawurlencode( $name );
	}

	/**
	 * Read a bounded fixed CloudFront resource through the existing signer.
	 *
	 * @param string $path Fixed typed CloudFront API path.
	 * @param array  $connection Existing private AWS signing connection.
	 * @return array|WP_Error Parsed XML and response identity, never credentials.
	 */
	private static function vwv_cloudfront_read( string $path, array $connection ): array|WP_Error {
		if ( ! preg_match( '~^/2020-05-31/(?:distribution|key-group|public-key|cache-policy)/[A-Za-z0-9-]{3,128}$~D', $path ) ) {
			return self::vwv_error( 'scope' );
		}
		$response = self::vwv_send( 'GET', $path, array(), array(), '', $connection, 2097152 );
		if ( is_wp_error( $response ) || 200 !== $response['status'] ) {
			return is_wp_error( $response ) ? $response : self::vwv_error( 'response' );
		}
		$xml = self::vwv_xml( $response['body'] );
		return is_wp_error( $xml ) ? $xml : array(
			'xml'  => $xml,
			'etag' => $response['headers']['etag'] ?? '',
		);
	}

	/**
	 * Verify the current native distribution, exact origin and trusted key.
	 *
	 * @param array $input Trusted acknowledged object and fixed origin descriptor.
	 * @param array $config Existing private CloudFront configuration.
	 * @param array $connection Existing AWS fixed-host signer.
	 * @return array|WP_Error Current relationship proof or controlled fallback.
	 */
	private static function vwv_cloudfront_origin( array $input, array $config, array $connection ): array|WP_Error {
		$origin = $input['origin'] ?? null;
		$key    = $input['key'] ?? null;
		$domain = $config['domain'] ?? '';
		if ( isset( $input['version_id'] ) || ! is_array( $origin ) || array_keys( $origin ) !== array( 'provider', 'host', 'path', 'prefix' ) || ( $origin['provider'] ?? null ) !== ( $config['origin_provider'] ?? null ) || ! in_array( $origin['provider'], array( 's3', 'r2', 'wasabi', 'digitalocean' ), true ) || ! is_string( $origin['host'] ) || ! preg_match( '/^[a-z0-9.-]+$/D', $origin['host'] ) || ! preg_match( '~^/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$~D', $origin['path'] ) || ! self::vwv_key( $key, $origin['prefix'], false ) || ! is_string( $domain ) || ! preg_match( '/^d[a-z0-9]{5,62}\.cloudfront\.net$/D', $domain ) ) {
			return self::vwv_error( 'origin' );
		}
		$host_ok = match ( $origin['provider'] ) {
			's3' => 1 === preg_match( '/^s3\.[a-z0-9-]+\.amazonaws\.com$/D', $origin['host'] ),
			'r2' => 1 === preg_match( '/^[a-f0-9]{32}(?:\.(?:eu|fedramp|us))?\.r2\.cloudflarestorage\.com$/D', $origin['host'] ),
			'wasabi' => 1 === preg_match( '/^s3(?:\.[a-z0-9-]+)?\.wasabisys\.com$/D', $origin['host'] ),
			'digitalocean' => 1 === preg_match( '/^[a-z0-9]+\.digitaloceanspaces\.com$/D', $origin['host'] ),
		};
		if ( ! $host_ok ) {
			return self::vwv_error( 'origin' );
		}
		$path = '/2020-05-31/distribution/' . $config['distribution_id'];
		$read = self::vwv_cloudfront_read( $path, $connection );
		if ( is_wp_error( $read ) || 'Distribution' !== $read['xml']->getName() || 'Deployed' !== (string) $read['xml']->{'Status'} || (string) $read['xml']->{'Id'} !== $config['distribution_id'] || (string) $read['xml']->{'DomainName'} !== $domain || 'true' !== (string) $read['xml']->{'DistributionConfig'}->{'Enabled'} || '' === $read['etag'] ) {
			return self::vwv_error( 'origin_distribution' );
		}
		$distribution = $read['xml']->{'DistributionConfig'};
		if ( '' !== (string) $distribution->{'ContinuousDeploymentPolicyId'} || '' !== (string) $distribution->{'ConnectionFunctionAssociation'}->{'Id'} || 'true' === (string) $distribution->{'Staging'} ) {
			return self::vwv_error( 'origin_distribution' );
		}
		$behavior = self::vwv_cloudfront_behavior( $distribution, $key );
		if ( is_wp_error( $behavior ) || 'true' !== (string) $behavior->{'TrustedKeyGroups'}->{'Enabled'} || ! self::vwv_cloudfront_count( $behavior->{'AllowedMethods'}, 'Method', 7 ) || ! in_array( 'GET', array_map( 'strval', iterator_to_array( $behavior->{'AllowedMethods'}->{'Items'}->{'Method'}, false ) ), true ) || ! in_array( 'HEAD', array_map( 'strval', iterator_to_array( $behavior->{'AllowedMethods'}->{'Items'}->{'Method'}, false ) ), true ) || ! in_array( (string) $behavior->{'ViewerProtocolPolicy'}, array( 'https-only', 'redirect-to-https' ), true ) || ! self::vwv_cloudfront_count( $behavior->{'LambdaFunctionAssociations'}, 'LambdaFunctionAssociation', 100 ) || '0' !== (string) $behavior->{'LambdaFunctionAssociations'}->{'Quantity'} || ! self::vwv_cloudfront_count( $behavior->{'FunctionAssociations'}, 'FunctionAssociation', 100 ) || '0' !== (string) $behavior->{'FunctionAssociations'}->{'Quantity'} || '' !== (string) $behavior->{'ResponseHeadersPolicyId'} ) {
			return self::vwv_error( 'origin_behavior' );
		}
		if ( '' !== (string) $behavior->{'CachePolicyId'} ) {
			$cache = self::vwv_cloudfront_read( '/2020-05-31/cache-policy/' . (string) $behavior->{'CachePolicyId'}, $connection );
			if ( is_wp_error( $cache ) || 'CachePolicy' !== $cache['xml']->getName() || (string) $cache['xml']->{'Id'} !== (string) $behavior->{'CachePolicyId'} || '0' !== (string) $cache['xml']->{'CachePolicyConfig'}->{'MinTTL'} ) {
				return self::vwv_error( 'origin_cache' );
			}
		} elseif ( '0' !== (string) $behavior->{'MinTTL'} ) {
			return self::vwv_error( 'origin_cache' );
		}
		$matched        = false;
		$private_origin = $origin;
		$matches        = 0;
		if ( ! self::vwv_cloudfront_count( $distribution->{'Origins'}, 'Origin', 100 ) ) {
			return self::vwv_error( 'origin_capacity' );
		}
		foreach ( $distribution->{'Origins'}->{'Items'}->{'Origin'} as $item ) {
			if ( (string) $item->{'Id'} !== (string) $behavior->{'TargetOriginId'} ) {
				continue;
			}
			++$matches;
			$origin_host = (string) $item->{'DomainName'};
			$origin_path = (string) $item->{'OriginPath'};
			$bucket_host = substr( $origin['path'], 1 ) . '.' . $origin['host'];
			$matched     = ( $origin_host === $origin['host'] && $origin_path === $origin['path'] ) || ( $origin_host === $bucket_host && '' === $origin_path );
			if ( isset( $item->{'CustomOriginConfig'} ) && 'https-only' !== (string) $item->{'CustomOriginConfig'}->{'OriginProtocolPolicy'} ) {
				$matched = false;
			}
			if ( $matched ) {
				$private_origin['host'] = $origin_host;
				$private_origin['path'] = $origin_path;
			}
		}
		if ( 1 !== $matches || ! $matched || is_wp_error( self::vwv_cloudfront_key( $behavior, $read['xml']->{'ActiveTrustedKeyGroups'}, $config, $connection ) ) || is_wp_error( self::vwv_origin_private( $origin, $input ) ) || ( $private_origin !== $origin && is_wp_error( self::vwv_origin_private( $private_origin, $input ) ) ) ) {
			return self::vwv_error( 'origin_relationship' );
		}
		$fresh = self::vwv_cloudfront_read( $path, $connection );
		if ( is_wp_error( $fresh ) || $fresh['etag'] !== $read['etag'] ) {
			return self::vwv_error( 'origin_changed' );
		}
		return array(
			'verified'          => true,
			'distribution_etag' => $read['etag'],
			'origin_sha256'     => hash( 'sha256', wp_json_encode( $origin ) ),
			'key_id'            => $config['public_key_id'],
		);
	}

	/**
	 * Select the actual ordered path behavior without interpreting executable code.
	 *
	 * @param SimpleXMLElement $distribution Actual distribution configuration.
	 * @param string           $key Exact raw object key.
	 * @return SimpleXMLElement|WP_Error Effective behavior or unsupported relation.
	 */
	private static function vwv_cloudfront_behavior( SimpleXMLElement $distribution, string $key ): SimpleXMLElement|WP_Error {
		if ( ! self::vwv_cloudfront_count( $distribution->{'CacheBehaviors'}, 'CacheBehavior', 100 ) ) {
			return self::vwv_error( 'origin_capacity' );
		}
		$behaviors = isset( $distribution->{'CacheBehaviors'}->{'Items'} ) ? $distribution->{'CacheBehaviors'}->{'Items'}->{'CacheBehavior'} : array();
		foreach ( $behaviors as $behavior ) {
			$pattern = (string) $behavior->{'PathPattern'};
			if ( '' === $pattern || 255 < strlen( $pattern ) || preg_match( '/[\x00-\x1f\x7f]/', $pattern ) ) {
				return self::vwv_error( 'origin_behavior' );
			}
			$regex = str_replace( array( '\*', '\?' ), array( '.*', '.' ), preg_quote( ltrim( $pattern, '/' ), '~' ) );
			if ( preg_match( '~^' . $regex . '$~D', $key ) ) {
				return $behavior;
			}
		}
		return isset( $distribution->{'DefaultCacheBehavior'} ) ? $distribution->{'DefaultCacheBehavior'} : self::vwv_error( 'origin_behavior' );
	}

	/**
	 * Match the actual trusted key group and configured private/public key pair.
	 *
	 * @param SimpleXMLElement $behavior Actual matched cache behavior.
	 * @param SimpleXMLElement $active Actual deployed active key groups.
	 * @param array            $config Existing private signing configuration.
	 * @param array            $connection Existing AWS connection.
	 * @return true|WP_Error Actual trusted key match or fallback reason.
	 */
	private static function vwv_cloudfront_key( SimpleXMLElement $behavior, SimpleXMLElement $active, array $config, array $connection ): true|WP_Error {
		$trusted = false;
		if ( ! self::vwv_cloudfront_count( $behavior->{'TrustedKeyGroups'}, 'KeyGroup', 100 ) || 'true' !== (string) $active->{'Enabled'} || ! self::vwv_cloudfront_count( $active, 'KeyGroup', 100 ) || ! function_exists( 'openssl_pkey_get_private' ) || ! function_exists( 'openssl_pkey_get_public' ) || ! function_exists( 'openssl_pkey_get_details' ) ) {
			return self::vwv_error( 'origin_key' );
		}
		$active_groups = array();
		foreach ( $active->{'Items'}->{'KeyGroup'} as $active_group ) {
			if ( ! self::vwv_cloudfront_count( $active_group->{'KeyPairIds'}, 'KeyPairId', 100 ) ) {
				return self::vwv_error( 'origin_key' );
			}
			foreach ( $active_group->{'KeyPairIds'}->{'Items'}->{'KeyPairId'} as $pair_id ) {
				if ( (string) $pair_id === $config['public_key_id'] ) {
					$active_groups[] = (string) $active_group->{'KeyGroupId'};
				}
			}
		}
		foreach ( $behavior->{'TrustedKeyGroups'}->{'Items'}->{'KeyGroup'} as $group_id ) {
			$group = self::vwv_cloudfront_read( '/2020-05-31/key-group/' . (string) $group_id, $connection );
			if ( is_wp_error( $group ) || 'KeyGroup' !== $group['xml']->getName() || (string) $group['xml']->{'Id'} !== (string) $group_id || ! isset( $group['xml']->{'KeyGroupConfig'}->{'Items'}->{'PublicKey'} ) || 100 < count( $group['xml']->{'KeyGroupConfig'}->{'Items'}->{'PublicKey'} ) ) {
				return self::vwv_error( 'origin_key' );
			}
			foreach ( $group['xml']->{'KeyGroupConfig'}->{'Items'}->{'PublicKey'} as $public_id ) {
				$trusted = $trusted || ( (string) $public_id === $config['public_key_id'] && in_array( (string) $group_id, $active_groups, true ) );
			}
		}
		$public = self::vwv_cloudfront_read( '/2020-05-31/public-key/' . $config['public_key_id'], $connection );
		if ( ! $trusted || is_wp_error( $public ) || 'PublicKey' !== $public['xml']->getName() || (string) $public['xml']->{'Id'} !== $config['public_key_id'] || ! is_string( $config['private_key'] ?? null ) ) {
			return self::vwv_error( 'origin_key' );
		}
		$private_key = openssl_pkey_get_private( $config['private_key'] );
		$public_key  = openssl_pkey_get_public( (string) $public['xml']->{'PublicKeyConfig'}->{'EncodedKey'} );
		if ( false === $private_key || false === $public_key ) {
			return self::vwv_error( 'origin_key' );
		}
		$private_details = openssl_pkey_get_details( $private_key );
		$public_details  = openssl_pkey_get_details( $public_key );
		return is_array( $private_details ) && is_array( $public_details ) && ( $private_details['key'] ?? null ) === ( $public_details['key'] ?? null ) ? true : self::vwv_error( 'origin_key' );
	}

	/**
	 * Verify exact known object denial without signed headers or redirects.
	 *
	 * @param array $origin Fixed server-derived origin descriptor.
	 * @param array $input Exact acknowledged object selector.
	 * @return true|WP_Error Both methods deny the actual private object.
	 */
	private static function vwv_origin_private( array $origin, array $input ): true|WP_Error {
		$url = 'https://' . $origin['host'] . $origin['path'] . '/' . self::vwv_encode_path( $input['key'] );
		if ( isset( $input['version_id'] ) ) {
			if ( ! self::vwv_text( $input['version_id'], 2048 ) || '' === $input['version_id'] ) {
				return self::vwv_error( 'origin' );
			}
			$url .= '?versionId=' . rawurlencode( $input['version_id'] );
		}
		foreach ( array( 'GET', 'HEAD' ) as $method ) {
			$response = wp_safe_remote_request(
				$url,
				array(
					'method'              => $method,
					'headers'             => array( 'range' => 'bytes=0-0' ),
					'timeout'             => 10,
					'redirection'         => 0,
					'sslverify'           => true,
					'cookies'             => array(),
					'limit_response_size' => 1,
					'decompress'          => false,
				)
			);
			if ( is_wp_error( $response ) || ! in_array( wp_remote_retrieve_response_code( $response ), array( 403, 404 ), true ) ) {
				return self::vwv_error( 'origin_public_or_unknown' );
			}
		}
		return true;
	}

	/**
	 * Match a bounded CloudFront XML list to its explicit quantity.
	 *
	 * @param SimpleXMLElement $collection Provider list.
	 * @param string           $item Native item element.
	 * @param int              $maximum Accepted item ceiling.
	 * @return bool
	 */
	private static function vwv_cloudfront_count( SimpleXMLElement $collection, string $item, int $maximum ): bool {
		$quantity = (string) $collection->{'Quantity'};
		if ( ! isset( $collection->{'Quantity'} ) || 1 !== count( $collection->{'Quantity'} ) || 1 !== preg_match( '/^(?:0|[1-9][0-9]{0,2})$/D', $quantity ) || $maximum < (int) $quantity ) {
			return false;
		}
		if ( ! isset( $collection->{'Items'} ) ) {
			return '0' === $quantity;
		}
		if ( 1 !== count( $collection->{'Items'} ) ) {
			return false;
		}
		$count = isset( $collection->{'Items'}->{$item} ) ? count( $collection->{'Items'}->{$item} ) : 0;
		return $count === (int) $quantity && count( $collection->{'Items'}->children() ) === $count;
	}
}
