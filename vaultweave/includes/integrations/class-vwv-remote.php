<?php
/**
 * Bound remote connections, authenticated secrets and private transfer receipts.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Uses the existing admission CAS without creating another permission engine.
 *
 * @since 1.0.0
 */
final class VWV_Remote {

	/**
	 * Returns only selected provider identities and editable connection fields.
	 *
	 * @since 1.0.0
	 * @return array Fixed provider definitions, never customer secrets.
	 */
	public static function vwv_providers(): array {
		$storage = array( 'bucket', 'region', 'prefix', 'whole_bucket', 'credentials_expire_at' );
		return array(
			's3'           => array(
				'name'   => 'Amazon S3',
				'fields' => $storage,
			),
			'r2'           => array(
				'name'   => 'Cloudflare R2',
				'fields' => array_merge( $storage, array( 'account_id', 'jurisdiction' ) ),
			),
			'wasabi'       => array(
				'name'   => 'Wasabi',
				'fields' => $storage,
			),
			'digitalocean' => array(
				'name'   => 'DigitalOcean Spaces',
				'fields' => $storage,
			),
			'cloudfront'   => array(
				'name'   => 'CloudFront',
				'fields' => array( 'domain', 'public_key_id', 'distribution_id', 'prefix', 'credentials_expire_at', 'origin_provider' ),
			),
			'drive'        => array(
				'name'   => 'Google Drive',
				'fields' => array( 'root_id', 'shared_drive_id', 'redirect_uri', 'webhook_url' ),
			),
			'dropbox'      => array(
				'name'   => 'Dropbox',
				'fields' => array( 'root_path', 'account_id', 'redirect_uri' ),
			),
			'onedrive'     => array(
				'name'   => 'Microsoft OneDrive',
				'fields' => array( 'root_id', 'drive_id', 'tenant', 'redirect_uri', 'webhook_url' ),
			),
			'box'          => array(
				'name'   => 'Box',
				'fields' => array( 'root_id', 'redirect_uri' ),
			),
			'github'       => array(
				'name'   => 'GitHub',
				'fields' => array( 'owner', 'repo', 'tag', 'release_id', 'public' ),
			),
		);
	}

	/**
	 * Returns authorized safe configuration without ciphertext, tokens or URLs.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe settings and current binding per provider.
	 */
	public static function vwv_settings(): array|WP_Error {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$result = array();
		foreach ( self::vwv_providers() as $provider => $definition ) {
			$connection = self::vwv_connection( $provider, false );
			if ( is_wp_error( $connection ) ) {
				return $connection;
			}
			$result[ $provider ] = self::vwv_public( $provider, $connection );
		}
		return $result;
	}

	/**
	 * Saves one explicit revision, preserving blank secrets and independent switches.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved connection.
	 * @param array  $patch Unslashed typed config; secrets nested under secrets.
	 * @param string $nonce Current administrator mutation nonce.
	 * @param int    $revision Expected configuration revision, zero for new config.
	 * @return array|WP_Error Safe saved configuration or conflict.
	 */
	public static function vwv_save( string $provider, array $patch, string $nonce, int $revision ): array|WP_Error {
		if ( ! self::vwv_admin( $provider, $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$connection = self::vwv_connection( $provider, false );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		if ( $revision !== $connection['revision'] || PHP_INT_MAX - 1 <= $revision ) {
			return self::vwv_error( 'stale' );
		}
		$config = self::vwv_config( $provider, $patch, $connection['config'] );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		$secret_patch = $patch['secrets'] ?? array();
		$clear        = $patch['clear_secrets'] ?? array();
		if ( ! is_array( $secret_patch ) || ! is_array( $clear ) || ! array_is_list( $clear ) ) {
			return self::vwv_error( 'input' );
		}
		$preserve_only = ! $config['enabled'] && empty( $clear ) && empty( array_filter( $secret_patch, static fn ( $value ) => '' !== $value ) );
		$secrets       = $preserve_only ? array() : self::vwv_open( $provider, 'credentials', $connection['secret'] );
		if ( is_wp_error( $secrets ) ) {
			return $secrets;
		}
		foreach ( $secret_patch as $name => $value ) {
			if ( ! in_array( $name, self::vwv_secret_names( $provider ), true ) || ! is_string( $value ) || 16384 < strlen( $value ) || str_contains( $value, "\0" ) ) {
				return self::vwv_error( 'input' );
			}
			if ( '' !== $value ) {
				$secrets[ $name ] = $value;
			}
		}
		foreach ( $clear as $name ) {
			if ( ! is_string( $name ) || ! in_array( $name, self::vwv_secret_names( $provider ), true ) ) {
				return self::vwv_error( 'input' );
			}
			unset( $secrets[ $name ] );
		}
		if ( ( in_array( 'access_token', $clear, true ) || in_array( 'refresh_token', $clear, true ) ) && '' === ( $secrets['access_token'] ?? '' ) && '' === ( $secrets['refresh_token'] ?? '' ) ) {
			unset( $secrets['expires_at'], $secrets['scope'] );
		}
		$watch      = $connection['watch'] ?? null;
		$watch_rows = self::vwv_watch_rows( $connection );
		if ( is_wp_error( $watch_rows ) ) {
			return $watch_rows;
		}
		$prior_config = $connection['config'];
		$next_config  = $config;
		unset( $prior_config['enabled'], $next_config['enabled'] );
		if ( ! empty( $watch_rows ) && ( $prior_config !== $next_config || ! empty( $clear ) || ! empty( array_filter( $secret_patch, static fn ( $value ) => '' !== $value ) ) ) ) {
			return self::vwv_error( 'watch_reconfigure' );
		}
		$sealed = $preserve_only ? $connection['secret'] : ( empty( $secrets ) ? '' : self::vwv_seal( $provider, 'credentials', $secrets ) );
		if ( is_wp_error( $sealed ) ) {
			return $sealed;
		}
		$root = self::vwv_root( $provider, $config );
		$next = array_merge(
			self::vwv_default(),
			array(
				'revision' => $revision + 1,
				'config'   => $config,
				'secret'   => $sealed,
				'root'     => $root,
				'auth'     => $connection['auth'] + 1,
				'subject'  => get_current_user_id(),
				'seen'     => $connection['seen'],
			)
		);
		if ( is_array( $watch ) ) {
			$next['watch'] = $watch;
		}
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $revision, $next, $connection, $watch ) {
				$current = $remote['providers'][ $provider ] ?? self::vwv_default();
				if ( $revision !== $current['revision'] || $connection['auth'] !== $current['auth'] || ( $current['watch'] ?? null ) !== $watch ) {
					return self::vwv_error( 'stale' );
				}
				$remote['providers'][ $provider ] = $next;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : self::vwv_public( $provider, $saved['providers'][ $provider ] );
	}

	/**
	 * Creates opaque administrator/session/root-bound one-use OAuth state and PKCE.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected OAuth provider.
	 * @param string $nonce Mutation nonce for this provider.
	 * @return array|WP_Error Official authorization URL, not a download grant.
	 */
	public static function vwv_authorize( string $provider, string $nonce ): array|WP_Error {
		if ( ! self::vwv_admin( $provider, $nonce ) || '' === wp_get_session_token() || ! in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 'box' ), true ) ) {
			return self::vwv_error( 'permission' );
		}
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		$config = self::vwv_credentials( $provider, $connection );
		if ( is_wp_error( $config ) || ! empty( self::vwv_missing( $provider, $config, true ) ) ) {
			return is_wp_error( $config ) ? $config : self::vwv_error( 'setup' );
		}
		$state    = bin2hex( random_bytes( 32 ) );
		$key      = hash( 'sha256', $state );
		$verifier = bin2hex( random_bytes( 32 ) );
		$input    = array( 'state' => $state );
		if ( 'box' !== $provider ) {
			$input['code_challenge'] = sodium_bin2base64( hash( 'sha256', $verifier, true ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		}
		$reply = self::vwv_adapter( $provider, 'authorize', $input, $config );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$sealed = self::vwv_seal( $provider, 'oauth:' . $key, array( 'verifier' => 'box' === $provider ? '' : $verifier ) );
		if ( is_wp_error( $sealed ) ) {
			return $sealed;
		}
		$entry = array(
			'user'     => get_current_user_id(),
			'session'  => hash( 'sha256', wp_get_session_token() ),
			'revision' => $connection['revision'],
			'root'     => $connection['root'],
			'expires'  => time() + 600,
			'secret'   => $sealed,
		);
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $key, $entry ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) ) {
					return $current;
				}
				foreach ( $current['oauth'] as $old_key => $old ) {
					if ( $old['expires'] < time() ) {
						unset( $current['oauth'][ $old_key ] );
					}
				}
				if ( 8 <= count( $current['oauth'] ) ) {
					return self::vwv_error( 'busy' );
				}
				$current['oauth'][ $key ]         = $entry;
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : $reply;
	}

	/**
	 * Consumes valid OAuth state before exchange and rejects stale token results.
	 *
	 * @since 1.0.0
	 * @param string $provider Intended provider, never callback-selected host.
	 * @param string $state Exact opaque authorization state.
	 * @param string $code Provider code received over the registered callback.
	 * @return array|WP_Error Safe connection state without returned tokens.
	 */
	public static function vwv_callback( string $provider, string $state, string $code ): array|WP_Error {
		if ( ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() || ! preg_match( '/^[a-f0-9]{64}$/D', $state ) || '' === $code || 4096 < strlen( $code ) ) {
			return self::vwv_error( 'state' );
		}
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		$key   = hash( 'sha256', $state );
		$entry = $connection['oauth'][ $key ] ?? null;
		if ( ! is_array( $entry ) || get_current_user_id() !== $entry['user'] || ! hash_equals( $entry['session'], hash( 'sha256', wp_get_session_token() ) ) || time() >= $entry['expires'] || $connection['revision'] !== $entry['revision'] || $connection['root'] !== $entry['root'] ) {
			return self::vwv_error( 'state' );
		}
		$claimed = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $key, $entry ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) || ( $current['oauth'][ $key ] ?? null ) !== $entry ) {
					return self::vwv_error( 'state' );
				}
				unset( $current['oauth'][ $key ] );
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		$payload = self::vwv_open( $provider, 'oauth:' . $key, $entry['secret'] );
		$config  = self::vwv_credentials( $provider, $connection );
		if ( is_wp_error( $payload ) || is_wp_error( $config ) ) {
			return self::vwv_error( 'secret' );
		}
		$input = array( 'code' => $code );
		if ( '' !== $payload['verifier'] ) {
			$input['code_verifier'] = $payload['verifier'];
		}
		$reply = self::vwv_adapter( $provider, 'exchange', $input, $config );
		return is_wp_error( $reply ) ? $reply : self::vwv_tokens( $provider, $connection, $reply );
	}

	/**
	 * Dispatches one internally authorized operation with explicit root/revision.
	 *
	 * This method grants no user access. Main must authorize its route/job caller.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $operation Selected adapter operation.
	 * @param array  $input Trusted operation values; opaque handle for continuations.
	 * @param array  $binding Expected revision and root from a server-owned job.
	 * @return array|WP_Error Internal data and bound handles, never a customer DTO.
	 */
	public static function vwv_request( string $provider, string $operation, array $input, array $binding ): array|WP_Error {
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) || ! self::vwv_bound( $connection, $binding ) ) {
			return is_wp_error( $connection ) ? $connection : self::vwv_error( 'stale' );
		}
		if ( in_array( $operation, array( 'authorize', 'exchange', 'refresh', 'webhook' ), true ) || ( 'sign' === $operation && 'provider_signed' !== $connection['config']['delivery'] ) ) {
			return self::vwv_error( 'operation' );
		}
		$writes = array( 'put', 'delete', 'upload_start', 'upload_part', 'upload_finish', 'upload_abort', 'multipart_start', 'multipart_part', 'multipart_complete', 'multipart_abort', 'invalidate' );
		if ( in_array( $operation, $writes, true ) && 'read_only' === $connection['config']['mode'] ) {
			return self::vwv_error( 'read_only' );
		}
		if ( isset( $input['body'] ) && ( ! is_string( $input['body'] ) || $connection['config']['max_bytes'] < strlen( $input['body'] ) ) ) {
			return self::vwv_error( 'size' );
		}
		if ( in_array( $operation, array( 'upload_part', 'upload_status', 'upload_finish', 'upload_abort', 'multipart_part', 'multipart_parts', 'multipart_complete', 'multipart_abort' ), true ) && ! isset( $input['handle'] ) ) {
			return self::vwv_error( 'handle' );
		}
		if ( in_array( $operation, array( 'upload_start', 'multipart_start' ), true ) && ( ! is_int( $input['total'] ?? null ) || 1 > $input['total'] || 17179869184 < $input['total'] || ( 'dropbox' === $provider && ! is_string( $input['path'] ?? null ) ) ) ) {
			return self::vwv_error( 'input' );
		}
		foreach ( array( 'cursor', 'session_url', 'session_id', 'upload_id', 'key_marker', 'version_marker', 'part_marker' ) as $name ) {
			if ( isset( $input[ $name ] ) ) {
				return self::vwv_error( 'handle' );
			}
		}
		if ( 'list' === $operation && ! isset( $input['handle'] ) ) {
			if ( in_array( $provider, array( 'drive', 'onedrive', 'box' ), true ) ) {
				$input['id'] = $input['id'] ?? ( $connection['config']['root_id'] ?? '' );
			} elseif ( 'dropbox' === $provider ) {
				$input['path'] = $input['path'] ?? ( $connection['config']['root_path'] ?? '' );
			}
		}
		$seed = $input;
		unset( $seed['body'], $seed['range'], $seed['handle'] );
		if ( isset( $input['handle'] ) ) {
			$payload = self::vwv_handle( $provider, $connection, $input['handle'] );
			if ( is_wp_error( $payload ) || ! in_array( $operation, $payload['operations'] ?? array(), true ) ) {
				return self::vwv_error( 'handle' );
			}
			foreach ( $payload['seed'] as $name => $value ) {
				if ( isset( $input[ $name ] ) && $input[ $name ] !== $value ) {
					return self::vwv_error( 'scope' );
				}
			}
			$input = array_merge( $payload['seed'], $input, $payload['private'] );
			$seed  = $payload['seed'];
		}
		unset( $input['handle'] );
		$config = self::vwv_credentials( $provider, $connection );
		if ( is_wp_error( $config ) || ! empty( self::vwv_missing( $provider, $config ) ) ) {
			return is_wp_error( $config ) ? $config : self::vwv_error( 'setup' );
		}
		if ( in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 'box' ), true ) && ( $config['expires_at'] ?? 0 ) <= time() + 60 ) {
			$refreshed = self::vwv_refresh( $provider, $connection, $config );
			if ( is_wp_error( $refreshed ) ) {
				return $refreshed;
			}
			$connection = $refreshed;
			$config     = self::vwv_credentials( $provider, $connection );
			if ( is_wp_error( $config ) ) {
				return $config;
			}
		}
		if ( 'changes' === $operation && in_array( $provider, array( 'drive', 'onedrive' ), true ) ) {
			$known = $binding['known_ids'] ?? array();
			if ( ! is_array( $known ) || ! array_is_list( $known ) || 10000 < count( $known ) ) {
				return self::vwv_error( 'input' );
			}
			foreach ( $known as $id ) {
				if ( ! is_string( $id ) || '' === $id || 256 < strlen( $id ) || preg_match( '/[\x00-\x1f\x7f]/', $id ) ) {
					return self::vwv_error( 'input' );
				}
			}
			$config['known_ids'] = array_values( array_unique( $known ) );
		}
		if ( 'github' === $provider && in_array( $operation, array( 'get', 'metadata', 'assets' ), true ) ) {
			$selected = self::vwv_github( $operation, $input, $config );
			if ( is_wp_error( $selected ) ) {
				return $selected;
			}
		}
		if ( isset( $input['watch_ticket'] ) ) {
			if ( 'watch_stop' !== $operation || ! is_string( $input['watch_ticket'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $input['watch_ticket'] ) ) {
				return self::vwv_error( 'input' );
			}
			$connection['_vwv_watch_ticket'] = $input['watch_ticket'];
			unset( $input['watch_ticket'] );
		}
		if ( in_array( $operation, array( 'watch', 'watch_renew', 'watch_stop' ), true ) ) {
			$watch = self::vwv_watch_prepare( $provider, $operation, $connection );
			if ( is_wp_error( $watch ) ) {
				return $watch;
			}
			$config['channel_token'] = $watch['token'];
			$input['channel_id']     = $watch['channel_id'];
			$input['resource_id']    = $watch['resource_id'];
		}
		$release_id = 0;
		if ( 'github' === $provider && 'release' === $operation && '' === ( $config['tag'] ?? '' ) ) {
			$release_id = $config['release_id'];
			if ( isset( $input['release_id'] ) && $release_id !== $input['release_id'] ) {
				return self::vwv_error( 'scope' );
			}
			$input['release_id'] = $release_id;
		}
		$reply = self::vwv_adapter( $provider, $operation, $input, $config );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		if ( 0 < $release_id && ( $reply['item']['id'] ?? null ) !== $release_id ) {
			return self::vwv_error( 'scope' );
		}
		$current = self::vwv_connection( $provider );
		if ( is_wp_error( $current ) || ! self::vwv_bound( $current, $binding ) ) {
			return self::vwv_error( 'stale' );
		}
		if ( isset( $watch ) ) {
			$accepted = self::vwv_watch_complete( $provider, $operation, $connection, $watch, $reply );
			if ( is_wp_error( $accepted ) ) {
				return $accepted;
			}
			unset( $reply['data']['clientState'], $reply['data']['token'] );
		}
		return self::vwv_result( $provider, $operation, $seed, $connection, $reply );
	}

	/**
	 * Starts a bounded assembly bridge after fetching actual scoped metadata.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected file provider.
	 * @param array  $source Exact remote ID/key/path/version and optional SHA256.
	 * @param array  $binding Authorized server-owned revision/root binding.
	 * @return array|WP_Error Opaque transfer and immutable metadata, no public URL.
	 */
	public static function vwv_begin_transfer( string $provider, array $source, array $binding ): array|WP_Error {
		$metadata = self::vwv_metadata( $provider, $source, $binding );
		if ( is_wp_error( $metadata ) ) {
			return $metadata;
		}
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) || ! self::vwv_bound( $connection, $binding ) ) {
			return self::vwv_error( 'stale' );
		}
		$expected = $source['expected_sha256'] ?? $metadata['sha256'];
		if ( ! is_string( $expected ) || ( '' !== $expected && ! preg_match( '/^[a-f0-9]{64}$/D', $expected ) ) ) {
			return self::vwv_error( 'input' );
		}
		unset( $source['expected_sha256'] );
		$payload = array(
			'kind'            => 'download',
			'seed'            => $source,
			'private'         => array(),
			'operations'      => array(),
			'size'            => $metadata['size'],
			'pin'             => $metadata['pin'],
			'expected_sha256' => $expected,
			'offset'          => 0,
			'last'            => array(),
			'receipt'         => array(),
		);
		$handle  = self::vwv_store_handle( $provider, $connection, $payload );
		return is_wp_error( $handle ) ? $handle : array(
			'handle'                    => $handle,
			'size'                      => $metadata['size'],
			'chunk_bytes'               => $connection['config']['max_bytes'],
			'expected_sha256'           => $expected,
			'binding'                   => $binding,
			'requires_private_assembly' => true,
		);
	}

	/**
	 * Returns one verified closed range without buffering the entire remote file.
	 *
	 * The caller writes a private partial and checks its actual assembled hash.
	 * No body from this internal method is a delivery permission or public grant.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param string $handle Opaque transfer handle.
	 * @param int    $offset Exact next offset, or the last acknowledged chunk retry.
	 * @param int    $length Positive bounded requested chunk length.
	 * @param array  $binding Authorized job's expected revision/root.
	 * @return array|WP_Error Verified bounded body, hash and conservative progress.
	 */
	public static function vwv_read_range( string $provider, string $handle, int $offset, int $length, array $binding ): array|WP_Error {
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) || ! self::vwv_bound( $connection, $binding ) ) {
			return self::vwv_error( 'stale' );
		}
		$payload = self::vwv_handle( $provider, $connection, $handle );
		if ( is_wp_error( $payload ) || 'download' !== ( $payload['kind'] ?? '' ) || ! empty( $payload['receipt'] ) || 0 > $offset || 1 > $length || $connection['config']['max_bytes'] < $length || $payload['size'] <= $offset ) {
			return self::vwv_error( 'range' );
		}
		$count = min( $length, $payload['size'] - $offset );
		$retry = ( $payload['last']['offset'] ?? -1 ) === $offset && ( $payload['last']['size'] ?? -1 ) === $count;
		if ( $offset !== $payload['offset'] && ! $retry ) {
			return self::vwv_error( 'range' );
		}
		$metadata = self::vwv_metadata( $provider, $payload['seed'], $binding );
		if ( is_wp_error( $metadata ) || $payload['pin'] !== $metadata['pin'] ) {
			return self::vwv_error( 'conflict' );
		}
		$input          = $payload['seed'];
		$input['range'] = 'bytes=' . $offset . '-' . ( $offset + $count - 1 );
		$reply          = self::vwv_request( $provider, 'get', $input, $binding );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$body     = $reply['data']['body'] ?? null;
		$metadata = self::vwv_metadata( $provider, $payload['seed'], $binding );
		if ( ! is_string( $body ) || strlen( $body ) !== $count || is_wp_error( $metadata ) || $payload['pin'] !== $metadata['pin'] ) {
			return self::vwv_error( 'integrity' );
		}
		$hash = hash( 'sha256', $body );
		if ( $retry && ! hash_equals( $payload['last']['sha256'], $hash ) ) {
			return self::vwv_error( 'integrity' );
		}
		$next           = $payload;
		$next['offset'] = max( $payload['offset'], $offset + $count );
		$next['last']   = array(
			'offset' => $offset,
			'size'   => $count,
			'sha256' => $hash,
		);
		$saved          = self::vwv_replace_handle( $provider, $connection, $handle, $next );
		return is_wp_error( $saved ) ? $saved : array(
			'body'                      => $body,
			'sha256'                    => $hash,
			'offset'                    => $offset,
			'next_offset'               => $next['offset'],
			'size'                      => $payload['size'],
			'complete'                  => $next['offset'] === $payload['size'],
			'requires_private_assembly' => true,
		);
	}

	/**
	 * Accepts a trusted assembler's actual file hash without publishing or granting.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param string $handle Opaque completed transfer handle.
	 * @param array  $local Actual local size and SHA256 from main's private assembler.
	 * @param array  $binding Authorized job revision/root.
	 * @return array|WP_Error Idempotent internal receipt, never a download URL.
	 */
	public static function vwv_commit_receipt( string $provider, string $handle, array $local, array $binding ): array|WP_Error {
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) || ! self::vwv_bound( $connection, $binding ) ) {
			return self::vwv_error( 'stale' );
		}
		$payload = self::vwv_handle( $provider, $connection, $handle );
		if ( is_wp_error( $payload ) || 'download' !== ( $payload['kind'] ?? '' ) || $payload['size'] !== $payload['offset'] || ( $local['size'] ?? null ) !== $payload['size'] || ! is_string( $local['sha256'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $local['sha256'] ) || ( '' !== $payload['expected_sha256'] && ! hash_equals( $payload['expected_sha256'], $local['sha256'] ) ) ) {
			return self::vwv_error( 'integrity' );
		}
		if ( ! empty( $payload['receipt'] ) ) {
			return $payload['receipt']['sha256'] === $local['sha256'] ? $payload['receipt'] : self::vwv_error( 'replay' );
		}
		$metadata = self::vwv_metadata( $provider, $payload['seed'], $binding );
		if ( is_wp_error( $metadata ) || $payload['pin'] !== $metadata['pin'] ) {
			return self::vwv_error( 'conflict' );
		}
		$receipt            = array(
			'receipt'                      => hash( 'sha256', $provider . ':' . $handle . ':' . $local['sha256'] ),
			'size'                         => $local['size'],
			'sha256'                       => $local['sha256'],
			'source_checksum_matched'      => '' !== $payload['expected_sha256'],
			'requires_private_publication' => true,
			'retained_local'               => true,
		);
		$payload['receipt'] = $receipt;
		$saved              = self::vwv_replace_handle( $provider, $connection, $handle, $payload );
		return is_wp_error( $saved ) ? $saved : $receipt;
	}

	/**
	 * Authenticates callback hints and atomically admits replay-safe sync receipts.
	 *
	 * Dropbox/Graph hints coalesce only until the acknowledged sync cursor changes.
	 * An accepted hint still requires authoritative scoped API reads and main's job.
	 *
	 * @since 1.0.0
	 * @param string $provider Intended configured provider.
	 * @param string $body Exact bounded callback body.
	 * @param array  $headers Lower-case exact provider headers.
	 * @return array|WP_Error Durable hint receipt without caller-supplied fetch URLs.
	 */
	public static function vwv_webhook( string $provider, string $body, array $headers ): array|WP_Error {
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		$config = self::vwv_credentials( $provider, $connection );
		if ( is_wp_error( $config ) || ! empty( self::vwv_missing( $provider, $config ) ) ) {
			return self::vwv_error( 'setup' );
		}
		$watch = array();
		if ( in_array( $provider, array( 'drive', 'onedrive' ), true ) ) {
			$rows = self::vwv_watch_rows( $connection );
			if ( is_wp_error( $rows ) ) {
				return $rows;
			}
			$id = $headers['x-goog-channel-id'] ?? '';
			if ( 'onedrive' === $provider ) {
				$notice = json_decode( $body, true );
				$id     = $notice['value'][0]['subscriptionId'] ?? '';
			}
			foreach ( $rows as $row ) {
				if ( is_string( $id ) && hash_equals( $row['channel_id'], $id ) ) {
					$watch = $row;
					break;
				}
			}
			if ( empty( $watch ) || time() >= $watch['expires'] ) {
				return self::vwv_error( 'reconnect' );
			}
			$secret = self::vwv_open( $provider, 'watch:' . $watch['ticket'], $watch['secret'] );
			if ( is_wp_error( $secret ) || ! is_string( $secret['token'] ?? null ) ) {
				return self::vwv_error( 'credential' );
			}
			$config['channel_token'] = $secret['token'];
			$config['channel_id']    = $watch['channel_id'];
			$config['resource_id']   = $watch['resource_id'];
		}
		$pending_resource = 'drive' === $provider && true === ( $watch['pending'] ?? false ) && 'sync' === ( $headers['x-goog-resource-state'] ?? '' ) ? ( $headers['x-goog-resource-id'] ?? '' ) : '';
		if ( is_string( $pending_resource ) && '' !== $pending_resource && '' === ( $config['resource_id'] ?? '' ) ) {
			$config['resource_id'] = $pending_resource;
		}
		$reply = self::vwv_adapter(
			$provider,
			'webhook',
			array(
				'body'    => $body,
				'headers' => $headers,
			),
			$config
		);
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$hint  = $reply['replay_key'] ?? ( $provider . ':' . $connection['revision'] . ':' . $connection['sync'] );
		$key   = hash( 'sha256', $hint );
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $key, $pending_resource, $watch ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) ) {
					return $current;
				}
				if ( isset( $current['seen'][ $key ] ) ) {
					return self::vwv_error( 'replay' );
				}
				if ( 1024 <= count( $current['seen'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				if ( ! empty( $watch ) ) {
					$rows = self::vwv_watch_rows( $current );
					if ( is_wp_error( $rows ) || ! in_array( $watch, $rows, true ) ) {
						return self::vwv_error( 'stale' );
					}
				}
				if ( '' !== $pending_resource ) {
					if ( ( $current['watch']['ticket'] ?? '' ) !== $watch['ticket'] || ( '' !== $watch['resource_id'] && $pending_resource !== $watch['resource_id'] ) ) {
						return self::vwv_error( 'state' );
					}
					$current['watch']['resource_id'] = $pending_resource;
				}
				$current['seen'][ $key ]          = time();
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'receipt'                        => $key,
			'provider'                       => $provider,
			'binding'                        => array(
				'revision' => $connection['revision'],
				'root'     => $connection['root'],
			),
			'requires_authoritative_refetch' => true,
			'requires_job'                   => true,
		);
	}

	/**
	 * Atomically advances only an actual bound change cursor after local acceptance.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected sync-capable provider.
	 * @param string $previous Previously accepted opaque cursor, empty initially.
	 * @param string $next Actual changes-result handle returned by this facade.
	 * @param array  $binding Authorized job revision/root.
	 * @return array|WP_Error Idempotent checkpoint, no file deletion or publication.
	 */
	public static function vwv_sync_receipt( string $provider, string $previous, string $next, array $binding ): array|WP_Error {
		$connection = self::vwv_connection( $provider );
		if ( is_wp_error( $connection ) || ! self::vwv_bound( $connection, $binding ) || ! in_array( $provider, array( 'drive', 'dropbox', 'onedrive' ), true ) ) {
			return self::vwv_error( 'stale' );
		}
		$payload = self::vwv_handle( $provider, $connection, $next );
		if ( is_wp_error( $payload ) || ! in_array( 'changes', $payload['operations'] ?? array(), true ) ) {
			return self::vwv_error( 'handle' );
		}
		$from  = '' === $previous ? '' : hash( 'sha256', $previous );
		$to    = hash( 'sha256', $next );
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $from, $to ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) || ( $current['sync'] !== $from && $current['sync'] !== $to ) ) {
					return self::vwv_error( 'stale' );
				}
				$current['sync']                  = $to;
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'receipt'         => hash( 'sha256', $provider . ':' . $from . ':' . $to ),
			'accepted_cursor' => $next,
			'retained_local'  => true,
		);
	}

	/**
	 * Normalizes a stable metadata pin without asserting an ETag is a content hash.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected file provider.
	 * @param array  $source Exact bound remote resource.
	 * @param array  $binding Authorized job binding.
	 * @return array|WP_Error Bounded size and stable generation fingerprint.
	 */
	private static function vwv_metadata( string $provider, array $source, array $binding ): array|WP_Error {
		$storage = in_array( $provider, array( 's3', 'r2', 'wasabi', 'digitalocean' ), true );
		$reply   = self::vwv_request( $provider, $storage ? 'head' : 'metadata', $source, $binding );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$item    = $reply['data']['item'] ?? array();
		$headers = $reply['data']['headers'] ?? array();
		$size    = $storage ? ( $headers['content-length'] ?? null ) : ( $item['size'] ?? null );
		if ( is_string( $size ) && preg_match( '/^\d{1,11}$/D', $size ) ) {
			$size = (int) $size;
		}
		$version = $storage ? ( $headers['x-amz-version-id'] ?? '' ) : ( $item['rev'] ?? $item['version'] ?? $item['file_version']['id'] ?? $item['updated_at'] ?? '' );
		$etag    = $storage ? ( $headers['etag'] ?? '' ) : ( $item['_etag'] ?? $item['eTag'] ?? $item['etag'] ?? '' );
		$digest  = $item['digest'] ?? '';
		$sha     = is_string( $digest ) && preg_match( '/^sha256:([a-f0-9]{64})$/D', $digest, $matches ) ? $matches[1] : '';
		if ( ! is_int( $size ) || 0 > $size || 17179869184 < $size || ( '' === (string) $version && '' === (string) $etag && '' === $sha ) ) {
			return self::vwv_error( 'unsupported_size_or_version' );
		}
		return array(
			'size'   => $size,
			'sha256' => $sha,
			'pin'    => hash( 'sha256', wp_json_encode( array( $size, $version, $etag, $sha ) ) ),
		);
	}

	/**
	 * Supplies explicit callback descriptors; main registers/parses actual routes.
	 *
	 * @since 1.0.0
	 * @return array Owned render/action/callback contracts without registering hooks.
	 */
	public static function vwv_hooks(): array {
		return array(
			'configuration' => array( 'callback' => array( self::class, 'vwv_render' ) ),
			'dashboard'     => array( 'callback' => array( self::class, 'vwv_render_warnings' ) ),
			'action'        => array(
				'action'   => 'vwv_remote_save',
				'callback' => array( self::class, 'vwv_action' ),
				'input'    => 'unslashed_request_array',
			),
			'oauth'         => array(
				'callback' => array( self::class, 'vwv_callback' ),
				'input'    => array( 'provider', 'state', 'code' ),
			),
			'webhook'       => array(
				'callback' => array( self::class, 'vwv_webhook' ),
				'input'    => array( 'provider', 'raw_body', 'lowercase_headers' ),
			),
		);
	}

	/**
	 * Validates browser form values before the typed mutation/authorization entry.
	 *
	 * Main's route wrapper unslashes once, supplies this array and handles redirects.
	 *
	 * @since 1.0.0
	 * @param array $request Unslashed request from main's registered action route.
	 * @return array|WP_Error Safe saved status or official authorization URL.
	 */
	public static function vwv_action( array $request ): array|WP_Error {
		$provider = $request['provider'] ?? '';
		$nonce    = $request['_wpnonce'] ?? '';
		if ( ! is_string( $provider ) || ! is_string( $nonce ) || ! self::vwv_admin( $provider, $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$command = $request['command'] ?? 'save';
		if ( 'authorize' === $command ) {
			return self::vwv_authorize( $provider, $nonce );
		}
		if ( 'dismiss' === $command ) {
			$user  = get_current_user_id();
			$saved = self::vwv_change(
				static function ( $remote ) use ( $provider, $user ) {
					$remote['dismissed'][ $user ][ $provider ] = ( $remote['providers'][ $provider ] ?? self::vwv_default() )['revision'];
					return $remote;
				}
			);
			return is_wp_error( $saved ) ? $saved : array( 'dismissed' => true );
		}
		if ( 'save' !== $command || ! is_array( $request['config'] ?? null ) || ! is_string( $request['revision'] ?? null ) || ! preg_match( '/^\d{1,15}$/D', $request['revision'] ) ) {
			return self::vwv_error( 'input' );
		}
		$patch = $request['config'];
		foreach ( array( 'enabled', 'allow_delete', 'public', 'whole_bucket' ) as $name ) {
			if ( array_key_exists( $name, $patch ) ) {
				if ( ! in_array( $patch[ $name ], array( '0', '1' ), true ) ) {
					return self::vwv_error( 'input' );
				}
				$patch[ $name ] = '1' === $patch[ $name ];
			}
		}
		foreach ( array( 'max_bytes', 'credentials_expire_at', 'release_id' ) as $name ) {
			if ( isset( $patch[ $name ] ) ) {
				if ( ! is_string( $patch[ $name ] ) || ! preg_match( '/^\d{1,15}$/D', $patch[ $name ] ) ) {
					return self::vwv_error( 'input' );
				}
				$patch[ $name ] = (int) $patch[ $name ];
			}
		}
		if ( isset( $request['secrets'] ) ) {
			$patch['secrets'] = $request['secrets'];
		}
		if ( isset( $request['clear_secrets'] ) ) {
			$patch['clear_secrets'] = $request['clear_secrets'];
		}
		return self::vwv_save( $provider, $patch, $nonce, (int) $request['revision'] );
	}

	/**
	 * Returns current dismissible setup warnings without making a service request.
	 *
	 * @since 1.0.0
	 * @return array Safe warning DTOs; empty for unauthorized or disabled surfaces.
	 */
	public static function vwv_warnings(): array {
		$settings = self::vwv_settings();
		$state    = self::vwv_state();
		if ( is_wp_error( $settings ) || is_wp_error( $state ) ) {
			return array();
		}
		$warnings = array();
		$user     = get_current_user_id();
		foreach ( $settings as $provider => $connection ) {
			if ( 'disabled' === $connection['status'] || ( $state['dismissed'][ $user ][ $provider ] ?? -1 ) === $connection['revision'] ) {
				continue;
			}
			/* translators: 1: remote provider name, 2: supported operation, 3: current setup status. */
			$message = sprintf( __( 'VaultWeave uses %1$s for %2$s. %3$s', 'vaultweave' ), self::vwv_providers()[ $provider ]['name'], self::vwv_provider_use( $provider ), self::vwv_readiness( $connection ) );
			if ( '' !== $connection['optional_setup'] ) {
				$message .= ' ' . $connection['optional_setup'];
			}
			$subject = $state['providers'][ $provider ]['subject'] ?? 0;
			if ( ! is_int( $subject ) || $subject < 1 || ! get_userdata( $subject ) || ! user_can( $subject, 'manage_vwv' ) ) {
				$message .= ' ' . __( 'Save this connection with a current file manager before using background operations.', 'vaultweave' );
			}
			$warnings[] = array(
				'provider'   => $provider,
				'revision'   => $connection['revision'],
				'message'    => $message,
				'status'     => $connection['status'],
				'validation' => 'DEFERRED-EXTERNAL-VALIDATION',
			);
		}
		return $warnings;
	}

	/**
	 * Renders useful persistent-dismissal controls for main's Dashboard hook.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_render_warnings(): void {
		foreach ( self::vwv_warnings() as $warning ) {
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html( $warning['message'] ) . '</p><p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations#vwv-remote-' . $warning['provider'] ) ) . '">' . esc_html__( 'Configure integrations', 'vaultweave' ) . '</a></p><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			self::vwv_form_identity( $warning['provider'], $warning['revision'] );
			echo '<button class="button" type="submit" name="command" value="dismiss">' . esc_html__( 'Dismiss this configuration warning', 'vaultweave' ) . '</button></form></div>';
		}
	}

	/**
	 * Renders genuine independent provider controls with blank preserved secrets.
	 *
	 * @since 1.0.0
	 * @param string $provider Optional selected provider, empty renders all.
	 * @return void
	 */
	public static function vwv_render( string $provider = '' ): void {
		$settings = self::vwv_settings();
		if ( is_wp_error( $settings ) ) {
			return;
		}
		foreach ( $settings as $key => $connection ) {
			if ( '' !== $provider && $provider !== $key ) {
				continue;
			}
			$definition = self::vwv_providers()[ $key ];
			$config     = $connection['config'];
			echo '<section class="vwv-remote-connection" id="vwv-remote-' . esc_attr( $key ) . '"><h3>' . esc_html( $definition['name'] ) . '</h3><p>' . esc_html( self::vwv_readiness( $connection ) ) . '</p>';
			$optional_setup = 'onedrive' === $key ? self::vwv_onedrive_setup( $config['webhook_url'] ?? '' ) : $connection['optional_setup'];
			if ( '' !== $optional_setup ) {
				echo '<p>' . esc_html( $optional_setup ) . '</p>';
			}
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			self::vwv_form_identity( $key, $connection['revision'] );
			self::vwv_control( $key, 'enabled', true === $config['enabled'], 'checkbox' );
			foreach ( $definition['fields'] as $field ) {
				if ( 'origin_provider' === $field ) {
					self::vwv_origin_control( $key, $config['origin_provider'] ?? '' );
					continue;
				}
				$type = in_array( $field, array( 'public', 'whole_bucket' ), true ) ? 'checkbox' : ( in_array( $field, array( 'release_id', 'credentials_expire_at' ), true ) ? 'number' : 'text' );
				self::vwv_control( $key, $field, $config[ $field ] ?? ( 'number' === $type ? 0 : '' ), $type );
			}
			foreach ( array(
				'mode'     => array( 'read_only', 'upload', 'bidirectional' ),
				'delivery' => array( 'controlled', 'provider_signed' ),
			) as $field => $choices ) {
				if ( 'mode' === $field && in_array( $key, array( 'box', 'github' ), true ) ) {
					$choices = array( 'read_only' );
				}
				if ( 'delivery' === $field && ! in_array( $key, array( 's3', 'r2', 'wasabi', 'digitalocean', 'cloudfront' ), true ) ) {
					$choices = array( 'controlled' );
				}
				echo '<p><label for="vwv-' . esc_attr( $key . '-' . $field ) . '">' . esc_html( self::vwv_label( $field ) ) . '</label> <select id="vwv-' . esc_attr( $key . '-' . $field ) . '" name="config[' . esc_attr( $field ) . ']">';
				foreach ( $choices as $choice ) {
					echo '<option value="' . esc_attr( $choice ) . '" ' . selected( $config[ $field ], $choice, false ) . '>' . esc_html( self::vwv_label( $choice ) ) . '</option>';
				}
				echo '</select></p>';
			}
			if ( in_array( $key, array( 's3', 'r2', 'wasabi', 'digitalocean', 'cloudfront' ), true ) ) {
				echo '<p>' . esc_html__( 'Reusable provider links last at most five minutes and can be shared by their holder. Access is checked when the link is issued; later sign-out or access changes do not revoke it. Unversioned copies can change if someone overwrites them outside VaultWeave. Requests that need continuing restrictions or accounting use controlled delivery. Missing or changed private-origin proof also keeps delivery controlled.', 'vaultweave' ) . '</p>';
			}
			self::vwv_control( $key, 'max_bytes', $config['max_bytes'], 'number' );
			self::vwv_control( $key, 'allow_delete', true === $config['allow_delete'], 'checkbox' );
			echo '<p>' . esc_html__( 'Blank secret fields retain saved credentials. Clearing a credential is explicit. Signed provider URLs are reusable and cannot enforce local one-use limits or immediate revocation.', 'vaultweave' ) . '</p>';
			foreach ( self::vwv_secret_names( $key ) as $field ) {
				$id = 'vwv-' . $key . '-secret-' . $field;
				echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html( self::vwv_label( $field ) ) . '</label> ';
				if ( 'private_key' === $field ) {
					echo '<textarea id="' . esc_attr( $id ) . '" autocomplete="off" rows="6" cols="64" name="secrets[' . esc_attr( $field ) . ']"></textarea>';
				} else {
					echo '<input id="' . esc_attr( $id ) . '" type="password" autocomplete="new-password" name="secrets[' . esc_attr( $field ) . ']" value="">';
				}
				echo '<label><input type="checkbox" name="clear_secrets[]" value="' . esc_attr( $field ) . '"> ' . esc_html__( 'Clear saved value', 'vaultweave' ) . '</label></p>';
			}
			echo '<button class="button button-primary" type="submit" name="command" value="save">' . esc_html__( 'Save connection', 'vaultweave' ) . '</button> ';
			if ( in_array( $key, array( 'drive', 'dropbox', 'onedrive', 'box' ), true ) ) {
				echo '<button class="button" type="submit" name="command" value="authorize">' . esc_html__( 'Connect saved application', 'vaultweave' ) . '</button>';
			}
			echo '</form></section>';
		}
	}

	/**
	 * Emits escaped common form fields with a real WordPress nonce.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param int    $revision Expected saved revision.
	 * @return void
	 */
	private static function vwv_form_identity( string $provider, int $revision ): void {
		echo '<input type="hidden" name="action" value="vwv_remote_save"><input type="hidden" name="provider" value="' . esc_attr( $provider ) . '"><input type="hidden" name="revision" value="' . esc_attr( (string) $revision ) . '">';
		wp_nonce_field( 'vwv_remote_' . $provider );
	}

	/**
	 * Renders a labeled nonsecret scalar control without inline scripts or styles.
	 *
	 * @since 1.0.0
	 * @param string          $provider Selected provider.
	 * @param string          $field Recognized setting key.
	 * @param string|int|bool $value Current safe value.
	 * @param string          $type Fixed text, number or checkbox type.
	 * @return void
	 */
	private static function vwv_control( string $provider, string $field, string|int|bool $value, string $type ): void {
		$id = 'vwv-' . $provider . '-' . $field;
		echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html( self::vwv_label( $field ) ) . '</label> ';
		if ( 'checkbox' === $type ) {
			echo '<input type="hidden" name="config[' . esc_attr( $field ) . ']" value="0"><input id="' . esc_attr( $id ) . '" type="checkbox" name="config[' . esc_attr( $field ) . ']" value="1" ' . checked( true === $value, true, false ) . '>';
		} else {
			echo '<input id="' . esc_attr( $id ) . '" type="' . esc_attr( $type ) . '" name="config[' . esc_attr( $field ) . ']" value="' . esc_attr( (string) $value ) . '">';
		}
		echo '</p>';
	}

	/**
	 * Names the supported operation for a provider's Dashboard warning.
	 *
	 * @since 1.0.0
	 * @param string $provider Registered provider.
	 * @return string Translated operation name.
	 */
	private static function vwv_provider_use( string $provider ): string {
		return match ( $provider ) {
			'cloudfront' => __( 'private edge delivery and cache refresh', 'vaultweave' ),
			'drive', 'dropbox', 'onedrive' => __( 'remote files and synchronization', 'vaultweave' ),
			'box'       => __( 'read-only remote files', 'vaultweave' ),
			'github'    => __( 'selected release assets', 'vaultweave' ),
			default     => __( 'private object storage', 'vaultweave' ),
		};
	}

	/**
	 * Describes only locally observable readiness for settings and Dashboard.
	 *
	 * @since 1.0.0
	 * @param array $connection Safe connection status and missing field identifiers.
	 * @return string Translated setup status.
	 */
	private static function vwv_readiness( array $connection ): string {
		if ( 'disabled' === $connection['status'] ) {
			return __( 'Off.', 'vaultweave' );
		}
		if ( 'configured_unverified' === $connection['status'] ) {
			return __( 'Configured. Live connection has not been verified.', 'vaultweave' );
		}
		if ( array( 'native_secret_storage' ) === $connection['missing'] ) {
			return __( 'Setup required. Check that PHP Sodium is available and saved credentials can be opened.', 'vaultweave' );
		}
		/* translators: %s: names of missing settings or setup steps. */
		return sprintf( __( 'Setup required. Complete the following: %s.', 'vaultweave' ), implode( wp_get_list_item_separator(), array_map( array( self::class, 'vwv_label' ), $connection['missing'] ) ) );
	}

	/**
	 * Describes missing setup specific to optional change notifications.
	 *
	 * @since 1.0.0
	 * @param string $provider Registered provider.
	 * @param array  $config Private internal configuration.
	 * @return string Safe setup guidance or an empty string.
	 */
	private static function vwv_optional_setup( string $provider, array $config ): string {
		$webhook = $config['webhook_url'] ?? '';
		return match ( $provider ) {
			'drive'    => ! self::vwv_https_webhook( $webhook ) ? __( 'Optional change notifications need a configured HTTPS webhook URL.', 'vaultweave' ) : '',
			'onedrive' => self::vwv_onedrive_setup( $webhook ),
			'github'   => 16 > strlen( $config['webhook_secret'] ?? '' ) ? __( 'Optional release webhooks need a matching signing secret of at least 16 bytes.', 'vaultweave' ) : '',
			default    => '',
		};
	}

	/**
	 * Checks the existing Drive HTTPS webhook URL shape without a request.
	 *
	 * @since 1.0.0
	 * @param string $url Saved webhook URL.
	 * @return bool Whether the locally required URL components are present.
	 */
	private static function vwv_https_webhook( string $url ): bool {
		$parts = wp_parse_url( $url );
		return is_array( $parts ) && 'https' === ( $parts['scheme'] ?? '' ) && isset( $parts['host'] ) && ! isset( $parts['user'] ) && ! isset( $parts['pass'] ) && ! isset( $parts['fragment'] );
	}

	/**
	 * Displays the exact OneDrive webhook URL when setup is incomplete.
	 *
	 * @since 1.0.0
	 * @param string $webhook Saved webhook URL.
	 * @return string Safe setup guidance or an empty string.
	 */
	private static function vwv_onedrive_setup( string $webhook ): string {
		$callback = rest_url( 'vaultweave/v1/remote/onedrive' );
		if ( 'https' !== wp_parse_url( $callback, PHP_URL_SCHEME ) ) {
			return __( 'Optional change notifications need the WordPress REST API to use HTTPS.', 'vaultweave' );
		}
		/* translators: %s: WordPress-generated HTTPS OneDrive webhook URL. */
		return $webhook !== $callback ? sprintf( __( 'Use %s as the webhook URL for optional OneDrive change notifications.', 'vaultweave' ), $callback ) : '';
	}

	/**
	 * Uses stable customer-facing labels with extraction-compatible source text.
	 *
	 * @since 1.0.0
	 * @param string $field Recognized field or choice.
	 * @return string Translatable English label.
	 */
	private static function vwv_label( string $field ): string {
		$labels = array(
			'enabled'               => __( 'Enable connection', 'vaultweave' ),
			'bucket'                => __( 'Bucket', 'vaultweave' ),
			'region'                => __( 'Region', 'vaultweave' ),
			'prefix'                => __( 'Folder prefix', 'vaultweave' ),
			'whole_bucket'          => __( 'Allow the entire bucket when the prefix is empty', 'vaultweave' ),
			'credentials_expire_at' => __( 'Temporary credential expiry (Unix time, zero when unused)', 'vaultweave' ),
			'account_id'            => __( 'Account ID', 'vaultweave' ),
			'jurisdiction'          => __( 'Jurisdiction', 'vaultweave' ),
			'domain'                => __( 'Assigned distribution domain', 'vaultweave' ),
			'public_key_id'         => __( 'Trusted public key ID', 'vaultweave' ),
			'origin_provider'       => __( 'Existing private storage origin', 'vaultweave' ),
			'distribution_id'       => __( 'Existing distribution ID', 'vaultweave' ),
			'root_id'               => __( 'Resolved root folder ID', 'vaultweave' ),
			'shared_drive_id'       => __( 'Shared drive ID', 'vaultweave' ),
			'redirect_uri'          => __( 'Registered OAuth callback URL', 'vaultweave' ),
			'webhook_url'           => __( 'Configured HTTPS webhook URL', 'vaultweave' ),
			'root_path'             => __( 'Root path (empty explicitly selects the app root)', 'vaultweave' ),
			'drive_id'              => __( 'Resolved drive ID', 'vaultweave' ),
			'tenant'                => __( 'Tenant or account type', 'vaultweave' ),
			'owner'                 => __( 'Repository owner', 'vaultweave' ),
			'repo'                  => __( 'Repository', 'vaultweave' ),
			'tag'                   => __( 'Selected release tag', 'vaultweave' ),
			'release_id'            => __( 'Selected release ID (zero when using a tag)', 'vaultweave' ),
			'public'                => __( 'Use public repository access without a token', 'vaultweave' ),
			'mode'                  => __( 'Sync direction', 'vaultweave' ),
			'delivery'              => __( 'Delivery control', 'vaultweave' ),
			'max_bytes'             => __( 'Maximum bytes per transfer chunk', 'vaultweave' ),
			'allow_delete'          => __( 'Allow explicitly requested remote file cleanup', 'vaultweave' ),
			'read_only'             => __( 'Read only', 'vaultweave' ),
			'upload'                => __( 'Upload without replacement', 'vaultweave' ),
			'bidirectional'         => __( 'Bidirectional with explicit replacement checks', 'vaultweave' ),
			'controlled'            => __( 'Controlled local proxy', 'vaultweave' ),
			'provider_signed'       => __( 'Reusable provider-signed access', 'vaultweave' ),
			'access_key'            => __( 'Access key', 'vaultweave' ),
			'secret_key'            => __( 'Secret key', 'vaultweave' ),
			'session_token'         => __( 'Temporary session token', 'vaultweave' ),
			'private_key'           => __( 'Trusted signing private key', 'vaultweave' ),
			'client_id'             => __( 'Customer application client ID', 'vaultweave' ),
			'client_secret'         => __( 'Customer application secret', 'vaultweave' ),
			'access_token'          => __( 'Private access token', 'vaultweave' ),
			'refresh_token'         => __( 'Private refresh token', 'vaultweave' ),
			'webhook_secret'        => __( 'Webhook signing secret', 'vaultweave' ),
			'channel_token'         => __( 'Private change-channel token', 'vaultweave' ),
			'client_state'          => __( 'Private subscription state', 'vaultweave' ),
			'authorization'         => __( 'Connect the saved application', 'vaultweave' ),
			'explicit_whole_bucket' => __( 'Folder prefix or explicit whole-bucket selection', 'vaultweave' ),
			'tag_or_release_id'     => __( 'Release tag or release ID', 'vaultweave' ),
		);
		return $labels[ $field ] ?? $field;
	}

	/**
	 * Replaces one handle only if its exact captured ciphertext still owns the slot.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $connection Captured connection and handle generation.
	 * @param string $handle Opaque existing handle.
	 * @param array  $payload New bounded private progress.
	 * @return true|WP_Error Accepted state or stale concurrent result.
	 */
	private static function vwv_replace_handle( string $provider, array $connection, string $handle, array $payload ): true|WP_Error {
		$key    = hash( 'sha256', $handle );
		$sealed = self::vwv_seal( $provider, 'handle:' . $key, $payload );
		if ( is_wp_error( $sealed ) ) {
			return $sealed;
		}
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $key, $sealed ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) || ! isset( $current['handles'][ $key ] ) || ( $connection['handles'][ $key ] ?? null ) !== $current['handles'][ $key ] ) {
					return self::vwv_error( 'stale' );
				}
				$current['handles'][ $key ]['secret']  = $sealed;
				$current['handles'][ $key ]['expires'] = time() + 3600;
				$remote['providers'][ $provider ]      = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : true;
	}

	/**
	 * Reads only the existing shared atomic state.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Valid remote namespace or safe failure.
	 */
	private static function vwv_state(): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$remote = $state['remote'] ?? array(
			'schema'    => 1,
			'providers' => array(),
			'dismissed' => array(),
		);
		return is_array( $remote ) && 1 === ( $remote['schema'] ?? null ) && is_array( $remote['providers'] ?? null ) && is_array( $remote['dismissed'] ?? null ) ? $remote : self::vwv_error( 'state' );
	}

	/**
	 * Changes the remote namespace through the established shared CAS.
	 *
	 * @since 1.0.0
	 * @param callable $callback Side-effect-free candidate transition.
	 * @return array|WP_Error Accepted remote namespace.
	 */
	private static function vwv_change( callable $callback ): array|WP_Error {
		$changed = VWV_Admission::vwv_change(
			static function ( $state ) use ( $callback ) {
				$remote = $state['remote'] ?? array(
					'schema'    => 1,
					'providers' => array(),
					'dismissed' => array(),
				);
				if ( ! is_array( $remote ) || 1 !== ( $remote['schema'] ?? null ) || ! is_array( $remote['providers'] ?? null ) || ! is_array( $remote['dismissed'] ?? null ) ) {
					return self::vwv_error( 'state' );
				}
				$next = $callback( $remote );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				$state['remote'] = $next;
				return $state;
			}
		);
		return is_wp_error( $changed ) ? $changed : $changed['remote'];
	}

	/**
	 * Supplies a disabled empty connection without initializing persistence.
	 *
	 * @since 1.0.0
	 * @return array New connection defaults.
	 */
	private static function vwv_default(): array {
		return array(
			'revision' => 0,
			'auth'     => 0,
			'root'     => '',
			'config'   => array(
				'enabled'      => false,
				'mode'         => 'read_only',
				'delivery'     => 'controlled',
				'max_bytes'    => 1048576,
				'allow_delete' => false,
			),
			'secret'   => '',
			'oauth'    => array(),
			'handles'  => array(),
			'seen'     => array(),
			'refresh'  => array(),
			'sync'     => '',
		);
	}

	/**
	 * Loads a structurally checked connection and honors disabled silence.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param bool   $enabled Whether active enablement is required, default true.
	 * @return array|WP_Error Internal encrypted connection.
	 */
	private static function vwv_connection( string $provider, bool $enabled = true ): array|WP_Error {
		if ( ! isset( self::vwv_providers()[ $provider ] ) ) {
			return self::vwv_error( 'provider' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$value = $state['providers'][ $provider ] ?? self::vwv_default();
		if ( ! is_array( $value ) || ! is_int( $value['revision'] ?? null ) || 0 > $value['revision'] || ! is_int( $value['auth'] ?? null ) || 0 > $value['auth'] || ! is_string( $value['root'] ?? null ) || ! is_string( $value['secret'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array( 'config', 'oauth', 'handles', 'seen', 'refresh' ) as $name ) {
			if ( ! is_array( $value[ $name ] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
		}
		$config = self::vwv_config( $provider, $value['config'], self::vwv_default()['config'] );
		if ( is_wp_error( $config ) || $config !== $value['config'] || ! is_string( $value['sync'] ?? null ) || ( 0 < $value['revision'] && ! hash_equals( self::vwv_root( $provider, $config ), $value['root'] ) ) ) {
			return self::vwv_error( 'state' );
		}
		return $enabled && true !== ( $value['config']['enabled'] ?? false ) ? self::vwv_error( 'disabled' ) : $value;
	}

	/**
	 * Validates an explicit job binding without coercing a stale revision.
	 *
	 * @since 1.0.0
	 * @param array $connection Current connection.
	 * @param array $binding Expected revision and root.
	 * @return bool Whether this is the intended enabled generation.
	 */
	private static function vwv_bound( array $connection, array $binding ): bool {
		return true === ( $connection['config']['enabled'] ?? false ) && ( $binding['revision'] ?? null ) === $connection['revision'] && ( $binding['root'] ?? null ) === $connection['root'];
	}

	/**
	 * Rejects a stale candidate during an atomic transition.
	 *
	 * @since 1.0.0
	 * @param array  $remote Candidate remote namespace.
	 * @param string $provider Selected connection.
	 * @param array  $expected Previously read connection generation.
	 * @return array|WP_Error Current matching connection.
	 */
	private static function vwv_current( array $remote, string $provider, array $expected ): array|WP_Error {
		$current = $remote['providers'][ $provider ] ?? self::vwv_default();
		return self::vwv_bound( $current, $expected ) ? $current : self::vwv_error( 'stale' );
	}

	/**
	 * Validates known typed customer settings before they can alter root bindings.
	 *
	 * @since 1.0.0
	 * @param string $provider Fixed provider.
	 * @param array  $patch Recognized settings patch.
	 * @param array  $previous Current safe settings.
	 * @return array|WP_Error Typed configuration with no endpoint override.
	 */
	private static function vwv_config( string $provider, array $patch, array $previous ): array|WP_Error {
		$fields = array_merge( self::vwv_providers()[ $provider ]['fields'], array( 'enabled', 'mode', 'delivery', 'max_bytes', 'allow_delete', 'secrets', 'clear_secrets' ) );
		foreach ( $patch as $name => $value ) {
			if ( ! in_array( $name, $fields, true ) ) {
				return self::vwv_error( 'input' );
			}
			if ( in_array( $name, array( 'secrets', 'clear_secrets' ), true ) ) {
				continue;
			}
			if ( in_array( $name, array( 'enabled', 'allow_delete', 'public', 'whole_bucket' ), true ) ) {
				if ( ! is_bool( $value ) ) {
					return self::vwv_error( 'input' );
				}
			} elseif ( in_array( $name, array( 'max_bytes', 'credentials_expire_at', 'release_id' ), true ) ) {
				if ( ! is_int( $value ) || 0 > $value || ( 'max_bytes' === $name && ( 1 > $value || 8388608 < $value ) ) ) {
					return self::vwv_error( 'input' );
				}
			} elseif ( ! is_string( $value ) || 2048 < strlen( $value ) || preg_match( '/[\x00-\x1f\x7f]/', $value ) || 1 !== preg_match( '//u', $value ) ) {
				return self::vwv_error( 'input' );
			}
			$previous[ $name ] = $value;
		}
		if ( ! in_array( $previous['mode'], array( 'read_only', 'upload', 'bidirectional' ), true ) || ! in_array( $previous['delivery'], array( 'controlled', 'provider_signed' ), true ) || ( in_array( $provider, array( 'box', 'github' ), true ) && 'read_only' !== $previous['mode'] ) || ( $previous['allow_delete'] && 'bidirectional' !== $previous['mode'] ) ) {
			return self::vwv_error( 'input' );
		}
		if ( 'cloudfront' === $provider && isset( $previous['origin_provider'] ) && ! in_array( $previous['origin_provider'], array( '', 's3', 'r2', 'wasabi', 'digitalocean' ), true ) ) {
			return self::vwv_error( 'input' );
		}
		return $previous;
	}

	/**
	 * Identifies all nonsecret settings that scope remote resources and operations.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param array  $config Complete safe configuration.
	 * @return string Stable root fingerprint; not a permission token.
	 */
	private static function vwv_root( string $provider, array $config ): string {
		ksort( $config );
		return hash( 'sha256', $provider . ':' . wp_json_encode( $config ) );
	}

	/**
	 * Lists secret fields allowed for the intended provider only.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @return array Secret names, not values.
	 */
	private static function vwv_secret_names( string $provider ): array {
		return match ( $provider ) {
			's3', 'r2', 'wasabi', 'digitalocean' => array( 'access_key', 'secret_key', 'session_token' ),
			'cloudfront' => array( 'access_key', 'secret_key', 'session_token', 'private_key' ),
			'github' => array( 'access_token', 'webhook_secret' ),
			default => array( 'client_id', 'client_secret', 'access_token', 'refresh_token', 'channel_token', 'client_state' ),
		};
	}

	/**
	 * Authenticates an encrypted JSON envelope against site, provider and purpose.
	 *
	 * @since 1.0.0
	 * @param string $provider Intended provider.
	 * @param string $purpose Fixed credential/state/handle context.
	 * @param string $sealed Versioned native ciphertext, empty for no saved values.
	 * @return array|WP_Error Internal plaintext values or safe failure.
	 */
	private static function vwv_open( string $provider, string $purpose, string $sealed ): array|WP_Error {
		if ( ! extension_loaded( 'sodium' ) ) {
			return self::vwv_error( 'dependency' );
		}
		if ( '' === $sealed ) {
			return array();
		}
		try {
			if ( ! str_starts_with( $sealed, 'vwv1:' ) || 180000 < strlen( $sealed ) ) {
				return self::vwv_error( 'secret' );
			}
			$bytes   = sodium_base642bin( substr( $sealed, 5 ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
			$context = self::vwv_context( $provider, $purpose );
			$key     = hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, $context );
			$plain   = 40 <= strlen( $bytes ) ? sodium_crypto_aead_xchacha20poly1305_ietf_decrypt( substr( $bytes, 24 ), $context, substr( $bytes, 0, 24 ), $key ) : false;
			sodium_memzero( $key );
			$data = is_string( $plain ) ? json_decode( $plain, true, 32 ) : null;
			if ( is_string( $plain ) ) {
				sodium_memzero( $plain );
			}
			return is_array( $data ) ? $data : self::vwv_error( 'secret' );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'secret' );
		}
	}

	/**
	 * Encrypts JSON with native AEAD and a fresh nonce without storing a key.
	 *
	 * @since 1.0.0
	 * @param string $provider Intended provider.
	 * @param string $purpose Distinct envelope purpose.
	 * @param array  $data Bounded internal secret values.
	 * @return string|WP_Error Authenticated ciphertext only.
	 */
	private static function vwv_seal( string $provider, string $purpose, array $data ): string|WP_Error {
		if ( ! extension_loaded( 'sodium' ) ) {
			return self::vwv_error( 'dependency' );
		}
		$plain = wp_json_encode( $data );
		if ( ! is_string( $plain ) || 131072 < strlen( $plain ) ) {
			return self::vwv_error( 'size' );
		}
		try {
			$context = self::vwv_context( $provider, $purpose );
			$key     = hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, $context );
			$nonce   = random_bytes( 24 );
			$cipher  = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt( $plain, $context, $nonce, $key );
			sodium_memzero( $key );
			sodium_memzero( $plain );
			return 'vwv1:' . sodium_bin2base64( $nonce . $cipher, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'secret' );
		}
	}

	/**
	 * Binds ciphertext to this WordPress installation and its intended use.
	 *
	 * @since 1.0.0
	 * @param string $provider Exact provider key.
	 * @param string $purpose Exact envelope purpose.
	 * @return string Nonsecret authenticated context.
	 */
	private static function vwv_context( string $provider, string $purpose ): string {
		return 'vaultweave:remote:v1:' . home_url( '/' ) . ':' . $provider . ':' . $purpose;
	}

	/**
	 * Combines encrypted credentials with safe configuration for one internal call.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param array  $connection Encrypted connection state.
	 * @return array|WP_Error Never expose this return value to a view or export.
	 */
	private static function vwv_credentials( string $provider, array $connection ): array|WP_Error {
		$secrets = self::vwv_open( $provider, 'credentials', $connection['secret'] );
		if ( is_wp_error( $secrets ) ) {
			return $secrets;
		}
		$config = array_merge( $connection['config'], $secrets );
		foreach ( array( 'shared_drive_id', 'tenant', 'credentials_expire_at' ) as $name ) {
			if ( isset( $config[ $name ] ) && in_array( $config[ $name ], array( '', 0 ), true ) ) {
				unset( $config[ $name ] );
			}
		}
		return $config;
	}

	/**
	 * Finds missing setup without pretending configured credentials are verified.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $config Private internal configuration.
	 * @param bool   $oauth Whether only authorization prerequisites are required.
	 * @return array Missing field identifiers.
	 */
	private static function vwv_missing( string $provider, array $config, bool $oauth = false ): array {
		$fields = match ( $provider ) {
			's3', 'r2', 'wasabi', 'digitalocean' => array( 'bucket', 'region', 'access_key', 'secret_key' ),
			'cloudfront' => array( 'domain', 'public_key_id', 'private_key', 'distribution_id', 'access_key', 'secret_key', 'origin_provider' ),
			'github' => true === ( $config['public'] ?? false ) ? array( 'owner', 'repo' ) : array( 'owner', 'repo', 'access_token' ),
			'dropbox' => array( 'client_id', 'client_secret', 'redirect_uri' ),
			default => array( 'client_id', 'client_secret', 'redirect_uri', 'root_id' ),
		};
		if ( 'r2' === $provider || 'onedrive' === $provider ) {
			$fields[] = 'r2' === $provider ? 'account_id' : 'drive_id';
		}
		$missing = array();
		foreach ( $fields as $name ) {
			if ( ! isset( $config[ $name ] ) || '' === $config[ $name ] ) {
				$missing[] = $name;
			}
		}
		if ( 'dropbox' === $provider && ! array_key_exists( 'root_path', $config ) ) {
			$missing[] = 'root_path';
		}
		if ( in_array( $provider, array( 's3', 'r2', 'wasabi', 'digitalocean' ), true ) && '' === ( $config['prefix'] ?? '' ) && true !== ( $config['whole_bucket'] ?? false ) ) {
			$missing[] = 'explicit_whole_bucket';
		}
		if ( 'github' === $provider && '' === ( $config['tag'] ?? '' ) && 0 >= ( $config['release_id'] ?? 0 ) ) {
			$missing[] = 'tag_or_release_id';
		}
		if ( ! $oauth && in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 'box' ), true ) && empty( $config['access_token'] ) ) {
			$missing[] = 'authorization';
		}
		return $missing;
	}

	/**
	 * Dispatches only to the two selected native WordPress HTTP transports.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved provider.
	 * @param string $operation Selected adapter operation.
	 * @param array  $input Bound trusted internal values.
	 * @param array  $config Decrypted connection for this call only.
	 * @return array|WP_Error Actual adapter result.
	 */
	private static function vwv_adapter( string $provider, string $operation, array $input, array $config ): array|WP_Error {
		return in_array( $provider, array( 's3', 'r2', 'wasabi', 'digitalocean', 'cloudfront' ), true ) ? VWV_Storage_Adapters::vwv_request( $provider, $operation, $input, $config ) : VWV_Drive_Adapters::vwv_request( $provider, $operation, $input, $config );
	}

	/**
	 * Checks capability and the provider-specific mutation nonce together.
	 *
	 * @since 1.0.0
	 * @param string $provider Provider chosen by the authenticated administrator.
	 * @param string $nonce WordPress mutation nonce.
	 * @return bool Whether this browser mutation is authorized.
	 */
	private static function vwv_admin( string $provider, string $nonce ): bool {
		if ( ! isset( self::vwv_providers()[ $provider ] ) || ! current_user_can( 'manage_vwv' ) ) {
			return false;
		}
		if ( false === wp_verify_nonce( $nonce, 'vwv_remote_' . $provider ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Produces a safe status without declaring setup to be verified account access.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $connection Encrypted connection.
	 * @return array Export-safe settings, status and non-authorizing binding.
	 */
	private static function vwv_public( string $provider, array $connection ): array {
		$config      = self::vwv_credentials( $provider, $connection );
		$enabled     = true === ( $connection['config']['enabled'] ?? false );
		$missing     = is_wp_error( $config ) ? array( 'native_secret_storage' ) : self::vwv_missing( $provider, $config );
		$status      = ! $enabled ? 'disabled' : ( empty( $missing ) ? 'configured_unverified' : 'setup_required' );
		$has_secrets = '' !== $connection['secret'];
		if ( ! is_wp_error( $config ) ) {
			$has_secrets = false;
			foreach ( self::vwv_secret_names( $provider ) as $name ) {
				if ( is_string( $config[ $name ] ?? null ) && '' !== $config[ $name ] ) {
					$has_secrets = true;
					break;
				}
			}
		}
		return array(
			'provider'          => $provider,
			'config'            => $connection['config'],
			'revision'          => $connection['revision'],
			'root'              => $connection['root'],
			'status'            => $status,
			'missing'           => $missing,
			'optional_setup'    => 'configured_unverified' === $status && is_array( $config ) ? self::vwv_optional_setup( $provider, $config ) : '',
			'has_saved_secrets' => $has_secrets,
			'subject'           => is_int( $connection['subject'] ?? null ) ? $connection['subject'] : 0,
			'live_validation'   => 'DEFERRED-EXTERNAL-VALIDATION',
		);
	}

	/**
	 * Serializes refresh using a CAS lease and rejects late or superseded replies.
	 *
	 * @since 1.0.0
	 * @param string $provider OAuth provider.
	 * @param array  $connection Expected config and token generations.
	 * @param array  $config Decrypted credentials for one request.
	 * @return array|WP_Error Current encrypted connection after persistence.
	 */
	private static function vwv_refresh( string $provider, array $connection, array $config ): array|WP_Error {
		if ( empty( $config['refresh_token'] ) ) {
			return self::vwv_error( 'reconnect' );
		}
		$ticket = bin2hex( random_bytes( 16 ) );
		$claim  = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $ticket ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) || $current['auth'] !== $connection['auth'] ) {
					return self::vwv_error( 'stale' );
				}
				if ( ! empty( $current['refresh'] ) && time() < ( $current['refresh']['until'] ?? PHP_INT_MAX ) ) {
					return self::vwv_error( 'busy' );
				}
				$current['refresh']               = array(
					'ticket' => $ticket,
					'until'  => time() + 180,
				);
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		if ( is_wp_error( $claim ) ) {
			return $claim;
		}
		$reply = self::vwv_adapter( $provider, 'refresh', array(), $config );
		if ( is_wp_error( $reply ) ) {
			self::vwv_change(
				static function ( $remote ) use ( $provider, $connection, $ticket ) {
					$current = self::vwv_current( $remote, $provider, $connection );
					if ( is_wp_error( $current ) || ( $current['refresh']['ticket'] ?? '' ) !== $ticket ) {
						return self::vwv_error( 'stale' );
					}
					$current['refresh']['until']      = PHP_INT_MAX;
					$remote['providers'][ $provider ] = $current;
					return $remote;
				}
			);
			return self::vwv_error( 'reconnect' );
		}
		$saved = self::vwv_tokens( $provider, $connection, $reply, $ticket );
		return is_wp_error( $saved ) ? $saved : self::vwv_connection( $provider );
	}

	/**
	 * Publishes fresh token generations only if the captured connection still wins.
	 *
	 * @since 1.0.0
	 * @param string $provider Intended provider.
	 * @param array  $connection Captured config/token generations.
	 * @param array  $tokens Actual typed token result from the selected adapter.
	 * @param string $ticket Optional refresh lease ticket, empty for code exchange.
	 * @return array|WP_Error Safe connection status without tokens.
	 */
	private static function vwv_tokens( string $provider, array $connection, array $tokens, string $ticket = '' ): array|WP_Error {
		$secrets = self::vwv_open( $provider, 'credentials', $connection['secret'] );
		if ( is_wp_error( $secrets ) || ! is_string( $tokens['access_token'] ?? null ) || '' === $tokens['access_token'] || ! is_int( $tokens['expires_at'] ?? null ) || time() + 30 >= $tokens['expires_at'] ) {
			return self::vwv_error( 'reconnect' );
		}
		foreach ( array( 'access_token', 'refresh_token', 'expires_at', 'scope' ) as $name ) {
			if ( isset( $tokens[ $name ] ) && '' !== $tokens[ $name ] ) {
				$secrets[ $name ] = $tokens[ $name ];
			}
		}
		$sealed = self::vwv_seal( $provider, 'credentials', $secrets );
		if ( is_wp_error( $sealed ) ) {
			return $sealed;
		}
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $sealed, $ticket ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) || $connection['auth'] !== $current['auth'] || ( '' !== $ticket && ( ( $current['refresh']['ticket'] ?? '' ) !== $ticket || time() >= ( $current['refresh']['until'] ?? 0 ) ) ) ) {
					return self::vwv_error( 'stale' );
				}
				$current['secret'] = $sealed;
				++$current['auth'];
				$current['refresh']               = array();
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : self::vwv_public( $provider, $saved['providers'][ $provider ] );
	}

	/**
	 * Binds GitHub assets to the configured release rather than merely a repository.
	 *
	 * @since 1.0.0
	 * @param string $operation Intended release/asset operation.
	 * @param array  $input Trusted item identifiers.
	 * @param array  $config Selected repository and pinned tag/release.
	 * @return true|WP_Error Whether the chosen asset belongs to the selected release.
	 */
	private static function vwv_github( string $operation, array $input, array $config ): true|WP_Error {
		$selection = '' !== ( $config['tag'] ?? '' ) ? array( 'tag' => $config['tag'] ) : array( 'release_id' => $config['release_id'] ?? 0 );
		$reply     = self::vwv_adapter( 'github', 'release', $selection, $config );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$release = $reply['item']['id'] ?? null;
		if ( ! is_int( $release ) || ( 'assets' === $operation && ( $input['release_id'] ?? null ) !== $release ) ) {
			return self::vwv_error( 'scope' );
		}
		if ( 'assets' === $operation ) {
			return true;
		}
		for ( $page = 1; $page <= 20; ++$page ) {
			$assets = self::vwv_adapter(
				'github',
				'assets',
				array(
					'release_id' => $release,
					'page'       => $page,
				),
				$config
			);
			if ( is_wp_error( $assets ) ) {
				return $assets;
			}
			foreach ( $assets['items'] ?? array() as $asset ) {
				if ( ( $asset['id'] ?? null ) === ( $input['asset_id'] ?? null ) ) {
					return true;
				}
			}
			if ( ! ( $assets['has_more'] ?? false ) ) {
				return self::vwv_error( 'scope' );
			}
		}
		return self::vwv_error( 'size' );
	}

	/**
	 * Saves a server-issued capability/cursor behind an opaque scoped handle.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $connection Expected config/root generation.
	 * @param array  $payload Private server-issued fields and resource seed.
	 * @return string|WP_Error Opaque handle, never the provider capability.
	 */
	private static function vwv_store_handle( string $provider, array $connection, array $payload ): string|WP_Error {
		$handle = bin2hex( random_bytes( 32 ) );
		$key    = hash( 'sha256', $handle );
		$sealed = self::vwv_seal( $provider, 'handle:' . $key, $payload );
		if ( is_wp_error( $sealed ) ) {
			return $sealed;
		}
		$entry = array(
			'revision' => $connection['revision'],
			'root'     => $connection['root'],
			'expires'  => time() + 3600,
			'secret'   => $sealed,
		);
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $key, $entry ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) ) {
					return $current;
				}
				foreach ( $current['handles'] as $old_key => $old ) {
					if ( $old['expires'] < time() && $old_key !== $current['sync'] ) {
						unset( $current['handles'][ $old_key ] );
					}
				}
				if ( 128 <= count( $current['handles'] ) ) {
					return self::vwv_error( 'busy' );
				}
				$current['handles'][ $key ]       = $entry;
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : $handle;
	}

	/**
	 * Resolves an unexpired handle only within its original provider/root revision.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $connection Expected connection.
	 * @param mixed  $handle Opaque server-issued handle.
	 * @return array|WP_Error Decrypted server-issued payload.
	 */
	private static function vwv_handle( string $provider, array $connection, mixed $handle ): array|WP_Error {
		if ( ! is_string( $handle ) || ! preg_match( '/^[a-f0-9]{64}$/D', $handle ) ) {
			return self::vwv_error( 'handle' );
		}
		$key   = hash( 'sha256', $handle );
		$entry = $connection['handles'][ $key ] ?? null;
		if ( ! is_array( $entry ) || $connection['revision'] !== $entry['revision'] || $connection['root'] !== $entry['root'] || ( time() >= $entry['expires'] && $key !== $connection['sync'] ) ) {
			return self::vwv_error( 'handle' );
		}
		return self::vwv_open( $provider, 'handle:' . $key, $entry['secret'] );
	}

	/**
	 * Redacts raw continuation capabilities and retains their exact job resource.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param string $operation Originating operation.
	 * @param array  $seed Exact trusted resource identifiers without binary bytes.
	 * @param array  $connection Expected config/root generation.
	 * @param array  $reply Actual adapter result.
	 * @return array|WP_Error Internal result with an opaque continuation handle.
	 */
	private static function vwv_result( string $provider, string $operation, array $seed, array $connection, array $reply ): array|WP_Error {
		$private = array();
		if ( isset( $reply['data']['session_id'] ) ) {
			$reply['session_id'] = $reply['data']['session_id'];
			unset( $reply['data']['session_id'] );
		}
		if ( isset( $reply['next_page'] ) ) {
			$private['page'] = $reply['next_page'];
			unset( $reply['next_page'] );
		}
		foreach ( array( 'cursor', 'session_url', 'session_id', 'upload_id', 'key_marker', 'version_marker', 'part_marker' ) as $name ) {
			if ( isset( $reply[ $name ] ) && '' !== $reply[ $name ] ) {
				$private[ $name ] = $reply[ $name ];
			}
			unset( $reply[ $name ] );
		}
		if ( isset( $reply['next_part_marker'] ) ) {
			$private['part_marker'] = $reply['next_part_marker'];
			unset( $reply['next_part_marker'] );
		}
		$result = array(
			'data'           => $reply,
			'binding'        => array(
				'revision' => $connection['revision'],
				'root'     => $connection['root'],
			),
			'retained_local' => true,
		);
		if ( ! empty( $private ) ) {
			$operations = match ( $operation ) {
				'upload_start', 'upload_part', 'upload_status' => array( 'upload_part', 'upload_status', 'upload_finish', 'upload_abort' ),
				'multipart_start', 'multipart_part', 'multipart_parts' => array( 'multipart_part', 'multipart_parts', 'multipart_complete', 'multipart_abort' ),
				'changes_start', 'changes' => array( 'changes', 'watch' ),
				default => array( $operation ),
			};
			$handle = self::vwv_store_handle(
				$provider,
				$connection,
				array(
					'kind'       => 'continuation',
					'operations' => $operations,
					'seed'       => $seed,
					'private'    => $private,
				)
			);
			if ( is_wp_error( $handle ) ) {
				return $handle;
			}
			$result['handle'] = $handle;
		}
		return $result;
	}

	/**
	 * Persists a private watch token before requesting a channel to admit early sync.
	 *
	 * @since 1.0.0
	 * @param string $provider Drive or OneDrive.
	 * @param string $operation Watch, renewal or stop.
	 * @param array  $connection Current root/config revision.
	 * @return array|WP_Error Private token and bound channel input for one call.
	 */
	private static function vwv_watch_prepare( string $provider, string $operation, array $connection ): array|WP_Error {
		if ( ! in_array( $provider, array( 'drive', 'onedrive' ), true ) ) {
			return self::vwv_error( 'operation' );
		}
		$rows = self::vwv_watch_rows( $connection );
		if ( is_wp_error( $rows ) ) {
			return $rows;
		}
		if ( 'watch' !== $operation ) {
			$ticket = $connection['_vwv_watch_ticket'] ?? ( $connection['watch']['ticket'] ?? '' );
			foreach ( $rows as $row ) {
				if ( $row['ticket'] === $ticket ) {
					if ( $row['pending'] || ( 'watch_renew' === $operation && ( 'onedrive' !== $provider || ( $connection['watch']['ticket'] ?? '' ) !== $ticket || time() >= $row['expires'] ) ) ) {
						return self::vwv_error( 'reconciliation_required' );
					}
					$secret = self::vwv_open( $provider, 'watch:' . $ticket, $row['secret'] );
					return is_wp_error( $secret ) ? $secret : array_merge( $row, $secret );
				}
			}
			return self::vwv_error( 'state' );
		}
		if ( 3 <= count( $rows ) || ( 'onedrive' === $provider && ! empty( $rows ) ) ) {
			return self::vwv_error( 'capacity' );
		}
		foreach ( $rows as $row ) {
			if ( $row['pending'] ) {
				return self::vwv_error( 'reconciliation_required' );
			}
		}
		$ticket = bin2hex( random_bytes( 16 ) );
		$token  = bin2hex( random_bytes( 32 ) );
		$sealed = self::vwv_seal( $provider, 'watch:' . $ticket, array( 'token' => $token ) );
		if ( is_wp_error( $sealed ) ) {
			return $sealed;
		}
		$watch = array(
			'ticket'      => $ticket,
			'channel_id'  => $ticket,
			'resource_id' => '',
			'pending'     => true,
			'expires'     => time() + 180,
			'secret'      => $sealed,
			'retiring'    => $rows,
		);
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $connection, $watch ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				if ( is_wp_error( $current ) || ( $current['watch'] ?? array() ) !== ( $connection['watch'] ?? array() ) ) {
					return self::vwv_error( 'stale' );
				}
				$current['watch']                 = $watch;
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : array_merge( $watch, array( 'token' => $token ) );
	}

	/**
	 * Accepts only the actual matching channel result and bounded real expiration.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected watch provider.
	 * @param string $operation Watch, renewal or stop.
	 * @param array  $connection Expected root/config revision.
	 * @param array  $watch Captured server-created channel binding.
	 * @param array  $reply Actual adapter JSON result.
	 * @return true|WP_Error Recorded channel or safe mismatched/unsupported error.
	 */
	private static function vwv_watch_complete( string $provider, string $operation, array $connection, array $watch, array $reply ): true|WP_Error {
		$data     = $reply['data'] ?? array();
		$id       = $data['id'] ?? '';
		$resource = $data['resourceId'] ?? '';
		$expires  = 'drive' === $provider && is_string( $data['expiration'] ?? null ) && ctype_digit( $data['expiration'] ) && 15 >= strlen( $data['expiration'] ) ? intdiv( (int) $data['expiration'], 1000 ) : ( is_string( $data['expirationDateTime'] ?? null ) ? strtotime( $data['expirationDateTime'] ) : false );
		if ( 'watch_stop' === $operation ) {
			if ( 204 !== ( $reply['status'] ?? null ) ) {
				return self::vwv_error( 'response' );
			}
		} elseif ( ! is_string( $id ) || '' === $id || 256 < strlen( $id ) || preg_match( '/[\x00-\x1f\x7f]/', $id ) || ! is_int( $expires ) || time() >= $expires || ( 'watch_renew' === $operation && $id !== $watch['channel_id'] ) || ( 'drive' === $provider && ( $id !== $watch['channel_id'] || ! is_string( $resource ) || '' === $resource || 1024 < strlen( $resource ) || preg_match( '/[\x00-\x1f\x7f]/', $resource ) ) ) ) {
			return self::vwv_error( 'response' );
		}
		$saved = self::vwv_change(
			static function ( $remote ) use ( $provider, $operation, $connection, $watch, $id, $resource, $expires ) {
				$current = self::vwv_current( $remote, $provider, $connection );
				$rows    = is_wp_error( $current ) ? $current : self::vwv_watch_rows( $current );
				if ( is_wp_error( $rows ) ) {
					return $rows;
				}
				$found = false;
				foreach ( $rows as $index => $row ) {
					if ( $row['ticket'] !== $watch['ticket'] ) {
						continue;
					}
					$found = true;
					if ( $row['secret'] !== $watch['secret'] || $row['channel_id'] !== $watch['channel_id'] || $row['expires'] !== $watch['expires'] || $row['pending'] !== $watch['pending'] || ( 'watch_stop' === $operation && $row['resource_id'] !== $watch['resource_id'] ) || ( 'drive' === $provider && '' !== $row['resource_id'] && $row['resource_id'] !== $resource && 'watch_stop' !== $operation ) ) {
						return self::vwv_error( 'stale' );
					}
					if ( 'watch_stop' === $operation ) {
						unset( $rows[ $index ] );
					} else {
						$rows[ $index ]['channel_id']  = $id;
						$rows[ $index ]['resource_id'] = $resource;
						$rows[ $index ]['expires']     = $expires;
						$rows[ $index ]['pending']     = false;
					}
				}
				if ( ! $found ) {
					return self::vwv_error( 'stale' );
				}
				$rows             = array_values( $rows );
				$active           = $current['watch']['ticket'] ?? '';
				$current['watch'] = array( 'retiring' => $rows );
				foreach ( $rows as $index => $row ) {
					if ( $row['ticket'] === $active ) {
						unset( $rows[ $index ] );
						$current['watch'] = $row + array( 'retiring' => array_values( $rows ) );
						break;
					}
				}
				if ( empty( $rows ) && ! isset( $current['watch']['ticket'] ) ) {
					unset( $current['watch'] );
				}
				$remote['providers'][ $provider ] = $current;
				return $remote;
			}
		);
		return is_wp_error( $saved ) ? $saved : true;
	}

	/**
	 * Returns a redacted error without discarding an accepted local copy.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable recovery reason.
	 * @return WP_Error Safe failure, never a successful live-service claim.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error(
			'vwv_remote_' . $reason,
			__( 'The remote operation could not be completed safely. Local files are retained.', 'vaultweave' ),
			array(
				'reason'         => $reason,
				'retained_local' => true,
			)
		);
	}
	/**
	 * Validate bounded encrypted native watch rows without exposing tokens.
	 *
	 * @param array $connection Current private connection.
	 * @return array|WP_Error Current and at most two retiring rows.
	 */
	private static function vwv_watch_rows( array $connection ): array|WP_Error {
		$watch = $connection['watch'] ?? array();
		if ( ! is_array( $watch ) || ! is_array( $watch['retiring'] ?? array() ) || ! array_is_list( $watch['retiring'] ?? array() ) || 2 < count( $watch['retiring'] ?? array() ) ) {
			return self::vwv_error( 'state' );
		}
		$rows = $watch['retiring'] ?? array();
		if ( isset( $watch['ticket'] ) ) {
			unset( $watch['retiring'] );
			array_unshift( $rows, $watch );
		}
		$tickets = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || ! is_string( $row['ticket'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $row['ticket'] ) || isset( $tickets[ $row['ticket'] ] ) || ! is_string( $row['channel_id'] ?? null ) || '' === $row['channel_id'] || 256 < strlen( $row['channel_id'] ) || ! is_string( $row['resource_id'] ?? null ) || 1024 < strlen( $row['resource_id'] ) || ! is_bool( $row['pending'] ?? null ) || ! is_int( $row['expires'] ?? null ) || ! is_string( $row['secret'] ?? null ) || '' === $row['secret'] ) {
				return self::vwv_error( 'state' );
			}
			$tickets[ $row['ticket'] ] = true;
		}
		return $rows;
	}
	/**
	 * Select an existing approved origin without accepting a customer URL.
	 *
	 * @param string $provider Current CloudFront settings provider.
	 * @param string $value Saved approved origin selector.
	 * @return void
	 */
	private static function vwv_origin_control( string $provider, string $value ): void {
		echo '<p><label for="vwv-' . esc_attr( $provider ) . '-origin_provider">' . esc_html__( 'Existing private storage origin', 'vaultweave' ) . '</label> <select id="vwv-' . esc_attr( $provider ) . '-origin_provider" name="config[origin_provider]">';
		echo '<option value="">' . esc_html__( 'Select an existing storage connection', 'vaultweave' ) . '</option>';
		foreach ( array( 's3', 'r2', 'wasabi', 'digitalocean' ) as $origin ) {
			echo '<option value="' . esc_attr( $origin ) . '" ' . selected( $value, $origin, false ) . '>' . esc_html( self::vwv_providers()[ $origin ]['name'] ) . '</option>';
		}
		echo '</select></p><p>' . esc_html__( 'Signing requires the actual distribution, trusted key and exact private origin to match this acknowledged copy. Unsupported or changed relationships use controlled delivery. Existing signed URLs can remain usable until expiry.', 'vaultweave' ) . '</p>';
	}
}
