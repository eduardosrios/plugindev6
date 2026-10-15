<?php
/**
 * Private grant lifecycle and bounded controlled HTTP delivery.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Delivers only bytes admitted under current protection and access rules.
 *
 * @since 1.0.0
 */
final class VWV_Delivery {

	/**
	 * Builds a stable controlled route without issuing a credential.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $args Optional member/version/grant values.
	 * @return string
	 */
	public static function vwv_url( $id, array $args = array() ) {
		$query = array( 'vwv_download' => absint( $id ) );
		foreach ( array( 'member', 'version', 'grant', 'token', 'inline' ) as $key ) {
			if ( isset( $args[ $key ] ) && is_scalar( $args[ $key ] ) ) {
				$query[ 'vwv_' . $key ] = (string) $args[ $key ];
			}
		}
		return add_query_arg( $query, home_url( '/' ) );
	}

	/**
	 * Issues one explicit private grant and returns its secret URL once.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $constraints Typed recipient/mode/expiry/use constraints.
	 * @return array|WP_Error
	 */
	public static function vwv_issue( $id, array $constraints ) {
		$record = VWV_Store::vwv_record( $id );
		$actor  = get_current_user_id();
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || $record['owner'] !== $actor ) ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot issue a private link for this file.', 'vaultweave' ) );
		}
		$member = VWV_Vault::vwv_current( $id );
		if ( is_wp_error( $member ) ) {
			return $member;
		}
		$mode     = $constraints['mode'] ?? 'recipient';
		$user     = $constraints['user'] ?? $actor;
		$expires  = $constraints['expires'] ?? time() + DAY_IN_SECONDS;
		$starts   = $constraints['starts'] ?? 0;
		$max_uses = $constraints['max_uses'] ?? 0;
		if ( ! in_array( $mode, array( 'recipient', 'bearer' ), true ) || ! is_int( $user ) || $user < 0 || ! is_int( $expires ) || $expires <= time() || ! is_int( $starts ) || $starts < 0 || $starts >= $expires || ! is_int( $max_uses ) || $max_uses < 0 || ( 'recipient' === $mode && ! get_userdata( $user ) ) ) {
			return new WP_Error( 'vwv_link_constraints', __( 'Choose a valid recipient, expiry and use allowance.', 'vaultweave' ) );
		}
		$link_id = wp_insert_post(
			array(
				'post_type'   => 'vwv_link',
				'post_status' => 'private',
				'post_author' => $actor,
				'post_title'  => $record['title'],
			),
			true
		);
		if ( is_wp_error( $link_id ) ) {
			return $link_id;
		}
		$token  = bin2hex( random_bytes( 32 ) );
		$grant  = array(
			'file'         => (int) $id,
			'user'         => 'recipient' === $mode ? $user : 0,
			'mode'         => $mode,
			'revoked'      => false,
			'expires'      => $expires,
			'starts'       => $starts,
			'max_uses'     => $max_uses,
			'password_id'  => '',
			'token_digest' => hash( 'sha256', $token ),
			'created'      => time(),
		);
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $actor, $link_id, $grant ) {
				$window = (int) floor( time() / MINUTE_IN_SECONDS );
				$issue  = $state['usage']['issuance'][ $actor ] ?? array(
					'window' => $window,
					'count'  => 0,
				);
				if ( $issue['window'] !== $window ) {
					$issue = array(
						'window' => $window,
						'count'  => 0,
					);
				}
				if ( $issue['count'] >= 100 ) {
					return new WP_Error( 'vwv_issue_limit', __( 'The private-link issue limit is 100 per minute. Please try again after the reset.', 'vaultweave' ) );
				}
				++$issue['count'];
				$state['usage']['issuance'][ $actor ] = $issue;
				if ( 'bearer' === $grant['mode'] ) {
					$policy                   = array_merge( VWV_Policy::vwv_defaults(), $state['policies'][ $id ] ?? array() );
					$policy['allow_bearer']   = true;
					$policy['login_required'] = false;
					$state['policies'][ $id ] = $policy;
				}
				$state['grants'][ $link_id ] = $grant;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			update_post_meta( $link_id, '_vwv_link_error', $result->get_error_code() );
			return $result;
		}
		update_post_meta( $link_id, '_vwv_link', $grant );
		return array(
			'id'      => $link_id,
			'url'     => self::vwv_url(
				$id,
				array(
					'grant' => $link_id,
					'token' => $token,
				)
			),
			'expires' => $expires,
		);
	}

	/**
	 * Revokes a specific grant through the shared admission boundary.
	 *
	 * @since 1.0.0
	 * @param int $grant_id Private link ID.
	 * @return array|WP_Error
	 */
	public static function vwv_revoke( $grant_id ) {
		$actor = get_current_user_id();
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $grant_id, $actor ) {
				$grant = $state['grants'][ $grant_id ] ?? null;
				if ( ! is_array( $grant ) ) {
					return new WP_Error( 'vwv_missing_link', __( 'The private link is unavailable.', 'vaultweave' ) );
				}
				$record = VWV_Store::vwv_record( $grant['file'] );
				if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || $actor !== $record['owner'] ) ) ) {
					return new WP_Error( 'vwv_forbidden', __( 'You cannot revoke this private link.', 'vaultweave' ) );
				}
				$state['grants'][ $grant_id ]['revoked'] = true;
				return $state;
			}
		);
	}

	/**
	 * Normalizes a single byte range without integer overflow.
	 *
	 * @since 1.0.0
	 * @param string $header Range header.
	 * @param int    $size Existing file length.
	 * @return array|WP_Error Offset, length and response status.
	 */
	public static function vwv_range( $header, $size ) {
		$full = array(
			'offset' => 0,
			'length' => $size,
			'status' => 200,
		);
		if ( '' === $header || str_contains( $header, ',' ) || ! str_starts_with( $header, 'bytes=' ) ) {
			return $full;
		}
		if ( ! preg_match( '/^bytes=(\d*)-(\d*)$/D', $header, $matches ) || ( '' === $matches[1] && '' === $matches[2] ) || $size < 1 ) {
			return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
		}
		foreach ( array( 1, 2 ) as $part ) {
			if ( '' !== $matches[ $part ] ) {
				$matches[ $part ] = ltrim( $matches[ $part ], '0' );
				$matches[ $part ] = '' === $matches[ $part ] ? '0' : $matches[ $part ];
			}
			if ( '' !== $matches[ $part ] && ( strlen( $matches[ $part ] ) > strlen( (string) PHP_INT_MAX ) || false === filter_var( $matches[ $part ], FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 0 ) ) ) ) ) {
				return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
			}
		}
		if ( '' === $matches[1] ) {
			$suffix = (int) $matches[2];
			if ( $suffix < 1 ) {
				return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
			}
			$length = min( $size, $suffix );
			return array(
				'offset' => $size - $length,
				'length' => $length,
				'status' => 206,
			);
		}
		$start = (int) $matches[1];
		$end   = '' === $matches[2] ? $size - 1 : min( $size - 1, (int) $matches[2] );
		if ( $start >= $size || $end < $start ) {
			return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
		}
		return array(
			'offset' => $start,
			'length' => $end - $start + 1,
			'status' => 206,
		);
	}

	/**
	 * Handles the controlled frontend route before theme rendering.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_route() {
		$id = filter_input( INPUT_GET, 'vwv_download', FILTER_VALIDATE_INT );
		if ( ! $id || $id < 1 ) {
			return;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( ! in_array( $method, array( 'get', 'head' ), true ) ) {
			status_header( 405 );
			header( 'Allow: GET, HEAD' );
			exit;
		}
		$user_id  = get_current_user_id();
		$state    = VWV_Admission::vwv_read();
		$claims   = array();
		$grant_id = filter_input( INPUT_GET, 'vwv_grant', FILTER_VALIDATE_INT );
		$grant_id = $grant_id && $grant_id > 0 ? (string) $grant_id : '';
		if ( is_wp_error( $state ) ) {
			self::vwv_deny( $id, $state );
		}
		if ( $grant_id ) {
			$token = filter_input( INPUT_GET, 'vwv_token', FILTER_UNSAFE_RAW );
			$grant = $state['grants'][ $grant_id ] ?? null;
			if ( ! is_string( $token ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) || ! is_array( $grant ) || (int) $grant['file'] !== $id || ! hash_equals( $grant['token_digest'], hash( 'sha256', $token ) ) || $grant['revoked'] || time() >= $grant['expires'] || time() < $grant['starts'] || ( $grant['user'] && $user_id !== $grant['user'] ) ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_invalid_link', __( 'The private link is unavailable.', 'vaultweave' ) ) );
			}
			$uses = $state['usage']['scopes'][ 'link:' . $grant_id ]['count'] ?? 0;
			if ( $grant['max_uses'] && $uses >= $grant['max_uses'] ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_link_exhausted', __( 'The private link allowance is exhausted.', 'vaultweave' ) ) );
			}
			$claims = array(
				'grant_id' => $grant_id,
				'bearer'   => 'bearer' === $grant['mode'],
			);
		}
		$context = VWV_Policy::vwv_context( $id, $user_id, $claims );
		if ( is_wp_error( $context ) ) {
			self::vwv_deny( $id, $context );
		}
		$permission = VWV_Policy::vwv_check_state( $state, $id, $user_id, $context );
		if ( is_wp_error( $permission ) ) {
			self::vwv_deny( $id, $permission );
		}
		$version = filter_input( INPUT_GET, 'vwv_version', FILTER_UNSAFE_RAW );
		$member  = filter_input( INPUT_GET, 'vwv_member', FILTER_UNSAFE_RAW );
		foreach ( array( $version, $member ) as $identifier ) {
			if ( $identifier && ! preg_match( '/^[a-f0-9]{24}$/D', $identifier ) ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_version', __( 'The file version is unavailable.', 'vaultweave' ) ) );
			}
		}
		$file = VWV_Vault::vwv_current( $id, $version ? $version : '', $member ? $member : '' );
		if ( is_wp_error( $file ) ) {
			self::vwv_deny( $id, $file );
		}
		$etag     = '"' . $file['sha256'] . '"';
		$header   = isset( $_SERVER['HTTP_RANGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_RANGE'] ) ) : '';
		$if_range = isset( $_SERVER['HTTP_IF_RANGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_IF_RANGE'] ) ) : '';
		if ( ( $grant_id && 1 === $grant['max_uses'] ) || ( $if_range && $etag !== $if_range ) ) {
			$header = '';
		}
		$range = self::vwv_range( $header, $file['size'] );
		if ( is_wp_error( $range ) ) {
			status_header( 416 );
			header( 'Content-Range: bytes */' . $file['size'] );
			nocache_headers();
			exit;
		}
		try {
			$input = new SplFileObject( $file['absolute_path'], 'rb' );
			if ( 0 !== $input->fseek( $range['offset'] ) || $input->fstat()['size'] !== $file['size'] ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_open', __( 'The protected file could not be opened safely.', 'vaultweave' ) ) );
			}
			$output = new SplFileObject( 'php://output', 'wb' );
		} catch ( RuntimeException $exception ) {
			self::vwv_deny( $id, new WP_Error( 'vwv_open', __( 'The protected file could not be opened safely.', 'vaultweave' ) ) );
		}
		$request_id = bin2hex( random_bytes( 16 ) );
		if ( 'head' !== $method ) {
			$reservation = VWV_Admission::vwv_reserve( $id, $user_id, $range['length'], $grant_id, $context, $request_id );
			if ( is_wp_error( $reservation ) ) {
				self::vwv_deny( $id, $reservation );
			}
		}
		status_header( $range['status'] );
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Pragma: no-cache' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Accept-Ranges: bytes' );
		header( 'Content-Type: ' . $file['mime'] );
		header( 'Content-Length: ' . $range['length'] );
		header( 'ETag: ' . $etag );
		$filename = preg_replace( '/[^\x20-\x7E]|["\\\\]/', '_', $file['name'] );
		$inline   = '1' === filter_input( INPUT_GET, 'vwv_inline', FILTER_UNSAFE_RAW );
		header( 'Content-Disposition: ' . ( $inline ? 'inline' : 'attachment' ) . '; filename="' . $filename . '"; filename*=UTF-8\'\'' . rawurlencode( $file['name'] ) );
		if ( 'text/html' === $file['mime'] ) {
			header( "Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:" );
		}
		if ( 206 === $range['status'] ) {
			header( 'Content-Range: bytes ' . $range['offset'] . '-' . ( $range['offset'] + $range['length'] - 1 ) . '/' . $file['size'] );
		}
		if ( 'head' === $method ) {
			VWV_Store::vwv_event(
				array(
					'file'      => $id,
					'version'   => $file['version'],
					'link'      => (int) $grant_id,
					'actor'     => $user_id,
					'recipient' => $grant_id ? $grant['user'] : $user_id,
					'outcome'   => 'head',
					'bytes'     => 0,
					'method'    => 'HEAD',
					'delivery'  => 206 === $range['status'] ? 'range' : 'full',
				)
			);
			exit;
		}
		$emitted        = 0;
		$finished       = false;
		$rate           = $reservation['sessions'][ $request_id ]['rate'];
		$stream_started = hrtime( true );
		register_shutdown_function(
			static function () use ( $request_id, &$emitted, &$finished ) {
				if ( ! $finished ) {
					VWV_Admission::vwv_finish( $request_id, $emitted, true );
				}
			}
		);
		try {
			while ( $emitted < $range['length'] && ! $input->eof() && ! connection_aborted() ) {
				$chunk = $input->fread( min( 65536, $range['length'] - $emitted, $rate ? $rate : 65536 ) );
				if ( '' === $chunk ) {
					break;
				}
				$written      = 0;
				$chunk_length = strlen( $chunk );
				if ( $rate ) {
					$deadline = ( $emitted + $chunk_length ) / $rate;
					while ( ! connection_aborted() ) {
						$remaining = $deadline - ( hrtime( true ) - $stream_started ) / 1000000000;
						if ( $remaining <= 0 ) {
							break;
						}
						usleep( (int) min( 50000, max( 1, ceil( $remaining * 1000000 ) ) ) );
					}
					if ( connection_aborted() ) {
						break;
					}
				}
				while ( $written < $chunk_length ) {
					$count = $output->fwrite( substr( $chunk, $written ) );
					if ( $count < 1 ) {
						break 2;
					}
					$written += $count;
					$emitted += $count;
				}
				flush();
			}
		} catch ( RuntimeException $exception ) {
			$finished = false;
		} finally {
			VWV_Admission::vwv_finish( $request_id, $emitted, true );
			$finished = true;
			VWV_Store::vwv_event(
				array(
					'file'       => $id,
					'version'    => $file['version'],
					'link'       => (int) $grant_id,
					'actor'      => $user_id,
					'recipient'  => $grant_id ? $grant['user'] : $user_id,
					'method'     => 'GET',
					'delivery'   => $member ? 'member' : ( 206 === $range['status'] ? ( $range['offset'] > 0 ? 'resume' : 'range' ) : 'full' ),
					'outcome'    => $emitted === $range['length'] ? 'success' : 'error',
					'reason'     => $emitted === $range['length'] ? 'delivered' : 'incomplete',
					'bytes'      => $emitted,
					'request_id' => $request_id,
				)
			);
		}
		exit;
	}

	/**
	 * Emits a nondisclosing denied response and safe event.
	 *
	 * @since 1.0.0
	 * @param int      $id Requested resource ID.
	 * @param WP_Error $error Internal reason.
	 * @return void
	 */
	private static function vwv_deny( $id, $error ) {
		VWV_Store::vwv_event(
			array(
				'file'    => $id,
				'actor'   => get_current_user_id(),
				'outcome' => 'denied',
				'reason'  => $error->get_error_code(),
			)
		);
		status_header( 403 );
		nocache_headers();
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'Content-Type: text/plain; charset=UTF-8' );
		echo esc_html__( 'This protected file is unavailable or access was denied.', 'vaultweave' );
		exit;
	}
}
