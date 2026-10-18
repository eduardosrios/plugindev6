<?php
/**
 * Scoped access forms and private intake composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Composes native controllers with existing authoritative domain services. */
final class VWV_Access_UI {

	/**
	 * Attach only the dedicated explicit controller.
	 *
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'admin_post_vwv_access', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_nopriv_vwv_access', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_vwv_access_entry', array( __CLASS__, 'vwv_entry' ) );
		add_action( 'admin_post_nopriv_vwv_access_entry', array( __CLASS__, 'vwv_entry' ) );
		add_action( 'vwv_admin_requests', array( __CLASS__, 'vwv_admin_requests' ) );
		add_action( 'vwv_admin_file_library', array( __CLASS__, 'vwv_admin_file' ) );
	}

	/**
	 * Produce a generic safe failure without secrets or internal paths.
	 *
	 * @param string $code Stable suffix.
	 * @return WP_Error Failure.
	 */
	private static function vwv_error( $code ) {
		if ( 'bridge' === $code ) {
			return new WP_Error( 'vwv_access_bridge', __( 'Private file storage or link issuance is not connected. No submission or link delivery has been completed.', 'vaultweave' ) );
		}
		return new WP_Error( 'vwv_access_' . $code, __( 'This action is unavailable or no longer valid. Check your access and try again.', 'vaultweave' ) );
	}

	/**
	 * Resolve native management authority for one existing file.
	 *
	 * @param int $file File ID, or zero for manager-wide controls.
	 * @return bool Whether the actual account may manage this scope.
	 */
	private static function vwv_manage( $file = 0 ) {
		$user = get_current_user_id();
		if ( ! $user ) {
			return false;
		}
		if ( current_user_can( 'manage_vwv' ) ) {
			return true;
		}
		if ( 0 === $file ) {
			return current_user_can( 'manage_own_vwv' );
		}
		$record = $file ? VWV_Store::vwv_record( $file ) : self::vwv_error( 'file' );
		return ! is_wp_error( $record ) && $record['owner'] === $user && current_user_can( 'manage_own_vwv' );
	}

	/**
	 * Validate a current grant secret or use existing metadata authority.
	 *
	 * This authenticates entry to a lock workflow, never file-byte permission.
	 *
	 * @param int    $file Exact file.
	 * @param string $grant Canonical decimal link ID, or empty.
	 * @param string $token Raw private token, or empty.
	 * @return true|WP_Error Authenticated entry.
	 */
	private static function vwv_subject( $file, $grant, $token ) {
		if ( ! is_int( $file ) || $file < 1 || ! is_string( $grant ) || ! is_string( $token ) ) {
			return self::vwv_error( 'subject' );
		}
		$user = get_current_user_id();
		if ( '' === $grant ) {
			return '' === $token && $user && VWV_Policy::vwv_visible( $file, $user ) ? true : self::vwv_error( 'subject' );
		}
		if ( ! preg_match( '/^[1-9][0-9]{0,14}$/D', $grant ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) ) {
			return self::vwv_error( 'grant' );
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? null : ( $state['grants'][ $grant ] ?? null );
		if ( ! is_array( $data ) || ( $data['file'] ?? null ) !== $file || false !== ( $data['revoked'] ?? null ) || ! is_int( $data['user'] ?? null ) || ( $data['user'] && $data['user'] !== $user ) || ! in_array( $data['mode'] ?? '', array( 'bearer', 'recipient' ), true ) || ! is_string( $data['token_digest'] ?? null ) || ! hash_equals( $data['token_digest'], hash( 'sha256', $token ) ) || ! is_int( $data['starts'] ?? null ) || ! is_int( $data['expires'] ?? null ) || ( $data['starts'] && $data['starts'] > time() ) || ( $data['expires'] && $data['expires'] <= time() ) || ! is_int( $data['max_uses'] ?? null ) || ( $data['max_uses'] && ( $state['usage']['scopes'][ 'link:' . $grant ]['count'] ?? 0 ) >= $data['max_uses'] ) ) {
			return self::vwv_error( 'grant' );
		}
		if ( array_key_exists( 'paypal', $data ) && ( ! is_callable( array( 'VWV_PayPal', 'vwv_payment_evidence' ) ) || VWV_PayPal::vwv_payment_evidence( $state, (int) $grant ) instanceof WP_Error ) ) {
			return self::vwv_error( 'grant' );
		}
		return true;
	}

	/**
	 * Derive fresh verified requirement maps for an already authenticated caller.
	 *
	 * Delivery must validate its actual token first and seal these maps itself.
	 * This helper deliberately returns no grant, token, salt or identity claims.
	 *
	 * @param int    $file Exact file ID.
	 * @param int    $user Actual current subject ID.
	 * @param string $grant Already authenticated exact grant ID.
	 * @return array|WP_Error Current verified maps.
	 */
	public static function vwv_claims( $file, $user, $grant = '' ) {
		if ( ! is_int( $file ) || $file < 1 || ! is_int( $user ) || get_current_user_id() !== $user || ! is_string( $grant ) || ( '' !== $grant && ! preg_match( '/^[1-9][0-9]{0,14}$/D', $grant ) ) ) {
			return self::vwv_error( 'subject' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$claims = array();
		foreach ( array( 'terms', 'factor', 'form' ) as $kind ) {
			$map = VWV_Policy::vwv_requirements( $state, $file, $kind );
			if ( is_wp_error( $map ) ) {
				return $map;
			}
			$claims[ $kind ] = array();
			foreach ( $map as $scope => $required ) {
				if ( true === VWV_Workflows::vwv_verified_gate( $kind, $file, $user, $required, $grant ) ) {
					$claims[ $kind ][ $scope ] = $required;
				}
			}
		}
		return $claims;
	}

	/**
	 * Read one plugin-owned private request without exposing raw metadata.
	 *
	 * @param int $id Request ID.
	 * @return array|WP_Error Internal validated request.
	 */
	private static function vwv_request( $id ) {
		$post = is_int( $id ) && $id > 0 ? get_post( $id ) : null;
		$rows = $post ? get_post_meta( $id, '_vwv_access', false ) : array();
		$data = 1 === count( $rows ) ? $rows[0] : null;
		if ( ! $post || 'vwv_request' !== $post->post_type || 'private' !== $post->post_status || ! is_array( $data ) || 1 !== ( $data['schema'] ?? null ) || ! is_int( $data['revision'] ?? null ) || ! in_array( $data['kind'] ?? '', array( 'intake', 'access' ), true ) || ! is_int( $data['recipient'] ?? null ) || ! is_int( $data['deadline'] ?? null ) || ! is_array( $data['comments'] ?? null ) || ! is_array( $data['effects'] ?? null ) || ! is_string( $data['token_digest'] ?? null ) || ! in_array( $data['status'] ?? '', array( 'open', 'closed' ), true ) ) {
			return self::vwv_error( 'request' );
		}
		$data['id']    = $id;
		$data['owner'] = (int) $post->post_author;
		$data['title'] = $post->post_title;
		if ( $data['revision'] < 1 || $data['recipient'] < 0 || $data['deadline'] < 0 || count( $data['comments'] ) > 100 || count( $data['effects'] ) > 20 || ( 'intake' === $data['kind'] && ! $data['recipient'] && ! preg_match( '/^[a-f0-9]{64}$/D', $data['token_digest'] ) ) || ( 'access' === $data['kind'] && ( ! is_int( $data['file'] ?? null ) || ! is_string( $data['challenge'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $data['challenge'] ) ) ) ) {
			return self::vwv_error( 'request' );
		}
		foreach ( $data['comments'] as $comment ) {
			if ( ! is_array( $comment ) || ! is_int( $comment['user'] ?? null ) || ! is_int( $comment['time'] ?? null ) || ! is_string( $comment['text'] ?? null ) || strlen( $comment['text'] ) > 4000 ) {
				return self::vwv_error( 'request' );
			}
		}
		foreach ( $data['effects'] as $effect => $receipt ) {
			if ( ! is_string( $effect ) || ! preg_match( '/^[a-f0-9]{32}([a-f0-9]{32})?$/D', $effect ) || ! is_array( $receipt ) || ! in_array( $receipt['status'] ?? '', array( 'pending', 'stored', 'issued', 'not_applied' ), true ) || ! in_array( $receipt['kind'] ?? '', array( 'ingress', 'issuance' ), true ) || ! is_int( $receipt['actor'] ?? null ) || ! is_int( $receipt['created'] ?? null ) || ! in_array( $receipt['mode'] ?? '', array( 'instant', 'email' ), true ) ) {
				return self::vwv_error( 'request' );
			}
		}
		return $data;
	}

	/**
	 * Authorize only the assigned account, invitation holder or real manager.
	 *
	 * @param array  $data Existing internal request.
	 * @param string $token Exact invitation secret.
	 * @param bool   $manager Require management authority.
	 * @return bool Current request authority.
	 */
	private static function vwv_request_actor( array $data, $token, $manager = false ) {
		$user = get_current_user_id();
		$owns = $user && ( current_user_can( 'manage_vwv' ) || ( $data['owner'] === $user && current_user_can( 'manage_own_vwv' ) ) );
		if ( $manager || $owns ) {
			return (bool) $owns;
		}
		if ( $data['recipient'] ) {
			return $user === $data['recipient'];
		}
		return is_string( $token ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $token ) && hash_equals( $data['token_digest'], hash( 'sha256', $token ) );
	}

	/**
	 * Mutate one exact existing request with a bounded pure metadata CAS.
	 *
	 * @param int      $id Request ID.
	 * @param callable $callback Pure next-state callback.
	 * @return array|WP_Error Current committed state.
	 */
	private static function vwv_change( $id, callable $callback ) {
		for ( $attempt = 0; $attempt < 8; ++$attempt ) {
			$previous = self::vwv_request( $id );
			if ( is_wp_error( $previous ) ) {
				return $previous;
			}
			$next = $callback( $previous );
			if ( is_wp_error( $next ) ) {
				return $next;
			}
			$next['revision'] = $previous['revision'] + 1;
			foreach ( array( 'id', 'owner', 'title' ) as $virtual ) {
				unset( $previous[ $virtual ], $next[ $virtual ] );
			}
			if ( VWV_Store::vwv_compare_metadata( $id, '_vwv_access', $next, $previous ) ) {
				return self::vwv_request( $id );
			}
		}
		return self::vwv_error( 'conflict' );
	}

	/**
	 * Create a manager-owned private request in the existing resource type.
	 *
	 * @param string $title Plain request name.
	 * @param array  $data Complete internal metadata.
	 * @return int|WP_Error Real request ID.
	 */
	private static function vwv_insert( $title, array $data ) {
		$id = wp_insert_post(
			array(
				'post_type'   => 'vwv_request',
				'post_status' => 'private',
				'post_author' => get_current_user_id(),
				'post_title'  => sanitize_text_field( $title ),
			),
			true
		);
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		return add_post_meta( $id, '_vwv_access', wp_slash( $data ), true ) ? (int) $id : self::vwv_error( 'storage' );
	}

	/**
	 * Bind native nonces to an exact operation and invitation/grant secret.
	 *
	 * @param string $operation Fixed action.
	 * @param array  $input Typed form scope.
	 * @return string Native nonce action without plaintext secrets.
	 */
	public static function vwv_nonce_action( $operation, array $input ) {
		$bound = array( $operation, $input['file'] ?? 0, $input['request'] ?? 0, $input['grant'] ?? '', $input['required'] ?? '', $input['kind'] ?? '', $input['revision'] ?? '', $input['challenge'] ?? '', $input['effect'] ?? '', $input['mode'] ?? 'instant', hash( 'sha256', $input['token'] ?? '' ) );
		return 'vwv_access_' . hash( 'sha256', wp_json_encode( $bound ) );
	}

	/**
	 * Accept only bounded scalar fields; never browser actor or proof claims.
	 *
	 * @param array $raw Untrusted fields.
	 * @return array|WP_Error Typed allowlisted fields.
	 */
	private static function vwv_input( array $raw ) {
		if ( isset( $raw['deadline_date'] ) ) {
			$date = is_string( $raw['deadline_date'] ) ? DateTimeImmutable::createFromFormat( '!Y-m-d\TH:i', $raw['deadline_date'], wp_timezone() ) : false;
			if ( ! $date || $date->format( 'Y-m-d\TH:i' ) !== $raw['deadline_date'] ) {
				return self::vwv_error( 'deadline' );
			}
			$raw['deadline'] = $date->getTimestamp();
		}
		$defaults = array(
			'file'      => 0,
			'request'   => 0,
			'recipient' => 0,
			'deadline'  => 0,
			'grant'     => '',
			'token'     => '',
			'required'  => '',
			'kind'      => '',
			'revision'  => '',
			'challenge' => '',
			'effect'    => '',
			'code'      => '',
			'email'     => '',
			'title'     => '',
			'comment'   => '',
			'accept'    => '',
			'recovery'  => '',
			'mode'      => 'instant',
			'_wpnonce'  => '',
		);
		$input    = array_intersect_key( $raw, $defaults ) + $defaults;
		foreach ( $input as $key => $value ) {
			if ( is_int( $defaults[ $key ] ) ) {
				if ( ! is_int( $value ) && ( ! is_string( $value ) || ! preg_match( '/^[0-9]{1,15}$/D', $value ) ) ) {
					return self::vwv_error( 'input' );
				}
				$input[ $key ] = (int) $value;
			} elseif ( ! is_string( $value ) || strlen( $value ) > ( 'comment' === $key ? 4000 : 512 ) ) {
				return self::vwv_error( 'input' );
			}
		}
		return $input;
	}

	/**
	 * Execute an exact nonced operation under the actual native identity.
	 *
	 * @param string $operation Fixed operation name.
	 * @param array  $raw Untrusted scalar fields.
	 * @param array  $upload Native PHP upload only.
	 * @return array|true|string|WP_Error Actual domain result.
	 */
	public static function vwv_execute( $operation, array $raw, array $upload = array() ) {
		$input = self::vwv_input( $raw );
		if ( is_wp_error( $input ) || ! is_string( $operation ) || ! in_array( $operation, array( 'terms', 'email', 'confirm', 'resend', 'factor', 'totp_begin', 'totp_activate', 'create', 'comment', 'submit', 'close', 'approve', 'decline', 'reconcile', 'export' ), true ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) ) {
			return self::vwv_error( 'nonce' );
		}
		if ( 'export' === $operation ) {
			$rows = VWV_Workflows::vwv_email_export( $input['file'] );
			if ( is_wp_error( $rows ) ) {
				return $rows;
			}
			$csv = array( array( 'Email', 'Verified', 'Approved', 'Declined' ) );
			foreach ( $rows as $row ) {
				$email = preg_match( '/^[\s]*[=+@-]/', $row['email'] ) ? "'" . $row['email'] : $row['email'];
				$csv[] = array( $email, $row['verified'] ? '1' : '0', $row['approved'] ? '1' : '0', $row['declined'] ? '1' : '0' );
			}
			return array( 'csv' => $csv );
		}
		if ( in_array( $operation, array( 'create', 'comment', 'submit', 'close', 'approve', 'decline', 'reconcile' ), true ) ) {
			return self::vwv_request_action( $operation, $input, $upload );
		}
		$subject = self::vwv_subject( $input['file'], $input['grant'], $input['token'] );
		if ( is_wp_error( $subject ) ) {
			return $subject;
		}
		if ( 'totp_begin' === $operation ) {
			return VWV_Workflows::vwv_totp_begin();
		}
		if ( 'totp_activate' === $operation ) {
			return VWV_Workflows::vwv_totp_activate( $input['code'] );
		}
		$state  = VWV_Admission::vwv_read();
		$config = is_wp_error( $state ) ? null : ( $state['workflows']['requirements'][ $input['file'] ][ $input['kind'] ][ $input['required'] ] ?? null );
		$map    = is_wp_error( $state ) ? $state : VWV_Policy::vwv_requirements( $state, $input['file'], $input['kind'] );
		if ( is_wp_error( $map ) || ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) || ! in_array( $input['required'], $map, true ) || ! hash_equals( $config['revision'], $input['revision'] ) ) {
			return self::vwv_error( 'revision' );
		}
		if ( 'terms' === $operation ) {
			return 'terms' === $input['kind'] && '1' === $input['accept'] ? VWV_Workflows::vwv_accept_terms( $input['file'], $input['required'], $input['grant'], $input['revision'] ) : self::vwv_error( 'acceptance' );
		}
		if ( 'factor' === $operation ) {
			return 'factor' === $input['kind'] ? VWV_Workflows::vwv_factor_verify( $input['file'], $input['required'], $input['code'], $input['grant'], '1' === $input['recovery'] ) : self::vwv_error( 'factor' );
		}
		if ( 'email' === $operation ) {
			$result = VWV_Workflows::vwv_email_request( $input['file'], $input['required'], $input['grant'], $input['email'], $input['kind'] );
			return is_wp_error( $result ) ? $result : self::vwv_track_challenge( $result, $input );
		}
		$challenge = $state['workflows']['challenges'][ $input['challenge'] ] ?? null;
		if ( ! is_array( $challenge ) || $challenge['file'] !== $input['file'] || get_current_user_id() !== $challenge['user'] || $challenge['grant'] !== $input['grant'] || $challenge['kind'] !== $input['kind'] || $challenge['required'] !== $input['required'] ) {
			return self::vwv_error( 'challenge' );
		}
		return 'confirm' === $operation ? VWV_Workflows::vwv_confirm_email( $input['challenge'], $input['code'] ) : VWV_Workflows::vwv_resend( $input['challenge'] );
	}

	/**
	 * Retain an exact access decision reference without codes or grant secrets.
	 *
	 * @param array $result Real Workflow result.
	 * @param array $input Validated subject fields.
	 * @return array|WP_Error Original challenge result or storage failure.
	 */
	private static function vwv_track_challenge( array $result, array $input ) {
		$record = VWV_Store::vwv_record( $input['file'] );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$data = array(
			'schema'       => 1,
			'revision'     => 1,
			'kind'         => 'access',
			'recipient'    => get_current_user_id(),
			'deadline'     => 0,
			'comments'     => array(),
			'effects'      => array(),
			'token_digest' => '',
			'status'       => 'open',
			'file'         => $input['file'],
			'challenge'    => $result['challenge'],
		);
		$id   = wp_insert_post(
			array(
				'post_type'   => 'vwv_request',
				'post_status' => 'private',
				'post_author' => $record['owner'],
				'post_title'  => __( 'Access request', 'vaultweave' ),
			),
			true
		);
		if ( is_wp_error( $id ) || ! add_post_meta( $id, '_vwv_access', wp_slash( $data ), true ) ) {
			return self::vwv_error( 'storage' );
		}
		$result['request'] = (int) $id;
		return $result;
	}

	/**
	 * Execute private request metadata changes or reserve a real external effect.
	 *
	 * @param string $operation Fixed request operation.
	 * @param array  $input Typed nonced fields.
	 * @param array  $upload Native PHP upload.
	 * @return array|WP_Error Actual state or effect receipt.
	 */
	private static function vwv_request_action( $operation, array $input, array $upload ) {
		if ( 'create' === $operation ) {
			if ( ! self::vwv_manage() || '' === trim( $input['title'] ) || strlen( $input['title'] ) > 160 || ( $input['recipient'] && ! get_userdata( $input['recipient'] ) ) || $input['deadline'] <= time() || $input['deadline'] > time() + YEAR_IN_SECONDS ) {
				return self::vwv_error( 'create' );
			}
			$token = bin2hex( random_bytes( 32 ) );
			$data  = array(
				'schema'       => 1,
				'revision'     => 1,
				'kind'         => 'intake',
				'recipient'    => $input['recipient'],
				'deadline'     => $input['deadline'],
				'comments'     => array(),
				'effects'      => array(),
				'token_digest' => $input['recipient'] ? '' : hash( 'sha256', $token ),
				'status'       => 'open',
			);
			$id    = self::vwv_insert( $input['title'], $data );
			return is_wp_error( $id ) ? $id : array(
				'request' => $id,
				'token'   => $input['recipient'] ? '' : $token,
			);
		}
		$data = self::vwv_request( $input['request'] );
		if ( is_wp_error( $data ) || ! self::vwv_request_actor( $data, $input['token'], in_array( $operation, array( 'close', 'approve', 'decline', 'reconcile' ), true ) ) ) {
			return self::vwv_error( 'request' );
		}
		if ( in_array( $operation, array( 'submit', 'reconcile', 'approve' ), true ) ) {
			return self::vwv_effect( $operation, $data, $input, $upload );
		}
		if ( 'decline' === $operation ) {
			return 'access' === $data['kind'] ? VWV_Workflows::vwv_approve( $data['file'], $data['challenge'], false ) : self::vwv_error( 'kind' );
		}
		$comment = sanitize_textarea_field( $input['comment'] );
		$user    = get_current_user_id();
		$now     = time();
		return self::vwv_change(
			$data['id'],
			static function ( $current ) use ( $operation, $input, $comment, $user, $now ) {
				if ( ! self::vwv_request_actor( $current, $input['token'], 'close' === $operation ) || 'intake' !== $current['kind'] || 'open' !== $current['status'] || ( 'comment' === $operation && ( $current['deadline'] <= $now || '' === trim( $comment ) || count( $current['comments'] ) >= 100 ) ) ) {
					return self::vwv_error( 'request' );
				}
				if ( 'close' === $operation ) {
					$current['status'] = 'closed';
				} else {
					$current['comments'][] = array(
						'user' => $user,
						'time' => $now,
						'text' => $comment,
					);
				}
				return $current;
			}
		);
	}

	/**
	 * Claim external effects once; preserve uncertain claims until reconciliation.
	 *
	 * @param string $operation Submit, approve or reconcile.
	 * @param array  $data Current owned request.
	 * @param array  $input Exact nonced inputs.
	 * @param array  $upload Actual native upload.
	 * @return array|WP_Error Real receipt, never a fabricated transport success.
	 */
	private static function vwv_effect( $operation, array $data, array $input, array $upload ) {
		$kind     = 'access' === $data['kind'] ? 'issuance' : 'ingress';
		$callback = apply_filters( 'vwv_access_' . ( 'reconcile' === $operation ? 'reconcile' : $kind ), null );
		if ( ! is_callable( $callback ) || ! preg_match( '/^[a-f0-9]{32}$/D', $input['effect'] ) || ( 'approve' === $operation && ( 'access' !== $data['kind'] || ! in_array( $input['mode'], array( 'instant', 'email' ), true ) ) ) || ( 'submit' === $operation && 'intake' !== $data['kind'] ) ) {
			return self::vwv_error( 'bridge' );
		}
		$effect = 'issuance' === $kind ? hash( 'sha256', $data['challenge'] ) : $input['effect'];
		if ( 'reconcile' === $operation ) {
			if ( ! isset( $data['effects'][ $effect ] ) || 'pending' !== $data['effects'][ $effect ]['status'] ) {
				return self::vwv_error( 'effect' );
			}
		} else {
			$claim = self::vwv_change(
				$data['id'],
				static function ( $current ) use ( $input, $effect, $kind ) {
					if ( ! self::vwv_request_actor( $current, $input['token'], 'issuance' === $kind ) || 'open' !== $current['status'] || ( 'ingress' === $kind && $current['deadline'] <= time() ) || isset( $current['effects'][ $effect ] ) || count( $current['effects'] ) >= 20 ) {
						return self::vwv_error( 'effect' );
					}
					$current['effects'][ $effect ] = array(
						'status'  => 'pending',
						'kind'    => $kind,
						'actor'   => get_current_user_id(),
						'created' => time(),
						'mode'    => $input['mode'],
					);
					return $current;
				}
			);
			if ( is_wp_error( $claim ) ) {
				return $claim;
			}
			$data = $claim;
		}
		if ( 'issuance' === $kind && 'approve' === $operation ) {
			$approved = VWV_Workflows::vwv_approve( $data['file'], $data['challenge'], true );
			if ( is_wp_error( $approved ) ) {
				return $approved;
			}
		}
		$current = self::vwv_request( $data['id'] );
		if ( is_wp_error( $current ) || ! self::vwv_request_actor( $current, $input['token'], 'issuance' === $kind || 'reconcile' === $operation ) || ( 'reconcile' !== $operation && 'open' !== $current['status'] ) ) {
			return self::vwv_error( 'request' );
		}
		$context = array(
			'request'   => $data['id'],
			'operation' => $effect,
			'kind'      => $kind,
			'owner'     => $data['owner'],
			'recipient' => $data['recipient'],
			'file'      => $data['file'] ?? 0,
			'challenge' => $data['challenge'] ?? '',
			'actor'     => get_current_user_id(),
			'mode'      => $data['effects'][ $effect ]['mode'],
		);
		try {
			$result = call_user_func( $callback, $context, 'reconcile' === $operation ? array() : $upload );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'uncertain' );
		}
		if ( is_wp_error( $result ) || ! is_array( $result ) || ( $result['operation'] ?? null ) !== $effect || ! in_array( $result['status'] ?? '', array( 'stored', 'issued', 'not_applied' ), true ) || ( 'not_applied' === $result['status'] && 'reconcile' !== $operation ) ) {
			return self::vwv_error( 'uncertain' );
		}
		$receipt = array(
			'operation' => $effect,
			'status'    => $result['status'],
		);
		if ( 'stored' === $result['status'] ) {
			$file = is_int( $result['file'] ?? null ) ? VWV_Store::vwv_record( $result['file'] ) : self::vwv_error( 'receipt' );
			if ( 'ingress' !== $kind || is_wp_error( $file ) || $file['owner'] !== $data['owner'] ) {
				return self::vwv_error( 'receipt' );
			}
			$receipt['file'] = $result['file'];
		} elseif ( 'issued' === $result['status'] ) {
			$state = VWV_Admission::vwv_read();
			$grant = ! is_wp_error( $state ) && is_int( $result['grant'] ?? null ) ? ( $state['grants'][ $result['grant'] ] ?? null ) : null;
			if ( 'issuance' !== $kind || ! is_array( $grant ) || $grant['file'] !== $data['file'] || false !== $grant['revoked'] || $grant['user'] !== $data['recipient'] || 'vwv_link' !== get_post_type( $result['grant'] ) || ! is_int( $grant['expires'] ?? null ) || ( $grant['expires'] && $grant['expires'] <= time() ) || ! is_int( $grant['starts'] ?? null ) || ( $grant['starts'] && $grant['starts'] > time() ) || ! is_string( $grant['token_digest'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $grant['token_digest'] ) || ! is_int( $result['job'] ?? null ) || ( 'email' === $context['mode'] && ( $result['job'] < 1 || 'vwv_job' !== get_post_type( $result['job'] ) ) ) ) {
				return self::vwv_error( 'receipt' );
			}
			$receipt['grant'] = $result['grant'];
			$receipt['job']   = $result['job'];
		}
		$url = '';
		if ( isset( $result['url'] ) ) {
			$parts = is_string( $result['url'] ) && strlen( $result['url'] ) <= 2048 ? wp_parse_url( $result['url'] ) : false;
			$home  = wp_parse_url( home_url( '/' ) );
			$query = array();
			if ( is_array( $parts ) ) {
				parse_str( $parts['query'] ?? '', $query );
			}
			$expected_file  = (string) $data['file'];
			$expected_grant = (string) ( $result['grant'] ?? 0 );
			$actual_file    = $query['vwv_download'] ?? null;
			$actual_grant   = $query['vwv_grant'] ?? null;
			if ( 'issued' !== $receipt['status'] || 'instant' !== $context['mode'] || ! is_array( $parts ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) || ( $parts['scheme'] ?? '' ) !== ( $home['scheme'] ?? '' ) || ( $parts['host'] ?? '' ) !== ( $home['host'] ?? '' ) || ( $parts['port'] ?? 0 ) !== ( $home['port'] ?? 0 ) || ( $parts['path'] ?? '/' ) !== ( $home['path'] ?? '/' ) || array_diff( array_keys( $query ), array( 'vwv_download', 'vwv_grant', 'vwv_token' ) ) || $expected_file !== $actual_file || $expected_grant !== $actual_grant || ! is_string( $query['vwv_token'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $query['vwv_token'] ) || ! hash_equals( $grant['token_digest'], hash( 'sha256', $query['vwv_token'] ) ) ) {
				return self::vwv_error( 'receipt' );
			}
			$url = $result['url'];
		}
		$saved = self::vwv_change(
			$data['id'],
			static function ( $current ) use ( $effect, $receipt ) {
				if ( 'pending' !== ( $current['effects'][ $effect ]['status'] ?? '' ) ) {
					return self::vwv_error( 'effect' );
				}
				$current['effects'][ $effect ] = array_merge( $current['effects'][ $effect ], $receipt );
				return $current;
			}
		);
		if ( '' !== $url ) {
			$receipt['url'] = $url;
		}
		return is_wp_error( $saved ) ? $saved : $receipt;
	}

	/**
	 * Enqueue scoped styles and progressive enhancement only when rendered.
	 *
	 * @return void
	 */
	private static function vwv_assets() {
		self::vwv_private();
		wp_enqueue_style( 'vwv-access', VWV_URL . 'assets/css/access.css', array(), VWV_VERSION );
		wp_enqueue_script( 'vwv-access', VWV_URL . 'assets/js/access.js', array(), VWV_VERSION, true );
	}

	/**
	 * Render one native nonced form, preserving secrets only in private POST.
	 *
	 * @param string $operation Fixed operation.
	 * @param array  $scope Server-derived exact fields.
	 * @param string $body Already context-escaped controls.
	 * @param string $label Translated action label.
	 * @return string Native form HTML.
	 */
	private static function vwv_form( $operation, array $scope, $body, $label ) {
		$html = '<form' . ( self::$vwv_client_render ? ' data-vwv-access-client="1"' : '' ) . ' class="vwv-access-form" method="post" enctype="multipart/form-data" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_access"><input type="hidden" name="operation" value="' . esc_attr( $operation ) . '">';
		foreach ( $scope as $key => $value ) {
			if ( self::$vwv_client_render && 'token' === $key ) {
				continue;
			}
			$html .= '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '">';
		}
		$html .= '<input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( self::vwv_nonce_action( $operation, $scope ) ) ) . '">';
		return $html . $body . '<button type="submit">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * Build a connected native input without repopulating sensitive codes.
	 *
	 * @param string $name Field name.
	 * @param string $label Translated label.
	 * @param string $type Native type.
	 * @param string $value Optional ordinary value; never a secret code.
	 * @return string Connected input HTML.
	 */
	private static function vwv_field( $name, $label, $type = 'text', $value = '' ) {
		$id = wp_unique_id( 'vwv-access-' );
		return '<label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( 'code' === $name || 'file' === $type ? '' : $value ) . '" required maxlength="' . ( 'comment' === $name ? '4000' : '160' ) . '" autocomplete="' . ( 'code' === $name ? 'one-time-code' : 'off' ) . '">';
	}

	/**
	 * Render only current configured gates for an authenticated exact subject.
	 *
	 * @param int    $file Existing file.
	 * @param string $grant Canonical scoped link.
	 * @param string $token Actual private token.
	 * @return string Private gate forms or a safe failure.
	 */
	public static function vwv_render( $file, $grant = '', $token = '' ) {
		self::vwv_assets();
		$subject = self::vwv_subject( $file, $grant, $token );
		if ( is_wp_error( $subject ) ) {
			return self::vwv_notice( $subject );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return self::vwv_notice( $state );
		}
		$html = '<section class="vwv-access"><h2>' . esc_html__( 'Complete your access checks', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Every required check applies. Completing one check does not bypass other file restrictions.', 'vaultweave' ) . '</p>';
		foreach ( array( 'form', 'terms', 'factor' ) as $kind ) {
			$map = VWV_Policy::vwv_requirements( $state, $file, $kind );
			if ( is_wp_error( $map ) ) {
				return self::vwv_notice( $map );
			}
			foreach ( array_unique( $map ) as $required ) {
				$config = $state['workflows']['requirements'][ $file ][ $kind ][ $required ] ?? null;
				if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) ) {
					$html .= self::vwv_notice( self::vwv_error( 'disabled' ) );
					continue;
				}
				$verified = VWV_Workflows::vwv_verified_gate( $kind, $file, get_current_user_id(), $required, $grant );
				$label    = 'terms' === $kind ? __( 'Terms and conditions', 'vaultweave' ) : ( 'factor' === $kind ? __( 'Two-factor verification', 'vaultweave' ) : __( 'Verify your email', 'vaultweave' ) );
				$html    .= '<section class="vwv-access-step"><h3>' . esc_html( $label ) . '</h3>';
				if ( $verified ) {
					$html .= '<p role="status">' . esc_html__( 'This check is complete for the current access request.', 'vaultweave' ) . '</p></section>';
					continue;
				}
				$scope = array(
					'file'     => $file,
					'grant'    => $grant,
					'token'    => $token,
					'kind'     => $kind,
					'required' => $required,
					'revision' => $config['revision'],
				);
				if ( 'factor' === $kind && ! get_current_user_id() ) {
					$html .= '<p>' . esc_html__( 'Sign in to complete two-factor verification. Guest factor verification is not available.', 'vaultweave' ) . '</p></section>';
					continue;
				}
				if ( 'terms' === $kind ) {
					$id    = wp_unique_id( 'vwv-terms-' );
					$body  = '<div class="vwv-access-terms">' . wp_kses_post( $config['text'] ) . '</div><label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" name="accept" value="1" required> ' . esc_html__( 'I accept these terms and conditions.', 'vaultweave' ) . '</label>';
					$html .= self::vwv_form( 'terms', $scope, $body, __( 'Accept terms', 'vaultweave' ) );
				} elseif ( 'factor' === $kind && 'totp' === $config['mode'] ) {
					$body  = self::vwv_field( 'code', __( 'Authenticator or recovery code', 'vaultweave' ) );
					$id    = wp_unique_id( 'vwv-recovery-' );
					$body .= '<label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" name="recovery" value="1"> ' . esc_html__( 'Use a recovery code', 'vaultweave' ) . '</label>';
					$html .= self::vwv_form( 'factor', $scope, $body, __( 'Verify code', 'vaultweave' ) );
					if ( get_current_user_id() ) {
						$html .= self::vwv_form( 'totp_begin', $scope, '<p>' . esc_html__( 'Set up an authenticator. Replacing an existing authenticator requires recent verification.', 'vaultweave' ) . '</p>', __( 'Set up authenticator', 'vaultweave' ) );
					}
				} else {
					$body  = ! get_current_user_id() && 'form' === $kind ? self::vwv_field( 'email', __( 'Email address', 'vaultweave' ), 'email' ) : '<p>' . esc_html__( 'The code goes to your current account or previously verified email address.', 'vaultweave' ) . '</p>';
					$html .= self::vwv_form( 'email', $scope, $body, __( 'Send verification code', 'vaultweave' ) );
					foreach ( $state['workflows']['challenges'] ?? array() as $challenge_id => $challenge ) {
						if ( $challenge['file'] !== $file || get_current_user_id() !== $challenge['user'] || $challenge['grant'] !== $grant || $challenge['kind'] !== $kind || $challenge['required'] !== $required || $challenge['declined'] ) {
							continue;
						}
						if ( $challenge['verified'] ) {
							$html .= '<p role="status">' . esc_html__( 'Email verified. Manager approval is pending or this access check has expired.', 'vaultweave' ) . '</p>';
						} elseif ( $challenge['expires'] > time() ) {
							$scope['challenge'] = $challenge_id;
							$html              .= self::vwv_form( 'confirm', $scope, self::vwv_field( 'code', __( 'Six-digit email code', 'vaultweave' ) ), __( 'Confirm email code', 'vaultweave' ) );
							$html              .= self::vwv_form( 'resend', $scope, '<p>' . esc_html__( 'Resend is available after sixty seconds, up to three times.', 'vaultweave' ) . '</p>', __( 'Resend code', 'vaultweave' ) );
						}
					}
				}
				$html .= '</section>';
			}
		}
		return $html . '</section>';
	}

	/**
	 * Render a private invitation, its actual comments and submitted receipts.
	 *
	 * @param int    $id Request ID.
	 * @param string $token Private invitation token.
	 * @param string $draft Optional failed ordinary comment text.
	 * @return string Authorized private HTML.
	 */
	public static function vwv_render_request( $id, $token = '', $draft = '' ) {
		self::vwv_assets();
		$data = self::vwv_request( $id );
		if ( is_wp_error( $data ) || 'intake' !== $data['kind'] || ! self::vwv_request_actor( $data, $token ) ) {
			return self::vwv_notice( self::vwv_error( 'request' ) );
		}
		$html = '<section class="vwv-access"><h2>' . esc_html( $data['title'] ) . '</h2><p>' . esc_html( 'open' === $data['status'] && $data['deadline'] > time() ? __( 'Open for private submissions', 'vaultweave' ) : __( 'Closed to new submissions', 'vaultweave' ) ) . '</p><p>' . esc_html__( 'Deadline:', 'vaultweave' ) . ' ' . esc_html( wp_date( 'Y-m-d H:i T', $data['deadline'] ) ) . '</p>';
		foreach ( $data['comments'] as $comment ) {
			$html .= '<p><strong>' . esc_html( $comment['user'] === $data['owner'] ? __( 'Manager', 'vaultweave' ) : __( 'Recipient', 'vaultweave' ) ) . '</strong> ' . esc_html( $comment['text'] ) . '</p>';
		}
		foreach ( $data['effects'] as $effect => $receipt ) {
			$html .= '<p>' . esc_html( 'stored' === $receipt['status'] ? __( 'A private submission was stored.', 'vaultweave' ) : ( 'not_applied' === $receipt['status'] ? __( 'The submission did not occur.', 'vaultweave' ) : __( 'Submission outcome needs reconciliation. Do not submit it again.', 'vaultweave' ) ) ) . '</p>';
			if ( 'pending' === $receipt['status'] && self::vwv_request_actor( $data, '', true ) ) {
				$html .= self::vwv_form(
					'reconcile',
					array(
						'request' => $id,
						'effect'  => $effect,
					),
					'',
					__( 'Reconcile submission', 'vaultweave' )
				);
			}
		}
		$scope = array(
			'request' => $id,
			'token'   => $token,
		);
		if ( 'open' === $data['status'] && $data['deadline'] > time() ) {
			$html .= self::vwv_form( 'comment', $scope, self::vwv_field( 'comment', __( 'Private comment', 'vaultweave' ), 'text', is_string( $draft ) ? mb_substr( sanitize_textarea_field( $draft ), 0, 4000 ) : '' ), __( 'Add comment', 'vaultweave' ) );
			if ( is_callable( apply_filters( 'vwv_access_ingress', null ) ) ) {
				$scope['effect'] = bin2hex( random_bytes( 16 ) );
				$html           .= self::vwv_form( 'submit', $scope, self::vwv_field( 'vwv_upload', __( 'Private file', 'vaultweave' ), 'file' ), __( 'Submit private file', 'vaultweave' ) );
			} else {
				$html .= self::vwv_notice( self::vwv_error( 'bridge' ) );
			}
		}
		if ( self::vwv_request_actor( $data, '', true ) && 'open' === $data['status'] ) {
			$html .= self::vwv_form( 'close', array( 'request' => $id ), '', __( 'Close request', 'vaultweave' ) );
		}
		return $html . '</section>';
	}

	/**
	 * Render actual authorized requests and manager approval controls.
	 *
	 * @param int $file Optional file scope, zero for manager's requests.
	 * @param int $page Bounded page number, default one.
	 * @return string Management HTML.
	 */
	public static function vwv_manager( $file = 0, $page = 1 ) {
		self::vwv_assets();
		if ( ! is_int( $file ) || ! is_int( $page ) || $page < 1 || $page > 10000 || ! self::vwv_manage( $file ) ) {
			return self::vwv_notice( self::vwv_error( 'manager' ) );
		}
		$html = '<section class="vwv-access"><h2>' . esc_html__( 'Private requests', 'vaultweave' ) . '</h2>';
		if ( self::vwv_manage() ) {
			$body  = self::vwv_field( 'title', __( 'Request name', 'vaultweave' ) );
			$body .= '<label>' . esc_html__( 'Recipient account', 'vaultweave' ) . wp_dropdown_users(
				array(
					'name'              => 'recipient',
					'show_option_none'  => __( 'Private invitation for a visitor', 'vaultweave' ),
					'option_none_value' => 0,
					'echo'              => false,
				)
			) . '</label>';
			$body .= self::vwv_field( 'deadline_date', __( 'Submission deadline (site time)', 'vaultweave' ), 'datetime-local' );
			$html .= self::vwv_form( 'create', array(), $body, __( 'Create private request', 'vaultweave' ) );
		}
		$args = array(
			'post_type'      => 'vwv_request',
			'post_status'    => 'private',
			'posts_per_page' => 50,
			'paged'          => $page,
			'orderby'        => 'ID',
			'order'          => 'DESC',
			'fields'         => 'ids',
			'no_found_rows'  => false,
		);
		if ( ! current_user_can( 'manage_vwv' ) ) {
			$args['author'] = get_current_user_id();
		}
		$query = new WP_Query( $args );
		$state = VWV_Admission::vwv_read();
		if ( $file ) {
			$html .= self::vwv_form( 'export', array( 'file' => $file ), '', __( 'Export email requests', 'vaultweave' ) );
		}
		foreach ( $query->posts as $id ) {
			$data = self::vwv_request( (int) $id );
			if ( is_wp_error( $data ) || ! self::vwv_request_actor( $data, '', true ) || ( $file && ( $data['file'] ?? 0 ) !== $file ) ) {
				continue;
			}
			if ( 'intake' === $data['kind'] ) {
				$html .= self::vwv_render_request( (int) $id );
				continue;
			}
			$challenge = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $data['challenge'] ] ?? null );
			if ( ! is_array( $challenge ) || ! self::vwv_manage( $data['file'] ) ) {
				continue;
			}
			$html .= '<section class="vwv-access-step"><h3>' . esc_html__( 'Email access request', 'vaultweave' ) . '</h3><p>' . esc_html( $challenge['email'] ) . '</p><p>' . esc_html( $challenge['verified'] ? __( 'Email verified', 'vaultweave' ) : __( 'Email not verified', 'vaultweave' ) ) . '</p>';
			if ( $challenge['verified'] && ! $challenge['declined'] ) {
				$scope  = array(
					'request' => (int) $id,
					'effect'  => substr( hash( 'sha256', $data['challenge'] ), 0, 32 ),
				);
				$html  .= self::vwv_form( 'approve', $scope + array( 'mode' => 'instant' ), '', __( 'Approve and issue private link', 'vaultweave' ) );
				$html  .= self::vwv_form( 'approve', $scope + array( 'mode' => 'email' ), '', __( 'Approve and queue link email', 'vaultweave' ) );
				$html  .= self::vwv_form( 'decline', array( 'request' => (int) $id ), '', __( 'Decline access', 'vaultweave' ) );
				$effect = hash( 'sha256', $data['challenge'] );
				if ( 'pending' === ( $data['effects'][ $effect ]['status'] ?? '' ) ) {
					$html .= self::vwv_form( 'reconcile', $scope, '', __( 'Reconcile issuance', 'vaultweave' ) );
				}
			}
			$html .= '</section>';
		}
		$html .= '<nav aria-label="' . esc_attr__( 'Request pages', 'vaultweave' ) . '">';
		if ( $page > 1 ) {
			$html .= '<a href="' . esc_url( add_query_arg( 'vwv_request_page', $page - 1, admin_url( 'admin.php?page=vwv-requests' ) ) ) . '">' . esc_html__( 'Previous requests', 'vaultweave' ) . '</a> ';
		}
		if ( $page < (int) $query->max_num_pages ) {
			$html .= '<a href="' . esc_url( add_query_arg( 'vwv_request_page', $page + 1, admin_url( 'admin.php?page=vwv-requests' ) ) ) . '">' . esc_html__( 'Next requests', 'vaultweave' ) . '</a>';
		}
		return $html . '</nav><p>' . esc_html__( 'Existing outcomes are retained; uncertain operations are never automatically repeated.', 'vaultweave' ) . '</p></section>';
	}

	/**
	 * Return safely escaped feedback with focusable native status semantics.
	 *
	 * @param mixed $result Actual operation outcome.
	 * @return string Feedback HTML.
	 */
	private static function vwv_notice( $result ) {
		$error = is_wp_error( $result );
		return '<div class="vwv-access vwv-access-notice" role="' . ( $error ? 'alert' : 'status' ) . '" tabindex="-1" data-vwv-access-feedback><p>' . esc_html( $error ? $result->get_error_message() : __( 'The action was recorded. A queued email is not confirmation of delivery.', 'vaultweave' ) ) . '</p></div>';
	}

	/**
	 * Handle native POST and render a private response without external redirects.
	 *
	 * @return void
	 */
	public static function vwv_handle() {
		self::vwv_private();
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'POST' !== $method ) {
			wp_die( esc_html__( 'Use the access form to submit this action.', 'vaultweave' ), '', array( 'response' => 405 ) );
		}
		if ( isset( $_POST['vwv_client'] ) ) {
			self::vwv_client_handle();
			return;
		}
		$raw       = map_deep( wp_unslash( $_POST ), 'sanitize_textarea_field' );
		$operation = isset( $raw['operation'] ) && is_string( $raw['operation'] ) ? sanitize_key( $raw['operation'] ) : '';
		$input     = self::vwv_input( $raw );
		if ( is_wp_error( $input ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) ) {
			wp_die( esc_html__( 'This access form has expired. Open it again before submitting.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$upload = array();
		if ( isset( $_FILES['vwv_upload']['tmp_name'], $_FILES['vwv_upload']['name'], $_FILES['vwv_upload']['error'], $_FILES['vwv_upload']['size'] ) && is_string( $_FILES['vwv_upload']['tmp_name'] ) && is_string( $_FILES['vwv_upload']['name'] ) ) {
			$upload = array(
				'tmp_name' => sanitize_text_field( $_FILES['vwv_upload']['tmp_name'] ),
				'name'     => sanitize_file_name( $_FILES['vwv_upload']['name'] ),
				'error'    => absint( $_FILES['vwv_upload']['error'] ),
				'size'     => absint( $_FILES['vwv_upload']['size'] ),
				'type'     => '',
			);
			if ( ! is_uploaded_file( $upload['tmp_name'] ) || UPLOAD_ERR_OK !== $upload['error'] ) {
				wp_die( esc_html__( 'The submitted upload is invalid.', 'vaultweave' ), '', array( 'response' => 400 ) );
			}
		}
		$result = self::vwv_execute( $operation, $raw, $upload );
		if ( ! is_wp_error( $result ) && is_array( $result ) && isset( $result['csv'] ) ) {
			header( 'Content-Type: text/csv; charset=UTF-8' );
			header( 'Content-Disposition: attachment; filename="vaultweave-email-requests.csv"' );
			$output = new SplFileObject( 'php://output', 'w' );
			foreach ( $result['csv'] as $row ) {
				$output->fputcsv( $row, ',', '"', '' );
			}
			exit;
		}
		$html = self::vwv_notice( $result );
		if ( ! is_wp_error( $result ) && is_array( $result ) && isset( $result['secret'], $result['recovery'] ) ) {
			$html .= self::vwv_totp_result( $result, $input );
		} elseif ( ! is_wp_error( $result ) && is_array( $result ) && isset( $result['url'] ) ) {
			$html .= '<section class="vwv-access"><h2>' . esc_html__( 'Private link issued', 'vaultweave' ) . '</h2><p>' . esc_html__( 'This private link is displayed once. Keep it private and share it only with the intended recipient.', 'vaultweave' ) . '</p><a rel="noreferrer" href="' . esc_url( $result['url'] ) . '">' . esc_html__( 'Open private link', 'vaultweave' ) . '</a></section>';
		} elseif ( ! is_wp_error( $result ) && is_array( $result ) && isset( $result['request'], $result['token'] ) ) {
			$html .= '<section class="vwv-access"><p>' . esc_html( '' !== $result['token'] ? __( 'Keep this invitation secret privately. It is displayed once and permits submission only.', 'vaultweave' ) : __( 'The assigned account can open this request after signing in. No visitor secret was issued.', 'vaultweave' ) ) . '</p><p>' . esc_html__( 'Request ID:', 'vaultweave' ) . ' ' . esc_html( $result['request'] ) . '</p>';
			if ( '' !== $result['token'] ) {
				$html .= '<pre>' . esc_html( $result['token'] ) . '</pre>';
			}
			$html .= '</section>';
			$html .= self::vwv_render_entry( $result['request'], $result['token'] );
		} elseif ( ! is_wp_error( $input ) && $input['request'] ) {
			$request = self::vwv_request( $input['request'] );
			$html   .= ! is_wp_error( $request ) && 'access' === $request['kind'] ? self::vwv_manager( $request['file'] ) : self::vwv_render_request( $input['request'], $input['token'], is_wp_error( $result ) ? $input['comment'] : '' );
		} elseif ( ! is_wp_error( $input ) && $input['file'] ) {
			$html .= 'export' === $operation ? self::vwv_manager( $input['file'] ) : self::vwv_render( $input['file'], $input['grant'], $input['token'] );
		} elseif ( 'create' === $operation ) {
			$html .= self::vwv_manager();
		}
		self::vwv_response( $html, is_wp_error( $result ) ? 400 : 200 );
		exit;
	}
	/**
	 * Defines exact native form attributes while retaining sanitized rich terms.
	 *
	 * @since 1.0.0
	 * @return array Per-tag KSES contract for the access components.
	 */
	public static function vwv_allowed_html() {
		$allowed = wp_kses_allowed_html( 'post' );
		$tags    = array(
			'section' => array( 'class', 'id', 'aria-label' ),
			'div'     => array( 'class', 'id', 'role', 'tabindex', 'data-vwv-access-feedback' ),
			'form'    => array( 'class', 'id', 'method', 'enctype', 'action', 'aria-label', 'data-vwv-access-client' ),
			'input'   => array( 'class', 'id', 'name', 'value', 'type', 'required', 'checked', 'disabled', 'maxlength', 'minlength', 'pattern', 'inputmode', 'autocomplete' ),
			'label'   => array( 'class', 'for' ),
			'button'  => array( 'class', 'type', 'name', 'value', 'disabled' ),
			'select'  => array( 'class', 'id', 'name', 'required', 'disabled', 'multiple', 'size', 'aria-label' ),
			'option'  => array( 'value', 'selected', 'disabled', 'label' ),
			'pre'     => array( 'class' ),
			'code'    => array( 'class' ),
		);
		foreach ( $tags as $tag => $attributes ) {
			$allowed[ $tag ] = array_fill_keys( $attributes, true );
		}
		return $allowed;
	}

	/**
	 * Renders actual request management at the existing Requests extension.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_admin_requests() {
		$page = filter_input(
			INPUT_GET,
			'vwv_request_page',
			FILTER_VALIDATE_INT,
			array(
				'options' => array(
					'min_range' => 1,
					'max_range' => 10000,
				),
			)
		);
		$html = false === $page ? self::vwv_notice( self::vwv_error( 'page' ) ) : self::vwv_manager( 0, null === $page ? 1 : $page );
		echo wp_kses( $html, self::vwv_allowed_html() );
	}

	/**
	 * Adds file-scoped requests at the actual file editor extension.
	 *
	 * @since 1.0.0
	 * @param int $file Existing native file ID.
	 * @return void
	 */
	public static function vwv_admin_file( $file ) {
		echo wp_kses( self::vwv_manager( $file ), self::vwv_allowed_html() );
	}

	/**
	 * Renders a secret-free invitation destination and private POST entry.
	 *
	 * The optional prefill is used only in the original once-only creation result.
	 * Invitation authority is rechecked from persisted data after submission.
	 *
	 * @since 1.0.0
	 * @param int    $request Optional newly created exact request ID.
	 * @param string $token Optional once-only visitor secret.
	 * @return string Escaped private entry form or safe failure.
	 */
	public static function vwv_render_entry( $request = 0, $token = '' ) {
		self::vwv_assets();
		if ( ! is_int( $request ) || $request < 0 || $request > 999999999999999 || ! is_string( $token ) || ( '' !== $token && ( ! $request || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) ) ) ) {
			return self::vwv_notice( self::vwv_error( 'entry' ) );
		}
		$id    = wp_unique_id( 'vwv-invitation-' );
		$url   = admin_url( 'admin-post.php?action=vwv_access_entry' );
		$html  = '<section class="vwv-access"><h2>' . esc_html__( 'Open a private invitation', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Use the request ID and visitor secret supplied privately by the manager. An assigned account must sign in and can leave the secret empty. This invitation permits submission only; it does not grant file downloads.', 'vaultweave' ) . '</p><p><a rel="noreferrer" href="' . esc_url( $url ) . '">' . esc_html__( 'Private invitation entry', 'vaultweave' ) . '</a></p>';
		$html .= '<form class="vwv-access-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_access_entry"><input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( 'vwv_access_entry' ) ) . '">';
		$html .= '<label for="' . esc_attr( $id . '-request' ) . '">' . esc_html__( 'Request ID', 'vaultweave' ) . '</label><input id="' . esc_attr( $id . '-request' ) . '" type="text" name="request" inputmode="numeric" pattern="[1-9][0-9]{0,14}" maxlength="15" required autocomplete="off" value="' . esc_attr( $request ? $request : '' ) . '">';
		$html .= '<label for="' . esc_attr( $id . '-token' ) . '">' . esc_html__( 'Invitation secret (visitors only)', 'vaultweave' ) . '</label><input id="' . esc_attr( $id . '-token' ) . '" type="password" name="token" pattern="[a-f0-9]{64}" minlength="64" maxlength="64" autocomplete="off" value="' . esc_attr( $token ) . '">';
		return $html . '<button type="submit">' . esc_html__( 'Open private request', 'vaultweave' ) . '</button></form></section>';
	}

	/**
	 * Validates native entry nonce and current exact persisted request authority.
	 *
	 * @since 1.0.0
	 * @param array $raw Untrusted POST fields only.
	 * @return string|WP_Error Actual authorized intake HTML or generic failure.
	 */
	private static function vwv_open_entry( array $raw ) {
		$input = self::vwv_input( $raw );
		if ( is_wp_error( $input ) || ! wp_verify_nonce( $input['_wpnonce'], 'vwv_access_entry' ) ) {
			return self::vwv_error( 'entry' );
		}
		$data = self::vwv_request( $input['request'] );
		if ( is_wp_error( $data ) || 'intake' !== $data['kind'] || ! self::vwv_request_actor( $data, $input['token'] ) ) {
			return self::vwv_error( 'entry' );
		}
		return self::vwv_render_request( $input['request'], $input['token'] );
	}

	/**
	 * Handles a blank GET or a nonced private POST without query secrets.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_entry() {
		self::vwv_private();
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'GET' === $method ) {
			self::vwv_response( self::vwv_render_entry(), 200 );
			exit;
		}
		if ( 'POST' !== $method ) {
			wp_die( esc_html__( 'Use the private invitation entry form.', 'vaultweave' ), '', array( 'response' => 405 ) );
		}
		$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'vwv_access_entry' ) ) {
			wp_die( esc_html__( 'This private invitation form has expired. Open it again before submitting.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$raw    = map_deep( wp_unslash( $_POST ), 'sanitize_textarea_field' );
		$result = self::vwv_open_entry( $raw );
		$html   = is_wp_error( $result ) ? self::vwv_notice( $result ) . self::vwv_render_entry() : $result;
		self::vwv_response( $html, is_wp_error( $result ) ? 403 : 200 );
		exit;
	}

	/**
	 * Marks only actual private access responses as uncacheable.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_private() {
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Cache-Control: private, no-store, max-age=0' );
			header( 'Referrer-Policy: no-referrer' );
		}
	}

	/**
	 * Emits the same precise safe form contract for every private response.
	 *
	 * @since 1.0.0
	 * @param string $html Actual escaped component HTML.
	 * @param int    $status Actual fixed HTTP response status.
	 * @return void
	 */
	private static function vwv_response( $html, $status ) {
		self::vwv_private();
		status_header( $status );
		header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset', 'UTF-8' ) );
		echo '<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html__( 'VaultWeave access', 'vaultweave' ) . '</title>';
		wp_head();
		echo '</head><body>' . wp_kses( $html, self::vwv_allowed_html() );
		wp_footer();
		echo '</body></html>';
	}

	/**
	 * Whether existing forms are rendering for the volatile package client.
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private static $vwv_client_render = false;

	/**
	 * Issues a component-opening nonce without granting file or byte access.
	 *
	 * @since 1.0.0
	 * @param int $file Exact currently visible file ID.
	 * @return string|WP_Error Native nonce or unavailable current metadata.
	 */
	public static function vwv_open_nonce( $file ) {
		if ( ! is_int( $file ) || $file < 1 || true !== VWV_Policy::vwv_visible( $file, get_current_user_id() ) ) {
			return self::vwv_error( 'subject' );
		}
		return wp_create_nonce( 'vwv_access_open_' . $file );
	}

	/**
	 * Renders existing scoped gates without placing a token into returned HTML.
	 *
	 * @since 1.0.0
	 * @param array $input Validated exact file and grant fields.
	 * @param mixed $result Optional. Actual existing operation result. Default null.
	 * @return string Existing escaped gates and actual operation feedback.
	 */
	private static function vwv_client_html( array $input, $result = null ) {
		$previous                = self::$vwv_client_render;
		self::$vwv_client_render = true;
		try {
			$html = null === $result ? '' : self::vwv_notice( $result );
			if ( is_array( $result ) && isset( $result['secret'], $result['recovery'] ) ) {
				$html .= self::vwv_totp_result( $result, $input );
			}
			return $html . self::vwv_render( $input['file'], $input['grant'], $input['token'] );
		} finally {
			self::$vwv_client_render = $previous;
		}
	}

	/**
	 * Reuses the once-only native authenticator display in either response mode.
	 *
	 * @since 1.0.0
	 * @param array $result Actual successful Workflow setup result.
	 * @param array $input Validated operation scope.
	 * @return string Private setup HTML with the existing activation form.
	 */
	private static function vwv_totp_result( array $result, array $input ) {
		$html = '<section class="vwv-access"><h2>' . esc_html__( 'Save your authenticator and recovery codes', 'vaultweave' ) . '</h2><p>' . esc_html__( 'These values are shown once. Store them privately. Confirm an authenticator code within ten minutes.', 'vaultweave' ) . '</p><p><code>' . esc_html( $result['secret'] ) . '</code></p><pre>' . esc_html( implode( "\n", $result['recovery'] ) ) . '</pre>';
		return $html . self::vwv_form( 'totp_activate', array_intersect_key( $input, array_flip( array( 'file', 'grant', 'token', 'kind', 'required', 'revision' ) ) ), self::vwv_field( 'code', __( 'Authenticator code', 'vaultweave' ) ), __( 'Activate authenticator', 'vaultweave' ) ) . '</section>';
	}

	/**
	 * Composes existing nonced gates for the actual package browser subject.
	 *
	 * @since 1.0.0
	 * @param array $raw Already unslashed bounded native scalar POST fields.
	 * @return array|WP_Error Safe current gate HTML or an actual denied action.
	 */
	private static function vwv_client_result( array $raw ) {
		$allowed = array( 'action', 'operation', 'vwv_client', 'file', 'grant', 'token', '_wpnonce', 'kind', 'required', 'revision', 'challenge', 'code', 'email', 'accept', 'recovery' );
		if ( ! is_ssl() || array_diff( array_keys( $raw ), $allowed ) || count( $raw ) > 15 || '1' !== ( $raw['vwv_client'] ?? null ) || 'vwv_access' !== ( $raw['action'] ?? null ) ) {
			return self::vwv_error( 'client' );
		}
		foreach ( $raw as $value ) {
			if ( ! is_string( $value ) || strlen( $value ) > 512 ) {
				return self::vwv_error( 'input' );
			}
		}
		$input     = self::vwv_input( $raw );
		$operation = $raw['operation'] ?? '';
		if ( is_wp_error( $input ) || $input['file'] < 1 || true !== VWV_Policy::vwv_visible( $input['file'], get_current_user_id() ) || ( get_current_user_id() && '' === wp_get_session_token() ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( 'open_gates' === $operation ) {
			if ( array_diff( array_keys( $raw ), array( 'action', 'operation', 'vwv_client', 'file', 'grant', 'token', '_wpnonce' ) ) || ! wp_verify_nonce( $input['_wpnonce'], 'vwv_access_open_' . $input['file'] ) || true !== self::vwv_subject( $input['file'], $input['grant'], $input['token'] ) ) {
				return self::vwv_error( 'subject' );
			}
			$html = self::vwv_client_html( $input );
		} else {
			if ( ! in_array( $operation, array( 'terms', 'email', 'confirm', 'resend', 'factor', 'totp_begin', 'totp_activate' ), true ) ) {
				return self::vwv_error( 'client' );
			}
			$result = self::vwv_execute( $operation, $raw );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$html = self::vwv_client_html( $input, $result );
		}
		$response = array(
			'file'  => $input['file'],
			'grant' => $input['grant'],
			'html'  => wp_kses( $html, self::vwv_allowed_html() ),
		);
		$json     = wp_json_encode( $response );
		return ! is_string( $json ) || strlen( $json ) > 524288 ? self::vwv_error( 'response_size' ) : $response;
	}

	/**
	 * Handles only the existing controller's bounded private client response.
	 *
	 * @since 1.0.0
	 */
	private static function vwv_client_handle() {
		$raw       = map_deep( wp_unslash( $_POST ), 'sanitize_textarea_field' );
		$input     = self::vwv_input( $raw );
		$operation = $raw['operation'] ?? '';
		$action    = ! is_wp_error( $input ) && 'open_gates' === $operation ? 'vwv_access_open_' . $input['file'] : ( is_wp_error( $input ) ? '' : self::vwv_nonce_action( $operation, $input ) );
		$result    = is_wp_error( $input ) || ! wp_verify_nonce( $input['_wpnonce'], $action ) ? self::vwv_error( 'nonce' ) : self::vwv_client_result( $raw );
		self::vwv_private();
		header( 'X-Content-Type-Options: nosniff' );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => self::vwv_error( 'client' )->get_error_message() ), 400 );
		}
		wp_send_json_success( $result );
	}
	/**
	 * Authenticates an entry secret before any requirement claims can be derived.
	 *
	 * This does not seal claims, issue a grant or authorize private file bytes.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact native file.
	 * @param string $grant Canonical grant ID or empty for native account entry.
	 * @param string $token Actual private token or empty.
	 * @return true|WP_Error Current genuine entry identity.
	 */
	public static function vwv_entry_subject( $file, $grant = '', $token = '' ) {
		$subject = self::vwv_subject( $file, $grant, $token );
		if ( true !== $subject || '' === $grant ) {
			return $subject;
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? null : ( $state['grants'][ $grant ] ?? null );
		if ( ! is_array( $data ) || ( $data['file'] ?? null ) !== $file || false !== ( $data['revoked'] ?? null ) || ! is_string( $data['token_digest'] ?? null ) || ! hash_equals( $data['token_digest'], hash( 'sha256', $token ) ) || ( ! empty( $data['user'] ) && get_current_user_id() !== $data['user'] ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( ! array_key_exists( 'forms', $data ) ) {
			return true;
		}
		return is_callable( array( 'VWV_Delivery', 'vwv_form_subject' ) ) ? VWV_Delivery::vwv_form_subject( $state, $file, get_current_user_id(), $grant, $token ) : self::vwv_error( 'subject' );
	}

	/**
	 * Genuine request-local bot binding observations, never a permission cache.
	 *
	 * @var array<int,array>
	 */
	private static array $vwv_bot_scopes = array();

	/**
	 * Creates a fixed hook-free binding error.
	 *
	 * @since 1.0.0
	 * @param string $reason Nonsecret fixed reason.
	 * @return WP_Error Safe binding denial.
	 */
	private static function vwv_bot_error( string $reason ): WP_Error {
		$error                                       = new WP_Error();
		$error->errors[ 'vwv_bot_scope_' . $reason ] = array( '' );
		return $error;
	}

	/**
	 * Checks immutable native scalar trees without changing Admission limits.
	 *
	 * @since 1.0.0
	 * @param array $value Relevant native projection.
	 * @return bool Whether hashing cannot traverse mutable aliases or objects.
	 */
	private static function vwv_bot_tree( array $value ): bool {
		$stack = array( $value );
		while ( $stack ) {
			$row = array_pop( $stack );
			foreach ( array_keys( $row ) as $key ) {
				if ( null !== ReflectionReference::fromArrayElement( $row, $key ) ) {
					return false;
				}
				$item = $row[ $key ];
				if ( is_array( $item ) ) {
					$stack[] = $item;
				} elseif ( ! is_null( $item ) && ! is_bool( $item ) && ! is_int( $item ) && ! is_string( $item ) && ! ( is_float( $item ) && is_finite( $item ) ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Pins only existing relevant authority namespaces, without reading storage.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied actual Admission state.
	 * @return array|WP_Error Exact presence/value observations.
	 */
	private static function vwv_bot_pins( array $state ): array|WP_Error {
		$values = array();
		foreach ( array( 'policies', 'grants', 'workflows', 'entitlements', 'commerce', 'paypal', 'payment_credentials', 'gate_configuration', 'uploads' ) as $key ) {
			$present = array_key_exists( $key, $state );
			if ( $present && null !== ReflectionReference::fromArrayElement( $state, $key ) ) {
				return self::vwv_bot_error( 'state' );
			}
			$values[ $key ] = array( $present, $present ? $state[ $key ] : null );
		}
		return self::vwv_bot_tree( $values ) ? $values : self::vwv_bot_error( 'state' );
	}

	/**
	 * Observes exact native cookies without invoking native identity callbacks.
	 *
	 * @since 1.0.0
	 * @param int $file Optional existing per-file guest continuity cookie.
	 * @return array|WP_Error Current raw private observations.
	 */
	private static function vwv_bot_cookies( int $file ): array|WP_Error {
		$cookies = $_COOKIE;
		if ( ! is_array( $cookies ) ) {
			return self::vwv_bot_error( 'cookie' );
		}
		$keys = defined( 'LOGGED_IN_COOKIE' ) ? array( LOGGED_IN_COOKIE ) : array();
		if ( $file > 0 ) {
			$keys[] = 'vwv_package_' . $file;
		}
		$result = array();
		foreach ( $keys as $key ) {
			$present = array_key_exists( $key, $cookies );
			$value   = $present ? $cookies[ $key ] : null;
			if ( $present && ( null !== ReflectionReference::fromArrayElement( $cookies, $key ) || ! is_string( $value ) || 8192 < strlen( $value ) ) ) {
				return self::vwv_bot_error( 'cookie' );
			}
			$result[ $key ] = array( $present, $value );
		}
		return $result;
	}

	/**
	 * Captures actual request identity before any original native validation.
	 *
	 * This is outside-only preparation, not a permission or session issuer.
	 *
	 * @since 1.0.0
	 * @return array Exact request identity, including raw private native observations.
	 */
	private static function vwv_bot_native(): array {
		$user = wp_get_current_user();
		return array(
			'user'        => $user,
			'actor'       => get_current_user_id(),
			'session'     => wp_get_session_token(),
			'data_object' => $user instanceof WP_User && is_object( $user->data ) ? $user->data : null,
			'data'        => $user instanceof WP_User && is_object( $user->data ) ? get_object_vars( $user->data ) : null,
			'roles'       => $user instanceof WP_User ? $user->roles : null,
			'cookies'     => self::vwv_bot_cookies( 0 ),
		);
	}

	/**
	 * Retains an actual outside observation under an unforgeable object.
	 *
	 * @since 1.0.0
	 * @param array  $opening Exact native identity captured before original validation.
	 * @param array  $state Actual outside native state.
	 * @param string $surface Native surface.
	 * @param array  $source Current verified source projection, never a path DTO.
	 * @param array  $selection Exact server-validated operation selection.
	 * @param array  $files Unique current file IDs.
	 * @param int    $file Primary file or genuine non-file zero.
	 * @param string $guest Verified native continuity, never account authority.
	 * @param int    $deadline Existing native deadline or zero.
	 * @return object|WP_Error Genuine bounded request-local scope.
	 */
	private static function vwv_bot_keep( array $opening, array $state, string $surface, array $source, array $selection, array $files, int $file, string $guest = '', int $deadline = 0 ): object {
		$user    = wp_get_current_user();
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		$cookies = self::vwv_bot_cookies( $file );
		$pins    = self::vwv_bot_pins( $state );
		if ( self::vwv_bot_native() !== $opening || 16 <= count( self::$vwv_bot_scopes ) || ! $user instanceof WP_User || ! is_object( $user->data ) || ! is_array( $user->roles ) || ( $GLOBALS['current_user'] ?? null ) !== $user || $user->ID !== $actor || ! is_string( $session ) || ( $actor > 0 ? '' === $session || '' !== $guest : 32 > strlen( $guest ) || 512 < strlen( $guest ) ) || $cookies instanceof WP_Error || $pins instanceof WP_Error || ! self::vwv_bot_tree( array( $source, $selection, $user->roles, get_object_vars( $user->data ) ) ) ) {
			return self::vwv_bot_error( 'native' );
		}
		$expires = $deadline > 0 ? min( time() + 60, $deadline ) : time() + 60;
		if ( $expires <= time() ) {
			return self::vwv_bot_error( 'expired' );
		}
		$subject = hash_hmac( 'sha256', maybe_serialize( array( $actor, $session, $guest, $surface, $file ) ), wp_salt( 'nonce' ) );
		$object  = new stdClass();
		self::$vwv_bot_scopes[ spl_object_id( $object ) ] = array(
			'object'      => $object,
			'user'        => $user,
			'actor'       => $actor,
			'data_object' => $user->data,
			'data'        => get_object_vars( $user->data ),
			'roles'       => $user->roles,
			'cookies'     => $cookies,
			'pins'        => $pins,
			'expires'     => $expires,
			'dto'         => array(
				'surface' => $surface,
				'action'  => 'upload' === $surface ? 'intake' : $surface,
				'subject' => $subject,
				'binding' => array(
					'scope'     => hash( 'sha256', maybe_serialize( array( $surface, $subject, $file, $files ) ) ),
					'source'    => hash( 'sha256', maybe_serialize( $source ) ),
					'selection' => hash( 'sha256', maybe_serialize( array( $selection, $pins['gate_configuration'] ) ) ),
				),
				'guest'   => $guest,
				'files'   => $files,
				'file'    => $file,
			),
		);
		return $object;
	}

	/**
	 * Validates native binding only; the consumer retains all permission checks.
	 *
	 * @since 1.0.0
	 * @param array  $state Supplied current Admission candidate.
	 * @param object $native_scope Exact issuer-owned request-local object.
	 * @return array|WP_Error Internal pathless binding or safe denial.
	 */
	public static function vwv_bot_candidate( array $state, object $native_scope ): array|WP_Error {
		$row = self::$vwv_bot_scopes[ spl_object_id( $native_scope ) ] ?? null;
		if ( ! is_array( $row ) || $row['object'] !== $native_scope || time() >= $row['expires'] || ( $GLOBALS['current_user'] ?? null ) !== $row['user'] || $row['user']->ID !== $row['actor'] || $row['user']->data !== $row['data_object'] || ! is_object( $row['user']->data ) || get_object_vars( $row['user']->data ) !== $row['data'] || $row['user']->roles !== $row['roles'] || self::vwv_bot_cookies( $row['dto']['file'] ) !== $row['cookies'] || self::vwv_bot_pins( $state ) !== $row['pins'] ) {
			return self::vwv_bot_error( 'changed' );
		}
		return $row['dto'];
	}

	/**
	 * Releases only the exact issuer-owned request-local scope.
	 *
	 * @since 1.0.0
	 * @param object $native_scope Previously prepared genuine object.
	 */
	public static function vwv_bot_forget( object $native_scope ): void {
		$id = spl_object_id( $native_scope );
		if ( isset( self::$vwv_bot_scopes[ $id ] ) && self::$vwv_bot_scopes[ $id ]['object'] === $native_scope ) {
			unset( self::$vwv_bot_scopes[ $id ] );
		}
	}

	/**
	 * Prepares a native intake or account operation without performing its effect.
	 *
	 * @since 1.0.0
	 * @param string $operation Actual submit, factor or enrollment operation.
	 * @param array  $native_input Exact native input and upload containers.
	 * @return object|WP_Error Genuine scope or unavailable native prerequisite.
	 */
	public static function vwv_bot_scope( string $operation, array $native_input ): object {
		$opening = self::vwv_bot_native();
		if ( ! in_array( $operation, array( 'submit', 'factor', 'totp_begin', 'totp_activate' ), true ) || array_keys( $native_input ) !== array( 'input', 'upload' ) || ! is_array( $native_input['input'] ) || ! is_array( $native_input['upload'] ) || ! self::vwv_bot_tree( $native_input ) || ( ! isset( $_SERVER['REQUEST_METHOD'] ) || ! is_string( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return self::vwv_bot_error( 'input' );
		}
		$input = self::vwv_input( $native_input['input'] );
		if ( $input instanceof WP_Error || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) ) {
			return self::vwv_bot_error( 'nonce' );
		}
		$state = VWV_Admission::vwv_read();
		if ( $state instanceof WP_Error ) {
			return self::vwv_bot_error( 'state' );
		}
		if ( 'submit' === $operation ) {
			$data = self::vwv_request( $input['request'] );
			if ( $data instanceof WP_Error || 'intake' !== $data['kind'] || 'open' !== $data['status'] || $data['deadline'] <= time() || ! self::vwv_request_actor( $data, $input['token'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $input['effect'] ) || isset( $data['effects'][ $input['effect'] ] ) || count( $data['effects'] ) >= 20 ) {
				return self::vwv_bot_error( 'request' );
			}
			$upload = $native_input['upload'];
			if ( ! is_string( $upload['tmp_name'] ?? null ) || ! is_string( $upload['name'] ?? null ) || ! is_int( $upload['size'] ?? null ) || $upload['size'] < 1 || UPLOAD_ERR_OK !== ( $upload['error'] ?? null ) || ! is_uploaded_file( $upload['tmp_name'] ) || filesize( $upload['tmp_name'] ) !== $upload['size'] ) {
				return self::vwv_bot_error( 'native_upload_unavailable' );
			}
			$digest = hash_file( 'sha256', $upload['tmp_name'] );
			if ( ! is_string( $digest ) ) {
				return self::vwv_bot_error( 'source' );
			}
			$guest = get_current_user_id() ? '' : hash_hmac( 'sha256', $data['id'] . ':' . $data['token_digest'], wp_salt( 'nonce' ) );
			return self::vwv_bot_keep(
				$opening,
				$state,
				'intake',
				array( $data, $upload['name'], $upload['size'], $digest ),
				array(
					'request' => $data['id'],
					'effect'  => $input['effect'],
				),
				array(),
				0,
				$guest,
				$data['deadline']
			);
		}
		if ( ! get_current_user_id() || true !== self::vwv_entry_subject( $input['file'], $input['grant'], $input['token'] ) || $native_input['upload'] ) {
			return self::vwv_bot_error( 'subject' );
		}
		$record = VWV_Store::vwv_record( $input['file'] );
		if ( $record instanceof WP_Error ) {
			return self::vwv_bot_error( 'file' );
		}
		if ( 'factor' === $operation ) {
			$config = $state['workflows']['requirements'][ $input['file'] ]['factor'][ $input['required'] ] ?? null;
			$map    = VWV_Policy::vwv_requirements( $state, $input['file'], 'factor' );
			if ( 'factor' !== $input['kind'] || $map instanceof WP_Error || ! is_array( $config ) || true !== ( $config['enabled'] ?? null ) || ! is_string( $config['revision'] ?? null ) || $config['revision'] !== $input['revision'] || ! in_array( $input['required'], $map, true ) ) {
				return self::vwv_bot_error( 'requirement' );
			}
		}
		$native_selection = array(
			'operation' => $operation,
			'file'      => $input['file'],
			'grant'     => $input['grant'],
			'kind'      => $input['kind'],
			'required'  => $input['required'],
			'revision'  => $input['revision'],
		);
		$deadline         = '' !== $input['grant'] ? ( $state['grants'][ $input['grant'] ]['expires'] ?? 0 ) : 0;
		return self::vwv_bot_keep( $opening, $state, 'account', array( $record, $native_selection ), $native_selection, array( $input['file'] ), $input['file'], '', $deadline );
	}
}
