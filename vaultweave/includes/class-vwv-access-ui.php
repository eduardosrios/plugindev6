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
		add_action( 'init', array( __CLASS__, 'vwv_register_request_index' ) );
		add_action( 'admin_post_vwv_access', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_nopriv_vwv_access', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_vwv_access_entry', array( __CLASS__, 'vwv_entry' ) );
		add_action( 'admin_post_nopriv_vwv_access_entry', array( __CLASS__, 'vwv_entry' ) );
		add_action( 'admin_post_vwv_access_totp_challenge', array( __CLASS__, 'vwv_account_challenge' ) );
		add_action( 'admin_post_vwv_access_totp_widget', array( __CLASS__, 'vwv_account_widget' ) );
		add_action( 'admin_post_vwv_access_intake_widget', array( __CLASS__, 'vwv_intake_widget' ) );
		add_action( 'admin_post_nopriv_vwv_access_intake_widget', array( __CLASS__, 'vwv_intake_widget' ) );
		add_action( 'vwv_admin_requests', array( __CLASS__, 'vwv_admin_requests' ) );
		add_action( 'vwv_admin_file_library', array( __CLASS__, 'vwv_admin_file' ) );
		if ( is_callable( array( 'VWV_Gate_Runtime', 'vwv_native_ready' ) ) ) {
			add_action( 'admin_post_vwv_download_gate_challenge', array( __CLASS__, 'vwv_download_challenge' ) );
			add_action( 'admin_post_nopriv_vwv_download_gate_challenge', array( __CLASS__, 'vwv_download_challenge' ) );
			add_action( 'admin_post_vwv_download_gate_widget', array( __CLASS__, 'vwv_download_widget' ) );
			add_action( 'admin_post_nopriv_vwv_download_gate_widget', array( __CLASS__, 'vwv_download_widget' ) );
			add_action( 'admin_post_vwv_download_package_intent', array( __CLASS__, 'vwv_download_package_intent' ) );
		}
	}

	/**
	 * Private lookup taxonomy for named intake candidates.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const VWV_REQUEST_TAXONOMY = 'vwv_request_recipient';

	/**
	 * Registers the internal relation with no native presentation surface.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register_request_index() {
		register_taxonomy(
			self::VWV_REQUEST_TAXONOMY,
			'vwv_request',
			array(
				'public'             => false,
				'publicly_queryable' => false,
				'query_var'          => false,
				'rewrite'            => false,
				'show_ui'            => false,
				'show_in_rest'       => false,
				'show_admin_column'  => false,
				'hierarchical'       => false,
				'capabilities'       => array(
					'manage_terms' => 'do_not_allow',
					'edit_terms'   => 'do_not_allow',
					'delete_terms' => 'do_not_allow',
					'assign_terms' => 'do_not_allow',
				),
			)
		);
	}

	/**
	 * Checks the same trusted executor types as the plugin's job queue.
	 *
	 * @since 1.0.0
	 * @return bool Whether a background projection can run.
	 */
	private static function vwv_request_index_executor(): bool {
		return wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || current_user_can( 'manage_vwv' );
	}

	/**
	 * Projects one current validated named intake without altering its data.
	 *
	 * @since 1.0.0
	 * @param int           $id Exact native request post ID.
	 * @param callable|null $claim Current owned job claim, or null for native creation.
	 * @return string|WP_Error Indexed, skipped, shell, or a projection failure.
	 */
	public static function vwv_project_request( int $id, ?callable $claim = null ) {
		if ( $id < 1 || ! taxonomy_exists( self::VWV_REQUEST_TAXONOMY ) ) {
			return self::vwv_error( 'request_index' );
		}
		if ( null === $claim ) {
			if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || ! self::vwv_manage() ) {
				return self::vwv_error( 'request_index' );
			}
		} elseif ( ! self::vwv_request_index_executor() || true !== $claim() ) {
			return self::vwv_error( 'request_index' );
		}

		$result = self::vwv_project_request_record( $id, $claim );
		return null !== $claim && ! is_wp_error( $result ) && true !== $claim() ? self::vwv_error( 'request_index' ) : $result;
	}

	/**
	 * Reads the exact request after validating its projection context.
	 *
	 * @since 1.0.0
	 * @param int           $id Exact native request post ID.
	 * @param callable|null $claim Current owned job claim, or null for native creation.
	 * @return string|WP_Error Indexed, skipped, shell, or a projection failure.
	 */
	private static function vwv_project_request_record( int $id, ?callable $claim ) {
		global $wpdb;

		wp_cache_delete( $id, 'posts' );
		wp_cache_delete( $id, 'post_meta' );
		$post = get_post( $id );
		if ( '' !== $wpdb->last_error ) {
			return self::vwv_error( 'request_index' );
		}
		if ( ! $post || 'vwv_request' !== $post->post_type || 'private' !== $post->post_status ) {
			return 'skipped';
		}
		if ( null === $claim && ! current_user_can( 'manage_vwv' ) && get_current_user_id() !== (int) $post->post_author ) {
			return self::vwv_error( 'request_index' );
		}
		$rows = get_post_meta( $id, '_vwv_access', false );
		if ( '' !== $wpdb->last_error || ! is_array( $rows ) ) {
			return self::vwv_error( 'request_index' );
		}
		if ( ! $rows ) {
			return 'shell';
		}
		$data = self::vwv_request( $id );
		if ( '' !== $wpdb->last_error ) {
			return self::vwv_error( 'request_index' );
		}
		if ( is_wp_error( $data ) || 'intake' !== $data['kind'] || $data['recipient'] < 1 ) {
			return 'skipped';
		}
		return self::vwv_project_request_term( $id, $data['recipient'], $claim );
	}

	/**
	 * Sets the single exact internal relationship and verifies its readback.
	 *
	 * @since 1.0.0
	 * @param int           $id Validated private request.
	 * @param int           $recipient Positive account from the canonical request.
	 * @param callable|null $claim Current owned job claim, or null for native creation.
	 * @return string|WP_Error Indexed or a projection failure.
	 */
	private static function vwv_project_request_term( int $id, int $recipient, ?callable $claim ) {
		global $wpdb;

		$slug = 'recipient-' . $recipient;
		$term = get_term_by( 'slug', $slug, self::VWV_REQUEST_TAXONOMY );
		if ( '' !== $wpdb->last_error ) {
			return self::vwv_error( 'request_index' );
		}
		if ( ! $term ) {
			if ( null !== $claim && true !== $claim() ) {
				return self::vwv_error( 'request_index' );
			}
			wp_insert_term( $slug, self::VWV_REQUEST_TAXONOMY, array( 'slug' => $slug ) );
			// A concurrent creator may have inserted this exact term.
			$term = get_term_by( 'slug', $slug, self::VWV_REQUEST_TAXONOMY );
		}
		if ( '' !== $wpdb->last_error || ! $term instanceof WP_Term || $slug !== $term->slug || self::VWV_REQUEST_TAXONOMY !== $term->taxonomy || $term->term_id < 1 ) {
			return self::vwv_error( 'request_index' );
		}
		$expected = array( (int) $term->term_id );
		$actual   = wp_get_object_terms( $id, self::VWV_REQUEST_TAXONOMY, array( 'fields' => 'ids' ) );
		if ( '' !== $wpdb->last_error || ! is_array( $actual ) ) {
			return self::vwv_error( 'request_index' );
		}
		if ( array_map( 'intval', $actual ) !== $expected ) {
			if ( null !== $claim && true !== $claim() ) {
				return self::vwv_error( 'request_index' );
			}
			$write = wp_set_object_terms( $id, $expected, self::VWV_REQUEST_TAXONOMY );
			if ( '' !== $wpdb->last_error || is_wp_error( $write ) ) {
				return self::vwv_error( 'request_index' );
			}
			$actual = wp_get_object_terms( $id, self::VWV_REQUEST_TAXONOMY, array( 'fields' => 'ids' ) );
			if ( '' !== $wpdb->last_error || ! is_array( $actual ) || array_map( 'intval', $actual ) !== $expected ) {
				return self::vwv_error( 'request_index' );
			}
		}
		return 'indexed';
	}

	/**
	 * Processes one keyset batch of existing native requests.
	 *
	 * The caller persists the verified cursor and retains exact current shells
	 * for a later check. An error leaves that batch eligible for idempotent retry.
	 *
	 * @since 1.0.0
	 * @param int           $after Previous positive ID, or zero at the start.
	 * @param int           $upper Frozen inclusive high-water ID.
	 * @param int           $cutoff Frozen cutoff represented as a UTC timestamp.
	 * @param int           $size Maximum number of rows, one through thirty-two.
	 * @param callable|null $claim Required current owned job claim.
	 * @return array|WP_Error Cursor, completion marker and observed shell IDs.
	 */
	public static function vwv_project_request_batch( int $after, int $upper, int $cutoff, int $size = 32, ?callable $claim = null ) {
		global $wpdb;

		if ( ! self::vwv_request_index_executor() || ! taxonomy_exists( self::VWV_REQUEST_TAXONOMY ) || $after < 0 || $upper < $after || $cutoff < 1 || $cutoff > time() || $size < 1 || $size > 32 || null === $claim || true !== $claim() ) {
			return self::vwv_error( 'request_index' );
		}
		$result = array(
			'cursor'   => $after,
			'complete' => true,
			'shells'   => array(),
		);
		if ( $after === $upper ) {
			return $result;
		}

		$query = new WP_Query();
		$scope = static function ( $where, $candidate ) use ( $query, $after, $upper, $wpdb ) {
			if ( $candidate === $query ) {
				$where .= $wpdb->prepare( " AND {$wpdb->posts}.ID > %d AND {$wpdb->posts}.ID <= %d", $after, $upper );
			}
			return $where;
		};
		add_filter( 'posts_where', $scope, PHP_INT_MAX, 2 );
		try {
			$ids = $query->query(
				array(
					'post_type'              => 'vwv_request',
					'post_status'            => 'private',
					'fields'                 => 'ids',
					'posts_per_page'         => $size,
					'orderby'                => 'ID',
					'order'                  => 'ASC',
					'date_query'             => array(
						array(
							'column'    => 'post_date_gmt',
							'after'     => gmdate( 'Y-m-d H:i:s', $cutoff ),
							'inclusive' => true,
						),
					),
					'no_found_rows'          => true,
					'cache_results'          => false,
					'update_post_term_cache' => false,
					'update_post_meta_cache' => false,
					'suppress_filters'       => false,
				)
			);
		} finally {
			remove_filter( 'posts_where', $scope, PHP_INT_MAX );
		}
		if ( '' !== $wpdb->last_error || ! is_array( $ids ) || ! array_is_list( $ids ) || count( $ids ) > $size ) {
			return self::vwv_error( 'request_index' );
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id <= $result['cursor'] || $id > $upper ) {
				return self::vwv_error( 'request_index' );
			}
			$status = self::vwv_project_request( $id, $claim );
			if ( is_wp_error( $status ) ) {
				return $status;
			}
			if ( 'shell' === $status ) {
				$result['shells'][] = $id;
			}
			$result['cursor'] = $id;
		}
		$result['complete'] = count( $ids ) < $size || $upper === $result['cursor'];
		return true === $claim() ? $result : self::vwv_error( 'request_index' );
	}

	/**
	 * Completes the optional index step after a native request was saved.
	 *
	 * @since 1.0.0
	 * @param int $id Exact already-persisted request.
	 * @return bool Whether its portal relationship was verified now.
	 */
	private static function vwv_finish_request_index( int $id ): bool {
		try {
			$indexed = 'indexed' === self::vwv_project_request( $id );
		} catch ( Throwable ) {
			$indexed = false;
		}
		if ( $indexed ) {
			return true;
		}

		try {
			VWV_Store::vwv_job(
				'request_index_repair',
				array(
					'version' => 1,
					'request' => $id,
				),
				'request-index-v1:' . $id
			);
		} catch ( Throwable ) {
			// The scheduled sweep can still discover the saved request.
			return false;
		}
		return false;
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
		if ( ! is_array( $data ) || ( $data['file'] ?? null ) !== $file || false !== ( $data['revoked'] ?? null ) || ! is_int( $data['user'] ?? null ) || ( $data['user'] && $data['user'] !== $user ) || ! in_array( $data['mode'] ?? '', array( 'bearer', 'recipient', 'shared' ), true ) || ! is_string( $data['token_digest'] ?? null ) || ! hash_equals( $data['token_digest'], hash( 'sha256', $token ) ) || ! is_int( $data['starts'] ?? null ) || ! is_int( $data['expires'] ?? null ) || ( $data['starts'] && $data['starts'] > time() ) || ( $data['expires'] && $data['expires'] <= time() ) || ! is_int( $data['max_uses'] ?? null ) || ( $data['max_uses'] && ( $state['usage']['scopes'][ 'link:' . $grant ]['count'] ?? 0 ) >= $data['max_uses'] ) ) {
			return self::vwv_error( 'grant' );
		}
		if ( 'shared' === $data['mode'] && ( $user < 1 || 0 !== $data['user'] || 0 === $data['expires'] || 0 !== $data['max_uses'] || ! VWV_Policy::vwv_valid_shared_use( $data['shared_use'] ?? null ) ) ) {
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
		if ( '' !== ( $input['terms_return'] ?? '' ) ) {
			$bound[] = $input['terms_return'];
		}
		if ( '' !== ( $input['factor_return'] ?? '' ) ) {
			$bound[] = array( 'factor_return' => $input['factor_return'] );
		}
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
			'file'          => 0,
			'request'       => 0,
			'recipient'     => 0,
			'deadline'      => 0,
			'grant'         => '',
			'token'         => '',
			'required'      => '',
			'kind'          => '',
			'revision'      => '',
			'challenge'     => '',
			'effect'        => '',
			'code'          => '',
			'email'         => '',
			'title'         => '',
			'comment'       => '',
			'accept'        => '',
			'terms_return'  => '',
			'factor_return' => '',
			'recovery'      => '',
			'mode'          => 'instant',
			'_wpnonce'      => '',
		);
		$lengths  = array(
			'comment'       => 4000,
			'terms_return'  => 4096,
			'factor_return' => 4096,
		);
		$input    = array_intersect_key( $raw, $defaults ) + $defaults;
		foreach ( $input as $key => $value ) {
			if ( is_int( $defaults[ $key ] ) ) {
				if ( ! is_int( $value ) && ( ! is_string( $value ) || ! preg_match( '/^[0-9]{1,15}$/D', $value ) ) ) {
					return self::vwv_error( 'input' );
				}
				$input[ $key ] = (int) $value;
			} elseif ( ! is_string( $value ) || strlen( $value ) > ( $lengths[ $key ] ?? 512 ) ) {
				return self::vwv_error( 'input' );
			}
		}
		return $input;
	}

	/**
	 * Accepts the nonce-bound return only for a signed-in ordinary Authenticator flow.
	 *
	 * @since 1.0.0
	 * @param string $operation Current native operation.
	 * @param array  $input Already validated native fields.
	 * @return string Published detail return or an empty string.
	 */
	private static function vwv_detail_factor_return( string $operation, array $input ): string {
		$return = $input['factor_return'];
		if ( '' === $return || ! in_array( $operation, array( 'totp_begin', 'totp_activate', 'factor', 'email', 'confirm', 'resend' ), true )
			|| ! get_current_user_id() || ! is_ssl() || '' === wp_get_session_token()
			|| 'factor' !== $input['kind'] || '' !== $input['grant'] || '' !== $input['token'] || '' !== $input['terms_return'] || '' !== $input['email']
			|| ! self::vwv_factor_detail_url( $return ) ) {
			return '';
		}
		return $return;
	}

	/**
	 * Checks a canonical same-origin return to an actual published mount.
	 *
	 * @since 1.0.0
	 * @param string $url Current ordinary detail URL.
	 * @return bool Whether the shared native return policy preserves the published URL.
	 */
	private static function vwv_factor_detail_url( string $url ): bool {
		if ( '' === $url || VWV_Frontend::vwv_return_url( $url ) !== $url ) {
			return false;
		}
		$post_id = url_to_postid( $url );
		return $post_id > 0 && 'publish' === get_post_status( $post_id );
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
		$detail_factor = '' !== $input['factor_return'];
		if ( $detail_factor && '' === self::vwv_detail_factor_return( $operation, $input ) ) {
			return self::vwv_error( 'subject' );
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
		$enrollment = in_array( $operation, array( 'totp_begin', 'totp_activate' ), true );
		if ( $detail_factor || ! $enrollment ) {
			$state  = VWV_Admission::vwv_read();
			$config = is_wp_error( $state ) ? null : ( $state['workflows']['requirements'][ $input['file'] ][ $input['kind'] ][ $input['required'] ] ?? null );
			$map    = is_wp_error( $state ) ? $state : VWV_Policy::vwv_requirements( $state, $input['file'], $input['kind'] );
			if ( is_wp_error( $map ) || ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) || ! in_array( $input['required'], $map, true ) || ! is_string( $config['revision'] ?? null ) || ! hash_equals( $config['revision'], $input['revision'] ) ) {
				return self::vwv_error( 'revision' );
			}
			if ( $detail_factor ) {
				$operation_matches = match ( $config['mode'] ?? '' ) {
					'totp'  => in_array( $operation, array( 'totp_begin', 'totp_activate', 'factor' ), true ),
					'email' => in_array( $operation, array( 'email', 'confirm', 'resend' ), true ),
					default => false,
				};
				if ( ! $operation_matches || 'none' !== VWV_Gate_Configuration::vwv_account_provider( $state ) ) {
					return self::vwv_error( 'disabled' );
				}
			}
		}
		if ( $enrollment ) {
			return 'totp_begin' === $operation ? VWV_Workflows::vwv_totp_begin() : VWV_Workflows::vwv_totp_activate( $input['code'] );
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
			if ( is_wp_error( $id ) ) {
				return $id;
			}
			$result = array(
				'request' => $id,
				'token'   => $input['recipient'] ? '' : $token,
			);
			if ( $input['recipient'] && ! self::vwv_finish_request_index( $id ) ) {
				$result['portal_index_pending'] = true;
			}
			return $result;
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
		$selected = false;
		if ( 'submit' === $operation ) {
			$selected = self::vwv_intake_verify( $data, $input, $upload );
			if ( is_wp_error( $selected ) ) {
				return $selected;
			}
		}
		$effect = 'issuance' === $kind ? hash( 'sha256', $data['challenge'] ) : $input['effect'];
		if ( 'reconcile' === $operation ) {
			if ( ! isset( $data['effects'][ $effect ] ) || 'pending' !== $data['effects'][ $effect ]['status'] ) {
				return self::vwv_error( 'effect' );
			}
		} else {
			$claim = self::vwv_change(
				$data['id'],
				static function ( $current ) use ( $input, $effect, $kind, $selected, $data ) {
					if ( $selected && $current !== $data ) {
						return self::vwv_error( 'effect' );
					}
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
	 * @param bool   $intake Whether selected Intake verification is required.
	 * @return string Native form HTML.
	 */
	private static function vwv_form( $operation, array $scope, $body, $label, bool $intake = false ) {
		$html = '<form' . ( self::$vwv_client_render ? ' data-vwv-access-client="1"' : '' ) . ( $intake ? ' data-vwv-intake="1"' : '' ) . ' class="vwv-access-form" method="post" enctype="multipart/form-data" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_access"><input type="hidden" name="operation" value="' . esc_attr( $operation ) . '">';
		foreach ( $scope as $key => $value ) {
			if ( self::$vwv_client_render && 'token' === $key ) {
				continue;
			}
			$html .= '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '">';
		}
		$html .= '<input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( self::vwv_nonce_action( $operation, $scope ) ) ) . '">';
		return $html . $body . '<button type="submit"' . ( $intake ? ' disabled' : '' ) . '>' . esc_html( $label ) . '</button></form>';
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
	 * @param string $terms_return Published file detail return URL for the account terms form.
	 * @return string Private gate forms or a safe failure.
	 */
	public static function vwv_render( $file, $grant = '', $token = '', string $terms_return = '' ) {
		self::vwv_assets();
		return self::vwv_render_gates( $file, $grant, $token, $terms_return, '' === $terms_return ? array( 'form', 'terms', 'factor' ) : array( 'terms' ) );
	}

	/**
	 * Renders first-party email, outstanding Terms and configured second-factor checks on an ordinary file detail.
	 *
	 * @since 1.0.0
	 * @param int         $file Selected file ID.
	 * @param string|null $terms_return Published return URL when Terms are outstanding.
	 * @param string      $factor_return Published ordinary detail URL for second-factor actions.
	 * @return string Access checks for the visible file.
	 */
	public static function vwv_render_detail( int $file, ?string $terms_return, string $factor_return = '' ): string {
		if ( ! get_current_user_id() || ! is_ssl() || '' === wp_get_session_token() ) {
			return '';
		}
		$kinds = null === $terms_return ? array( 'form' ) : array( 'form', 'terms' );
		$html  = self::vwv_render_gates( $file, '', '', $terms_return ?? '', $kinds, true, $factor_return );
		if ( '' !== $html ) {
			self::vwv_assets();
		}
		return $html;
	}

	/**
	 * Renders the selected gates for an authorized access subject.
	 *
	 * @since 1.0.0
	 * @param int    $file Selected file ID.
	 * @param string $grant Canonical scoped link.
	 * @param string $token Actual private token.
	 * @param string $terms_return Published return URL for the Terms operation.
	 * @param array  $kinds Current gate kinds to render.
	 * @param bool   $detail Whether to show only first-party forms on an ordinary file detail.
	 * @param string $factor_return Published ordinary detail URL for second-factor actions.
	 * @return string Access form markup or a safe message.
	 */
	private static function vwv_render_gates( $file, $grant, $token, string $terms_return, array $kinds, bool $detail = false, string $factor_return = '' ): string {
		$subject = self::vwv_subject( $file, $grant, $token );
		if ( is_wp_error( $subject ) ) {
			return self::vwv_notice( $subject );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return self::vwv_notice( $state );
		}
		$detail_provider = 'none';
		if ( $detail && self::vwv_factor_detail_url( $factor_return ) ) {
			$detail_provider = VWV_Gate_Configuration::vwv_account_provider( $state );
			if ( is_string( $detail_provider ) ) {
				$kinds[] = 'factor';
			}
		}
		$html    = '';
		$account = null;
		foreach ( $kinds as $kind ) {
			$map = VWV_Policy::vwv_requirements( $state, $file, $kind );
			if ( is_wp_error( $map ) ) {
				return self::vwv_notice( $map );
			}
			foreach ( array_unique( $map ) as $required ) {
				$config = $state['workflows']['requirements'][ $file ][ $kind ][ $required ] ?? null;
				if ( $detail && 'form' === $kind && ( ! is_array( $config ) || 'email' !== ( $config['source'] ?? 'email' ) || 'email' !== ( $config['mode'] ?? null ) || true !== ( $config['enabled'] ?? false ) || ! is_string( $config['revision'] ?? null ) ) ) {
					continue;
				}
				if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) ) {
					$html .= self::vwv_notice( self::vwv_error( 'disabled' ) );
					continue;
				}
				if ( $detail && 'factor' === $kind && ( ! in_array( $config['mode'] ?? '', array( 'totp', 'email' ), true ) || ( 'none' !== $detail_provider && 'totp' !== $config['mode'] ) || ! is_string( $config['revision'] ?? null ) ) ) {
					continue;
				}
				$verified    = VWV_Workflows::vwv_verified_gate( $kind, $file, get_current_user_id(), $required, $grant );
				$native_form = 'form' === $kind && 'native_form' === ( $config['source'] ?? 'email' );
				$label       = 'terms' === $kind ? __( 'Terms and conditions', 'vaultweave' ) : ( 'factor' === $kind ? __( 'Two-factor verification', 'vaultweave' ) : __( 'Verify your email', 'vaultweave' ) );
				if ( $native_form ) {
					$label = __( 'Complete the required form', 'vaultweave' );
				}
				$html .= '<section class="vwv-access-step"><h3>' . esc_html( $label ) . '</h3>';
				if ( $verified ) {
					$html .= '<p role="status">' . esc_html__( 'This check is complete for the current access request.', 'vaultweave' ) . '</p></section>';
					continue;
				}
				if ( $native_form ) {
					$html .= '<p>' . esc_html__( 'Submit the form provided for this file, then return to this page.', 'vaultweave' ) . '</p></section>';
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
				if ( $detail && 'factor' === $kind ) {
					$scope['factor_return'] = $factor_return;
				}
				if ( 'factor' === $kind && ! get_current_user_id() ) {
					$html .= '<p>' . esc_html__( 'Sign in to complete two-factor verification. Guest factor verification is not available.', 'vaultweave' ) . '</p></section>';
					continue;
				}
				if ( 'terms' === $kind ) {
					if ( '' !== $terms_return ) {
						$scope['terms_return'] = $terms_return;
					}
					$id    = wp_unique_id( 'vwv-terms-' );
					$body  = '<div class="vwv-access-terms">' . wp_kses_post( $config['text'] ) . '</div><label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" name="accept" value="1" required> ' . esc_html__( 'I accept these terms and conditions.', 'vaultweave' ) . '</label>';
					$html .= self::vwv_form( 'terms', $scope, $body, __( 'Accept terms', 'vaultweave' ) );
				} elseif ( 'factor' === $kind && 'totp' === $config['mode'] ) {
					$account ??= $detail ? 'none' !== $detail_provider : ! self::$vwv_client_render && 'none' !== VWV_Gate_Runtime::vwv_account_selection( $state );
					$html     .= self::vwv_form( 'factor', $scope, $account ? '' : self::vwv_account_code_fields( 'factor' ), __( 'Verify code', 'vaultweave' ) );
					if ( get_current_user_id() ) {
						$html .= self::vwv_form( 'totp_begin', $scope, '<p>' . esc_html__( 'Set up an authenticator. Replacing an existing authenticator requires recent verification.', 'vaultweave' ) . '</p>', __( 'Set up authenticator', 'vaultweave' ) );
					}
				} else {
					$body  = ! get_current_user_id() && 'form' === $kind ? self::vwv_field( 'email', __( 'Email address', 'vaultweave' ), 'email' ) : '<p>' . esc_html__( 'The code goes to your current account or previously verified email address.', 'vaultweave' ) . '</p>';
					$html .= self::vwv_form( 'email', $scope, $body, __( 'Send verification code', 'vaultweave' ) );

					$factor_session = $detail && 'factor' === $kind ? hash( 'sha256', wp_get_session_token() ) : '';
					foreach ( $state['workflows']['challenges'] ?? array() as $challenge_id => $challenge ) {
						if ( $challenge['file'] !== $file || get_current_user_id() !== $challenge['user'] || $challenge['grant'] !== $grant || $challenge['kind'] !== $kind || $challenge['required'] !== $required || $challenge['declined'] ) {
							continue;
						}
						if ( '' !== $factor_session && ( ! is_string( $challenge['session'] ?? null ) || ! hash_equals( $factor_session, $challenge['session'] ) ) ) {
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
		if ( $detail && '' === $html ) {
			return '';
		}
		return '<section class="vwv-access"><h2>' . esc_html__( 'Complete your access checks', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Every required check applies. Completing one check does not bypass other file restrictions.', 'vaultweave' ) . '</p>' . $html . '</section>';
	}

	/**
	 * Resolve one bounded page of private requests assigned to this account.
	 *
	 * @since 1.0.0
	 * @param int $user Actual signed-in recipient.
	 * @param int $page Validated one-based page.
	 * @param int $size Validated maximum visible rows.
	 * @return array|WP_Error Verified rows and an authorized continuation.
	 */
	private static function vwv_assigned_intake( int $user, int $page, int $size ) {
		global $wpdb;

		$query = new WP_Query(
			array(
				'post_type'              => 'vwv_request',
				'post_status'            => 'private',
				'fields'                 => 'ids',
				'posts_per_page'         => $size + 1,
				'offset'                 => ( $page - 1 ) * $size,
				'orderby'                => array(
					'date' => 'DESC',
					'ID'   => 'DESC',
				),
				'date_query'             => array(
					array(
						'column'    => 'post_date_gmt',
						'after'     => gmdate( 'Y-m-d H:i:s', time() - YEAR_IN_SECONDS - 2 * DAY_IN_SECONDS ),
						'inclusive' => true,
					),
				),
				'taxonomy'               => self::VWV_REQUEST_TAXONOMY,
				'term'                   => 'recipient-' . $user,
				'no_found_rows'          => true,
				'cache_results'          => false,
				'update_post_term_cache' => false,
				'update_post_meta_cache' => false,
				'suppress_filters'       => true,
			)
		);
		if ( '' !== $wpdb->last_error ) {
			return self::vwv_error( 'request' );
		}

		$rows = array();
		$next = false;
		foreach ( array_slice( $query->posts, 0, $size + 1 ) as $index => $id ) {
			if ( ! is_int( $id ) || $id < 1 || $id > 999999999999999 ) {
				continue;
			}
			wp_cache_delete( $id, 'posts' );
			wp_cache_delete( $id, 'post_meta' );
			$data = self::vwv_request( $id );
			if ( is_wp_error( $data ) || 'intake' !== $data['kind'] || $user !== $data['recipient'] || ! self::vwv_request_actor( $data, '' ) ) {
				continue;
			}
			if ( $size === $index ) {
				$next = true;
				break;
			}
			$rows[] = array(
				'id'       => $id,
				'title'    => $data['title'],
				'status'   => $data['status'],
				'deadline' => $data['deadline'],
			);
		}
		return array(
			'rows' => $rows,
			'next' => $next,
		);
	}

	/**
	 * Render the portal's private summary and original nonced entry buttons.
	 *
	 * The caller marks the native response private before headers are sent.
	 *
	 * @since 1.0.0
	 * @param int      $page Validated one-based component page.
	 * @param int      $size Validated page size, one through twenty.
	 * @param string   $instance Unique portal component prefix.
	 * @param callable $page_url Returns the canonical local URL for a page number.
	 * @return string Escaped assigned intake HTML.
	 */
	public static function vwv_render_assigned_intake( int $page, int $size, string $instance, callable $page_url ): string {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		if ( $user < 1 || '' === $session || $page < 1 || $size < 1 || $size > 20 || $page > 10000 ) {
			return '';
		}

		$ready  = taxonomy_exists( self::VWV_REQUEST_TAXONOMY ) && true === apply_filters( 'vwv_request_index_ready', false );
		$result = $ready ? self::vwv_assigned_intake( $user, $page, $size ) : self::vwv_error( 'request_index' );
		if ( get_current_user_id() !== $user || ! hash_equals( $session, wp_get_session_token() ) ) {
			return '';
		}
		$heading = $instance . '_intake_heading';
		$html    = '<section class="vwv-public-panel" aria-labelledby="' . esc_attr( $heading ) . '"><h3 id="' . esc_attr( $heading ) . '">' . esc_html__( 'Recent private requests', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $result ) ) {
			return $html . '<p>' . esc_html__( 'Private requests are temporarily unavailable.', 'vaultweave' ) . '</p></section>';
		}

		if ( $result['rows'] ) {
			$action = esc_url( admin_url( 'admin-post.php' ) );
			$nonce  = esc_attr( wp_create_nonce( 'vwv_access_entry' ) );
			$now    = time();
			$html  .= '<ul>';
			foreach ( $result['rows'] as $row ) {
				$status = 'open' === $row['status'] && $row['deadline'] > $now ? __( 'Open for private submissions', 'vaultweave' ) : __( 'Closed to new submissions', 'vaultweave' );
				/* translators: %s: title of the assigned private request. */
				$label = sprintf( __( 'Open private request: %s', 'vaultweave' ), $row['title'] );
				$html .= '<li><strong>' . esc_html( $row['title'] ) . '</strong><p>' . esc_html( $status ) . '</p><p>' . esc_html__( 'Deadline:', 'vaultweave' ) . ' ' . esc_html( wp_date( 'Y-m-d H:i T', $row['deadline'] ) ) . '</p>';
				$html .= '<form method="post" action="' . $action . '" aria-label="' . esc_attr( $label ) . '"><input type="hidden" name="action" value="vwv_access_entry"><input type="hidden" name="request" value="' . esc_attr( $row['id'] ) . '"><input type="hidden" name="_wpnonce" value="' . $nonce . '"><button type="submit">' . esc_html__( 'Open private request', 'vaultweave' ) . '</button></form></li>';
			}
			$html .= '</ul>';
		} else {
			$html .= '<p>' . esc_html__( 'No recent private requests on this page.', 'vaultweave' ) . '</p>';
		}

		$links = array();
		if ( $page > 1 ) {
			$links[] = '<a href="' . esc_url( $page_url( $page - 1 ) ) . '">' . esc_html__( 'Previous requests', 'vaultweave' ) . '</a>';
		}
		if ( $result['next'] && $page < 10000 ) {
			$links[] = '<a href="' . esc_url( $page_url( $page + 1 ) ) . '">' . esc_html__( 'Next requests', 'vaultweave' ) . '</a>';
		}
		if ( $links ) {
			$html .= '<nav aria-label="' . esc_attr__( 'Private request pages', 'vaultweave' ) . '">' . implode( ' ', $links ) . '</nav>';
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
				$state           = VWV_Admission::vwv_read();
				$provider        = is_wp_error( $state ) ? $state : VWV_Gate_Configuration::vwv_intake_selection( $state );
				$body            = self::vwv_field( 'vwv_upload', __( 'Private file', 'vaultweave' ), 'file' );
				if ( is_wp_error( $provider ) || ( 'none' !== $provider && ! is_ssl() ) ) {
					$html .= self::vwv_notice( self::vwv_intake_error() );
				} else {
					$selected = 'none' !== $provider;
					$html    .= self::vwv_form( 'submit', $scope, $body . ( $selected ? self::vwv_intake_controls( $provider ) : '' ), __( 'Submit private file', 'vaultweave' ), $selected );
				}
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
		if ( 'intake_prepare' === filter_input( INPUT_POST, 'operation', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR ) ) {
			$prepared = self::vwv_intake_prepare();
			if ( is_wp_error( $prepared ) ) {
				wp_send_json_error( array( 'message' => $prepared->get_error_message() ), 403 );
			}
			wp_send_json_success( $prepared );
		}
		if ( isset( $_POST['vwv_client'] ) ) {
			self::vwv_client_handle();
			return;
		}
		$raw = map_deep( wp_unslash( $_POST ), 'sanitize_textarea_field' );
		unset( $raw['vwv_intake_challenge'], $raw['vwv_intake_response'] );
		foreach ( array( 'terms_return', 'factor_return' ) as $field ) {
			$return_value = filter_input( INPUT_POST, $field, FILTER_UNSAFE_RAW );
			if ( is_string( $return_value ) ) {
				$raw[ $field ] = $return_value;
			}
		}
		$operation = isset( $raw['operation'] ) && is_string( $raw['operation'] ) ? sanitize_key( $raw['operation'] ) : '';
		$input     = self::vwv_input( $raw );
		if ( is_wp_error( $input ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) ) {
			wp_die( esc_html__( 'This access form has expired. Open it again before submitting.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		if ( in_array( $operation, array( 'totp_begin', 'factor', 'totp_activate' ), true ) ) {
			$state    = VWV_Admission::vwv_read();
			$provider = $state;
			if ( ! is_wp_error( $state ) ) {
				$provider = '' === $input['factor_return'] ? VWV_Gate_Runtime::vwv_account_selection( $state ) : VWV_Gate_Configuration::vwv_account_provider( $state );
			}
			if ( 'none' !== $provider ) {
				$redirect = is_wp_error( $provider ) ? self::vwv_account_error( $operation ) : self::vwv_account_start( $state, $input, $operation );
				if ( is_string( $redirect ) && wp_safe_redirect( $redirect, 303 ) ) {
					exit;
				}
				self::vwv_response( self::vwv_notice( self::vwv_account_error( $operation ) ), 403 );
				exit;
			}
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
		if ( 'submit' === $operation && $upload && self::vwv_intake_post( false ) ) {
			$challenge = filter_input( INPUT_POST, 'vwv_intake_challenge', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			$token     = filter_input( INPUT_POST, 'vwv_intake_response', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			if ( is_string( $challenge ) && preg_match( '/^[a-f0-9]{64}$/D', $challenge ) && is_string( $token ) && '' !== $token && strlen( $token ) <= 16384 && is_int( $_FILES['vwv_upload']['size'] ) && is_int( $_FILES['vwv_upload']['error'] ) ) {
				self::$vwv_intake_post = array(
					'opening'  => self::vwv_bot_native(),
					'input'    => $input,
					'upload'   => $upload,
					'evidence' => array(
						'challenge'    => $challenge,
						'token'        => $token,
						'continuation' => '',
					),
				);
			}
		}
		try {
			$result = self::vwv_execute( $operation, $raw, $upload );
		} finally {
			self::$vwv_intake_post = array();
		}
		$factor_return = self::vwv_detail_factor_return( $operation, $input );
		$return        = 'terms' === $operation && '' !== $input['terms_return'] ? VWV_Frontend::vwv_return_url( $input['terms_return'] ) : '';
		if ( '' !== $factor_return && 'totp_begin' !== $operation ) {
			$return = $factor_return;
		}
		if ( '' !== $return && ! is_wp_error( $result ) && wp_safe_redirect( $return, 303 ) ) {
			exit;
		}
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
			if ( true === ( $result['portal_index_pending'] ?? false ) ) {
				$html .= '<p>' . esc_html__( 'The request is ready to open by ID. It will appear in the client portal after the listing is updated.', 'vaultweave' ) . '</p>';
			}
			if ( '' !== $result['token'] ) {
				$html .= '<pre>' . esc_html( $result['token'] ) . '</pre>';
			}
			$html .= '</section>';
			$html .= self::vwv_render_entry( $result['request'], $result['token'] );
		} elseif ( ! is_wp_error( $input ) && $input['request'] ) {
			$request = self::vwv_request( $input['request'] );
			$html   .= ! is_wp_error( $request ) && 'access' === $request['kind'] ? self::vwv_manager( $request['file'] ) : self::vwv_render_request( $input['request'], $input['token'], is_wp_error( $result ) ? $input['comment'] : '' );
		} elseif ( '' !== $factor_return ) {
			$html .= self::vwv_render_detail( $input['file'], $factor_return, $factor_return );
		} elseif ( ! is_wp_error( $input ) && $input['file'] ) {
			$html .= 'export' === $operation ? self::vwv_manager( $input['file'] ) : self::vwv_render( $input['file'], $input['grant'], $input['token'], $return );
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
			'div'     => array( 'class', 'id', 'role', 'tabindex', 'data-vwv-access-feedback', 'data-vwv-intake-frame', 'data-vwv-intake-title' ),
			'form'    => array( 'class', 'id', 'method', 'enctype', 'action', 'aria-label', 'data-vwv-access-client', 'data-vwv-intake' ),
			'input'   => array( 'class', 'id', 'name', 'value', 'type', 'required', 'checked', 'disabled', 'maxlength', 'minlength', 'pattern', 'inputmode', 'autocomplete' ),
			'label'   => array( 'class', 'for' ),
			'button'  => array( 'class', 'type', 'name', 'value', 'disabled', 'data-vwv-intake-verify' ),
			'select'  => array( 'class', 'id', 'name', 'required', 'disabled', 'multiple', 'size', 'aria-label' ),
			'option'  => array( 'value', 'selected', 'disabled', 'label' ),
			'pre'     => array( 'class' ),
			'code'    => array( 'class' ),
		);
		foreach ( $tags as $tag => $attributes ) {
			$allowed[ $tag ] = array_fill_keys( $attributes, true );
		}
		$allowed['p']        = ( $allowed['p'] ?? array() ) + array_fill_keys( array( 'role', 'data-vwv-intake-status', 'data-vwv-intake-ready', 'data-vwv-intake-error' ), true );
		$allowed['noscript'] = $allowed['noscript'] ?? array();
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
		wp_print_styles( array( 'vwv-access' ) );
		echo '</head><body>' . wp_kses( $html, self::vwv_allowed_html() );
		wp_scripts()->do_items( array( 'vwv-access' ), 1 );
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
	 * @param bool  $account Whether activation begins with Account verification.
	 * @return string Private setup HTML with the existing activation form.
	 */
	private static function vwv_totp_result( array $result, array $input, bool $account = false ) {
		$html = '<section class="vwv-access"><h2>' . esc_html__( 'Save your authenticator and recovery codes', 'vaultweave' ) . '</h2><p>' . esc_html__( 'These values are shown once. Store them privately. Confirm an authenticator code within ten minutes.', 'vaultweave' ) . '</p><p><code>' . esc_html( $result['secret'] ) . '</code></p><pre>' . esc_html( implode( "\n", $result['recovery'] ) ) . '</pre>';
		return $html . self::vwv_activation_form( $input, $account ) . '</section>';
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
	 * The genuine native Intake upload and verification fields for this invocation.
	 *
	 * @var array
	 */
	private static array $vwv_intake_post = array();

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
	 * @param array  $setup Exact native fields for an ordinary Account action.
	 * @return object|WP_Error Genuine bounded request-local scope.
	 */
	private static function vwv_bot_keep( array $opening, array $state, string $surface, array $source, array $selection, array $files, int $file, string $guest = '', int $deadline = 0, array $setup = array() ): object {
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
		$identity = array( $actor, $session, $guest, $surface, $file );
		if ( 'intake' === $surface ) {
			$identity[] = array( get_current_blog_id(), 'submit', $source, $selection, $pins['gate_configuration'] );
		}
		if ( $setup ) {
			$identity[] = array( get_current_blog_id(), $selection['operation'], $source, hash( 'sha256', $setup['token'] ) );
		}
		$subject = hash_hmac( 'sha256', maybe_serialize( $identity ), wp_salt( 'nonce' ) );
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
			'setup'       => $setup ? array(
				'input'      => $setup,
				'record'     => $source[0],
				'operation'  => $selection['operation'],
				'generation' => $selection['generation'] ?? '',
			) : array(),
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
			$file = VWV_Access_Runtime::vwv_intake_upload( $native_input['upload'] );
			return is_wp_error( $data ) || is_wp_error( $file ) ? self::vwv_intake_error() : self::vwv_intake_scope( $opening, $state, $data, $input, $file );
		}
		if ( ! get_current_user_id() || true !== self::vwv_entry_subject( $input['file'], $input['grant'], $input['token'] ) || $native_input['upload'] ) {
			return self::vwv_bot_error( 'subject' );
		}
		$record = VWV_Store::vwv_record( $input['file'] );
		if ( $record instanceof WP_Error ) {
			return self::vwv_bot_error( 'file' );
		}
		$generation = self::vwv_account_generation( $state, $operation );
		if ( null === $generation || ! self::vwv_account_requirement( $state, $input, $record ) ) {
			return self::vwv_bot_error( 'requirement' );
		}
		$native_selection = array(
			'operation' => $operation,
			'file'      => $input['file'],
			'grant'     => $input['grant'],
			'kind'      => $input['kind'],
			'required'  => $input['required'],
			'revision'  => $input['revision'],
		);
		if ( 'totp_begin' !== $operation ) {
			$native_selection['generation'] = $generation['id'];
		}
		$grant_deadline = '' !== $input['grant'] ? ( $state['grants'][ $input['grant'] ]['expires'] ?? 0 ) : 0;
		$deadline       = $generation['expires'] > 0 && $grant_deadline > 0 ? min( $generation['expires'], $grant_deadline ) : max( $generation['expires'], $grant_deadline );
		$input          = array_intersect_key( $input, array_flip( array( 'file', 'grant', 'token', 'kind', 'required', 'revision', '_wpnonce' ) ) );
		return self::vwv_bot_keep( $opening, $state, 'account', array( $record, $native_selection ), $native_selection, array( $input['file'] ), $input['file'], '', $deadline, $input );
	}

	/**
	 * Reads the WordPress request method using the native route convention.
	 *
	 * @since 1.0.0
	 * @return string Native method or empty.
	 */
	private static function vwv_account_method(): string {
		return isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
	}

	/**
	 * Reads only the host-bound private Download attempt cookie.
	 *
	 * @since 1.0.0
	 * @return string Exact opaque attempt or empty when absent.
	 */
	public static function vwv_download_attempt(): string {
		$attempt = filter_input( INPUT_COOKIE, '__Host-vwv_download_attempt', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
		return is_string( $attempt ) && preg_match( '/^[a-f0-9]{64}$/D', $attempt ) ? $attempt : '';
	}

	/**
	 * Redirects an eligible held request to the fixed first-party challenge.
	 *
	 * @since 1.0.0
	 * @param string $attempt Newly created genuine browser attempt.
	 * @return bool Whether the private redirect response was set.
	 */
	public static function vwv_download_redirect( string $attempt ): bool {
		$endpoint = admin_url( 'admin-post.php', 'https' );
		$origin   = self::vwv_download_origin( wp_parse_url( $endpoint ) );
		if ( ! is_ssl() || headers_sent() || '' === $origin || self::vwv_download_origin( wp_parse_url( home_url( '/', 'https' ) ) ) !== $origin || ! preg_match( '/^[a-f0-9]{64}$/D', $attempt ) ) {
			return false;
		}
		if ( ! self::vwv_download_attempt_cookie( $attempt ) ) {
			return false;
		}
		self::vwv_private();
		header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
		return wp_safe_redirect( add_query_arg( 'action', 'vwv_download_gate_challenge', $endpoint ), 303 );
	}

	/**
	 * Sets the existing host-bound attempt cookie for a validated HTTPS request.
	 *
	 * @since 1.0.0
	 * @param string $attempt Exact newly created first-party attempt.
	 * @return bool Whether the native cookie was set.
	 */
	private static function vwv_download_attempt_cookie( string $attempt ): bool {
		return setcookie(
			'__Host-vwv_download_attempt',
			$attempt,
			array(
				'expires'  => time() + 120,
				'path'     => '/',
				'secure'   => true,
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Handles the authenticated start and read-only status of one package download.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_download_package_intent(): void {
		self::vwv_private();
		if ( ! headers_sent() ) {
			header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
			header( 'X-Content-Type-Options: nosniff' );
		}

		$request = self::vwv_download_package_request();
		if ( ! VWV_Gate_Runtime::vwv_native_ready( 'download' ) || null === $request || headers_sent() || ! self::vwv_download_package_session( $request ) ) {
			wp_send_json_error( null, 403 );
		}

		$start = 'start' === $request['operation'];
		try {
			$attempt = $start ? bin2hex( random_bytes( 32 ) ) : self::vwv_download_attempt();
		} catch ( Random\RandomException $exception ) {
			wp_send_json_error( null, 403 );
		}
		if ( '' === $attempt ) {
			wp_send_json_error( null, 403 );
		}

		$raw   = 'raw' === $request['mode'];
		$scope = $raw
			? array( $request['package'], $request['revision'], $request['entries'][0], $attempt )
			: array( $request['package'], $request['revision'], $request['mode'], implode( ',', $request['entries'] ), $attempt );

		if ( $start ) {
			$held = $raw
				? VWV_Gate_Runtime::vwv_package_raw_hold_begin( ...$scope, grant_free: true )
				: VWV_Gate_Runtime::vwv_package_zip_hold_begin( ...$scope );
			if ( true !== $held || ! self::vwv_download_package_session( $request ) ) {
				wp_send_json_error( null, 403 );
			}
		}

		$result = $raw ? VWV_Gate_Runtime::vwv_package_raw_hold_status( ...$scope ) : VWV_Gate_Runtime::vwv_package_zip_hold_status( ...$scope );
		$state  = is_array( $result ) ? ( $result['status'] ?? null ) : null;
		$ttl    = is_array( $result ) ? ( $result['ttl'] ?? null ) : null;
		if ( ! in_array( $state, $start ? array( 'pending' ) : array( 'pending', 'ready' ), true ) || ! is_int( $ttl ) || 1 > $ttl || 120 < $ttl || ! self::vwv_download_package_session( $request ) ) {
			wp_send_json_error( null, 403 );
		}
		if ( $start && ! self::vwv_download_attempt_cookie( $attempt ) ) {
			wp_send_json_error( null, 403 );
		}
		wp_send_json_success(
			array(
				'state' => $state,
				'ttl'   => $ttl,
			),
			200
		);
	}

	/**
	 * Rechecks the native signed-in session across picker callbacks.
	 *
	 * @since 1.0.0
	 * @param array $request Exact authenticated picker request.
	 * @return bool Whether the same actor and still-current session remain active.
	 */
	private static function vwv_download_package_session( array $request ): bool {
		$session = wp_get_session_token();
		return get_current_user_id() === $request['actor'] && '' !== $session && hash_equals( $request['session'], hash( 'sha256', $session ) ) && WP_Session_Tokens::get_instance( $request['actor'] )->verify( $session );
	}

	/**
	 * Parses an authenticated native package picker request.
	 *
	 * The current package and selected files still require native delivery authorization.
	 *
	 * @since 1.0.0
	 * @return array{operation:string,package:int,revision:string,mode:string,entries:list<string>,actor:int,session:string}|null Typed scope with a native session digest, or null.
	 */
	private static function vwv_download_package_request(): ?array {
		$method = self::vwv_download_package_server_field( 'REQUEST_METHOD', '/^[A-Z]+$/D' );
		$query  = self::vwv_download_package_server_field( 'QUERY_STRING', '/^[a-z_=]+$/D' );
		if ( ! is_ssl() || 'POST' !== $method || 'action=vwv_download_package_intent' !== $query ) {
			return null;
		}

		$origin = self::vwv_download_origin( wp_parse_url( admin_url( 'admin-post.php', 'https' ) ) );
		$sent   = self::vwv_download_package_server_field( 'HTTP_ORIGIN', '~^[a-z0-9./:\[\]-]+$~D' );
		$site   = self::vwv_download_package_server_field( 'HTTP_SEC_FETCH_SITE', '/^same-origin$/D' );
		// A no-referrer browser request can omit Origin or send the literal null.
		if ( '' === $origin || self::vwv_download_origin( wp_parse_url( home_url( '/', 'https' ) ) ) !== $origin || ! in_array( $sent, array( $origin, 'null', null ), true ) || ! in_array( $site, array( 'same-origin', null ), true ) ) {
			return null;
		}

		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		if ( 1 > $actor || '' === $session || ! WP_Session_Tokens::get_instance( $actor )->verify( $session ) ) {
			return null;
		}

		$form = self::vwv_download_package_form();
		if ( null === $form || ! in_array( $form['operation'], array( 'start', 'status' ), true ) || ! preg_match( '/^[1-9][0-9]{0,9}$/D', $form['package'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $form['revision'] ) || ! preg_match( '/^[a-f0-9]{10}$/D', $form['_wpnonce'] ) ) {
			return null;
		}

		$entries = array();
		if ( 'raw' === $form['mode'] && preg_match( '/^[a-f0-9]{24}$/D', $form['entries'] ) ) {
			$entries = array( $form['entries'] );
		} elseif ( 'subset_zip' === $form['mode'] && preg_match( '/^[a-f0-9]{24}(?:,[a-f0-9]{24}){0,99}$/D', $form['entries'] ) ) {
			$entries = explode( ',', $form['entries'] );
			if ( count( $entries ) !== count( array_unique( $entries ) ) ) {
				return null;
			}
		} elseif ( 'full_zip' !== $form['mode'] || '' !== $form['entries'] ) {
			return null;
		}
		if ( ! wp_verify_nonce( $form['_wpnonce'], 'vwv_download_package_intent:' . $form['package'] . ':' . $form['revision'] ) ) {
			return null;
		}

		return array(
			'operation' => $form['operation'],
			'package'   => (int) $form['package'],
			'revision'  => $form['revision'],
			'mode'      => $form['mode'],
			'entries'   => $entries,
			'actor'     => $actor,
			'session'   => hash( 'sha256', $session ),
		);
	}

	/**
	 * Reads the six picker fields before PHP can merge repeated form keys.
	 *
	 * @since 1.0.0
	 * @return array{operation:string,package:string,revision:string,mode:string,entries:string,_wpnonce:string}|null Unslashed decoded form values, or null.
	 */
	private static function vwv_download_package_form(): ?array {
		$type   = self::vwv_download_package_server_field( 'CONTENT_TYPE', '/^application\/x-www-form-urlencoded(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf-8)?$/Di' );
		$length = isset( $_SERVER['CONTENT_LENGTH'] ) ? filter_var( wp_unslash( $_SERVER['CONTENT_LENGTH'] ), FILTER_VALIDATE_INT ) : false;
		if ( ! is_string( $type ) || ! is_int( $length ) || 1 > $length || 3072 < $length ) {
			return null;
		}

		$body = file_get_contents( 'php://input', false, null, 0, $length + 1 );
		if ( ! is_string( $body ) || strlen( $body ) !== $length ) {
			return null;
		}

		$fields = array( 'operation', 'package', 'revision', 'mode', 'entries', '_wpnonce' );
		$form   = array();
		foreach ( explode( '&', $body, count( $fields ) + 1 ) as $pair ) {
			$parts = explode( '=', $pair, 2 );
			$key   = $parts[0];
			if ( ! isset( $parts[1] ) || ! in_array( $key, $fields, true ) || isset( $form[ $key ] ) ) {
				return null;
			}
			$form[ $key ] = urldecode( $parts[1] );
		}
		return count( $fields ) === count( $form ) ? $form : null;
	}

	/**
	 * Validates an exact native picker request field without normalizing its value.
	 *
	 * @since 1.0.0
	 * @param string $field   Native server field name.
	 * @param string $pattern Validated format for the field.
	 * @return string|false|null Exact value, invalid value, or absent field.
	 */
	private static function vwv_download_package_server_field( string $field, string $pattern ): string|false|null {
		return isset( $_SERVER[ $field ] ) ? filter_var( wp_unslash( $_SERVER[ $field ] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => $pattern ) ) ) : null;
	}

	/**
	 * Serves the current fixed shell or verifies its same-attempt form.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_download_challenge(): void {
		if ( ! VWV_Gate_Runtime::vwv_native_ready( 'download' ) ) {
			self::vwv_download_challenge_denied();
		}
		$attempt = self::vwv_download_attempt();
		$method  = self::vwv_account_method();
		if ( 'GET' === $method ) {
			$widget = VWV_Gate_Runtime::vwv_download_hold_view( $attempt );
			if ( is_array( $widget ) ) {
				self::vwv_download_bridge( 'shell', $widget );
			}
		}
		if ( 'POST' === $method ) {
			$nonce    = filter_input( INPUT_POST, '_wpnonce', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			$response = filter_input( INPUT_POST, 'vwv_provider_response', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			if ( '' !== $attempt && self::vwv_download_verify_origin() && is_string( $nonce ) && wp_verify_nonce( $nonce, 'vwv_download_gate_verify:' . $attempt ) && is_string( $response ) && true === VWV_Gate_Runtime::vwv_download_hold_verify( $attempt, $response ) ) {
				self::vwv_private();
				header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
				header( 'X-Content-Type-Options: nosniff' );
				header( 'Content-Type: text/plain; charset=UTF-8' );
				status_header( 200 );
				echo esc_html__( 'Verification complete. Return to the original source and retry the download.', 'vaultweave' );
				exit;
			}
		}
		self::vwv_download_challenge_denied();
	}

	/**
	 * Checks a native first-party form carrying the exact attempt nonce.
	 *
	 * @since 1.0.0
	 * @return bool Whether this is an accepted private-form request.
	 */
	private static function vwv_download_verify_origin(): bool {
		$origin = self::vwv_download_origin( wp_parse_url( admin_url( 'admin-post.php', 'https' ) ) );
		$sent   = isset( $_SERVER['HTTP_ORIGIN'] ) && is_string( $_SERVER['HTTP_ORIGIN'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : null;
		$site   = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) && is_string( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) : null;
		$type   = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) : '';
		// A normal navigation under no-referrer can supply a null Origin.
		return is_ssl() && '' !== $origin && in_array( $site, array( null, 'same-origin' ), true ) && in_array( $sent, array( $origin, 'null', null ), true ) && 'application/x-www-form-urlencoded' === strtolower( trim( explode( ';', $type, 2 )[0] ) );
	}

	/**
	 * Serves only the provider document for the exact current attempt.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_download_widget(): void {
		if ( ! VWV_Gate_Runtime::vwv_native_ready( 'download' ) ) {
			self::vwv_download_challenge_denied();
		}
		$widget = 'GET' === self::vwv_account_method() ? VWV_Gate_Runtime::vwv_download_hold_view( self::vwv_download_attempt() ) : false;
		if ( is_array( $widget ) ) {
			self::vwv_download_bridge( 'frame', $widget );
		}
		self::vwv_download_challenge_denied();
	}

	/**
	 * Closes an unavailable private challenge without file details.
	 *
	 * @since 1.0.0
	 * @return never
	 */
	private static function vwv_download_challenge_denied(): never {
		self::vwv_private();
		header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
		status_header( 403 );
		exit;
	}

	/**
	 * Renders one Download verification view after the caller checks its current hold.
	 *
	 * The native held Download controller retains responsibility for protected
	 * file authorization. Presentation completes the response.
	 *
	 * @since 1.0.0
	 * @param string $view Fixed shell or provider frame view.
	 * @param array  $widget Only the typed public fields issued for this Download.
	 * @return void
	 */
	public static function vwv_download_bridge( string $view, array $widget ): void {
		self::vwv_private();
		header( 'X-Robots-Tag: noindex, nofollow, noarchive' );
		if ( ! is_ssl() || 'GET' !== self::vwv_account_method() || ! in_array( $view, array( 'shell', 'frame' ), true ) || ! self::vwv_download_widget_fields( $widget ) ) {
			status_header( 403 );
			exit;
		}

		$endpoint = admin_url( 'admin-post.php', 'https' );
		$script   = self::vwv_account_script_url();
		$admin    = wp_parse_url( $endpoint );
		$asset    = wp_parse_url( $script );
		$origin   = self::vwv_download_origin( $admin );
		$host     = isset( $_SERVER['HTTP_HOST'] ) && is_string( $_SERVER['HTTP_HOST'] ) ? filter_var( wp_unslash( $_SERVER['HTTP_HOST'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => '/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$/Di' ) ) ) : '';
		$request  = is_string( $host ) ? 'https://' . preg_replace( '/:443$/D', '', strtolower( $host ) ) : '';
		if ( '' === $origin || $request !== $origin || self::vwv_download_origin( $asset ) !== $origin || ! str_ends_with( $admin['path'], '/admin-post.php' ) || ! str_ends_with( $asset['path'], '/assets/js/account-bot.js' ) ) {
			status_header( 403 );
			exit;
		}
		if ( 'frame' === $view ) {
			self::vwv_provider_frame( $widget['provider'], $origin, $asset['path'], $script );
		}

		$action = add_query_arg( 'action', 'vwv_download_gate_challenge', $endpoint );
		$frame  = add_query_arg( 'action', 'vwv_download_gate_widget', $endpoint );
		header( "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; frame-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" );
		header( 'Content-Type: text/html; charset=UTF-8' );
		$title = __( 'Bot verification', 'vaultweave' );
		echo '<!doctype html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html( $title ) . '</title></head><body><main>';
		echo '<h1>' . esc_html( $title ) . '</h1>';
		echo '<form method="post" action="' . esc_url( $action ) . '" data-vwv-account-widget="' . esc_attr( wp_json_encode( $widget ) ) . '">';
		echo '<iframe sandbox="allow-scripts" referrerpolicy="no-referrer" title="' . esc_attr( $title ) . '" src="' . esc_url( $frame ) . '" width="360" height="460"></iframe>';
		echo '<input type="hidden" name="vwv_provider_response" value="">';
		wp_nonce_field( 'vwv_download_gate_verify:' . self::vwv_download_attempt(), '_wpnonce', false );
		echo '<p role="status" data-vwv-account-status>' . esc_html__( 'Complete verification to continue.', 'vaultweave' ) . '</p>';
		echo '<button type="submit" disabled>' . esc_html__( 'Continue', 'vaultweave' ) . '</button>';
		echo '<p data-vwv-account-error hidden>' . esc_html__( 'Verification is unavailable. Refresh the form and try again. No protected operation has been approved.', 'vaultweave' ) . '</p></form></main>';
		self::vwv_account_script( $script );
		echo '</body></html>';
		exit;
	}

	/**
	 * Accepts only the exact provider fields the first-party bridge can expose.
	 *
	 * @since 1.0.0
	 * @param array $widget Public challenge presentation fields.
	 * @return bool Whether every field fits the selected Download presentation.
	 */
	private static function vwv_download_widget_fields( array $widget ): bool {
		if ( array_keys( $widget ) !== array( 'provider', 'site_key', 'mode', 'key_type', 'action', 'cdata' ) || ! is_string( $widget['site_key'] ) || ! preg_match( '/^[a-zA-Z0-9_-]{1,256}$/D', $widget['site_key'] ) ) {
			return false;
		}
		if ( 'turnstile' === $widget['provider'] ) {
			return 'turnstile' === $widget['mode'] && 'checkbox' === $widget['key_type'] && 'vwv_download' === $widget['action'] && is_string( $widget['cdata'] ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $widget['cdata'] );
		}
		if ( 'recaptcha' !== $widget['provider'] || '' !== $widget['cdata'] || ! in_array( $widget['mode'], array( 'v2', 'enterprise' ), true ) ) {
			return false;
		}
		return ( 'checkbox' === $widget['key_type'] && '' === $widget['action'] ) || ( 'enterprise' === $widget['mode'] && 'score' === $widget['key_type'] && 'vwv_download' === $widget['action'] );
	}

	/**
	 * Returns a precise same-origin candidate for the Download administration route or bridge asset.
	 *
	 * @since 1.0.0
	 * @param mixed $parts Parsed WordPress-owned resource URL.
	 * @return string HTTPS origin or empty for an unsupported resource.
	 */
	private static function vwv_download_origin( mixed $parts ): string {
		$disallowed = array(
			'user'     => true,
			'pass'     => true,
			'query'    => true,
			'fragment' => true,
		);
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? null ) || ! is_string( $parts['host'] ?? null ) || ! preg_match( '/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/Di', $parts['host'] ) || ! is_string( $parts['path'] ?? null ) || ! preg_match( '#^/[a-zA-Z0-9/._%~-]*$#D', $parts['path'] ) || array_intersect_key( $parts, $disallowed ) ) {
			return '';
		}
		$port = $parts['port'] ?? 443;
		return 'https://' . strtolower( $parts['host'] ) . ( 443 === $port ? '' : ':' . $port );
	}

	/**
	 * Emits the existing provider-only document after a native surface check.
	 *
	 * @since 1.0.0
	 * @param mixed       $provider Browser selection checked against the fixed allowlist.
	 * @param string      $origin Exact secure WordPress parent origin.
	 * @param mixed       $script Local bridge script path.
	 * @param string|null $script_url Exact checked URL if the caller has resolved it.
	 * @return void
	 */
	private static function vwv_provider_frame( mixed $provider, string $origin, mixed $script, ?string $script_url = null ): void {
		if ( '' === $origin || ! is_string( $script ) || ! preg_match( '#^/[a-zA-Z0-9/._%~-]+$#D', $script ) || ! in_array( $provider, array( 'turnstile', 'recaptcha' ), true ) ) {
			status_header( 403 );
			exit;
		}
		$sources = 'turnstile' === $provider ? 'challenges.cloudflare.com' : 'www.google.com www.gstatic.com recaptcha.google.com';
		header( "Content-Security-Policy: sandbox allow-scripts; default-src 'none'; script-src " . $origin . $script . ' ' . $sources . '; connect-src ' . $sources . '; frame-src ' . $sources . '; img-src data: ' . $sources . "; style-src 'unsafe-inline' " . $sources . "; form-action 'none'; frame-ancestors " . $origin . "; base-uri 'none'" );
		header( 'Content-Type: text/html; charset=UTF-8' );
		echo '<!doctype html><html><head><meta charset="UTF-8"><title>' . esc_html__( 'Bot verification', 'vaultweave' ) . '</title></head><body>';
		echo '<div data-vwv-account-frame="' . esc_attr( $provider ) . '" data-vwv-account-origin="' . esc_attr( $origin ) . '"></div>';
		self::vwv_account_script( $script_url );
		echo '</body></html>';
		exit;
	}

	/**
	 * Resolves the local script for the response and its precise CSP source.
	 *
	 * @since 1.0.0
	 * @return string Local bridge asset URL.
	 */
	private static function vwv_account_script_url(): string {
		return plugins_url( 'assets/js/account-bot.js', VWV_FILE );
	}

	/**
	 * Prints the fixed local script for standalone challenge documents.
	 *
	 * @since 1.0.0
	 * @param string|null $url Exact checked URL if already resolved.
	 * @return void
	 */
	private static function vwv_account_script( ?string $url = null ): void {
		wp_print_script_tag( array( 'src' => $url ?? self::vwv_account_script_url() ) );
	}

	/**
	 * Renders fixed first-party verification controls alongside the existing file input.
	 *
	 * @since 1.0.0
	 * @param string $provider Current selected provider.
	 * @return string Escaped Intake controls.
	 */
	private static function vwv_intake_controls( string $provider ): string {
		$frame = add_query_arg(
			array(
				'action'   => 'vwv_access_intake_widget',
				'provider' => $provider,
			),
			admin_url( 'admin-post.php', 'https' )
		);
		return '<div data-vwv-intake-frame="' . esc_url( $frame ) . '" data-vwv-intake-title="' . esc_attr__( 'Bot verification', 'vaultweave' ) . '"></div>'
			. '<button type="button" data-vwv-intake-verify>' . esc_html__( 'Verify selected file', 'vaultweave' ) . '</button>'
			. '<input type="hidden" name="vwv_intake_challenge" value=""><input type="hidden" name="vwv_intake_response" value="">'
			. '<p role="status" data-vwv-intake-status data-vwv-intake-ready="' . esc_attr__( 'Verification complete. Submit the selected file.', 'vaultweave' ) . '" data-vwv-intake-error="' . esc_attr( self::vwv_intake_error()->get_error_message() ) . '">' . esc_html__( 'Select a file and complete verification before submitting.', 'vaultweave' ) . '</p>'
			. '<noscript>' . esc_html__( 'JavaScript is required to verify this private submission.', 'vaultweave' ) . '</noscript>';
	}

	/**
	 * Returns one private retry message without exposing provider or request data.
	 *
	 * @since 1.0.0
	 * @return WP_Error Safe ordinary feedback.
	 */
	private static function vwv_intake_error(): WP_Error {
		return new WP_Error( 'vwv_intake_verification', __( 'Verification could not be completed. Select your file and verify again.', 'vaultweave' ) );
	}

	/**
	 * Recognizes only the expected first-party secure form transport.
	 *
	 * @since 1.0.0
	 * @param bool $prepare Whether this is the explicit same-origin preparation fetch.
	 * @return bool Whether the native request has the expected transport.
	 */
	private static function vwv_intake_post( bool $prepare ): bool {
		$origin = self::vwv_account_origin();
		$sent   = isset( $_SERVER['HTTP_ORIGIN'] ) && is_string( $_SERVER['HTTP_ORIGIN'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : null;
		$site   = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) && is_string( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) : null;
		$type   = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) : '';
		if ( ! is_ssl() || '' === $origin || 'POST' !== self::vwv_account_method() || ! in_array( $site, array( null, 'same-origin' ), true ) ) {
			return false;
		}
		if ( $prepare ) {
			return $origin === $sent && 'application/x-www-form-urlencoded' === strtolower( trim( explode( ';', $type, 2 )[0] ) );
		}
		// A normal form navigation under Referrer-Policy: no-referrer can send a null origin.
		return in_array( $sent, array( $origin, 'null', null ), true ) && 0 === stripos( $type, 'multipart/form-data;' );
	}

	/**
	 * Binds one native request, effect and pathless source to current authority.
	 *
	 * @since 1.0.0
	 * @param array $opening Native session observation before preparatory checks.
	 * @param array $state Current Admission state.
	 * @param array $data Current native request.
	 * @param array $input Exact typed native form input.
	 * @param array $file Pathless name, size, configuration and digest.
	 * @return object|WP_Error Request-local authority or safe denial.
	 */
	private static function vwv_intake_scope( array $opening, array $state, array $data, array $input, array $file ): object {
		if ( 'intake' !== $data['kind'] || 'open' !== $data['status'] || $data['deadline'] <= time() || ! self::vwv_request_actor( $data, $input['token'] ) || 'instant' !== $input['mode'] || ! preg_match( '/^[a-f0-9]{32}$/D', $input['effect'] ) || isset( $data['effects'][ $input['effect'] ] ) || count( $data['effects'] ) >= 20 ) {
			return self::vwv_intake_error();
		}
		$guest = get_current_user_id() ? '' : hash_hmac( 'sha256', $data['id'] . ':' . $data['token_digest'], wp_salt( 'nonce' ) );
		return self::vwv_bot_keep(
			$opening,
			$state,
			'intake',
			array( $data['id'], $data['owner'], $data['recipient'], $data['revision'], $data['deadline'], $file ),
			array( $input['effect'], $input['mode'], hash( 'sha256', $input['token'] ) ),
			array(),
			0,
			$guest,
			$data['deadline']
		);
	}

	/**
	 * Issues a native challenge from a small first-party selection descriptor.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Fixed first-party JSON response or safe denial.
	 */
	private static function vwv_intake_prepare(): array|WP_Error {
		$fields = array( 'action', 'operation', 'request', 'token', 'effect', 'mode', '_wpnonce', 'name', 'size', 'digest' );
		$length = isset( $_SERVER['CONTENT_LENGTH'] ) ? filter_var( wp_unslash( $_SERVER['CONTENT_LENGTH'] ), FILTER_VALIDATE_INT ) : false;
		if ( ! self::vwv_intake_post( true ) || ! is_int( $length ) || $length < 1 || 4096 < $length ) {
			return self::vwv_intake_error();
		}
		$opening = self::vwv_bot_native();
		$raw     = filter_input_array( INPUT_POST, array_fill_keys( $fields, FILTER_UNSAFE_RAW ) );
		if ( ! is_array( $raw ) || count( array_filter( $raw, 'is_string' ) ) !== count( $fields ) || 'vwv_access' !== $raw['action'] || 'intake_prepare' !== $raw['operation'] || ! preg_match( '/^[1-9][0-9]{0,9}$/D', $raw['size'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $raw['digest'] ) || '' === $raw['name'] || 640 < strlen( $raw['name'] ) || ! mb_check_encoding( $raw['name'], 'UTF-8' ) || str_contains( $raw['name'], '/' ) || str_contains( $raw['name'], '\\' ) ) {
			return self::vwv_intake_error();
		}
		$input = self::vwv_input( $raw );
		if ( is_wp_error( $input ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( 'submit', $input ) ) || $_FILES || count( $_POST ) !== count( $fields ) ) {
			return self::vwv_intake_error();
		}
		$data  = self::vwv_request( $input['request'] );
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $data ) || is_wp_error( $state ) || 'none' === VWV_Gate_Configuration::vwv_intake_selection( $state ) ) {
			return self::vwv_intake_error();
		}
		$file = VWV_Access_Runtime::vwv_intake_descriptor( sanitize_file_name( $raw['name'] ), (int) $raw['size'] );
		if ( is_wp_error( $file ) ) {
			return self::vwv_intake_error();
		}
		$file['digest'] = $raw['digest'];
		$scope          = self::vwv_intake_scope( $opening, $state, $data, $input, $file );
		if ( is_wp_error( $scope ) ) {
			return self::vwv_intake_error();
		}
		try {
			$widget = VWV_Gate_Runtime::vwv_intake_issue( $scope );
			if ( is_wp_error( $widget ) ) {
				return self::vwv_intake_error();
			}
			return array(
				'challenge' => $widget['challenge'],
				'expires'   => min( $widget['expires'], $data['deadline'] ),
				'widget'    => array_intersect_key( $widget, array_flip( array( 'provider', 'site_key', 'mode', 'key_type', 'action', 'cdata' ) ) ),
			);
		} finally {
			self::vwv_bot_forget( $scope );
		}
	}

	/**
	 * Spends the selected Intake evidence before claiming the existing request effect.
	 *
	 * @since 1.0.0
	 * @param array $data Fresh native request before the claim.
	 * @param array $input Exact native form fields.
	 * @param array $upload Actual submitted PHP upload.
	 * @return bool|WP_Error False for Off, true for consumed verification, or denial.
	 */
	private static function vwv_intake_verify( array $data, array $input, array $upload ): bool|WP_Error {
		$state    = VWV_Admission::vwv_read();
		$provider = is_wp_error( $state ) ? $state : VWV_Gate_Configuration::vwv_intake_selection( $state );
		if ( 'none' === $provider ) {
			return false;
		}
		if ( is_wp_error( $provider ) || array() === self::$vwv_intake_post || self::$vwv_intake_post['input'] !== $input || self::$vwv_intake_post['upload'] !== $upload ) {
			return self::vwv_intake_error();
		}
		$held = self::$vwv_intake_post;
		$file = VWV_Access_Runtime::vwv_intake_upload( $upload );
		if ( is_wp_error( $file ) ) {
			return self::vwv_intake_error();
		}
		$scope = self::vwv_intake_scope( $held['opening'], $state, $data, $input, $file );
		if ( is_wp_error( $scope ) ) {
			return self::vwv_intake_error();
		}
		$handle = '';
		try {
			$prepared = VWV_Gate_Runtime::vwv_prepare( 'intake', $scope, $held['evidence'] );
			if ( is_wp_error( $prepared ) ) {
				return self::vwv_intake_error();
			}
			$handle = $prepared['handle'];
			if ( self::vwv_request( $data['id'] ) !== $data ) {
				return self::vwv_intake_error();
			}
			$saved = VWV_Admission::vwv_change(
				static function ( array $candidate ) use ( $handle ) {
					return VWV_Gate_Runtime::vwv_candidate( $candidate, $handle );
				}
			);
			return is_wp_error( $saved ) ? self::vwv_intake_error() : true;
		} finally {
			VWV_Gate_Runtime::vwv_forget( $handle );
			self::vwv_bot_forget( $scope );
		}
	}

	/**
	 * Fixed native account challenge endpoint.
	 *
	 * @since 1.0.0
	 * @return string Private HTTPS WordPress controller URL.
	 */
	private static function vwv_account_url(): string {
		return add_query_arg( 'action', 'vwv_access_totp_challenge', admin_url( 'admin-post.php', 'https' ) );
	}

	/**
	 * Restarts an incomplete verification without disclosing private context.
	 *
	 * @since 1.0.0
	 * @param string $operation Actual fixed Account operation.
	 * @return WP_Error Safe localized feedback.
	 */
	private static function vwv_account_error( string $operation = 'totp_begin' ): WP_Error {
		if ( 'totp_begin' !== $operation ) {
			return self::vwv_error( 'account' );
		}
		return new WP_Error( 'vwv_account_setup', __( 'Verification could not be completed. Open the private file again to restart authenticator setup.', 'vaultweave' ) );
	}

	/**
	 * Derives the sole held setup slot for this actual WordPress session.
	 *
	 * @since 1.0.0
	 * @return string Transient key, or empty when no secure session exists.
	 */
	private static function vwv_account_slot(): string {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		if ( ! is_ssl() || $user < 1 || '' === $session ) {
			return '';
		}
		return 'vwv_totp_' . hash_hmac( 'sha256', maybe_serialize( array( get_current_blog_id(), $user, $session ) ), wp_salt( 'nonce' ) );
	}

	/**
	 * Protects the short-lived native continuation independently of TOTP storage.
	 *
	 * @since 1.0.0
	 * @param string $data Encoded input or authenticated stored field.
	 * @param string $binding Scoped slot and exact flow reference.
	 * @param bool   $open True only when opening previously held data.
	 * @return string|false Authenticated input or sealed data.
	 */
	private static function vwv_account_box( string $data, string $binding, bool $open = false ): string|false {
		if ( ! function_exists( 'openssl_encrypt' ) || ! function_exists( 'openssl_decrypt' ) || ! in_array( 'aes-256-gcm', openssl_get_cipher_methods(), true ) ) {
			return false;
		}
		$key = hash_hmac( 'sha256', 'vaultweave-account-continuation', wp_salt( 'auth' ), true );
		if ( $open ) {
			if ( 58 > strlen( $data ) || 4096 < strlen( $data ) || 0 !== strlen( $data ) % 2 || ! ctype_xdigit( $data ) ) {
				return false;
			}
			$bytes = hex2bin( $data );
			if ( ! is_string( $bytes ) || strlen( $bytes ) <= 28 ) {
				return false;
			}
			return openssl_decrypt( substr( $bytes, 28 ), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr( $bytes, 0, 12 ), substr( $bytes, 12, 16 ), $binding );
		}

		$iv     = random_bytes( 12 );
		$tag    = '';
		$cipher = openssl_encrypt( $data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $binding );
		return is_string( $cipher ) ? bin2hex( $iv . $tag . $cipher ) : false;
	}

	/**
	 * Issues one verification challenge for an authorized native operation.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual opening Admission state.
	 * @param array  $input Exact typed native input and existing action nonce.
	 * @param string $operation Actual fixed native operation.
	 * @return string|WP_Error Safe redirect, or private verification failure.
	 */
	private static function vwv_account_start( array $state, array $input, string $operation = 'totp_begin' ): string|WP_Error {
		if ( '' !== ( $input['factor_return'] ?? '' ) && ( '' === self::vwv_detail_factor_return( $operation, $input ) || '' !== $input['code'] || '' !== $input['recovery'] ) ) {
			return self::vwv_account_error( $operation );
		}
		$slot       = self::vwv_account_slot();
		$generation = self::vwv_account_generation( $state, $operation );
		if ( '' === $slot || null === $generation ) {
			return self::vwv_account_error( $operation );
		}
		$hold   = bin2hex( random_bytes( 24 ) );
		$input  = array_intersect_key( $input, array_flip( array( 'file', 'grant', 'token', 'kind', 'required', 'revision', '_wpnonce', 'factor_return' ) ) );
		$data   = wp_json_encode(
			array(
				'operation'  => $operation,
				'input'      => $input,
				'generation' => $generation['id'],
			)
		);
		$sealed = is_string( $data ) ? self::vwv_account_box( $data, $slot . $hold ) : false;
		if ( false === $sealed ) {
			return self::vwv_account_error( $operation );
		}
		$scope = self::vwv_bot_scope(
			$operation,
			array(
				'input'  => $input,
				'upload' => array(),
			)
		);
		if ( $scope instanceof WP_Error ) {
			return self::vwv_account_error( $operation );
		}
		try {
			if ( ! self::vwv_bot_account_current( $state, $scope, '', $operation ) ) {
				return self::vwv_account_error( $operation );
			}
			$issued = VWV_Gate_Runtime::vwv_account_issue( $scope, $operation );
			if ( $issued instanceof WP_Error ) {
				return self::vwv_account_error( $operation );
			}
			$record         = self::$vwv_bot_scopes[ spl_object_id( $scope ) ]['setup']['record'];
			$grant_deadline = '' === $input['grant'] ? 0 : ( $state['grants'][ $input['grant'] ]['expires'] ?? 0 );
			$expires        = $issued['widget']['expires'];
			foreach ( array( $grant_deadline, $generation['expires'] ) as $deadline ) {
				if ( $deadline > 0 ) {
					$expires = min( $expires, $deadline );
				}
			}
			$ttl = $expires - time();
			$row = array(
				'hold'          => $hold,
				'expires'       => $expires,
				'sealed'        => $sealed,
				'configuration' => hash( 'sha256', maybe_serialize( $state['gate_configuration'] ?? null ) ),
				'record'        => hash( 'sha256', maybe_serialize( $record ) ),
				'subject'       => $issued['subject'],
				'widget'        => $issued['widget'],
			);
			return $ttl > 0 && set_transient( $slot, $row, $ttl ) ? add_query_arg( 'flow', $hold, self::vwv_account_url() ) : self::vwv_account_error( $operation );
		} finally {
			self::vwv_bot_forget( $scope );
		}
	}

	/**
	 * Reads and revalidates one continuation without issuing or consuming it.
	 *
	 * @since 1.0.0
	 * @param string $hold Exact opaque server lookup.
	 * @return array|WP_Error Current private scope or safe denial.
	 */
	private static function vwv_account_held( string $hold ): array|WP_Error {
		$slot = self::vwv_account_slot();
		if ( '' === $slot || ! preg_match( '/^[a-f0-9]{48}$/D', $hold ) ) {
			return self::vwv_account_error();
		}
		$row = get_transient( $slot );
		if ( ! is_array( $row ) || ! is_string( $row['hold'] ?? null ) || ! hash_equals( $row['hold'], $hold ) || ! is_int( $row['expires'] ?? null ) || time() >= $row['expires'] || ! is_string( $row['sealed'] ?? null ) ) {
			return self::vwv_account_error();
		}
		$widget = $row['widget'] ?? null;
		if ( ! is_array( $widget ) || ! is_string( $widget['provider'] ?? null ) || ! is_string( $widget['challenge'] ?? null ) || ! is_string( $row['subject'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $row['subject'] ) ) {
			return self::vwv_account_error();
		}
		$data      = self::vwv_account_box( $row['sealed'], $slot . $hold, true );
		$raw       = is_string( $data ) ? json_decode( $data, true, 4 ) : null;
		$operation = is_array( $raw ) ? ( $raw['operation'] ?? 'totp_begin' ) : null;
		if ( ! in_array( $operation, array( 'totp_begin', 'factor', 'totp_activate' ), true ) ) {
			return self::vwv_account_error();
		}
		$native = array_key_exists( 'operation', $raw ) ? ( $raw['input'] ?? null ) : $raw;
		$input  = is_array( $native ) ? self::vwv_input( $native ) : self::vwv_account_error( $operation );
		if ( is_wp_error( $input ) || ! wp_verify_nonce( $input['_wpnonce'], self::vwv_nonce_action( $operation, $input ) ) || ( '' !== $input['factor_return'] && '' === self::vwv_detail_factor_return( $operation, $input ) ) ) {
			return self::vwv_account_error( $operation );
		}
		$record     = VWV_Store::vwv_record( $input['file'] );
		$state      = VWV_Admission::vwv_read();
		$generation = is_wp_error( $state ) ? null : self::vwv_account_generation( $state, $operation );
		if ( is_wp_error( $record ) || null === $generation || ( $raw['generation'] ?? '' ) !== $generation['id'] || ( $row['record'] ?? null ) !== hash( 'sha256', maybe_serialize( $record ) ) || ( $row['configuration'] ?? null ) !== hash( 'sha256', maybe_serialize( $state['gate_configuration'] ?? null ) ) || ! self::vwv_account_requirement( $state, $input, $record ) ) {
			return self::vwv_account_error( $operation );
		}

		return array(
			'operation' => $operation,
			'input'     => $input,
			'state'     => $state,
			'subject'   => $row['subject'],
			'widget'    => $widget,
		);
	}

	/**
	 * Completes the provider decision and native authenticator action.
	 *
	 * @since 1.0.0
	 * @param array  $held Current server-held input and native challenge.
	 * @param string $proof Native widget response, used for this request only.
	 * @param string $code Native authenticator or recovery code.
	 * @param bool   $recovery Whether the reader selected recovery verification.
	 * @return array|true|WP_Error Private setup result or native outcome.
	 */
	private static function vwv_account_complete( array $held, string $proof, string $code = '', bool $recovery = false ): array|true|WP_Error {
		$operation = $held['operation'];
		$scope     = self::vwv_bot_scope(
			$operation,
			array(
				'input'  => $held['input'],
				'upload' => array(),
			)
		);
		if ( $scope instanceof WP_Error ) {
			return self::vwv_account_error( $operation );
		}
		$handle = '';
		try {
			if ( ! self::vwv_bot_account_current( $held['state'], $scope, $held['subject'], $operation ) ) {
				return self::vwv_account_error( $operation );
			}
			$prepared = VWV_Gate_Runtime::vwv_prepare(
				'account',
				$scope,
				array(
					'challenge'    => $held['widget']['challenge'],
					'token'        => $proof,
					'continuation' => '',
				)
			);
			if ( $prepared instanceof WP_Error ) {
				return self::vwv_account_error( $operation );
			}
			$handle = $prepared['handle'];
			$input  = $held['input'];
			return match ( $operation ) {
				'factor'        => VWV_Workflows::vwv_factor_verify( $input['file'], $input['required'], $code, $input['grant'], $recovery, $handle ),
				'totp_activate' => VWV_Workflows::vwv_totp_activate( $code, $handle ),
				'totp_begin'    => VWV_Workflows::vwv_totp_begin( $handle ),
			};
		} finally {
			if ( '' !== $handle ) {
				VWV_Gate_Runtime::vwv_forget( $handle );
			}
			self::vwv_bot_forget( $scope );
		}
	}

	/**
	 * Serves the first-party shell or the existing once-only private setup result.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_account_challenge(): void {
		self::vwv_private();
		$method = self::vwv_account_method();
		$hold   = filter_input( 'POST' === $method ? INPUT_POST : INPUT_GET, 'flow', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
		$held   = is_string( $hold ) ? self::vwv_account_held( $hold ) : self::vwv_account_error();
		if ( ! in_array( $method, array( 'GET', 'POST' ), true ) || $held instanceof WP_Error ) {
			self::vwv_response( self::vwv_notice( $held instanceof WP_Error ? $held : self::vwv_account_error() ), 403 );
			exit;
		}

		$operation = $held['operation'];
		if ( 'POST' === $method ) {
			$nonce    = filter_input( INPUT_POST, '_wpnonce', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			$proof    = filter_input( INPUT_POST, 'vwv_provider_response', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			$code     = filter_input( INPUT_POST, 'code', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			$recovery = filter_input( INPUT_POST, 'recovery', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
			header( "Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" );
			$valid_code = match ( $operation ) {
				'totp_begin'    => null === $code && null === $recovery,
				'factor'        => ( null === $recovery || '1' === $recovery ) && is_string( $code ) && preg_match( '1' === $recovery ? '/^[a-f0-9]{16}$/D' : '/^[0-9]{6}$/D', $code ),
				'totp_activate' => null === $recovery && is_string( $code ) && preg_match( '/^[0-9]{6}$/D', $code ),
			};
			$result = $valid_code && is_string( $nonce ) && wp_verify_nonce( $nonce, 'vwv_account_totp_' . $hold ) && is_string( $proof ) && '' !== $proof && 16384 >= strlen( $proof )
				? self::vwv_account_complete( $held, $proof, $code ?? '', '1' === $recovery )
				: self::vwv_account_error( $operation );
			self::vwv_account_outcome( $hold, $held, $result );
			exit;
		}

		self::vwv_account_shell( $hold, $held['widget'], $operation );
		exit;
	}

	/**
	 * Prints private feedback and only the current native follow-up form.
	 *
	 * @since 1.0.0
	 * @param string              $hold Current opaque first-party lookup.
	 * @param array               $held Current authenticated Account scope.
	 * @param array|true|WP_Error $result Actual Workflow or challenge result.
	 */
	private static function vwv_account_outcome( string $hold, array $held, array|true|WP_Error $result ): void {
		$operation = $held['operation'];
		$input     = $held['input'];
		$return    = self::vwv_detail_factor_return( $operation, $input );
		if ( '' !== $input['factor_return'] && '' === $return ) {
			self::vwv_response( self::vwv_notice( self::vwv_account_error( $operation ) ), 403 );
			return;
		}
		if ( true === $result && '' !== $return && wp_safe_redirect( $return, 303 ) ) {
			return;
		}
		if ( 'totp_begin' === $operation ) {
			$html = is_wp_error( $result ) ? self::vwv_notice( $result ) : self::vwv_totp_result( $result, $input, true );
			self::vwv_response( $html, is_wp_error( $result ) ? 403 : 200 );
			return;
		}
		$html = self::vwv_notice( $result );
		if ( is_wp_error( $result ) && 'totp_activate' === $operation ) {
			$current = self::vwv_account_held( $hold );
			if ( is_array( $current ) ) {
				$html .= self::vwv_activation_form( $current['input'], true );
			}
		} elseif ( '' !== $return ) {
			$html .= self::vwv_render_detail( $input['file'], null, $return );
		} else {
			$html .= self::vwv_render( $input['file'], $input['grant'], $input['token'] );
		}
		self::vwv_response( $html, is_wp_error( $result ) ? 403 : 200 );
	}

	/**
	 * Uses the fixed WordPress origin for the local sandbox frame handshake.
	 *
	 * @since 1.0.0
	 * @return string Exact HTTPS origin, or empty if the project is unconfigured.
	 */
	private static function vwv_account_origin(): string {
		$parts = wp_parse_url( admin_url( 'admin-post.php', 'https' ) );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || empty( $parts['host'] ) ) {
			return '';
		}
		return 'https://' . $parts['host'] . ( ! empty( $parts['port'] ) && 443 !== $parts['port'] ? ':' . $parts['port'] : '' );
	}

	/**
	 * Renders only an approved public provider configuration and own Continue form.
	 *
	 * @since 1.0.0
	 * @param string $hold Current opaque first-party lookup.
	 * @param array  $widget Internal provider issue result.
	 * @param string $operation Actual fixed Account operation.
	 * @return void
	 */
	private static function vwv_account_shell( string $hold, array $widget, string $operation = 'totp_begin' ): void {
		$public = array_intersect_key( $widget, array_flip( array( 'provider', 'site_key', 'mode', 'key_type', 'action', 'cdata' ) ) );
		$frame  = add_query_arg(
			array(
				'action'   => 'vwv_access_totp_widget',
				'provider' => $public['provider'],
			),
			admin_url( 'admin-post.php', 'https' )
		);
		header( "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; frame-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" );
		header( 'Content-Type: text/html; charset=UTF-8' );
		$title = match ( $operation ) {
			'factor'        => __( 'Verify code', 'vaultweave' ),
			'totp_activate' => __( 'Activate authenticator', 'vaultweave' ),
			'totp_begin'    => __( 'Verify before authenticator setup', 'vaultweave' ),
		};
		echo '<!doctype html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html( $title ) . '</title></head><body><main>';
		echo '<h1>' . esc_html( $title ) . '</h1>';
		echo '<form method="post" action="' . esc_url( self::vwv_account_url() ) . '" data-vwv-account-widget="' . esc_attr( wp_json_encode( $public ) ) . '">';
		echo '<iframe sandbox="allow-scripts" referrerpolicy="no-referrer" title="' . esc_attr__( 'Bot verification', 'vaultweave' ) . '" src="' . esc_url( $frame ) . '" width="360" height="460"></iframe>';
		echo '<input type="hidden" name="flow" value="' . esc_attr( $hold ) . '"><input type="hidden" name="vwv_provider_response" value="">';
		wp_nonce_field( 'vwv_account_totp_' . $hold, '_wpnonce', false );
		if ( 'totp_begin' !== $operation ) {
			echo wp_kses( self::vwv_account_code_fields( $operation ), self::vwv_allowed_html() );
		}
		echo '<p role="status" data-vwv-account-status>' . esc_html__( 'Complete verification to continue.', 'vaultweave' ) . '</p>';
		echo '<button type="submit" disabled>' . esc_html__( 'Continue', 'vaultweave' ) . '</button>';
		echo '<p data-vwv-account-error hidden>' . esc_html( self::vwv_account_error( $operation )->get_error_message() ) . '</p></form></main>';
		self::vwv_account_script();
		echo '</body></html>';
	}

	/**
	 * Renders a standalone provider-only document with an opaque browser origin.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_account_widget(): void {
		self::vwv_private();
		$provider = filter_input( INPUT_GET, 'provider', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
		$origin   = self::vwv_account_origin();
		$script   = wp_parse_url( self::vwv_account_script_url(), PHP_URL_PATH );
		if ( 'GET' !== self::vwv_account_method() || '' === self::vwv_account_slot() ) {
			status_header( 403 );
			exit;
		}
		self::vwv_provider_frame( $provider, $origin, $script );
	}

	/**
	 * Renders the provider-only sandbox for the currently selected Intake provider.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_intake_widget(): void {
		self::vwv_private();
		$provider  = filter_input( INPUT_GET, 'provider', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
		$state     = VWV_Admission::vwv_read();
		$selection = is_wp_error( $state ) ? $state : VWV_Gate_Configuration::vwv_intake_selection( $state );
		if ( ! is_ssl() || 'GET' !== self::vwv_account_method() || $selection !== $provider ) {
			status_header( 403 );
			exit;
		}
		self::vwv_provider_frame( $provider, self::vwv_account_origin(), wp_parse_url( self::vwv_account_script_url(), PHP_URL_PATH ) );
	}

	/**
	 * Renders the native code input in a first-party form only.
	 *
	 * @since 1.0.0
	 * @param string $operation Actual activation or verification operation.
	 * @return string Native input and applicable recovery choice.
	 */
	private static function vwv_account_code_fields( string $operation ): string {
		if ( 'factor' !== $operation ) {
			return self::vwv_field( 'code', __( 'Authenticator code', 'vaultweave' ) );
		}
		$body = self::vwv_field( 'code', __( 'Authenticator or recovery code', 'vaultweave' ) );
		$id   = wp_unique_id( 'vwv-recovery-' );
		return $body . '<label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" name="recovery" value="1"> ' . esc_html__( 'Use a recovery code', 'vaultweave' ) . '</label>';
	}

	/**
	 * Reads only the current operation's opaque authenticator generation.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission snapshot.
	 * @param string $operation Exact native operation.
	 * @return array|null Internal generation/deadline, or unavailable.
	 */
	private static function vwv_account_generation( array $state, string $operation ): ?array {
		if ( 'totp_begin' === $operation ) {
			return array(
				'id'      => '',
				'expires' => 0,
			);
		}
		$factor = $state['workflows']['factors'][ get_current_user_id() ] ?? null;
		if ( 'factor' === $operation && is_array( $factor ) && is_string( $factor['revision'] ?? null ) && preg_match( '/^[a-f0-9]{64}$/D', $factor['revision'] ) ) {
			return array(
				'id'      => $factor['revision'],
				'expires' => 0,
			);
		}
		$pending = $factor['pending'] ?? null;
		if ( 'totp_activate' !== $operation || ! is_array( $pending ) || ! is_string( $pending['seed'] ?? null ) || ! is_int( $pending['expires'] ?? null ) || $pending['expires'] <= time() || ! is_int( $pending['attempts'] ?? null ) || $pending['attempts'] >= 5 ) {
			return null;
		}
		return array(
			'id'      => hash_hmac( 'sha256', maybe_serialize( array( 'vwv-account-pending', $pending['seed'], $pending['expires'] ) ), wp_salt( 'nonce' ) ),
			'expires' => $pending['expires'],
		);
	}

	/**
	 * Checks the current attached authenticator requirement and native subject.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @param array $input Exact native form fields.
	 * @param array $record Current protected file record.
	 * @return bool Whether this setup context remains eligible.
	 */
	private static function vwv_account_requirement( array $state, array $input, array $record ): bool {
		$version = $record['current'] ?? '';
		if ( '' === $version || ! isset( $record['versions'][ $version ] ) || 'factor' !== $input['kind'] || true !== self::vwv_entry_subject( $input['file'], $input['grant'], $input['token'], $state ) ) {
			return false;
		}
		$map    = VWV_Policy::vwv_requirements( $state, $input['file'], 'factor' );
		$config = $state['workflows']['requirements'][ $input['file'] ]['factor'][ $input['required'] ] ?? null;
		return is_array( $map ) && in_array( $input['required'], $map, true ) && is_array( $config ) && true === ( $config['enabled'] ?? null ) && 'totp' === ( $config['mode'] ?? null ) && ( $config['revision'] ?? null ) === $input['revision'];
	}

	/**
	 * Builds the original native activation form or the Account start form.
	 *
	 * @since 1.0.0
	 * @param array $input Validated operation scope.
	 * @param bool  $account Whether activation begins with Account verification.
	 * @return string Native first-party activation form.
	 */
	private static function vwv_activation_form( array $input, bool $account ): string {
		$scope = array_intersect_key( $input, array_flip( array( 'file', 'grant', 'token', 'kind', 'required', 'revision' ) ) );
		if ( '' !== ( $input['factor_return'] ?? '' ) ) {
			$scope['factor_return'] = $input['factor_return'];
		}
		return self::vwv_form( 'totp_activate', $scope, $account ? '' : self::vwv_account_code_fields( 'totp_activate' ), __( 'Activate authenticator', 'vaultweave' ) );
	}

	/**
	 * Confirms an exact native Account operation against the current candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission candidate.
	 * @param object $scope Genuine request-local scope.
	 * @param string $subject Optional exact issued subject held by the controller.
	 * @param string $operation Exact operation expected by the native consumer.
	 * @param array  $target Optional exact factor file, requirement and grant.
	 * @return bool Whether the current native operation still matches.
	 */
	public static function vwv_bot_account_current( array $state, object $scope, string $subject = '', string $operation = 'totp_begin', array $target = array() ): bool {
		$dto   = self::vwv_bot_candidate( $state, $scope );
		$setup = self::$vwv_bot_scopes[ spl_object_id( $scope ) ]['setup'] ?? array();
		if ( $dto instanceof WP_Error || ! $setup || $operation !== $setup['operation'] || ( '' !== $subject && ! hash_equals( $dto['subject'], $subject ) ) ) {
			return false;
		}
		$input      = $setup['input'];
		$generation = self::vwv_account_generation( $state, $operation );
		if ( null === $generation || $generation['id'] !== $setup['generation'] || ( $target && array( $input['file'], $input['required'], $input['grant'] ) !== $target ) ) {
			return false;
		}
		$record = VWV_Store::vwv_record( $input['file'] );
		return $setup['record'] === $record && self::vwv_account_requirement( $state, $input, $record );
	}
}
