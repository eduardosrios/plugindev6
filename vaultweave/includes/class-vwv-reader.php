<?php
/**
 * Private reader preferences and native subscription composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Presents current-account facts without granting bytes or sending mail.
 *
 * @since 1.0.0
 */
final class VWV_Reader {

	/**
	 * Trusted current-recipient notice source.
	 *
	 * @var callable|null
	 */
	private static $vwv_notices = null;

	/**
	 * Request-local component sequence.
	 *
	 * @var int
	 */
	private static $vwv_instance = 0;

	/**
	 * Registers owned callbacks and assets without executing mutations.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		self::vwv_register_assets();
		add_action( 'admin_post_vwv_reader', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_nopriv_vwv_reader', array( __CLASS__, 'vwv_handle' ) );
	}

	/**
	 * Registers assets for actual reader components only.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register_assets() {
		wp_register_style( 'vwv-reader', VWV_URL . 'assets/css/reader.css', array(), VWV_VERSION );
		wp_register_script( 'vwv-reader', VWV_URL . 'assets/js/reader.js', array(), VWV_VERSION, true );
	}

	/**
	 * Supplies authoritative receipts for the actual current recipient.
	 *
	 * Callback receives the current account ID and returns at most 200 exact
	 * key/kind/file/time receipts. Titles, URLs and browser claims are forbidden.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Trusted server-only producer.
	 * @return void
	 */
	public static function vwv_set_notices_bridge( callable $bridge ) {
		self::$vwv_notices = $bridge;
	}

	/**
	 * Creates one safe failure without private source details.
	 *
	 * @since 1.0.0
	 * @param string $code Specific reason.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_reader_' . $code, __( 'This reader action is unavailable. Sign in again, check current access and retry.', 'vaultweave' ) );
	}

	/**
	 * Requires the actual readable account and native cookie session.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual caller binding, never browser authority.
	 */
	private static function vwv_context() {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		if ( ! $user || ! get_userdata( $user ) || ! current_user_can( 'read' ) || ! is_string( $session ) || '' === $session ) {
			return self::vwv_error( 'account' );
		}
		return array(
			'user'    => $user,
			'session' => hash_hmac( 'sha256', $session, wp_salt( 'auth' ) ),
		);
	}

	/**
	 * Validates renderer inputs without accepting access or actor attributes.
	 *
	 * @since 1.0.0
	 * @param string $view Portal or file.
	 * @param array  $attributes id and per_page only.
	 * @return array|WP_Error
	 */
	private static function vwv_attributes( $view, array $attributes ) {
		$id   = $attributes['id'] ?? 0;
		$size = $attributes['per_page'] ?? 20;
		if ( ! in_array( $view, array( 'portal', 'file' ), true ) || array_diff( array_keys( $attributes ), array( 'id', 'per_page' ) ) || ! is_int( $id ) || $id < 0 || ( 'file' === $view && $id < 1 ) || ! is_int( $size ) || $size < 1 || $size > 50 ) {
			return self::vwv_error( 'attributes' );
		}
		return array(
			'id'       => $id,
			'per_page' => $size,
		);
	}

	/**
	 * Validates the bounded namespace without repairing corrupted state.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @return array|WP_Error
	 */
	private static function vwv_state( array $state ) {
		$reader = $state['reader'] ?? array( 'users' => array() );
		if ( ! is_array( $reader ) || array_keys( $reader ) !== array( 'users' ) || ! is_array( $reader['users'] ) || count( $reader['users'] ) > 1000 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $reader['users'] as $user => $entry ) {
			if ( ! is_int( $user ) || $user < 1 || ! is_array( $entry ) || array_diff( array_keys( $entry ), array( 'favorites', 'seen', 'dismissed' ) ) ) {
				return self::vwv_error( 'state' );
			}
			foreach ( array(
				'favorites' => 200,
				'seen'      => 500,
				'dismissed' => 200,
			) as $kind => $limit ) {
				if ( ! isset( $entry[ $kind ] ) || ! is_array( $entry[ $kind ] ) || count( $entry[ $kind ] ) > $limit ) {
					return self::vwv_error( 'capacity' );
				}
				foreach ( $entry[ $kind ] as $key => $value ) {
					$valid = 'dismissed' === $kind ? is_string( $key ) && preg_match( '/^[a-f0-9]{32,128}$/D', $key ) : is_int( $key ) && $key > 0;
					if ( ! $valid || ! is_int( $value ) || $value < 1 ) {
						return self::vwv_error( 'state' );
					}
				}
			}
		}
		$json = wp_json_encode( $reader );
		return ! is_string( $json ) || strlen( $json ) > 1048576 ? self::vwv_error( 'capacity' ) : $reader;
	}

	/**
	 * Reads a genuine native publication sequence, never a guessed date.
	 *
	 * @since 1.0.0
	 * @param array $state Current state.
	 * @param int   $file Visible file ID.
	 * @return int|WP_Error Zero means no recorded native publication fact.
	 */
	private static function vwv_sequence( array $state, $file ) {
		$event = $state['workflows']['events'][ $file ] ?? null;
		if ( null === $event ) {
			return 0;
		}
		return is_array( $event ) && ( $event['file'] ?? null ) === $file && is_int( $event['sequence'] ?? null ) && $event['sequence'] > 0 && is_int( $event['created'] ?? null ) && $event['created'] > 0 ? $event['sequence'] : self::vwv_error( 'publication' );
	}

	/**
	 * Returns current markers for at most 50 explicitly selected visible files.
	 *
	 * Downloaded means a retained successful payload response, not proof of saving
	 * the complete file. Null means unavailable and must never be rendered as zero.
	 *
	 * @since 1.0.0
	 * @param array $files Distinct positive native IDs.
	 * @return array|WP_Error
	 */
	public static function vwv_markers( array $files ) {
		$context = self::vwv_context();
		$state   = VWV_Admission::vwv_read();
		foreach ( $files as $file ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				return self::vwv_error( 'markers' );
			}
		}
		if ( is_wp_error( $context ) || is_wp_error( $state ) || count( $files ) > 50 || count( array_unique( $files, SORT_REGULAR ) ) !== count( $files ) ) {
			return self::vwv_error( 'markers' );
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( $files ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || self::vwv_context() !== $context ) {
			return self::vwv_error( 'markers' );
		}
		$reader = self::vwv_state( $state );
		if ( is_wp_error( $reader ) ) {
			return $reader;
		}
		$entry    = $reader['users'][ $context['user'] ] ?? array(
			'favorites' => array(),
			'seen'      => array(),
			'dismissed' => array(),
		);
		$logging  = true === ( VWV_Store::vwv_settings()['logging_enabled'] ?? null );
		$deadline = microtime( true ) + 10;
		$result   = array();
		foreach ( $files as $file ) {
			if ( ! is_int( $file ) || $file < 1 || microtime( true ) > $deadline ) {
				return self::vwv_error( 'markers' );
			}
			if ( is_wp_error( VWV_Policy::vwv_public_record( $file, $context['user'] ) ) ) {
				continue;
			}
			$sequence = self::vwv_sequence( $state, $file );
			if ( is_wp_error( $sequence ) ) {
				return $sequence;
			}
			$downloaded = null;
			$activity   = $logging ? 'available' : 'disabled';
			if ( $logging ) {
				$report = VWV_Reports::vwv_aggregate(
					array(
						'personal' => true,
						'actor'    => $context['user'],
						'file'     => $file,
					)
				);
				if ( is_wp_error( $report ) || true !== ( $report['logging_enabled'] ?? null ) || ! is_int( $report['downloads'] ?? null ) || microtime( true ) > $deadline ) {
					$activity = 'unavailable';
				} else {
					$downloaded = $report['downloads'] > 0;
				}
			}
			$result[ $file ] = array(
				'favorite'   => isset( $entry['favorites'][ $file ] ),
				'new'        => $sequence ? $sequence > ( $entry['seen'][ $file ] ?? 0 ) : null,
				'downloaded' => $downloaded,
				'activity'   => $activity,
			);
		}
		return $result;
	}

	/**
	 * Validates a category through an actual currently permitted member.
	 *
	 * @since 1.0.0
	 * @param int $target Native category ID.
	 * @param int $user Actual current account.
	 * @return array|WP_Error Safe ID/name only after current visibility proof.
	 */
	private static function vwv_category( $target, $user ) {
		$ids = get_objects_in_term( $target, 'vwv_category', array( 'order' => 'ASC' ) );
		if ( is_wp_error( $ids ) || ! is_array( $ids ) || count( $ids ) > 500 ) {
			return self::vwv_error( 'category_limit' );
		}
		$deadline = microtime( true ) + 5;
		foreach ( $ids as $id ) {
			if ( microtime( true ) > $deadline ) {
				return self::vwv_error( 'category_limit' );
			}
			$public = VWV_Policy::vwv_public_record( (int) $id, $user );
			if ( ! is_wp_error( $public ) ) {
				foreach ( $public['categories'] as $category ) {
					if ( $category['id'] === $target ) {
						return array(
							'id'    => $target,
							'title' => $category['name'],
						);
					}
				}
			}
		}
		return self::vwv_error( 'category' );
	}

	/**
	 * Reads one minimal pending consent target inside its original observation.
	 *
	 * Getters and native providers run outside Admission mutation callbacks.
	 * Cache invalidation refreshes native post/meta reads; it is not a lock.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission snapshot.
	 * @param int   $file Actual file ID.
	 * @param int   $user Actual readable session account.
	 * @return array|WP_Error ID/title/fixed state only, never a protected DTO.
	 */
	private static function vwv_pending_target( array $state, $file, $user ) {
		$context = self::vwv_context();
		if ( is_wp_error( $context ) || $context['user'] !== $user || ! is_int( $file ) || $file < 1 || ! is_callable( array( 'VWV_Policy', 'vwv_publication_consent_state' ) ) ) {
			return self::vwv_error( 'publication' );
		}
		$prepared = VWV_Commerce_Runtime::vwv_prepare_consumer( array( $file ) );
		if ( is_wp_error( $prepared ) || VWV_Admission::vwv_read() !== $state || self::vwv_context() !== $context ) {
			return self::vwv_error( 'publication' );
		}
		clean_post_cache( $file );
		wp_cache_delete( $file, 'post_meta' );
		return VWV_Policy::vwv_with_entitlements(
			$state,
			array(
				array(
					'file' => $file,
					'user' => $user,
				),
			),
			static function () use ( $state, $file, $user, $context ) {
				if ( self::vwv_context() !== $context || true !== VWV_Policy::vwv_publication_consent_state( $state, $file, $user ) ) {
					return self::vwv_error( 'publication' );
				}
				$record = VWV_Store::vwv_record( $file );
				if ( is_wp_error( $record ) || ! is_string( $record['title'] ?? null ) || VWV_Admission::vwv_read() !== $state || self::vwv_context() !== $context || true !== VWV_Policy::vwv_publication_consent_state( $state, $file, $user ) || VWV_Store::vwv_record( $file ) !== $record ) {
					return self::vwv_error( 'publication' );
				}
				return array(
					'id'    => $file,
					'title' => sanitize_text_field( $record['title'] ),
					'state' => 'awaiting_first_publication',
				);
			}
		);
	}

	/**
	 * Finds only explicitly named pending consent targets for this native session.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission snapshot.
	 * @param int   $user Actual readable account.
	 * @param int   $size Existing per-page limit, one through fifty.
	 * @return array|WP_Error Bounded private page, or a section-local failure.
	 */
	private static function vwv_pending_files( array $state, $user, $size ) {
		$policies = $state['policies'] ?? null;
		$context  = self::vwv_context();
		if ( ! is_array( $policies ) || is_wp_error( $context ) || $context['user'] !== $user ) {
			return self::vwv_error( 'publication' );
		}
		$rows       = array();
		$candidates = 0;
		$deadline   = microtime( true ) + 10;
		foreach ( $policies as $file => $policy ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				continue;
			}
			if ( ++$candidates > 5000 || microtime( true ) > $deadline || ! is_array( $policy ) ) {
				return self::vwv_error( 'publication_limit' );
			}
			if ( 'selected' !== ( $policy['audience'] ?? null ) ) {
				continue;
			}
			if ( ! is_array( $policy['users'] ?? null ) || ! array_is_list( $policy['users'] ) ) {
				return self::vwv_error( 'publication' );
			}
			if ( ! in_array( $user, $policy['users'], true ) ) {
				continue;
			}
			$target = self::vwv_pending_target( $state, $file, $user );
			if ( microtime( true ) > $deadline ) {
				return self::vwv_error( 'publication_limit' );
			}
			if ( is_wp_error( $target ) ) {
				continue;
			}
			if ( count( $rows ) >= 200 ) {
				return self::vwv_error( 'publication_limit' );
			}
			$rows[] = $target;
		}
		if ( VWV_Admission::vwv_read() !== $state || self::vwv_context() !== $context ) {
			return self::vwv_error( 'publication' );
		}
		$page  = filter_input( INPUT_GET, 'vwv_publication_page', FILTER_VALIDATE_INT );
		$page  = null === $page ? 1 : $page;
		$pages = max( 1, (int) ceil( count( $rows ) / $size ) );
		if ( ! is_int( $page ) || $page < 1 || $page > $pages ) {
			return self::vwv_error( 'publication_page' );
		}
		return array(
			'rows'  => array_slice( $rows, ( $page - 1 ) * $size, $size ),
			'page'  => $page,
			'pages' => $pages,
		);
	}

	/**
	 * Renders minimal private consent rows with the existing native form controls.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $pending Private page or explicit unavailable section.
	 * @param string         $instance Unique component ID.
	 * @param array|WP_Error $subscriptions Current account's subscription projection.
	 * @return string Escaped title/state and original file subscription forms.
	 */
	private static function vwv_pending_html( $pending, $instance, $subscriptions ) {
		$html = '<h3>' . esc_html__( 'Files awaiting first publication', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $pending ) ) {
			return $html . '<p>' . esc_html__( 'Files awaiting first publication are temporarily unavailable. Your existing subscriptions can still be managed below.', 'vaultweave' ) . '</p>';
		}
		if ( ! $pending['rows'] ) {
			return $html . '<p>' . esc_html__( 'No files are currently awaiting your first-publication consent.', 'vaultweave' ) . '</p>';
		}
		$html .= '<p>' . esc_html__( 'Notify me when this file is first published, in my daily or weekly digest. Later edits are not included.', 'vaultweave' ) . '</p>';
		foreach ( $pending['rows'] as $target ) {
			$html .= '<p>' . esc_html__( 'Awaiting first publication', 'vaultweave' ) . '</p>' . self::vwv_subscribe_form( 'file', $target, $instance, $subscriptions );
		}
		if ( $pending['pages'] > 1 ) {
			$html .= '<nav aria-label="' . esc_attr__( 'First-publication consent pages', 'vaultweave' ) . '">';
			foreach ( array(
				$pending['page'] - 1 => __( 'Previous consent page', 'vaultweave' ),
				$pending['page'] + 1 => __( 'Next consent page', 'vaultweave' ),
			) as $page => $label ) {
				if ( $page > 0 && $page <= $pending['pages'] ) {
					$html .= '<a href="' . esc_url( add_query_arg( 'vwv_publication_page', $page ) ) . '">' . esc_html( $label ) . '</a> ';
				}
			}
			$html .= '</nav>';
		}
		return $html;
	}

	/**
	 * Resolves a live file/category target without trusting supplied names.
	 *
	 * @since 1.0.0
	 * @param string $kind File or category.
	 * @param int    $target Native resource ID.
	 * @param int    $user Actual account.
	 * @return array|WP_Error
	 */
	private static function vwv_target( $kind, $target, $user ) {
		if ( ! is_int( $target ) || $target < 1 || ! in_array( $kind, array( 'file', 'category' ), true ) ) {
			return self::vwv_error( 'target' );
		}
		if ( 'category' === $kind ) {
			return self::vwv_category( $target, $user );
		}
		$state   = VWV_Admission::vwv_read();
		$context = self::vwv_context();
		$record  = VWV_Store::vwv_record( $target );
		if ( is_wp_error( $state ) || is_wp_error( $context ) || $context['user'] !== $user || is_wp_error( $record ) ) {
			return self::vwv_error( 'target' );
		}
		if ( 'pending_review' === ( $record['status'] ?? null ) ) {
			return self::vwv_pending_target( $state, $target, $user );
		}
		$id     = hash( 'sha256', $user . ':file:' . $target );
		$sub    = self::vwv_own_subscription( $id, $user );
		$event  = self::vwv_sequence( $state, $target );
		$public = VWV_Policy::vwv_public_record( $target, $user );
		if ( is_wp_error( $sub ) || 'file' !== ( $sub['kind'] ?? null ) || ( $sub['target'] ?? null ) !== $target || ! in_array( $sub['status'] ?? null, array( 'pending', 'active' ), true ) ) {
			return new WP_Error( 'vwv_reader_first_publication', __( 'This file is already published. Subscribe to a category for future new files.', 'vaultweave' ) );
		}
		if ( is_wp_error( $public ) || is_wp_error( $event ) || ! is_int( $sub['cursor'] ?? null ) || ( 'active' !== ( $sub['status'] ?? null ) && ( $event < 1 || $event <= $sub['cursor'] ) ) ) {
			return self::vwv_error( 'target' );
		}
		return array(
			'id'    => $target,
			'title' => $public['title'],
		);
	}

	/**
	 * Keep current ownership-only management available when access preparation fails.
	 *
	 * @since 1.0.0
	 * @param array $state Current admitted state.
	 * @param int   $user Current authenticated reader.
	 * @return array|WP_Error Generic owned subscription rows or an error.
	 */
	private static function vwv_unavailable_subscriptions( array $state, $user ) {
		$subscriptions = $state['workflows']['subscriptions'] ?? null;
		$account       = get_userdata( $user );
		$context       = self::vwv_context();
		if ( ! is_array( $subscriptions ) || count( $subscriptions ) > 5000 || ! $account || is_wp_error( $context ) || $context['user'] !== $user ) {
			return self::vwv_error( 'subscriptions' );
		}
		$result = array();
		foreach ( $subscriptions as $id => $sub ) {
			if ( ! is_array( $sub ) || ( $sub['user'] ?? null ) !== $user || ( $sub['email'] ?? null ) !== strtolower( $account->user_email ) || 'unsubscribed' === ( $sub['status'] ?? null ) ) {
				continue;
			}
			if ( ! is_string( $id ) || ! in_array( $sub['kind'] ?? null, array( 'file', 'category' ), true ) || ! is_int( $sub['target'] ?? null ) || $sub['target'] < 1 || ! in_array( $sub['status'] ?? null, array( 'pending', 'active' ), true ) || ! in_array( $sub['frequency'] ?? null, array( 'daily', 'weekly' ), true ) || hash( 'sha256', $user . ':' . $sub['kind'] . ':' . $sub['target'] ) !== $id ) {
				return self::vwv_error( 'subscriptions' );
			}
			if ( count( $result ) >= 200 ) {
				return self::vwv_error( 'subscription_limit' );
			}
			$result[ $id ] = array(
				'title'  => 'file' === $sub['kind'] ? __( 'Unavailable file subscription', 'vaultweave' ) : __( 'Unavailable category subscription', 'vaultweave' ),
				'status' => 'unavailable',
			);
		}
		return VWV_Admission::vwv_read() === $state && self::vwv_context() === $context ? $result : self::vwv_error( 'subscriptions' );
	}

	/**
	 * Minimizes native subscriptions for this account and its current email.
	 *
	 * Hidden category keys carry false so the frequency form can distinguish an
	 * unavailable existing subscription from a new target.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission state.
	 * @param int   $user Actual account.
	 * @return array|WP_Error No email, hash, revision, code or token is returned.
	 */
	private static function vwv_subscriptions( array $state, $user ) {
		$subscriptions = $state['workflows']['subscriptions'] ?? array();
		$account       = get_userdata( $user );
		if ( ! is_array( $subscriptions ) || count( $subscriptions ) > 5000 || ! $account ) {
			return self::vwv_error( 'subscriptions' );
		}
		$result = array();
		$hidden = array();
		foreach ( $subscriptions as $id => $sub ) {
			if ( ! is_array( $sub ) || ( $sub['user'] ?? null ) !== $user || ( $sub['email'] ?? null ) !== strtolower( $account->user_email ) || 'unsubscribed' === ( $sub['status'] ?? null ) ) {
				continue;
			}
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $id ) || ! in_array( $sub['status'] ?? null, array( 'pending', 'active' ), true ) || ! in_array( $sub['frequency'] ?? null, array( 'daily', 'weekly' ), true ) || ! in_array( $sub['kind'] ?? null, array( 'file', 'category' ), true ) || ! is_int( $sub['target'] ?? null ) || $sub['target'] < 1 || hash( 'sha256', $user . ':' . $sub['kind'] . ':' . $sub['target'] ) !== $id ) {
				return self::vwv_error( 'subscriptions' );
			}
			$target = self::vwv_target( $sub['kind'] ?? '', $sub['target'] ?? 0, $user );
			if ( is_wp_error( $target ) && 'file' !== $sub['kind'] ) {
				$hidden[ $id ] = false;
				continue;
			}
			if ( count( $result ) >= 200 ) {
				return self::vwv_error( 'subscription_limit' );
			}
			if ( is_wp_error( $target ) ) {
				$result[ $id ] = array(
					'title'  => __( 'Unavailable file subscription', 'vaultweave' ),
					'status' => 'unavailable',
				);
				continue;
			}
			$result[ $id ] = array(
				'kind'      => $sub['kind'],
				'target'    => $sub['target'],
				'title'     => $target['title'],
				'frequency' => $sub['frequency'],
				'status'    => 'pending' === $sub['status'] && ( $sub['expires'] ?? 0 ) <= time() ? 'expired' : $sub['status'],
			);
		}
		return $result + $hidden;
	}

	/**
	 * Reads real recipient receipts, then applies current Policy to every file.
	 *
	 * Ordinary DTO checks suppress deleted metadata. Generic deletion notices need
	 * a later authoritative subject-scoped deletion receipt integration by main.
	 *
	 * @since 1.0.0
	 * @param int $user Actual current account.
	 * @return array|WP_Error Safe receipts or explicit unavailable state.
	 */
	private static function vwv_notices( $user ) {
		if ( null === self::$vwv_notices ) {
			return self::vwv_error( 'notices_unavailable' );
		}
		try {
			$rows = call_user_func( self::$vwv_notices, $user );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'notices_unavailable' );
		}
		if ( ! is_array( $rows ) || ! array_is_list( $rows ) || count( $rows ) > 200 ) {
			return self::vwv_error( 'notices' );
		}
		$result = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || count( $row ) !== 4 || array_diff( array_keys( $row ), array( 'key', 'kind', 'file', 'time' ) ) || ! is_string( $row['key'] ?? null ) || ! preg_match( '/^[a-f0-9]{32,128}$/D', $row['key'] ) || ! in_array( $row['kind'] ?? null, array( 'assignment', 'upload', 'edit', 'delete', 'download' ), true ) || ! is_int( $row['file'] ?? null ) || $row['file'] < 1 || ! is_int( $row['time'] ?? null ) || $row['time'] < 1 || $row['time'] > time() + 60 ) {
				return self::vwv_error( 'notices' );
			}
			$deleted = 'delete' === $row['kind'] && class_exists( 'VWV_Workflows' ) && true === VWV_Workflows::vwv_deletion_notice( $row['key'], $row['file'], $user );
			$public  = $deleted ? array( 'title' => '' ) : VWV_Policy::vwv_public_record( $row['file'], $user );
			if ( is_wp_error( $public ) ) {
				continue;
			}
			$row['title'] = $public['title'];
			if ( isset( $result[ $row['key'] ] ) && $result[ $row['key'] ] !== $row ) {
				return self::vwv_error( 'notices' );
			}
			$result[ $row['key'] ] = $row;
		}
		return $result;
	}

	/**
	 * Returns actual personal report facts with explicit logging unavailability.
	 *
	 * @since 1.0.0
	 * @param int $page Positive report page.
	 * @param int $size Page size 1..50.
	 * @return array|WP_Error Minimized current history without request identifiers.
	 */
	public static function vwv_history( $page = 1, $size = 20 ) {
		if ( is_wp_error( self::vwv_context() ) || ! is_int( $page ) || $page < 1 || $page > 10001 || ! is_int( $size ) || $size < 1 || $size > 50 ) {
			return self::vwv_error( 'history' );
		}
		if ( true !== ( VWV_Store::vwv_settings()['logging_enabled'] ?? null ) ) {
			return array( 'available' => false );
		}
		$result = VWV_Reports::vwv_query( array( 'personal' => true ), $page, $size );
		if ( is_wp_error( $result ) || true !== ( $result['logging_enabled'] ?? null ) ) {
			return self::vwv_error( 'activity' );
		}
		$rows = array();
		foreach ( $result['rows'] as $row ) {
			$public = VWV_Policy::vwv_public_record( $row['file'], get_current_user_id() );
			if ( is_wp_error( $public ) ) {
				return self::vwv_error( 'activity_changed' );
			}
			$rows[] = array(
				'file'    => $row['file'],
				'title'   => $public['title'],
				'time'    => $row['time'],
				'outcome' => $row['outcome'],
				'bytes'   => $row['bytes'],
			);
		}
		return array(
			'available' => true,
			'rows'      => $rows,
			'page'      => $result['page'],
			'pages'     => $result['pages'],
			'total'     => $result['total'],
		);
	}

	/**
	 * Composes current private data without changing preferences or grants.
	 *
	 * @since 1.0.0
	 * @param string $view Portal or file.
	 * @param array  $attributes Optional. id and per_page only.
	 * @return array|WP_Error Safe current data with distinct unavailable sections.
	 */
	public static function vwv_data( $view, array $attributes = array() ) {
		$attributes = self::vwv_attributes( $view, $attributes );
		$context    = self::vwv_context();
		$state      = VWV_Admission::vwv_read();
		if ( is_wp_error( $attributes ) || is_wp_error( $context ) || is_wp_error( $state ) ) {
			return self::vwv_error( 'data' );
		}
		$reader = self::vwv_state( $state );
		if ( is_wp_error( $reader ) ) {
			return $reader;
		}
		$files = array_keys( $reader['users'][ $context['user'] ]['favorites'] ?? array() );
		if ( $attributes['id'] ) {
			$files[] = $attributes['id'];
		}
		if ( is_callable( array( 'VWV_Workflows', 'vwv_notice_inventory' ) ) ) {
			$inventory = VWV_Workflows::vwv_notice_inventory( $state, $context['user'] );
			if ( is_array( $inventory ) ) {
				foreach ( $inventory['rows'] as $row ) {
					if ( 'delete' !== $row['kind'] ) {
						$files[] = $row['file'];
					}
				}
			}
		}
		$targets = array();
		$account = get_userdata( $context['user'] );
		$subs    = $state['workflows']['subscriptions'] ?? array();
		if ( ! $account || ! is_array( $subs ) || count( $subs ) > 5000 ) {
			return self::vwv_error( 'subscriptions' );
		}
		foreach ( $subs as $sub ) {
			if ( ! is_array( $sub ) || ( $sub['user'] ?? null ) !== $context['user'] || ( $sub['email'] ?? null ) !== strtolower( $account->user_email ) || ! in_array( $sub['status'] ?? null, array( 'active', 'pending' ), true ) ) {
				continue;
			}
			if ( in_array( $sub['kind'] ?? null, array( 'file', 'category' ), true ) && is_int( $sub['target'] ?? null ) && $sub['target'] > 0 ) {
				$targets[] = array(
					'kind'   => $sub['kind'],
					'target' => $sub['target'],
				);
			}
		}
		foreach ( $targets as $target ) {
			if ( 'file' === $target['kind'] ) {
				$files[] = $target['target'];
				continue;
			}
			$members = get_objects_in_term( $target['target'], 'vwv_category', array( 'order' => 'ASC' ) );
			if ( is_wp_error( $members ) || ! is_array( $members ) || count( $members ) > 500 ) {
				return self::vwv_error( 'category_limit' );
			}
			foreach ( $members as $member ) {
				if ( is_string( $member ) && ctype_digit( $member ) ) {
					$member = (int) $member;
				}
				if ( ! is_int( $member ) || $member < 1 ) {
					return self::vwv_error( 'category_limit' );
				}
				$files[] = $member;
			}
			if ( count( array_unique( $files, SORT_REGULAR ) ) > 5000 ) {
				return self::vwv_error( 'capacity' );
			}
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array_values( array_unique( $files, SORT_REGULAR ) ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) ) {
			if ( 'portal' !== $view || VWV_Admission::vwv_read() !== $state || self::vwv_context() !== $context ) {
				return $prepared;
			}
			return array(
				'view'          => $view,
				'attributes'    => $attributes,
				'file'          => null,
				'favorites'     => $prepared,
				'history'       => $prepared,
				'notices'       => $prepared,
				'subscriptions' => self::vwv_unavailable_subscriptions( $state, $context['user'] ),
				'markers'       => array(),
				'pending'       => $prepared,
			);
		}
		$state  = VWV_Admission::vwv_read();
		$reader = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $reader ) || self::vwv_context() !== $context ) {
			return self::vwv_error( 'data' );
		}
		$entry     = $reader['users'][ $context['user'] ] ?? array(
			'favorites' => array(),
			'seen'      => array(),
			'dismissed' => array(),
		);
		$favorites = array();
		foreach ( array_keys( $entry['favorites'] ) as $file ) {
			$public = VWV_Policy::vwv_public_record( $file, $context['user'] );
			if ( ! is_wp_error( $public ) ) {
				$favorites[] = $public;
			}
		}
		$public = $attributes['id'] ? VWV_Policy::vwv_public_record( $attributes['id'], $context['user'] ) : null;
		if ( 'file' === $view && is_wp_error( $public ) ) {
			return $public;
		}
		$notices = self::vwv_notices( $context['user'] );
		if ( ! is_wp_error( $notices ) ) {
			$notices = array_diff_key( $notices, $entry['dismissed'] );
		}
		$page = filter_input( INPUT_GET, 'vwv_reader_page', FILTER_VALIDATE_INT );
		$page = null === $page ? 1 : $page;
		return array(
			'view'          => $view,
			'attributes'    => $attributes,
			'file'          => $public,
			'favorites'     => $favorites,
			'history'       => self::vwv_history( $page, $attributes['per_page'] ),
			'notices'       => $notices,
			'subscriptions' => self::vwv_subscriptions( $state, $context['user'] ),
			'markers'       => $attributes['id'] ? self::vwv_markers( array( $attributes['id'] ) ) : array(),
			'pending'       => 'portal' === $view ? self::vwv_pending_files( $state, $context['user'], $attributes['per_page'] ) : array(),
		);
	}

	/**
	 * Applies one bounded current-account preference with an exact candidate fence.
	 *
	 * @since 1.0.0
	 * @param string $operation Favorite, unfavorite, seen or dismiss.
	 * @param int    $file Current file identity.
	 * @param string $key Authoritative notice key.
	 * @param array  $context Actual native actor/session binding.
	 * @return true|WP_Error
	 */
	private static function vwv_preference( $operation, $file, $key, array $context ) {
		$now    = time();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $operation, $file, $key, $context, $now ) {
				$current = self::vwv_context();
				$reader  = self::vwv_state( $state );
				if ( is_wp_error( $current ) || $current !== $context || is_wp_error( $reader ) ) {
					return self::vwv_error( 'state' );
				}
				$user    = $context['user'];
				$entry   = $reader['users'][ $user ] ?? array(
					'favorites' => array(),
					'seen'      => array(),
					'dismissed' => array(),
				);
				$deleted = 'dismiss' === $operation && class_exists( 'VWV_Workflows' ) && true === VWV_Workflows::vwv_deletion_notice( $key, $file, $user );
				if ( 'unfavorite' !== $operation && ! $deleted && is_wp_error( VWV_Policy::vwv_public_record( $file, $user ) ) ) {
					return self::vwv_error( 'permission' );
				}
				if ( 'favorite' === $operation ) {
					$entry['favorites'][ $file ] = $entry['favorites'][ $file ] ?? $now;
				} elseif ( 'unfavorite' === $operation ) {
					unset( $entry['favorites'][ $file ] );
				} elseif ( 'seen' === $operation ) {
					$sequence = self::vwv_sequence( $state, $file );
					if ( is_wp_error( $sequence ) || $sequence < 1 ) {
						return self::vwv_error( 'publication' );
					}
					$entry['seen'][ $file ] = $sequence;
				} elseif ( 'dismiss' === $operation ) {
					$notices = self::vwv_notices( $user );
					if ( is_wp_error( $notices ) || ! isset( $notices[ $key ] ) || $notices[ $key ]['file'] !== $file ) {
						return self::vwv_error( 'notice' );
					}
					$entry['dismissed'][ $key ] = $entry['dismissed'][ $key ] ?? $now;
				}
				$snapshot = VWV_Admission::vwv_read();
				if ( is_wp_error( $snapshot ) || $snapshot['revision'] !== $state['revision'] || self::vwv_context() !== $context ) {
					return self::vwv_error( 'changed' );
				}
				$reader['users'][ $user ] = $entry;
				$state['reader']          = $reader;
				$valid                    = self::vwv_state( $state );
				return is_wp_error( $valid ) ? $valid : $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Validates native POST authorization before selected reader mutations.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact selected action.
	 * @param array  $input Submitted values, never authoritative claims.
	 * @return array|WP_Error Safe actual outcome, never fabricated mail delivery.
	 */
	public static function vwv_submit( $operation, array $input ) {
		$context = self::vwv_context();
		$method  = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		$nonce   = $input['_vwv_nonce'] ?? '';
		if ( is_wp_error( $context ) || 'POST' !== $method || ! in_array( $operation, array( 'favorite', 'unfavorite', 'seen', 'dismiss', 'subscribe', 'confirm', 'unsubscribe' ), true ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_reader_' . $operation ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( in_array( $operation, array( 'favorite', 'unfavorite', 'seen', 'dismiss' ), true ) ) {
			$file = $input['vwv_file'] ?? 0;
			$file = is_string( $file ) && preg_match( '/^[1-9][0-9]{0,9}$/D', $file ) ? (int) $file : $file;
			$key  = $input['vwv_key'] ?? '';
			if ( ! is_int( $file ) || $file < 1 || ! is_string( $key ) || ( 'dismiss' === $operation && ! preg_match( '/^[a-f0-9]{32,128}$/D', $key ) ) ) {
				return self::vwv_error( 'input' );
			}
			$deleted = 'dismiss' === $operation && class_exists( 'VWV_Workflows' ) && true === VWV_Workflows::vwv_deletion_notice( $key, $file, $context['user'] );
			if ( 'unfavorite' !== $operation && ! $deleted ) {
				$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array( $file ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
				if ( is_wp_error( $prepared ) ) {
					return $prepared;
				}
			}
			if ( self::vwv_context() !== $context ) {
				return self::vwv_error( 'permission' );
			}
			$result = self::vwv_preference( $operation, $file, $key, $context );
			return is_wp_error( $result ) ? $result : array( 'message' => __( 'Your reader preferences were saved.', 'vaultweave' ) );
		}
		if ( 'unsubscribe' !== $operation ) {
			if ( 'subscribe' === $operation ) {
				$kind   = $input['vwv_kind'] ?? '';
				$target = $input['vwv_target'] ?? 0;
				$target = is_string( $target ) && preg_match( '/^[1-9][0-9]{0,9}$/D', $target ) ? (int) $target : $target;
				if ( ! in_array( $input['vwv_frequency'] ?? '', array( 'daily', 'weekly' ), true ) ) {
					return self::vwv_error( 'subscription' );
				}
			} else {
				$sub = self::vwv_own_subscription( $input['vwv_subscription'] ?? '', $context['user'] );
				if ( is_wp_error( $sub ) || ! is_string( $input['vwv_code'] ?? null ) || ! preg_match( '/^[0-9]{6}$/D', $input['vwv_code'] ) ) {
					return self::vwv_error( 'subscription' );
				}
				$kind   = $sub['kind'] ?? '';
				$target = $sub['target'] ?? 0;
			}
			if ( ! in_array( $kind, array( 'file', 'category' ), true ) || ! is_int( $target ) || $target < 1 ) {
				return self::vwv_error( 'target' );
			}
			$files   = array();
			$targets = array(
				array(
					'kind'   => $kind,
					'target' => $target,
				),
			);
			foreach ( $targets as $target ) {
				if ( 'file' === $target['kind'] ) {
					$files[] = $target['target'];
					continue;
				}
				$members = get_objects_in_term( $target['target'], 'vwv_category', array( 'order' => 'ASC' ) );
				if ( is_wp_error( $members ) || ! is_array( $members ) || count( $members ) > 500 ) {
					return self::vwv_error( 'category_limit' );
				}
				foreach ( $members as $member ) {
					if ( is_string( $member ) && ctype_digit( $member ) ) {
						$member = (int) $member;
					}
					if ( ! is_int( $member ) || $member < 1 ) {
						return self::vwv_error( 'category_limit' );
					}
					$files[] = $member;
				}
				if ( count( array_unique( $files, SORT_REGULAR ) ) > 5000 ) {
					return self::vwv_error( 'capacity' );
				}
			}
			$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array_values( array_unique( $files, SORT_REGULAR ) ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
			if ( self::vwv_context() !== $context ) {
				return self::vwv_error( 'permission' );
			}
		}
		return self::vwv_subscription_action( $operation, $input, $context['user'] );
	}

	/**
	 * Composes actual native double opt-in and durable confirmation jobs.
	 *
	 * @since 1.0.0
	 * @param string $operation Subscribe, confirm or unsubscribe.
	 * @param array  $input Nonce-checked submitted values.
	 * @param int    $user Actual account.
	 * @return array|WP_Error Current persisted workflow outcome.
	 */
	private static function vwv_subscription_action( $operation, array $input, $user ) {
		if ( 'subscribe' === $operation ) {
			$kind   = $input['vwv_kind'] ?? '';
			$target = $input['vwv_target'] ?? 0;
			$target = is_string( $target ) && preg_match( '/^[1-9][0-9]{0,9}$/D', $target ) ? (int) $target : $target;
			$period = $input['vwv_frequency'] ?? '';
			if ( is_wp_error( self::vwv_target( $kind, $target, $user ) ) || ! in_array( $period, array( 'daily', 'weekly' ), true ) ) {
				return self::vwv_error( 'subscription' );
			}
			$result = VWV_Workflows::vwv_subscribe( $kind, $target, $period );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$id    = $result['subscription'] ?? '';
			$sub   = self::vwv_own_subscription( $id, $user );
			$valid = ! is_wp_error( $sub ) && $sub['kind'] === $kind && $sub['target'] === $target && $sub['frequency'] === $period && in_array( $sub['status'], array( 'active', 'pending' ), true );
			if ( ! $valid || ( 'pending' === $sub['status'] && ( ! is_int( $result['job'] ?? null ) || $result['job'] < 1 ) ) ) {
				return self::vwv_error( 'subscription_effect' );
			}
			return array( 'message' => 'active' === $sub['status'] ? __( 'Your subscription frequency was saved.', 'vaultweave' ) : __( 'Confirmation is queued. Enter the code after the email arrives; your subscription is not active yet.', 'vaultweave' ) );
		}
		$id  = $input['vwv_subscription'] ?? '';
		$sub = self::vwv_own_subscription( $id, $user );
		if ( is_wp_error( $sub ) ) {
			return $sub;
		}
		if ( 'unsubscribe' === $operation ) {
			$result = VWV_Workflows::vwv_unsubscribe( $id );
			$after  = is_wp_error( $result ) ? $result : self::vwv_own_subscription( $id, $user );
			return is_wp_error( $after ) || 'unsubscribed' !== $after['status'] ? self::vwv_error( 'subscription_effect' ) : array( 'message' => __( 'You unsubscribed. Pending digests can no longer use this subscription.', 'vaultweave' ) );
		}
		if ( is_wp_error( self::vwv_target( $sub['kind'] ?? '', $sub['target'] ?? 0, $user ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$result = VWV_Workflows::vwv_confirm_subscription( $id, $input['vwv_code'] ?? '' );
		$after  = is_wp_error( $result ) ? $result : self::vwv_own_subscription( $id, $user );
		return is_wp_error( $after ) || 'active' !== $after['status'] ? self::vwv_error( 'subscription_effect' ) : array( 'message' => __( 'Your subscription is confirmed.', 'vaultweave' ) );
	}

	/**
	 * Reads only the actual account's native subscription and matching profile.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque native subscription identity.
	 * @param int    $user Actual account.
	 * @return array|WP_Error Internal native row; never returned to the browser.
	 */
	private static function vwv_own_subscription( $id, $user ) {
		$state   = VWV_Admission::vwv_read();
		$sub     = ! is_wp_error( $state ) && is_string( $id ) ? ( $state['workflows']['subscriptions'][ $id ] ?? null ) : null;
		$account = get_userdata( $user );
		if ( get_current_user_id() !== $user || ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $id ) || ! is_array( $sub ) || ( $sub['user'] ?? null ) !== $user || ! $account || ( $sub['email'] ?? null ) !== strtolower( $account->user_email ) ) {
			return self::vwv_error( 'subscription' );
		}
		return $sub;
	}

	/**
	 * Returns the exact semantic markup contract for composed builder rendering.
	 *
	 * @since 1.0.0
	 * @return array No scripts, inline styles or event handlers.
	 */
	public static function vwv_allowed_html() {
		$common = array(
			'id'              => true,
			'class'           => true,
			'aria-labelledby' => true,
			'aria-label'      => true,
			'role'            => true,
			'tabindex'        => true,
		);
		$html   = array();
		foreach ( array( 'section', 'h2', 'h3', 'h4', 'p', 'ul', 'li', 'span', 'strong', 'fieldset', 'legend', 'div', 'nav' ) as $tag ) {
			$html[ $tag ] = $common;
		}
		$html['section'] += array(
			'data-vwv-reader-view'    => true,
			'data-vwv-reader-id'      => true,
			'data-vwv-reader-size'    => true,
			'data-vwv-reader-pending' => true,
			'data-vwv-reader-error'   => true,
		);
		$html['form']     = $common + array(
			'method'          => true,
			'action'          => true,
			'data-vwv-reader' => true,
		);
		$html['input']    = $common + array(
			'name'         => true,
			'type'         => true,
			'value'        => true,
			'required'     => true,
			'maxlength'    => true,
			'pattern'      => true,
			'autocomplete' => true,
			'inputmode'    => true,
		);
		$html['button']   = $common + array(
			'type'     => true,
			'disabled' => true,
		);
		$html['select']   = $common + array( 'name' => true );
		$html['option']   = array(
			'value'    => true,
			'selected' => true,
		);
		$html['label']    = $common + array( 'for' => true );
		$html['a']        = $common + array(
			'href'         => true,
			'aria-current' => true,
		);
		$html['time']     = $common + array( 'datetime' => true );
		$html['output']   = $common + array( 'aria-live' => true );
		return $html;
	}

	/**
	 * Builds a genuine native nonce-bound form.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact selected operation.
	 * @param array  $values Server-derived bounded identity fields.
	 * @param string $label Visible action.
	 * @param string $fields Already escaped native controls.
	 * @return string
	 */
	private static function vwv_form( $operation, array $values, $label, $fields = '' ) {
		$html = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-vwv-reader="1">';
		foreach ( array(
			'action'        => 'vwv_reader',
			'vwv_operation' => $operation,
		) + $values as $name => $value ) {
			$html .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '">';
		}
		$html .= '<input type="hidden" name="_vwv_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_reader_' . $operation ) ) . '">';
		return $html . $fields . '<button type="submit">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * Builds a real file/category frequency form.
	 *
	 * @since 1.0.0
	 * @param string         $kind File or category.
	 * @param array          $target Safe native target.
	 * @param string         $instance Unique component ID.
	 * @param array|WP_Error $subscriptions Current account's subscription projection.
	 * @return string
	 */
	private static function vwv_subscribe_form( $kind, array $target, $instance, $subscriptions ) {
		$html = '<div class="vwv-reader-target"><h4>' . esc_html( $target['title'] ) . '</h4>';
		if ( ! is_array( $subscriptions ) ) {
			return $html . '</div>';
		}

		$key       = hash( 'sha256', get_current_user_id() . ':' . $kind . ':' . $target['id'] );
		$frequency = 'daily';
		if ( array_key_exists( $key, $subscriptions ) ) {
			$current = $subscriptions[ $key ];
			if ( ! is_array( $current ) || ( $current['kind'] ?? null ) !== $kind || ( $current['target'] ?? null ) !== $target['id'] || ! in_array( $current['status'] ?? null, array( 'active', 'pending', 'expired' ), true ) || ! in_array( $current['frequency'] ?? null, array( 'daily', 'weekly' ), true ) ) {
				return $html . '</div>';
			}
			$frequency = $current['frequency'];
		}

		$id     = $instance . '_' . $kind . '_' . $target['id'];
		$fields = '<label for="' . esc_attr( $id ) . '">' . esc_html__( 'Digest frequency', 'vaultweave' ) . '</label><select id="' . esc_attr( $id ) . '" name="vwv_frequency"><option value="daily"' . selected( $frequency, 'daily', false ) . '>' . esc_html__( 'Daily', 'vaultweave' ) . '</option><option value="weekly"' . selected( $frequency, 'weekly', false ) . '>' . esc_html__( 'Weekly', 'vaultweave' ) . '</option></select>';
		return $html . self::vwv_form(
			'subscribe',
			array(
				'vwv_kind'   => $kind,
				'vwv_target' => $target['id'],
			),
			__( 'Save subscription', 'vaultweave' ),
			$fields
		) . '</div>';
	}

	/**
	 * Renders current file preferences and subscription choices.
	 *
	 * @since 1.0.0
	 * @param array  $data Current safe model.
	 * @param string $instance Unique component ID.
	 * @return string
	 */
	private static function vwv_file_html( array $data, $instance ) {
		$file    = $data['file'];
		$markers = is_wp_error( $data['markers'] ) ? null : ( $data['markers'][ $file['id'] ] ?? null );
		$html    = '<h3>' . esc_html( $file['title'] ) . '</h3>';
		if ( is_array( $markers ) ) {
			$html .= '<p class="vwv-reader-markers">';
			if ( $markers['new'] ) {
				$html .= '<strong>' . esc_html__( 'New', 'vaultweave' ) . '</strong> ';
			}
			$html .= null === $markers['downloaded'] ? ( 'disabled' === $markers['activity'] ? esc_html__( 'Downloaded status unavailable: activity logging is disabled.', 'vaultweave' ) : esc_html__( 'Downloaded status is temporarily unavailable.', 'vaultweave' ) ) : ( $markers['downloaded'] ? esc_html__( 'Downloaded response recorded', 'vaultweave' ) : esc_html__( 'No retained download response', 'vaultweave' ) );
			$html .= '</p>' . self::vwv_form( $markers['favorite'] ? 'unfavorite' : 'favorite', array( 'vwv_file' => $file['id'] ), $markers['favorite'] ? __( 'Remove favorite', 'vaultweave' ) : __( 'Add favorite', 'vaultweave' ) );
			if ( $markers['new'] ) {
				$html .= self::vwv_form( 'seen', array( 'vwv_file' => $file['id'] ), __( 'Mark as seen', 'vaultweave' ) );
			}
		} else {
			$html .= '<p>' . esc_html__( 'Reader markers are temporarily unavailable.', 'vaultweave' ) . '</p>';
		}
		$html        .= '<h3>' . esc_html__( 'New-file digests', 'vaultweave' ) . '</h3><p>' . esc_html__( 'This file is already published. Subscribe to a category for future new files.', 'vaultweave' ) . '</p>';
		$subscription = hash( 'sha256', get_current_user_id() . ':file:' . $file['id'] );
		$owned        = self::vwv_own_subscription( $subscription, get_current_user_id() );
		$state        = VWV_Admission::vwv_read();
		$sequence     = is_wp_error( $state ) ? $state : self::vwv_sequence( $state, $file['id'] );
		if ( ! is_wp_error( $owned ) && ! is_wp_error( $sequence ) && in_array( $owned['status'] ?? null, array( 'pending', 'active' ), true ) && is_int( $owned['cursor'] ?? null ) && $sequence > $owned['cursor'] ) {
			$html .= self::vwv_subscribe_form(
				'file',
				array(
					'id'    => $file['id'],
					'title' => $file['title'],
				),
				$instance,
				$data['subscriptions']
			);
		}
		foreach ( $file['categories'] as $category ) {
			$html .= self::vwv_subscribe_form(
				'category',
				array(
					'id'    => $category['id'],
					'title' => $category['name'],
				),
				$instance,
				$data['subscriptions']
			);
		}
		return $html;
	}

	/**
	 * Renders actual native subscription status and controls.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $subscriptions Current minimized rows.
	 * @param string         $instance Unique component ID.
	 * @return string
	 */
	private static function vwv_subscription_html( $subscriptions, $instance ) {
		$html = '<h3>' . esc_html__( 'Subscriptions', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $subscriptions ) ) {
			return $html . '<p>' . esc_html__( 'Subscriptions are temporarily unavailable.', 'vaultweave' ) . '</p>';
		}
		$subscriptions = array_filter( $subscriptions );
		if ( ! $subscriptions ) {
			return $html . '<p>' . esc_html__( 'No current subscriptions. Choose an assigned file awaiting first publication, or open an available file to subscribe to its category.', 'vaultweave' ) . '</p>';
		}
		$html = $html . '<ul>';
		foreach ( $subscriptions as $id => $sub ) {
			if ( 'unavailable' === $sub['status'] ) {
				$html .= '<li><strong>' . esc_html( $sub['title'] ) . '</strong>' . self::vwv_form( 'unsubscribe', array( 'vwv_subscription' => $id ), __( 'Unsubscribe', 'vaultweave' ) ) . '</li>';
				continue;
			}
			$html .= '<li><strong>' . esc_html( $sub['title'] ) . '</strong><p>' . esc_html( 'weekly' === $sub['frequency'] ? __( 'Weekly digest', 'vaultweave' ) : __( 'Daily digest', 'vaultweave' ) ) . ' ? ' . esc_html( 'active' === $sub['status'] ? __( 'Active', 'vaultweave' ) : ( 'expired' === $sub['status'] ? __( 'Confirmation expired', 'vaultweave' ) : __( 'Awaiting confirmation', 'vaultweave' ) ) ) . '</p>';
			if ( 'pending' === $sub['status'] ) {
				$field = $instance . '_code_' . $id;
				$html .= self::vwv_form( 'confirm', array( 'vwv_subscription' => $id ), __( 'Confirm subscription', 'vaultweave' ), '<label for="' . esc_attr( $field ) . '">' . esc_html__( 'Email confirmation code', 'vaultweave' ) . '</label><input type="text" name="vwv_code" id="' . esc_attr( $field ) . '" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>' );
			}
			$html .= self::vwv_form( 'unsubscribe', array( 'vwv_subscription' => $id ), __( 'Unsubscribe', 'vaultweave' ) ) . '</li>';
		}
		return $html . '</ul>';
	}

	/**
	 * Renders actual report availability and safe native pagination.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $history Actual native report page.
	 * @return string
	 */
	private static function vwv_history_html( $history ) {
		$html = '<h3>' . esc_html__( 'History', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $history ) ) {
			return $html . '<p>' . esc_html__( 'Retained history is temporarily unavailable. No activity count is available.', 'vaultweave' ) . '</p>';
		}
		if ( ! $history['available'] ) {
			return $html . '<p>' . esc_html__( 'History is unavailable because activity logging is disabled.', 'vaultweave' ) . '</p>';
		}
		$labels = array(
			'success' => __( 'Successful response', 'vaultweave' ),
			'denied'  => __( 'Access denied', 'vaultweave' ),
			'error'   => __( 'Response error', 'vaultweave' ),
			'head'    => __( 'Metadata request', 'vaultweave' ),
		);
		if ( ! $history['rows'] ) {
			$html .= '<p>' . esc_html__( 'No retained activity in this page.', 'vaultweave' ) . '</p>';
		} else {
			$html .= '<ul>';
			foreach ( $history['rows'] as $row ) {
				$html .= '<li><strong>' . esc_html( $row['title'] ) . '</strong> ? ' . esc_html( $labels[ $row['outcome'] ] ) . ' <time datetime="' . esc_attr( gmdate( 'c', $row['time'] ) ) . '">' . esc_html( wp_date( 'Y-m-d H:i', $row['time'] ) ) . '</time></li>';
			}
			$html .= '</ul>';
		}
		if ( $history['pages'] > 1 ) {
			$html .= '<nav aria-label="' . esc_attr__( 'Personal history pages', 'vaultweave' ) . '">';
			foreach ( array(
				$history['page'] - 1 => __( 'Previous history page', 'vaultweave' ),
				$history['page'] + 1 => __( 'Next history page', 'vaultweave' ),
			) as $page => $label ) {
				if ( $page > 0 && $page <= $history['pages'] ) {
					$html .= '<a href="' . esc_url( add_query_arg( 'vwv_reader_page', $page ) ) . '">' . esc_html( $label ) . '</a> ';
				}
			}
			$html .= '</nav>';
		}
		return $html;
	}

	/**
	 * Renders a current-account component for main's existing portal/file surface.
	 *
	 * @since 1.0.0
	 * @param string $view Portal or file.
	 * @param array  $attributes Optional. id and per_page only.
	 * @return string Safe private scoped HTML with connected native forms.
	 */
	public static function vwv_render( $view, array $attributes = array() ) {
		if ( ! headers_sent() ) {
			nocache_headers();
		}
		self::vwv_register_assets();
		wp_enqueue_style( 'vwv-reader' );
		wp_enqueue_script( 'vwv-reader' );
		$data     = self::vwv_data( $view, $attributes );
		$instance = 'vwv_reader_' . bin2hex( random_bytes( 8 ) ) . '_' . ( ++self::$vwv_instance );
		if ( is_wp_error( $data ) ) {
			return '<section class="vwv-reader"><p>' . esc_html__( 'Sign in with a currently authorized account to use this reader area.', 'vaultweave' ) . '</p></section>';
		}
		$html = '<section class="vwv-reader" data-vwv-reader-view="' . esc_attr( $view ) . '" data-vwv-reader-id="' . esc_attr( (string) $data['attributes']['id'] ) . '" data-vwv-reader-size="' . esc_attr( (string) $data['attributes']['per_page'] ) . '" data-vwv-reader-pending="' . esc_attr__( 'Saving your change...', 'vaultweave' ) . '" data-vwv-reader-error="' . esc_attr__( 'The reader action could not be confirmed. Check the current status before retrying.', 'vaultweave' ) . '" aria-labelledby="' . esc_attr( $instance . '_heading' ) . '"><h2 id="' . esc_attr( $instance . '_heading' ) . '">' . esc_html__( 'Your reader area', 'vaultweave' ) . '</h2><output aria-live="polite" tabindex="-1"></output>';
		if ( 'file' === $view ) {
			$html .= self::vwv_file_html( $data, $instance );
		}
		if ( 'portal' === $view ) {
			$html .= self::vwv_pending_html( $data['pending'], $instance, $data['subscriptions'] );
		}
		$html .= '<h3>' . esc_html__( 'Favorites', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $data['favorites'] ) ) {
			$html .= '<p>' . esc_html__( 'Favorites are temporarily unavailable.', 'vaultweave' ) . '</p>';
		} elseif ( ! $data['favorites'] ) {
			$html .= '<p>' . esc_html__( 'No currently available favorites. Open a file to save it here.', 'vaultweave' ) . '</p>';
		} else {
			$html .= '<ul>';
			foreach ( $data['favorites'] as $file ) {
				$html .= '<li><strong>' . esc_html( $file['title'] ) . '</strong>';
				if ( true === ( $file['actions']['download'] ?? null ) && is_string( $file['url'] ?? null ) ) {
					$html .= ' <a href="' . esc_url( $file['url'] ) . '">' . esc_html__( 'Open file', 'vaultweave' ) . '</a>';
				}
				$html .= self::vwv_form( 'unfavorite', array( 'vwv_file' => $file['id'] ), __( 'Remove favorite', 'vaultweave' ) ) . '</li>';
			}
			$html .= '</ul>';
		}
		$html   .= self::vwv_history_html( $data['history'] );
		$html   .= '<h3>' . esc_html__( 'Notices', 'vaultweave' ) . '</h3>';
		$labels  = array(
			'assignment' => __( 'File assigned', 'vaultweave' ),
			'upload'     => __( 'File uploaded', 'vaultweave' ),
			'edit'       => __( 'File updated', 'vaultweave' ),
			'delete'     => __( 'File deleted', 'vaultweave' ),
			'download'   => __( 'Download response recorded', 'vaultweave' ),
		);
		$notices = $data['notices'];
		if ( is_wp_error( $notices ) ) {
			$html .= '<p>' . esc_html__( 'Notices are temporarily unavailable.', 'vaultweave' ) . '</p>';
		} elseif ( ! $notices ) {
			$html .= '<p>' . esc_html__( 'No current notices.', 'vaultweave' ) . '</p>';
		} else {
			$html .= '<ul>';
			foreach ( $notices as $notice ) {
				$html .= '<li><strong>' . esc_html( $labels[ $notice['kind'] ] ) . '</strong>' . ( '' === $notice['title'] ? '' : ': ' . esc_html( $notice['title'] ) ) . ' <time datetime="' . esc_attr( gmdate( 'c', $notice['time'] ) ) . '">' . esc_html( wp_date( 'Y-m-d H:i', $notice['time'] ) ) . '</time>' . self::vwv_form(
					'dismiss',
					array(
						'vwv_file' => $notice['file'],
						'vwv_key'  => $notice['key'],
					),
					__( 'Dismiss notice', 'vaultweave' )
				) . '</li>';
			}
			$html .= '</ul>';
		}
		$html .= self::vwv_subscription_html( $data['subscriptions'], $instance ) . '</section>';
		return wp_kses( $html, self::vwv_allowed_html() );
	}

	/**
	 * Runs the native controller; external return URLs and actor flags are ignored.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$operation = isset( $_POST['vwv_operation'] ) ? sanitize_key( wp_unslash( $_POST['vwv_operation'] ) ) : '';
		$input     = array();
		if ( isset( $_POST['_vwv_nonce'] ) && is_string( $_POST['_vwv_nonce'] ) ) {
			$input['_vwv_nonce'] = sanitize_text_field( wp_unslash( $_POST['_vwv_nonce'] ) );
		}
		if ( ! wp_verify_nonce( $input['_vwv_nonce'] ?? '', 'vwv_reader_' . $operation ) ) {
			wp_die( esc_html__( 'The reader request expired. Reload the library and retry.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		foreach ( array( 'vwv_file', 'vwv_key', 'vwv_kind', 'vwv_target', 'vwv_frequency', 'vwv_subscription', 'vwv_code' ) as $name ) {
			if ( isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ) {
				$input[ $name ] = sanitize_text_field( wp_unslash( $_POST[ $name ] ) );
			}
		}
		$result = self::vwv_submit( $operation, $input );
		if ( ! headers_sent() ) {
			nocache_headers();
		}
		if ( isset( $_POST['vwv_async'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['vwv_async'] ) ) ) {
			if ( is_wp_error( $result ) ) {
				wp_send_json_error( array( 'message' => $result->get_error_message() ), 400 );
			}
			$view = isset( $_POST['vwv_view'] ) && 'file' === sanitize_key( wp_unslash( $_POST['vwv_view'] ) ) ? 'file' : 'portal';
			$id   = isset( $_POST['vwv_view_id'] ) ? absint( $_POST['vwv_view_id'] ) : 0;
			$size = isset( $_POST['vwv_view_size'] ) ? absint( $_POST['vwv_view_size'] ) : 20;
			wp_send_json_success(
				array(
					'message' => $result['message'],
					'html'    => self::vwv_render(
						$view,
						array(
							'id'       => $id,
							'per_page' => $size,
						)
					),
				)
			);
		}
		status_header( is_wp_error( $result ) ? 400 : 200 );
		self::vwv_register_assets();
		wp_enqueue_style( 'vwv-reader' );
		wp_enqueue_script( 'vwv-reader' );
		echo '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="' . esc_attr( get_bloginfo( 'charset' ) ) . '"><meta name="robots" content="noindex,nofollow"><title>' . esc_html__( 'Your reader area', 'vaultweave' ) . '</title>';
		wp_head();
		echo '</head><body><main><p role="status">' . esc_html( is_wp_error( $result ) ? $result->get_error_message() : $result['message'] ) . '</p>';
		echo wp_kses( self::vwv_render( 'portal' ), self::vwv_allowed_html() );
		echo '<p><a href="' . esc_url( home_url( '/' ) ) . '">' . esc_html__( 'Return to the site', 'vaultweave' ) . '</a></p></main>';
		wp_footer();
		echo '</body></html>';
		exit;
	}
}
