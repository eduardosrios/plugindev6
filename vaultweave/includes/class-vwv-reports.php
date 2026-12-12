<?php
/**
 * Bounded private activity reports, summary jobs and audit privacy.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Reports retained facts without granting access to protected bytes.
 *
 * @since 1.0.0
 */
final class VWV_Reports {

	/**
	 * Registers callbacks consumed by WordPress confirmed privacy requests.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register() {
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'vwv_exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'vwv_erasers' ) );
	}

	/**
	 * Certifies notice writes against this actual registered privacy composition.
	 *
	 * This pure request-local certificate grants no browser permission. The same
	 * subject projection and eraser are consumed by the native privacy pipeline.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact proposed Admission candidate.
	 * @param array  $subjects Exact affected native account IDs.
	 * @param string $operation Internal producer operation label.
	 * @return array|WP_Error Bound certificate or unavailable privacy integration.
	 */
	public static function vwv_notice_privacy( array $state, array $subjects, string $operation ) {
		$work = self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || null !== $work['lease'] || '' === $operation || strlen( $operation ) > 128 || ! array_is_list( $subjects ) || count( $subjects ) > 5000 || count( array_unique( $subjects, SORT_REGULAR ) ) !== count( $subjects ) || false === has_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'vwv_exporters' ) ) || false === has_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'vwv_erasers' ) ) || ! is_callable( array( 'VWV_Workflows', 'vwv_notice_erase' ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $subjects as $subject ) {
			if ( ! is_int( $subject ) || $subject < 1 ) {
				return self::vwv_error( 'privacy_state' );
			}
			$record = self::vwv_privacy_notice_record( $state, $subject );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
		}
		return array(
			'schema'    => 1,
			'epoch'     => $work['epoch'],
			'namespace' => hash( 'sha256', maybe_serialize( $state['workflows']['notices'] ?? array() ) ),
			'subjects'  => $subjects,
		);
	}

	/**
	 * Produces one consistent safe module error.
	 *
	 * @since 1.0.0
	 * @param string $code Optional. Specific machine-readable reason. Default input.
	 * @return WP_Error Invalid or unavailable operation.
	 */
	private static function vwv_error( $code = 'input' ) {
		return new WP_Error( 'vwv_report_' . $code, __( 'The activity operation is unavailable or its values are invalid.', 'vaultweave' ) );
	}

	/**
	 * Reads the module namespace without creating missing state.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Existing module state or empty initial namespace.
	 */
	private static function vwv_state() {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( array_key_exists( 'reports', $state ) && ! is_array( $state['reports'] ) ) {
			return self::vwv_error( 'state' );
		}
		$reports = $state['reports'] ?? array();
		foreach ( array( 'summary', 'privacy', 'runs' ) as $key ) {
			if ( array_key_exists( $key, $reports ) && ! is_array( $reports[ $key ] ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $reports;
	}

	/**
	 * Retains only an HTTP origin, excluding credentials, path and query.
	 *
	 * @since 1.0.0
	 * @param string $value Untrusted referrer URL or saved origin.
	 * @return string Safe lowercase origin or empty unavailable value.
	 */
	private static function vwv_origin( $value ) {
		$parts = wp_parse_url( $value );
		if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'] ) || ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return '';
		}
		$host = strtolower( $parts['host'] );
		if ( ! preg_match( '/^(?:[a-z0-9.-]+|\[[a-f0-9:]+\])$/D', $host ) ) {
			return '';
		}
		return strtolower( $parts['scheme'] ) . '://' . $host . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' );
	}

	/**
	 * Reduces a real browser header to a recognized family.
	 *
	 * @since 1.0.0
	 * @param string $value Actual User-Agent header.
	 * @return string Family name, never the raw identifying header.
	 */
	private static function vwv_browser( $value ) {
		foreach ( array(
			'edge'    => 'Edg/',
			'opera'   => 'OPR/',
			'firefox' => 'Firefox/',
			'chrome'  => 'Chrome/',
			'safari'  => 'Safari/',
		) as $family => $marker ) {
			if ( false !== strpos( $value, $marker ) ) {
				return $family;
			}
		}
		return '' === $value ? '' : 'other';
	}

	/**
	 * Minimizes actual internal event facts before Store persists them.
	 *
	 * @since 1.0.0
	 * @param array $data Internal delivery facts, never raw request claims.
	 * @param array $server Optional. Actual ip/browser/referrer and verified consent. Default empty.
	 * @return array|false|WP_Error Safe event, deliberate collection skip or invalid data.
	 */
	public static function vwv_prepare_event( array $data, array $server = array() ) {
		$settings = VWV_Store::vwv_settings();
		if ( ! $settings['logging_enabled'] ) {
			return false;
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( isset( $state['privacy'] ) && ( ! is_array( $state['privacy'] ) || ! isset( $state['privacy']['consent_required'] ) || ! is_bool( $state['privacy']['consent_required'] ) ) ) {
			return self::vwv_error( 'state' );
		}
		if ( ( $state['privacy']['consent_required'] ?? false ) && true !== ( $server['consent'] ?? false ) ) {
			return false;
		}
		$event = array();
		foreach ( array( 'file', 'link', 'actor', 'recipient', 'bytes' ) as $key ) {
			if ( array_key_exists( $key, $data ) ) {
				if ( ! is_int( $data[ $key ] ) || $data[ $key ] < 0 ) {
					return self::vwv_error();
				}
				$event[ $key ] = $data[ $key ];
			}
		}
		if ( 0 === ( $event['actor'] ?? null ) ) {
			$event['actor_kind'] = 'guest';
		}
		if ( 0 === ( $event['recipient'] ?? null ) ) {
			$event['recipient_kind'] = 'unassigned';
		}
		if ( ! isset( $data['outcome'] ) || ! in_array( $data['outcome'], array( 'success', 'denied', 'error', 'head' ), true ) ) {
			return self::vwv_error();
		}
		$event['outcome'] = $data['outcome'];
		foreach ( array( 'version', 'reason' ) as $key ) {
			if ( isset( $data[ $key ] ) ) {
				if ( ! is_string( $data[ $key ] ) || ! preg_match( '/^[a-zA-Z0-9_.:-]{1,128}$/D', $data[ $key ] ) ) {
					return self::vwv_error();
				}
				$event[ $key ] = $data[ $key ];
			}
		}
		if ( isset( $data['request_id'] ) ) {
			if ( ! is_string( $data['request_id'] ) || ! preg_match( '/^[a-f0-9]{32,128}$/D', $data['request_id'] ) ) {
				return self::vwv_error();
			}
			$event['request_id'] = $data['request_id'];
		}
		foreach ( array(
			'method'   => array( 'GET', 'HEAD', 'POST' ),
			'delivery' => array( 'full', 'range', 'resume', 'member', 'preview' ),
		) as $key => $values ) {
			if ( isset( $data[ $key ] ) ) {
				if ( ! in_array( $data[ $key ], $values, true ) ) {
					return self::vwv_error();
				}
				$event[ $key ] = $data[ $key ];
			}
		}
		foreach ( array( 'ip', 'browser', 'referrer' ) as $key ) {
			if ( array_key_exists( $key, $server ) && ! is_string( $server[ $key ] ) ) {
				return self::vwv_error();
			}
		}
		if ( isset( $server['ip'] ) && 'none' !== $settings['ip_collection'] ) {
			$ip = filter_var( $server['ip'], FILTER_VALIDATE_IP );
			if ( false !== $ip ) {
				$event['ip'] = 'full' === $settings['ip_collection'] ? $ip : wp_privacy_anonymize_ip( $ip );
			}
		}
		$event['browser']  = self::vwv_browser( $server['browser'] ?? '' );
		$event['referrer'] = self::vwv_origin( $server['referrer'] ?? '' );
		return $event;
	}

	/**
	 * Resolves strict local dates into one UTC half-open interval.
	 *
	 * @since 1.0.0
	 * @param array $filters Typed filters including optional timezone/from/to.
	 * @return array|WP_Error Start inclusive, end exclusive and timezone.
	 */
	private static function vwv_interval( array $filters ) {
		$zone = $filters['timezone'] ?? wp_timezone_string();
		if ( ! is_string( $zone ) || ( ! in_array( $zone, timezone_identifiers_list( DateTimeZone::ALL_WITH_BC ), true ) && ! preg_match( '/^[+-](?:0[0-9]|1[0-4]):[0-5][0-9]$/D', $zone ) ) ) {
			return self::vwv_error( 'timezone' );
		}
		$timezone = new DateTimeZone( $zone );
		$result   = array(
			'from'     => 0,
			'to'       => PHP_INT_MAX,
			'timezone' => $zone,
		);
		foreach ( array( 'from', 'to' ) as $key ) {
			$value = $filters[ $key ] ?? '';
			if ( '' === $value ) {
				continue;
			}
			if ( ! is_string( $value ) || ! preg_match( '/^\d{4}-\d{2}-\d{2}$/D', $value ) ) {
				return self::vwv_error( 'date' );
			}
			$date = DateTimeImmutable::createFromFormat( '!Y-m-d', $value, $timezone );
			if ( false === $date || $date->format( 'Y-m-d' ) !== $value ) {
				return self::vwv_error( 'date' );
			}
			$result[ $key ] = ( 'to' === $key ? $date->modify( '+1 day' ) : $date )->getTimestamp();
		}
		return $result['from'] >= $result['to'] ? self::vwv_error( 'date' ) : $result;
	}

	/**
	 * Fetches one stable ascending private event page without custom SQL.
	 *
	 * @since 1.0.0
	 * @param int $page Positive page number.
	 * @param int $size Positive bounded page size.
	 * @return int[] Event IDs.
	 */
	private static function vwv_ids( $page, $size ) {
		$query = new WP_Query(
			array(
				'post_type'      => 'vwv_event',
				'post_status'    => 'private',
				'fields'         => 'ids',
				'orderby'        => 'ID',
				'order'          => 'ASC',
				'posts_per_page' => $size,
				'paged'          => $page,
				'no_found_rows'  => true,
			)
		);
		return $query->posts;
	}

	/**
	 * Returns a minimized DTO for an existing well-formed event.
	 *
	 * @since 1.0.0
	 * @param int  $id Plugin event post ID.
	 * @param bool $identity Whether the manager collector needs stored identity provenance.
	 * @return array|WP_Error Safe row excluding request identifiers and arbitrary fields.
	 */
	private static function vwv_row( $id, $identity = false ) {
		$data = get_post_meta( $id, '_vwv_event', true );
		if ( 'vwv_event' !== get_post_type( $id ) || ! is_array( $data ) || ! isset( $data['time'], $data['outcome'] ) || ! is_int( $data['time'] ) || $data['time'] < 0 || ! in_array( $data['outcome'], array( 'success', 'denied', 'error', 'head' ), true ) ) {
			return self::vwv_error( 'event' );
		}
		$row = array(
			'id'      => $id,
			'time'    => $data['time'],
			'outcome' => $data['outcome'],
		);
		if ( isset( $data['link'] ) && is_string( $data['link'] ) && preg_match( '/^[0-9]*$/D', $data['link'] ) ) {
			// Early delivery records stored the optional link ID as a decimal string.
			$link = '' === $data['link'] ? 0 : filter_var( $data['link'], FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 0 ) ) );
			if ( false !== $link ) {
				$data['link'] = $link;
			}
		}
		foreach ( array( 'file', 'link', 'actor', 'recipient', 'bytes' ) as $key ) {
			if ( isset( $data[ $key ] ) && ( ! is_int( $data[ $key ] ) || $data[ $key ] < 0 ) ) {
				return self::vwv_error( 'event' );
			}
			$row[ $key ] = $data[ $key ] ?? 0;
		}
		foreach ( array( 'version', 'reason', 'method', 'delivery' ) as $key ) {
			$value = $data[ $key ] ?? '';
			if ( ! is_string( $value ) || ! preg_match( '/^[a-zA-Z0-9_.:-]{0,128}$/D', $value ) ) {
				return self::vwv_error( 'event' );
			}
			$row[ $key ] = $value;
		}
		$row['browser']  = in_array( $data['browser'] ?? '', array( '', 'edge', 'opera', 'firefox', 'chrome', 'safari', 'other' ), true ) ? ( $data['browser'] ?? '' ) : '';
		$row['referrer'] = is_string( $data['referrer'] ?? '' ) ? self::vwv_origin( $data['referrer'] ?? '' ) : '';
		$row['ip']       = is_string( $data['ip'] ?? '' ) && filter_var( $data['ip'] ?? '', FILTER_VALIDATE_IP ) ? $data['ip'] : '';
		if ( $identity ) {
			$row['actor_kind']     = $data['actor_kind'] ?? '';
			$row['recipient_kind'] = $data['recipient_kind'] ?? '';
		}
		return $row;
	}

	/**
	 * Resolves one report identity with an account lookup shared by both roles.
	 *
	 * @since 1.0.0
	 * @param string $role Actor or recipient.
	 * @param int    $id Recorded account ID or zero.
	 * @param mixed  $marker Stored provenance for a zero identifier.
	 * @param array  $accounts Account classifications already observed for this collection.
	 * @return string Manager-facing identity kind.
	 */
	private static function vwv_identity_kind( string $role, int $id, $marker, array &$accounts ): string {
		if ( $id > 0 ) {
			if ( ! isset( $accounts[ $id ] ) ) {
				$accounts[ $id ] = get_userdata( $id ) ? 'account' : 'deleted';
			}
			return $accounts[ $id ];
		}
		$known_zero = 'actor' === $role ? 'guest' : 'unassigned';
		return in_array( $marker, array( $known_zero, 'erased' ), true ) ? $marker : 'unknown';
	}

	/**
	 * Authorizes and filters retained events before any pagination or totals.
	 *
	 * @since 1.0.0
	 * @param array $filters Typed filter values.
	 * @param bool  $internal Optional. Trusted summary worker only. Default false.
	 * @param bool  $identity_details Optional. Require manager scope and include identity kinds. Default false.
	 * @return array|WP_Error Complete bounded authorized rows and exact interval.
	 */
	private static function vwv_collect( array $filters, $internal = false, $identity_details = false ) {
		$allowed = array( 'file', 'actor', 'recipient', 'actor_kind', 'recipient_kind', 'version', 'outcome', 'browser', 'referrer', 'from', 'to', 'timezone', 'personal' );
		if ( array_diff( array_keys( $filters ), $allowed ) ) {
			return self::vwv_error();
		}
		foreach ( array( 'file', 'actor', 'recipient' ) as $key ) {
			if ( array_key_exists( $key, $filters ) && ( ! is_int( $filters[ $key ] ) || $filters[ $key ] < 0 ) ) {
				return self::vwv_error();
			}
		}
		foreach ( array( 'version', 'outcome', 'browser', 'referrer' ) as $key ) {
			if ( array_key_exists( $key, $filters ) && ( ! is_string( $filters[ $key ] ) || strlen( $filters[ $key ] ) > 255 ) ) {
				return self::vwv_error();
			}
		}
		if ( array_key_exists( 'personal', $filters ) && ! is_bool( $filters['personal'] ) ) {
			return self::vwv_error();
		}
		$personal = $filters['personal'] ?? false;
		$manager  = $internal || current_user_can( 'manage_vwv' );
		$user     = get_current_user_id();
		if ( ! $manager && ( ! $user || ( ! $personal && ! current_user_can( 'manage_own_vwv' ) ) ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$identity_filters = array_intersect_key( $filters, array_flip( array( 'actor_kind', 'recipient_kind' ) ) );
		$manager_report   = ! $internal && ! $personal && $manager;
		if ( ( $identity_details || $identity_filters ) && ! $manager_report ) {
			return self::vwv_error( 'forbidden' );
		}
		foreach ( $identity_filters as $field => $value ) {
			$known_zero = 'actor_kind' === $field ? 'guest' : 'unassigned';
			if ( ! in_array( $value, array( 'account', 'deleted', 'erased', 'unknown', $known_zero ), true ) ) {
				return self::vwv_error();
			}
		}
		$interval = self::vwv_interval( $filters );
		if ( is_wp_error( $interval ) ) {
			return $interval;
		}
		$rows             = array();
		$candidates       = array();
		$session          = $personal && $user > 0 ? wp_get_session_token() : '';
		$selected         = array();
		$accounts         = array();
		$display_identity = $identity_details;
		$read_identity    = $display_identity || $identity_filters;
		for ( $page = 1; $page <= 21; ++$page ) {
			$ids = self::vwv_ids( $page, 500 );
			if ( 21 === $page && $ids ) {
				return new WP_Error( 'vwv_report_limit', __( 'This report exceeds 10,000 retained events. Use the paged privacy tools or reduce retained activity before requesting complete totals.', 'vaultweave' ) );
			}
			foreach ( $ids as $id ) {
				$row = self::vwv_row( $id, $read_identity );
				if ( is_wp_error( $row ) ) {
					return $row;
				}
				if ( $personal ) {
					if ( $row['actor'] !== $user && $row['recipient'] !== $user ) {
						continue;
					}
				} elseif ( ! $manager && ( ! $row['file'] || 'vwv_file' !== get_post_type( $row['file'] ) || (int) get_post_field( 'post_author', $row['file'] ) !== $user ) ) {
					continue;
				}
				if ( $row['time'] < $interval['from'] || $row['time'] >= $interval['to'] ) {
					continue;
				}
				$matches = true;
				foreach ( array( 'file', 'actor', 'recipient', 'version', 'outcome', 'browser', 'referrer' ) as $key ) {
					if ( isset( $filters[ $key ] ) && '' !== $filters[ $key ] && ( 'file' !== $key || 0 !== $filters[ $key ] ) && $row[ $key ] !== $filters[ $key ] ) {
						$matches = false;
					}
				}
				if ( ! $matches ) {
					continue;
				}
				if ( $read_identity ) {
					foreach ( array( 'actor', 'recipient' ) as $role ) {
						$key = $role . '_kind';
						if ( $display_identity || isset( $identity_filters[ $key ] ) ) {
							$row[ $key ] = self::vwv_identity_kind( $role, $row[ $role ], $row[ $key ], $accounts );
							if ( isset( $identity_filters[ $key ] ) && $identity_filters[ $key ] !== $row[ $key ] ) {
								continue 2;
							}
						}
					}
					if ( ! $display_identity ) {
						unset( $row['actor_kind'], $row['recipient_kind'] );
					}
				}
				$selected[] = $row;
				if ( $personal && $user > 0 && $row['file'] > 0 && 'vwv_file' === get_post_type( $row['file'] ) ) {
					$candidates[ $row['file'] ] = $row['file'];
					if ( count( $candidates ) > 5000 ) {
						return self::vwv_error( 'limit' );
					}
				}
			}
			if ( count( $ids ) < 500 ) {
				break;
			}
		}
		if ( $personal && $user > 0 && $candidates ) {
			if ( get_current_user_id() !== $user || wp_get_session_token() !== $session ) {
				return self::vwv_error( 'forbidden' );
			}
			if ( ! is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ) {
				return self::vwv_error( 'commerce_unavailable' );
			}
			$prepared = VWV_Commerce_Runtime::vwv_prepare_consumer( array_values( $candidates ) );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
			if ( true !== $prepared || get_current_user_id() !== $user || wp_get_session_token() !== $session ) {
				return self::vwv_error( 'forbidden' );
			}
		}
		foreach ( $selected as $row ) {
			if ( $personal && $row['file'] && ! VWV_Policy::vwv_visible( $row['file'], $user ) ) {
				continue;
			}
			$row['file_title'] = 'vwv_file' === get_post_type( $row['file'] ) ? sanitize_text_field( get_the_title( $row['file'] ) ) : __( 'Unavailable file', 'vaultweave' );
			if ( $personal ) {
				if ( $row['actor'] !== $user ) {
					$row['actor']    = 0;
					$row['ip']       = '';
					$row['browser']  = '';
					$row['referrer'] = '';
				}
				if ( $row['recipient'] !== $user ) {
					$row['recipient'] = 0;
				}
				$row['link'] = 0;
			}
			$rows[] = $row;
		}

		return array(
			'rows'            => $rows,
			'interval'        => $interval,
			'logging_enabled' => VWV_Store::vwv_settings()['logging_enabled'],
		);
	}

	/**
	 * Returns an authorized page and complete retained-event count.
	 *
	 * @since 1.0.0
	 * @param array $filters Optional. Typed filter set. Default empty.
	 * @param int   $page Optional. Positive page. Default 1.
	 * @param int   $per_page Optional. Page size 1 to 100. Default 50.
	 * @return array|WP_Error Safe rows, totals, interval and collection availability.
	 */
	public static function vwv_query( array $filters = array(), $page = 1, $per_page = 50 ) {
		return self::vwv_report_page( $filters, $page, $per_page );
	}

	/**
	 * Returns the manager's newest activity rows and totals from one current collection.
	 *
	 * @since 1.0.0
	 * @param array $filters Optional. Typed filter set. Default empty.
	 * @param int   $page Optional. Positive page. Default 1.
	 * @param int   $per_page Optional. Page size 1 to 100. Default 50.
	 * @return array|WP_Error Query metadata and rows with current and prior totals.
	 */
	public static function vwv_activity( array $filters = array(), $page = 1, $per_page = 50 ) {
		return self::vwv_report_page( $filters, $page, $per_page, true );
	}

	/**
	 * Prepares a single page from one authorized current event collection.
	 *
	 * @since 1.0.0
	 * @param array $filters Typed filter values.
	 * @param int   $page Positive page.
	 * @param int   $per_page Page size 1 to 100.
	 * @param bool  $with_totals Optional. Prepare activity totals and manager labels. Default false.
	 * @return array|WP_Error Report page and requested totals.
	 */
	private static function vwv_report_page( array $filters, $page, $per_page, $with_totals = false ) {
		if ( ! is_int( $page ) || $page < 1 || $page > 10001 || ! is_int( $per_page ) || $per_page < 1 || $per_page > 100 ) {
			return self::vwv_error();
		}
		$result = self::vwv_collect( $filters, false, $with_totals );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$result['total'] = count( $result['rows'] );
		$result['pages'] = (int) ceil( $result['total'] / $per_page );
		if ( $with_totals ) {
			$page   = min( $page, max( 1, $result['pages'] ) );
			$totals = self::vwv_aggregate_collected( $result, $filters );
			if ( is_wp_error( $totals ) ) {
				return $totals;
			}
			$result['totals'] = $totals;
			usort(
				$result['rows'],
				static function ( $left, $right ) {
					$time = $right['time'] <=> $left['time'];
					return 0 === $time ? $right['id'] <=> $left['id'] : $time;
				}
			);
		}
		$result['page'] = $page;
		$result['rows'] = array_slice( $result['rows'], ( $page - 1 ) * $per_page, $per_page );
		return $result;
	}

	/**
	 * Quotes one spreadsheet-safe CSV cell without stream side effects.
	 *
	 * @since 1.0.0
	 * @param string|int $value Plain field value.
	 * @return string RFC-style quoted cell with formula neutralization.
	 */
	private static function vwv_cell( $value ) {
		$value = (string) $value;
		if ( preg_match( '/^[\x00-\x20]*[=+@-]/', $value ) || preg_match( '/^[\t\r\n]/', $value ) ) {
			$value = "'" . $value;
		}
		return '"' . str_replace( '"', '""', $value ) . '"';
	}

	/**
	 * Exports exactly the same authorized filtered page as the report.
	 *
	 * @since 1.0.0
	 * @param array $filters Optional. Typed filter set. Default empty.
	 * @param int   $page Optional. Positive page. Default 1.
	 * @param int   $per_page Optional. Page size 1 to 100. Default 100.
	 * @return array|WP_Error Query result plus CSV including one header row.
	 */
	public static function vwv_csv( array $filters = array(), $page = 1, $per_page = 100 ) {
		$result = self::vwv_query( $filters, $page, $per_page );
		return is_wp_error( $result ) ? $result : self::vwv_csv_rows( $result );
	}

	/**
	 * Exports one complete authorized collection without repeating paged queries.
	 *
	 * @since 1.0.0
	 * @param array $filters Optional. Typed report filters. Default empty.
	 * @return array|WP_Error Complete bounded result with a single CSV header.
	 */
	public static function vwv_export_csv( array $filters = array() ) {
		$result = self::vwv_collect( $filters );
		return is_wp_error( $result ) ? $result : self::vwv_csv_rows( $result );
	}

	/**
	 * Encodes only an already authorized report collection.
	 *
	 * @since 1.0.0
	 * @param array $result Authorized rows and collection metadata.
	 * @return array Collection with spreadsheet-safe CSV.
	 */
	private static function vwv_csv_rows( array $result ) {
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$keys  = array( 'id', 'time', 'file', 'file_title', 'version', 'link', 'actor', 'recipient', 'outcome', 'reason', 'bytes', 'method', 'delivery', 'browser', 'referrer', 'ip' );
		$lines = array( implode( ',', array_map( array( __CLASS__, 'vwv_cell' ), $keys ) ) );
		foreach ( $result['rows'] as $row ) {
			$cells = array();
			foreach ( $keys as $key ) {
				$cells[] = self::vwv_cell( 'time' === $key ? gmdate( 'Y-m-d\TH:i:s\Z', $row[ $key ] ) : $row[ $key ] );
			}
			$lines[] = implode( ',', $cells );
		}
		$result['csv'] = implode( "\r\n", $lines ) . "\r\n";
		return $result;
	}

	/**
	 * Aggregates retained response facts with explicit counting semantics.
	 *
	 * @since 1.0.0
	 * @param array $collected Authorized complete bounded collection.
	 * @return array Totals, stable rankings and daily observed buckets.
	 */
	private static function vwv_totals( array $collected ) {
		$result = array(
			'downloads'       => 0,
			'denied'          => 0,
			'errors'          => 0,
			'bytes'           => 0,
			'events'          => count( $collected['rows'] ),
			'top_files'       => array(),
			'top_users'       => array(),
			'daily'           => array(),
			'logging_enabled' => $collected['logging_enabled'],
			'interval'        => $collected['interval'],
		);
		$seen   = array();
		$zone   = new DateTimeZone( $collected['interval']['timezone'] );
		foreach ( $collected['rows'] as $row ) {
			$raw = get_post_meta( $row['id'], '_vwv_event', true );
			$key = isset( $raw['request_id'] ) && is_string( $raw['request_id'] ) && preg_match( '/^[a-f0-9]{32,128}$/D', $raw['request_id'] ) ? $row['file'] . ':' . $row['version'] . ':' . $raw['request_id'] : 'event:' . $row['id'];
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ]     = true;
			$result['bytes'] += $row['bytes'];
			if ( 'denied' === $row['outcome'] ) {
				++$result['denied'];
			} elseif ( 'error' === $row['outcome'] ) {
				++$result['errors'];
			}
			if ( 'success' !== $row['outcome'] || 'HEAD' === $row['method'] || 'preview' === $row['delivery'] || 0 === $row['bytes'] ) {
				continue;
			}
			++$result['downloads'];
			$result['top_files'][ $row['file'] ]  = ( $result['top_files'][ $row['file'] ] ?? 0 ) + 1;
			$result['top_users'][ $row['actor'] ] = ( $result['top_users'][ $row['actor'] ] ?? 0 ) + 1;
			$day                                  = ( new DateTimeImmutable( '@' . $row['time'] ) )->setTimezone( $zone )->format( 'Y-m-d' );
			$result['daily'][ $day ]              = ( $result['daily'][ $day ] ?? 0 ) + 1;
		}
		foreach ( array( 'top_files', 'top_users' ) as $key ) {
			$ranking = array();
			foreach ( $result[ $key ] as $id => $count ) {
				$ranking[] = array(
					'id'    => $id,
					'count' => $count,
				);
			}
			usort( $ranking, static fn( $left, $right ) => $left['count'] === $right['count'] ? $left['id'] <=> $right['id'] : $right['count'] <=> $left['count'] );
			$result[ $key ] = $ranking;
		}
		ksort( $result['daily'] );
		return $result;
	}

	/**
	 * Returns scoped rankings and an equally long previous interval when finite.
	 *
	 * @since 1.0.0
	 * @param array $filters Optional. Typed filter set. Default empty.
	 * @return array|WP_Error Observed totals with prior-period facts, never fabricated history.
	 */
	public static function vwv_aggregate( array $filters = array() ) {
		$collected = self::vwv_collect( $filters );
		return is_wp_error( $collected ) ? $collected : self::vwv_aggregate_collected( $collected, $filters );
	}

	/**
	 * Computes current totals and an adjacent equal-length calendar period.
	 *
	 * @since 1.0.0
	 * @param array $collected Authorized current rows and interval.
	 * @param array $filters Original typed report filters.
	 * @return array|WP_Error Current totals and prior totals when both dates exist.
	 */
	private static function vwv_aggregate_collected( array $collected, array $filters ) {
		$result          = self::vwv_totals( $collected );
		$result['prior'] = null;
		if ( isset( $filters['from'], $filters['to'] ) && '' !== $filters['from'] && '' !== $filters['to'] ) {
			$zone            = new DateTimeZone( $collected['interval']['timezone'] );
			$start           = new DateTimeImmutable( $filters['from'], $zone );
			$end             = new DateTimeImmutable( $filters['to'], $zone );
			$days            = (int) $start->diff( $end )->days + 1;
			$filters['from'] = $start->modify( '-' . $days . ' days' )->format( 'Y-m-d' );
			$filters['to']   = $start->modify( '-1 day' )->format( 'Y-m-d' );
			$previous        = self::vwv_collect( $filters );
			if ( is_wp_error( $previous ) ) {
				return $previous;
			}
			$result['prior'] = self::vwv_totals( $previous );
		}
		return $result;
	}

	/**
	 * Returns validated selected-admin summary settings.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Summary settings or malformed state.
	 */
	public static function vwv_summary_config() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) || ( isset( $state['summary'] ) && ! is_array( $state['summary'] ) ) ) {
			return is_wp_error( $state ) ? $state : self::vwv_error( 'state' );
		}
		return self::vwv_config( $state['summary'] ?? array() );
	}

	/**
	 * Validates complete or initial summary settings.
	 *
	 * @since 1.0.0
	 * @param array $config Saved settings or patch-merged settings.
	 * @return array|WP_Error Valid enabled/frequency/timezone/recipients settings.
	 */
	private static function vwv_config( array $config ) {
		$defaults = array(
			'enabled'    => false,
			'frequency'  => 'weekly',
			'timezone'   => wp_timezone_string(),
			'recipients' => array(),
		);
		if ( array_diff( array_keys( $config ), array_keys( $defaults ) ) ) {
			return self::vwv_error();
		}
		$config = array_merge( $defaults, $config );
		if ( ! is_bool( $config['enabled'] ) || ! in_array( $config['frequency'], array( 'weekly', 'monthly' ), true ) || ! is_array( $config['recipients'] ) || count( $config['recipients'] ) > 20 || is_wp_error( self::vwv_interval( array( 'timezone' => $config['timezone'] ) ) ) ) {
			return self::vwv_error();
		}
		foreach ( $config['recipients'] as $id ) {
			if ( ! is_int( $id ) || $id < 1 || ! user_can( $id, 'manage_vwv' ) ) {
				return self::vwv_error( 'recipient' );
			}
		}
		$config['recipients'] = array_values( array_unique( $config['recipients'] ) );
		sort( $config['recipients'], SORT_NUMERIC );
		return $config['enabled'] && ! $config['recipients'] ? self::vwv_error( 'recipient' ) : $config;
	}

	/**
	 * Saves a typed summary patch through the authoritative bounded CAS.
	 *
	 * @since 1.0.0
	 * @param array $patch Recognized summary settings.
	 * @return array|WP_Error Accepted settings or authorization/state failure.
	 */
	public static function vwv_summary_save( array $patch ) {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $patch ) {
				if ( ( isset( $state['reports'] ) && ! is_array( $state['reports'] ) ) || ( isset( $state['reports']['summary'] ) && ! is_array( $state['reports']['summary'] ) ) ) {
					return self::vwv_error( 'state' );
				}
				$config = self::vwv_config( array_merge( $state['reports']['summary'] ?? array(), $patch ) );
				if ( is_wp_error( $config ) ) {
					return $config;
				}
				$state['reports']['summary'] = $config;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['reports']['summary'];
	}

	/**
	 * Computes the most recent closed local calendar interval.
	 *
	 * @since 1.0.0
	 * @param array $config Valid summary settings.
	 * @param int   $now Actual Unix time.
	 * @return array Date filter and exact local boundaries.
	 */
	private static function vwv_period( array $config, $now ) {
		$date = ( new DateTimeImmutable( '@' . $now ) )->setTimezone( new DateTimeZone( $config['timezone'] ) )->setTime( 0, 0 );
		$end  = 'weekly' === $config['frequency'] ? $date->modify( '-' . ( (int) $date->format( 'N' ) - 1 ) . ' days' ) : $date->modify( 'first day of this month' );
		$from = $end->modify( 'weekly' === $config['frequency'] ? '-7 days' : '-1 month' );
		return array(
			'from'     => $from->format( 'Y-m-d' ),
			'to'       => $end->modify( '-1 day' )->format( 'Y-m-d' ),
			'timezone' => $config['timezone'],
		);
	}

	/**
	 * Previews retained activity for the latest closed selected interval.
	 *
	 * @since 1.0.0
	 * @param int|null $now Optional. Unix time, default current time.
	 * @return array|WP_Error Configuration, interval and safe actual aggregate.
	 */
	public static function vwv_summary_preview( $now = null ) {
		if ( null === $now ) {
			$now = time();
		}
		$config = self::vwv_summary_config();
		if ( is_wp_error( $config ) || ! is_int( $now ) || $now < 0 ) {
			return is_wp_error( $config ) ? $config : self::vwv_error();
		}
		$filters = self::vwv_period( $config, $now );
		$report  = self::vwv_aggregate( $filters );
		return is_wp_error( $report ) ? $report : array(
			'config'  => $config,
			'filters' => $filters,
			'report'  => $report,
		);
	}

	/**
	 * Creates or reuses a logical summary run and its durable deduplicated job.
	 *
	 * @since 1.0.0
	 * @param array  $config Valid selected recipients/settings.
	 * @param array  $filters Closed interval filters.
	 * @param string $suffix Optional. Explicit test idempotency suffix. Default empty.
	 * @return array|WP_Error Stable run key and actual job ID.
	 */
	private static function vwv_enqueue( array $config, array $filters, $suffix = '' ) {
		$key     = hash( 'sha256', wp_json_encode( array( $config['frequency'], $filters, $suffix, '' === $suffix ? array() : $config['recipients'] ) ) );
		$payload = array(
			'run_key'    => $key,
			'filters'    => $filters,
			'recipients' => $config['recipients'],
			'test'       => '' !== $suffix,
		);
		$job     = VWV_Store::vwv_job( 'activity_summary', $payload, $key );
		if ( is_wp_error( $job ) ) {
			return $job;
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $job, $payload ) {
				if ( ( isset( $state['reports'] ) && ! is_array( $state['reports'] ) ) || ( isset( $state['reports']['runs'] ) && ! is_array( $state['reports']['runs'] ) ) ) {
					return self::vwv_error( 'state' );
				}
				if ( ! isset( $state['reports']['runs'][ $key ] ) ) {
					$state['reports']['runs'][ $key ] = array(
						'job'     => $job,
						'payload' => $payload,
						'status'  => 'queued',
						'message' => '',
						'updated' => time(),
					);
				}
				if ( ! is_array( $state['reports']['runs'][ $key ] ) || ! in_array( $state['reports']['runs'][ $key ]['status'] ?? '', array( 'queued', 'sent', 'error' ), true ) ) {
					return self::vwv_error( 'state' );
				}
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'run_key' => $key,
			'job'     => $job,
			'status'  => $result['reports']['runs'][ $key ]['status'],
		);
	}

	/**
	 * Queues a due closed-interval summary from the trusted maintenance executor.
	 *
	 * @since 1.0.0
	 * @param int|null $now Optional. Actual Unix time, default current time.
	 * @return array|false|WP_Error Stable run, disabled/off logging or invalid state.
	 */
	public static function vwv_summary_due( $now = null ) {
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( isset( $state['summary'] ) && ! is_array( $state['summary'] ) ) {
			return self::vwv_error( 'state' );
		}
		$config = self::vwv_config( $state['summary'] ?? array() );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		$now = $now ?? time();
		if ( ! is_int( $now ) || $now < 0 ) {
			return self::vwv_error();
		}
		if ( ! $config['enabled'] || ! VWV_Store::vwv_settings()['logging_enabled'] ) {
			return false;
		}
		return self::vwv_enqueue( $config, self::vwv_period( $config, $now ) );
	}

	/**
	 * Queues an explicit selected-admin test with caller-supplied deduplication.
	 *
	 * @since 1.0.0
	 * @param int    $recipient Selected administrator ID.
	 * @param string $request_key Opaque 16 to 128 hexadecimal idempotency key.
	 * @return array|WP_Error Actual queued logical run.
	 */
	public static function vwv_summary_test( $recipient, $request_key ) {
		$config = self::vwv_summary_config();
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		if ( ! is_int( $recipient ) || ! in_array( $recipient, $config['recipients'], true ) || ! is_string( $request_key ) || ! preg_match( '/^[a-f0-9]{16,128}$/D', $request_key ) || ! VWV_Store::vwv_settings()['logging_enabled'] ) {
			return self::vwv_error();
		}
		$config['recipients'] = array( $recipient );
		return self::vwv_enqueue( $config, self::vwv_period( $config, time() ), $request_key );
	}

	/**
	 * Builds a real stored interval report for the trusted durable mail executor.
	 *
	 * @since 1.0.0
	 * @param string $run_key Previously queued exact run hash.
	 * @return array|WP_Error Safe report and current selected recipient IDs.
	 */
	public static function vwv_summary_report( $run_key ) {
		if ( ! is_string( $run_key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run_key ) || ! VWV_Store::vwv_settings()['logging_enabled'] ) {
			return self::vwv_error( 'unavailable' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$run = $state['runs'][ $run_key ] ?? null;
		if ( ! is_array( $run ) || 'queued' !== ( $run['status'] ?? '' ) || ! is_array( $run['payload'] ?? null ) || ! is_array( $run['payload']['filters'] ?? null ) || ! is_array( $run['payload']['recipients'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		if ( isset( $state['summary'] ) && ! is_array( $state['summary'] ) ) {
			return self::vwv_error( 'state' );
		}
		$config = self::vwv_config( $state['summary'] ?? array() );
		if ( is_wp_error( $config ) || ( ! $config['enabled'] && ! ( $run['payload']['test'] ?? false ) ) ) {
			return self::vwv_error( 'recipient' );
		}
		$recipients = array_values( array_intersect( $run['payload']['recipients'], $config['recipients'] ) );
		if ( ! $recipients ) {
			return self::vwv_error( 'recipient' );
		}
		$collected = self::vwv_collect( $run['payload']['filters'], true );
		return is_wp_error( $collected ) ? $collected : array(
			'report'     => self::vwv_totals( $collected ),
			'recipients' => $recipients,
			'filters'    => $run['payload']['filters'],
		);
	}

	/**
	 * Provides a bounded newest-first actual summary status page.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error At most 100 logical runs, without email addresses.
	 */
	public static function vwv_summary_status() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) || ( isset( $state['runs'] ) && ! is_array( $state['runs'] ) ) ) {
			return is_wp_error( $state ) ? $state : self::vwv_error( 'state' );
		}
		$runs = $state['runs'] ?? array();
		foreach ( $runs as $key => $run ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_array( $run ) || ! is_int( $run['updated'] ?? null ) || ! is_int( $run['job'] ?? null ) || ! in_array( $run['status'] ?? '', array( 'queued', 'sent', 'error' ), true ) ) {
				return self::vwv_error( 'state' );
			}
		}
		uasort( $runs, static fn( $left, $right ) => ( $right['updated'] ?? 0 ) <=> ( $left['updated'] ?? 0 ) );
		return array_slice( $runs, 0, 100, true );
	}

	/**
	 * Records a real executor outcome without pretending a queued job was sent.
	 *
	 * @since 1.0.0
	 * @param string $run_key Exact logical run hash.
	 * @param string $status Actual sent or known error result.
	 * @param string $message Optional. Safe customer explanation, never transport secrets.
	 * @return array|WP_Error Accepted run state.
	 */
	public static function vwv_summary_result( $run_key, $status, $message = '' ) {
		if ( ! is_string( $run_key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run_key ) || ! in_array( $status, array( 'sent', 'error' ), true ) || ! is_string( $message ) || strlen( $message ) > 500 ) {
			return self::vwv_error();
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $run_key, $status, $message ) {
				$run = $state['reports']['runs'][ $run_key ] ?? null;
				if ( ! is_array( $run ) || ! in_array( $run['status'] ?? '', array( 'queued', 'error', 'sent' ), true ) || ( 'sent' === $run['status'] && 'sent' !== $status ) ) {
					return self::vwv_error( 'state' );
				}
				$run['status']                        = $status;
				$run['message']                       = sanitize_text_field( $message );
				$run['updated']                       = time();
				$state['reports']['runs'][ $run_key ] = $run;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['reports']['runs'][ $run_key ];
	}

	/**
	 * Requests retry of a known failed run while preserving its job identity.
	 *
	 * @since 1.0.0
	 * @param string $run_key Exact known failed logical run hash.
	 * @return array|WP_Error Run marked queued; main executor must retry the same durable job.
	 */
	public static function vwv_summary_retry( $run_key ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! is_string( $run_key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run_key ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $run_key ) {
				$run = $state['reports']['runs'][ $run_key ] ?? null;
				if ( ! is_array( $run ) || 'error' !== ( $run['status'] ?? '' ) || ! isset( $run['job'], $run['payload'] ) ) {
					return self::vwv_error( 'state' );
				}
				$run['status']                        = 'queued';
				$run['message']                       = '';
				$run['updated']                       = time();
				$state['reports']['runs'][ $run_key ] = $run;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['reports']['runs'][ $run_key ];
	}

	/**
	 * Saves an explicit optional verified-consent collection requirement.
	 *
	 * @since 1.0.0
	 * @param array $patch Exact consent_required boolean setting.
	 * @return array|WP_Error Accepted module privacy settings.
	 */
	public static function vwv_privacy_save( array $patch ) {
		if ( ! current_user_can( 'manage_vwv' ) || array( 'consent_required' ) !== array_keys( $patch ) || ! is_bool( $patch['consent_required'] ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $patch ) {
				if ( isset( $state['reports'] ) && ! is_array( $state['reports'] ) ) {
					return self::vwv_error( 'state' );
				}
				$state['reports']['privacy'] = $patch;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['reports']['privacy'];
	}

	/**
	 * Current request-local owned privacy subject, never a browser authority.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_privacy_active = array();

	/**
	 * Validates the bounded privacy coordination namespace.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission state.
	 * @return array|WP_Error Validated work namespace, without personal payloads.
	 */
	private static function vwv_privacy_work( array $state ) {
		if ( array_key_exists( 'reports', $state ) && ! is_array( $state['reports'] ) ) {
			return self::vwv_error( 'state' );
		}
		$reports = $state['reports'] ?? array();
		$work    = array_key_exists( 'privacy_work', $reports ) ? $reports['privacy_work'] : array(
			'schema' => 1,
			'epoch'  => 0,
			'lease'  => null,
			'runs'   => array(),
		);
		if ( ! is_array( $work ) || 1 !== ( $work['schema'] ?? null ) || ! isset( $work['epoch'], $work['runs'] ) || ! is_int( $work['epoch'] ) || $work['epoch'] < 0 || $work['epoch'] >= PHP_INT_MAX - 1 || ! is_array( $work['runs'] ) || count( $work['runs'] ) > 8 || ! array_key_exists( 'lease', $work ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		if ( null !== $work['lease'] && ( ! is_array( $work['lease'] ) || ! is_string( $work['lease']['id'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $work['lease']['id'] ) || ! is_string( $work['lease']['run'] ?? null ) || ( 'collections' !== $work['lease']['run'] && ! isset( $work['runs'][ $work['lease']['run'] ] ) ) || ! is_int( $work['lease']['started'] ?? null ) || $work['lease']['started'] < 0 ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $work['runs'] as $key => $run ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_array( $run ) || ! in_array( $run['mode'] ?? null, array( 'export', 'erase', 'retention' ), true ) || ! is_string( $run['binding'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run['binding'] ) || ! is_bool( $run['done'] ?? null ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			foreach ( array( 'cursor', 'high', 'page', 'epoch', 'cutoff', 'days' ) as $field ) {
				if ( ! isset( $run[ $field ] ) || ! is_int( $run[ $field ] ) || $run[ $field ] < 0 || $run[ $field ] >= PHP_INT_MAX - 1 || ( 'page' === $field && $run[ $field ] > intdiv( PHP_INT_MAX, 100 ) - 1 ) ) {
					return self::vwv_error( 'privacy_state' );
				}
			}
			if ( $run['cursor'] > $run['high'] || ! array_key_exists( 'pending', $run ) || ! array_key_exists( 'receipt', $run ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			$collections = $run['collections'] ?? null;
			if ( null !== $collections && ( ! is_array( $collections ) || array( 'before', 'after' ) !== array_keys( $collections ) || ! is_string( $collections['before'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $collections['before'] ) || ! is_string( $collections['after'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $collections['after'] ) ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			$account = $run['account'] ?? null;
			if ( null !== $account ) {
				if ( ! is_array( $account ) || 1 !== ( $account['schema'] ?? null ) || ! is_int( $account['time'] ?? null ) || $account['time'] < 1 || ! is_array( $account['records'] ?? null ) || count( $account['records'] ) > 10000 ) {
					return self::vwv_error( 'privacy_state' );
				}
				foreach ( $account['records'] as $locator => $record ) {
					if ( ! is_string( $locator ) || ! preg_match( '/^(reader|key|audit|usage|subscription|challenge|proof|factor|grant|setup|notice|forms|demo|audience|socialtx|socialreceipt|socialidentity|audiencesession|audiencecookie|audienceoauth):[a-z0-9_]{1,64}$/D', $locator ) || ! is_array( $record ) || array( 'path', 'before', 'after', 'retained' ) !== array_keys( $record ) || ! is_array( $record['path'] ) || ! array_is_list( $record['path'] ) || count( $record['path'] ) < 2 || count( $record['path'] ) > 4 || ! is_string( $record['before'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $record['before'] ) || ! is_string( $record['after'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $record['after'] ) || ! is_bool( $record['retained'] ) ) {
						return self::vwv_error( 'privacy_state' );
					}
					foreach ( $record['path'] as $part ) {
						if ( ( is_int( $part ) && $part < 0 ) || ( ! is_int( $part ) && ( ! is_string( $part ) || ! preg_match( '/^[a-z0-9_]{1,64}$/D', $part ) ) ) ) {
							return self::vwv_error( 'privacy_state' );
						}
					}
					$parts  = explode( ':', $locator, 2 );
					$native = in_array( $parts[0], array( 'reader', 'usage', 'factor', 'grant', 'setup', 'notice' ), true ) ? (int) $parts[1] : $parts[1];
					$paths  = array(
						'reader'          => array( 'reader', 'users', $native ),
						'key'             => array( 'operators', 'keys', $native ),
						'audit'           => array( 'operators', 'audit', $native ),
						'usage'           => array( 'operators', 'usage', $native ),
						'subscription'    => array( 'workflows', 'subscriptions', $native ),
						'challenge'       => array( 'workflows', 'challenges', $native ),
						'proof'           => array( 'workflows', 'proofs', $native ),
						'factor'          => array( 'workflows', 'factors', $native ),
						'grant'           => array( 'grants', $native ),
						'setup'           => array( 'operator_ui', 'webhooks', $native, 'config' ),
						'notice'          => array( 'workflows', 'notices', $native ),
						'forms'           => array( 'forms', 'subjects', $native ),
						'demo'            => array( 'demos', 'rows', $native ),
						'audience'        => array( 'audience', 'receipts', $native ),
						'socialtx'        => array( 'social', 'transactions', $native ),
						'socialreceipt'   => array( 'social', 'receipts', $native ),
						'socialidentity'  => array( 'social', 'identities', $native ),
						'audiencesession' => array( 'audience_ui', 'sessions', $native ),
						'audiencecookie'  => array( 'audience_ui', 'cookies', $native ),
						'audienceoauth'   => array( 'audience_ui', 'oauth', $native ),
					);
					if ( ( 'demo' !== $parts[0] && str_contains( $parts[1], '_' ) ) || ( 'demo' === $parts[0] && ! isset( VWV_Demos::vwv_catalog()[ $parts[1] ] ) ) || $record['path'] !== $paths[ $parts[0] ] || ( in_array( $parts[0], array( 'forms', 'audience', 'socialtx', 'socialreceipt', 'socialidentity', 'audiencesession', 'audiencecookie' ), true ) && ! preg_match( '/^[a-f0-9]{64}$/D', $parts[1] ) ) || ( 'audienceoauth' === $parts[0] && ! in_array( $parts[1], array( 'kit', 'zoho' ), true ) && ! preg_match( '/^[a-f0-9]{64}$/D', $parts[1] ) ) || ( 'notice' === $parts[0] && ( $native < 1 || (string) $native !== $parts[1] ) ) ) {
						return self::vwv_error( 'privacy_state' );
					}
				}
			}
			foreach ( array( 'pending', 'receipt' ) as $field ) {
				$batch = $run[ $field ];
				if ( null === $batch ) {
					continue;
				}
				if ( ! is_array( $batch ) || ! is_int( $batch['page'] ?? null ) || $batch['page'] < 1 || $batch['page'] > intdiv( PHP_INT_MAX, 100 ) - 1 || ! is_array( $batch['ids'] ?? null ) || count( $batch['ids'] ) > 100 || ! is_bool( $batch['done'] ?? null ) || ! is_array( $batch['hashes'] ?? null ) || count( $batch['hashes'] ) > 100 || ! is_array( $batch['removed'] ?? null ) || count( $batch['removed'] ) > 100 || ! is_bool( $batch['changed'] ?? null ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$previous = 0;
				foreach ( $batch['ids'] as $id ) {
					if ( ! is_int( $id ) || $id <= $previous || $id > $run['high'] ) {
						return self::vwv_error( 'privacy_state' );
					}
					$previous = $id;
				}
				foreach ( $batch['hashes'] as $id => $hash ) {
					if ( ! in_array( $id, $batch['ids'], true ) || ! is_string( $hash ) || ! preg_match( '/^[a-f0-9]{64}$/D', $hash ) ) {
						return self::vwv_error( 'privacy_state' );
					}
				}
				foreach ( $batch['removed'] as $id ) {
					if ( ! in_array( $id, $batch['ids'], true ) ) {
						return self::vwv_error( 'privacy_state' );
					}
				}
				if ( null !== $account ) {
					$account_keys = array_keys( array_slice( $account['records'], ( $batch['page'] - 1 ) * 100, 100, true ) );
					$account_done = $batch['page'] * 100 >= count( $account['records'] );
					if ( ! is_bool( $batch['account_done'] ?? null ) || ! is_bool( $batch['retained'] ?? null ) || ! is_array( $batch['account_keys'] ?? null ) || $batch['account_keys'] !== $account_keys || $batch['account_done'] !== $account_done ) {
						return self::vwv_error( 'privacy_state' );
					}
				}
				$expected_done = count( $batch['ids'] ) < 100 && ( $batch['account_done'] ?? true );
				if ( $expected_done !== $batch['done'] || ( 'receipt' === $field && ( $batch['page'] !== $run['page'] || $batch['done'] !== $run['done'] || ( 'export' === $run['mode'] && count( $batch['hashes'] ) !== count( $batch['ids'] ) ) ) ) || ( 'pending' === $field && ( $batch['page'] !== $run['page'] + 1 || $run['done'] || ( $batch['ids'] && min( $batch['ids'] ) <= $run['cursor'] ) ) ) ) {
					return self::vwv_error( 'privacy_state' );
				}
			}
			if ( ( 0 === $run['page'] ) !== ( null === $run['receipt'] ) || ( 0 === $run['page'] && ( 0 !== $run['cursor'] || $run['done'] ) ) ) {
				return self::vwv_error( 'privacy_state' );
			}
		}
		return $work;
	}

	/**
	 * Serializes a demo receipt mutation with the existing privacy claim.
	 *
	 * This pure candidate helper adds no permission or independent state engine.
	 * The Demos caller must validate its actual actor and exact previous receipt.
	 *
	 * @since 1.0.0
	 * @param array $state Proposed current Admission candidate.
	 * @return array|WP_Error Candidate with advanced epoch or held-claim failure.
	 */
	public static function vwv_demos_write( array $state ) {
		$work = self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || null !== $work['lease'] ) {
			return self::vwv_error( 'privacy_stale' );
		}
		++$work['epoch'];
		$state['reports']['privacy_work'] = $work;
		return $state;
	}

	/**
	 * Applies a pure namespace transformation through the existing Admission CAS.
	 *
	 * @since 1.0.0
	 * @param callable $callback Pure work transformation, without database effects.
	 * @return array|WP_Error Accepted complete Admission state.
	 */
	private static function vwv_privacy_change( callable $callback ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $callback ) {
				$work = self::vwv_privacy_work( $state );
				if ( is_wp_error( $work ) ) {
					return $work;
				}
				$next = $callback( $work );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				$state['reports']['privacy_work'] = $next;
				$valid                            = self::vwv_privacy_work( $state );
				return is_wp_error( $valid ) ? $valid : $state;
			}
		);
	}

	/**
	 * Serializes a current user's bounded collection mutation with privacy work.
	 *
	 * Unexpected interruption retains the nonexpiring claim for reviewed recovery.
	 *
	 * @since 1.0.0
	 * @param int      $subject Exact current user, never a browser-selected owner.
	 * @param callable $operation Trusted bounded collection persistence callback.
	 * @return mixed|WP_Error Callback result or explicit coordination failure.
	 */
	public static function vwv_collection_write( int $subject, callable $operation ) {
		if ( $subject < 1 || get_current_user_id() !== $subject ) {
			return self::vwv_error( 'privacy_permission' );
		}
		$lease = bin2hex( random_bytes( 32 ) );
		$now   = time();
		$claim = self::vwv_privacy_change(
			static function ( $work ) use ( $lease, $now ) {
				if ( null !== $work['lease'] ) {
					return self::vwv_error( 'privacy_busy' );
				}
				++$work['epoch'];
				$work['lease'] = array(
					'id'      => $lease,
					'run'     => 'collections',
					'started' => $now,
				);
				return $work;
			}
		);
		if ( is_wp_error( $claim ) ) {
			return $claim;
		}
		try {
			$result = $operation();
		} catch ( Throwable $error ) {
			return self::vwv_error( 'privacy_uncertain' );
		}
		$released = self::vwv_privacy_commit( $lease, null, true );
		return is_wp_error( $released ) ? self::vwv_error( 'privacy_uncertain' ) : $result;
	}

	/**
	 * Authorizes a privacy bridge from the genuine current request-local claim.
	 *
	 * @since 1.0.0
	 * @param int    $subject Exact active privacy subject.
	 * @param string $mode Optional. Required erase mode, or either privacy mode.
	 * @return true|WP_Error Current claim authorization, or permission failure.
	 */
	public static function vwv_privacy_subject( int $subject, string $mode = '' ) {
		$active = self::$vwv_privacy_active;
		if ( ! $active || $subject < 1 || $active['subject'] !== $subject || ! in_array( $active['mode'], array( 'export', 'erase' ), true ) || ( '' !== $mode && $active['mode'] !== $mode ) ) {
			return self::vwv_error( 'privacy_permission' );
		}
		$state = VWV_Admission::vwv_read();
		$work  = is_wp_error( $state ) ? $state : self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || null === $work['lease'] || ! hash_equals( $active['lease'], $work['lease']['id'] ) || $active['binding'] !== $work['lease']['run'] ) {
			return self::vwv_error( 'privacy_stale' );
		}
		return true;
	}

	/**
	 * Rejects legacy own accumulation unless core will reset the entire export.
	 *
	 * String keys make core's native array_merge replace a repeated own item.
	 * No page is omitted and this method never rewrites core's stored payload.
	 *
	 * @since 1.0.0
	 * @param int $request_id Verified native export request.
	 * @param int $page Current native page.
	 * @param int $exporter Current native exporter index.
	 * @return true|WP_Error Compatible accumulation, or full-export restart required.
	 */
	private static function vwv_privacy_export_layout( int $request_id, int $page, int $exporter ) {
		if ( 1 === $exporter && 1 === $page ) {
			// Core validates the selected callback before invoking it, then resets.
			return true;
		}
		$values = get_post_meta( $request_id, '_export_data_raw', false );
		if ( ! is_array( $values ) || count( $values ) > 1 || ( $values && ! is_array( $values[0] ) ) ) {
			return self::vwv_error( 'privacy_restart' );
		}
		foreach ( $values ? $values[0] : array() as $key => $item ) {
			if ( is_array( $item ) && 'vwv-personal-services' === ( $item['group_id'] ?? '' ) && ( ! is_string( $item['item_id'] ?? null ) || 'vwv-personal:' . $item['item_id'] !== $key ) ) {
				return self::vwv_error( 'privacy_restart' );
			}
			if ( is_array( $item ) && 'vwv-activity' === ( $item['group_id'] ?? '' ) && is_string( $item['item_id'] ?? null ) && str_starts_with( $item['item_id'], 'vwv-event-' ) && 'vwv-events:' . $item['item_id'] !== $key ) {
				return self::vwv_error( 'privacy_restart' );
			}
		}
		return true;
	}

	/**
	 * Verifies native privacy invocation and derives an opaque request binding.
	 *
	 * @since 1.0.0
	 * @param string $mode Export or erase.
	 * @param mixed  $email Native subject email.
	 * @param mixed  $page Native one-based page.
	 * @return array|WP_Error Current trusted subject and opaque run identity.
	 */
	private static function vwv_privacy_context( $mode, $email, $page ) {
		if ( ! is_string( $email ) || ! is_email( $email ) || strlen( $email ) > 254 || ! is_int( $page ) || $page < 1 || $page >= PHP_INT_MAX - 1 ) {
			return self::vwv_error( 'privacy_input' );
		}
		$export  = 'export' === $mode;
		$cli     = defined( 'WP_CLI' ) && WP_CLI;
		$allowed = $export ? current_user_can( 'export_others_personal_data' ) : ( current_user_can( 'erase_others_personal_data' ) && current_user_can( 'delete_users' ) );
		if ( ! $cli && ! $allowed ) {
			return self::vwv_error( 'privacy_permission' );
		}
		$request_id = 0;
		$exporter   = 0;
		if ( wp_doing_ajax() ) {
			// Core uses exactly these request-specific actions and capability checks.
			$request_id = isset( $_POST['id'] ) && is_scalar( $_POST['id'] ) ? absint( $_POST['id'] ) : 0;
			$nonce      = isset( $_POST['security'] ) && is_string( $_POST['security'] ) ? sanitize_text_field( wp_unslash( $_POST['security'] ) ) : '';
			$action     = $export ? 'wp-privacy-export-personal-data-' : 'wp-privacy-erase-personal-data-';
			$request    = $request_id > 0 ? wp_get_user_request( $request_id ) : false;
			$expected   = $export ? 'export_personal_data' : 'remove_personal_data';
			if ( ! $request || $request->action_name !== $expected || strtolower( $request->email ) !== strtolower( $email ) || ! wp_verify_nonce( $nonce, $action . $request_id ) ) {
				return self::vwv_error( 'privacy_request' );
			}
			if ( $export ) {
				$exporter = isset( $_POST['exporter'] ) && is_scalar( $_POST['exporter'] ) ? absint( $_POST['exporter'] ) : 0;
				$layout   = self::vwv_privacy_export_layout( $request_id, $page, $exporter );
				if ( is_wp_error( $layout ) ) {
					return $layout;
				}
			}
		}
		$user    = get_user_by( 'email', $email );
		$subject = $user ? (int) $user->ID : 0;
		$binding = hash_hmac( 'sha256', wp_json_encode( array( $mode, strtolower( $email ), $subject, get_current_user_id(), wp_get_session_token(), $request_id, $cli ) ), wp_salt( 'auth' ) );
		if ( $export && $request_id > 0 && ! ( 1 === $exporter && 1 === $page ) && ! get_post_meta( $request_id, '_export_data_raw', false ) ) {
			$state = VWV_Admission::vwv_read();
			$work  = is_wp_error( $state ) ? $state : self::vwv_privacy_work( $state );
			if ( is_wp_error( $work ) ) {
				return $work;
			}
			$run = $work['runs'][ $binding ] ?? null;
			if ( null !== $run && ( $run['page'] > 0 || null !== $run['pending'] ) ) {
				// Core removes raw accumulation before final export-file generation.
				return self::vwv_error( 'privacy_restart' );
			}
		}
		return array(
			'email'    => strtolower( $email ),
			'key'      => $binding,
			'binding'  => $binding,
			'subject'  => $subject,
			'mode'     => $mode,
			'days'     => 0,
			'cutoff'   => 0,
			'request'  => $request_id,
			'exporter' => $exporter,
		);
	}

	/**
	 * Releases only the exact native export after core accumulation returns.
	 *
	 * The installed core accumulator runs at priority 10 with seven arguments.
	 * Earlier termination deliberately retains the reviewed nonexpiring claim.
	 *
	 * @since 1.0.0
	 * @param mixed  $response Native response passed through core accumulation.
	 * @param int    $exporter_index Verified native exporter index.
	 * @param string $email Native subject email.
	 * @param int    $page Verified native page.
	 * @param int    $request_id Verified native request ID.
	 * @param bool   $send_as_email Native destination flag, not authorization.
	 * @param string $exporter_key Native registered exporter key.
	 * @return mixed|WP_Error Original response, or honest uncertain-work failure.
	 */
	public static function vwv_privacy_export_accumulated( $response, $exporter_index, $email, $page, $request_id, $send_as_email, $exporter_key ) {
		global $wp_filter;
		$active = self::$vwv_privacy_active;
		if ( ! isset( $active['accumulation'] ) ) {
			return $response;
		}
		$expected = $active['accumulation'];
		if ( 'wp_privacy_personal_data_export_page' !== current_filter() || ! isset( $wp_filter['wp_privacy_personal_data_export_page'] ) || PHP_INT_MAX !== $wp_filter['wp_privacy_personal_data_export_page']->current_priority() || ! wp_doing_ajax() || 10 !== has_filter( 'wp_privacy_personal_data_export_page', 'wp_privacy_process_personal_data_export_page' ) || $expected['request'] !== $request_id || $expected['exporter'] !== $exporter_index || $expected['page'] !== $page || ! is_string( $email ) || strtolower( $email ) !== $expected['email'] || 'vwv-events' !== $exporter_key || get_current_user_id() !== $expected['actor'] || wp_get_session_token() !== $expected['session'] ) {
			return self::vwv_error( 'privacy_uncertain' );
		}
		$state = VWV_Admission::vwv_read();
		$work  = is_wp_error( $state ) ? $state : self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || null === $work['lease'] || ! hash_equals( $active['lease'], $work['lease']['id'] ) || $active['binding'] !== $work['lease']['run'] || ! is_array( $response ) || ! isset( $response['data'], $response['done'] ) ) {
			return self::vwv_error( 'privacy_uncertain' );
		}
		$json = wp_json_encode( array( $response['data'], $response['done'] ) );
		if ( ! is_string( $json ) || ! hash_equals( $expected['response'], hash_hmac( 'sha256', $json, wp_salt( 'auth' ) ) ) ) {
			return self::vwv_error( 'privacy_uncertain' );
		}
		$released = self::vwv_privacy_commit( $active['lease'], null, true );
		if ( is_wp_error( $released ) ) {
			return self::vwv_error( 'privacy_uncertain' );
		}
		self::$vwv_privacy_active = array();
		remove_filter( 'wp_privacy_personal_data_export_page', array( __CLASS__, 'vwv_privacy_export_accumulated' ), PHP_INT_MAX );
		return $response;
	}

	/**
	 * Queries bounded event IDs using a scoped, prepared keyset predicate.
	 *
	 * @since 1.0.0
	 * @param int  $cursor Exclusive lower ID.
	 * @param int  $high Inclusive high-water ID.
	 * @param bool $maximum Optional. Read the current maximum only. Default false.
	 * @param bool $personal Optional. Include private requests outside retention. Default false.
	 * @return array|WP_Error Strict ascending event IDs, or a query failure.
	 */
	private static function vwv_privacy_ids( int $cursor, int $high, bool $maximum = false, bool $personal = false ) {
		global $wpdb;
		$marker = wp_generate_uuid4();
		$where  = static function ( $sql, $query ) use ( $cursor, $high, $marker, $wpdb ) {
			if ( $marker !== $query->get( 'vwv_privacy_scan' ) ) {
				return $sql;
			}
			return $sql . $wpdb->prepare( " AND {$wpdb->posts}.ID > %d AND {$wpdb->posts}.ID <= %d", $cursor, $high );
		};
		add_filter( 'posts_where', $where, 10, 2 );
		try {
			$query = new WP_Query(
				array(
					'post_type'        => $personal ? array( 'vwv_event', 'vwv_request' ) : 'vwv_event',
					'post_status'      => 'private',
					'fields'           => 'ids',
					'posts_per_page'   => $maximum ? 1 : 100,
					'orderby'          => 'ID',
					'order'            => $maximum ? 'DESC' : 'ASC',
					'no_found_rows'    => true,
					'cache_results'    => false,
					'suppress_filters' => false,
					'vwv_privacy_scan' => $marker,
				)
			);
			if ( '' !== $wpdb->last_error || ! is_array( $query->posts ) || count( $query->posts ) > ( $maximum ? 1 : 100 ) ) {
				return self::vwv_error( 'privacy_query' );
			}
			$ids = array();
			foreach ( $query->posts as $raw ) {
				$id = is_int( $raw ) ? $raw : ( is_string( $raw ) && ctype_digit( $raw ) && strlen( $raw ) < strlen( (string) PHP_INT_MAX ) ? (int) $raw : 0 );
				if ( $id <= $cursor || $id > $high || in_array( $id, $ids, true ) || ( ! $maximum && $ids && $id <= end( $ids ) ) ) {
					return self::vwv_error( 'privacy_query' );
				}
				$ids[] = $id;
			}
			return $ids;
		} finally {
			remove_filter( 'posts_where', $where, 10 );
		}
	}

	/**
	 * Acquires the non-expiring worker claim and validates page sequencing.
	 *
	 * @since 1.0.0
	 * @param array $context Verified invocation binding.
	 * @param int   $page Requested page, or zero for the next retention batch.
	 * @param int   $high Current initial maximum event ID.
	 * @return array|WP_Error Claim, current run and actual page.
	 */
	private static function vwv_privacy_claim( array $context, int $page, int $high ) {
		$lease  = hash( 'sha256', random_bytes( 32 ) );
		$now    = time();
		$result = self::vwv_privacy_change(
			static function ( $work ) use ( $context, $page, $high, $lease, $now ) {
				if ( null !== $work['lease'] ) {
					return self::vwv_error( 'privacy_busy' );
				}
				$key = $context['key'];
				$run = $work['runs'][ $key ] ?? null;
				if ( $run && ( $run['binding'] !== $context['binding'] || $run['mode'] !== $context['mode'] ) ) {
					return self::vwv_error( 'privacy_request' );
				}
				$restart = $run && 0 === $page && $run['done'];
				if ( null === $run || $restart ) {
					if ( $page > 1 ) {
						return self::vwv_error( 'privacy_page' );
					}
					if ( count( $work['runs'] ) >= 8 && ! isset( $work['runs'][ $key ] ) ) {
						return self::vwv_error( 'privacy_capacity' );
					}
					$run = array(
						'mode'    => $context['mode'],
						'binding' => $context['binding'],
						'cursor'  => 0,
						'high'    => $high,
						'page'    => 0,
						'epoch'   => $work['epoch'],
						'cutoff'  => $context['cutoff'],
						'days'    => $context['days'],
						'done'    => false,
						'pending' => null,
						'receipt' => null,
					);
				}
				$actual = 0 === $page ? $run['page'] + 1 : $page;
				if ( $run['days'] !== $context['days'] || ( 'export' === $context['mode'] && $run['epoch'] !== $work['epoch'] ) || ( $actual !== $run['page'] + 1 && $actual !== $run['page'] ) || ( $run['done'] && $actual !== $run['page'] ) || ( $run['pending'] && $actual !== $run['pending']['page'] ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
				if ( 'export' !== $context['mode'] ) {
					++$work['epoch'];
				}
				$work['runs'][ $key ] = $run;
				$work['lease']        = array(
					'id'      => $lease,
					'run'     => $key,
					'started' => $now,
				);
				return $work;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$run = $result['reports']['privacy_work']['runs'][ $context['key'] ];
		return array(
			'lease' => $lease,
			'run'   => $run,
			'page'  => 0 === $page ? $run['page'] + 1 : $page,
		);
	}

	/**
	 * Persists a prepared or completed batch while fencing stale workers.
	 *
	 * @since 1.0.0
	 * @param string     $lease Current worker identity.
	 * @param array|null $run Optional. Updated run, or null to release only.
	 * @param bool       $release Optional. Release claim after a known boundary. Default false.
	 * @return array|WP_Error Accepted state, or explicit uncertain-work failure.
	 */
	private static function vwv_privacy_commit( string $lease, ?array $run = null, bool $release = false ) {
		return self::vwv_privacy_change(
			static function ( $work ) use ( $lease, $run, $release ) {
				if ( null === $work['lease'] || ! hash_equals( $work['lease']['id'], $lease ) ) {
					return self::vwv_error( 'privacy_stale' );
				}
				if ( null !== $run ) {
					$work['runs'][ $work['lease']['run'] ] = $run;
				}
				if ( $release ) {
					$work['lease'] = null;
				}
				return $work;
			}
		);
	}

	/**
	 * Reads a unique current event and a non-reversible retry fingerprint.
	 *
	 * @since 1.0.0
	 * @param int $id Owned event ID.
	 * @return array|WP_Error Current minimized row, raw value, author and fingerprint.
	 */
	private static function vwv_privacy_event( int $id ) {
		wp_cache_delete( $id, 'post_meta' );
		clean_post_cache( $id );
		$values = get_post_meta( $id, '_vwv_event', false );
		if ( 'vwv_event' !== get_post_type( $id ) || 'private' !== get_post_status( $id ) || ! is_array( $values ) || 1 !== count( $values ) || ! isset( $values[0] ) || ! is_array( $values[0] ) ) {
			return self::vwv_error( 'privacy_event' );
		}
		$row = self::vwv_row( $id );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$author = (int) get_post_field( 'post_author', $id );
		$json   = wp_json_encode( array( $values[0], $author ) );
		if ( ! is_string( $json ) || strlen( $json ) > 16384 ) {
			return self::vwv_error( 'privacy_event' );
		}
		return array(
			'row'    => $row,
			'raw'    => $values[0],
			'author' => $author,
			'hash'   => hash_hmac( 'sha256', $json, wp_salt( 'auth' ) ),
		);
	}

	/**
	 * Builds the existing minimized native exporter item without extra identifiers.
	 *
	 * @since 1.0.0
	 * @param int   $id Event ID.
	 * @param array $row Validated minimized event.
	 * @param int   $subject Registered subject ID, zero when not associated.
	 * @return array|null Native exporter item, or no association.
	 */
	private static function vwv_privacy_item( int $id, array $row, int $subject ) {
		if ( 0 === $subject || ( $subject !== $row['actor'] && $subject !== $row['recipient'] ) ) {
			return null;
		}
		$data = array();
		foreach ( array( 'time', 'file', 'version', 'outcome', 'reason', 'bytes', 'method', 'delivery' ) as $key ) {
			$data[] = array(
				'name'  => $key,
				'value' => 'time' === $key ? gmdate( 'Y-m-d\TH:i:s\Z', $row[ $key ] ) : (string) $row[ $key ],
			);
		}
		if ( $row['actor'] === $subject ) {
			foreach ( array( 'ip', 'browser', 'referrer' ) as $key ) {
				$data[] = array(
					'name'  => $key,
					'value' => $row[ $key ],
				);
			}
		}
		return array(
			'group_id'    => 'vwv-activity',
			'group_label' => __( 'Protected file activity', 'vaultweave' ),
			'item_id'     => 'vwv-event-' . $id,
			'data'        => $data,
		);
	}

	/**
	 * Erases one subject from a freshly read event using strict previous-value CAS.
	 *
	 * @since 1.0.0
	 * @param int   $id Fixed owned event ID.
	 * @param array $event Fresh validated event.
	 * @param int   $subject Current subject ID.
	 * @return bool|WP_Error Whether identifiers were removed, or retryable failure.
	 */
	private static function vwv_privacy_erase_event( int $id, array $event, int $subject ) {
		if ( 0 === $subject ) {
			return false;
		}
		$data      = $event['raw'];
		$next      = $data;
		$actor     = $event['row']['actor'] === $subject;
		$recipient = $event['row']['recipient'] === $subject;
		if ( $actor ) {
			$next['actor']      = 0;
			$next['actor_kind'] = 'erased';
			foreach ( array( 'ip', 'browser', 'referrer', 'request_id' ) as $field ) {
				unset( $next[ $field ] );
			}
		}
		if ( $recipient ) {
			$next['recipient']      = 0;
			$next['recipient_kind'] = 'erased';
		}
		if ( $actor || $recipient ) {
			$next['link'] = 0;
		}
		if ( $next !== $data ) {
			$saved = VWV_Store::vwv_compare_metadata( $id, '_vwv_event', $next, $data );
			if ( ! $saved ) {
				return self::vwv_error( 'privacy_retry' );
			}
		}
		if ( $event['author'] === $subject ) {
			$updated = wp_update_post(
				array(
					'ID'          => $id,
					'post_author' => 0,
				),
				true
			);
			if ( is_wp_error( $updated ) || $updated !== $id ) {
				return self::vwv_error( 'privacy_retry' );
			}
		}
		$check = self::vwv_privacy_event( $id );
		if ( is_wp_error( $check ) || $check['raw'] !== $next || ( $event['author'] === $subject && 0 !== $check['author'] ) ) {
			return self::vwv_error( 'privacy_retry' );
		}
		return $next !== $data || $event['author'] === $subject;
	}

	/**
	 * Reads bounded saved definitions and an exact non-reversible fingerprint.
	 *
	 * @since 1.0.0
	 * @param array $context Current owned privacy context.
	 * @return array|WP_Error Runtime-only snapshot and fingerprint, or failure.
	 */
	private static function vwv_privacy_collection_snapshot( array $context ) {
		$state = array();
		if ( $context['subject'] > 0 ) {
			if ( ! class_exists( 'VWV_Semantic' ) ) {
				return self::vwv_error( 'privacy_dependency' );
			}
			$state = VWV_Semantic::vwv_privacy_collections( $context['subject'] );
			if ( is_wp_error( $state ) ) {
				return $state;
			}
		}
		$json = wp_json_encode( $state );
		if ( ! is_string( $json ) || strlen( $json ) > 4194304 ) {
			return self::vwv_error( 'privacy_state' );
		}
		return array(
			'state' => $state,
			'hash'  => hash_hmac( 'sha256', $json, wp_salt( 'auth' ) ),
		);
	}

	/**
	 * Exports saved queries without opening files, executing queries or calling AI.
	 *
	 * @since 1.0.0
	 * @param array $state Exact subject-owned validated collection state.
	 * @return array Stable string-keyed native privacy items.
	 */
	private static function vwv_privacy_collection_items( array $state ) {
		$data = array();
		foreach ( $state['items'] ?? array() as $key => $item ) {
			$data[ 'vwv-semantic:' . $key ] = array(
				'group_id'    => 'vwv-semantic-collections',
				'group_label' => __( 'Saved file collections', 'vaultweave' ),
				'item_id'     => 'vwv-collection-' . $key,
				'data'        => array(
					array(
						'name'  => __( 'Name', 'vaultweave' ),
						'value' => $item['name'],
					),
					array(
						'name'  => __( 'Saved question', 'vaultweave' ),
						'value' => $item['question'],
					),
					array(
						'name'  => __( 'Source file IDs', 'vaultweave' ),
						'value' => implode( ', ', array_map( 'strval', $item['ids'] ) ),
					),
					array(
						'name'  => __( 'Minimum similarity', 'vaultweave' ),
						'value' => (string) $item['threshold'],
					),
				),
			);
		}
		return $data;
	}

	/**
	 * Fingerprints one exact value without persisting a second personal payload.
	 *
	 * @since 1.0.0
	 * @param mixed $value Current native value, or null for an absent leaf.
	 * @return string Non-reversible keyed fingerprint.
	 */
	private static function vwv_privacy_account_hash( $value ): string {
		return hash_hmac( 'sha256', (string) wp_json_encode( $value ), wp_salt( 'auth' ) );
	}

	/**
	 * Projects only one account's notice inventory into the existing privacy plan.
	 *
	 * Suppression fingerprints record presence because genuine page claims advance
	 * the monotonic privacy epoch. The actual floor remains validated and exported.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @param int   $subject Genuine registered privacy subject.
	 * @return array|WP_Error Runtime-only subject leaf or invalid namespace.
	 */
	private static function vwv_privacy_notice_record( array $state, int $subject ) {
		if ( $subject < 1 || ! is_callable( array( 'VWV_Workflows', 'vwv_notice_inventory' ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$inventory = VWV_Workflows::vwv_notice_inventory( $state, $subject );
		if ( is_wp_error( $inventory ) ) {
			return $inventory;
		}
		$raw           = $inventory;
		$raw['erased'] = null !== $inventory['erased'];
		$public_rows   = array();
		foreach ( $inventory['rows'] as $key => $row ) {
			$public_rows[ $key ] = array_intersect_key( $row, array_flip( array( 'key', 'kind', 'file', 'time', 'user', 'fact', 'generation', 'mailed' ) ) );
		}
		return array(
			'kind'     => 'notice',
			'path'     => array( 'workflows', 'notices', $subject ),
			'raw'      => $raw,
			'next'     => array(
				'rows'   => array(),
				'facts'  => array(),
				'rate'   => null,
				'erased' => true,
			),
			'fields'   => array(
				'Notices'                  => $public_rows,
				'Notice associations'      => $inventory['facts'],
				'Notice rate'              => $inventory['rate'],
				'Notice suppression epoch' => $inventory['erased'],
			),
			'retained' => true,
		);
	}

	/**
	 * Prepares a typed subject leaf and a valid, deterministic privacy transition.
	 *
	 * @since 1.0.0
	 * @param string $kind Fixed native personal record kind.
	 * @param mixed  $key Native locator, never a credential.
	 * @param array  $value Exact current record.
	 * @param array  $context Genuine native privacy context.
	 * @param int    $now Frozen preparation time for revocation evidence.
	 * @return array|WP_Error Runtime-only native record, or corrupt-data failure.
	 */
	private static function vwv_privacy_account_record( string $kind, $key, array $value, array $context, int $now ) {
		if ( in_array( $kind, array( 'audiencesession', 'audiencecookie', 'audienceoauth' ), true ) ) {
			return self::vwv_audience_ui_record( $kind, $key, $value );
		}
		if ( in_array( $kind, array( 'audience', 'socialtx', 'socialreceipt' ), true ) ) {
			return self::vwv_audience_record( $kind, $key, $value, $context );
		}
		$next     = $value;
		$retained = true;
		$fields   = array();
		$path     = array();
		switch ( $kind ) {
			case 'reader':
				$path = array( 'reader', 'users', $context['subject'] );
				if ( array_diff( array_keys( $value ), array( 'favorites', 'seen', 'dismissed' ) ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				foreach ( array(
					'favorites' => 200,
					'seen'      => 500,
					'dismissed' => 200,
				) as $field => $limit ) {
					if ( ! is_array( $value[ $field ] ?? null ) || count( $value[ $field ] ) > $limit ) {
						return self::vwv_error( 'privacy_state' );
					}
					foreach ( $value[ $field ] as $id => $number ) {
						$valid = 'dismissed' === $field ? is_string( $id ) && preg_match( '/^[a-f0-9]{32,128}$/D', $id ) : is_int( $id ) && $id > 0;
						if ( ! $valid || ! is_int( $number ) || $number < 1 ) {
							return self::vwv_error( 'privacy_state' );
						}
					}
					$fields[ $field ] = wp_json_encode( $value[ $field ] );
					$next[ $field ]   = array();
				}
				$retained = false;
				break;
			case 'key':
				if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{32}$/D', $key ) || ! is_string( $value['label'] ?? null ) || strlen( $value['label'] ) > 100 || ! is_bool( $value['revoked'] ?? null ) || ! is_int( $value['revoked_at'] ?? null ) || ! is_array( $value['scopes'] ?? null ) || ! is_array( $value['files'] ?? null ) || ! is_int( $value['created'] ?? null ) || ! is_int( $value['expires'] ?? null ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$path               = array( 'operators', 'keys', $key );
				$fields             = array_intersect_key( $value, array_flip( array( 'label', 'scopes', 'files', 'created', 'expires', 'revoked', 'revoked_at' ) ) );
				$next['label']      = '';
				$next['revoked']    = true;
				$next['revoked_at'] = $value['revoked'] ? $value['revoked_at'] : $now;
				break;
			case 'audit':
				if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_string( $value['operation'] ?? null ) || ! is_int( $value['file'] ?? null ) || ! is_int( $value['time'] ?? null ) || ! in_array( $value['outcome'] ?? null, array( 'pending', 'completed', 'failed_or_uncertain', 'authorization_changed' ), true ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$path   = array( 'operators', 'audit', $key );
				$fields = array_intersect_key( $value, array_flip( array( 'operation', 'file', 'time', 'outcome' ) ) );
				break;
			case 'usage':
				foreach ( array( 'started', 'read', 'write', 'email' ) as $field ) {
					if ( ! is_int( $value[ $field ] ?? null ) || $value[ $field ] < 0 ) {
						return self::vwv_error( 'privacy_state' );
					}
					$fields[ $field ] = $value[ $field ];
				}
				$path = array( 'operators', 'usage', $context['subject'] );
				break;
			case 'subscription':
				if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_string( $value['email'] ?? null ) || ! in_array( $value['status'] ?? null, array( 'pending', 'active', 'unsubscribed' ), true ) || ! in_array( $value['kind'] ?? null, array( 'file', 'category' ), true ) || ! is_int( $value['target'] ?? null ) || ! in_array( $value['frequency'] ?? null, array( 'daily', 'weekly' ), true ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$path           = array( 'workflows', 'subscriptions', $key );
				$fields         = array_intersect_key( $value, array_flip( array( 'kind', 'target', 'frequency', 'email', 'status', 'cursor', 'next_due' ) ) );
				$next['status'] = 'unsubscribed';
				$next['email']  = '';
				break;
			case 'challenge':
			case 'proof':
				if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{32,64}$/D', $key ) || ! is_string( $value['kind'] ?? null ) || ! is_int( $value['file'] ?? null ) || ! is_string( $value['email'] ?? null ) || ! is_int( $value['expires'] ?? null ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$path   = array( 'workflows', 'challenge' === $kind ? 'challenges' : 'proofs', $key );
				$fields = array_intersect_key( $value, array_flip( array( 'kind', 'file', 'email', 'expires', 'accepted', 'verified', 'approved', 'declined', 'attempts', 'resends' ) ) );
				if ( 'proof' === $kind ) {
					$next     = null;
					$retained = false;
				} else {
					$next['expires']  = 0;
					$next['declined'] = true;
					$next['approved'] = false;
					$next['verified'] = false;
					$next['email']    = '';
					$next['session']  = '';
					$next['hash']     = str_repeat( '0', 64 );
				}
				break;
			case 'factor':
				$path     = array( 'workflows', 'factors', $context['subject'] );
				$fields   = array(
					'Enrolled'           => isset( $value['seed'] ),
					'Pending enrollment' => isset( $value['pending'] ),
					'attempts'           => $value['attempts'] ?? 0,
				);
				$next     = null;
				$retained = false;
				break;
			case 'grant':
				if ( ! is_int( $key ) || $key < 1 || ! is_int( $value['file'] ?? null ) || ! is_int( $value['user'] ?? null ) || $value['user'] < 0 || ! in_array( $value['mode'] ?? null, array( 'recipient', 'bearer' ), true ) || ! is_bool( $value['revoked'] ?? null ) || ! is_int( $value['expires'] ?? null ) || ! is_int( $value['starts'] ?? null ) || ! is_int( $value['max_uses'] ?? null ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$path            = array( 'grants', $key );
				$fields          = array_intersect_key( $value, array_flip( array( 'file', 'mode', 'created', 'starts', 'expires', 'max_uses', 'revoked' ) ) );
				$next['revoked'] = true;
				if ( 'disabled' === ( $next['lifecycle'] ?? '' ) ) {
					unset( $next['lifecycle'] );
				}
				break;
			case 'demo':
				$inventory = is_string( $key ) ? VWV_Demos::vwv_privacy_inventory(
					array(
						'demos' => array(
							'schema' => 1,
							'rows'   => array( $key => $value ),
						),
					),
					$context['subject']
				) : self::vwv_error( 'privacy_state' );
				if ( is_wp_error( $inventory ) || ! isset( $inventory[ $key ] ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$path            = array( 'demos', 'rows', $key );
				$fields          = array(
					'Example'                 => VWV_Demos::vwv_catalog()[ $key ]['title'],
					'File'                    => $value['file'],
					'Status'                  => $value['status'],
					'Session binding present' => str_repeat( '0', 64 ) !== $value['session'],
					'Retained recovery data'  => 'Signed example ownership and operation records are retained to preserve existing files and prevent duplicate or uncertain recovery actions.',
				);
				$next['session'] = str_repeat( '0', 64 );
				break;
			case 'setup':
				$path   = array( 'operator_ui', 'webhooks', $key, 'config' );
				$fields = array(
					'Provider'     => $key,
					'Enabled'      => $value['enabled'] ?? false,
					'Relationship' => 'Configured webhook subject',
				);
				break;
			default:
				return self::vwv_error( 'privacy_state' );
		}
		$json = wp_json_encode( array( $value, $next, $fields ) );
		if ( ! is_string( $json ) || strlen( $json ) > 262144 ) {
			return self::vwv_error( 'privacy_capacity' );
		}
		return array(
			'kind'     => $kind,
			'path'     => $path,
			'raw'      => $value,
			'next'     => $next,
			'fields'   => $fields,
			'retained' => $retained,
		);
	}

	/**
	 * Reads bounded current personal leaves without opening files or credentials.
	 *
	 * @since 1.0.0
	 * @param array $context Genuine subject/email context.
	 * @param array $state Actual current Admission state.
	 * @param int   $now Frozen preparation time.
	 * @return array|WP_Error Sorted runtime-only records.
	 */
	private static function vwv_privacy_account_snapshot( array $context, array $state, int $now ) {
		$rows    = array();
		$subject = $context['subject'];
		if ( $subject > 0 && is_array( $state['workflows'] ?? null ) && array_key_exists( 'notices', $state['workflows'] ) ) {
			$rows[ 'notice:' . $subject ] = self::vwv_privacy_notice_record( $state, $subject );
		}
		foreach ( array( 'reader', 'operators', 'workflows', 'operator_ui' ) as $namespace ) {
			if ( array_key_exists( $namespace, $state ) && ! is_array( $state[ $namespace ] ) ) {
				return self::vwv_error( 'privacy_state' );
			}
		}
		if ( isset( $state['operators'] ) && ( 1 !== ( $state['operators']['schema'] ?? null ) || ! isset( $state['operators']['keys'], $state['operators']['usage'], $state['operators']['audit'] ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		if ( isset( $state['reader'] ) && ( ! is_array( $state['reader'] ) || ! is_array( $state['reader']['users'] ?? null ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( array(
			'reader' => array( 'reader', 'users' ),
			'usage'  => array( 'operators', 'usage' ),
			'factor' => array( 'workflows', 'factors' ),
		) as $kind => $path ) {
			$map = $state[ $path[0] ][ $path[1] ] ?? array();
			if ( ! is_array( $map ) || count( $map ) > 10000 ) {
				return self::vwv_error( 'privacy_state' );
			}
			if ( $subject > 0 && array_key_exists( $subject, $map ) ) {
				if ( ! is_array( $map[ $subject ] ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$rows[ $kind . ':' . $subject ] = self::vwv_privacy_account_record( $kind, $subject, $map[ $subject ], $context, $now );
			}
		}
		foreach ( array(
			'key'          => array( 'operators', 'keys' ),
			'audit'        => array( 'operators', 'audit' ),
			'subscription' => array( 'workflows', 'subscriptions' ),
			'challenge'    => array( 'workflows', 'challenges' ),
			'proof'        => array( 'workflows', 'proofs' ),
			'grant'        => array( 'grants' ),
		) as $kind => $path ) {
			$map = 1 === count( $path ) ? ( $state[ $path[0] ] ?? array() ) : ( $state[ $path[0] ][ $path[1] ] ?? array() );
			if ( ! is_array( $map ) || count( $map ) > 10000 ) {
				return self::vwv_error( 'privacy_capacity' );
			}
			foreach ( $map as $key => $value ) {
				if ( ! is_array( $value ) || ! is_int( $value['user'] ?? null ) || $value['user'] < 0 ) {
					return self::vwv_error( 'privacy_state' );
				}
				$email_match = 0 === $value['user'] && in_array( $kind, array( 'subscription', 'challenge', 'proof' ), true ) && is_string( $value['email'] ?? null ) && '' !== $context['email'] && strtolower( $value['email'] ) === $context['email'];
				if ( ( $subject > 0 && $value['user'] === $subject ) || $email_match ) {
					$rows[ $kind . ':' . $key ] = self::vwv_privacy_account_record( $kind, $key, $value, $context, $now );
				}
			}
		}
		foreach ( $state['grants'] ?? array() as $key => $value ) {
			if ( 0 !== ( $value['user'] ?? null ) || 'bearer' !== ( $value['mode'] ?? null ) || ! is_string( $value['access']['challenge'] ?? null ) ) {
				continue;
			}
			$challenge = $rows[ 'challenge:' . $value['access']['challenge'] ] ?? null;
			if ( is_array( $challenge ) && 0 === $challenge['raw']['user'] && ( $value['file'] ?? null ) === $challenge['raw']['file'] ) {
				$rows[ 'grant:' . $key ] = self::vwv_privacy_account_record( 'grant', $key, $value, $context, $now );
			}
		}
		$webhooks = $state['operator_ui']['webhooks'] ?? array();
		if ( ! is_array( $webhooks ) || count( $webhooks ) > 3 ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $webhooks as $provider => $value ) {
			if ( ! is_array( $value ) || ! is_array( $value['config'] ?? null ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			if ( $subject > 0 && ( $value['config']['subject'] ?? null ) === $subject ) {
				$rows[ 'setup:' . $provider ] = self::vwv_privacy_account_record( 'setup', $provider, $value['config'], $context, $now );
			}
		}
		if ( array_key_exists( 'demos', $state ) ) {
			$inventory = VWV_Demos::vwv_privacy_inventory( $state, $subject );
			if ( is_wp_error( $inventory ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			if ( $subject > 0 ) {
				foreach ( $inventory as $key => $value ) {
					$rows[ 'demo:' . $key ] = self::vwv_privacy_account_record( 'demo', $key, $value, $context, $now );
				}
			}
		}
		$forms_rows = array();
		if ( array_key_exists( 'forms', $state ) ) {
			$subjects = self::vwv_privacy_forms_subjects( $context, $state );
			if ( is_wp_error( $subjects ) ) {
				return $subjects;
			}
			foreach ( $subjects as $forms_subject ) {
				$forms_rows[ 'forms:' . $forms_subject ] = self::vwv_privacy_forms_record( $state, $forms_subject );
				if ( is_wp_error( $forms_rows[ 'forms:' . $forms_subject ] ) ) {
					return $forms_rows[ 'forms:' . $forms_subject ];
				}
			}
			$grants = self::vwv_privacy_forms_grants( $state, $context, $now );
			if ( is_wp_error( $grants ) ) {
				return $grants;
			}
			$rows = array_replace( $rows, $grants );
		}
		$audience_rows = self::vwv_audience_records( $context, $state, $now );
		if ( is_wp_error( $audience_rows ) ) {
			return $audience_rows;
		}
		$rows     = array_replace( $rows, $audience_rows );
		$metadata = self::vwv_audience_ui_records( $context, $state, $rows );
		if ( is_wp_error( $metadata ) ) {
			return $metadata;
		}
		$rows = array_replace( $rows, $metadata );
		foreach ( $rows as $row ) {
			if ( is_wp_error( $row ) ) {
				return $row;
			}
		}
		$json = wp_json_encode( array_merge( $rows, $forms_rows ) );
		if ( count( $rows ) + count( $forms_rows ) > 10000 || ! is_string( $json ) || strlen( $json ) > 4194304 ) {
			return self::vwv_error( 'privacy_capacity' );
		}
		ksort( $rows, SORT_STRING );
		return array_merge( $rows, $forms_rows );
	}

	/**
	 * Builds a stable native personal item from an explicit safe field allowlist.
	 *
	 * @since 1.0.0
	 * @param string $key Stable opaque locator.
	 * @param array  $record Current validated runtime-only record.
	 * @return array Native item without authentication or request secrets.
	 */
	private static function vwv_privacy_account_item( string $key, array $record ): array {
		$data = array();
		foreach ( $record['fields'] as $name => $value ) {
			$data[] = array(
				'name'  => (string) $name,
				'value' => is_array( $value ) || is_bool( $value ) ? wp_json_encode( $value ) : (string) $value,
			);
		}
		return array(
			'group_id'    => 'vwv-personal-services',
			'group_label' => __( 'Reader preferences and private access', 'vaultweave' ),
			'item_id'     => 'vwv-personal-' . hash( 'sha256', $key ),
			'data'        => $data,
		);
	}

	/**
	 * Rejects new/changed leaves while recognizing only exact planned redactions.
	 *
	 * @since 1.0.0
	 * @param array $context Genuine privacy context.
	 * @param array $plan Durable locator/fingerprint plan without personal payloads.
	 * @param array $state Current Admission state.
	 * @param int   $offset First locator in the current native page.
	 * @return array|WP_Error Current sorted records, or explicit restart.
	 */
	private static function vwv_privacy_account_check( array $context, array $plan, array $state, int $offset ) {
		$rows = self::vwv_privacy_account_snapshot( $context, $state, $plan['time'] );
		if ( is_wp_error( $rows ) ) {
			return $rows;
		}
		if ( array_diff( array_keys( $rows ), array_keys( $plan['records'] ) ) ) {
			return self::vwv_error( 'privacy_restart' );
		}
		$index = 0;
		foreach ( $plan['records'] as $key => $record ) {
			$value = $state;
			if ( str_starts_with( $key, 'audiencesession:' ) || str_starts_with( $key, 'audiencecookie:' ) || str_starts_with( $key, 'audienceoauth:' ) ) {
				$metadata = self::vwv_audience_ui_planned( $key, $record, $state );
				if ( is_wp_error( $metadata ) ) {
					return $metadata;
				}
				if ( null !== $metadata ) {
					$rows[ $key ] = $metadata;
				}
			}
			if ( str_starts_with( $key, 'socialidentity:' ) ) {
				$aggregate = self::vwv_social_record( $state, $context, substr( $key, 15 ), $plan['time'] );
				if ( is_wp_error( $aggregate ) ) {
					return $aggregate;
				}
				$rows[ $key ] = $aggregate;
				$value        = $aggregate['raw'];
			} elseif ( 'notice:' . $context['subject'] === $key || str_starts_with( $key, 'forms:' ) ) {
				if ( str_starts_with( $key, 'forms:' ) && ! isset( $rows[ $key ] ) ) {
					$subject = substr( $key, 6 );
					$owned   = self::vwv_privacy_forms_claim( $state, $context, $subject, $record, $plan['time'], $state['reports']['privacy_work']['lease']['id'] ?? '' );
					$leaf    = is_wp_error( $owned ) ? $owned : self::vwv_privacy_forms_record( $state, $subject );
					if ( is_wp_error( $leaf ) || ! $leaf['raw']['floor'] || $leaf['raw']['contexts'] || $leaf['raw']['receipts'] || ! hash_equals( $record['after'], self::vwv_privacy_account_hash( $leaf['raw'] ) ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
					$rows[ $key ] = $leaf;
				}
				$value = $rows[ $key ]['raw'] ?? null;
			} else {
				foreach ( $record['path'] as $part ) {
					$value = is_array( $value ) && array_key_exists( $part, $value ) ? $value[ $part ] : null;
				}
			}
			$hash  = self::vwv_privacy_account_hash( $value );
			$erase = 'erase' === $context['mode'];
			$valid = $erase && $index < $offset ? hash_equals( $record['after'], $hash ) : hash_equals( $record['before'], $hash );
			if ( $erase && $index >= $offset && $index < $offset + 100 ) {
				$valid = $valid || hash_equals( $record['after'], $hash );
			}
			if ( ! $valid ) {
				return self::vwv_error( 'privacy_restart' );
			}
			++$index;
		}
		return $rows;
	}

	/**
	 * Applies at most 100 exact current subject leaves inside pure Admission CAS.
	 *
	 * @since 1.0.0
	 * @param array  $context Current genuine privacy context.
	 * @param array  $plan Prepared locator/fingerprint plan.
	 * @param int    $offset Current page's first locator.
	 * @param string $lease Exact owned nonexpiring privacy claim.
	 * @return array|WP_Error Actual state after bounded redaction/revocation.
	 */
	private static function vwv_privacy_account_erase( array $context, array $plan, int $offset, string $lease ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $context, $plan, $offset, $lease ) {
				$work = self::vwv_privacy_work( $state );
				if ( is_wp_error( $work ) || null === $work['lease'] || $work['lease']['id'] !== $lease || $work['lease']['run'] !== $context['key'] ) {
					return self::vwv_error( 'privacy_stale' );
				}
				foreach ( array_keys( $plan['records'] ) as $locator ) {
					if ( ( str_starts_with( $locator, 'audiencesession:' ) || str_starts_with( $locator, 'audiencecookie:' ) || str_starts_with( $locator, 'audienceoauth:' ) ) && ( $work['runs'][ $context['key'] ]['account'] ?? null ) !== $plan ) {
						return self::vwv_error( 'privacy_stale' );
					}
				}
				$rows = self::vwv_privacy_account_check( $context, $plan, $state, $offset );
				if ( is_wp_error( $rows ) ) {
					return $rows;
				}
				foreach ( array_slice( $plan['records'], $offset, 100, true ) as $key => $record ) {
					if ( str_starts_with( $key, 'socialidentity:' ) ) {
						$next = self::vwv_social_erase( $state, $context, substr( $key, 15 ), $record, $plan['time'] );
						if ( is_wp_error( $next ) ) {
							return $next;
						}
						$state = $next;
						continue;
					}
					if ( str_starts_with( $key, 'forms:' ) ) {
						$next = self::vwv_privacy_forms_erase( $state, $context, substr( $key, 6 ), $lease, $record, $plan['time'] );
						if ( is_wp_error( $next ) ) {
							return $next;
						}
						$state = $next;
						continue;
					}
					if ( 'notice:' . $context['subject'] === $key ) {
						$current = $rows[ $key ]['raw'] ?? null;
						$hash    = self::vwv_privacy_account_hash( $current );
						if ( ! hash_equals( $record['before'], $hash ) && ! hash_equals( $record['after'], $hash ) ) {
							return self::vwv_error( 'privacy_restart' );
						}
						$next = VWV_Workflows::vwv_notice_erase( $state, $context['subject'] );
						if ( is_wp_error( $next ) ) {
							return $next;
						}
						$leaf = self::vwv_privacy_notice_record( $next, $context['subject'] );
						if ( is_wp_error( $leaf ) || ! hash_equals( $record['after'], self::vwv_privacy_account_hash( $leaf['raw'] ) ) ) {
							return self::vwv_error( 'privacy_restart' );
						}
						++$next['reports']['privacy_work']['epoch'];
						$state = $next;
						continue;
					}
					$value = &$state;
					$path  = $record['path'];
					$last  = array_pop( $path );
					foreach ( $path as $part ) {
						if ( ! is_array( $value ) || ! array_key_exists( $part, $value ) ) {
							return self::vwv_error( 'privacy_restart' );
						}
						$value = &$value[ $part ];
					}
					$current = $value[ $last ] ?? null;
					if ( hash_equals( $record['after'], self::vwv_privacy_account_hash( $current ) ) ) {
						unset( $value );
						continue;
					}
					if ( ! isset( $rows[ $key ] ) || ! hash_equals( $record['before'], self::vwv_privacy_account_hash( $current ) ) || ! hash_equals( $record['after'], self::vwv_privacy_account_hash( $rows[ $key ]['next'] ) ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
					if ( null === $rows[ $key ]['next'] ) {
						unset( $value[ $last ] );
					} else {
						$value[ $last ] = $rows[ $key ]['next'];
					}
					unset( $value );
				}
				return $state;
			}
		);
	}

	/**
	 * Reads exact private request data without exporting its secrets or other users.
	 *
	 * @since 1.0.0
	 * @param int $id Fixed current private request ID.
	 * @return array|WP_Error Current request snapshot and keyed fingerprint.
	 */
	private static function vwv_privacy_request( int $id ) {
		clean_post_cache( $id );
		wp_cache_delete( $id, 'post_meta' );
		$post = get_post( $id );
		$rows = get_post_meta( $id, '_vwv_access', false );
		$raw  = is_array( $rows ) && 1 === count( $rows ) ? $rows[0] : null;
		if ( ! $post || 'vwv_request' !== $post->post_type || 'private' !== $post->post_status || ! is_array( $raw ) || 1 !== ( $raw['schema'] ?? null ) || ! is_int( $raw['revision'] ?? null ) || $raw['revision'] < 1 || $raw['revision'] >= PHP_INT_MAX - 1 || ! in_array( $raw['kind'] ?? null, array( 'intake', 'access' ), true ) || ! in_array( $raw['status'] ?? null, array( 'open', 'closed' ), true ) || ! is_int( $raw['recipient'] ?? null ) || $raw['recipient'] < 0 || ! is_int( $raw['deadline'] ?? null ) || ! is_array( $raw['comments'] ?? null ) || count( $raw['comments'] ) > 100 || ! is_array( $raw['effects'] ?? null ) || count( $raw['effects'] ) > 20 ) {
			return self::vwv_error( 'privacy_request' );
		}
		foreach ( $raw['comments'] as $comment ) {
			if ( ! is_array( $comment ) || ! is_int( $comment['user'] ?? null ) || $comment['user'] < 0 || ! is_int( $comment['time'] ?? null ) || ! is_string( $comment['text'] ?? null ) || strlen( $comment['text'] ) > 4000 ) {
				return self::vwv_error( 'privacy_request' );
			}
		}
		foreach ( $raw['effects'] as $effect ) {
			if ( ! is_array( $effect ) || ! is_int( $effect['actor'] ?? null ) || $effect['actor'] < 0 || ! in_array( $effect['status'] ?? null, array( 'pending', 'stored', 'issued', 'not_applied' ), true ) ) {
				return self::vwv_error( 'privacy_request' );
			}
		}
		$json = wp_json_encode( array( $raw, (int) $post->post_author, $post->post_title ) );
		if ( ! is_string( $json ) || strlen( $json ) > 262144 ) {
			return self::vwv_error( 'privacy_capacity' );
		}
		return array(
			'raw'   => $raw,
			'owner' => (int) $post->post_author,
			'hash'  => self::vwv_privacy_account_hash( $json ),
		);
	}

	/**
	 * Exports only the verified subject's request relationship and own comments.
	 *
	 * @since 1.0.0
	 * @param int   $id Exact private request.
	 * @param array $row Current validated snapshot.
	 * @param array $context Native subject and frozen challenge locator context.
	 * @return array|null Safe item, or no subject association.
	 */
	private static function vwv_privacy_request_item( int $id, array $row, array $context ): ?array {
		$raw     = $row['raw'];
		$subject = $context['subject'];
		$related = ( $subject > 0 && in_array( $subject, array( $row['owner'], $raw['recipient'] ), true ) ) || in_array( 'challenge:' . ( $raw['challenge'] ?? '' ), $context['account_keys'], true );
		$fields  = array();
		foreach ( $raw['comments'] as $index => $comment ) {
			if ( $subject > 0 && $comment['user'] === $subject ) {
				$related                               = true;
				$fields[ 'Comment ' . ( $index + 1 ) ] = $comment['text'];
			}
		}
		foreach ( $raw['effects'] as $effect ) {
			if ( $subject > 0 && $effect['actor'] === $subject ) {
				$related = true;
			}
		}
		if ( ! $related ) {
			return null;
		}
		$fields = array_merge( array_intersect_key( $raw, array_flip( array( 'kind', 'status', 'deadline', 'file' ) ) ), $fields );
		return self::vwv_privacy_account_item( 'request:' . $id, array( 'fields' => $fields ) );
	}

	/**
	 * Closes affected requests and clears own comments without breaking receipts.
	 *
	 * @since 1.0.0
	 * @param int   $id Exact private request.
	 * @param array $row Fresh validated previous snapshot.
	 * @param array $context Genuine current subject context.
	 * @return bool|WP_Error Actual changed state, or strict conflict.
	 */
	private static function vwv_privacy_request_erase( int $id, array $row, array $context ) {
		if ( null === self::vwv_privacy_request_item( $id, $row, $context ) ) {
			return false;
		}
		$next           = $row['raw'];
		$next['status'] = 'closed';
		foreach ( $next['comments'] as &$comment ) {
			if ( $context['subject'] > 0 && $comment['user'] === $context['subject'] ) {
				$comment['user'] = 0;
				$comment['text'] = '';
			}
		}
		unset( $comment );
		if ( $next === $row['raw'] ) {
			return false;
		}
		++$next['revision'];
		if ( ! VWV_Store::vwv_compare_metadata( $id, '_vwv_access', $next, $row['raw'] ) ) {
			return self::vwv_error( 'privacy_retry' );
		}
		$check = self::vwv_privacy_request( $id );
		return is_wp_error( $check ) || $check['raw'] !== $next || $check['owner'] !== $row['owner'] ? self::vwv_error( 'privacy_retry' ) : true;
	}

	/**
	 * Executes a bounded page with prepared IDs and a durable retry receipt.
	 *
	 * @since 1.0.0
	 * @param array $context Verified server-side invocation context.
	 * @param int   $page Native page, or zero for the next retention batch.
	 * @return array|WP_Error Native response or explicit interrupted/restart error.
	 */
	private static function vwv_privacy_execute( array $context, int $page ) {
		$maximum = self::vwv_privacy_ids( 0, PHP_INT_MAX - 2, true, 'retention' !== $context['mode'] );
		if ( is_wp_error( $maximum ) ) {
			return $maximum;
		}
		$claim = self::vwv_privacy_claim( $context, $page, $maximum[0] ?? 0 );
		if ( is_wp_error( $claim ) ) {
			return $claim;
		}
		$run                      = $claim['run'];
		$actual                   = $claim['page'];
		$export                   = 'export' === $context['mode'];
		$result                   = null;
		$hold                     = false;
		self::$vwv_privacy_active = array(
			'subject' => $context['subject'],
			'mode'    => $context['mode'],
			'binding' => $context['key'],
			'lease'   => $claim['lease'],
		);
		try {
			$collection = null;
			if ( 'retention' !== $context['mode'] ) {
				$collection = self::vwv_privacy_collection_snapshot( $context );
				if ( is_wp_error( $collection ) ) {
					return $collection;
				}
				if ( ! isset( $run['collections'] ) ) {
					if ( 0 !== $run['page'] || null !== $run['pending'] ) {
						return self::vwv_error( 'privacy_restart' );
					}
					$after = $collection['state'];
					if ( ! $export && ! empty( $after['items'] ) ) {
						if ( PHP_INT_MAX === $after['revision'] ) {
							return self::vwv_error( 'privacy_restart' );
						}
						$after['items'] = array();
						++$after['revision'];
					}
					$run['collections'] = array(
						'before' => $collection['hash'],
						'after'  => hash_hmac( 'sha256', wp_json_encode( $after ), wp_salt( 'auth' ) ),
					);
				}
				$expected = $export ? $run['collections']['before'] : $run['collections']['after'];
				if ( ! hash_equals( $expected, $collection['hash'] ) && ( $export || 1 !== $actual || ! hash_equals( $run['collections']['before'], $collection['hash'] ) ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
			}
			$account_rows = array();
			$offset       = ( $actual - 1 ) * 100;
			if ( 'retention' !== $context['mode'] ) {
				$state = VWV_Admission::vwv_read();
				if ( is_wp_error( $state ) ) {
					return $state;
				}
				if ( ! isset( $run['account'] ) ) {
					if ( 0 !== $run['page'] || null !== $run['pending'] ) {
						return self::vwv_error( 'privacy_restart' );
					}
					$now          = time();
					$account_rows = self::vwv_privacy_account_snapshot( $context, $state, $now );
					if ( is_wp_error( $account_rows ) ) {
						return $account_rows;
					}
					$run['account'] = array(
						'schema'  => 1,
						'time'    => $now,
						'records' => array(),
					);
					foreach ( $account_rows as $key => $record ) {
						$run['account']['records'][ $key ] = array(
							'path'     => $record['path'],
							'before'   => self::vwv_privacy_account_hash( $record['raw'] ),
							'after'    => self::vwv_privacy_account_hash( $record['next'] ),
							'retained' => $record['retained'],
						);
					}
					$prepared = self::vwv_privacy_commit( $claim['lease'], $run );
					if ( is_wp_error( $prepared ) ) {
						return $prepared;
					}
				}
				$account_rows = self::vwv_privacy_account_check( $context, $run['account'], $state, $offset );
				if ( is_wp_error( $account_rows ) ) {
					return $account_rows;
				}
				$context['account_keys'] = array_keys( $run['account']['records'] );
			}
			$replay = null !== $run['receipt'] && $actual === $run['receipt']['page'];
			$batch  = $replay ? $run['receipt'] : $run['pending'];
			if ( null === $batch ) {
				$ids = self::vwv_privacy_ids( $run['cursor'], $run['high'], false, 'retention' !== $context['mode'] );
				if ( is_wp_error( $ids ) ) {
					return $ids;
				}
				$batch = array(
					'page'    => $actual,
					'ids'     => $ids,
					'done'    => count( $ids ) < 100,
					'hashes'  => array(),
					'removed' => array(),
					'changed' => false,
				);
				if ( isset( $run['account'] ) ) {
					$batch['account_keys'] = array_keys( array_slice( $run['account']['records'], $offset, 100, true ) );
					$batch['account_done'] = $actual * 100 >= count( $run['account']['records'] );
					$batch['retained']     = false;
					$batch['done']         = $batch['done'] && $batch['account_done'];
				}
				$run['pending'] = $batch;
				$prepared       = self::vwv_privacy_commit( $claim['lease'], $run );
				if ( is_wp_error( $prepared ) ) {
					return $prepared;
				}
			}
			$data = array();
			if ( null !== $collection && 1 === $actual ) {
				if ( $export ) {
					$data = self::vwv_privacy_collection_items( $collection['state'] );
				} elseif ( ! hash_equals( $run['collections']['before'], $run['collections']['after'] ) ) {
					if ( hash_equals( $run['collections']['before'], $collection['hash'] ) ) {
						$cleared = VWV_Semantic::vwv_privacy_clear_collections( $context['subject'], $collection['state'] );
						if ( is_wp_error( $cleared ) ) {
							return $cleared;
						}
					}
					$check = self::vwv_privacy_collection_snapshot( $context );
					if ( is_wp_error( $check ) || ! hash_equals( $run['collections']['after'], $check['hash'] ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
					$batch['changed'] = true;
					if ( ! $replay ) {
						$run['pending'] = $batch;
						$progress       = self::vwv_privacy_commit( $claim['lease'], $run );
						if ( is_wp_error( $progress ) ) {
							return $progress;
						}
					}
				}
			}
			if ( isset( $run['account'] ) ) {
				if ( $export ) {
					foreach ( $batch['account_keys'] as $key ) {
						if ( ! isset( $account_rows[ $key ] ) ) {
							return self::vwv_error( 'privacy_restart' );
						}
						$item                                       = self::vwv_privacy_account_item( $key, $account_rows[ $key ] );
						$data[ 'vwv-personal:' . $item['item_id'] ] = $item;
					}
				} else {
					$erased = self::vwv_privacy_account_erase( $context, $run['account'], $offset, $claim['lease'] );
					if ( is_wp_error( $erased ) ) {
						return $erased;
					}
					foreach ( $batch['account_keys'] as $key ) {
						$record            = $run['account']['records'][ $key ];
						$batch['changed']  = $batch['changed'] || ! hash_equals( $record['before'], $record['after'] );
						$batch['retained'] = $batch['retained'] || $record['retained'];
					}
					if ( ! $replay ) {
						$run['pending'] = $batch;
						$progress       = self::vwv_privacy_commit( $claim['lease'], $run );
						if ( is_wp_error( $progress ) ) {
							return $progress;
						}
					}
				}
			}
			foreach ( $batch['ids'] as $id ) {
				if ( ! $export && ! get_post( $id ) ) {
					continue;
				}
				$request = 'vwv_request' === get_post_type( $id );
				$event   = $request ? self::vwv_privacy_request( $id ) : self::vwv_privacy_event( $id );
				if ( is_wp_error( $event ) ) {
					return $event;
				}
				if ( $export ) {
					if ( $replay && ( ! isset( $batch['hashes'][ $id ] ) || ! hash_equals( $batch['hashes'][ $id ], $event['hash'] ) ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
					$batch['hashes'][ $id ] = $event['hash'];
					$item                   = $request ? self::vwv_privacy_request_item( $id, $event, $context ) : self::vwv_privacy_item( $id, $event['row'], $context['subject'] );
					if ( null !== $item ) {
						// Core preserves string keys, so a retried page cannot append fields.
						$data[ ( $request ? 'vwv-personal:' : 'vwv-events:' ) . $item['item_id'] ] = $item;
					}
				} elseif ( 'erase' === $context['mode'] ) {
					if ( $request && null !== self::vwv_privacy_request_item( $id, $event, $context ) ) {
						$batch['retained'] = true;
					}
					$erased = $request ? self::vwv_privacy_request_erase( $id, $event, $context ) : self::vwv_privacy_erase_event( $id, $event, $context['subject'] );
					if ( is_wp_error( $erased ) ) {
						return $erased;
					}
					$batch['changed'] = $batch['changed'] || $erased;
				} elseif ( ! $replay && $event['row']['time'] < $run['cutoff'] ) {
					$deleted = wp_delete_post( $id, true );
					if ( ! $deleted || (int) $deleted->ID !== $id || 'vwv_event' !== $deleted->post_type || get_post( $id ) ) {
						return self::vwv_error( 'privacy_retry' );
					}
					$batch['removed'][] = $id;
				}
				if ( ! $export && ! $replay ) {
					$run['pending'] = $batch;
					$progress       = self::vwv_privacy_commit( $claim['lease'], $run );
					if ( is_wp_error( $progress ) ) {
						return $progress;
					}
				}
			}
			if ( $export ) {
				$check = self::vwv_privacy_collection_snapshot( $context );
				if ( is_wp_error( $check ) || ! hash_equals( $run['collections']['before'], $check['hash'] ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
				foreach ( $batch['hashes'] as $id => $hash ) {
					$check = 'vwv_request' === get_post_type( $id ) ? self::vwv_privacy_request( $id ) : self::vwv_privacy_event( $id );
					if ( is_wp_error( $check ) || ! hash_equals( $hash, $check['hash'] ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
				}
			}
			if ( isset( $run['account'] ) ) {
				$state = VWV_Admission::vwv_read();
				$check = is_wp_error( $state ) ? $state : self::vwv_privacy_account_check( $context, $run['account'], $state, $export ? $offset : $offset + 100 );
				if ( is_wp_error( $check ) ) {
					return $check;
				}
			}
			$run['receipt'] = $batch;
			$run['pending'] = null;
			$run['page']    = $actual;
			$run['cursor']  = $batch['ids'] ? max( $batch['ids'] ) : $run['cursor'];
			$run['done']    = $batch['done'];
			$complete       = self::vwv_privacy_commit( $claim['lease'], $run );
			if ( is_wp_error( $complete ) ) {
				return $complete;
			}
			if ( $export ) {
				$result = array(
					'data' => $data,
					'done' => $batch['done'],
				);
				if ( $context['request'] > 0 ) {
					if ( 10 !== has_filter( 'wp_privacy_personal_data_export_page', 'wp_privacy_process_personal_data_export_page' ) ) {
						return self::vwv_error( 'privacy_dependency' );
					}
					self::$vwv_privacy_active['accumulation'] = array(
						'request'  => $context['request'],
						'exporter' => $context['exporter'],
						'page'     => $actual,
						'email'    => strtolower( wp_get_user_request( $context['request'] )->email ),
						'actor'    => get_current_user_id(),
						'session'  => wp_get_session_token(),
						'response' => hash_hmac( 'sha256', wp_json_encode( array( $data, $batch['done'] ) ), wp_salt( 'auth' ) ),
					);
					add_filter( 'wp_privacy_personal_data_export_page', array( __CLASS__, 'vwv_privacy_export_accumulated' ), PHP_INT_MAX, 7 );
					$hold = true;
				}
			} elseif ( 'erase' === $context['mode'] ) {
				$result = array(
					'items_removed'  => $batch['changed'],
					'items_retained' => $batch['retained'] ?? false,
					'messages'       => ! empty( $batch['retained'] ) ? array( __( 'Private access has been closed or revoked where applicable. Operational account relationships, source ownership, allowance and rate facts, shared service settings, and pending or uncertain effect receipts are retained to preserve security and recovery. Existing workers or external effects are not claimed cancelled; retained records remain subject to their documented review and retention rules.', 'vaultweave' ) ) : array(),
					'done'           => $batch['done'],
				);
			} else {
				$result = array(
					'removed' => $batch['removed'],
					'more'    => ! $batch['done'],
				);
			}
		} finally {
			if ( ! $hold ) {
				self::$vwv_privacy_active = array();
				$released                 = self::vwv_privacy_commit( $claim['lease'], null, true );
				if ( is_wp_error( $released ) ) {
					return self::vwv_error( 'privacy_uncertain' );
				}
			}
		}
		return $result;
	}

	/**
	 * Shows an authorized operator the current uncertain-work recovery boundary.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe lease identity and exact current Admission revision.
	 */
	public static function vwv_privacy_status() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'privacy_permission' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$work = self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) ) {
			return $work;
		}
		$lease = $work['lease'];
		$runs  = array();
		foreach ( $work['runs'] as $id => $run ) {
			$runs[] = array(
				'id'   => $id,
				'mode' => $run['mode'],
				'page' => $run['page'],
				'done' => $run['done'],
			);
		}
		return array(
			'revision'                          => $state['revision'],
			'lease'                             => null === $lease ? null : array(
				'id'      => $lease['id'],
				'started' => $lease['started'],
				'mode'    => 'collections' === $lease['run'] ? 'collections' : $work['runs'][ $lease['run'] ]['mode'],
			),
			'requires_stopped_worker_review'    => null !== $lease,
			'runs'                              => $runs,
			'full_core_export_restart_required' => true,
		);
	}

	/**
	 * Discards one reviewed cursor without touching core or unrelated exporter data.
	 *
	 * Main must restart a complete core export from exporter one after this action.
	 * Removing a cursor alone does not reset WordPress export accumulation.
	 *
	 * @since 1.0.0
	 * @param string $run Opaque run ID returned by status.
	 * @param int    $revision Exact reviewed Admission revision.
	 * @param string $nonce Current operator nonce for vwv-privacy-restart-{run}.
	 * @return array|WP_Error Restart receipt, or unauthorized/stale/busy error.
	 */
	public static function vwv_privacy_restart( string $run, int $revision, string $nonce ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run ) || ! wp_verify_nonce( $nonce, 'vwv-privacy-restart-' . $run ) ) {
			return self::vwv_error( 'privacy_permission' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $run, $revision ) {
				$work = self::vwv_privacy_work( $state );
				if ( is_wp_error( $work ) ) {
					return $work;
				}
				if ( $state['revision'] !== $revision || ! isset( $work['runs'][ $run ] ) ) {
					return self::vwv_error( 'privacy_stale' );
				}
				if ( null !== $work['lease'] ) {
					return self::vwv_error( 'privacy_busy' );
				}
				unset( $work['runs'][ $run ] );
				++$work['epoch'];
				$state['reports']['privacy_work'] = $work;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'restarted'                         => true,
			'revision'                          => $result['revision'],
			'full_core_export_restart_required' => true,
		);
	}

	/**
	 * Releases an exact uncertain claim only after an operator verifies worker exit.
	 *
	 * This does not prove worker exit. Main must establish that fact before invoking
	 * this API; elapsed time alone is insufficient. Prepared fixed IDs remain intact.
	 *
	 * @since 1.0.0
	 * @param string $lease Exact reviewed lease ID from status.
	 * @param int    $revision Exact reviewed Admission revision.
	 * @param string $nonce Current operator nonce for vwv-privacy-recover-{lease}.
	 * @return array|WP_Error Accepted safe status, or stale/unauthorized recovery.
	 */
	public static function vwv_privacy_recover( string $lease, int $revision, string $nonce ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! preg_match( '/^[a-f0-9]{64}$/D', $lease ) || ! wp_verify_nonce( $nonce, 'vwv-privacy-recover-' . $lease ) ) {
			return self::vwv_error( 'privacy_permission' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $lease, $revision ) {
				$work = self::vwv_privacy_work( $state );
				if ( is_wp_error( $work ) ) {
					return $work;
				}
				if ( $state['revision'] !== $revision || null === $work['lease'] || ! hash_equals( $work['lease']['id'], $lease ) ) {
					return self::vwv_error( 'privacy_stale' );
				}
				$work['lease'] = null;
				++$work['epoch'];
				$state['reports']['privacy_work'] = $work;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'recovered' => true,
			'revision'  => $result['revision'],
		);
	}

	/**
	 * Deletes one bounded keyset batch of expired owned event posts only.
	 *
	 * @since 1.0.0
	 * @param int|null $now Optional. Trusted maintenance time, default current time.
	 * @return array|WP_Error Actual removed IDs and whether another scan batch remains.
	 */
	public static function vwv_retention( $now = null ) {
		$now  = $now ?? time();
		$days = VWV_Store::vwv_settings()['retention_days'];
		if ( ! is_int( $now ) || $now < 0 || ! is_int( $days ) || $days < 0 || $days > 3650 ) {
			return self::vwv_error();
		}
		if ( 0 === $days ) {
			return array(
				'removed' => array(),
				'more'    => false,
			);
		}
		$key = hash_hmac( 'sha256', 'retention:' . $days, wp_salt( 'auth' ) );
		return self::vwv_privacy_execute(
			array(
				'key'     => $key,
				'binding' => $key,
				'subject' => 0,
				'mode'    => 'retention',
				'days'    => $days,
				'cutoff'  => max( 0, $now - $days * DAY_IN_SECONDS ),
			),
			0
		);
	}

	/**
	 * Adds the WordPress subject exporter definition.
	 *
	 * @since 1.0.0
	 * @param array $exporters Existing unrelated exporter definitions.
	 * @return array Definitions including this module only.
	 */
	public static function vwv_exporters( array $exporters ) {
		$exporters['vwv-events'] = array(
			'exporter_friendly_name' => __( 'VaultWeave personal data and activity', 'vaultweave' ),
			'callback'               => array( __CLASS__, 'vwv_export_personal' ),
		);
		return $exporters;
	}

	/**
	 * Adds the WordPress subject eraser definition.
	 *
	 * @since 1.0.0
	 * @param array $erasers Existing unrelated eraser definitions.
	 * @return array Definitions including this module only.
	 */
	public static function vwv_erasers( array $erasers ) {
		$erasers['vwv-events'] = array(
			'eraser_friendly_name' => __( 'VaultWeave personal data and activity', 'vaultweave' ),
			'callback'             => array( __CLASS__, 'vwv_erase_personal' ),
		);
		return $erasers;
	}

	/**
	 * Exports scoped activity through native one-based, retry-safe privacy pages.
	 *
	 * @since 1.0.0
	 * @param string $email Subject email supplied by the trusted privacy workflow.
	 * @param int    $page Optional. One-based scan page. Default 1.
	 * @return array|WP_Error Native data/done response, or explicit restart/error.
	 */
	public static function vwv_export_personal( $email, $page = 1 ) {
		$context = self::vwv_privacy_context( 'export', $email, $page );
		return is_wp_error( $context ) ? $context : self::vwv_privacy_execute( $context, $page );
	}

	/**
	 * Anonymizes exact subject identifiers without deleting quota or activity facts.
	 *
	 * @since 1.0.0
	 * @param string $email Subject email supplied by the trusted privacy workflow.
	 * @param int    $page Optional. One-based scan page. Default 1.
	 * @return array|WP_Error Native eraser response, or explicit retry/error.
	 */
	public static function vwv_erase_personal( $email, $page = 1 ) {
		$context = self::vwv_privacy_context( 'erase', $email, $page );
		return is_wp_error( $context ) ? $context : self::vwv_privacy_execute( $context, $page );
	}
	/**
	 * Issues the exact privacy certificate required by the Forms foundation.
	 *
	 * @since 1.0.0
	 * @param array  $state Current complete Admission state.
	 * @param array  $subjects Sorted unique account or address HMAC subjects.
	 * @param string $operation Internal producer operation label.
	 * @return array|WP_Error Bound certificate or unavailable integration.
	 */
	public static function vwv_forms_privacy( array $state, array $subjects, string $operation ) {
		$work = self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || ! array_is_list( $subjects ) || count( $subjects ) > 102 ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $subjects as $subject ) {
			if ( ! is_string( $subject ) || ! preg_match( '/^[a-f0-9]{64}$/D', $subject ) ) {
				return self::vwv_error( 'privacy_state' );
			}
		}
		$sorted = $subjects;
		sort( $sorted, SORT_STRING );
		if ( is_wp_error( $work ) || null !== $work['lease'] || ! array_is_list( $subjects ) || count( $subjects ) > 102 || $sorted !== $subjects || count( array_unique( $subjects, SORT_REGULAR ) ) !== count( $subjects ) || ! preg_match( '/^[a-z][a-z0-9_-]{0,127}$/D', $operation ) || false === has_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'vwv_exporters' ) ) || false === has_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'vwv_erasers' ) ) || ! is_callable( array( 'VWV_Forms', 'vwv_erase_state' ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$record = self::vwv_privacy_forms_record( $state, str_repeat( '0', 64 ) );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		foreach ( $subjects as $subject ) {
			$record = self::vwv_privacy_forms_record( $state, $subject );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
		}
		return array(
			'schema'    => 1,
			'epoch'     => $work['epoch'],
			'namespace' => hash( 'sha256', maybe_serialize( $state['forms'] ?? array() ) ),
			'subjects'  => $subjects,
		);
	}

	/**
	 * Derives privacy scopes only from the genuine core callback context.
	 *
	 * @since 1.0.0
	 * @param array $context Existing authenticated Reports context.
	 * @param array $state Complete current Forms namespace.
	 * @return array|WP_Error Account, verified guest and last confirmed address scopes.
	 */
	private static function vwv_privacy_forms_subjects( array $context, array $state ) {
		if ( ! is_int( $context['subject'] ?? null ) || $context['subject'] < 0 || ! is_string( $context['email'] ?? null ) || ! is_callable( array( 'VWV_Forms', 'vwv_account_subject' ) ) || ! is_callable( array( 'VWV_Forms', 'vwv_email_subject' ) ) || ! is_callable( array( 'VWV_Forms', 'vwv_inventory' ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$email     = '' !== $context['email'] ? VWV_Forms::vwv_email_subject( $context['email'] ) : '';
		$inventory = self::vwv_privacy_forms_record( $state, '' !== $email ? $email : str_repeat( '0', 64 ) );
		if ( is_wp_error( $inventory ) ) {
			return $inventory;
		}
		$subjects = array();
		if ( $context['subject'] > 0 ) {
			$subjects[] = VWV_Forms::vwv_account_subject( $context['subject'] );
		}
		$guests = array();
		foreach ( $state['forms']['receipts'] ?? array() as $row ) {
			if ( '' === $email || ( $row['address_subject'] ?? null ) !== $email || 0 !== ( $row['user'] ?? null ) || '' === ( $row['subject'] ?? '' ) ) {
				continue;
			}
			if ( ! is_string( $row['continuity'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $row['continuity'] ) || ! hash_equals( hash_hmac( 'sha256', 'forms-guest:' . $row['continuity'], wp_salt( 'auth' ) ), $row['subject'] ) ) {
				return self::vwv_error( 'privacy_restart' );
			}
			$guests[] = $row['subject'];
		}
		$guests = array_values( array_unique( $guests ) );
		sort( $guests, SORT_STRING );
		$subjects = array_merge( $subjects, $guests );
		if ( '' !== $email ) {
			$subjects[] = $email;
		}
		foreach ( $subjects as $subject ) {
			if ( ! is_string( $subject ) || ! preg_match( '/^[a-f0-9]{64}$/D', $subject ) ) {
				return self::vwv_error( 'privacy_state' );
			}
		}
		return array_values( array_unique( $subjects ) );
	}

	/**
	 * Projects one Forms subject without copying unrelated receipt identities.
	 *
	 * @since 1.0.0
	 * @param array  $state Complete Admission state.
	 * @param string $subject Exact account or address HMAC subject.
	 * @return array|WP_Error Virtual leaf and bounded safe export fields.
	 */
	private static function vwv_privacy_forms_record( array $state, string $subject ) {
		if ( ( array_key_exists( 'forms', $state ) && ! is_array( $state['forms'] ) ) || ! is_callable( array( 'VWV_Forms', 'vwv_inventory' ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( array( 'contexts', 'receipts' ) as $collection ) {
			if ( array_key_exists( $collection, $state['forms'] ?? array() ) && ! is_array( $state['forms'][ $collection ] ) ) {
				return self::vwv_error( 'privacy_state' );
			}
		}
		foreach ( $state['forms']['contexts'] ?? array() as $row ) {
			if ( ! is_array( $row ) || ! is_string( $row['subject'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $row['subject'] ) || ! is_int( $row['privacy_epoch'] ?? null ) || $row['privacy_epoch'] < 0 ) {
				return self::vwv_error( 'privacy_restart' );
			}
		}
		foreach ( $state['forms']['receipts'] ?? array() as $row ) {
			if ( ! is_array( $row ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			if ( 'suppression' === ( $row['kind'] ?? null ) ) {
				continue;
			}
			foreach ( array( 'account_subject', 'address_subject', 'destination', 'subject' ) as $field ) {
				if ( ! is_string( $row[ $field ] ?? null ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
			}
			foreach ( array( 'privacy_epoch', 'suppressed_subject_epoch', 'suppressed_email_epoch', 'terminal' ) as $field ) {
				if ( ! is_int( $row[ $field ] ?? null ) || $row[ $field ] < 0 ) {
					return self::vwv_error( 'privacy_restart' );
				}
			}
		}
		$inventory = VWV_Forms::vwv_inventory( $state, $subject );
		if ( is_wp_error( $inventory ) ) {
			return $inventory;
		}
		$raw = $inventory;
		unset( $raw['epoch'] );
		$raw['floor'] = $inventory['floor'] > 0;
		foreach ( $raw['receipts'] as &$row ) {
			$opposite = 'account' === $row['binding']['kind'] ? 'suppressed_email_epoch' : 'suppressed_subject_epoch';
			unset( $row[ $opposite ] );
		}
		unset( $row );
		$next             = $raw;
		$next['floor']    = true;
		$next['contexts'] = array();
		$next['receipts'] = array();
		return array(
			'kind'     => 'forms',
			'path'     => array( 'forms', 'subjects', $subject ),
			'raw'      => $raw,
			'next'     => $next,
			'fields'   => array(
				'Forms scope'             => $subject,
				'Forms contexts'          => $inventory['contexts'],
				'Forms receipts'          => $raw['receipts'],
				'Forms suppression epoch' => $inventory['floor'],
				'Retained Forms data'     => __( 'Operational receipts, effect claims and issued-item references remain for recovery. Erasure cannot cancel an effect already running.', 'vaultweave' ),
			),
			'retained' => true,
		);
	}

	/**
	 * Selects only exact guest bearer grants issued for a matched address receipt.
	 *
	 * @since 1.0.0
	 * @param array $state Complete validated Forms state.
	 * @param array $context Genuine native privacy callback context.
	 * @param int   $now Frozen account-plan timestamp.
	 * @return array|WP_Error Existing grant leaves, never another account's grants.
	 */
	private static function vwv_privacy_forms_grants( array $state, array $context, int $now ) {
		$rows  = array();
		$email = '' !== $context['email'] ? VWV_Forms::vwv_email_subject( $context['email'] ) : '';
		foreach ( $state['forms']['receipts'] ?? array() as $row ) {
			if ( '' === $email || ( $row['address_subject'] ?? null ) !== $email || 0 !== ( $row['user'] ?? null ) || null === ( $row['effect'] ?? null ) ) {
				continue;
			}
			foreach ( $row['effect']['links'] as $link ) {
				$id    = $link['grant'];
				$grant = $state['grants'][ $id ] ?? null;
				if ( is_array( $grant ) && is_int( $grant['user'] ?? null ) && $grant['user'] > 0 ) {
					continue;
				}
				$forms     = is_array( $grant ) ? ( $grant['forms'] ?? null ) : null;
				$operation = substr( hash( 'sha256', 'forms-grant:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $link['file'] ), 0, 32 );
				if ( ! is_string( $id ) || ! preg_match( '/^[1-9][0-9]{0,14}$/D', $id ) || ! is_array( $grant ) || 0 !== ( $grant['user'] ?? null ) || 'bearer' !== ( $grant['mode'] ?? null ) || ( $grant['file'] ?? null ) !== $link['file'] || ! is_array( $forms ) || 6 !== count( $forms ) || array_diff( array_keys( $forms ), array( 'receipt', 'effect', 'revision', 'operation', 'fingerprint', 'secret' ) ) || $forms['receipt'] !== $row['id'] || $forms['effect'] !== $row['effect']['id'] || $forms['revision'] !== $row['revision'] || $forms['operation'] !== $operation || ! is_string( $forms['fingerprint'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $forms['fingerprint'] ) || ! is_string( $forms['secret'] ) || strlen( $forms['secret'] ) < 82 || strlen( $forms['secret'] ) > 2048 || 0 !== strlen( $forms['secret'] ) % 2 || ! ctype_xdigit( $forms['secret'] ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
				$stable            = array_intersect_key( $grant, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
				$stable['revoked'] = false;
				if ( ! hash_equals( $forms['fingerprint'], hash( 'sha256', wp_json_encode( $stable ) ) ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
				if ( isset( $rows[ 'grant:' . $id ] ) ) {
					return self::vwv_error( 'privacy_restart' );
				}
				$rows[ 'grant:' . $id ] = self::vwv_privacy_account_record( 'grant', (int) $id, $grant, $context, $now );
			}
		}
		return $rows;
	}

	/**
	 * Applies a Forms tombstone only inside the actual request-owned privacy lease.
	 *
	 * @since 1.0.0
	 * @param array  $state Current CAS candidate.
	 * @param array  $context Genuine native privacy context.
	 * @param string $subject Exact derived subject.
	 * @param string $lease Actual nonexpiring privacy claim.
	 * @param array  $record Frozen durable leaf fingerprints.
	 * @param int    $time Exact durable plan timestamp.
	 * @return array|WP_Error Pure complete next state or a conflict.
	 */
	private static function vwv_privacy_forms_erase( array $state, array $context, string $subject, string $lease, array $record, int $time ) {
		$work     = self::vwv_privacy_forms_claim( $state, $context, $subject, $record, $time, $lease );
		$subjects = self::vwv_privacy_forms_subjects( $context, $state );
		if ( is_wp_error( $subjects ) || is_wp_error( $work ) || $work['epoch'] >= PHP_INT_MAX - 2 || ! is_callable( array( 'VWV_Forms', 'vwv_erase_state' ) ) ) {
			return self::vwv_error( 'privacy_stale' );
		}
		$leaf = self::vwv_privacy_forms_record( $state, $subject );
		if ( is_wp_error( $leaf ) ) {
			return $leaf;
		}
		$hash  = self::vwv_privacy_account_hash( $leaf['raw'] );
		$after = hash_equals( $record['after'], $hash );
		if ( ( ! hash_equals( $record['before'], $hash ) && ! $after ) || ( ! in_array( $subject, $subjects, true ) && ( ! $after || ! $leaf['raw']['floor'] || $leaf['raw']['contexts'] || $leaf['raw']['receipts'] ) ) ) {
			return self::vwv_error( 'privacy_restart' );
		}
		$next = VWV_Forms::vwv_erase_state( $state, $subject );
		if ( is_wp_error( $next ) ) {
			return $next;
		}
		$leaf = self::vwv_privacy_forms_record( $next, $subject );
		if ( is_wp_error( $leaf ) || ! hash_equals( $record['after'], self::vwv_privacy_account_hash( $leaf['raw'] ) ) || ( $next['forms']['receipts'][ 'subject:' . $subject ]['epoch'] ?? -1 ) < $work['epoch'] + 1 ) {
			return self::vwv_error( 'privacy_restart' );
		}
		++$next['reports']['privacy_work']['epoch'];
		return $next;
	}

	/**
	 * Verifies the genuine request-local lease and exact already stored plan leaf.
	 *
	 * @since 1.0.0
	 * @param array  $state Current CAS or read candidate.
	 * @param array  $context Genuine native callback context.
	 * @param string $subject Frozen Forms subject.
	 * @param array  $record Exact durable leaf receipt.
	 * @param int    $time Frozen plan timestamp.
	 * @param string $lease Current nonexpiring owned claim.
	 * @return array|WP_Error Validated current privacy work or denial.
	 */
	private static function vwv_privacy_forms_claim( array $state, array $context, string $subject, array $record, int $time, string $lease ) {
		$active = self::$vwv_privacy_active;
		$work   = self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || 'erase' !== $context['mode'] || ( $active['subject'] ?? null ) !== $context['subject'] || ( $active['mode'] ?? null ) !== 'erase' || ( $active['binding'] ?? null ) !== $context['key'] || ( $active['lease'] ?? null ) !== $lease || ( $work['lease']['id'] ?? null ) !== $lease || ( $work['lease']['run'] ?? null ) !== $context['key'] || ( $work['runs'][ $context['key'] ]['account']['time'] ?? null ) !== $time || ( $work['runs'][ $context['key'] ]['account']['records'][ 'forms:' . $subject ] ?? null ) !== $record || array( 'forms', 'subjects', $subject ) !== $record['path'] ) {
			return self::vwv_error( 'privacy_stale' );
		}
		return $work;
	}
	/**
	 * Binds domain privacy facts without authenticating the supplied actor.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param string $family Literal owned namespace.
	 * @param string $operation Internal operation label.
	 * @param array  $binding Exact domain operation facts.
	 * @param array  $actor Actual subject and continuity snapshot.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	public static function vwv_audience_privacy( array $state, string $family, string $operation, array $binding, array $actor ) {
		$work = self::vwv_audience_ready( $state, $family );
		if ( is_wp_error( $work ) || ! preg_match( '/^[a-z][a-z0-9_-]{0,127}$/D', $operation ) || array( 'user', 'session' ) !== array_keys( $actor ) || ! is_int( $actor['user'] ) || $actor['user'] < 0 || ! self::vwv_audience_digest( $actor['session'] ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		return array(
			'schema'    => 1,
			'namespace' => hash( 'sha256', wp_json_encode( $state[ $family ] ?? self::vwv_audience_empty( $family ) ) ),
			'epoch'     => $work['epoch'],
			'binding'   => hash( 'sha256', wp_json_encode( $binding ) ),
			'actor'     => $actor['user'],
			'session'   => $actor['session'],
		);
	}

	/**
	 * Reads genuine privacy facts for the two separate email purposes.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param string $kind Literal purpose or record kind.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	public static function vwv_email_purpose_privacy( array $state, string $kind ) {
		if ( ! in_array( $kind, array( 'audience_email', 'social_registration' ), true ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$work = self::vwv_audience_ready( $state, 'audience_email' === $kind ? 'audience' : 'social' );
		if ( is_wp_error( $work ) || ( isset( $state['workflows'] ) && ! is_array( $state['workflows'] ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		return array(
			'schema'    => 1,
			'epoch'     => $work['epoch'],
			'namespace' => hash( 'sha256', wp_json_encode( $state['workflows'] ?? array() ) ),
		);
	}

	/**
	 * Advances the genuine privacy epoch for an authorized domain candidate.
	 *
	 * @since 1.0.0
	 * @param array  $before Original authorized candidate.
	 * @param array  $next Next authorized candidate.
	 * @param string $family Literal owned namespace.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	public static function vwv_audience_write( array $before, array $next, string $family ) {
		$work = self::vwv_audience_ready( $before, $family );
		if ( is_wp_error( $work ) || is_wp_error( self::vwv_audience_namespace( $next, $family ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$left  = $before;
		$right = $next;
		unset( $left[ $family ], $right[ $family ] );
		if ( $left !== $right ) {
			return self::vwv_error( 'privacy_stale' );
		}
		if ( ( $before[ $family ] ?? null ) === ( $next[ $family ] ?? null ) ) {
			return $next;
		}
		if ( $work['epoch'] >= PHP_INT_MAX - 2 ) {
			return self::vwv_error( 'privacy_state' );
		}
		++$work['epoch'];
		$next['reports']['privacy_work'] = $work;
		return $next;
	}

	/**
	 * Validates genuine privacy work and installed native inventory hooks.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param string $family Literal owned namespace.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_audience_ready( array $state, string $family ) {
		$work = self::vwv_privacy_work( $state );
		if ( is_wp_error( $work ) || null !== $work['lease'] || false === has_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'vwv_exporters' ) ) || false === has_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'vwv_erasers' ) ) || is_wp_error( self::vwv_audience_namespace( $state, $family ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		return $work;
	}

	/**
	 * Returns the unchanged empty domain namespace shape.
	 *
	 * @since 1.0.0
	 * @param string $family Literal owned namespace.
	 * @return array Domain projection.
	 */
	private static function vwv_audience_empty( string $family ) {
		return 'audience' === $family ? array(
			'providers' => array(),
			'files'     => array(),
			'consents'  => array(),
			'receipts'  => array(),
		) : array(
			'providers'    => array(),
			'transactions' => array(),
			'identities'   => array(),
			'receipts'     => array(),
		);
	}

	/**
	 * Checks a canonical SHA256 reference.
	 *
	 * @since 1.0.0
	 * @param mixed $value Current native record or digest.
	 * @return bool Canonical digest.
	 */
	private static function vwv_audience_digest( $value ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $value );
	}

	/**
	 * Validates privacy-relevant domain records without making them usable.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param string $family Literal owned namespace.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_audience_namespace( array $state, string $family ) {
		if ( ! in_array( $family, array( 'audience', 'social' ), true ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$data  = $state[ $family ] ?? self::vwv_audience_empty( $family );
		$empty = self::vwv_audience_empty( $family );
		if ( ! is_array( $data ) || array_diff( array_keys( $data ), array_keys( $empty ) ) || array_diff( array_keys( $empty ), array_keys( $data ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $data as $map ) {
			if ( ! is_array( $map ) || count( $map ) > 10000 ) {
				return self::vwv_error( 'privacy_capacity' );
			}
		}
		foreach ( $data['receipts'] as $id => $row ) {
			if ( ! self::vwv_audience_digest( $id ) || ! is_array( $row ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			if ( 'audience' === $family ) {
				if ( array_diff( array_keys( $row ), array( 'id', 'file', 'subject', 'assignment', 'scope', 'created', 'confirmed', 'withdrawn', 'deliveries' ) ) || ( $row['id'] ?? null ) !== $id || ! is_int( $row['file'] ?? null ) || $row['file'] < 1 || ! is_array( $row['subject'] ?? null ) || ! is_array( $row['assignment'] ?? null ) || ! self::vwv_audience_digest( $row['scope'] ?? null ) || ! is_int( $row['created'] ?? null ) || ! is_int( $row['confirmed'] ?? null ) || ! is_bool( $row['withdrawn'] ?? null ) || ! is_array( $row['deliveries'] ?? null ) || count( $row['deliveries'] ) > 7 ) {
					return self::vwv_error( 'privacy_state' );
				}
				$person = $row['subject'];
				if ( array( 'user', 'session', 'email', 'first', 'last' ) !== array_keys( $person ) || ! is_int( $person['user'] ) || $person['user'] < 0 || ! self::vwv_audience_digest( $person['session'] ) || ! is_string( $person['email'] ) || ( '' !== $person['email'] && ( ! is_email( $person['email'] ) || strlen( $person['email'] ) > 254 ) ) || ! is_string( $person['first'] ) || ! is_string( $person['last'] ) || strlen( $person['first'] ) > 100 || strlen( $person['last'] ) > 100 ) {
					return self::vwv_error( 'privacy_state' );
				}
			} elseif ( isset( $row['kind'] ) ) {
				if ( array( 'kind', 'key', 'provider', 'client', 'user', 'revision', 'active', 'retired_at' ) !== array_keys( $row ) || 'retirement' !== $row['kind'] || ! self::vwv_audience_digest( $row['key'] ) || hash( 'sha256', 'retired:' . $row['key'] ) !== $id || ! is_string( $row['provider'] ) || ! is_string( $row['client'] ) || ! is_int( $row['user'] ) || $row['user'] < 1 || ! is_string( $row['revision'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $row['revision'] ) || ! is_bool( $row['active'] ) || ! is_int( $row['retired_at'] ) || $row['retired_at'] < 1 ) {
					return self::vwv_error( 'privacy_state' );
				}
			} elseif ( array_diff( array_keys( $row ), array( 'id', 'key', 'identity', 'provider', 'config', 'user', 'session', 'intent', 'return', 'expires', 'status', 'lease', 'until', 'local_user', 'effect' ) ) || ( $row['id'] ?? null ) !== $id || ! self::vwv_audience_digest( $row['key'] ?? null ) || ! is_array( $row['identity'] ?? null ) || array( 'sub', 'name', 'email', 'email_verified' ) !== array_keys( $row['identity'] ) || ! is_string( $row['identity']['sub'] ) || ! is_string( $row['identity']['name'] ) || ! is_string( $row['identity']['email'] ) || ! is_bool( $row['identity']['email_verified'] ) || ! is_string( $row['provider'] ?? null ) || ! is_array( $row['config'] ?? null ) || ! is_string( $row['config']['client'] ?? null ) || hash( 'sha256', $row['provider'] . ':' . $row['config']['client'] . ':' . $row['identity']['sub'] ) !== $row['key'] || ! is_int( $row['user'] ?? null ) || $row['user'] < 0 || ! is_int( $row['local_user'] ?? null ) || $row['local_user'] < 0 || ! is_string( $row['session'] ?? null ) || ( '' !== $row['session'] && ! self::vwv_audience_digest( $row['session'] ) ) || ! in_array( $row['status'] ?? null, array( 'verified', 'complete', 'revoked' ), true ) || ! is_int( $row['expires'] ?? null ) || ! is_string( $row['intent'] ?? null ) ) {
				return self::vwv_error( 'privacy_state' );
			}
		}
		if ( 'social' === $family ) {
			foreach ( $data['identities'] as $key => $user ) {
				if ( ! self::vwv_audience_digest( $key ) || ! is_int( $user ) || $user < 0 ) {
					return self::vwv_error( 'privacy_state' );
				}
			}
			foreach ( $data['transactions'] as $id => $row ) {
				if ( ! self::vwv_audience_digest( $id ) || ! is_array( $row ) || array_diff( array_keys( $row ), array( 'provider', 'config', 'user', 'session', 'intent', 'return', 'created', 'expires', 'used', 'verifier', 'nonce' ) ) || ! is_int( $row['user'] ?? null ) || $row['user'] < 0 || ! is_string( $row['session'] ?? null ) || ! is_string( $row['provider'] ?? null ) || ! is_string( $row['intent'] ?? null ) || ! is_int( $row['created'] ?? null ) || ! is_int( $row['expires'] ?? null ) || ! is_bool( $row['used'] ?? null ) || ! is_string( $row['verifier'] ?? null ) || ! is_string( $row['nonce'] ?? null ) ) {
					return self::vwv_error( 'privacy_state' );
				}
			}
		}
		return $data;
	}

	/**
	 * Collects bounded subject records without inferring account ownership.
	 *
	 * @since 1.0.0
	 * @param array $context Confirmed native privacy request context.
	 * @param array $state Exact supplied candidate.
	 * @param int   $now Fixed account-plan time.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_audience_records( array $context, array $state, int $now ) {
		$rows     = array();
		$audience = self::vwv_audience_namespace( $state, 'audience' );
		$social   = self::vwv_audience_namespace( $state, 'social' );
		if ( is_wp_error( $audience ) || is_wp_error( $social ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $audience['receipts'] as $id => $row ) {
			if ( ( $context['subject'] > 0 && $row['subject']['user'] === $context['subject'] ) || ( 0 === $row['subject']['user'] && '' !== $context['email'] && strtolower( $row['subject']['email'] ) === $context['email'] ) ) {
				$rows[ 'audience:' . $id ] = self::vwv_privacy_account_record( 'audience', $id, $row, $context, $now );
			}
		}
		foreach ( $social['transactions'] as $id => $row ) {
			if ( $context['subject'] > 0 && $row['user'] === $context['subject'] ) {
				$rows[ 'socialtx:' . $id ] = self::vwv_privacy_account_record( 'socialtx', $id, $row, $context, $now );
			}
		}
		$keys = array_keys(
			array_filter(
				$social['identities'],
				static function ( $user ) use ( $context ) {
					return $context['subject'] > 0 && $context['subject'] === $user;
				}
			)
		);
		foreach ( $social['receipts'] as $row ) {
			if ( 'retirement' === ( $row['kind'] ?? null ) && $context['subject'] > 0 && $row['user'] === $context['subject'] && ! in_array( $row['key'], $keys, true ) ) {
				$keys[] = $row['key'];
			}
		}
		foreach ( $keys as $key ) {
			$rows[ 'socialidentity:' . $key ] = self::vwv_social_record( $state, $context, $key, $now );
		}
		foreach ( $social['receipts'] as $id => $row ) {
			if ( isset( $row['kind'] ) || in_array( $row['key'], $keys, true ) ) {
				continue;
			}
			if ( ( $context['subject'] > 0 && in_array( $context['subject'], array( $row['user'], $row['local_user'] ), true ) ) || ( '' !== $context['email'] && strtolower( $row['identity']['email'] ) === $context['email'] ) ) {
				$rows[ 'socialreceipt:' . $id ] = self::vwv_privacy_account_record( 'socialreceipt', $id, $row, $context, $now );
			}
		}
		return $rows;
	}

	/**
	 * Builds one safe export and deterministic local minimization projection.
	 *
	 * @since 1.0.0
	 * @param string $kind Literal purpose or record kind.
	 * @param string $key Exact record or identity reference.
	 * @param array  $value Current native record or digest.
	 * @param array  $context Confirmed native privacy request context.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_audience_record( string $kind, string $key, array $value, array $context ) {
		if ( ! self::vwv_audience_digest( $key ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$next = $value;
		if ( 'audience' === $kind ) {
			$fields = array(
				'File'            => $value['file'],
				'Email'           => $value['subject']['email'],
				'First name'      => $value['subject']['first'],
				'Last name'       => $value['subject']['last'],
				'Purpose'         => $value['assignment']['purpose'] ?? '',
				'Consent created' => $value['created'],
				'Confirmed'       => $value['confirmed'],
				'Withdrawn'       => $value['withdrawn'],
				'Provider status' => array(),
			);
			foreach ( $value['deliveries'] as $provider => $delivery ) {
				if ( ! is_array( $delivery ) || ! is_string( $delivery['status'] ?? null ) ) {
					return self::vwv_error( 'privacy_state' );
				}
				$fields['Provider status'][ $provider ] = $delivery['status'];
			}
			$next['withdrawn']          = true;
			$next['subject']['session'] = str_repeat( '0', 64 );
			$next['subject']['email']   = '';
			$next['subject']['first']   = '';
			$next['subject']['last']    = '';
			$path                       = array( 'audience', 'receipts', $key );
		} elseif ( 'socialtx' === $kind ) {
			$fields           = array_intersect_key( $value, array_flip( array( 'provider', 'intent', 'created', 'expires', 'used' ) ) );
			$next['used']     = true;
			$next['verifier'] = '';
			$next['nonce']    = '';
			$next['session']  = '';
			$next['expires']  = 0;
			$path             = array( 'social', 'transactions', $key );
		} else {
			$owned                              = $context['subject'] > 0 && in_array( $context['subject'], array( $value['user'], $value['local_user'] ), true );
			$fields                             = array(
				'Provider'                   => $value['provider'],
				'Email assertion'            => $value['identity']['email'],
				'Email verified by provider' => $value['identity']['email_verified'],
				'Status'                     => $value['status'],
			);
			$next['identity']['email']          = '';
			$next['identity']['email_verified'] = false;
			if ( $owned ) {
				$fields['Name']           = $value['identity']['name'];
				$next['identity']['name'] = '';
				$next['session']          = '';
				$next['status']           = 'revoked';
			}
			$path = array( 'social', 'receipts', $key );
		}
		$fields['Retained recovery data'] = __( 'Operation references, original ownership and uncertain external effects remain for recovery. Local erasure does not delete provider data or a WordPress account.', 'vaultweave' );
		$json                             = wp_json_encode( array( $value, $next, $fields ) );
		if ( ! is_string( $json ) || strlen( $json ) > 262144 ) {
			return self::vwv_error( 'privacy_capacity' );
		}
		return array(
			'kind'     => $kind,
			'path'     => $path,
			'raw'      => $value,
			'next'     => $next,
			'fields'   => $fields,
			'retained' => true,
		);
	}

	/**
	 * Reads one exact positive-owner identity aggregate.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param string $key Exact record or identity reference.
	 * @param int    $user Original positive native owner.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_social_expected( array $state, string $key, int $user ) {
		$data = self::vwv_audience_namespace( $state, 'social' );
		if ( is_wp_error( $data ) || ! self::vwv_audience_digest( $key ) || $user < 1 ) {
			return self::vwv_error( 'privacy_state' );
		}
		$retirement = $data['receipts'][ hash( 'sha256', 'retired:' . $key ) ] ?? null;
		$identity   = $data['identities'][ $key ] ?? 0;
		if ( $identity !== $user || ( null !== $retirement && $retirement['user'] !== $user ) ) {
			return self::vwv_error( 'privacy_retained' );
		}
		$provider = null !== $retirement ? $retirement['provider'] : '';
		$client   = null !== $retirement ? $retirement['client'] : '';
		$receipts = array();
		foreach ( $data['receipts'] as $id => $row ) {
			if ( isset( $row['kind'] ) || $row['key'] !== $key ) {
				continue;
			}
			if ( ( '' !== $provider && $row['provider'] !== $provider ) || ( '' !== $client && $row['config']['client'] !== $client ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			$provider        = $row['provider'];
			$client          = $row['config']['client'];
			$receipts[ $id ] = $row;
		}
		if ( '' === $provider || '' === $client ) {
			return self::vwv_error( 'privacy_retained' );
		}
		return array(
			'schema'     => 1,
			'key'        => $key,
			'provider'   => $provider,
			'client'     => $client,
			'user'       => $user,
			'identity'   => $identity,
			'retirement' => $retirement,
			'receipts'   => $receipts,
		);
	}

	/**
	 * Prepares a stable privacy-plan identity projection.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param array  $context Confirmed native privacy request context.
	 * @param string $key Exact record or identity reference.
	 * @param int    $now Fixed account-plan time.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_social_record( array $state, array $context, string $key, int $now ) {
		$expected = self::vwv_social_expected( $state, $key, $context['subject'] );
		if ( is_wp_error( $expected ) || ! is_callable( array( 'VWV_Social', 'vwv_privacy_project' ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$revision  = substr( hash_hmac( 'sha256', 'social-erasure:' . $context['key'] . ':' . $now . ':' . $key, wp_salt( 'auth' ) ), 0, 32 );
		$prepared  = array(
			'schema'    => 1,
			'locator'   => 'socialidentity:' . $key,
			'run'       => $context['key'],
			'plan_time' => $now,
			'revision'  => $revision,
			'user'      => $context['subject'],
			'before'    => self::vwv_privacy_account_hash( $expected ),
			'after'     => str_repeat( '0', 64 ),
		);
		$projected = VWV_Social::vwv_privacy_project( $state, $expected, $prepared );
		if ( is_wp_error( $projected ) ) {
			return $projected;
		}
		$next = self::vwv_social_expected( $projected, $key, $context['subject'] );
		if ( is_wp_error( $next ) ) {
			return $next;
		}
		return array(
			'kind'     => 'socialidentity',
			'path'     => array( 'social', 'identities', $key ),
			'raw'      => $expected,
			'next'     => $next,
			'fields'   => array(
				'Provider'               => $expected['provider'],
				'Linked account'         => $expected['user'],
				'Retired'                => true === ( $expected['retirement']['active'] ?? false ),
				'Retained recovery data' => __( 'The original positive account binding and uncertain registration effects remain to prevent identity migration and duplicate accounts.', 'vaultweave' ),
			),
			'retained' => true,
		);
	}

	/**
	 * Checks the actual active native erasure and exact retained account plan.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param string $locator Exact account-plan locator.
	 * @param array  $expected Exact existing identity aggregate.
	 * @param array  $prepared Fixed plan-bound retirement facts.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	public static function vwv_audience_erasure( array $state, string $locator, array $expected, array $prepared ) {
		$work   = self::vwv_privacy_work( $state );
		$active = self::$vwv_privacy_active;
		$record = is_array( $work ) ? ( $work['runs'][ $prepared['run'] ?? '' ]['account']['records'][ $locator ] ?? null ) : null;
		if ( is_wp_error( $work ) || 'erase' !== ( $active['mode'] ?? null ) || ( $active['subject'] ?? null ) !== ( $expected['user'] ?? null ) || ( $active['binding'] ?? null ) !== ( $prepared['run'] ?? null ) || ( $active['lease'] ?? null ) !== ( $work['lease']['id'] ?? null ) || ( $work['lease']['run'] ?? null ) !== ( $prepared['run'] ?? null ) || null === $record || array( 'social', 'identities', $expected['key'] ?? '' ) !== $record['path'] || ( $prepared['locator'] ?? null ) !== $locator || ( $prepared['before'] ?? null ) !== $record['before'] || ( $prepared['after'] ?? null ) !== $record['after'] || ( $work['runs'][ $prepared['run'] ]['account']['time'] ?? null ) !== ( $prepared['plan_time'] ?? null ) || ! hash_equals( $record['before'], self::vwv_privacy_account_hash( $expected ) ) ) {
			return self::vwv_error( 'privacy_stale' );
		}
		$projection = VWV_Social::vwv_privacy_project( $state, $expected, $prepared );
		$after      = is_wp_error( $projection ) ? $projection : self::vwv_social_expected( $projection, $expected['key'], $expected['user'] );
		if ( is_wp_error( $after ) || ! hash_equals( $record['after'], self::vwv_privacy_account_hash( $after ) ) ) {
			return self::vwv_error( 'privacy_stale' );
		}
		return $prepared;
	}

	/**
	 * Applies a claimed identity projection or accepts its exact replay.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied candidate.
	 * @param array  $context Confirmed native privacy request context.
	 * @param string $key Exact record or identity reference.
	 * @param array  $record Retained account-plan record.
	 * @param int    $time Fixed account-plan time.
	 * @return array|WP_Error Validated facts or unavailable operation.
	 */
	private static function vwv_social_erase( array $state, array $context, string $key, array $record, int $time ) {
		$current = self::vwv_social_record( $state, $context, $key, $time );
		if ( is_wp_error( $current ) ) {
			return $current;
		}
		$hash = self::vwv_privacy_account_hash( $current['raw'] );
		if ( hash_equals( $record['after'], $hash ) ) {
			return $state;
		}
		if ( ! hash_equals( $record['before'], $hash ) || ! hash_equals( $record['after'], self::vwv_privacy_account_hash( $current['next'] ) ) ) {
			return self::vwv_error( 'privacy_restart' );
		}
		$prepared = array(
			'schema'    => 1,
			'locator'   => 'socialidentity:' . $key,
			'run'       => $context['key'],
			'plan_time' => $time,
			'revision'  => $current['next']['retirement']['revision'],
			'user'      => $context['subject'],
			'before'    => $record['before'],
			'after'     => $record['after'],
		);
		return VWV_Social::vwv_privacy_retire_state( $state, $current['raw'], $prepared );
	}

	/**
	 * Read bounded personal composition metadata without exposing credentials.
	 *
	 * @param array $state Current authoritative state.
	 * @return array|WP_Error Valid raw composition namespace or an error.
	 */
	private static function vwv_audience_ui( $state ) {
		$ui = $state['audience_ui'] ?? array(
			'schema'      => 1,
			'revision'    => 0,
			'envelopes'   => array(),
			'definitions' => array(),
			'sessions'    => array(),
			'cookies'     => array(),
			'oauth'       => array(),
		);
		if ( ! is_array( $ui ) || array_keys( $ui ) !== array( 'schema', 'revision', 'envelopes', 'definitions', 'sessions', 'cookies', 'oauth' ) || 1 !== $ui['schema'] || ! is_int( $ui['revision'] ) || $ui['revision'] < 0 ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( array(
			'envelopes'   => 10,
			'definitions' => 10000,
			'sessions'    => 5000,
			'cookies'     => 10000,
			'oauth'       => 1000,
		) as $key => $limit ) {
			if ( ! is_array( $ui[ $key ] ) || count( $ui[ $key ] ) > $limit ) {
				return self::vwv_error( 'privacy_capacity' );
			}
		}
		foreach ( array(
			'audiencesession' => 'sessions',
			'audiencecookie'  => 'cookies',
			'audienceoauth'   => 'oauth',
		) as $kind => $map ) {
			foreach ( $ui[ $map ] as $key => $value ) {
				if ( is_wp_error( self::vwv_audience_ui_record( $kind, $key, $value ) ) ) {
					return self::vwv_error( 'privacy_state' );
				}
			}
		}
		return $ui;
	}

	/**
	 * Project one already attributed personal row; this grants no erasure authority.
	 *
	 * @param string $kind Exact composition record kind.
	 * @param string $key Native digest or provider key.
	 * @param array  $value Unmodified stored personal row.
	 * @return array|WP_Error Safe fields and deterministic minimization.
	 */
	private static function vwv_audience_ui_record( $kind, $key, $value ) {
		if ( ! is_array( $value ) || ( 'audienceoauth' !== $kind && ! self::vwv_audience_digest( $key ) ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		$next     = $value;
		$retained = true;
		if ( 'audiencesession' === $kind ) {
			if ( array( 'expires' ) !== array_keys( $value ) || ! is_int( $value['expires'] ) || $value['expires'] < 1 ) {
				return self::vwv_error( 'privacy_state' );
			}
			$path     = array( 'audience_ui', 'sessions', $key );
			$fields   = array( 'Continuity expires' => $value['expires'] );
			$next     = null;
			$retained = false;
		} elseif ( 'audiencecookie' === $kind ) {
			if ( array( 'binding', 'status', 'expires' ) !== array_keys( $value ) || ! self::vwv_audience_digest( $value['binding'] ) || ! in_array( $value['status'], array( 'started', 'issued' ), true ) || ! is_int( $value['expires'] ) || $value['expires'] < 1 ) {
				return self::vwv_error( 'privacy_state' );
			}
			$path            = array( 'audience_ui', 'cookies', $key );
			$fields          = array(
				'Cookie effect status' => $value['status'],
				'Expires'              => $value['expires'],
				'Retained'             => 'The effect tombstone prevents a duplicate or uncertain cookie issuance.',
			);
			$next['binding'] = str_repeat( '0', 64 );
		} elseif ( 'audienceoauth' === $kind ) {
			if ( ( ! in_array( $key, array( 'kit', 'zoho' ), true ) && ! self::vwv_audience_digest( $key ) ) || ! in_array( array_keys( $value ), array( array( 'binding', 'state', 'status', 'expires' ), array( 'binding', 'state', 'status', 'expires', 'owner' ) ), true ) || ! self::vwv_audience_digest( $value['binding'] ) || ! self::vwv_audience_digest( $value['state'] ) || ! in_array( $value['status'], array( 'pending', 'started', 'complete' ), true ) || ! is_int( $value['expires'] ) || $value['expires'] < 1 || ( array_key_exists( 'owner', $value ) && ( ! is_int( $value['owner'] ) || $value['owner'] < 0 ) ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			$path   = array( 'audience_ui', 'oauth', $key );
			$fields = array(
				'OAuth effect status' => $value['status'],
				'Expires'             => $value['expires'],
				'Original manager'    => $value['owner'] ?? 0,
				'Retained'            => 'Original operation ownership and uncertainty are retained; configuration and credentials are not personal-account exports.',
			);
		} else {
			return self::vwv_error( 'privacy_state' );
		}
		return array(
			'kind'     => $kind,
			'path'     => $path,
			'raw'      => $value,
			'next'     => $next,
			'fields'   => $fields,
			'retained' => $retained,
		);
	}

	/**
	 * Attribute metadata only through pre-redaction native domain records.
	 *
	 * @param array $context Genuine privacy subject context.
	 * @param array $state Current authoritative state.
	 * @param array $rows Already validated subject inventory.
	 * @return array|WP_Error Additional personal metadata records.
	 */
	private static function vwv_audience_ui_records( $context, $state, $rows ) {
		$ui = self::vwv_audience_ui( $state );
		if ( is_wp_error( $ui ) ) {
			return $ui;
		}
		$sessions = array();
		$cookies  = array();
		foreach ( $rows as $row ) {
			if ( is_wp_error( $row ) ) {
				return $row;
			}
			if ( 'audience' === $row['kind'] ) {
				$sessions[ $row['raw']['subject']['session'] ] = true;
			} elseif ( 'proof' === $row['kind'] && in_array( $row['raw']['kind'] ?? null, array( 'audience_email', 'social_registration' ), true ) && is_array( $row['raw']['purpose'] ?? null ) && is_int( $row['raw']['accepted'] ?? null ) && $row['raw']['accepted'] > 0 && self::vwv_audience_digest( $row['raw']['session'] ?? null ) ) {
				$sessions[ $row['raw']['session'] ] = true;
			} elseif ( 'socialidentity' === $row['kind'] ) {
				foreach ( $row['raw']['receipts'] as $id => $receipt ) {
					$cookies[ $id ] = true;
					if ( self::vwv_audience_digest( $receipt['session'] ) ) {
						$sessions[ $receipt['session'] ] = true;
					}
				}
			}
		}
		unset( $sessions[ str_repeat( '0', 64 ) ] );
		$result = array();
		foreach ( array(
			'audiencesession' => 'sessions',
			'audiencecookie'  => 'cookies',
			'audienceoauth'   => 'oauth',
		) as $kind => $map ) {
			foreach ( $ui[ $map ] as $key => $value ) {
				$matches = ( 'audiencesession' === $kind && isset( $sessions[ $key ] ) ) || ( 'audiencecookie' === $kind && isset( $cookies[ $key ] ) ) || ( 'audienceoauth' === $kind && $context['subject'] > 0 && ( $value['owner'] ?? 0 ) === $context['subject'] );
				if ( $matches ) {
					$result[ $kind . ':' . $key ] = self::vwv_audience_ui_record( $kind, $key, $value );
				}
			}
		}
		return $result;
	}

	/**
	 * Reconstruct only an exact row already pinned by a genuine privacy plan.
	 *
	 * @param string $locator Stored exact locator.
	 * @param array  $record Stored before/after/path plan entry.
	 * @param array  $state Current authoritative state.
	 * @return array|null|WP_Error Row, absent erased session, or an error.
	 */
	private static function vwv_audience_ui_planned( $locator, $record, $state ) {
		$parts = explode( ':', $locator, 2 );
		$maps  = array(
			'audiencesession' => 'sessions',
			'audiencecookie'  => 'cookies',
			'audienceoauth'   => 'oauth',
		);
		if ( 2 !== count( $parts ) || ! isset( $maps[ $parts[0] ] ) || array( 'audience_ui', $maps[ $parts[0] ], $parts[1] ) !== $record['path'] ) {
			return self::vwv_error( 'privacy_restart' );
		}
		$value = $state['audience_ui'][ $maps[ $parts[0] ] ][ $parts[1] ] ?? null;
		if ( null === $value && 'audiencesession' === $parts[0] ) {
			return null;
		}
		return self::vwv_audience_ui_record( $parts[0], $parts[1], $value );
	}
}
