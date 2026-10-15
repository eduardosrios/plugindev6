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
			'method'   => array( 'GET', 'HEAD' ),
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
	 * @param int $id Plugin event post ID.
	 * @return array|WP_Error Safe row excluding request identifiers and arbitrary fields.
	 */
	private static function vwv_row( $id ) {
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
		return $row;
	}

	/**
	 * Authorizes and filters retained events before any pagination or totals.
	 *
	 * @since 1.0.0
	 * @param array $filters Typed filter values.
	 * @param bool  $internal Optional. Trusted summary worker only. Default false.
	 * @return array|WP_Error Complete bounded authorized rows and exact interval.
	 */
	private static function vwv_collect( array $filters, $internal = false ) {
		$allowed = array( 'file', 'actor', 'recipient', 'version', 'outcome', 'browser', 'referrer', 'from', 'to', 'timezone', 'personal' );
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
		$interval = self::vwv_interval( $filters );
		if ( is_wp_error( $interval ) ) {
			return $interval;
		}
		$rows = array();
		for ( $page = 1; $page <= 21; ++$page ) {
			$ids = self::vwv_ids( $page, 500 );
			if ( 21 === $page && $ids ) {
				return new WP_Error( 'vwv_report_limit', __( 'This report exceeds 10,000 retained events. Use the paged privacy tools or reduce retained activity before requesting complete totals.', 'vaultweave' ) );
			}
			foreach ( $ids as $id ) {
				$row = self::vwv_row( $id );
				if ( is_wp_error( $row ) ) {
					return $row;
				}
				if ( $personal ) {
					if ( $row['actor'] !== $user && $row['recipient'] !== $user ) {
						continue;
					}
					if ( $row['file'] && ! VWV_Policy::vwv_visible( $row['file'], $user ) ) {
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
				if ( $matches ) {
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
			}
			if ( count( $ids ) < 500 ) {
				break;
			}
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
		if ( ! is_int( $page ) || $page < 1 || $page > 10001 || ! is_int( $per_page ) || $per_page < 1 || $per_page > 100 ) {
			return self::vwv_error();
		}
		$result = self::vwv_collect( $filters );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$result['total'] = count( $result['rows'] );
		$result['pages'] = (int) ceil( $result['total'] / $per_page );
		$result['page']  = $page;
		$result['rows']  = array_slice( $result['rows'], ( $page - 1 ) * $per_page, $per_page );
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
		if ( is_wp_error( $collected ) ) {
			return $collected;
		}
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
	 * Deletes one bounded batch of expired plugin event posts only.
	 *
	 * @since 1.0.0
	 * @param int|null $now Optional. Trusted maintenance time, default current time.
	 * @return array|WP_Error Actual removed IDs and whether another due batch may remain.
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
		$cutoff  = $now - $days * DAY_IN_SECONDS;
		$query   = new WP_Query(
			array(
				'post_type'      => 'vwv_event',
				'post_status'    => 'private',
				'fields'         => 'ids',
				'posts_per_page' => 100,
				'orderby'        => 'ID',
				'order'          => 'ASC',
				'no_found_rows'  => true,
				'date_query'     => array(
					array(
						'column'    => 'post_date_gmt',
						'before'    => gmdate( 'Y-m-d H:i:s', $cutoff ),
						'inclusive' => false,
					),
				),
			)
		);
		$removed = array();
		foreach ( $query->posts as $id ) {
			$row = self::vwv_row( $id );
			if ( is_wp_error( $row ) || $row['time'] >= $cutoff ) {
				continue;
			}
			if ( wp_delete_post( $id, true ) ) {
				$removed[] = $id;
			}
		}
		return array(
			'removed' => $removed,
			'more'    => 100 === count( $query->posts ),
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
			'exporter_friendly_name' => __( 'VaultWeave activity', 'vaultweave' ),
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
			'eraser_friendly_name' => __( 'VaultWeave activity', 'vaultweave' ),
			'callback'             => array( __CLASS__, 'vwv_erase_personal' ),
		);
		return $erasers;
	}

	/**
	 * Exports only events associated with the exact confirmed current user email.
	 *
	 * @since 1.0.0
	 * @param string $email Confirmed subject email supplied by WordPress privacy workflow.
	 * @param int    $page Optional. Positive stable scan page. Default 1.
	 * @return array WordPress data/done exporter response.
	 */
	public static function vwv_export_personal( $email, $page = 1 ) {
		$result = array(
			'data' => array(),
			'done' => true,
		);
		if ( ! is_string( $email ) || ! is_email( $email ) || ! is_int( $page ) || $page < 1 ) {
			return $result;
		}
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return $result;
		}
		$ids = self::vwv_ids( $page, 100 );
		foreach ( $ids as $id ) {
			$row = self::vwv_row( $id );
			if ( is_wp_error( $row ) || ( (int) $user->ID !== $row['actor'] && (int) $user->ID !== $row['recipient'] ) ) {
				continue;
			}
			$data = array();
			foreach ( array( 'time', 'file', 'version', 'outcome', 'reason', 'bytes', 'method', 'delivery' ) as $key ) {
				$data[] = array(
					'name'  => $key,
					'value' => 'time' === $key ? gmdate( 'Y-m-d\TH:i:s\Z', $row[ $key ] ) : (string) $row[ $key ],
				);
			}
			if ( $row['actor'] === (int) $user->ID ) {
				foreach ( array( 'ip', 'browser', 'referrer' ) as $key ) {
					$data[] = array(
						'name'  => $key,
						'value' => $row[ $key ],
					);
				}
			}
			$result['data'][] = array(
				'group_id'    => 'vwv-activity',
				'group_label' => __( 'Protected file activity', 'vaultweave' ),
				'item_id'     => 'vwv-event-' . $id,
				'data'        => $data,
			);
		}
		$result['done'] = count( $ids ) < 100;
		return $result;
	}

	/**
	 * Anonymizes only the confirmed subject's event identifiers in stable pages.
	 *
	 * @since 1.0.0
	 * @param string $email Confirmed subject email supplied by WordPress privacy workflow.
	 * @param int    $page Optional. Positive stable scan page. Default 1.
	 * @return array WordPress items_removed/items_retained/messages/done response.
	 */
	public static function vwv_erase_personal( $email, $page = 1 ) {
		$result = array(
			'items_removed'  => false,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => true,
		);
		if ( ! is_string( $email ) || ! is_email( $email ) || ! is_int( $page ) || $page < 1 ) {
			return $result;
		}
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return $result;
		}
		$ids = self::vwv_ids( $page, 100 );
		foreach ( $ids as $id ) {
			$data = get_post_meta( $id, '_vwv_event', true );
			if ( ! is_array( $data ) ) {
				continue;
			}
			$next            = $data;
			$actor_match     = ( $data['actor'] ?? null ) === (int) $user->ID;
			$recipient_match = ( $data['recipient'] ?? null ) === (int) $user->ID;
			$author_match    = (int) get_post_field( 'post_author', $id ) === (int) $user->ID;
			if ( $actor_match ) {
				$next['actor'] = 0;
				foreach ( array( 'ip', 'browser', 'referrer', 'request_id' ) as $key ) {
					unset( $next[ $key ] );
				}
			}
			if ( $recipient_match ) {
				$next['recipient'] = 0;
			}
			if ( $actor_match || $recipient_match ) {
				$next['link'] = 0;
			}
			if ( $next === $data && ! $author_match ) {
				continue;
			}
			$saved = $next === $data || update_post_meta( $id, '_vwv_event', wp_slash( $next ), $data );
			if ( $saved && $author_match ) {
				$author = wp_update_post(
					array(
						'ID'          => $id,
						'post_author' => 0,
					),
					true
				);
				if ( is_wp_error( $author ) ) {
					$saved = false;
				}
			}
			$result['items_removed']  = $result['items_removed'] || (bool) $saved;
			$result['items_retained'] = $result['items_retained'] || ! $saved;
		}
		if ( $result['items_retained'] ) {
			$result['messages'][] = __( 'Some activity identifiers changed concurrently or could not be erased. Retry this privacy request.', 'vaultweave' );
		}
		$result['done'] = count( $ids ) < 100;
		return $result;
	}
}
