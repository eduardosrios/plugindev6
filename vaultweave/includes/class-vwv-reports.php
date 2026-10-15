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
		if ( null !== $work['lease'] && ( ! is_array( $work['lease'] ) || ! is_string( $work['lease']['id'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $work['lease']['id'] ) || ! is_string( $work['lease']['run'] ?? null ) || ! isset( $work['runs'][ $work['lease']['run'] ] ) || ! is_int( $work['lease']['started'] ?? null ) || $work['lease']['started'] < 0 ) ) {
			return self::vwv_error( 'privacy_state' );
		}
		foreach ( $work['runs'] as $key => $run ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_array( $run ) || ! in_array( $run['mode'] ?? null, array( 'export', 'erase', 'retention' ), true ) || ! is_string( $run['binding'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $run['binding'] ) || ! is_bool( $run['done'] ?? null ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			foreach ( array( 'cursor', 'high', 'page', 'epoch', 'cutoff', 'days' ) as $field ) {
				if ( ! isset( $run[ $field ] ) || ! is_int( $run[ $field ] ) || $run[ $field ] < 0 || $run[ $field ] >= PHP_INT_MAX - 1 ) {
					return self::vwv_error( 'privacy_state' );
				}
			}
			if ( $run['cursor'] > $run['high'] || ! array_key_exists( 'pending', $run ) || ! array_key_exists( 'receipt', $run ) ) {
				return self::vwv_error( 'privacy_state' );
			}
			foreach ( array( 'pending', 'receipt' ) as $field ) {
				$batch = $run[ $field ];
				if ( null === $batch ) {
					continue;
				}
				if ( ! is_array( $batch ) || ! is_int( $batch['page'] ?? null ) || $batch['page'] < 1 || ! is_array( $batch['ids'] ?? null ) || count( $batch['ids'] ) > 100 || ! is_bool( $batch['done'] ?? null ) || ! is_array( $batch['hashes'] ?? null ) || count( $batch['hashes'] ) > 100 || ! is_array( $batch['removed'] ?? null ) || count( $batch['removed'] ) > 100 || ! is_bool( $batch['changed'] ?? null ) ) {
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
				$expected_done = count( $batch['ids'] ) < 100;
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
		return array(
			'key'     => $binding,
			'binding' => $binding,
			'subject' => $subject,
			'mode'    => $mode,
			'days'    => 0,
			'cutoff'  => 0,
		);
	}

	/**
	 * Queries bounded event IDs using a scoped, prepared keyset predicate.
	 *
	 * @since 1.0.0
	 * @param int  $cursor Exclusive lower ID.
	 * @param int  $high Inclusive high-water ID.
	 * @param bool $maximum Optional. Read the current maximum only. Default false.
	 * @return array|WP_Error Strict ascending event IDs, or a query failure.
	 */
	private static function vwv_privacy_ids( int $cursor, int $high, bool $maximum = false ) {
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
					'post_type'        => 'vwv_event',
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
			$next['actor'] = 0;
			foreach ( array( 'ip', 'browser', 'referrer', 'request_id' ) as $field ) {
				unset( $next[ $field ] );
			}
		}
		if ( $recipient ) {
			$next['recipient'] = 0;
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
	 * Executes a bounded page with prepared IDs and a durable retry receipt.
	 *
	 * @since 1.0.0
	 * @param array $context Verified server-side invocation context.
	 * @param int   $page Native page, or zero for the next retention batch.
	 * @return array|WP_Error Native response or explicit interrupted/restart error.
	 */
	private static function vwv_privacy_execute( array $context, int $page ) {
		$maximum = self::vwv_privacy_ids( 0, PHP_INT_MAX - 2, true );
		if ( is_wp_error( $maximum ) ) {
			return $maximum;
		}
		$claim = self::vwv_privacy_claim( $context, $page, $maximum[0] ?? 0 );
		if ( is_wp_error( $claim ) ) {
			return $claim;
		}
		$run    = $claim['run'];
		$actual = $claim['page'];
		$export = 'export' === $context['mode'];
		$result = null;
		try {
			$replay = null !== $run['receipt'] && $actual === $run['receipt']['page'];
			$batch  = $replay ? $run['receipt'] : $run['pending'];
			if ( null === $batch ) {
				$ids = self::vwv_privacy_ids( $run['cursor'], $run['high'] );
				if ( is_wp_error( $ids ) ) {
					return $ids;
				}
				$batch          = array(
					'page'    => $actual,
					'ids'     => $ids,
					'done'    => count( $ids ) < 100,
					'hashes'  => array(),
					'removed' => array(),
					'changed' => false,
				);
				$run['pending'] = $batch;
				$prepared       = self::vwv_privacy_commit( $claim['lease'], $run );
				if ( is_wp_error( $prepared ) ) {
					return $prepared;
				}
			}
			$data = array();
			foreach ( $batch['ids'] as $id ) {
				if ( ! $export && ! get_post( $id ) ) {
					continue;
				}
				$event = self::vwv_privacy_event( $id );
				if ( is_wp_error( $event ) ) {
					return $event;
				}
				if ( $export ) {
					if ( $replay && ( ! isset( $batch['hashes'][ $id ] ) || ! hash_equals( $batch['hashes'][ $id ], $event['hash'] ) ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
					$batch['hashes'][ $id ] = $event['hash'];
					$item                   = self::vwv_privacy_item( $id, $event['row'], $context['subject'] );
					if ( null !== $item ) {
						// Core preserves string keys, so a retried page cannot append fields.
						$data[ 'vwv-events:' . $item['item_id'] ] = $item;
					}
				} elseif ( 'erase' === $context['mode'] ) {
					$erased = self::vwv_privacy_erase_event( $id, $event, $context['subject'] );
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
				foreach ( $batch['hashes'] as $id => $hash ) {
					$check = self::vwv_privacy_event( $id );
					if ( is_wp_error( $check ) || ! hash_equals( $hash, $check['hash'] ) ) {
						return self::vwv_error( 'privacy_restart' );
					}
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
			} elseif ( 'erase' === $context['mode'] ) {
				$result = array(
					'items_removed'  => $batch['changed'],
					'items_retained' => false,
					'messages'       => array(),
					'done'           => $batch['done'],
				);
			} else {
				$result = array(
					'removed' => $batch['removed'],
					'more'    => ! $batch['done'],
				);
			}
		} finally {
			$released = self::vwv_privacy_commit( $claim['lease'], null, true );
			if ( is_wp_error( $released ) ) {
				return self::vwv_error( 'privacy_uncertain' );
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
				'mode'    => $work['runs'][ $lease['run'] ]['mode'],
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
}
