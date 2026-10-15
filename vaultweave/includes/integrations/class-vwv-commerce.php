<?php
/**
 * Native purchased-file entitlement and shared admission quota descriptors.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Rechecks native orders without persisting purchase claims or counters.
 *
 * @since 1.0.0
 */
final class VWV_Commerce {

	/**
	 * Describes genuine independent controls and their safe defaults.
	 *
	 * @since 1.0.0
	 * @return array Control defaults for main-owned configuration screens.
	 */
	public static function vwv_controls() {
		return array(
			'enabled'        => false,
			'products'       => array(),
			'variations'     => array(),
			'expires_after'  => 0,
			'count'          => 0,
			'reset_later'    => false,
			'saved_order_ip' => false,
		);
	}

	/**
	 * Validates explicit purchased parent or variation assignments.
	 *
	 * Parent IDs intentionally include their purchased variations. Variation
	 * IDs match that variation alone. Zero time/count means no extra limit.
	 *
	 * @since 1.0.0
	 * @param array $rule Typed assignment and allowance values.
	 * @return array|WP_Error Normalized rule or invalid configuration.
	 */
	public static function vwv_validate_rule( array $rule ) {
		$defaults = self::vwv_controls();
		unset( $defaults['enabled'] );
		if ( array_diff( array_keys( $rule ), array_keys( $defaults ) ) ) {
			return self::vwv_error( 'rule' );
		}
		$rule = array_merge( $defaults, $rule );
		foreach ( array( 'products', 'variations' ) as $key ) {
			if ( ! is_array( $rule[ $key ] ) || ! array_is_list( $rule[ $key ] ) || count( $rule[ $key ] ) > 50 ) {
				return self::vwv_error( 'rule' );
			}
			foreach ( $rule[ $key ] as $id ) {
				if ( ! is_int( $id ) || 1 > $id ) {
					return self::vwv_error( 'rule' );
				}
			}
			$rule[ $key ] = array_values( array_unique( $rule[ $key ] ) );
			sort( $rule[ $key ], SORT_NUMERIC );
		}
		if ( ! $rule['products'] && ! $rule['variations'] ) {
			return self::vwv_error( 'rule' );
		}
		foreach ( array( 'expires_after', 'count' ) as $key ) {
			if ( ! is_int( $rule[ $key ] ) || 0 > $rule[ $key ] || 315360000 < $rule[ $key ] ) {
				return self::vwv_error( 'rule' );
			}
		}
		if ( ! is_bool( $rule['reset_later'] ) || ! is_bool( $rule['saved_order_ip'] ) ) {
			return self::vwv_error( 'rule' );
		}
		return $rule;
	}

	/**
	 * Reads independently disabled defaults without manufacturing state.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @return array|WP_Error Typed namespace or corrupt state.
	 */
	private static function vwv_namespace( array $state ) {
		$data = array_key_exists( 'commerce', $state ) ? $state['commerce'] : array(
			'enabled' => false,
			'files'   => array(),
		);
		if ( ! is_array( $data ) || array_diff( array_keys( $data ), array( 'enabled', 'files' ) ) || ! is_bool( $data['enabled'] ?? null ) || ! is_array( $data['files'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		return $data;
	}

	/**
	 * Changes the native purchase switch with administrator authority.
	 *
	 * @since 1.0.0
	 * @param bool $enabled Explicit switch value.
	 * @return array|WP_Error Saved admission state or denial.
	 */
	public static function vwv_enable( $enabled ) {
		if ( ! is_bool( $enabled ) || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $enabled ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$data['enabled']   = $enabled;
				$state['commerce'] = $data;
				return $state;
			}
		);
	}

	/**
	 * Assigns one actual owned protected file without changing policies.
	 *
	 * @since 1.0.0
	 * @param int   $file Positive protected file ID.
	 * @param array $rule Typed product and allowance assignment.
	 * @return array|WP_Error Saved state or validation/ownership failure.
	 */
	public static function vwv_configure( $file, array $rule ) {
		$rule   = self::vwv_validate_rule( $rule );
		$record = is_int( $file ) && 0 < $file ? VWV_Store::vwv_record( $file ) : self::vwv_error( 'file' );
		if ( is_wp_error( $rule ) || is_wp_error( $record ) ) {
			return is_wp_error( $rule ) ? $rule : $record;
		}
		if ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) {
			return self::vwv_error( 'permission' );
		}
		$revision = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $rule, $revision ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$data['files'][ $file ] = array(
					'rule'     => $rule,
					'revision' => $revision,
				);
				$state['commerce']      = $data;
				return $state;
			}
		);
	}

	/**
	 * Reads the exact same-candidate assignment for shared policy composition.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @param int   $file Protected file ID.
	 * @return array|WP_Error Rule/revision, empty if unassigned, or malformed state.
	 */
	public static function vwv_assignments( array $state, $file ) {
		$data = self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ! is_int( $file ) || 1 > $file ) {
			return is_wp_error( $data ) ? $data : self::vwv_error( 'file' );
		}
		if ( ! isset( $data['files'][ $file ] ) ) {
			return array();
		}
		$row = $data['files'][ $file ];
		if ( ! is_array( $row ) || ! is_array( $row['rule'] ?? null ) || ! is_string( $row['revision'] ?? null ) || 1 !== preg_match( '/^[a-f0-9]{32}$/D', $row['revision'] ) ) {
			return self::vwv_error( 'state' );
		}
		$rule = self::vwv_validate_rule( $row['rule'] );
		return is_wp_error( $rule ) ? $rule : array(
			'rule'     => $rule,
			'revision' => $row['revision'],
		);
	}

	/**
	 * Reports actual availability without exposing order/customer information.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Disabled, configuration-required or ready status.
	 */
	public static function vwv_status() {
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		return array( 'status' => ! $data['enabled'] ? 'disabled' : ( self::vwv_native() && $data['files'] ? 'ready' : 'configuration_required' ) );
	}

	/**
	 * Requires the currently active native order API, not a browser claim.
	 *
	 * @since 1.0.0
	 * @return bool Whether actual WooCommerce APIs belong to an active plugin.
	 */
	private static function vwv_native() {
		if ( ! function_exists( 'wc_get_orders' ) || ! function_exists( 'wc_get_order' ) || ! class_exists( 'WC_Order' ) ) {
			return false;
		}
		$source = wp_normalize_path( ( new ReflectionFunction( 'wc_get_orders' ) )->getFileName() );
		foreach ( get_option( 'active_plugins', array() ) as $plugin ) {
			$directory = dirname( $plugin );
			if ( '.' !== $directory && str_starts_with( $source, trailingslashit( wp_normalize_path( WP_PLUGIN_DIR . '/' . $directory ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Resolves live current purchase evidence for an explicit authenticated buyer.
	 *
	 * @since 1.0.0
	 * @param int    $user Actual WordPress subject from trusted server context.
	 * @param int    $file Protected file ID.
	 * @param array  $rule Optional exact current assignment. Default empty.
	 * @param string $peer Optional trusted socket peer. Default empty; required for IP rules.
	 * @return array|WP_Error Internal evidence/limit descriptor or denial.
	 */
	public static function vwv_purchase( $user, $file, array $rule = array(), $peer = '' ) {
		$state = VWV_Admission::vwv_read();
		return is_wp_error( $state ) ? $state : self::vwv_limits( $state, $user, $file, $rule, $peer );
	}

	/**
	 * Checks entitlement only; main must separately enforce returned quota limits.
	 *
	 * @since 1.0.0
	 * @param int   $user Trusted current subject.
	 * @param int   $file Protected file ID.
	 * @param array $rule Current purchase rule.
	 * @return true|WP_Error Current entitlement or unavailable/denied result.
	 */
	public static function vwv_entitled( $user, $file, array $rule ) {
		$result = self::vwv_purchase( $user, $file, $rule );
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Builds a quota descriptor from this exact candidate and current native facts.
	 *
	 * No counter is changed here. Main reserves this descriptor in the same
	 * Admission CAS as every other policy budget, with a trusted socket peer.
	 *
	 * @since 1.0.0
	 * @param array  $state Current admission candidate, never a cached claim.
	 * @param int    $user Actual authenticated buyer.
	 * @param int    $file Assigned protected file ID.
	 * @param array  $rule Optional exact current assignment. Default empty.
	 * @param string $peer Optional trusted socket peer. Default empty.
	 * @return array|WP_Error Typed evidence and quota descriptor or denial.
	 */
	public static function vwv_limits( array $state, $user, $file, array $rule = array(), $peer = '' ) {
		$data = self::vwv_namespace( $state );
		$row  = self::vwv_assignments( $state, $file );
		if ( is_wp_error( $data ) || is_wp_error( $row ) ) {
			return is_wp_error( $data ) ? $data : $row;
		}
		if ( ! $data['enabled'] || ! self::vwv_native() ) {
			return self::vwv_error( 'unavailable' );
		}
		if ( ! $row || ! is_int( $user ) || 1 > $user || ! get_userdata( $user ) ) {
			return self::vwv_error( 'denied' );
		}
		if ( $rule ) {
			$rule = self::vwv_validate_rule( $rule );
			if ( is_wp_error( $rule ) || $rule !== $row['rule'] ) {
				return self::vwv_error( 'stale_rule' );
			}
		}
		$rule = $row['rule'];
		if ( $rule['saved_order_ip'] && ( ! is_string( $peer ) || false === filter_var( $peer, FILTER_VALIDATE_IP ) ) ) {
			return self::vwv_error( 'peer' );
		}
		$choices = array();
		for ( $page = 1; $page <= 20; ++$page ) {
			$orders = wc_get_orders(
				array(
					'customer_id' => $user,
					'limit'       => 50,
					'paged'       => $page,
					'orderby'     => 'ID',
					'order'       => 'ASC',
					'return'      => 'ids',
					'type'        => 'shop_order',
				)
			);
			if ( ! is_array( $orders ) ) {
				return self::vwv_error( 'native' );
			}
			foreach ( $orders as $order_id ) {
				$order = wc_get_order( $order_id );
				if ( ! $order instanceof WC_Order || $order->get_customer_id() !== $user || ! $order->is_paid() || ! $order->is_download_permitted() || ! in_array( $order->get_status(), array( 'processing', 'completed' ), true ) ) {
					continue;
				}
				$date = $order->get_date_paid();
				if ( ! $date instanceof WC_DateTime || $date->getTimestamp() > time() || 1 > $date->getTimestamp() ) {
					continue;
				}
				foreach ( $order->get_items( 'line_item' ) as $item_id => $item ) {
					if ( ! $item instanceof WC_Order_Item_Product || 0 >= $item->get_quantity() || ( ! in_array( $item->get_product_id(), $rule['products'], true ) && ! in_array( $item->get_variation_id(), $rule['variations'], true ) ) || 0 !== $order->get_qty_refunded_for_item( $item_id ) || 0.0 !== (float) $order->get_total_refunded_for_item( $item_id ) ) {
						continue;
					}
					$choices[] = array(
						'order' => $order->get_id(),
						'item'  => $item->get_id(),
						'paid'  => $date->getTimestamp(),
						'ip'    => $order->get_customer_ip_address(),
					);
				}
			}
			if ( count( $orders ) < 50 ) {
				break;
			}
			if ( 20 === $page ) {
				return self::vwv_error( 'order_bound' );
			}
		}
		if ( ! $choices ) {
			return self::vwv_error( 'denied' );
		}
		usort(
			$choices,
			static function ( $first, $second ) {
				return array( $first['paid'], $first['order'], $first['item'] ) <=> array( $second['paid'], $second['order'], $second['item'] );
			}
		);
		$choice  = $rule['reset_later'] ? $choices[ count( $choices ) - 1 ] : $choices[0];
		$expires = $rule['expires_after'] ? $choice['paid'] + $rule['expires_after'] : 0;
		if ( ( $expires && time() >= $expires ) || ( $rule['saved_order_ip'] && ( false === filter_var( $choice['ip'], FILTER_VALIDATE_IP ) || inet_pton( $peer ) !== inet_pton( $choice['ip'] ) ) ) ) {
			return self::vwv_error( 'denied' );
		}
		$generation = $rule['reset_later'] ? $choice['paid'] . ':' . $choice['order'] : 'initial';
		return array(
			'adapter'             => 'woocommerce',
			'assignment_revision' => $row['revision'],
			'generation'          => $generation,
			'key'                 => 'wc:' . $file . ':' . $user . ':' . $generation,
			'count'               => $rule['count'],
			'expires'             => $expires,
			'bytes'               => 0,
			'period'              => 0,
			'concurrent'          => 0,
			'order'               => $choice['order'],
			'item'                => $choice['item'],
			'paid'                => $choice['paid'],
		);
	}

	/**
	 * Produces a safe actionable error without private order data.
	 *
	 * @since 1.0.0
	 * @param string $reason Machine-readable failure category.
	 * @return WP_Error Configuration or entitlement failure.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_commerce_' . $reason, __( 'Review the enabled purchase integration, assigned products and current paid order.', 'vaultweave' ) );
	}
}
