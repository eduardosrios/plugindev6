<?php
/**
 * Live local membership and course entitlements.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Keeps provider assignments separate from authoritative delivery policies.
 *
 * Provider APIs receive the explicit WordPress subject. No membership result
 * is persisted here, and an absent or disabled adapter never grants access.
 *
 * @since 1.0.0
 */
final class VWV_Entitlements {

	/**
	 * Lists the supported local adapters and their resource meanings.
	 *
	 * @since 1.0.0
	 * @return array<string,array<string,string>>
	 */
	public static function vwv_adapters() {
		return array(
			'uam'               => array(
				'label'    => 'User Access Manager',
				'resource' => 'group',
			),
			'pmpro'             => array(
				'label'    => 'Paid Memberships Pro',
				'resource' => 'level',
			),
			'wc_memberships'    => array(
				'label'    => 'WooCommerce Memberships',
				'resource' => 'plan',
			),
			'wc_subscriptions'  => array(
				'label'    => 'WooCommerce Subscriptions',
				'resource' => 'product',
			),
			'armember'          => array(
				'label'    => 'ARMember',
				'resource' => 'plan',
			),
			'rcp'               => array(
				'label'    => 'Restrict Content Pro',
				'resource' => 'level',
			),
			'simple_membership' => array(
				'label'    => 'Simple Membership',
				'resource' => 'level',
			),
			'memberpress'       => array(
				'label'    => 'MemberPress',
				'resource' => 'product',
			),
			's2member'          => array(
				'label'    => 's2Member',
				'resource' => 'level',
			),
			'learndash'         => array(
				'label'    => 'LearnDash',
				'resource' => 'course',
			),
			'tutor_lms'         => array(
				'label'    => 'Tutor LMS',
				'resource' => 'course',
			),
		);
	}

	/**
	 * Validates a bounded rule without coercing browser strings into IDs.
	 *
	 * @since 1.0.0
	 * @param string $adapter Registered adapter ID.
	 * @param array  $rule Positive IDs and optional any/all match mode.
	 * @return array|WP_Error
	 */
	public static function vwv_validate_rule( $adapter, array $rule ) {
		if ( ! is_string( $adapter ) || ! isset( self::vwv_adapters()[ $adapter ] ) ) {
			return self::vwv_error( 'adapter', __( 'Choose a supported membership or course integration.', 'vaultweave' ) );
		}
		if ( array_diff( array_keys( $rule ), array( 'ids', 'match' ) ) || ! is_array( $rule['ids'] ?? null ) || ! array_is_list( $rule['ids'] ) || ! $rule['ids'] || count( $rule['ids'] ) > 50 || ! in_array( $rule['match'] ?? 'any', array( 'any', 'all' ), true ) ) {
			return self::vwv_error( 'rule', __( 'Choose one to fifty resource IDs and an any or all match mode.', 'vaultweave' ) );
		}
		foreach ( $rule['ids'] as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return self::vwv_error( 'rule', __( 'Each membership or course ID must be a positive integer.', 'vaultweave' ) );
			}
		}
		$ids = array_values( array_unique( $rule['ids'] ) );
		sort( $ids, SORT_NUMERIC );
		return array(
			'ids'   => $ids,
			'match' => $rule['match'] ?? 'any',
		);
	}

	/**
	 * Reads the namespace, preserving a missing namespace as disabled defaults.
	 *
	 * @since 1.0.0
	 * @param array $state Existing admission state.
	 * @return array|WP_Error
	 */
	private static function vwv_namespace( array $state ) {
		if ( ! array_key_exists( 'entitlements', $state ) ) {
			return array(
				'enabled' => array(),
				'files'   => array(),
			);
		}
		$settings = $state['entitlements'];
		if ( ! is_array( $settings ) || array_diff( array_keys( $settings ), array( 'enabled', 'files' ) ) || ! is_array( $settings['enabled'] ?? null ) || ! is_array( $settings['files'] ?? null ) ) {
			return self::vwv_error( 'state', __( 'Membership integration settings need recovery. Access was denied safely.', 'vaultweave' ) );
		}
		foreach ( $settings['enabled'] as $adapter => $enabled ) {
			if ( ! isset( self::vwv_adapters()[ $adapter ] ) || ! is_bool( $enabled ) ) {
				return self::vwv_error( 'state', __( 'A membership integration switch is invalid.', 'vaultweave' ) );
			}
		}
		return $settings;
	}

	/**
	 * Reads only the selected file's typed assignments for policy composition.
	 *
	 * Every returned row must be AND-composed with all existing policy layers.
	 * There is no implicit allow result and no policy mutation in this reader.
	 *
	 * @since 1.0.0
	 * @param array $state Existing admission state.
	 * @param int   $file Protected file ID, never a folder or global scope.
	 * @return array|WP_Error
	 */
	public static function vwv_assignments( array $state, $file ) {
		if ( ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'file', __( 'Choose a protected file.', 'vaultweave' ) );
		}
		$settings = self::vwv_namespace( $state );
		if ( is_wp_error( $settings ) ) {
			return $settings;
		}
		$rows = array_key_exists( $file, $settings['files'] ) ? $settings['files'][ $file ] : array();
		if ( ! is_array( $rows ) || count( $rows ) > count( self::vwv_adapters() ) ) {
			return self::vwv_error( 'state', __( 'The file membership assignments need recovery.', 'vaultweave' ) );
		}
		$result = array();
		foreach ( $rows as $adapter => $rule ) {
			if ( ! is_array( $rule ) ) {
				return self::vwv_error( 'state', __( 'A saved membership assignment is invalid.', 'vaultweave' ) );
			}
			$valid = self::vwv_validate_rule( $adapter, $rule );
			if ( is_wp_error( $valid ) ) {
				return $valid;
			}
			$result[] = array(
				'adapter' => $adapter,
				'rule'    => $valid,
			);
		}
		return $result;
	}

	/**
	 * Changes one integration switch without clearing assignments or policies.
	 *
	 * @since 1.0.0
	 * @param string $adapter Registered local adapter.
	 * @param bool   $enabled Whether live checks are enabled.
	 * @return array|WP_Error Updated admission state.
	 */
	public static function vwv_enable( $adapter, $enabled ) {
		if ( ! is_string( $adapter ) || ! isset( self::vwv_adapters()[ $adapter ] ) || ! is_bool( $enabled ) ) {
			return self::vwv_error( 'setting', __( 'Choose a supported integration and an on or off switch.', 'vaultweave' ) );
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $enabled ) {
				if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
					return self::vwv_error( 'permission', __( 'Only an administrator can switch membership integrations.', 'vaultweave' ) );
				}
				$settings = self::vwv_namespace( $state );
				if ( is_wp_error( $settings ) ) {
					return $settings;
				}
				$settings['enabled'][ $adapter ] = $enabled;
				$state['entitlements']           = $settings;
				return $state;
			}
		);
	}

	/**
	 * Assigns one adapter's rule atomically to explicit owned files.
	 *
	 * Other adapters and all inherited/file policies remain intact. This API
	 * cannot change global, category or folder assignments.
	 *
	 * @since 1.0.0
	 * @param array  $files One to one hundred explicit protected file IDs.
	 * @param string $adapter Registered local adapter.
	 * @param array  $rule Resource IDs and optional match mode.
	 * @return array|WP_Error Updated admission state.
	 */
	public static function vwv_assign( array $files, $adapter, array $rule ) {
		$valid = self::vwv_validate_rule( $adapter, $rule );
		return is_wp_error( $valid ) ? $valid : self::vwv_write_assignments( $files, $adapter, $valid );
	}

	/**
	 * Removes only one adapter's direct assignments from explicit owned files.
	 *
	 * @since 1.0.0
	 * @param array  $files One to one hundred explicit protected file IDs.
	 * @param string $adapter Registered local adapter.
	 * @return array|WP_Error Updated admission state.
	 */
	public static function vwv_unassign( array $files, $adapter ) {
		if ( ! is_string( $adapter ) || ! isset( self::vwv_adapters()[ $adapter ] ) ) {
			return self::vwv_error( 'adapter', __( 'Choose a supported membership integration.', 'vaultweave' ) );
		}
		return self::vwv_write_assignments( $files, $adapter, null );
	}

	/**
	 * Applies a bounded all-or-nothing assignment change with fresh ownership.
	 *
	 * @since 1.0.0
	 * @param array      $files Explicit protected files.
	 * @param string     $adapter Validated adapter.
	 * @param array|null $rule Validated rule, or null to remove.
	 * @return array|WP_Error
	 */
	private static function vwv_write_assignments( array $files, $adapter, $rule ) {
		if ( ! array_is_list( $files ) || ! $files || count( $files ) > 100 ) {
			return self::vwv_error( 'files', __( 'Select one to one hundred protected files.', 'vaultweave' ) );
		}
		foreach ( $files as $file ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				return self::vwv_error( 'files', __( 'Each selected file must have a positive integer ID.', 'vaultweave' ) );
			}
		}
		$files = array_values( array_unique( $files ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $files, $adapter, $rule ) {
				$settings = self::vwv_namespace( $state );
				if ( is_wp_error( $settings ) ) {
					return $settings;
				}
				foreach ( $files as $file ) {
					$record = VWV_Store::vwv_record( $file );
					if ( is_wp_error( $record ) ) {
						return $record;
					}
					if ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() < 1 || get_current_user_id() !== $record['owner'] ) ) {
						return self::vwv_error( 'permission', __( 'You can assign membership rules only to files you manage.', 'vaultweave' ) );
					}
					$existing = self::vwv_assignments( $state, $file );
					if ( is_wp_error( $existing ) ) {
						return $existing;
					}
					if ( null === $rule ) {
						unset( $settings['files'][ $file ][ $adapter ] );
						if ( empty( $settings['files'][ $file ] ) ) {
							unset( $settings['files'][ $file ] );
						}
					} else {
						$settings['files'][ $file ][ $adapter ] = $rule;
					}
				}
				$state['entitlements'] = $settings;
				return $state;
			}
		);
	}

	/**
	 * Evaluates live provider state for the explicit subject and resource rule.
	 *
	 * Errors mean integration/configuration failure; false means not entitled.
	 * Policy must accept strictly true and independently enforce every other
	 * audience, grant, workflow, time and delivery-budget requirement.
	 *
	 * @since 1.0.0
	 * @param string $adapter Registered local adapter.
	 * @param int    $user Actual WordPress subject ID.
	 * @param int    $file Protected file ID.
	 * @param array  $rule Typed resource IDs and match mode.
	 * @return bool|WP_Error
	 */
	public static function vwv_entitled( $adapter, $user, $file, array $rule ) {
		$valid = self::vwv_validate_rule( $adapter, $rule );
		if ( is_wp_error( $valid ) ) {
			return $valid;
		}
		if ( ! is_int( $file ) || $file < 1 || ! is_int( $user ) || $user < 0 ) {
			return self::vwv_error( 'subject', __( 'The membership subject or protected file is invalid.', 'vaultweave' ) );
		}
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$settings = self::vwv_namespace( $state );
		if ( is_wp_error( $settings ) ) {
			return $settings;
		}
		if ( true !== ( $settings['enabled'][ $adapter ] ?? false ) ) {
			return self::vwv_error( 'disabled', __( 'Enable this membership integration before using its access rules.', 'vaultweave' ) );
		}
		if ( 0 === $user || ! get_userdata( $user ) ) {
			return false;
		}
		try {
			if ( ! self::vwv_loaded( $adapter ) ) {
				return self::vwv_unavailable();
			}
			$matched = false;
			foreach ( $valid['ids'] as $id ) {
				$result = self::vwv_live( $adapter, $user, $id );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				if ( true !== $result && false !== $result ) {
					return self::vwv_error( 'response', __( 'The membership provider returned an unsupported response.', 'vaultweave' ) );
				}
				if ( 'all' === $valid['match'] && ! $result ) {
					return false;
				}
				$matched = $matched || $result;
			}
			return $matched;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'provider', __( 'The membership provider could not verify current access. Please check its installation.', 'vaultweave' ) );
		}
	}

	/**
	 * Requires the provider API to originate in a currently active plugin.
	 *
	 * Checking function existence alone accepts APIs left loaded after a plugin
	 * is deactivated in this request. Paths are derived from WordPress's current
	 * active plugin list and reflection, without guessing provider basenames.
	 *
	 * @since 1.0.0
	 * @param string $adapter Validated local adapter.
	 * @return bool
	 */
	private static function vwv_loaded( $adapter ) {
		$symbols = array(
			'uam'               => array( $GLOBALS['userAccessManager'] ?? null, 'getUserGroupHandler' ),
			'pmpro'             => 'pmpro_getSpecificMembershipLevelForUser',
			'wc_memberships'    => 'wc_memberships_is_user_active_member',
			'wc_subscriptions'  => 'wcs_user_has_subscription',
			'armember'          => array( $GLOBALS['arm_subscription_plans'] ?? null, 'arm_get_subscription_plan' ),
			'rcp'               => 'rcp_get_memberships',
			'simple_membership' => array( 'SwpmMemberUtils', 'get_user_by_user_name' ),
			'memberpress'       => array( 'MeprUser', 'is_already_subscribed_to' ),
			's2member'          => array( 'c_ws_plugin__s2member_utils_users', 'get_user_field' ),
			'learndash'         => 'sfwd_lms_has_access',
			'tutor_lms'         => array( 'Tutor\\Models\\EnrollmentModel', 'is_enrolled' ),
		);
		$symbol  = $symbols[ $adapter ];
		if ( is_string( $symbol ) ) {
			if ( ! function_exists( $symbol ) ) {
				return false;
			}
			$reflection = new ReflectionFunction( $symbol );
		} else {
			if ( ( ! is_string( $symbol[0] ) && ! is_object( $symbol[0] ) ) || ! method_exists( $symbol[0], $symbol[1] ) ) {
				return false;
			}
			$reflection = new ReflectionMethod( $symbol[0], $symbol[1] );
		}
		$source = $reflection->getFileName();
		$source = $source ? realpath( $source ) : false;
		$active = get_option( 'active_plugins', array() );
		if ( ! $source || ! is_array( $active ) || ! defined( 'WP_PLUGIN_DIR' ) ) {
			return false;
		}
		foreach ( $active as $plugin ) {
			if ( ! is_string( $plugin ) || 0 !== validate_file( $plugin ) ) {
				continue;
			}
			$entry = realpath( WP_PLUGIN_DIR . '/' . $plugin );
			if ( ! $entry ) {
				continue;
			}
			if ( $entry === $source || ( str_contains( $plugin, '/' ) && str_starts_with( $source, dirname( $entry ) . DIRECTORY_SEPARATOR ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Dispatches one resource check without storing a membership claim.
	 *
	 * @since 1.0.0
	 * @param string $adapter Validated adapter.
	 * @param int    $user Explicit WordPress subject.
	 * @param int    $id Provider resource ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_live( $adapter, $user, $id ) {
		switch ( $adapter ) {
			case 'uam':
				return self::vwv_uam( $user, $id );
			case 'pmpro':
				return self::vwv_pmpro( $user, $id );
			case 'wc_memberships':
				return function_exists( 'wc_memberships_is_user_active_member' ) ? wc_memberships_is_user_active_member( $user, $id ) : self::vwv_unavailable();
			case 'wc_subscriptions':
				return self::vwv_wc_subscriptions( $user, $id );
			case 'armember':
				return self::vwv_armember( $user, $id );
			case 'rcp':
				return self::vwv_rcp( $user, $id );
			case 'simple_membership':
				return self::vwv_simple_membership( $user, $id );
			case 'memberpress':
				if ( ! is_callable( array( 'MeprUser', 'is_already_subscribed_to' ) ) && ! method_exists( 'MeprUser', 'is_already_subscribed_to' ) ) {
					return self::vwv_unavailable();
				}
				$member = new MeprUser( $user );
				return $member->is_already_subscribed_to( $id );
			case 's2member':
				return self::vwv_s2member( $user, $id );
			case 'learndash':
				return self::vwv_learndash( $user, $id );
			case 'tutor_lms':
				return self::vwv_tutor( $user, $id );
		}
		return self::vwv_unavailable();
	}

	/**
	 * Verifies an actual PMPro subscription, excluding administrator previews.
	 *
	 * Native status alone can remain active until the expiry cron runs. Both
	 * the current uncached row and its exact start/end timestamps are required.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id PMPro level ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_pmpro( $user, $id ) {
		if ( ! function_exists( 'pmpro_getSpecificMembershipLevelForUser' ) || ! function_exists( 'pmpro_hasMembershipLevel' ) ) {
			return self::vwv_unavailable();
		}
		wp_cache_delete( 'user_' . $user . '_levels_active', 'pmpro' );
		$disable_preview = static function () {
			return true;
		};
		add_filter( 'pmpro_disable_admin_membership_access', $disable_preview, PHP_INT_MAX );
		try {
			$member  = pmpro_getSpecificMembershipLevelForUser( $user, $id );
			$allowed = pmpro_hasMembershipLevel( $id, $user );
		} finally {
			remove_filter( 'pmpro_disable_admin_membership_access', $disable_preview, PHP_INT_MAX );
		}
		if ( ! is_object( $member ) || true !== $allowed ) {
			return false;
		}
		$data = (array) $member;
		if ( ! array_key_exists( 'startdate', $data ) || ! array_key_exists( 'enddate', $data ) ) {
			return false;
		}
		$start = self::vwv_timestamp( $data['startdate'] ?? null );
		$end   = self::vwv_timestamp( $data['enddate'] ?? null );
		return 'active' === ( $data['status'] ?? null ) && self::vwv_timestamp( $data['id'] ?? null ) === $id && ( self::vwv_timestamp( $data['subscription_id'] ?? null ) ?? 0 ) > 0 && null !== $start && null !== $end && $start <= time() && ( 0 === $end || $end > time() );
	}

	/**
	 * Verifies active subscriptions against scheduled expiry and refund state.
	 *
	 * A cancelled or failed latest renewal must not inherit an older payment.
	 * Manually assigned active subscriptions without an order remain supported.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id Subscription product or variation ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_wc_subscriptions( $user, $id ) {
		if ( ! function_exists( 'wcs_user_has_subscription' ) || ! function_exists( 'wcs_get_users_subscriptions' ) ) {
			return self::vwv_unavailable();
		}
		if ( true !== wcs_user_has_subscription( $user, $id, 'active' ) ) {
			return false;
		}
		$subscriptions = wcs_get_users_subscriptions( $user );
		if ( ! is_array( $subscriptions ) || count( $subscriptions ) > 100 ) {
			return self::vwv_error( 'limit', __( 'This subscription list cannot be verified safely. Please review it in WooCommerce Subscriptions.', 'vaultweave' ) );
		}
		foreach ( $subscriptions as $subscription ) {
			foreach ( array( 'get_user_id', 'has_status', 'has_product', 'get_time', 'get_last_order' ) as $method ) {
				if ( ! is_callable( array( $subscription, $method ) ) ) {
					return self::vwv_unavailable();
				}
			}
			if ( self::vwv_timestamp( $subscription->get_user_id() ) !== $user || true !== $subscription->has_status( 'active' ) || true !== $subscription->has_product( $id ) ) {
				continue;
			}
			$start = self::vwv_timestamp( $subscription->get_time( 'start' ) );
			$end   = self::vwv_timestamp( $subscription->get_time( 'end' ) );
			if ( null === $start || null === $end || $start > time() || ( $end && $end <= time() ) ) {
				continue;
			}
			$order = $subscription->get_last_order( 'all', array( 'parent', 'renewal' ) );
			if ( $order && ( ! is_callable( array( $order, 'is_paid' ) ) || true !== $order->is_paid() ) ) {
				continue;
			}
			return true;
		}
		return false;
	}

	/**
	 * Uses explicit dated UAM user membership, never the current-user helper.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id UAM group ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_uam( $user, $id ) {
		$manager = $GLOBALS['userAccessManager'] ?? null;
		if ( ! is_object( $manager ) || ! is_callable( array( $manager, 'getUserGroupHandler' ) ) || ! defined( 'UserAccessManager\\Object\\ObjectHandler::GENERAL_USER_OBJECT_TYPE' ) ) {
			return self::vwv_unavailable();
		}
		$handler = $manager->getUserGroupHandler();
		if ( ! is_callable( array( $handler, 'getUserGroupsForObject' ) ) || ! is_callable( array( $handler, 'unsetUserGroupsForObject' ) ) ) {
			return self::vwv_unavailable();
		}
		$handler->unsetUserGroupsForObject();
		$groups = $handler->getUserGroupsForObject( \UserAccessManager\Object\ObjectHandler::GENERAL_USER_OBJECT_TYPE, $user, false );
		if ( ! is_array( $groups ) ) {
			return self::vwv_error( 'response', __( 'User Access Manager returned an invalid group list.', 'vaultweave' ) );
		}
		foreach ( $groups as $group ) {
			if ( is_object( $group ) && is_callable( array( $group, 'getId' ) ) && (string) $id === (string) $group->getId() ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Reads ARMember's native member status and authoritative per-plan metadata.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id ARMember plan ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_armember( $user, $id ) {
		$plans = $GLOBALS['arm_subscription_plans'] ?? null;
		if ( ! function_exists( 'arm_is_member_active' ) || ! is_object( $plans ) || ! is_callable( array( $plans, 'arm_get_subscription_plan' ) ) ) {
			return self::vwv_unavailable();
		}
		if ( true !== arm_is_member_active( $user ) ) {
			return false;
		}
		$active    = get_user_meta( $user, 'arm_user_plan_ids', true );
		$suspended = get_user_meta( $user, 'arm_user_suspended_plan_ids', true );
		if ( ! is_array( $active ) || ( '' !== $suspended && ! is_array( $suspended ) ) ) {
			return false;
		}
		foreach ( array_merge( $active, is_array( $suspended ) ? $suspended : array() ) as $member_plan ) {
			if ( ( self::vwv_timestamp( $member_plan ) ?? 0 ) < 1 ) {
				return false;
			}
		}
		if ( ! in_array( (string) $id, array_map( 'strval', $active ), true ) || ( is_array( $suspended ) && in_array( (string) $id, array_map( 'strval', $suspended ), true ) ) ) {
			return false;
		}
		$plan = $plans->arm_get_subscription_plan( $id );
		if ( ! is_array( $plan ) || (string) ( $plan['arm_subscription_plan_id'] ?? '' ) !== (string) $id || '1' !== (string) ( $plan['arm_subscription_plan_status'] ?? '' ) ) {
			return false;
		}
		$data = get_user_meta( $user, 'arm_user_plan_' . $id, true );
		if ( ! is_array( $data ) || ! isset( $data['arm_start_plan'], $data['arm_expire_plan'] ) ) {
			return false;
		}
		$start = self::vwv_timestamp( $data['arm_start_plan'] );
		$end   = self::vwv_timestamp( $data['arm_expire_plan'] );
		return null !== $start && null !== $end && $start <= time() && ( 0 === $end || $end > time() );
	}

	/**
	 * Checks current RCP membership objects, including a paid cancellation term.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id RCP membership level ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_rcp( $user, $id ) {
		if ( ! function_exists( 'rcp_get_customer_by_user_id' ) || ! function_exists( 'rcp_get_memberships' ) ) {
			return self::vwv_unavailable();
		}
		$customer = rcp_get_customer_by_user_id( $user );
		if ( ! $customer ) {
			return false;
		}
		if ( ! is_object( $customer ) || ! is_callable( array( $customer, 'get_id' ) ) ) {
			return self::vwv_unavailable();
		}
		$memberships = rcp_get_memberships(
			array(
				'customer_id'  => $customer->get_id(),
				'object_id'    => $id,
				'object_type'  => 'membership',
				'status__in'   => array( 'active', 'cancelled' ),
				'disabled'     => 0,
				'number'       => 100,
				'update_cache' => false,
			)
		);
		if ( ! is_array( $memberships ) ) {
			return self::vwv_error( 'response', __( 'Restrict Content Pro returned an invalid membership list.', 'vaultweave' ) );
		}
		foreach ( $memberships as $membership ) {
			foreach ( array( 'get_user_id', 'get_object_id', 'get_expiration_time', 'is_active' ) as $method ) {
				if ( ! is_callable( array( $membership, $method ) ) ) {
					return self::vwv_unavailable();
				}
			}
			$expires = $membership->get_expiration_time();
			$end     = false === $expires ? 0 : self::vwv_timestamp( $expires );
			if ( $user === (int) $membership->get_user_id() && $id === (int) $membership->get_object_id() && true === $membership->is_active() && null !== $end && ( 0 === $end || $end > time() ) ) {
				return true;
			}
		}
		return count( $memberships ) >= 100 ? self::vwv_error( 'limit', __( 'This membership history is too large to verify safely. Please review it in Restrict Content Pro.', 'vaultweave' ) ) : false;
	}

	/**
	 * Maps the WordPress login to SWPM's separate member identity and expiry.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id SWPM level ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_simple_membership( $user, $id ) {
		if ( ! is_callable( array( 'SwpmMemberUtils', 'get_user_by_user_name' ) ) || ! is_callable( array( 'SwpmUtils', 'get_expiration_timestamp' ) ) || ! is_callable( array( 'SwpmMembershipLevelUtils', 'check_if_membership_level_exists' ) ) ) {
			return self::vwv_unavailable();
		}
		$account = get_userdata( $user );
		$member  = SwpmMemberUtils::get_user_by_user_name( $account->user_login );
		if ( ! is_object( $member ) ) {
			return false;
		}
		$data = (array) $member;
		if ( ( $data['user_name'] ?? null ) !== $account->user_login || 0 !== strcasecmp( $account->user_email, $data['email'] ?? '' ) || 'active' !== ( $data['account_state'] ?? null ) || (string) ( $data['membership_level'] ?? '' ) !== (string) $id ) {
			return false;
		}
		if ( ! SwpmMembershipLevelUtils::check_if_membership_level_exists( $id ) ) {
			return false;
		}
		$end = self::vwv_timestamp( SwpmUtils::get_expiration_timestamp( $member ) );
		return null !== $end && $end > time();
	}

	/**
	 * Requires s2Member's effective access level and an unexpired native EOT.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id Positive s2Member level number.
	 * @return bool|WP_Error
	 */
	private static function vwv_s2member( $user, $id ) {
		if ( ! is_callable( array( 'c_ws_plugin__s2member_utils_users', 'get_user_field' ) ) ) {
			return self::vwv_unavailable();
		}
		$end   = self::vwv_timestamp( c_ws_plugin__s2member_utils_users::get_user_field( 's2member_auto_eot_time', $user ) );
		$level = self::vwv_timestamp( c_ws_plugin__s2member_utils_users::get_user_field( 's2member_access_level', $user ) );
		return null !== $end && null !== $level && ( 0 === $end || $end > time() ) && $level >= $id;
	}

	/**
	 * Requires actual enrollment, current course access and no elapsed expiry.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id LearnDash course ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_learndash( $user, $id ) {
		if ( ! function_exists( 'sfwd_lms_has_access' ) || ! function_exists( 'ld_course_access_expired' ) || ! function_exists( 'learndash_user_get_enrolled_courses' ) ) {
			return self::vwv_unavailable();
		}
		if ( 'sfwd-courses' !== get_post_type( $id ) ) {
			return false;
		}
		$courses = learndash_user_get_enrolled_courses(
			$user,
			array(
				'post__in'       => array( $id ),
				'posts_per_page' => 1,
			),
			true
		);
		if ( ! is_array( $courses ) ) {
			return self::vwv_error( 'response', __( 'LearnDash returned an invalid course list.', 'vaultweave' ) );
		}
		return in_array( $id, array_map( 'intval', $courses ), true ) && true === sfwd_lms_has_access( $id, $user ) && false === ld_course_access_expired( $id, $user );
	}

	/**
	 * Reads uncached Tutor enrollment state instead of accepting a cached flag.
	 *
	 * @since 1.0.0
	 * @param int $user WordPress subject.
	 * @param int $id Tutor course ID.
	 * @return bool|WP_Error
	 */
	private static function vwv_tutor( $user, $id ) {
		if ( ! is_callable( array( 'Tutor\\Models\\EnrollmentModel', 'get_enrolled_data' ) ) || ! is_callable( array( 'Tutor\\Models\\EnrollmentModel', 'is_enrolled' ) ) || ! is_callable( array( 'Tutor\\Cache\\TutorCache', 'set' ) ) ) {
			return self::vwv_unavailable();
		}
		if ( 'courses' !== get_post_type( $id ) ) {
			return false;
		}
		// Force native expiry hooks and filters to run for this exact subject.
		\Tutor\Cache\TutorCache::set( 'tutor_is_enrolled_' . $id . '_' . $user . '_1', false );
		$native = \Tutor\Models\EnrollmentModel::is_enrolled( $id, $user, true );
		if ( ! is_object( $native ) ) {
			return false;
		}
		$enrolled = \Tutor\Models\EnrollmentModel::get_enrolled_data( $user, $id, 'completed' );
		if ( ! is_object( $enrolled ) ) {
			return false;
		}
		$data   = (array) $enrolled;
		$native = (array) $native;
		return ( self::vwv_timestamp( $data['ID'] ?? 0 ) ?? 0 ) > 0 && self::vwv_timestamp( $data['ID'] ?? 0 ) === self::vwv_timestamp( $native['ID'] ?? 0 ) && self::vwv_timestamp( $data['post_author'] ?? 0 ) === $user && self::vwv_timestamp( $data['post_parent'] ?? 0 ) === $id && 'tutor_enrolled' === ( $data['post_type'] ?? null ) && 'completed' === ( $data['post_status'] ?? null );
	}

	/**
	 * Normalizes provider timestamps only, with empty meaning no scheduled EOT.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native provider timestamp.
	 * @return int|null Nonnegative timestamp, or null for malformed state.
	 */
	private static function vwv_timestamp( $value ) {
		if ( '' === $value || null === $value ) {
			return 0;
		}
		if ( is_int( $value ) ) {
			return $value >= 0 ? $value : null;
		}
		if ( is_string( $value ) && preg_match( '/^(0|[1-9][0-9]*)$/D', $value ) && strlen( $value ) <= strlen( (string) PHP_INT_MAX ) && ( strlen( $value ) < strlen( (string) PHP_INT_MAX ) || strcmp( $value, (string) PHP_INT_MAX ) <= 0 ) ) {
			return (int) $value;
		}
		return null;
	}

	/**
	 * Provides an actionable safe failure for absent or unsupported provider APIs.
	 *
	 * @since 1.0.0
	 * @return WP_Error
	 */
	private static function vwv_unavailable() {
		return self::vwv_error( 'unavailable', __( 'Install and activate a supported version of the selected membership or course plugin.', 'vaultweave' ) );
	}

	/**
	 * Creates an error without exposing provider exceptions or personal details.
	 *
	 * @since 1.0.0
	 * @param string $code Stable error suffix.
	 * @param string $message Translated safe message.
	 * @return WP_Error
	 */
	private static function vwv_error( $code, $message ) {
		return new WP_Error( 'vwv_entitlement_' . $code, $message );
	}
}
