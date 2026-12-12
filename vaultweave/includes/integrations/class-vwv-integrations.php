<?php
/**
 * Native entitlement composition and administrator controls.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Connects current native platform facts without replacing file policies.
 *
 * @since 1.0.0
 */
final class VWV_Integrations {

	/**
	 * Delegates a supplied candidate to the actual held native observation.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual candidate.
	 * @param string $adapter Selected adapter.
	 * @param int    $user Actual subject.
	 * @param int    $file Protected file.
	 * @param array  $rule Exact effective rule.
	 * @param array  $record Original current native record.
	 * @return bool Whether the exact native observation remains applicable.
	 */
	public static function vwv_observed( array $state, string $adapter, int $user, int $file, array $rule, array $record ): bool {
		return VWV_Entitlements::vwv_observed( $state, $adapter, $user, $file, $rule, $record );
	}

	/**
	 * Delegates direct assignments without native APIs inside a candidate.
	 *
	 * @since 1.0.0
	 * @param array $state Actual candidate.
	 * @param int   $file Protected file.
	 * @param int   $user Actual subject.
	 * @param array $record Original current native record.
	 * @return bool Whether every current assignment is genuinely observed.
	 */
	public static function vwv_observed_assignments( array $state, int $file, int $user, array $record ): bool {
		return VWV_Entitlements::vwv_observed_assignments( $state, $file, $user, $record );
	}


	/**
	 * Registers only the relevant administration extension surfaces.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'admin_notices', array( __CLASS__, 'vwv_setup_warning' ) );
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_controls' ) );
		add_action( 'vwv_admin_file_integrations', array( __CLASS__, 'vwv_file_controls' ) );
	}

	/**
	 * Reminds authorized administrators to set up unavailable providers.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_setup_warning() {
		$screen = get_current_screen();
		if ( ! $screen || 'dashboard' !== $screen->id || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return;
		}
		$missing = VWV_Entitlements::vwv_missing_setups( $state );
		if ( is_wp_error( $missing ) || ! $missing ) {
			return;
		}
		echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html( self::vwv_setup_message( $missing ) ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Open Integrations', 'vaultweave' ) . '</a></p></div>';
	}

	/**
	 * Describes which provider plugins need activation and a live access check.
	 *
	 * @since 1.0.0
	 * @param array<string,string> $missing Unavailable configured provider names.
	 * @return string Translated setup message.
	 */
	private static function vwv_setup_message( array $missing ): string {
		return sprintf(
			/* translators: %s: Comma-separated names of missing membership or course plugins. */
			__( 'Install and activate %s to use the corresponding VaultWeave membership or course rules. Verify live access after setup.', 'vaultweave' ),
			implode( ', ', $missing )
		);
	}

	/**
	 * Checks one actual current native entitlement for an explicit subject.
	 *
	 * @since 1.0.0
	 * @param string $adapter Native adapter identifier.
	 * @param int    $user Explicit WordPress subject ID.
	 * @param int    $file Protected file ID.
	 * @param array  $rule Typed native resource rule.
	 * @return bool|WP_Error Strict native outcome, never a browser claim.
	 */
	public static function vwv_entitled( $adapter, $user, $file, array $rule ) {
		return VWV_Entitlements::vwv_entitled( $adapter, $user, $file, $rule );
	}

	/**
	 * AND-composes direct assignments from the same admission candidate.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate, not an independently read assignment list.
	 * @param int   $file Protected file ID.
	 * @param int   $user Explicit current subject.
	 * @return true|WP_Error No assignment grants access by itself.
	 */
	public static function vwv_check_assignments( array $state, $file, $user ) {
		$rows = VWV_Entitlements::vwv_assignments( $state, $file );
		if ( is_wp_error( $rows ) ) {
			return $rows;
		}
		foreach ( $rows as $row ) {
			if ( true !== self::vwv_entitled( $row['adapter'], $user, $file, $row['rule'] ) ) {
				return new WP_Error( 'vwv_entitlement_denied', __( 'The required current membership or course access is unavailable.', 'vaultweave' ) );
			}
		}
		return true;
	}

	/**
	 * Begins a genuine nonce-protected form using the shared action boundary.
	 *
	 * @since 1.0.0
	 * @param string $operation Fixed registered operation.
	 * @param string $destination Fixed destination suffix.
	 * @return void
	 */
	private static function vwv_form( $operation, $destination ) {
		echo '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="vwv_action"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_return" value="' . esc_attr( $destination ) . '">';
		wp_nonce_field( 'vwv_' . $operation );
	}

	/**
	 * Displays disabled-default native connection switches for administrators.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_controls() {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'Membership settings need recovery. Existing file rules remain protected.', 'vaultweave' ) . '</p>';
			return;
		}
		echo '<h4>' . esc_html__( 'Memberships and courses', 'vaultweave' ) . '</h4><p>' . esc_html__( 'Install the native platform and enable its connection before assigning resource IDs to files. Current membership or enrollment is checked again for discovery and delivery. Enabling a connection alone does not give anyone file access.', 'vaultweave' ) . '</p>';
		$missing = VWV_Entitlements::vwv_missing_setups( $state );
		if ( ! is_wp_error( $missing ) && $missing ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html( self::vwv_setup_message( $missing ) ) . '</p>';
		}
		foreach ( VWV_Entitlements::vwv_adapters() as $adapter => $definition ) {
			$enabled = $state['entitlements']['enabled'][ $adapter ] ?? false;
			if ( ! is_bool( $enabled ) ) {
				echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'A connection has invalid saved settings and must be reviewed.', 'vaultweave' ) . '</p>';
				continue;
			}
			self::vwv_form( 'enable_entitlement', 'integrations' );
			echo '<input type="hidden" name="vwv_adapter" value="' . esc_attr( $adapter ) . '"><input type="hidden" name="vwv_enabled" value="0">';
			echo '<p><label for="vwv-connection-' . esc_attr( $adapter ) . '"><input id="vwv-connection-' . esc_attr( $adapter ) . '" type="checkbox" name="vwv_enabled" value="1" role="switch" aria-checked="' . esc_attr( $enabled ? 'true' : 'false' ) . '" data-vwv-connection ' . checked( $enabled, true, false ) . '> ' . esc_html( $definition['label'] ) . '</label> <span data-vwv-connection-state>' . esc_html( $enabled ? __( 'On', 'vaultweave' ) : __( 'Off', 'vaultweave' ) ) . '</span></p>';
			submit_button( __( 'Save connection', 'vaultweave' ), 'secondary', 'submit', false );
			echo '<p class="vwv-form-status" role="status" aria-live="polite"></p></form>';
		}
		self::vwv_bulk_controls();
	}

	/**
	 * Displays explicit bounded bulk assignments without selecting unrelated files.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_bulk_controls() {
		echo '<h4>' . esc_html__( 'Bulk membership assignments', 'vaultweave' ) . '</h4><p>' . esc_html__( 'Assign one additional requirement to up to 100 protected file IDs. Every selected file must be editable by you. Other assignments and access rules remain in effect.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'assign_entitlement', 'integrations' );
		echo '<p><label for="vwv-bulk-files">' . esc_html__( 'Protected file IDs (comma-separated)', 'vaultweave' ) . '</label> <input id="vwv-bulk-files" name="vwv_files" type="text" required></p>';
		echo '<p><label for="vwv-bulk-adapter">' . esc_html__( 'Connection', 'vaultweave' ) . '</label> <select id="vwv-bulk-adapter" name="vwv_adapter">';
		foreach ( VWV_Entitlements::vwv_adapters() as $adapter => $definition ) {
			echo '<option value="' . esc_attr( $adapter ) . '">' . esc_html( $definition['label'] ) . '</option>';
		}
		echo '</select></p><p><label for="vwv-bulk-resources">' . esc_html__( 'Resource IDs (comma-separated)', 'vaultweave' ) . '</label> <input id="vwv-bulk-resources" name="vwv_resources" type="text" required></p>';
		echo '<p><label for="vwv-bulk-match">' . esc_html__( 'Required resources', 'vaultweave' ) . '</label> <select id="vwv-bulk-match" name="vwv_match"><option value="any">' . esc_html__( 'Any selected resource', 'vaultweave' ) . '</option><option value="all">' . esc_html__( 'All selected resources', 'vaultweave' ) . '</option></select></p>';
		submit_button( __( 'Assign to selected files', 'vaultweave' ), 'secondary', 'submit', false );
		echo '<p class="vwv-form-status" role="status" aria-live="polite"></p></form>';
	}

	/**
	 * Displays owner-scoped direct assignments on the existing file editor.
	 *
	 * @since 1.0.0
	 * @param int $id Actual editor file ID.
	 * @return void
	 */
	public static function vwv_file_controls( $id ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) ) {
			return;
		}
		$state = VWV_Admission::vwv_read();
		$rows  = is_wp_error( $state ) ? $state : VWV_Entitlements::vwv_assignments( $state, $id );
		if ( is_wp_error( $rows ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The membership assignments need recovery.', 'vaultweave' ) . '</p>';
			return;
		}
		$adapters = VWV_Entitlements::vwv_adapters();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Membership and course access', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Each assigned connection is an additional requirement. Existing audiences, inherited rules, passwords and private links still apply. Resource IDs refer to the native platform, not WordPress user IDs.', 'vaultweave' ) . '</p>';
		foreach ( $rows as $row ) {
			self::vwv_form( 'unassign_entitlement', 'files' );
			echo '<input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '"><input type="hidden" name="vwv_adapter" value="' . esc_attr( $row['adapter'] ) . '">';
			echo '<p>' . esc_html( $adapters[ $row['adapter'] ]['label'] ) . ': ' . esc_html( implode( ', ', $row['rule']['ids'] ) ) . ' (' . esc_html( $row['rule']['match'] ) . ')</p>';
			submit_button( __( 'Remove this assignment', 'vaultweave' ), 'secondary', 'submit', false );
			echo '</form>';
		}
		self::vwv_form( 'assign_entitlement', 'files' );
		echo '<input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '">';
		echo '<p><label for="vwv-assignment-adapter">' . esc_html__( 'Connection', 'vaultweave' ) . '</label> <select id="vwv-assignment-adapter" name="vwv_adapter">';
		foreach ( $adapters as $adapter => $definition ) {
			echo '<option value="' . esc_attr( $adapter ) . '">' . esc_html( $definition['label'] ) . '</option>';
		}
		echo '</select></p><p><label for="vwv-assignment-resources">' . esc_html__( 'Resource IDs (comma-separated)', 'vaultweave' ) . '</label> <input id="vwv-assignment-resources" name="vwv_resources" type="text" required></p>';
		echo '<p><label for="vwv-assignment-match">' . esc_html__( 'Required resources', 'vaultweave' ) . '</label> <select id="vwv-assignment-match" name="vwv_match"><option value="any">' . esc_html__( 'Any selected resource', 'vaultweave' ) . '</option><option value="all">' . esc_html__( 'All selected resources', 'vaultweave' ) . '</option></select></p>';
		submit_button( __( 'Save assignment', 'vaultweave' ), 'secondary', 'submit', false );
		echo '</form></section>';
	}
}
