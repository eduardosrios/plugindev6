<?php
/**
 * Genuine commerce bridges to existing Policy and controlled native delivery.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes existing authorities without a second payment or download engine.
 *
 * @since 1.0.0
 */
final class VWV_Commerce_Delivery {

	/**
	 * Installs actual callbacks without setup, effects or provider requests.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		VWV_Commerce_Runtime::vwv_set_bridge( array( __CLASS__, 'vwv_checkout' ), array( __CLASS__, 'vwv_fulfill' ), array( __CLASS__, 'vwv_result' ) );
		add_action( 'admin_post_vwv_private_download', array( 'VWV_Delivery', 'vwv_private_download' ) );
		add_action( 'admin_post_nopriv_vwv_private_download', array( 'VWV_Delivery', 'vwv_private_download' ) );
	}

	/**
	 * Preserves original checkout prerequisites through the actual Policy API.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied current Admission state.
	 * @param int   $file Exact current target.
	 * @param int   $user Actual current buyer.
	 * @return true|WP_Error Original checkout decision.
	 */
	public static function vwv_checkout( array $state, int $file, int $user ) {
		return VWV_Policy::vwv_checkout_state( $state, $file, $user );
	}

	/**
	 * Dispatches only the genuine current domain operation to native delivery.
	 *
	 * Runtime independently checks the completed publication evidence afterward.
	 *
	 * @since 1.0.0
	 * @param array  $receipt Current domain callback receipt.
	 * @param string $handle Genuine short-lived native fulfillment capability.
	 * @return true|WP_Error Actual native operation result.
	 */
	public static function vwv_fulfill( array $receipt, string $handle ) {
		$action = $receipt['action'] ?? '';
		if ( ! is_int( $receipt['file'] ?? null ) || $receipt['file'] < 1 || ! preg_match( '/^[a-f0-9]{64}$/D', $handle ) ) {
			return new WP_Error( 'vwv_payment_action', __( 'The current paid access operation is unavailable.', 'vaultweave' ) );
		}
		if ( 'grant' === $action ) {
			$result = VWV_Delivery::vwv_issue_payment( $receipt['file'], $handle );
		} elseif ( 'revoke' === $action ) {
			$result = VWV_Delivery::vwv_revoke_payment( $handle );
		} else {
			return new WP_Error( 'vwv_payment_action', __( 'The current paid access operation is unavailable.', 'vaultweave' ) );
		}
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Renders the authenticated host's secret-free-URL native download form.
	 *
	 * @since 1.0.0
	 * @param array  $receipt Current completed owned payment receipt.
	 * @param array  $grant Exact current native private grant.
	 * @param string $token Authenticated decrypted token, only inside private HTML.
	 * @return array|WP_Error Strict result accepted by the existing private host.
	 */
	public static function vwv_result( array $receipt, array $grant, string $token ) {
		$link  = $receipt['delivery']['grant'] ?? 0;
		$file  = $receipt['file'] ?? 0;
		$entry = is_int( $file ) && is_int( $link ) ? VWV_Delivery::vwv_payment_entry( $file, $link, $token ) : new WP_Error( 'vwv_payment_result', __( 'The current paid file is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $entry ) || $entry['receipt'] !== $receipt || $entry['grant'] !== $grant ) {
			return is_wp_error( $entry ) ? $entry : new WP_Error( 'vwv_payment_result', __( 'The current paid file is unavailable.', 'vaultweave' ) );
		}
		$html  = '<section class="vwv-commerce-result"><h2>' . esc_html__( 'Your private file', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Download your purchased file under its current access rules.', 'vaultweave' ) . '</p>';
		$html .= '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		foreach ( array(
			'action' => 'vwv_private_download',
			'file'   => (string) $file,
			'grant'  => (string) $link,
			'token'  => $token,
			'nonce'  => wp_create_nonce( 'vwv_private_download:' . $file . ':' . $link ),
		) as $name => $value ) {
			$html .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		$html .= '<button type="submit">' . esc_html__( 'Download file', 'vaultweave' ) . '</button></form></section>';
		return array(
			'grant' => $link,
			'html'  => $html,
		);
	}
}
