<?php
/**
 * Plugin Name: VaultWeave
 * Plugin URI: https://github.com/eduardosrios/plugindev6
 * Description: Protect private files and deliver controlled downloads with accountable access rules.
 * Version: 1.0.0
 * Requires at least: 7.1
 * Requires PHP: 8.3
 * Author: Eduardo Silveira Rios
 * Author URI: https://codecanyon.net/user/webdesigntrade
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: vaultweave
 * Domain Path: /languages
 *
 * @package VaultWeave
 */

defined( 'ABSPATH' ) || exit;

define( 'VWV_VERSION', '1.0.0' );
define( 'VWV_FILE', __FILE__ );
define( 'VWV_PATH', plugin_dir_path( __FILE__ ) );
define( 'VWV_URL', plugin_dir_url( __FILE__ ) );

require_once VWV_PATH . 'includes/class-vwv-store.php';
require_once VWV_PATH . 'includes/class-vwv-admission.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-entitlements.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-integrations.php';
require_once VWV_PATH . 'includes/class-vwv-policy.php';
require_once VWV_PATH . 'includes/class-vwv-vault.php';
require_once VWV_PATH . 'includes/class-vwv-crypto.php';
require_once VWV_PATH . 'includes/class-vwv-pdf.php';
require_once VWV_PATH . 'includes/class-vwv-file-services.php';
require_once VWV_PATH . 'includes/class-vwv-file-runtime.php';
require_once VWV_PATH . 'includes/class-vwv-storage-boundary.php';
require_once VWV_PATH . 'includes/class-vwv-delivery.php';
require_once VWV_PATH . 'includes/class-vwv-packages.php';
require_once VWV_PATH . 'includes/class-vwv-package-host.php';
require_once VWV_PATH . 'includes/class-vwv-pdf-text.php';
require_once VWV_PATH . 'includes/class-vwv-documents.php';
require_once VWV_PATH . 'includes/class-vwv-library.php';
require_once VWV_PATH . 'includes/class-vwv-organization.php';
require_once VWV_PATH . 'includes/class-vwv-media-visibility.php';
require_once VWV_PATH . 'includes/class-vwv-workflows.php';
require_once VWV_PATH . 'includes/class-vwv-access-runtime.php';
require_once VWV_PATH . 'includes/class-vwv-access-ui.php';
require_once VWV_PATH . 'includes/class-vwv-request-index.php';
require_once VWV_PATH . 'includes/class-vwv-reports.php';
require_once VWV_PATH . 'includes/class-vwv-reader.php';
require_once VWV_PATH . 'includes/class-vwv-templates.php';
require_once VWV_PATH . 'includes/class-vwv-template-runtime.php';
require_once VWV_PATH . 'includes/class-vwv-template-ui.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-ai.php';
require_once VWV_PATH . 'includes/class-vwv-semantic.php';
require_once VWV_PATH . 'includes/class-vwv-ai-ui.php';
require_once VWV_PATH . 'includes/class-vwv-uploads.php';
require_once VWV_PATH . 'includes/class-vwv-frontend.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-builders.php';
require_once VWV_PATH . 'includes/class-vwv-jobs.php';
require_once VWV_PATH . 'includes/class-vwv-imports.php';
require_once VWV_PATH . 'includes/class-vwv-protection.php';
require_once VWV_PATH . 'includes/class-vwv-source-runtime.php';
require_once VWV_PATH . 'includes/class-vwv-source-ui.php';
require_once VWV_PATH . 'includes/class-vwv-source-upload.php';
require_once VWV_PATH . 'includes/class-vwv-source-host.php';
require_once VWV_PATH . 'includes/class-vwv-source-native.php';
require_once VWV_PATH . 'includes/class-vwv-notifications.php';
require_once VWV_PATH . 'includes/class-vwv-maintenance.php';
require_once VWV_PATH . 'includes/class-vwv-api.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-webhooks.php';
require_once VWV_PATH . 'includes/class-vwv-operator-ui.php';
require_once VWV_PATH . 'includes/class-vwv-actions.php';
require_once VWV_PATH . 'includes/class-vwv-admin.php';
require_once VWV_PATH . 'includes/class-vwv-template-assignment-ui.php';
require_once VWV_PATH . 'includes/class-vwv-notice-ui.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-forms.php';
require_once VWV_PATH . 'includes/class-vwv-forms-ui.php';
require_once VWV_PATH . 'includes/class-vwv-forms-runtime.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-storage-adapters.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-drive-adapters.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-remote.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-remote-runtime.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-remote-host.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-commerce.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-paypal.php';
require_once VWV_PATH . 'includes/class-vwv-commerce-runtime.php';
require_once VWV_PATH . 'includes/class-vwv-commerce-delivery.php';
require_once VWV_PATH . 'includes/class-vwv-commerce-ui.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-audience.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-social.php';
require_once VWV_PATH . 'includes/class-vwv-audience-runtime.php';
require_once VWV_PATH . 'includes/class-vwv-audience-ui.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-bots.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-cloudflare.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-gate-configuration.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-gate-runtime.php';
require_once VWV_PATH . 'includes/integrations/class-vwv-gate-ui.php';
require_once VWV_PATH . 'includes/class-vwv-demos.php';

VWV_Operator_UI::vwv_register();
VWV_API::vwv_register();
if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
	add_filter( 'vwv_api_bridges', array( 'VWV_Imports', 'vwv_cli_bridges' ), PHP_INT_MAX );
}
VWV_File_Runtime::vwv_register();
VWV_File_Services::vwv_register();
VWV_Package_Host::vwv_register();
VWV_Actions::vwv_register();
VWV_Reports::vwv_register();
VWV_Commerce_Runtime::vwv_register();
VWV_Commerce_Delivery::vwv_register();
add_action( 'init', array( 'VWV_Commerce_UI', 'vwv_register' ), 5 );
VWV_Gate_UI::vwv_register();
VWV_Gate_Runtime::vwv_register();
VWV_Workflows::vwv_set_notice_privacy( array( 'VWV_Reports', 'vwv_notice_privacy' ) );
$vwv_notice_registration = VWV_Workflows::vwv_register_notice_hooks();
$vwv_source_registration = VWV_Source_Native::vwv_register();

$vwv_remote_source_registration = $vwv_source_registration;

if ( ! is_wp_error( $vwv_source_registration ) ) {
	do_action( 'vwv_source_server_setup' );

	$vwv_remote_source_registration = VWV_Source_Host::vwv_set_external( array( 'VWV_Remote_Runtime', 'vwv_import_context' ) );

	$vwv_source_registration = VWV_Source_Host::vwv_register();
}
add_action(
	'admin_notices',
	static function () use ( $vwv_source_registration ) {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$vwv_source_readiness = is_wp_error( $vwv_source_registration ) ? $vwv_source_registration : VWV_Source_Native::vwv_readiness();
		if ( is_wp_error( $vwv_source_readiness ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Source protection and folder imports are unavailable until the native server boundary is verified. Existing sources and originals were preserved.', 'vaultweave' ) . '</p></div>';
		}
	}
);
VWV_Jobs::vwv_register();
VWV_Notifications::vwv_register();
VWV_Notifications::vwv_register_notice_jobs();
$vwv_audience_registration = VWV_Audience_Runtime::vwv_register();
VWV_Audience_UI::vwv_register();
VWV_Forms_UI::vwv_register();
$vwv_forms_registration  = VWV_Forms_Runtime::vwv_register();
$vwv_remote_registration = VWV_Remote_Host::vwv_register();
add_action(
	'admin_notices',
	static function () use ( $vwv_forms_registration, $vwv_remote_registration, $vwv_remote_source_registration, $vwv_audience_registration ) {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		if ( is_wp_error( $vwv_forms_registration ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Protected form setup is unavailable. Existing files and access rules were preserved.', 'vaultweave' ) . '</p></div>';
		}
		if ( is_wp_error( $vwv_remote_registration ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Remote connection setup is unavailable. Existing local files were preserved.', 'vaultweave' ) . '</p></div>';
		}
		if ( is_wp_error( $vwv_remote_source_registration ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'The remote import connection is unavailable. Existing source connections and originals were preserved.', 'vaultweave' ) . '</p></div>';
		}
		if ( is_wp_error( $vwv_audience_registration ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Audience and social account setup is unavailable. Existing consents, accounts and file access rules were preserved.', 'vaultweave' ) . '</p></div>';
		}
	}
);
VWV_Reader::vwv_set_notices_bridge( array( 'VWV_Workflows', 'vwv_notice_rows' ) );
VWV_Maintenance::vwv_register();
VWV_Integrations::vwv_register();
VWV_AI_UI::vwv_register();
VWV_Access_Runtime::vwv_register();
VWV_Access_UI::vwv_register();
VWV_Request_Index::vwv_register();
add_action( 'init', array( 'VWV_Reader', 'vwv_register' ), 5 );
VWV_Library::vwv_register();
VWV_Media_Visibility::vwv_register();
add_action( 'init', array( 'VWV_Frontend', 'vwv_register' ), 5 );
VWV_Builders::vwv_register();
VWV_Admin::vwv_register();
VWV_Template_UI::vwv_register();
VWV_Template_Assignment_UI::vwv_register();
VWV_Notice_UI::vwv_register();
VWV_Demos::vwv_register();

// The provider switch selects native widgets without changing file permissions.
add_filter(
	'vwv_elementor_enabled',
	static function () {
		return true === VWV_Store::vwv_settings()['elementor_enabled'];
	}
);

add_action( 'init', array( 'VWV_Store', 'vwv_register' ) );
add_action( 'template_redirect', array( 'VWV_Delivery', 'vwv_route' ), 0 );
add_action( 'admin_post_vwv_file_password', array( 'VWV_Delivery', 'vwv_password_post' ) );
VWV_Storage_Boundary::vwv_set_readiness( array( 'VWV_Delivery', 'vwv_runtime_generation' ) );
VWV_Storage_Boundary::vwv_set_package_readiness( array( 'VWV_Delivery', 'vwv_package_generation' ) );
VWV_File_Runtime::vwv_set_boundary( array( 'VWV_Storage_Boundary', 'vwv_certificate' ) );
register_activation_hook( VWV_FILE, array( 'VWV_Store', 'vwv_activate' ) );
register_deactivation_hook( VWV_FILE, array( 'VWV_Store', 'vwv_deactivate' ) );
