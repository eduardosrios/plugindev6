<?php
/**
 * Handles WordPress plugin removal without loading delivery or integration hooks.
 *
 * @package VaultWeave
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) || ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( plugin_basename( __DIR__ . '/vaultweave.php' ) !== WP_UNINSTALL_PLUGIN ) {
	exit;
}

foreach ( array( 'vwv_maintenance', 'vwv_jobs_tick', 'vwv_job_wake' ) as $vwv_hook ) {
	$vwv_unscheduled = wp_unschedule_hook( $vwv_hook, true );
	if ( ! is_int( $vwv_unscheduled ) || $vwv_unscheduled < 0 ) {
		wp_die( esc_html__( 'VaultWeave could not clear its scheduled tasks. Retry uninstall after WordPress can update its schedule.', 'vaultweave' ) );
	}
}

$vwv_settings = get_option( 'vwv_settings', array() );
if ( ! is_array( $vwv_settings ) || true !== ( $vwv_settings['delete_on_uninstall'] ?? false ) ) {
	return;
}

require_once __DIR__ . '/includes/class-vwv-store.php';
require_once __DIR__ . '/includes/class-vwv-admission.php';
require_once __DIR__ . '/includes/class-vwv-vault.php';
require_once __DIR__ . '/includes/class-vwv-access-ui.php';
require_once __DIR__ . '/includes/class-vwv-storage-boundary.php';
require_once __DIR__ . '/includes/class-vwv-packages.php';
require_once __DIR__ . '/includes/class-vwv-uploads.php';
require_once __DIR__ . '/includes/class-vwv-uninstall.php';

if ( ! VWV_Uninstall::vwv_remove() ) {
	wp_die( esc_html__( 'VaultWeave could not finish removing owned data. Review protected files and their storage before retrying uninstall.', 'vaultweave' ) );
}
