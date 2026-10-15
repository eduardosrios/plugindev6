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

add_action( 'init', array( 'VWV_Store', 'vwv_register' ) );
register_activation_hook( VWV_FILE, array( 'VWV_Store', 'vwv_activate' ) );
register_deactivation_hook( VWV_FILE, array( 'VWV_Store', 'vwv_deactivate' ) );
