<?php
/**
 * Task-oriented protected-file administration.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Renders authorized administration without persisting browser input.
 *
 * @since 1.0.0
 */
final class VWV_Admin {

	/**
	 * Actor-scoped safe field values restored after a recoverable action error.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_values = array();

	/**
	 * Registers menu and scoped assets. The bootstrap calls this once.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'admin_menu', array( __CLASS__, 'vwv_menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'vwv_assets' ) );
	}

	/**
	 * Returns the ordered customer destinations.
	 *
	 * @since 1.0.0
	 * @return array Screen keys and translated labels.
	 */
	private static function vwv_pages() {
		return array(
			'files'        => __( 'Files', 'vaultweave' ),
			'links'        => __( 'Private links', 'vaultweave' ),
			'templates'    => __( 'Templates', 'vaultweave' ),
			'requests'     => __( 'Requests', 'vaultweave' ),
			'reports'      => __( 'Reports', 'vaultweave' ),
			'integrations' => __( 'Integrations', 'vaultweave' ),
			'advanced'     => __( 'Advanced', 'vaultweave' ),
			'tools'        => __( 'Tools', 'vaultweave' ),
			'transfer'     => __( 'Export/Import', 'vaultweave' ),
			'instructions' => __( 'Instructions', 'vaultweave' ),
			'support'      => __( 'Support', 'vaultweave' ),
		);
	}

	/**
	 * Returns an internal allowlisted admin destination or the author profile.
	 *
	 * @since 1.0.0
	 * @param string $page Screen key.
	 * @param array  $args Safe query additions. Default empty.
	 * @return string Destination URL.
	 */
	public static function vwv_url( $page, array $args = array() ) {
		if ( 'support' === $page ) {
			return 'https://codecanyon.net/user/webdesigntrade';
		}
		$page = isset( self::vwv_pages()[ $page ] ) ? $page : 'files';
		return add_query_arg( array_merge( $args, array( 'page' => 'vwv-' . $page ) ), admin_url( 'admin.php' ) );
	}

	/**
	 * Checks registered capabilities for each customer destination.
	 *
	 * @since 1.0.0
	 * @param string $page Screen key.
	 * @return bool Whether the current user can use the destination.
	 */
	private static function vwv_allowed( $page ) {
		return current_user_can( 'manage_vwv' ) || ( in_array( $page, array( 'files', 'links', 'templates', 'requests', 'instructions', 'support' ), true ) && current_user_can( 'manage_own_vwv' ) );
	}

	/**
	 * Registers the own top-level menu and real ordered children.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_menu() {
		if ( current_user_can( 'manage_vwv' ) ) {
			add_menu_page( __( 'VaultWeave', 'vaultweave' ), __( 'VaultWeave', 'vaultweave' ), 'manage_vwv', 'vwv-files', array( __CLASS__, 'vwv_render' ), 'dashicons-shield', 58 );
		} else {
			add_menu_page( __( 'VaultWeave', 'vaultweave' ), __( 'VaultWeave', 'vaultweave' ), 'manage_own_vwv', 'vwv-files', array( __CLASS__, 'vwv_render' ), 'dashicons-shield', 58 );
		}
		foreach ( self::vwv_pages() as $page => $label ) {
			$slug = 'support' === $page ? self::vwv_url( 'support' ) : 'vwv-' . $page;
			if ( current_user_can( 'manage_vwv' ) || ! in_array( $page, array( 'files', 'links', 'templates', 'requests', 'instructions', 'support' ), true ) ) {
				add_submenu_page( 'vwv-files', $label, $label, 'manage_vwv', $slug, 'support' === $page ? '' : array( __CLASS__, 'vwv_render' ) );
			} else {
				add_submenu_page( 'vwv-files', $label, $label, 'manage_own_vwv', $slug, 'support' === $page ? '' : array( __CLASS__, 'vwv_render' ) );
			}
		}
	}

	/**
	 * Enqueues only this plugin's actual admin screens.
	 *
	 * @since 1.0.0
	 * @param string $hook Actual WordPress screen hook.
	 * @return void
	 */
	public static function vwv_assets( $hook ) {
		if ( false === strpos( $hook, 'vwv-' ) ) {
			return;
		}
		wp_enqueue_style( 'vwv-admin', VWV_URL . 'assets/css/admin.css', array(), VWV_VERSION );
		wp_enqueue_script( 'vwv-admin', VWV_URL . 'assets/js/admin.js', array(), VWV_VERSION, true );
		if ( 'vwv-templates' === self::vwv_query( 'page' ) && self::vwv_allowed( 'templates' ) ) {
			VWV_Template_UI::vwv_assets();
			wp_enqueue_script( 'vwv-template-editor', VWV_URL . 'assets/js/template-editor.js', array(), VWV_VERSION, true );
		}
		wp_localize_script(
			'vwv-admin',
			'vwvAdmin',
			array(
				'submitting'       => __( 'Submitting…', 'vaultweave' ),
				'download'         => __( 'Download requested.', 'vaultweave' ),
				'on'               => __( 'On', 'vaultweave' ),
				'off'              => __( 'Off', 'vaultweave' ),
				'failed'           => __( 'The link could not be revoked. Try again.', 'vaultweave' ),
				'connectionFailed' => __( 'The connection setting could not be saved. Reload to confirm its current value before trying again.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Reads a text filter without treating query text as feedback or authority.
	 *
	 * @since 1.0.0
	 * @param string $key Read-only query key.
	 * @return string Sanitized scalar value.
	 */
	private static function vwv_query( $key ) {
		$value = filter_input( INPUT_GET, $key, FILTER_UNSAFE_RAW );
		return is_string( $value ) ? sanitize_text_field( $value ) : '';
	}

	/**
	 * Renders the authorized screen shell and corresponding workflow.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_render() {
		$page = str_replace( 'vwv-', '', self::vwv_query( 'page' ) );
		$page = isset( self::vwv_pages()[ $page ] ) && 'support' !== $page ? $page : 'files';
		if ( ! self::vwv_allowed( $page ) ) {
			wp_die( esc_html__( 'You cannot manage this VaultWeave screen.', 'vaultweave' ) );
		}
		echo '<div class="wrap vwv-admin"><header class="vwv-header"><div class="vwv-identity"><img src="' . esc_url( VWV_URL . 'assets/images/shield.png' ) . '" width="44" height="44" alt=""><div><h1>' . esc_html__( 'VaultWeave', 'vaultweave' ) . '</h1><p>' . esc_html__( 'Protect files. Control every download.', 'vaultweave' ) . '</p></div></div><div class="vwv-header-actions"><a href="' . esc_url( self::vwv_url( 'instructions' ) ) . '">' . esc_html__( 'Docs', 'vaultweave' ) . '</a><a href="' . esc_url( self::vwv_url( 'support' ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Support', 'vaultweave' ) . '<span class="screen-reader-text">' . esc_html__( ' (opens in a new tab)', 'vaultweave' ) . '</span></a></div></header><nav class="vwv-nav" aria-label="' . esc_attr__( 'VaultWeave navigation', 'vaultweave' ) . '">';
		foreach ( self::vwv_pages() as $key => $label ) {
			if ( ! self::vwv_allowed( $key ) ) {
				continue;
			}
			echo '<a href="' . esc_url( self::vwv_url( $key ) ) . '"' . ( $page === $key ? ' aria-current="page"' : '' ) . ( 'support' === $key ? ' target="_blank" rel="noopener noreferrer"' : '' ) . '>' . esc_html( $label ) . '</a>';
		}
		echo '</nav><main class="vwv-content" id="vwv-content"><h2 class="vwv-page-title">' . esc_html( self::vwv_pages()[ $page ] ) . '</h2><hr class="wp-header-end">';
		self::vwv_feedback();
		switch ( $page ) {
			case 'files':
				self::vwv_files();
				break;
			case 'links':
				self::vwv_links();
				break;
			case 'templates':
				$templates = VWV_Template_UI::vwv_render();
				if ( is_wp_error( $templates ) ) {
					echo '<p class="vwv-notice vwv-notice-error">' . esc_html( $templates->get_error_message() ) . '</p>';
				} else {
					echo wp_kses( $templates, VWV_Template_UI::vwv_allowed_html() );
				}
				break;
			case 'requests':
				self::vwv_requests();
				break;
			case 'reports':
				self::vwv_reports();
				break;
			case 'integrations':
				self::vwv_integrations();
				break;
			case 'advanced':
				self::vwv_advanced();
				break;
			case 'tools':
				self::vwv_tools();
				break;
			case 'transfer':
				self::vwv_transfer();
				break;
			default:
				self::vwv_instructions();
		}
		echo '</main>';
		self::vwv_modal();
		echo '</div>';
	}

	/**
	 * Displays server-supplied actor-scoped feedback; never trusts query messages.
	 *
	 * The action controller consumes its transient through this filter. Only a
	 * deliberate successful issuance may include an issued URL once.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_feedback() {
		$feedback = apply_filters( 'vwv_admin_feedback', array(), get_current_user_id() );
		if ( ! is_array( $feedback ) || ! is_string( $feedback['message'] ?? null ) || '' === $feedback['message'] ) {
			return;
		}
		self::vwv_settings_error( 'error' === ( $feedback['type'] ?? '' ) ? ( $feedback['setting_field'] ?? '' ) : '' );
		$type             = in_array( $feedback['type'] ?? '', array( 'success', 'error', 'warning' ), true ) ? $feedback['type'] : 'warning';
		self::$vwv_values = is_array( $feedback['values'] ?? null ) ? $feedback['values'] : array();
		echo '<div class="vwv-notice vwv-notice-' . esc_attr( $type ) . '" role="status"><p>' . esc_html( $feedback['message'] ) . '</p>';
		if ( is_array( $feedback['details'] ?? null ) ) {
			echo '<ul>';
			foreach ( $feedback['details'] as $detail ) {
				if ( is_string( $detail ) ) {
					echo '<li>' . esc_html( $detail ) . '</li>';
				}
			}
			echo '</ul>';
		}
		if ( 'success' === $type && is_string( $feedback['issued_url'] ?? null ) && '' !== $feedback['issued_url'] ) {
			echo '<label for="vwv-issued-url">' . esc_html__( 'Copy this private link now. Its secret will not be shown again.', 'vaultweave' ) . '</label><input id="vwv-issued-url" class="vwv-issued-url" type="url" readonly value="' . esc_attr( esc_url_raw( $feedback['issued_url'] ) ) . '" autocomplete="off">';
		}
		echo '</div>';
	}

	/**
	 * Starts a nonce-bearing form for the main action controller.
	 *
	 * @since 1.0.0
	 * @param string $operation Allowlisted mutation name.
	 * @param string $return_page Screen key.
	 * @param int    $id Object ID, zero for a settings/global action.
	 * @param bool   $upload Whether the form uploads a file. Default false.
	 * @return void
	 */
	private static function vwv_form( $operation, $return_page, $id = 0, $upload = false ) {
		echo '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( $upload ? ' enctype="multipart/form-data"' : '' ) . '><input type="hidden" name="action" value="vwv_action"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_return" value="' . esc_attr( $return_page ) . '"><input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '">';
		wp_nonce_field( 'vwv_' . $operation );
	}

	/**
	 * Renders one connected native control and its explanation.
	 *
	 * @since 1.0.0
	 * @param string     $name Submitted field name.
	 * @param string     $label Visible translated label.
	 * @param string|int $value Existing safe value.
	 * @param string     $type Native input type or textarea.
	 * @param string     $help Translated field explanation. Default empty.
	 * @param array      $options Select choices. Default empty.
	 * @return void
	 */
	private static function vwv_field( $name, $label, $value = '', $type = 'text', $help = '', array $options = array() ) {
		$id = wp_unique_id( 'vwv-' . sanitize_key( str_replace( array( '[', ']' ), array( '-', '' ), $name ) ) . '-' );
		if ( ! in_array( $type, array( 'password', 'file' ), true ) && ( is_string( self::$vwv_values[ $name ] ?? null ) || is_int( self::$vwv_values[ $name ] ?? null ) ) ) {
			$value = self::$vwv_values[ $name ];
		}
		echo '<div class="vwv-field"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><div class="vwv-control">';
		if ( $options ) {
			echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" aria-describedby="' . esc_attr( $id . '-help' ) . '">';
			foreach ( $options as $key => $text ) {
				echo '<option value="' . esc_attr( $key ) . '"' . selected( (string) $value, (string) $key, false ) . '>' . esc_html( $text ) . '</option>';
			}
			echo '</select>';
		} elseif ( 'textarea' === $type ) {
			echo '<textarea id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" rows="3" aria-describedby="' . esc_attr( $id . '-help' ) . '">' . esc_textarea( $value ) . '</textarea>';
		} else {
			echo '<input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '" aria-describedby="' . esc_attr( $id . '-help' ) . '"' . ( 'number' === $type ? ' min="0" step="1"' : '' ) . ( 'password' === $type ? ' autocomplete="new-password"' : '' ) . '>';
		}
		echo '<p class="vwv-help" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( $help ) . '</p></div></div>';
	}

	/**
	 * Renders a native boolean control with an explicit off value.
	 *
	 * @since 1.0.0
	 * @param string $name Submitted field name.
	 * @param string $label Visible translated label.
	 * @param bool   $value Current boolean value.
	 * @param string $help Translated explanation.
	 * @return void
	 */
	private static function vwv_switch( $name, $label, $value, $help ) {
		$id = wp_unique_id( 'vwv-' . sanitize_key( str_replace( array( '[', ']' ), array( '-', '' ), $name ) ) . '-' );
		if ( is_bool( self::$vwv_values[ $name ] ?? null ) ) {
			$value = self::$vwv_values[ $name ];
		}
		echo '<div class="vwv-field"><span class="vwv-label" id="' . esc_attr( $id . '-label' ) . '">' . esc_html( $label ) . '</span><div class="vwv-control"><input type="hidden" name="' . esc_attr( $name ) . '" value="0"><label class="vwv-switch" for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="checkbox" value="1"' . checked( $value, true, false ) . ' aria-labelledby="' . esc_attr( $id . '-label' ) . '" aria-describedby="' . esc_attr( $id . '-help' ) . '"><span data-vwv-switch-state>' . esc_html( $value ? __( 'On', 'vaultweave' ) : __( 'Off', 'vaultweave' ) ) . '</span></label><p class="vwv-help" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( $help ) . '</p></div></div>';
	}

	/**
	 * Renders the task's submit action and closes its form.
	 *
	 * @since 1.0.0
	 * @param string $label Translated task action.
	 * @return void
	 */
	private static function vwv_submit( $label ) {
		echo '<div class="vwv-form-actions"><button class="vwv-button" type="submit">' . esc_html( $label ) . '</button><span class="vwv-form-status" aria-live="polite"></span></div></form>';
	}

	/**
	 * Fetches an owner-filtered page of actual private resources.
	 *
	 * @since 1.0.0
	 * @param string $type Registered plugin post type.
	 * @param int    $per_page Bounded rows. Default20.
	 * @return WP_Query Actual query with count and pagination metadata.
	 */
	private static function vwv_resources( $type, $per_page = 20 ) {
		$args = array(
			'post_type'      => $type,
			'post_status'    => 'private',
			'posts_per_page' => $per_page,
			'paged'          => max( 1, absint( self::vwv_query( 'vwv_paged' ) ) ),
			'fields'         => 'ids',
			'orderby'        => 'date',
			'order'          => 'DESC',
			's'              => self::vwv_query( 'vwv_search' ),
		);
		if ( ! current_user_can( 'manage_vwv' ) ) {
			$args['author'] = get_current_user_id();
		}
		return new WP_Query( $args );
	}

	/**
	 * Checks actual object ownership before rendering management data.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @return array|WP_Error Internal record for an authorized manager only.
	 */
	private static function vwv_owned( $id ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && get_current_user_id() !== $record['owner'] ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'This file is unavailable or you cannot manage it.', 'vaultweave' ) );
		}
		return $record;
	}

	/**
	 * Prints bounded navigation for an actual query result.
	 *
	 * @since 1.0.0
	 * @param string $page Screen key.
	 * @param int    $total Actual page count.
	 * @return void
	 */
	private static function vwv_pagination( $page, $total ) {
		if ( 2 > $total ) {
			return;
		}
		$current = max( 1, absint( self::vwv_query( 'vwv_paged' ) ) );
		echo '<nav class="vwv-pagination" aria-label="' . esc_attr__( 'Results pages', 'vaultweave' ) . '">';
		if ( 1 < $current ) {
			echo '<a class="vwv-button vwv-button-secondary" href="' . esc_url(
				self::vwv_url(
					$page,
					array(
						'vwv_paged'  => $current - 1,
						'vwv_search' => self::vwv_query( 'vwv_search' ),
					)
				)
			) . '">' . esc_html__( 'Previous', 'vaultweave' ) . '</a>';
		}
		/* translators: 1: current page, 2: authorized result pages. */
		echo '<span>' . esc_html( sprintf( __( 'Page %1$d of %2$d', 'vaultweave' ), $current, $total ) ) . '</span>';
		if ( $current < $total ) {
			echo '<a class="vwv-button vwv-button-secondary" href="' . esc_url(
				self::vwv_url(
					$page,
					array(
						'vwv_paged'  => $current + 1,
						'vwv_search' => self::vwv_query( 'vwv_search' ),
					)
				)
			) . '">' . esc_html__( 'Next', 'vaultweave' ) . '</a>';
		}
		echo '</nav>';
	}

	/**
	 * Lists actual protected files and renders upload or an authorized editor.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_files() {
		$id = absint( self::vwv_query( 'vwv_id' ) );
		if ( $id ) {
			self::vwv_editor( $id );
			return;
		}
		echo '<section class="vwv-panel"><div class="vwv-section-heading"><div><h3>' . esc_html__( 'Protected library', 'vaultweave' ) . '</h3><p class="vwv-help">' . esc_html__( 'Manage your files and their current access rules. Private paths and link secrets stay hidden.', 'vaultweave' ) . '</p></div><a class="vwv-button" href="#vwv-upload">' . esc_html__( 'Protect files', 'vaultweave' ) . '</a></div><form class="vwv-search" method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '"><input type="hidden" name="page" value="vwv-files"><label for="vwv-file-search">' . esc_html__( 'Search files', 'vaultweave' ) . '</label><input id="vwv-file-search" type="search" name="vwv_search" value="' . esc_attr( self::vwv_query( 'vwv_search' ) ) . '"><button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Search', 'vaultweave' ) . '</button></form>';
		$query = self::vwv_resources( 'vwv_file' );
		echo '<div class="vwv-table-region"><table class="vwv-table"><caption class="screen-reader-text">' . esc_html__( 'Protected files you may manage', 'vaultweave' ) . '</caption><thead><tr><th scope="col">' . esc_html__( 'Name', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Owner', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Protection', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Size', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Actions', 'vaultweave' ) . '</th></tr></thead><tbody>';
		foreach ( $query->posts as $file_id ) {
			$record = self::vwv_owned( (int) $file_id );
			if ( is_wp_error( $record ) ) {
				continue;
			}
			$owner = get_userdata( $record['owner'] );
			$bytes = 0;
			foreach ( $record['versions'][ $record['current'] ?? '' ]['members'] ?? array() as $member ) {
				$bytes += is_int( $member['size'] ?? null ) ? $member['size'] : 0;
			}
			echo '<tr><td><a class="vwv-file-title" href="' . esc_url( self::vwv_url( 'files', array( 'vwv_id' => $file_id ) ) ) . '">' . esc_html( $record['title'] ) . '</a></td><td>' . esc_html( $owner ? $owner->display_name : __( 'Unavailable', 'vaultweave' ) ) . '</td><td><span class="vwv-state">' . esc_html( 'protected' === ( $record['status'] ?? '' ) ? __( 'Protected', 'vaultweave' ) : __( 'Not verified', 'vaultweave' ) ) . '</span></td><td>' . esc_html( size_format( $bytes ) ) . '</td><td><a href="' . esc_url( self::vwv_url( 'files', array( 'vwv_id' => $file_id ) ) ) . '">' . esc_html__( 'Manage file', 'vaultweave' ) . '</a> · <a href="' . esc_url( self::vwv_url( 'links', array( 'vwv_id' => $file_id ) ) ) . '">' . esc_html__( 'Create private link', 'vaultweave' ) . '</a></td></tr>';
		}
		if ( ! $query->posts ) {
			echo '<tr><td colspan="5" class="vwv-empty">' . esc_html__( 'No matching files. Upload a file below to protect it.', 'vaultweave' ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
		self::vwv_pagination( 'files', (int) $query->max_num_pages );
		echo '</section><section class="vwv-panel" id="vwv-upload"><h3>' . esc_html__( 'Protect a new file', 'vaultweave' ) . '</h3><p>' . esc_html__( 'The file becomes available only after its protected storage boundary is verified. New files require an authenticated owner by default.', 'vaultweave' ) . '</p>';
		if ( current_user_can( 'upload_vwv' ) || current_user_can( 'manage_vwv' ) ) {
			self::vwv_form( 'upload', 'files', 0, true );
			self::vwv_field( 'vwv_title', __( 'Title', 'vaultweave' ) );
			self::vwv_field( 'vwv_description', __( 'Description', 'vaultweave' ), '', 'textarea' );
			self::vwv_field( 'vwv_upload', __( 'Choose file', 'vaultweave' ), '', 'file', __( 'Only the allowed file types and upload size configured in Advanced are accepted.', 'vaultweave' ) );
			self::vwv_submit( __( 'Protect file', 'vaultweave' ) );
		} else {
			echo '<p>' . esc_html__( 'Your account does not have permission to upload files.', 'vaultweave' ) . '</p>';
		}
		echo '</section>';
		do_action( 'vwv_admin_sources' );
	}

	/**
	 * Renders an actual file's metadata and authoritative access rule editor.
	 *
	 * @since 1.0.0
	 * @param int $id Owned file ID.
	 * @return void
	 */
	private static function vwv_editor( $id ) {
		$record = self::vwv_owned( $id );
		$state  = VWV_Admission::vwv_read();
		if ( is_wp_error( $record ) || is_wp_error( $state ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'This file or its access state is unavailable. Return to Files and try again.', 'vaultweave' ) . '</p>';
			return;
		}
		$policy = VWV_Policy::vwv_validate( $state['policies'][ $id ] ?? VWV_Policy::vwv_defaults() );
		if ( is_wp_error( $policy ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved access rules are invalid. Access remains denied until an authorized repair.', 'vaultweave' ) . '</p>';
			return;
		}
		if ( 'pending_review' === $record['status'] && current_user_can( 'manage_vwv' ) ) {
			echo '<section class="vwv-panel"><h3>' . esc_html__( 'Pending upload review', 'vaultweave' ) . '</h3><p>' . esc_html__( 'This file cannot be delivered while it awaits review. Approval verifies its current private bytes and keeps its existing owner and access rules.', 'vaultweave' ) . '</p>';
			self::vwv_form( 'approve_upload', 'files', $id );
			echo '<input type="hidden" name="vwv_expected" value="' . esc_attr( $record['current'] ) . '">';
			self::vwv_submit( __( 'Approve protected upload', 'vaultweave' ) );
			echo '</section>';
		}
		echo '<p><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Back to Files', 'vaultweave' ) . '</a></p><section class="vwv-panel"><h3>' . esc_html__( 'Details', 'vaultweave' ) . '</h3>';
		self::vwv_form( 'save_file', 'files', $id );
		self::vwv_field( 'vwv_title', __( 'Title', 'vaultweave' ), $record['title'] );
		self::vwv_field( 'vwv_description', __( 'Description', 'vaultweave' ), $record['description'], 'textarea' );
		self::vwv_submit( __( 'Save details', 'vaultweave' ) );
		echo '</section><section class="vwv-panel"><h3>' . esc_html__( 'Access rules', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Global, category and folder rules also apply. Making this file more permissive does not remove inherited restrictions.', 'vaultweave' ) . '</p>';
		if ( 'pending_review' === $record['status'] ) {
			echo '<p>' . esc_html__( 'Named readers can choose a first-publication digest in their private portal. This does not publish the file or send email automatically.', 'vaultweave' ) . '</p>';
		}
		self::vwv_form( 'save_policy', 'files', $id );
		self::vwv_field(
			'vwv_policy[audience]',
			__( 'Audience', 'vaultweave' ),
			$policy['audience'],
			'text',
			'',
			array(
				'owner'         => __( 'Owner and managers', 'vaultweave' ),
				'selected'      => __( 'Selected users, roles, groups or verified domains', 'vaultweave' ),
				'authenticated' => __( 'Authenticated users', 'vaultweave' ),
				'public'        => __( 'Anyone meeting the other rules', 'vaultweave' ),
				'bearer'        => __( 'Explicit bearer link', 'vaultweave' ),
			)
		);
		self::vwv_switch( 'vwv_policy[login_required]', __( 'Require login', 'vaultweave' ), $policy['login_required'], __( 'On by default. Anonymous bearer delivery also requires this to be off.', 'vaultweave' ) );
		self::vwv_switch( 'vwv_policy[allow_bearer]', __( 'Allow bearer links', 'vaultweave' ), $policy['allow_bearer'], __( 'Anyone possessing an issued bearer URL may satisfy this file audience. Other locks still apply.', 'vaultweave' ) );
		$lists = array(
			'users'            => __( 'User IDs', 'vaultweave' ),
			'roles'            => __( 'Roles', 'vaultweave' ),
			'groups'           => __( 'Group IDs', 'vaultweave' ),
			'verified_domains' => __( 'Verified email domains', 'vaultweave' ),
			'ip_allow'         => __( 'Allowed IP networks', 'vaultweave' ),
			'ip_deny'          => __( 'Denied IP networks', 'vaultweave' ),
			'referrers'        => __( 'Allowed referrer hosts', 'vaultweave' ),
		);
		foreach ( $lists as $key => $label ) {
			self::vwv_field( 'vwv_policy[' . $key . ']', $label, implode( ', ', $policy[ $key ] ), 'text', in_array( $key, array( 'ip_allow', 'ip_deny' ), true ) ? __( 'Comma-separated IPv4/IPv6 addresses or CIDR networks. Deny rules take priority.', 'vaultweave' ) : __( 'Comma-separated values. Selected audience choices combine within this layer; inherited layers remain required.', 'vaultweave' ) );
		}
		self::vwv_switch( 'vwv_policy[allow_empty_referrer]', __( 'Allow an empty referrer', 'vaultweave' ), $policy['allow_empty_referrer'], __( 'Referrer checks complement access rules; browsers may omit the referrer.', 'vaultweave' ) );
		foreach ( array(
			'starts'  => __( 'Available from (UTC)', 'vaultweave' ),
			'expires' => __( 'Expires (UTC)', 'vaultweave' ),
		) as $key => $label ) {
			self::vwv_field( 'vwv_policy[' . $key . ']', $label, $policy[ $key ] ? gmdate( 'Y-m-d\TH:i', $policy[ $key ] ) : '', 'datetime-local', __( 'Leave empty for no time boundary.', 'vaultweave' ) );
		}
		self::vwv_field(
			'vwv_policy[visibility]',
			__( 'Metadata visibility', 'vaultweave' ),
			$policy['visibility'],
			'text',
			__( 'Public metadata does not grant file access.', 'vaultweave' ),
			array(
				'restricted' => __( 'Restricted', 'vaultweave' ),
				'public'     => __( 'Public metadata', 'vaultweave' ),
				'hidden'     => __( 'Hidden from listings', 'vaultweave' ),
			)
		);
		self::vwv_field( 'vwv_password', __( 'Add an independent password', 'vaultweave' ), '', 'password', __( 'Leave blank to preserve current passwords. Passwords are stored only as hashes; existing passwords cannot be recovered.', 'vaultweave' ) );
		self::vwv_field( 'vwv_password_expires', __( 'New password expiry (UTC)', 'vaultweave' ), '', 'datetime-local' );
		self::vwv_field( 'vwv_password_uses', __( 'New password uses', 'vaultweave' ), 0, 'number', __( 'Zero means unlimited. Uses are counted independently for this password.', 'vaultweave' ) );
		foreach ( array(
			'terms'  => __( 'Terms requirement', 'vaultweave' ),
			'factor' => __( 'Verification requirement', 'vaultweave' ),
			'form'   => __( 'Form requirement', 'vaultweave' ),
		) as $key => $label ) {
			self::vwv_field( 'vwv_policy[' . $key . ']', $label, $policy[ $key ], 'text', __( 'Use a configured requirement ID. An unavailable requirement denies delivery.', 'vaultweave' ) );
		}
		self::vwv_field( 'vwv_policy[delivery_rate]', __( 'Delivery speed (bytes/second)', 'vaultweave' ), $policy['delivery_rate'], 'number', __( 'Zero means unlimited. The strictest inherited limit applies.', 'vaultweave' ) );
		self::vwv_submit( __( 'Save access rules', 'vaultweave' ) );
		echo '</section>';
		do_action( 'vwv_admin_file_library', $id );
		do_action( 'vwv_admin_file_integrations', $id );
	}

	/**
	 * Lists actual safe grant data and renders explicit link issuance.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_links() {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'Private-link state is unavailable. No links can be displayed safely.', 'vaultweave' ) . '</p>';
			return;
		}
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Issued private links', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Secrets are shown once at creation. Revoke a link to stop future admissions immediately.', 'vaultweave' ) . '</p><div class="vwv-table-region"><table class="vwv-table"><thead><tr><th scope="col">' . esc_html__( 'File', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Recipient', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Status', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Expiry (UTC)', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Uses', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Actions', 'vaultweave' ) . '</th></tr></thead><tbody>';
		$rows = array();
		foreach ( $state['grants'] as $grant_id => $grant ) {
			$record = self::vwv_owned( (int) $grant['file'] );
			if ( ! is_wp_error( $record ) ) {
				$rows[] = array(
					'id'     => $grant_id,
					'grant'  => $grant,
					'record' => $record,
				);
			}
		}
		$offset = ( max( 1, absint( self::vwv_query( 'vwv_paged' ) ) ) - 1 ) * 20;
		foreach ( array_slice( array_reverse( $rows ), $offset, 20 ) as $row ) {
			$grant     = $row['grant'];
			$recipient = $grant['user'] ? get_userdata( $grant['user'] ) : false;
			$status    = $grant['revoked'] ? __( 'Revoked', 'vaultweave' ) : ( $grant['expires'] && $grant['expires'] <= time() ? __( 'Expired', 'vaultweave' ) : __( 'Active', 'vaultweave' ) );
			$uses      = $state['usage']['scopes'][ 'link:' . $row['id'] ]['count'] ?? 0;
			echo '<tr><td>' . esc_html( $row['record']['title'] ) . '</td><td>' . esc_html( $recipient ? $recipient->display_name : __( 'Bearer link', 'vaultweave' ) ) . '</td><td>' . esc_html( $status ) . '</td><td>' . esc_html( $grant['expires'] ? gmdate( 'Y-m-d H:i', $grant['expires'] ) : __( 'No expiry', 'vaultweave' ) ) . '</td><td>' . esc_html( $uses . ' / ' . ( $grant['max_uses'] ? $grant['max_uses'] : __( 'Unlimited', 'vaultweave' ) ) ) . '</td><td>';
			if ( ! $grant['revoked'] ) {
				self::vwv_form( 'revoke_link', 'links', (int) $row['id'] );
				echo '<button class="vwv-button vwv-button-danger" type="submit" data-vwv-confirm="' . esc_attr__( 'Revoke this private link? Future downloads through this link will be denied. Files and other links are preserved.', 'vaultweave' ) . '">' . esc_html__( 'Revoke link', 'vaultweave' ) . '</button></form>';
			}
			echo '</td></tr>';
		}
		if ( ! $rows ) {
			echo '<tr><td colspan="6" class="vwv-empty">' . esc_html__( 'No private links yet. Choose a protected file below to create one.', 'vaultweave' ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
		self::vwv_pagination( 'links', (int) ceil( count( $rows ) / 20 ) );
		echo '</section><section class="vwv-panel"><h3>' . esc_html__( 'Create private link', 'vaultweave' ) . '</h3>';
		$query   = self::vwv_resources( 'vwv_file', 100 );
		$choices = array();
		foreach ( $query->posts as $file_id ) {
			$record = self::vwv_owned( (int) $file_id );
			if ( ! is_wp_error( $record ) ) {
				$choices[ $file_id ] = $record['title'];
			}
		}
		if ( $choices ) {
			self::vwv_form( 'issue_link', 'links' );
			self::vwv_field( 'vwv_id', __( 'File', 'vaultweave' ), absint( self::vwv_query( 'vwv_id' ) ), 'text', __( 'The latest 100 files are listed. You can also open Create private link from the selected file.', 'vaultweave' ), $choices );
			self::vwv_field(
				'vwv_mode',
				__( 'Link kind', 'vaultweave' ),
				'recipient',
				'text',
				__( 'A recipient link requires the specified signed-in user. Anyone possessing a bearer link can satisfy its possession grant; other locks still apply.', 'vaultweave' ),
				array(
					'recipient' => __( 'Recipient link', 'vaultweave' ),
					'bearer'    => __( 'Bearer link', 'vaultweave' ),
				)
			);
			self::vwv_field( 'vwv_user', __( 'Recipient user ID', 'vaultweave' ), get_current_user_id(), 'number', __( 'Required for a recipient link. Ignored for a bearer link.', 'vaultweave' ) );
			self::vwv_field( 'vwv_starts', __( 'Available from (UTC)', 'vaultweave' ), '', 'datetime-local' );
			self::vwv_field( 'vwv_expires', __( 'Expires (UTC)', 'vaultweave' ), gmdate( 'Y-m-d\TH:i', time() + DAY_IN_SECONDS ), 'datetime-local' );
			self::vwv_field( 'vwv_max_uses', __( 'Download quota', 'vaultweave' ), 0, 'number', __( 'Zero means unlimited. A use is an admitted qualifying payload response, not proof that a file was saved.', 'vaultweave' ) );
			self::vwv_submit( __( 'Create private link', 'vaultweave' ) );
		} else {
			echo '<p><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Protect a file first.', 'vaultweave' ) . '</a></p>';
		}
		echo '</section>';
	}

	/**
	 * Renders real private request records and an extension point for workflows.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_requests() {
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Client requests', 'vaultweave' ) . '</h3>';
		$query = self::vwv_resources( 'vwv_request' );
		if ( $query->posts ) {
			echo '<ul class="vwv-record-list">';
			foreach ( $query->posts as $id ) {
				echo '<li><strong>' . esc_html( get_the_title( $id ) ) . '</strong><span>' . esc_html( get_the_date( '', $id ) ) . '</span></li>';
			}
			echo '</ul>';
			self::vwv_pagination( 'requests', (int) $query->max_num_pages );
		} else {
			echo '<p class="vwv-empty">' . esc_html__( 'No client requests match this account.', 'vaultweave' ) . '</p>';
		}
		do_action( 'vwv_admin_requests' );
		echo '</section>';
	}

	/**
	 * Displays actual safe recent event data and corresponding export filters.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_reports() {
		$settings = VWV_Store::vwv_settings();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Download activity', 'vaultweave' ) . '</h3>';
		if ( ! $settings['logging_enabled'] ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Activity logging is off. New activity is unavailable; this does not mean there were no downloads.', 'vaultweave' ) . '</p>';
		}
		echo '<p>' . esc_html__( 'Recent events are shown without private URLs, tokens or source paths. Uses describe admitted responses, not proof that the recipient saved the file.', 'vaultweave' ) . '</p>';
		$query = self::vwv_resources( 'vwv_event' );
		echo '<div class="vwv-table-region"><table class="vwv-table"><thead><tr><th scope="col">' . esc_html__( 'Time (UTC)', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'File', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Outcome', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Bytes', 'vaultweave' ) . '</th></tr></thead><tbody>';
		foreach ( $query->posts as $id ) {
			$event = get_post_meta( $id, '_vwv_event', true );
			if ( ! is_array( $event ) ) {
				continue;
			}
			$file_id = absint( $event['file'] ?? 0 );
			echo '<tr><td>' . esc_html( gmdate( 'Y-m-d H:i:s', absint( $event['time'] ?? 0 ) ) ) . '</td><td>' . esc_html( get_the_title( $file_id ) ) . '</td><td>' . esc_html( sanitize_key( $event['outcome'] ?? 'unknown' ) ) . '</td><td>' . esc_html( size_format( absint( $event['bytes'] ?? 0 ) ) ) . '</td></tr>';
		}
		if ( ! $query->posts ) {
			echo '<tr><td colspan="4" class="vwv-empty">' . esc_html__( 'No recorded events.', 'vaultweave' ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
		self::vwv_pagination( 'reports', (int) $query->max_num_pages );
		self::vwv_form( 'export_report', 'reports' );
		self::vwv_field( 'vwv_filter[file]', __( 'Export file ID', 'vaultweave' ), 0, 'number', __( 'Zero includes all files you may report on.', 'vaultweave' ) );
		self::vwv_field( 'vwv_filter[from]', __( 'From date (site timezone)', 'vaultweave' ), '', 'date' );
		self::vwv_field( 'vwv_filter[to]', __( 'To date (site timezone)', 'vaultweave' ), '', 'date' );
		self::vwv_submit( __( 'Export activity CSV', 'vaultweave' ) );
		echo '</section>';
		self::vwv_summary_controls();
	}

	/**
	 * Presents current summary settings, explicit tests and real transport status.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_summary_controls() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$config = VWV_Reports::vwv_summary_config();
		$runs   = VWV_Reports::vwv_summary_status();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Activity summaries', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $config ) || is_wp_error( $runs ) ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Summary settings or history need recovery before they can be changed.', 'vaultweave' ) . '</p></section>';
			return;
		}
		echo '<p>' . esc_html__( 'Send selected administrators a weekly or monthly summary of the latest closed calendar period. Background processing depends on WordPress cron and your site mail transport.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'save_summary', 'reports' );
		self::vwv_switch( 'vwv_summary_enabled', __( 'Scheduled summaries', 'vaultweave' ), $config['enabled'], __( 'Off by default. Activity logging must also be enabled.', 'vaultweave' ) );
		self::vwv_field(
			'vwv_summary_frequency',
			__( 'Frequency', 'vaultweave' ),
			$config['frequency'],
			'text',
			__( 'Periods follow the selected time zone.', 'vaultweave' ),
			array(
				'weekly'  => __( 'Weekly', 'vaultweave' ),
				'monthly' => __( 'Monthly', 'vaultweave' ),
			)
		);
		self::vwv_field( 'vwv_summary_timezone', __( 'Time zone', 'vaultweave' ), $config['timezone'], 'text', __( 'Use a valid time zone such as UTC or Europe/London.', 'vaultweave' ) );
		$users = get_users(
			array(
				'capability' => 'manage_vwv',
				'number'     => 100,
				'orderby'    => 'ID',
			)
		);
		$users = array_column( $users, null, 'ID' );
		foreach ( $config['recipients'] as $id ) {
			$account = get_userdata( $id );
			if ( $account ) {
				$users[ $id ] = $account;
			}
		}
		echo '<fieldset class="vwv-field"><legend>' . esc_html__( 'Recipients', 'vaultweave' ) . '</legend><div class="vwv-control"><p class="vwv-help">' . esc_html__( 'Choose up to twenty administrators. The first hundred eligible accounts and all saved selections are listed.', 'vaultweave' ) . '</p>';
		foreach ( $users as $account ) {
			$control = wp_unique_id( 'vwv-summary-recipient-' );
			echo '<p><label for="' . esc_attr( $control ) . '"><input id="' . esc_attr( $control ) . '" type="checkbox" name="vwv_summary_recipients[]" value="' . esc_attr( $account->ID ) . '"' . checked( in_array( (int) $account->ID, $config['recipients'], true ), true, false ) . '> ' . esc_html( $account->display_name . ' (' . $account->user_login . ')' ) . '</label></p>';
		}
		echo '</div></fieldset>';
		self::vwv_submit( __( 'Save summary settings', 'vaultweave' ) );
		if ( $config['recipients'] ) {
			$options = array();
			foreach ( $config['recipients'] as $id ) {
				$account        = get_userdata( $id );
				$options[ $id ] = $account ? $account->display_name . ' (' . $account->user_login . ')' : (string) $id;
			}
			self::vwv_form( 'test_summary', 'reports' );
			echo '<input type="hidden" name="vwv_request_key" value="' . esc_attr( bin2hex( random_bytes( 16 ) ) ) . '">';
			self::vwv_field( 'vwv_summary_recipient', __( 'Test recipient', 'vaultweave' ), $config['recipients'][0], 'text', __( 'An explicit test can run while scheduled summaries are off. Logging must be enabled.', 'vaultweave' ), $options );
			self::vwv_submit( __( 'Queue test summary', 'vaultweave' ) );
		}
		echo '<h4>' . esc_html__( 'Recent summary runs', 'vaultweave' ) . '</h4><p>' . esc_html__( 'Mail transport acceptance does not prove inbox delivery. Review uncertain results before retrying; a retry may repeat a message whose earlier acceptance could not be recorded.', 'vaultweave' ) . '</p>';
		$labels = array(
			'queued' => __( 'Queued', 'vaultweave' ),
			'sent'   => __( 'Accepted by mail transport', 'vaultweave' ),
			'error'  => __( 'Needs review', 'vaultweave' ),
		);
		foreach ( $runs as $key => $run ) {
			echo '<div class="vwv-card"><p><strong>' . esc_html( $labels[ $run['status'] ] ) . '</strong> ' . esc_html( gmdate( 'Y-m-d H:i:s', $run['updated'] ) ) . ' UTC</p><p>' . esc_html( $run['message'] ) . '</p>';
			if ( 'error' === $run['status'] ) {
				self::vwv_form( 'retry_summary', 'reports' );
				echo '<input type="hidden" name="vwv_run_key" value="' . esc_attr( $key ) . '"><p><label><input type="checkbox" name="vwv_acknowledged" value="1" required> ' . esc_html__( 'I checked the previous results and accept the risk of repeating an uncertain message.', 'vaultweave' ) . '</label></p>';
				self::vwv_submit( __( 'Retry reviewed messages', 'vaultweave' ) );
			}
			echo '</div>';
		}
		if ( ! $runs ) {
			echo '<p class="vwv-empty">' . esc_html__( 'No summary runs yet.', 'vaultweave' ) . '</p>';
		}
		echo '</section>';
	}

	/**
	 * Exposes actual configured integration state without rendering credentials.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_integrations() {
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Connections and setup', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Enable a connection only when you intend to use its service. Setup may require an account, credentials or a separately installed platform. Missing setup cannot grant file access.', 'vaultweave' ) . '</p>';
		$settings = VWV_Store::vwv_settings();
		echo '<section class="vwv-panel"><h4>' . esc_html__( 'Page builders', 'vaultweave' ) . '</h4><p>' . esc_html__( 'WordPress blocks and shortcodes use the current reader’s file permissions. Enable Elementor widgets when you use Elementor to build private file pages.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'save_settings', 'integrations' );
		self::vwv_switch( 'vwv_settings[elementor_enabled]', __( 'Enable Elementor widgets', 'vaultweave' ), $settings['elementor_enabled'], __( 'Requires an installed compatible Elementor provider. File access rules still apply to every rendered widget.', 'vaultweave' ) );
		self::vwv_submit( __( 'Save builder settings', 'vaultweave' ) );
		if ( $settings['elementor_enabled'] && ( ! class_exists( 'Elementor\\Widget_Base' ) || ! method_exists( 'Elementor\\Widget_Base', 'is_dynamic_content' ) ) ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Elementor setup is unavailable. Install and activate a compatible Elementor provider before using its file widgets.', 'vaultweave' ) . '</p>';
		}
		echo '</section>';
		if ( has_action( 'vwv_admin_integrations' ) ) {
			do_action( 'vwv_admin_integrations' );
		} else {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'No connection controls are available from the installed integration modules. External delivery and entitlements remain unavailable until their module and setup are ready.', 'vaultweave' ) . '</p>';
		}
		echo '</section>';
	}

	/**
	 * Renders preserved-value client-side category tabs in one settings form.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_advanced() {
		$settings = VWV_Store::vwv_settings();
		$error    = self::vwv_settings_error();
		$tabs     = array(
			'protection'    => __( 'Protection', 'vaultweave' ),
			'delivery'      => __( 'Delivery', 'vaultweave' ),
			'privacy'       => __( 'Privacy', 'vaultweave' ),
			'notifications' => __( 'Notifications', 'vaultweave' ),
			'integrations'  => __( 'Integrations', 'vaultweave' ),
		);
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Advanced settings', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Switch categories without losing entered values. Save Changes applies this form; it does not run file operations.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'save_settings', 'advanced' );
		echo '<div class="vwv-tabs" data-vwv-tabs data-vwv-error-category="' . esc_attr( $error['category'] ) . '" data-vwv-error-field="' . esc_attr( $error['field'] ) . '"><div class="vwv-tab-list" aria-label="' . esc_attr__( 'Settings categories', 'vaultweave' ) . '">';
		foreach ( $tabs as $key => $label ) {
			echo '<button type="button" id="vwv-tab-' . esc_attr( $key ) . '" data-vwv-tab="' . esc_attr( $key ) . '">' . esc_html( $label ) . '</button>';
		}
		echo '</div>';
		foreach ( $tabs as $key => $label ) {
			echo '<section id="vwv-panel-' . esc_attr( $key ) . '" class="vwv-tab-panel" data-vwv-panel="' . esc_attr( $key ) . '"><h4>' . esc_html( $label ) . '</h4>';
			if ( 'protection' === $key ) {
				self::vwv_switch( 'vwv_settings[auto_protect]', __( 'Automatic protection', 'vaultweave' ), $settings['auto_protect'], __( 'Protect matching future uploads only when the protection workflow is available and configured. Existing files are not changed by saving.', 'vaultweave' ) );
				self::vwv_field( 'vwv_settings[auto_types]', __( 'Automatic protection file types', 'vaultweave' ), implode( ', ', $settings['auto_types'] ), 'text', __( 'Comma-separated extensions. Empty means no matching types.', 'vaultweave' ) );
				self::vwv_field( 'vwv_settings[auto_roles]', __( 'Automatic protection uploader roles', 'vaultweave' ), implode( ', ', $settings['auto_roles'] ), 'text', __( 'Comma-separated role names. Empty means no matching roles.', 'vaultweave' ) );
				self::vwv_field( 'vwv_settings[max_upload_mb]', __( 'Upload size limit (MB)', 'vaultweave' ), $settings['max_upload_mb'], 'number', __( 'Choose 1–2048 MB. The server upload limit may be lower.', 'vaultweave' ) );
				self::vwv_field( 'vwv_settings[allowed_extensions]', __( 'Allowed file types', 'vaultweave' ), $settings['allowed_extensions'], 'textarea', __( 'Comma-separated extensions without dots. Uploads are also checked against their actual content.', 'vaultweave' ) );
			} elseif ( 'delivery' === $key ) {
				self::vwv_field( 'vwv_settings[denial_page]', __( 'Access denied page ID', 'vaultweave' ), $settings['denial_page'], 'number', __( 'Zero uses the standard denial response. A configured page must never disclose the protected file or its source.', 'vaultweave' ) );
				echo '<p>' . esc_html__( 'Choose audiences, expiry, password locks and delivery speed on each file. Private links have their own expiry and use allowance.', 'vaultweave' ) . '</p><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Manage file access rules', 'vaultweave' ) . '</a>';
			} elseif ( 'privacy' === $key ) {
				self::vwv_switch( 'vwv_settings[logging_enabled]', __( 'Activity logging', 'vaultweave' ), $settings['logging_enabled'], __( 'Record actual success, denial and error outcomes. Off stops new event collection.', 'vaultweave' ) );
				self::vwv_field(
					'vwv_settings[ip_collection]',
					__( 'IP collection', 'vaultweave' ),
					$settings['ip_collection'],
					'text',
					__( 'Anonymized is the default. Use full IP collection only when your policy permits it.', 'vaultweave' ),
					array(
						'none'       => __( 'None', 'vaultweave' ),
						'anonymized' => __( 'Anonymized', 'vaultweave' ),
						'full'       => __( 'Full', 'vaultweave' ),
					)
				);
				self::vwv_field( 'vwv_settings[retention_days]', __( 'Event retention (days)', 'vaultweave' ), $settings['retention_days'], 'number', __( 'Choose 0–3650 days. Zero retains events until an explicit cleanup.', 'vaultweave' ) );
				self::vwv_switch( 'vwv_settings[delete_on_uninstall]', __( 'Remove owned data on uninstall', 'vaultweave' ), $settings['delete_on_uninstall'], __( 'Off preserves plugin data. Deactivation always retains files and protection. Export and retain recoverable originals before enabling removal.', 'vaultweave' ) );
			} elseif ( 'notifications' === $key ) {
				echo '<p>' . esc_html__( 'Recipient verification, review reminders and subscriptions use their own workflow settings. Saving general settings does not send messages or subscribe readers.', 'vaultweave' ) . '</p>';
				do_action( 'vwv_admin_notifications' );
			} else {
				echo '<p>' . esc_html__( 'Connection credentials and service switches belong on Integrations. They are not exported with ordinary settings.', 'vaultweave' ) . '</p><a href="' . esc_url( self::vwv_url( 'integrations' ) ) . '">' . esc_html__( 'Open Integrations', 'vaultweave' ) . '</a>';
			}
			echo '</section>';
		}
		echo '</div>';
		self::vwv_submit( __( 'Save Changes', 'vaultweave' ) );
		echo '</section>';
	}

	/**
	 * Renders actual protection/integrity/index operations and durable job status.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_tools() {
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Protection and library checks', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Checks report actual findings. They do not delete originals or automatically repair files.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'boundary_check', 'tools' );
		self::vwv_submit( __( 'Check protection boundary', 'vaultweave' ) );
		foreach ( array(
			'integrity'     => __( 'Verify integrity', 'vaultweave' ),
			'rebuild_index' => __( 'Rebuild file index', 'vaultweave' ),
		) as $operation => $label ) {
			self::vwv_form( $operation, 'tools' );
			self::vwv_field( 'vwv_id', __( 'File ID', 'vaultweave' ), 0, 'number', __( 'Choose one existing file you may manage. The original file is preserved.', 'vaultweave' ) );
			self::vwv_submit( $label );
		}
		echo '</section>';
		self::vwv_privacy_tools();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Scheduled jobs', 'vaultweave' ) . '</h3>';
		$query = self::vwv_resources( 'vwv_job', 10 );
		if ( ! $query->posts ) {
			echo '<p>' . esc_html__( 'No scheduled job records.', 'vaultweave' ) . '</p>';
		} else {
			echo '<ul class="vwv-record-list">';
			foreach ( $query->posts as $id ) {
				$job = VWV_Jobs::vwv_status( $id );
				if ( is_wp_error( $job ) ) {
					continue;
				}
				echo '<li><strong>' . esc_html__( 'Background operation', 'vaultweave' ) . ' #' . esc_html( (string) $id ) . '</strong><span>' . esc_html( $job['status'] ) . '</span>';
				if ( current_user_can( 'manage_vwv' ) && in_array( $job['status'], array( 'error', 'blocked' ), true ) ) {
					self::vwv_form( 'retry_job', 'tools', $id );
					echo '<input type="hidden" name="vwv_expected_status" value="' . esc_attr( $job['status'] ) . '">';
					self::vwv_switch( 'vwv_acknowledged', __( 'I reviewed the previous result and possible effects', 'vaultweave' ), false, __( 'Retry queues this operation with its original input. It does not undo previous effects or run immediately.', 'vaultweave' ) );
					self::vwv_submit( __( 'Queue reviewed retry', 'vaultweave' ) );
				}
				echo '</li>';
			}
			echo '</ul>';
		}
		echo '</section>';
		do_action( 'vwv_admin_demos' );
	}

	/**
	 * Shows genuine privacy status and explicit stopped-worker recovery controls.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_privacy_tools() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$status = VWV_Reports::vwv_privacy_status();
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Privacy request recovery', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Activity and saved file collections use the native WordPress privacy requests.', 'vaultweave' ) . '</p><p><a href="' . esc_url( admin_url( 'export-personal-data.php' ) ) . '">' . esc_html__( 'Export Personal Data', 'vaultweave' ) . '</a> · <a href="' . esc_url( admin_url( 'erase-personal-data.php' ) ) . '">' . esc_html__( 'Erase Personal Data', 'vaultweave' ) . '</a></p>';
		if ( is_wp_error( $status ) ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html( $status->get_error_message() ) . '</p></section>';
			return;
		}
		if ( null !== $status['lease'] ) {
			$lease = $status['lease'];
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'A privacy worker still owns this claim. Establish that the exact worker has stopped before recovery. Elapsed time does not prove termination.', 'vaultweave' ) . '</p>';
			self::vwv_form( 'privacy_recover', 'tools' );
			echo '<input type="hidden" name="vwv_privacy_target" value="' . esc_attr( $lease['id'] ) . '"><input type="hidden" name="vwv_privacy_revision" value="' . esc_attr( $status['revision'] ) . '">';
			wp_nonce_field( 'vwv-privacy-recover-' . $lease['id'], 'vwv_privacy_nonce', false );
			self::vwv_switch( 'vwv_worker_stopped', __( 'The previous worker has stopped', 'vaultweave' ), false, __( 'Verify that its request or process has ended. Recovery releases only the reviewed claim and requires a complete request restart.', 'vaultweave' ) );
			self::vwv_submit( __( 'Recover stopped privacy worker', 'vaultweave' ) );
		} else {
			echo '<p>' . esc_html__( 'No privacy worker currently owns a claim.', 'vaultweave' ) . '</p>';
			$runs = array_filter(
				$status['runs'],
				static function ( $run ) {
					return in_array( $run['mode'], array( 'export', 'erase' ), true );
				}
			);
			if ( $runs ) {
				echo '<details><summary>' . esc_html__( 'Restart a reviewed privacy request', 'vaultweave' ) . '</summary><p>' . esc_html__( 'Reset its VaultWeave cursor, then restart the complete native request from the first exporter or eraser and page one in WordPress Tools. An export must rebuild its complete WordPress accumulation; retrying only its last page is insufficient.', 'vaultweave' ) . '</p>';
				foreach ( $runs as $run ) {
					self::vwv_form( 'privacy_restart', 'tools' );
					echo '<input type="hidden" name="vwv_privacy_target" value="' . esc_attr( $run['id'] ) . '"><input type="hidden" name="vwv_privacy_revision" value="' . esc_attr( $status['revision'] ) . '">';
					wp_nonce_field( 'vwv-privacy-restart-' . $run['id'], 'vwv_privacy_nonce', false );
					self::vwv_switch( 'vwv_full_restart', 'export' === $run['mode'] ? __( 'Restart the complete export request', 'vaultweave' ) : __( 'Restart the complete erasure request', 'vaultweave' ), false, __( 'This control resets the selected cursor. Continue with the full request in WordPress Tools.', 'vaultweave' ) );
					self::vwv_submit( 'export' === $run['mode'] ? __( 'Reset reviewed export cursor', 'vaultweave' ) : __( 'Reset reviewed erasure cursor', 'vaultweave' ) );
				}
				echo '</details>';
			}
		}
		echo '</section>';
	}

	/**
	 * Renders secret-free settings portability and entity-transfer extensions.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_transfer() {
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Export settings', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Download recognized general settings. Credentials, private link secrets and protected file bytes are excluded.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'export_settings', 'transfer' );
		self::vwv_submit( __( 'Download settings', 'vaultweave' ) );
		echo '</section><section class="vwv-panel"><h3>' . esc_html__( 'Import settings', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Validate a settings file before applying it. Merge preserves missing values. Replace resets omitted portable values to their defaults and preserves credentials. After preview, select the file again to apply the independently validated contents.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'import_settings', 'transfer', 0, true );
		self::vwv_field(
			'vwv_import_mode',
			__( 'Import mode', 'vaultweave' ),
			'merge',
			'text',
			__( 'Preview uses the selected mode without changing settings. Credentials and separate workflow settings are preserved in both modes.', 'vaultweave' ),
			array(
				'merge'   => __( 'Merge', 'vaultweave' ),
				'replace' => __( 'Replace portable settings', 'vaultweave' ),
			)
		);
		self::vwv_field( 'vwv_import', __( 'Settings file', 'vaultweave' ), '', 'file' );
		echo '<div class="vwv-form-actions"><button class="vwv-button vwv-button-secondary" name="vwv_preview" value="1" type="submit">' . esc_html__( 'Validate and preview', 'vaultweave' ) . '</button><button class="vwv-button" name="vwv_preview" value="0" type="submit">' . esc_html__( 'Import settings', 'vaultweave' ) . '</button><span class="vwv-form-status" aria-live="polite"></span></div></form></section>';
		do_action( 'vwv_admin_transfer' );
	}

	/**
	 * Renders the current product quick reference and available full-guide link.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_instructions() {
		echo '<section class="vwv-panel vwv-prose"><p>' . esc_html__( 'VaultWeave protects private files with access rules and controlled downloads. Use this quick reference to deliver files to clients, find permitted resources and import files from an approved folder.', 'vaultweave' ) . '</p>';
		if ( file_exists( VWV_PATH . 'documentation/index.html' ) ) {
			echo '<p><a href="' . esc_url( VWV_URL . 'documentation/index.html' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Read the full guide', 'vaultweave' ) . '<span class="screen-reader-text">' . esc_html__( ' (opens in a new tab)', 'vaultweave' ) . '</span></a></p>';
		}
		echo '<h3>' . esc_html__( 'Quick start', 'vaultweave' ) . '</h3><ol><li><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Open Files', 'vaultweave' ) . '</a> ' . esc_html__( 'and use Protect a new file. Enter its title, choose the file and select Protect file. The file is available only after its storage boundary is verified.', 'vaultweave' ) . '</li><li>' . esc_html__( 'Open Manage file and save its access rules. Owner access and login are required by default; inherited rules also apply.', 'vaultweave' ) . '</li><li><a href="' . esc_url( self::vwv_url( 'links' ) ) . '">' . esc_html__( 'Open Private links', 'vaultweave' ) . '</a> ' . esc_html__( 'to create a recipient or bearer link with an explicit expiry and download quota. Copy the returned secret URL immediately.', 'vaultweave' ) . '</li><li><a href="' . esc_url( self::vwv_url( 'reports' ) ) . '">' . esc_html__( 'Open Reports', 'vaultweave' ) . '</a> ' . esc_html__( 'to review recorded activity when logging is enabled. Revoke a private link when it should stop allowing future downloads.', 'vaultweave' ) . '</li></ol>';
		echo '<h3>' . esc_html__( 'Example: deliver a file to a client', 'vaultweave' ) . '</h3><ol><li>' . esc_html__( 'Protect the client document in Files, then use Manage file to permit the intended client under its access rules.', 'vaultweave' ) . '</li><li>' . esc_html__( 'Choose Create private link for that file. Select Recipient link, enter the client account in Recipient user ID, and set Expires (UTC) and Download quota. For a one-use delivery, set Download quota to 1.', 'vaultweave' ) . '</li><li>' . esc_html__( 'Copy the issued URL once and share it privately with that client. The recipient must sign in as the specified user and satisfy every remaining access rule. Revoke link stops future admissions; it cannot recall bytes already received.', 'vaultweave' ) . '</li></ol>';
		echo '<h3>' . esc_html__( 'Example: find files and document text', 'vaultweave' ) . '</h3><p>' . esc_html__( 'In Files, enter part of a title, such as invoice, in Search files and select Search. In a configured private library or client portal, use Search files with the available Category, Tag and date filters. Results follow current access rules; an empty result does not grant access or prove that a file is absent.', 'vaultweave' ) . '</p><p><a href="' . esc_url( self::vwv_url( 'tools' ) ) . '">' . esc_html__( 'Open Tools', 'vaultweave' ) . '</a> ' . esc_html__( 'and use Rebuild file index with the File ID to refresh supported document text. Read the actual result: an unsupported, encrypted or image-only document may have no searchable text. The Files title search and document-text indexing are separate operations.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Example: import an approved folder', 'vaultweave' ) . '</h3><ol><li>' . esc_html__( 'When Sources and file transfer is available in Files, choose an approved directory. Add directory enrolls an existing relative directory under its selected native location and starts disabled; it does not create a directory or verify protection.', 'vaultweave' ) . '</li><li>' . esc_html__( 'Review Enable this approved source and select Save source choices. Server boundaries must still be verified before protection or imports can run.', 'vaultweave' ) . '</li><li>' . esc_html__( 'For an enabled directory offering folder pulls, select Prepare folder pull. Read Import progress and use Resume up to 10 import rows when offered. Preparation does not publish files; changed existing paths require review.', 'vaultweave' ) . '</li><li>' . esc_html__( 'For a supplied file metadata document, open Export/Import and use Download sample format. Its source bytes must already exist in the selected approved root or belong to the specified native attachment. Settings import is a separate workflow.', 'vaultweave' ) . '</li></ol><p><a href="' . esc_url( self::vwv_url( 'transfer' ) ) . '">' . esc_html__( 'Open Export/Import', 'vaultweave' ) . '</a> ' . esc_html__( 'for file metadata transfer when available. If source setup is unavailable, ask an administrator to configure trusted roots and verify their server boundaries. You can separately use Protect a new file when its own storage boundary is verified; this does not protect an existing directory.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Access rules and private links', 'vaultweave' ) . '</h3><p>' . esc_html__( 'A recipient link requires its specified signed-in user. Anyone possessing a bearer URL may satisfy its possession grant, but passwords, verification, expiry, IP rules, quotas and inherited restrictions remain enforced. Referrer restrictions are complementary and do not replace authentication.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Understand delivery results', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Uses count admitted qualifying payload responses. They do not prove that someone saved the file. A browser allowed to view a document receives bytes that can be saved; view-only controls are not digital rights management.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Maintain the library', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Use Tools for protection, integrity and indexing checks. Read actual findings before retrying. Saving settings does not run a check or change existing original bytes. Deactivation retains files and protection. If restore is unavailable, keep protection in place and ask an administrator to review the result; deactivation does not restore public access.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Integrations and privacy', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Optional services require their actual module and setup. Missing credentials, account permissions or dependencies cannot grant file access. Ordinary settings exports exclude credentials. Review IP collection and retention in Advanced before collecting activity.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Support', 'vaultweave' ) . '</h3><p><a href="' . esc_url( self::vwv_url( 'support' ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Open the author support profile', 'vaultweave' ) . '<span class="screen-reader-text">' . esc_html__( ' (opens in a new tab)', 'vaultweave' ) . '</span></a></p></section>';
	}

	/**
	 * Renders one keyboard-operable actual revoke confirmation dialog.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_modal() {
		echo '<div class="vwv-modal-backdrop" data-vwv-modal hidden><section class="vwv-modal" role="dialog" aria-modal="true" aria-labelledby="vwv-modal-title" aria-describedby="vwv-modal-description" tabindex="-1"><div class="vwv-modal-header"><h2 id="vwv-modal-title">' . esc_html__( 'Revoke private link', 'vaultweave' ) . '</h2><button type="button" data-vwv-close class="vwv-modal-close" aria-label="' . esc_attr__( 'Close confirmation', 'vaultweave' ) . '">' . esc_html__( 'Close', 'vaultweave' ) . '</button></div><p id="vwv-modal-description" data-vwv-modal-message></p><p data-vwv-modal-result role="status" aria-live="polite" hidden></p><div class="vwv-modal-actions"><button type="button" class="vwv-button vwv-button-secondary" data-vwv-close>' . esc_html__( 'Cancel', 'vaultweave' ) . '</button><button type="button" class="vwv-button vwv-button-danger" data-vwv-modal-confirm>' . esc_html__( 'Revoke link', 'vaultweave' ) . '</button></div></section></div>';
	}
	/**
	 * Stores only a recognized general settings error target for this request.
	 *
	 * @since 1.0.0
	 * @param string|null $field Optional submitted error field. Null reads it.
	 * @return array Safe category and complete native control name.
	 */
	private static function vwv_settings_error( $field = null ) {
		static $target = array(
			'category' => '',
			'field'    => '',
		);
		$categories    = array(
			'auto_protect'        => 'protection',
			'auto_types'          => 'protection',
			'auto_roles'          => 'protection',
			'max_upload_mb'       => 'protection',
			'allowed_extensions'  => 'protection',
			'denial_page'         => 'delivery',
			'logging_enabled'     => 'privacy',
			'ip_collection'       => 'privacy',
			'retention_days'      => 'privacy',
			'delete_on_uninstall' => 'privacy',
		);
		if ( null !== $field ) {
			$target = is_string( $field ) && isset( $categories[ $field ] ) ? array(
				'category' => $categories[ $field ],
				'field'    => 'vwv_settings[' . $field . ']',
			) : array(
				'category' => '',
				'field'    => '',
			);
		}
		return $target;
	}
}
