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
	 * The current manager's verified count review for the selected file.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static array $vwv_count_review = array();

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
		$type                   = in_array( $feedback['type'] ?? '', array( 'success', 'error', 'warning' ), true ) ? $feedback['type'] : 'warning';
		self::$vwv_values       = is_array( $feedback['values'] ?? null ) ? $feedback['values'] : array();
		self::$vwv_count_review = is_array( $feedback['quota_review'] ?? null ) ? $feedback['quota_review'] : array();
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
			echo '<button class="vwv-button" type="button" data-vwv-copy-link data-copied="' . esc_attr__( 'Link copied.', 'vaultweave' ) . '" data-selected="' . esc_attr__( 'Link selected. Use your browser’s Copy command.', 'vaultweave' ) . '">' . esc_html__( 'Copy link', 'vaultweave' ) . '</button><span class="vwv-help" role="status" data-vwv-copy-status></span>';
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
	 * @param bool   $nonce_id Whether to use the default nonce element ID. Default true.
	 * @return void
	 */
	private static function vwv_form( $operation, $return_page, $id = 0, $upload = false, $nonce_id = true ) {
		echo '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( $upload ? ' enctype="multipart/form-data"' : '' ) . '><input type="hidden" name="action" value="vwv_action"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_return" value="' . esc_attr( $return_page ) . '"><input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '">';
		if ( $nonce_id ) {
			wp_nonce_field( 'vwv_' . $operation );
		} else {
			echo '<input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( 'vwv_' . $operation ) ) . '">';
		}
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
	 * @param bool       $generate_password Whether to offer local password generation. Default false.
	 * @return void
	 */
	private static function vwv_field( $name, $label, $value = '', $type = 'text', $help = '', array $options = array(), bool $generate_password = false ) {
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
			echo '<input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '" aria-describedby="' . esc_attr( $id . '-help' ) . '"' . ( 'number' === $type ? ' min="0" step="1"' : '' ) . ( 'datetime-local' === $type ? ' step="1"' : '' ) . ( 'password' === $type ? ' autocomplete="new-password"' : '' ) . '>';
		}
		if ( $generate_password ) {
			echo '<div class="vwv-form-actions" data-vwv-password-tools hidden>';
			echo '<button class="vwv-button vwv-button-secondary" type="button" data-vwv-password-generate aria-controls="' . esc_attr( $id ) . '">' . esc_html__( 'Generate password', 'vaultweave' ) . '</button>';
			echo '<button class="vwv-button vwv-button-secondary" type="button" data-vwv-password-reveal aria-controls="' . esc_attr( $id ) . '" data-hide-label="' . esc_attr__( 'Hide password', 'vaultweave' ) . '" disabled>' . esc_html__( 'Show password', 'vaultweave' ) . '</button>';
			echo '<span class="vwv-help" role="status" data-vwv-password-status data-generated="' . esc_attr__( 'Password generated. Show and copy it before saving access rules.', 'vaultweave' ) . '" data-filled="' . esc_attr__( 'Clear the new password field before generating another password.', 'vaultweave' ) . '" data-failed="' . esc_attr__( 'A password could not be generated. Enter one manually.', 'vaultweave' ) . '"></span></div>';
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
	 * @param string       $type Registered plugin post type.
	 * @param int          $per_page Bounded rows. Default 20.
	 * @param WP_Term|null $term Optional validated private file filter.
	 * @return WP_Query Actual query with count and pagination metadata.
	 */
	private static function vwv_resources( $type, $per_page = 20, ?WP_Term $term = null ) {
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
		if ( 'vwv_file' === $type && $term instanceof WP_Term && current_user_can( 'manage_vwv' ) ) {
			$args['taxonomy'] = $term->taxonomy;
			$args['term']     = $term->slug;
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
	 * @param string   $page Screen key.
	 * @param int      $total Actual page count.
	 * @param array    $args Optional. Validated view parameters. Default empty.
	 * @param int|null $current Optional. Page resolved by the query. Default null.
	 * @return void
	 */
	private static function vwv_pagination( $page, $total, array $args = array(), ?int $current = null ) {
		if ( 2 > $total ) {
			return;
		}
		$current = $current ?? max( 1, absint( self::vwv_query( 'vwv_paged' ) ) );
		echo '<nav class="vwv-pagination" aria-label="' . esc_attr__( 'Results pages', 'vaultweave' ) . '">';
		if ( 1 < $current ) {
			echo '<a class="vwv-button vwv-button-secondary" href="' . esc_url(
				self::vwv_url(
					$page,
					array(
						'vwv_paged'  => $current - 1,
						'vwv_search' => self::vwv_query( 'vwv_search' ),
					) + $args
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
					) + $args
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
		$catalog  = current_user_can( 'manage_vwv' ) ? self::vwv_organization_catalog() : array();
		$choices  = self::vwv_organization_controls( $catalog );
		$filter   = self::vwv_query( 'vwv_organization_filter' );
		$selected = null;
		if ( isset( $choices[ $filter ] ) ) {
			$scope    = VWV_Actions::vwv_inherited_scope( $filter );
			$selected = is_array( $scope ) ? $catalog[ $scope['scope'] ][ $scope['id'] ] : null;
		}
		echo '<section class="vwv-panel"><div class="vwv-section-heading"><div><h3>' . esc_html__( 'Protected library', 'vaultweave' ) . '</h3><p class="vwv-help">' . esc_html__( 'Manage your files and their current access rules. Private paths and link secrets stay hidden.', 'vaultweave' ) . '</p></div><a class="vwv-button" href="#vwv-upload">' . esc_html__( 'Protect files', 'vaultweave' ) . '</a></div><form class="vwv-search" method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '"><input type="hidden" name="page" value="vwv-files"><label for="vwv-file-search">' . esc_html__( 'Search files', 'vaultweave' ) . '</label><input id="vwv-file-search" type="search" name="vwv_search" value="' . esc_attr( self::vwv_query( 'vwv_search' ) ) . '">';
		if ( $choices ) {
			self::vwv_field( 'vwv_organization_filter', __( 'Category or folder', 'vaultweave' ), $selected ? $filter : '', 'text', __( 'Includes files in child categories or folders.', 'vaultweave' ), array( '' => __( 'All categories and folders', 'vaultweave' ) ) + $choices );
		}
		echo '<button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Search', 'vaultweave' ) . '</button></form>';
		$query = self::vwv_resources( 'vwv_file', 20, $selected );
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
		self::vwv_pagination( 'files', (int) $query->max_num_pages, $selected ? array( 'vwv_organization_filter' => rawurlencode( $filter ) ) : array() );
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
		if ( $catalog ) {
			self::vwv_organization_panel( $catalog, $choices );
		}
		do_action( 'vwv_admin_sources' );
	}

	/**
	 * Reads native categories and folders for current managers.
	 *
	 * @since 1.0.0
	 * @return array Categories and folders keyed by their native IDs.
	 */
	private static function vwv_organization_catalog(): array {
		$catalog = array();
		foreach ( array( 'category', 'folder' ) as $kind ) {
			$terms            = VWV_Organization::vwv_terms( $kind );
			$catalog[ $kind ] = is_wp_error( $terms ) ? array() : array_column( $terms, null, 'term_id' );
		}
		return $catalog;
	}

	/**
	 * Labels the current term and its immediate parent for manager controls.
	 *
	 * @since 1.0.0
	 * @param WP_Term $term Current native category or folder.
	 * @param array   $terms Existing terms in the same taxonomy.
	 * @return string Plain manager label.
	 */
	private static function vwv_organization_label( WP_Term $term, array $terms ): string {
		$name = isset( $terms[ $term->parent ] ) ? $terms[ $term->parent ]->name . ' / ' . $term->name : $term->name;
		/* translators: 1: term name, 2: term ID. */
		return sprintf( __( '%1$s (#%2$d)', 'vaultweave' ), $name, $term->term_id );
	}

	/**
	 * Builds native filter choices from the current manager catalog.
	 *
	 * @since 1.0.0
	 * @param array $catalog Current Category and Folder terms.
	 * @return array Scope keys and plain labels.
	 */
	private static function vwv_organization_controls( array $catalog ): array {
		$choices = array();
		foreach ( $catalog as $kind => $terms ) {
			foreach ( $terms as $term ) {
				$name = self::vwv_organization_label( $term, $terms );
				/* translators: %s: category or folder name and ID. */
				$format                                  = 'category' === $kind ? __( 'Category: %s', 'vaultweave' ) : __( 'Folder: %s', 'vaultweave' );
				$choices[ $kind . ':' . $term->term_id ] = sprintf( $format, $name );
			}
		}
		return $choices;
	}

	/**
	 * Renders the manager's term creation and move controls.
	 *
	 * @since 1.0.0
	 * @param array $catalog Current Category and Folder terms.
	 * @param array $choices Existing typed term choices.
	 * @return void
	 */
	private static function vwv_organization_panel( array $catalog, array $choices ): void {
		echo '<section class="vwv-panel" id="vwv-file-organization"><h3>' . esc_html__( 'Categories and folders', 'vaultweave' ) . '</h3><p class="vwv-help">' . esc_html__( 'Organize protected files. Set inherited access rules in Advanced, and assign terms from a file’s Details page.', 'vaultweave' ) . '</p>';
		$selector = self::vwv_query( 'vwv_organization_edit' );
		$scope    = VWV_Actions::vwv_inherited_scope( $selector );
		foreach ( $catalog as $kind => $terms ) {
			$category = 'category' === $kind;
			$parents  = array( 0 => __( 'Top level', 'vaultweave' ) );
			foreach ( $terms as $term ) {
				$parents[ $term->term_id ] = self::vwv_organization_label( $term, $terms );
			}
			self::vwv_form( 'create_library_term', 'files', 0, false, false );
			echo '<input type="hidden" name="vwv_organization_kind" value="' . esc_attr( $kind ) . '">';
			self::vwv_field( 'vwv_organization_name', $category ? __( 'Category name', 'vaultweave' ) : __( 'Folder name', 'vaultweave' ) );
			self::vwv_field( 'vwv_organization_parent', $category ? __( 'Parent category', 'vaultweave' ) : __( 'Parent folder', 'vaultweave' ), 0, 'text', '', $parents );
			self::vwv_submit( $category ? __( 'Create category', 'vaultweave' ) : __( 'Create folder', 'vaultweave' ) );

			if ( ! is_array( $scope ) || $scope['scope'] !== $kind || ! isset( $terms[ $scope['id'] ] ) ) {
				continue;
			}
			$term = $terms[ $scope['id'] ];
			unset( $parents[ $term->term_id ] );
			self::vwv_form( 'move_library_term', 'files', $term->term_id, false, false );
			echo '<input type="hidden" name="vwv_organization_kind" value="' . esc_attr( $kind ) . '"><input type="hidden" name="vwv_organization_expected" value="' . esc_attr( $term->parent ) . '">';
			self::vwv_field( 'vwv_organization_parent', __( 'New parent', 'vaultweave' ), $term->parent, 'text', self::vwv_organization_label( $term, $terms ), $parents );
			self::vwv_submit( $category ? __( 'Move category', 'vaultweave' ) : __( 'Move folder', 'vaultweave' ) );
		}
		if ( $choices ) {
			echo '<form class="vwv-form" method="get" action="' . esc_url( admin_url( 'admin.php#vwv-file-organization' ) ) . '"><input type="hidden" name="page" value="vwv-files">';
			self::vwv_field( 'vwv_organization_edit', __( 'Category or folder to move', 'vaultweave' ), $selector, 'text', '', $choices );
			self::vwv_submit( __( 'Open move controls', 'vaultweave' ) );
		}
		echo '</section>';
	}

	/**
	 * Renders separate membership forms for Categories and Folders.
	 *
	 * @since 1.0.0
	 * @param int $file Current protected file.
	 * @return void
	 */
	private static function vwv_organization_editor( int $file ): void {
		echo '<section class="vwv-panel" id="vwv-file-organization"><h3>' . esc_html__( 'Categories and folders', 'vaultweave' ) . '</h3><p class="vwv-help">' . esc_html__( 'Each selection refers to this same protected file. Inherited access rules still apply.', 'vaultweave' ) . '</p>';
		foreach ( self::vwv_organization_catalog() as $kind => $terms ) {
			if ( ! $terms ) {
				continue;
			}
			$current = VWV_Organization::vwv_membership( $file, $kind );
			if ( is_wp_error( $current ) ) {
				echo '<p role="status">' . esc_html( $current->get_error_message() ) . '</p>';
				continue;
			}
			$category = 'category' === $kind;
			self::vwv_form( 'save_file_organization', 'files', $file, false, false );
			echo '<input type="hidden" name="vwv_organization_kind" value="' . esc_attr( $kind ) . '"><input type="hidden" name="vwv_organization_expected" value="' . esc_attr( $current['expected'] ) . '"><input type="hidden" name="vwv_organization_selection" value="1"><fieldset><legend>' . esc_html( $category ? __( 'Assigned categories', 'vaultweave' ) : __( 'Assigned folders', 'vaultweave' ) ) . '</legend>';
			foreach ( $terms as $term ) {
				echo '<p><label><input type="checkbox" name="vwv_organization_terms[]" value="' . esc_attr( $term->term_id ) . '"' . checked( in_array( $term->term_id, $current['ids'], true ), true, false ) . '> ' . esc_html( self::vwv_organization_label( $term, $terms ) ) . '</label></p>';
			}
			echo '</fieldset>';
			self::vwv_submit( $category ? __( 'Save categories', 'vaultweave' ) : __( 'Save folders', 'vaultweave' ) );
		}
		echo '</section>';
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
		echo '</section>';
		if ( 'protected' === $record['status'] && current_user_can( 'manage_vwv' ) ) {
			self::vwv_organization_editor( $id );
		}
		if ( VWV_Documents::vwv_document_field_editable( $id, $record ) ) {
			self::vwv_document_fields( $id, $record );
		}
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Access rules', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Global, category and folder rules also apply. Making this file more permissive does not remove inherited restrictions.', 'vaultweave' ) . '</p>';
		if ( 'pending_review' === $record['status'] ) {
			echo '<p>' . esc_html__( 'Named readers can choose a first-publication digest in their private portal. This does not publish the file or send email automatically.', 'vaultweave' ) . '</p>';
		}
		self::vwv_form( 'save_policy', 'files', $id );
		self::vwv_rule_conditions( $policy, true );
		$draft = VWV_Policy::vwv_file_draft( $state, $id );
		if ( is_wp_error( $draft ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved draft settings are unavailable.', 'vaultweave' ) . '</p>';
		} else {
			self::vwv_switch( 'vwv_move_to_draft', __( 'Move to draft at expiry', 'vaultweave' ), $draft['enabled'], __( 'When the file expires, it stays unavailable until you restore it from draft.', 'vaultweave' ) );
		}
		if ( ! is_wp_error( $draft ) && 0 < $draft['cutoff'] && time() >= $draft['cutoff'] ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'This file is in draft.', 'vaultweave' ) . '</p>';
			self::vwv_switch( 'vwv_restore_draft', __( 'Restore from draft', 'vaultweave' ), false, __( 'Clear the expiry or choose a future date and save to restore delivery under the file’s access rules.', 'vaultweave' ) );
		}
		self::vwv_rule_visibility( $policy );
		$generate_password = current_user_can( 'manage_vwv' ) && 'protected' === $record['status'] && ! isset( $record['integration']['package'] ) && empty( $record['integration']['import_pending'] );
		self::vwv_field( 'vwv_password', __( 'Add an independent password', 'vaultweave' ), '', 'password', __( 'Leave blank to preserve current passwords. Passwords are stored only as hashes; existing passwords cannot be recovered.', 'vaultweave' ), array(), $generate_password );
		self::vwv_field( 'vwv_password_expires', __( 'New password expiry (UTC)', 'vaultweave' ), '', 'datetime-local' );
		self::vwv_field( 'vwv_password_uses', __( 'New password uses', 'vaultweave' ), 0, 'number', __( 'Zero means unlimited. Uses are counted independently for this password.', 'vaultweave' ) );
		self::vwv_rule_requirements( $policy );
		self::vwv_submit( __( 'Save access rules', 'vaultweave' ) );
		if ( $policy['passwords'] ) {
			self::vwv_password_rotation( $id, $policy['passwords'] );
		}
		echo '</section>';
		self::vwv_terms_editor( $id, $state, $policy['terms'] );
		if ( VWV_Actions::vwv_package_factor_editable( $id, $record ) ) {
			self::vwv_factor_editor( $id, $state, $policy['factor'], $record['integration']['package']['revision'] );
		} elseif ( VWV_Actions::vwv_file_factor_editable( $id, $record ) ) {
			self::vwv_factor_editor( $id, $state, $policy['factor'] );
		}
		if ( VWV_Workflows::vwv_native_form_setup_available( $id, $record ) ) {
			self::vwv_native_form_requirement( $id );
			self::vwv_email_requirement( $id );
		}
		if ( current_user_can( 'manage_vwv' ) && ( $record['id'] ?? null ) === $id && in_array( $record['status'], array( 'protected', 'pending_review' ), true ) && ! isset( $record['integration']['package'] ) && empty( $record['integration']['import_pending'] ) ) {
			self::vwv_file_allowance( $id, $state );
			self::vwv_file_download_quotas( $id, $state );
		}
		do_action( 'vwv_admin_file_library', $id );
		do_action( 'vwv_admin_file_integrations', $id );
	}

	/**
	 * Renders one password replacement form for an already authorized file editor.
	 *
	 * @since 1.0.0
	 * @param int   $id Current file ID.
	 * @param array $passwords Validated file password descriptors.
	 * @return void
	 */
	private static function vwv_password_rotation( int $id, array $passwords ): void {
		$options = array( '' => __( 'Choose a password', 'vaultweave' ) );
		foreach ( $passwords as $reference => $descriptor ) {
			$choice = VWV_Policy::vwv_password_rotation_choice( $id, $reference, $descriptor );
			/* translators: %s: Stable password reference. */
			$options[ $choice ] = sprintf( __( 'Password %s', 'vaultweave' ), $reference );
		}
		echo '<details id="vwv-password-rotation"><summary>' . esc_html__( 'Rotate a file password', 'vaultweave' ) . '</summary>';
		self::vwv_form( 'rotate_file_password', 'files', $id, false, false );
		self::vwv_field( 'vwv_password_selection', __( 'Password to replace', 'vaultweave' ), '', 'select', '', $options );
		self::vwv_field( 'vwv_replacement_password', __( 'Replacement password', 'vaultweave' ), '', 'password', __( 'Readers must use the replacement after you save. The expiry, use limit and usage count stay the same.', 'vaultweave' ) );
		self::vwv_submit( __( 'Rotate password', 'vaultweave' ) );
		echo '</details>';
	}

	/**
	 * Renders terms definition controls for an already authorized managed record.
	 *
	 * @since 1.0.0
	 * @param int    $id File or package ID.
	 * @param array  $state Current admission state.
	 * @param string $active Requirement configured in this record's access rules.
	 * @return void
	 */
	private static function vwv_terms_editor( int $id, array $state, string $active ): void {
		$definitions = $state['workflows']['requirements'][ $id ]['terms'] ?? array();
		echo '<section class="vwv-panel" id="vwv-file-terms"><h3>' . esc_html__( 'Terms and conditions', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Create the terms, then enter their ID under Access rules. Readers must accept again when the terms text changes.', 'vaultweave' ) . '</p>';
		if ( ! is_array( $definitions ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved terms are unavailable.', 'vaultweave' ) . '</p></section>';
			return;
		}
		$chosen = self::vwv_query( 'vwv_edit_terms' );
		if ( ! isset( $definitions[ $chosen ] ) ) {
			$chosen = isset( $definitions[ $active ] ) ? $active : (string) array_key_first( $definitions );
		}
		if ( count( $definitions ) > 1 ) {
			echo '<ul>';
			foreach ( array_keys( $definitions ) as $required ) {
				$url = self::vwv_url(
					'files',
					array(
						'vwv_id'         => $id,
						'vwv_edit_terms' => (string) $required,
					)
				);
				echo '<li><a href="' . esc_url( $url . '#vwv-file-terms' ) . '"' . ( $chosen === (string) $required ? ' aria-current="true"' : '' ) . '>' . esc_html( (string) $required ) . '</a></li>';
			}
			echo '</ul>';
		}
		$saved = $definitions[ $chosen ] ?? null;
		if ( is_array( $saved ) && is_string( $saved['text'] ?? null ) && is_string( $saved['revision'] ?? null ) && preg_match( '/^[a-f0-9]{32}$/D', $saved['revision'] ) ) {
			echo '<p>' . esc_html__( 'Terms requirement ID', 'vaultweave' ) . ' <code>' . esc_html( $chosen ) . '</code></p>';
			self::vwv_terms_form( $id, $chosen, $saved['text'], $saved['revision'] );
		} elseif ( $definitions ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved terms are unavailable.', 'vaultweave' ) . '</p>';
		}
		if ( $definitions ) {
			echo '<details><summary>' . esc_html__( 'Create another terms requirement', 'vaultweave' ) . '</summary>';
		}
		self::vwv_terms_form( $id, '', '', '' );
		if ( $definitions ) {
			echo '</details>';
		}
		echo '</section>';
	}

	/**
	 * Renders one scoped terms create or edit form.
	 *
	 * @since 1.0.0
	 * @param int    $id Managed file or package ID.
	 * @param string $required Exact term requirement ID, empty on create.
	 * @param string $text Current terms, empty on create.
	 * @param string $revision Exact stored revision, empty on create.
	 * @return void
	 */
	private static function vwv_terms_form( int $id, string $required, string $text, string $revision ): void {
		self::vwv_form( 'save_terms', 'files', $id, false, false );
		echo '<input type="hidden" name="_vwv_terms_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_save_terms_' . $id ) ) . '"><input type="hidden" name="vwv_terms_revision" value="' . esc_attr( $revision ) . '">';
		if ( '' === $revision ) {
			self::vwv_field( 'vwv_terms_id', __( 'Terms requirement ID', 'vaultweave' ), '', 'text', __( 'Use lowercase letters, digits, hyphens or underscores. Start with a letter or digit.', 'vaultweave' ) );
		} else {
			echo '<input type="hidden" name="vwv_terms_id" value="' . esc_attr( $required ) . '">';
		}
		self::vwv_field( 'vwv_terms_text', __( 'Terms text', 'vaultweave' ), $text, 'textarea' );
		self::vwv_submit( '' === $revision ? __( 'Create terms', 'vaultweave' ) : __( 'Save terms', 'vaultweave' ) );
	}

	/**
	 * Renders verification definitions alongside the file's access rules.
	 *
	 * @since 1.0.0
	 * @param int         $id Managed file ID.
	 * @param array       $state Current admission state.
	 * @param string      $active Requirement configured in the file's own access rules.
	 * @param string|null $package_revision Current revision for a package, or null for an ordinary file.
	 */
	private static function vwv_factor_editor( int $id, array $state, string $active, ?string $package_revision = null ): void {
		$definitions = $state['workflows']['requirements'][ $id ]['factor'] ?? array();
		$package     = null !== $package_revision;
		$section     = $package ? 'vwv-package-factor' : 'vwv-file-factor';
		$query_key   = $package ? 'vwv_edit_package_factor' : 'vwv_edit_file_factor';
		$operation   = $package ? 'save_package_factor' : 'save_file_factor';
		$nonce       = 'vwv_' . $operation . '_' . $id . ( $package ? '_' . $package_revision : '' );
		$help        = $package ? __( 'Create a requirement, then enter its ID under Verification requirement and save Access rules. Clear that field to remove this package’s own requirement. Inherited rules still apply.', 'vaultweave' ) : __( 'Create a requirement, then enter its ID under Verification requirement and save Access rules. Clear that field to remove this file’s own requirement. Inherited rules still apply.', 'vaultweave' );
		echo '<section class="vwv-panel" id="' . esc_attr( $section ) . '"><h3>' . esc_html__( 'Two-factor verification', 'vaultweave' ) . '</h3><p>' . esc_html( $help ) . '</p>';
		if ( ! is_array( $definitions ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved verification requirements are unavailable.', 'vaultweave' ) . '</p></section>';
			return;
		}
		$chosen = self::vwv_query( $query_key );
		if ( ! isset( $definitions[ $chosen ] ) ) {
			$chosen = isset( $definitions[ $active ] ) ? $active : (string) array_key_first( $definitions );
		}
		if ( count( $definitions ) > 1 ) {
			echo '<ul>';
			foreach ( array_keys( $definitions ) as $required ) {
				$url = self::vwv_url(
					'files',
					array(
						'vwv_id'   => $id,
						$query_key => (string) $required,
					)
				);
				echo '<li><a href="' . esc_url( $url . '#' . $section ) . '"' . ( $chosen === (string) $required ? ' aria-current="true"' : '' ) . '>' . esc_html( (string) $required ) . '</a></li>';
			}
			echo '</ul>';
		}
		if ( $definitions ) {
			$saved = $definitions[ $chosen ] ?? null;
			if ( is_array( $saved ) && in_array( $saved['mode'] ?? null, array( 'email', 'totp' ), true ) && is_int( $saved['trust_seconds'] ?? null ) && is_string( $saved['revision'] ?? null ) && preg_match( '/^[a-f0-9]{32}$/D', $saved['revision'] ) ) {
				echo '<p>' . esc_html__( 'Verification requirement ID', 'vaultweave' ) . ' <code>' . esc_html( $chosen ) . '</code></p>';
				self::vwv_factor_form( $id, $operation, $nonce, $chosen, $saved );
			} else {
				echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved verification requirements are unavailable.', 'vaultweave' ) . '</p>';
			}
			echo '<details><summary>' . esc_html__( 'Create another verification requirement', 'vaultweave' ) . '</summary>';
		}
		self::vwv_factor_form( $id, $operation, $nonce, '', array() );
		if ( $definitions ) {
			echo '</details>';
		}
		echo '</section>';
	}

	/**
	 * Renders a definition form scoped to the selected object.
	 *
	 * @since 1.0.0
	 * @param int    $id Managed file ID.
	 * @param string $operation Manager operation for the selected file or package.
	 * @param string $nonce Nonce action for this object.
	 * @param string $required Existing verification requirement ID, empty on create.
	 * @param array  $saved Current factor definition, empty on create.
	 */
	private static function vwv_factor_form( int $id, string $operation, string $nonce, string $required, array $saved ): void {
		$revision = $saved['revision'] ?? '';
		self::vwv_form( $operation, 'files', $id, false, false );
		echo '<input type="hidden" name="_vwv_factor_nonce" value="' . esc_attr( wp_create_nonce( $nonce ) ) . '"><input type="hidden" name="vwv_factor_revision" value="' . esc_attr( $revision ) . '">';
		if ( '' === $revision ) {
			self::vwv_field( 'vwv_factor_id', __( 'Verification requirement ID', 'vaultweave' ), '', 'text', __( 'Use 1 to 128 lowercase letters, digits, hyphens or underscores. Start with a letter or digit.', 'vaultweave' ) );
		} else {
			echo '<input type="hidden" name="vwv_factor_id" value="' . esc_attr( $required ) . '">';
		}
		self::vwv_field(
			'vwv_factor_mode',
			__( 'Verification method', 'vaultweave' ),
			$saved['mode'] ?? 'email',
			'select',
			__( 'Email sends a code to the reader’s account address. Authenticator uses the reader’s authenticator app or recovery code.', 'vaultweave' ),
			array(
				'email' => __( 'Email', 'vaultweave' ),
				'totp'  => __( 'Authenticator app', 'vaultweave' ),
			)
		);
		self::vwv_field( 'vwv_factor_duration', __( 'Trusted session duration (seconds)', 'vaultweave' ), $saved['trust_seconds'] ?? 900, 'number', __( 'Use 60 seconds to 30 days. Readers verify again when trust expires or the requirement is saved.', 'vaultweave' ) );
		self::vwv_submit( '' === $revision ? __( 'Create verification requirement', 'vaultweave' ) : __( 'Save verification requirement', 'vaultweave' ) );
	}

	/**
	 * Renders email approval setup for the selected file.
	 *
	 * @since 1.0.0
	 * @param int $id Selected file ID.
	 * @return void
	 */
	private static function vwv_email_requirement( int $id ): void {
		echo '<section class="vwv-panel" id="vwv-email-requirement"><h3>' . esc_html__( 'Email verification and approval', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Create a requirement, then enter its ID under Form requirement and save Access rules. Readers verify their email before you can approve or decline their request.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'create_email_requirement', 'files', $id );
		wp_nonce_field( 'vwv_create_email_requirement_' . $id, '_vwv_file_nonce', false );
		self::vwv_field( 'vwv_email_requirement', __( 'Email requirement ID', 'vaultweave' ), '', 'text', __( 'Use 1 to 128 lowercase letters, digits, hyphens or underscores. Start with a letter or digit.', 'vaultweave' ) );
		self::vwv_submit( __( 'Create email requirement', 'vaultweave' ) );
		echo '</section>';
	}

	/**
	 * Renders the separate creation form beside the selected file's access rules.
	 *
	 * @since 1.0.0
	 * @param int $id Native file ID.
	 * @return void
	 */
	private static function vwv_native_form_requirement( int $id ): void {
		echo '<section class="vwv-panel" id="vwv-native-form-requirement"><h3>' . esc_html__( 'Native form requirement', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Create an unused requirement ID. Connecting an ID that access rules already reference can change which form completion the file accepts.', 'vaultweave' ) . '</p>';
		echo '<ol><li>' . esc_html__( 'Create the requirement below.', 'vaultweave' ) . '</li><li>';
		printf(
			wp_kses(
				/* translators: 1: URL of the Integrations screen, 2: protected file ID. */
				__( 'In <a href="%1$s">Integrations</a>, open Forms and protected uploads. Add <code>%2$d|requirement-id</code> to the native form’s configured targets, using the ID you created.', 'vaultweave' ),
				array(
					'a'    => array( 'href' => true ),
					'code' => array(),
				)
			),
			esc_url( self::vwv_url( 'integrations' ) ),
			absint( $id )
		);
		echo '</li><li>' . esc_html__( 'Enter the same ID under Form requirement and save Access rules to require form completion.', 'vaultweave' ) . '</li></ol><p>' . esc_html__( 'To give readers a place to complete the form, add this shortcode to a WordPress page. Replace the provider and form ID with the mapped values.', 'vaultweave' ) . ' <code>' . esc_html( '[vaultweave_form adapter="provider" form="form-id" id="' . $id . '"]' ) . '</code></p>';
		self::vwv_form( 'create_native_form_requirement', 'files', $id );
		wp_nonce_field( 'vwv_create_native_form_requirement_' . $id, '_vwv_file_nonce', false );
		self::vwv_field( 'vwv_native_form_requirement', __( 'New requirement ID', 'vaultweave' ), '', 'text', __( 'Use 1 to 128 lowercase letters, digits, hyphens or underscores. Start with a letter or digit.', 'vaultweave' ) );
		self::vwv_submit( __( 'Create native form requirement', 'vaultweave' ) );
		echo '</section>';
	}

	/**
	 * Shows one native manager form for a new or selected typed document field.
	 *
	 * @since 1.0.0
	 * @param int   $id Actual native file ID.
	 * @param array $record Current private file record.
	 * @return void
	 */
	private static function vwv_document_fields( int $id, array $record ): void {
		$fields = $record['fields'] ?? array();
		if ( ! is_array( $fields ) || count( $fields ) > 40 ) {
			return;
		}
		$choices = array( '' => __( 'New field', 'vaultweave' ) );
		$valid   = array();
		foreach ( $fields as $key => $definition ) {
			$clean = VWV_Documents::vwv_validate_fields( array( $key => $definition ) );
			if ( ! is_wp_error( $clean ) ) {
				$choices[ $key ] = $key;
				$valid[ $key ]   = $clean[ $key ];
			}
		}
		$key       = filter_input( INPUT_GET, 'vwv_document_key', FILTER_UNSAFE_RAW );
		$key       = is_string( $key ) && isset( $valid[ $key ] ) ? $key : '';
		$field     = $valid[ $key ] ?? array();
		$digest    = VWV_Documents::vwv_library_field_approval( $id, $key, $fields[ $key ] ?? null );
		$approvals = $record['library_fields'] ?? array();
		$saved     = is_array( $approvals ) ? ( $approvals[ $key ] ?? null ) : null;
		$visible   = '' !== $digest && is_string( $saved ) && hash_equals( $digest, $saved );
		$value     = $field['value'] ?? '';
		if ( is_float( $value ) ) {
			$value = VWV_Documents::vwv_library_number_text( $value );
		}
		if ( is_bool( $value ) ) {
			$value = $value ? '1' : '0';
		}
		echo '<section class="vwv-panel" id="vwv-document-fields"><h3>' . esc_html__( 'Document fields', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Save typed fields for this file. Fields are private unless you choose to show them to people who can see the file’s metadata.', 'vaultweave' ) . '</p>';
		if ( count( $choices ) > 1 ) {
			echo '<form class="vwv-form" method="get" action="' . esc_url( admin_url( 'admin.php' ) . '#vwv-document-fields' ) . '"><input type="hidden" name="page" value="vwv-files"><input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '">';
			self::vwv_field( 'vwv_document_key', __( 'Field to edit', 'vaultweave' ), $key, 'select', '', $choices );
			self::vwv_submit( __( 'Load field', 'vaultweave' ) );
		}
		self::vwv_form( 'save_document_field', 'files', $id, false, false );
		echo '<input type="hidden" name="vwv_document_field[expected]" value="' . esc_attr( VWV_Documents::vwv_document_field_expected( $record, $key ) ) . '">';
		if ( '' === $key ) {
			self::vwv_field( 'vwv_document_field[key]', __( 'Field key', 'vaultweave' ), '', 'text', __( 'Start with a lowercase letter. Use up to 48 lowercase letters, numbers or underscores.', 'vaultweave' ) );
		} else {
			echo '<p>' . esc_html__( 'Field key', 'vaultweave' ) . ' <code>' . esc_html( $key ) . '</code></p><input type="hidden" name="vwv_document_field[key]" value="' . esc_attr( $key ) . '">';
		}
		$types = array(
			'text'    => __( 'Text', 'vaultweave' ),
			'number'  => __( 'Number', 'vaultweave' ),
			'boolean' => __( 'Boolean', 'vaultweave' ),
			'date'    => __( 'Date', 'vaultweave' ),
			'choice'  => __( 'Choice', 'vaultweave' ),
		);
		self::vwv_field( 'vwv_document_field[label]', __( 'Field label', 'vaultweave' ), $field['label'] ?? '' );
		self::vwv_field( 'vwv_document_field[type]', __( 'Field type', 'vaultweave' ), $field['type'] ?? 'text', 'select', '', $types );
		self::vwv_field( 'vwv_document_field[value]', __( 'Field value', 'vaultweave' ), $value, 'textarea', __( 'For Boolean, enter 1 for on or 0 for off. For Date, use YYYY-MM-DD. For Choice, enter one of the listed options.', 'vaultweave' ) );
		self::vwv_field( 'vwv_document_field[options]', __( 'Choice options', 'vaultweave' ), implode( "\n", $field['options'] ?? array() ), 'textarea', __( 'For Choice fields only. Enter one option per line.', 'vaultweave' ) );
		self::vwv_switch( 'vwv_document_field[visible]', __( 'Show this field in file details and library filters', 'vaultweave' ), $visible, __( 'The file’s metadata visibility controls who can see this field.', 'vaultweave' ) );
		self::vwv_submit( __( 'Save document field', 'vaultweave' ) );
		echo '</section>';
	}

	/**
	 * Shows the ordinary file's allowance status and dedicated manager forms.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected file ID.
	 * @param array $state Current Admission snapshot.
	 */
	private static function vwv_file_allowance( int $id, array $state ) {
		$allowance = VWV_Policy::vwv_file_allowance( $state, $id );
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Download allowance', 'vaultweave' ) . '</h3><p>' . esc_html__( 'All downloads of this file share this allowance. Limits from site, category and folder rules still apply.', 'vaultweave' ) . '</p>';
		if ( is_wp_error( $allowance ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The download allowance is unavailable.', 'vaultweave' ) . '</p></section>';
			return;
		}
		if ( 'custom' === $allowance['mode'] ) {
			echo '<p>' . esc_html__( 'This file has a download quota that cannot be edited here. Its saved limits still apply.', 'vaultweave' ) . '</p></section>';
			return;
		}
		if ( 'inherit' === $allowance['mode'] ) {
			echo '<p>' . esc_html__( 'This file uses inherited limits.', 'vaultweave' ) . '</p>';
		} else {
			self::vwv_file_allowance_status( $allowance );
		}

		self::vwv_form( 'save_file_allowance', 'files', $id );
		echo '<input type="hidden" name="vwv_file_allowance[mode]" value="limit"><input type="hidden" name="vwv_file_allowance[expected]" value="' . esc_attr( $allowance['expected'] ) . '">';
		self::vwv_field( 'vwv_file_allowance[bytes]', __( 'Maximum bytes per window', 'vaultweave' ), $allowance['bytes'], 'number', __( 'Enter zero to set only a simultaneous download limit.', 'vaultweave' ) );
		self::vwv_field( 'vwv_file_allowance[period]', __( 'Window length (seconds)', 'vaultweave' ), $allowance['period'], 'number', __( 'A byte limit needs a positive window length. Use zero with a simultaneous download limit alone.', 'vaultweave' ) );
		self::vwv_field( 'vwv_file_allowance[concurrent]', __( 'Maximum simultaneous downloads', 'vaultweave' ), $allowance['concurrent'], 'number', __( 'Zero means this allowance has no simultaneous download limit.', 'vaultweave' ) );
		self::vwv_submit( __( 'Save download allowance', 'vaultweave' ) );

		if ( 'limit' === $allowance['mode'] ) {
			self::vwv_form( 'save_file_allowance', 'files', $id );
			echo '<input type="hidden" name="vwv_file_allowance[mode]" value="inherit"><input type="hidden" name="vwv_file_allowance[expected]" value="' . esc_attr( $allowance['expected'] ) . '"><input type="hidden" name="vwv_file_allowance[bytes]" value="0"><input type="hidden" name="vwv_file_allowance[period]" value="0"><input type="hidden" name="vwv_file_allowance[concurrent]" value="0">';
			echo '<p>' . esc_html__( 'Remove this file allowance and keep its download usage history.', 'vaultweave' ) . '</p>';
			self::vwv_submit( __( 'Use inherited limits', 'vaultweave' ) );
		}
		echo '</section>';
	}

	/**
	 * Displays the allowance window and currently held download slots.
	 *
	 * @since 1.0.0
	 * @param array $allowance Validated, configured allowance readback.
	 */
	private static function vwv_file_allowance_status( array $allowance ) {
		switch ( $allowance['window'] ) {
			case 'waiting':
				echo '<p>' . esc_html__( 'The first accepted download starts the allowance window.', 'vaultweave' ) . '</p>';
				break;
			case 'elapsed':
				echo '<p>' . esc_html__( 'The allowance window ended. The next accepted download starts a fresh window.', 'vaultweave' ) . '</p>';
				break;
			case 'unavailable':
				echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Current allowance usage is unavailable.', 'vaultweave' ) . '</p>';
				break;
		}

		$values = array(
			'used_bytes'      => __( 'Bytes used or reserved', 'vaultweave' ),
			'remaining_bytes' => __( 'Bytes remaining in this allowance', 'vaultweave' ),
			'renews_in'       => __( 'Seconds until this window ends', 'vaultweave' ),
			'active'          => __( 'Active reserved downloads', 'vaultweave' ),
		);
		echo '<dl>';
		foreach ( $values as $key => $label ) {
			if ( null !== $allowance[ $key ] ) {
				echo '<dt>' . esc_html( $label ) . '</dt><dd>' . esc_html( (string) $allowance[ $key ] ) . '</dd>';
			}
		}
		echo '</dl>';
	}

	/**
	 * Displays editable file-local download counts and a separate reset review.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected file ID.
	 * @param array $state Current Admission snapshot.
	 * @return void
	 */
	private static function vwv_file_download_quotas( int $id, array $state ): void {
		$quotas = VWV_Policy::vwv_file_download_quotas( $state, $id );
		echo '<section class="vwv-panel" id="vwv-download-quotas"><h3>' . esc_html__( 'Download quotas', 'vaultweave' ) . '</h3>';
		if ( is_wp_error( $quotas ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'Download quotas are unavailable.', 'vaultweave' ) . '</p></section>';
			return;
		}

		echo '<p>' . esc_html__( 'Set download counts for this file. Byte allowances, link limits and inherited rules still apply.', 'vaultweave' ) . '</p>';
		$scopes = array(
			'file'     => __( 'Everyone sharing this file', 'vaultweave' ),
			'user'     => __( 'Each signed-in account', 'vaultweave' ),
			'role'     => __( 'Each WordPress role', 'vaultweave' ),
			'ip'       => __( 'Each IP address', 'vaultweave' ),
			'password' => __( 'Each accepted file password', 'vaultweave' ),
		);
		if ( ! $quotas['passwords'] ) {
			unset( $scopes['password'] );
		}
		self::vwv_download_count_review( $id, $scopes );
		foreach ( $scopes as $scope => $label ) {
			echo '<details><summary>' . esc_html( $label ) . '</summary>';
			foreach ( $quotas['rules'] as $rule ) {
				if ( $scope === $rule['scope'] ) {
					self::vwv_download_count_rule( $id, $rule );
				}
			}
			echo '</details>';
		}

		if ( $quotas['passwords'] ) {
			self::vwv_download_count_passwords( $quotas['passwords'] );
		}
		self::vwv_download_count_review_form( $id, $scopes, $quotas['passwords'] );
		echo '</section>';
	}

	/**
	 * Prints the form for one lifetime or recurring limit.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected file ID.
	 * @param array $rule Normalized editable slot.
	 * @return void
	 */
	private static function vwv_download_count_rule( int $id, array $rule ): void {
		$recurring = 'period' === $rule['window'];
		$control   = 'vwv-count-' . $rule['scope'] . '-' . $rule['window'];
		$slot      = array_intersect_key(
			$rule,
			array(
				'scope'    => true,
				'window'   => true,
				'expected' => true,
			)
		);
		echo '<h4>' . ( $recurring ? esc_html__( 'Downloads per window', 'vaultweave' ) : esc_html__( 'Total downloads', 'vaultweave' ) ) . '</h4>';
		self::vwv_form( 'save_file_download_quota', 'files', $id );
		self::vwv_download_count_hidden( $slot + array( 'mode' => 'set' ) );
		echo '<div class="vwv-field"><label for="' . esc_attr( $control ) . '">' . esc_html__( 'Maximum downloads', 'vaultweave' ) . '</label><div class="vwv-control"><input type="number" min="1" step="1" required id="' . esc_attr( $control ) . '" name="vwv_download_count[count]" value="' . esc_attr( $rule['count'] ? (string) $rule['count'] : '' ) . '"></div></div>';
		if ( $recurring ) {
			$period = $control . '-period';
			echo '<div class="vwv-field"><label for="' . esc_attr( $period ) . '">' . esc_html__( 'Window length (seconds)', 'vaultweave' ) . '</label><div class="vwv-control"><input type="number" min="1" step="1" required id="' . esc_attr( $period ) . '" aria-describedby="' . esc_attr( $period . '-help' ) . '" name="vwv_download_count[period]" value="' . esc_attr( $rule['period'] ? (string) $rule['period'] : '' ) . '">';
			echo '<p class="vwv-help" id="' . esc_attr( $period . '-help' ) . '">' . esc_html__( 'The first accepted download starts an unused window. A different window length uses its own count.', 'vaultweave' ) . '</p></div></div>';
		} else {
			self::vwv_download_count_hidden( array( 'period' => '0' ) );
		}
		self::vwv_submit( __( 'Save limit', 'vaultweave' ) );
		if ( 0 < $rule['count'] ) {
			self::vwv_form( 'save_file_download_quota', 'files', $id );
			self::vwv_download_count_hidden(
				$slot + array(
					'mode'   => 'remove',
					'count'  => '0',
					'period' => '0',
				)
			);
			self::vwv_submit( __( 'Remove limit', 'vaultweave' ) );
		}
	}

	/**
	 * Displays configured password references without the hashes or secrets.
	 *
	 * @since 1.0.0
	 * @param array $passwords Password reference, expiry and limit values.
	 * @return void
	 */
	private static function vwv_download_count_passwords( array $passwords ): void {
		echo '<details><summary>' . esc_html__( 'Password references', 'vaultweave' ) . '</summary><ul>';
		foreach ( $passwords as $password ) {
			$limit   = $password['max_uses'] > 0 ? (string) $password['max_uses'] : __( 'Unlimited', 'vaultweave' );
			$expires = $password['expires'] > 0 ? wp_date( 'Y-m-d H:i T', $password['expires'] ) : __( 'No expiry', 'vaultweave' );
			echo '<li><code>' . esc_html( $password['reference'] ) . '</code> ';
			printf(
				/* translators: 1: password use limit, 2: password expiry date or No expiry. */
				esc_html__( 'Maximum uses: %1$s. Expiry: %2$s.', 'vaultweave' ),
				esc_html( $limit ),
				esc_html( $expires )
			);
			echo '</li>';
		}
		echo '</ul></details>';
	}

	/**
	 * Lets a manager select one count for review before resetting it.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected file ID.
	 * @param array $scopes Available scope labels.
	 * @param array $passwords Configured password references and limits.
	 * @return void
	 */
	private static function vwv_download_count_review_form( int $id, array $scopes, array $passwords ): void {
		echo '<h4>' . esc_html__( 'Review a download count', 'vaultweave' ) . '</h4>';
		self::vwv_form( 'review_file_download_count_reset', 'files', $id );
		echo '<div class="vwv-field"><label for="vwv-count-scope">' . esc_html__( 'Count scope', 'vaultweave' ) . '</label><div class="vwv-control"><select id="vwv-count-scope" name="vwv_download_count[scope]">';
		foreach ( $scopes as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '">' . esc_html( $label ) . '</option>';
		}
		echo '</select></div></div><div class="vwv-field"><label for="vwv-count-window">' . esc_html__( 'Count type', 'vaultweave' ) . '</label><div class="vwv-control"><select id="vwv-count-window" name="vwv_download_count[window]"><option value="total">' . esc_html__( 'Total downloads', 'vaultweave' ) . '</option><option value="period">' . esc_html__( 'Downloads per window', 'vaultweave' ) . '</option>';
		if ( array_filter( array_column( $passwords, 'max_uses' ) ) ) {
			echo '<option value="password_uses">' . esc_html__( 'Independent password uses', 'vaultweave' ) . '</option>';
		}
		echo '</select></div></div>';
		self::vwv_field( 'vwv_download_count[subject]', __( 'Account ID, role, IP address or password reference', 'vaultweave' ), '', 'text', __( 'Leave blank when reviewing the count shared by everyone.', 'vaultweave' ) );
		self::vwv_submit( __( 'Review count reset', 'vaultweave' ) );
	}

	/**
	 * Shows the current count and offers a file- and session-bound confirmation.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected file ID.
	 * @param array $scopes Available scope labels.
	 * @return void
	 */
	private static function vwv_download_count_review( int $id, array $scopes ): void {
		$review = self::$vwv_count_review;
		if ( ( $review['file'] ?? null ) !== $id || ! isset( $scopes[ $review['scope'] ?? '' ] ) ) {
			return;
		}
		$count_type = match ( $review['window'] ) {
			'total'         => __( 'Total downloads', 'vaultweave' ),
			'period'        => __( 'Downloads per window', 'vaultweave' ),
			'password_uses' => __( 'Independent password uses', 'vaultweave' ),
		};
		if ( 'password_uses' === $review['window'] ) {
			/* translators: 1: counted or reserved password uses, 2: configured maximum. */
			$usage = __( '%1$s used or reserved out of %2$s password uses.', 'vaultweave' );
		} else {
			/* translators: 1: counted or reserved downloads, 2: configured maximum. */
			$usage = __( '%1$s used or reserved out of %2$s downloads.', 'vaultweave' );
		}
		echo '<h4>' . esc_html__( 'Selected download count', 'vaultweave' ) . '</h4><p>' . esc_html( $scopes[ $review['scope'] ] );
		if ( '' !== $review['display'] ) {
			echo ' <code>' . esc_html( $review['display'] ) . '</code>';
		}
		echo '</p><p><strong>' . esc_html__( 'Count type', 'vaultweave' ) . '</strong> ' . esc_html( $count_type ) . '</p><p>';
		printf( esc_html( $usage ), esc_html( (string) $review['used'] ), esc_html( (string) $review['limit'] ) );
		echo '</p>';
		if ( 'waiting' === $review['status'] ) {
			echo '<p>' . esc_html__( 'The first accepted download starts the window.', 'vaultweave' ) . '</p>';
		} elseif ( 'elapsed' === $review['status'] ) {
			echo '<p>' . esc_html__( 'The current window has ended.', 'vaultweave' ) . '</p>';
		} elseif ( is_int( $review['renews_in'] ) ) {
			echo '<p>';
			printf(
				/* translators: %s: seconds until the current download count window ends. */
				esc_html__( 'Seconds until this window ends: %s.', 'vaultweave' ),
				esc_html( (string) $review['renews_in'] )
			);
			echo '</p>';
		}
		if ( $review['active'] ) {
			echo '<p>' . esc_html__( 'Wait for downloads using this count to finish, then review it again.', 'vaultweave' ) . '</p>';
		} elseif ( null !== $review['expected'] && time() < $review['expires'] ) {
			$confirmation = VWV_Actions::vwv_download_count_confirmation( $id, $review['scope'], $review['window'], $review['target'], $review['expected'], $review['expires'] );
			self::vwv_form( 'reset_file_download_count', 'files', $id );
			$fields = array_intersect_key(
				$review,
				array(
					'scope'    => true,
					'window'   => true,
					'target'   => true,
					'expected' => true,
					'expires'  => true,
				)
			);
			self::vwv_download_count_hidden( $fields + array( 'confirmation' => wp_create_nonce( $confirmation ) ) );
			echo '<p>' . esc_html__( 'Reset this count to zero. Other limits and download history remain in effect.', 'vaultweave' ) . '</p>';
			self::vwv_submit( __( 'Reset selected count', 'vaultweave' ) );
		}
	}

	/**
	 * Renders already selected fixed fields in a count form.
	 *
	 * @since 1.0.0
	 * @param array $fields Server-selected keys and scalar values.
	 * @return void
	 */
	private static function vwv_download_count_hidden( array $fields ): void {
		foreach ( $fields as $field => $value ) {
			echo '<input type="hidden" name="vwv_download_count[' . esc_attr( $field ) . ']" value="' . esc_attr( (string) $value ) . '">';
		}
	}

	/**
	 * Renders delivery conditions shared by file and inherited access rules.
	 *
	 * @since 1.0.0
	 * @param array $policy Current validated policy.
	 * @param bool  $file Whether file-only bearer controls apply.
	 * @return void
	 */
	private static function vwv_rule_conditions( array $policy, bool $file ) {
		$audiences = array(
			'owner'         => __( 'Owner and managers', 'vaultweave' ),
			'selected'      => __( 'Selected users, roles, groups or verified domains', 'vaultweave' ),
			'authenticated' => __( 'Authenticated users', 'vaultweave' ),
			'public'        => __( 'Anyone meeting the other rules', 'vaultweave' ),
		);
		if ( $file || 'bearer' === $policy['audience'] ) {
			$audiences['bearer'] = __( 'Explicit bearer link', 'vaultweave' );
		}
		self::vwv_field( 'vwv_policy[audience]', __( 'Audience', 'vaultweave' ), $policy['audience'], 'text', '', $audiences );
		self::vwv_switch( 'vwv_policy[login_required]', __( 'Require login', 'vaultweave' ), $policy['login_required'], $file ? __( 'On by default. Anonymous bearer delivery also requires this to be off.', 'vaultweave' ) : __( 'Applies to every file covered by this scope.', 'vaultweave' ) );
		if ( $file ) {
			self::vwv_switch( 'vwv_policy[allow_bearer]', __( 'Allow bearer links', 'vaultweave' ), $policy['allow_bearer'], __( 'Anyone possessing an issued bearer URL may satisfy this file audience. Other locks still apply.', 'vaultweave' ) );
		}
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
			self::vwv_field( 'vwv_policy[' . $key . ']', $label, $policy[ $key ] ? gmdate( 'Y-m-d\TH:i:s', $policy[ $key ] ) : '', 'datetime-local', __( 'Leave empty for no time boundary.', 'vaultweave' ) );
		}
	}

	/**
	 * Renders the metadata discovery setting for a validated rule.
	 *
	 * @since 1.0.0
	 * @param array $policy Current validated policy.
	 * @return void
	 */
	private static function vwv_rule_visibility( array $policy ) {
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
	}

	/**
	 * Renders additional configured access requirements and the delivery rate.
	 *
	 * @since 1.0.0
	 * @param array $policy Current validated policy.
	 * @return void
	 */
	private static function vwv_rule_requirements( array $policy ) {
		foreach ( array(
			'terms'  => __( 'Terms requirement', 'vaultweave' ),
			'factor' => __( 'Verification requirement', 'vaultweave' ),
			'form'   => __( 'Form requirement', 'vaultweave' ),
		) as $key => $label ) {
			self::vwv_field( 'vwv_policy[' . $key . ']', $label, $policy[ $key ], 'text', __( 'Use a configured requirement ID. An unavailable requirement denies delivery.', 'vaultweave' ) );
		}
		self::vwv_field( 'vwv_policy[delivery_rate]', __( 'Delivery speed (bytes/second)', 'vaultweave' ), $policy['delivery_rate'], 'number', __( 'Zero means unlimited. The strictest inherited limit applies.', 'vaultweave' ) );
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
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Issued private links', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Copy each URL when you create or regenerate it. Revoke a link to stop future downloads.', 'vaultweave' ) . '</p><div class="vwv-table-region"><table class="vwv-table"><thead><tr><th scope="col">' . esc_html__( 'File', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Recipient', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Status', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Expiry (UTC)', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Uses', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Actions', 'vaultweave' ) . '</th></tr></thead><tbody>';
		$rows = array();
		foreach ( $state['grants'] as $grant_id => $grant ) {
			if ( 'deleted' === ( $grant['lifecycle'] ?? '' ) ) {
				continue;
			}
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
		$now    = time();
		foreach ( array_slice( array_reverse( $rows ), $offset, 20 ) as $row ) {
			$grant     = $row['grant'];
			$uses      = $state['usage']['scopes'][ 'link:' . $row['id'] ]['count'] ?? 0;
			$version   = VWV_Delivery::vwv_regeneration_version( $grant, $uses );
			$editable  = VWV_Delivery::vwv_link_version( $grant );
			$disabled  = 'disabled' === ( $grant['lifecycle'] ?? '' );
			$recipient = __( 'Bearer link', 'vaultweave' );
			$missing   = false;
			$shared    = 'shared' === $grant['mode'];
			$max_uses  = $shared ? ( $grant['shared_use']['max_uses'] ?? null ) : $grant['max_uses'];
			if ( 'recipient' === $grant['mode'] ) {
				$user      = get_userdata( $grant['user'] );
				$missing   = ! $user;
				$recipient = $user ? $user->display_name : __( 'Recipient unavailable', 'vaultweave' );
			} elseif ( $shared ) {
				$recipient = __( 'Shared link', 'vaultweave' );
				$minutes   = $grant['shared_use']['minutes'] ?? null;
				$missing   = ! is_int( $minutes ) || $minutes < 1 || ! is_int( $max_uses ) || $max_uses < 0;
			}
			$status = match ( true ) {
				$disabled => __( 'Disabled', 'vaultweave' ),
				$grant['revoked'] => __( 'Revoked', 'vaultweave' ),
				0 < $grant['expires'] && $grant['expires'] <= $now => __( 'Expired', 'vaultweave' ),
				$missing => __( 'Unavailable', 'vaultweave' ),
				$grant['starts'] > $now => __( 'Scheduled', 'vaultweave' ),
				! $shared && 0 < $max_uses && $uses >= $max_uses => __( 'Exhausted', 'vaultweave' ),
				default => __( 'Active', 'vaultweave' ),
			};
			$usage = $uses . ' / ' . ( $max_uses ? $max_uses : __( 'Unlimited', 'vaultweave' ) );
			if ( $shared ) {
				$usage = number_format_i18n( $uses );
				if ( ! $missing ) {
					$usage = sprintf(
						/* translators: 1: Total downloads, 2: Download quota per account, 3: Window in minutes. */
						_n( '%1$s total download · %2$s per account · %3$s-minute window', '%1$s total downloads · %2$s per account · %3$s-minute window', $uses, 'vaultweave' ),
						$usage,
						$max_uses ? number_format_i18n( $max_uses ) : __( 'Unlimited', 'vaultweave' ),
						number_format_i18n( $minutes )
					);
				}
			}
			echo '<tr><td>' . esc_html( $row['record']['title'] ) . '</td><td>' . esc_html( $recipient ) . '</td><td>' . esc_html( $status ) . '</td><td>' . esc_html( $grant['expires'] ? gmdate( 'Y-m-d H:i', $grant['expires'] ) : __( 'No expiry', 'vaultweave' ) ) . '</td><td>' . esc_html( $usage ) . '</td><td>';
			if ( ! $missing && '' !== $version ) {
				list( $prefix, $slug ) = explode( '/', $grant['link_route'] ?? ( 'private-link/link-' . $row['id'] ), 2 );
				echo '<details><summary>' . esc_html__( 'Regenerate link', 'vaultweave' ) . '</summary>';
				self::vwv_form( 'regenerate_link', 'links', (int) $row['id'] );
				echo '<input type="hidden" name="vwv_link_version" value="' . esc_attr( $version ) . '">';
				self::vwv_field( 'vwv_link_prefix', __( 'URL prefix', 'vaultweave' ), $prefix );
				self::vwv_field( 'vwv_link_slug', __( 'URL slug', 'vaultweave' ), $slug, 'text', __( 'Each part accepts up to 48 lowercase letters, numbers, and single hyphens.', 'vaultweave' ) );
				$confirm = $shared
					? __( 'Regenerate this shared link? The previous URL will stop working. The expiry and each account’s remaining time and downloads will stay the same.', 'vaultweave' )
					: __( 'Regenerate this private link? The previous URL will stop working. Its recipient, expiry, and remaining downloads will stay the same.', 'vaultweave' );
				echo '<button class="vwv-button" type="submit" data-vwv-confirm="' . esc_attr( $confirm ) . '">' . esc_html__( 'Regenerate link', 'vaultweave' ) . '</button></form></details>';
			}
			if ( ! $grant['revoked'] ) {
				if ( '' !== $editable && ( ! $shared || ! $missing ) ) {
					echo '<details><summary>' . esc_html__( 'Edit link limits', 'vaultweave' ) . '</summary>';
					self::vwv_form( 'edit_link', 'links', (int) $row['id'] );
					echo '<input type="hidden" name="vwv_link_version" value="' . esc_attr( $editable ) . '">';
					self::vwv_field( 'vwv_link_expires', __( 'Expiry (UTC)', 'vaultweave' ), gmdate( 'Y-m-d\TH:i', $grant['expires'] ), 'datetime-local' );
					$label = $shared ? __( 'Download quota per account', 'vaultweave' ) : __( 'Download quota', 'vaultweave' );
					self::vwv_field( 'vwv_link_max_uses', $label, $max_uses, 'number', __( 'Zero means unlimited. Downloads already counted stay counted.', 'vaultweave' ) );
					if ( ! $shared && current_user_can( 'manage_vwv' ) ) {
						self::vwv_field( 'vwv_link_ip', __( 'Allowed IP address', 'vaultweave' ), $grant['bound_ip'] ?? '', 'text', __( 'Enter one IPv4 or IPv6 address. Clear this field to remove the link’s IP restriction.', 'vaultweave' ) );
					}
					self::vwv_submit( __( 'Save link limits', 'vaultweave' ) );
					echo '</details>';
				}
				self::vwv_form( 'revoke_link', 'links', (int) $row['id'] );
				echo '<button class="vwv-button vwv-button-danger" type="submit" data-vwv-confirm="' . esc_attr__( 'Revoke this private link? Future downloads through this link will be denied. Files and other links are preserved.', 'vaultweave' ) . '">' . esc_html__( 'Revoke link', 'vaultweave' ) . '</button></form>';
			}
			if ( '' !== $editable ) {
				if ( $disabled ) {
					self::vwv_link_state_form( (int) $row['id'], $editable, 'active', __( 'Reactivate link', 'vaultweave' ), __( 'Reactivate this private link? Its access rules, expiry, and remaining downloads still apply.', 'vaultweave' ) );
				} elseif ( ! $grant['revoked'] ) {
					self::vwv_link_state_form( (int) $row['id'], $editable, 'disabled', __( 'Deactivate link', 'vaultweave' ), __( 'Deactivate this private link? Downloads will stop until you reactivate it.', 'vaultweave' ) );
				}
				self::vwv_link_state_form( (int) $row['id'], $editable, 'deleted', __( 'Delete link', 'vaultweave' ), __( 'Delete this private link permanently? Its URL will stop working and the link will disappear from this list. The file and its activity records are kept.', 'vaultweave' ) );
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
				__( 'A recipient link requires the specified signed-in user. A shared link requires a signed-in account that can access the file. A bearer link requires possession of the URL. Other access rules still apply.', 'vaultweave' ),
				array(
					'recipient' => __( 'Recipient link', 'vaultweave' ),
					'bearer'    => __( 'Bearer link', 'vaultweave' ),
					'shared'    => __( 'Shared link', 'vaultweave' ),
				)
			);
			self::vwv_field( 'vwv_user', __( 'Recipient user ID', 'vaultweave' ), get_current_user_id(), 'number', __( 'Only recipient links use this account.', 'vaultweave' ) );
			self::vwv_field( 'vwv_starts', __( 'Available from (UTC)', 'vaultweave' ), '', 'datetime-local' );
			self::vwv_field( 'vwv_expires', __( 'Expires (UTC)', 'vaultweave' ), gmdate( 'Y-m-d\TH:i', time() + DAY_IN_SECONDS ), 'datetime-local' );
			self::vwv_field( 'vwv_shared_minutes', __( 'Shared-link duration (minutes)', 'vaultweave' ), '', 'number', __( 'Required for a shared link. Enter a positive whole number. Each account’s window starts with its first counted download.', 'vaultweave' ) );
			self::vwv_field( 'vwv_max_uses', __( 'Download quota', 'vaultweave' ), 0, 'number', __( 'For a shared link, the quota applies to each account. Zero means unlimited. Downloads count when an eligible file response is admitted.', 'vaultweave' ) );
			if ( current_user_can( 'manage_vwv' ) ) {
				self::vwv_field( 'vwv_link_ip', __( 'Allowed IP address', 'vaultweave' ), '', 'text', __( 'Optional for recipient and bearer links. Enter one IPv4 or IPv6 address.', 'vaultweave' ) );
			}
			self::vwv_submit( __( 'Create private link', 'vaultweave' ) );
			self::vwv_bulk_link_form( $choices );
		} else {
			echo '<p><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Protect a file first.', 'vaultweave' ) . '</a></p>';
		}
		echo '</section>';
	}

	/**
	 * Presents a bounded batch of private links on the Links screen.
	 *
	 * @since 1.0.0
	 * @param array $choices Current file choices for the issuer.
	 * @return void
	 */
	private static function vwv_bulk_link_form( array $choices ) {
		$ticket = VWV_Delivery::vwv_batch_ticket();
		if ( is_wp_error( $ticket ) ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html( $ticket->get_error_message() ) . '</p>';
			return;
		}

		echo '<details class="vwv-panel"><summary>' . esc_html__( 'Bulk issue private links', 'vaultweave' ) . '</summary>';
		echo '<p class="vwv-help">' . esc_html__( 'Issue up to 20 links across 10 file rows. Copy the new URLs from the results. A retry skips links that were already issued.', 'vaultweave' ) . '</p>';
		self::vwv_form( 'bulk_issue_links', 'links' );
		echo '<input type="hidden" name="vwv_batch_ticket" value="' . esc_attr( $ticket ) . '"><div data-vwv-bulk-rows>';
		self::vwv_bulk_link_fields( '0', $choices );
		echo '</div><template data-vwv-bulk-template>';
		self::vwv_bulk_link_fields( '__index__', $choices );
		echo '</template><button class="vwv-button vwv-button-secondary" type="button" data-vwv-bulk-add hidden>' . esc_html__( 'Add file row', 'vaultweave' ) . '</button>';
		self::vwv_submit( __( 'Issue batch', 'vaultweave' ) );
		echo '</details>';
	}

	/**
	 * Renders one file and its shared link constraints.
	 *
	 * @since 1.0.0
	 * @param string $index Row index or inert template placeholder.
	 * @param array  $choices Authorized native file choices.
	 * @return void
	 */
	private static function vwv_bulk_link_fields( string $index, array $choices ): void {
		$field = 'vwv_batch[' . $index . ']';
		echo '<fieldset data-vwv-bulk-row><legend>' . esc_html__( 'Links for one file', 'vaultweave' ) . '</legend>';
		self::vwv_field( $field . '[file]', __( 'File', 'vaultweave' ), 0, 'select', '', array( 0 => __( 'Choose file', 'vaultweave' ) ) + $choices );
		self::vwv_field( $field . '[count]', __( 'Number of links', 'vaultweave' ), 1, 'number' );
		self::vwv_field( $field . '[expires]', __( 'Expiry (UTC)', 'vaultweave' ), '', 'datetime-local', __( 'Enter a future date and time.', 'vaultweave' ) );
		self::vwv_field( $field . '[max_uses]', __( 'Downloads per link', 'vaultweave' ), 0, 'number', __( 'Zero allows unlimited uses under the file’s rules.', 'vaultweave' ) );
		self::vwv_field(
			$field . '[mode]',
			__( 'Link kind', 'vaultweave' ),
			'recipient',
			'select',
			'',
			array(
				'recipient' => __( 'Recipient link', 'vaultweave' ),
				'bearer'    => __( 'Bearer link', 'vaultweave' ),
			)
		);
		self::vwv_field( $field . '[user]', __( 'Recipient account ID', 'vaultweave' ), '', 'number', __( 'Required for a recipient link. Ignored for a bearer link.', 'vaultweave' ) );
		echo '<button class="vwv-button vwv-button-secondary" type="button" data-vwv-bulk-remove hidden>' . esc_html__( 'Remove file row', 'vaultweave' ) . '</button></fieldset>';
	}

	/**
	 * Renders an authenticated ordinary link state action.
	 *
	 * @since 1.0.0
	 * @param int    $id Link being managed.
	 * @param string $version Current link version.
	 * @param string $state Requested lifecycle state.
	 * @param string $label Localized action label.
	 * @param string $message Localized confirmation.
	 * @return void
	 */
	private static function vwv_link_state_form( int $id, string $version, string $state, string $label, string $message ): void {
		self::vwv_form( 'change_link_state', 'links', $id );
		echo '<input type="hidden" name="vwv_link_version" value="' . esc_attr( $version ) . '"><input type="hidden" name="vwv_link_state" value="' . esc_attr( $state ) . '">';
		$style = 'deleted' === $state ? 'vwv-button vwv-button-danger' : 'vwv-button';
		echo '<button class="' . esc_attr( $style ) . '" type="submit" data-vwv-confirm="' . esc_attr( $message ) . '">' . esc_html( $label ) . '</button></form>';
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
	 * Displays authorized activity, totals, and the export for the applied filters.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_reports() {
		$input    = filter_input( INPUT_GET, 'vwv_filter', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
		$filters  = VWV_Actions::vwv_report_filters( $input ?? array() );
		$page     = min( 10001, max( 1, absint( self::vwv_query( 'vwv_paged' ) ) ) );
		$report   = is_wp_error( $filters ) ? $filters : VWV_Reports::vwv_activity( $filters, $page );
		$outcomes = array(
			'success' => __( 'Success', 'vaultweave' ),
			'denied'  => __( 'Denied', 'vaultweave' ),
			'error'   => __( 'Error', 'vaultweave' ),
			'head'    => __( 'Availability check', 'vaultweave' ),
		);

		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Download activity', 'vaultweave' ) . '</h3>';
		if ( ! VWV_Store::vwv_settings()['logging_enabled'] ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Activity logging is off. Only retained activity appears in this report.', 'vaultweave' ) . '</p>';
		}
		self::vwv_report_form( is_wp_error( $filters ) ? array() : $filters, $outcomes );
		if ( is_wp_error( $report ) ) {
			echo '<p class="vwv-notice vwv-notice-error" role="alert">' . esc_html( $report->get_error_message() ) . '</p></section>';
			self::vwv_summary_controls();
			return;
		}

		self::vwv_report_totals( $report['totals'] );
		self::vwv_report_ranking( $report['totals']['top_files'], accounts: false );
		self::vwv_report_ranking( $report['totals']['top_users'], accounts: true );
		echo '<div class="vwv-table-region"><table class="vwv-table"><caption>' . esc_html__( 'Access events', 'vaultweave' ) . '</caption><thead><tr>';
		foreach ( array( __( 'Time (UTC)', 'vaultweave' ), __( 'File', 'vaultweave' ), __( 'Actor', 'vaultweave' ), __( 'Recipient', 'vaultweave' ), __( 'Outcome', 'vaultweave' ), __( 'Reason', 'vaultweave' ), __( 'Bytes', 'vaultweave' ) ) as $heading ) {
			echo '<th scope="col">' . esc_html( $heading ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $report['rows'] as $event ) {
			$cells = array(
				gmdate( 'Y-m-d H:i:s', $event['time'] ),
				$event['file_title'],
				self::vwv_report_identity( $event['actor'], $event['actor_kind'] ),
				self::vwv_report_identity( $event['recipient'], $event['recipient_kind'] ),
				$outcomes[ $event['outcome'] ],
				self::vwv_report_reason( $event['reason'], $event['outcome'] ),
				number_format_i18n( $event['bytes'] ),
			);
			echo '<tr>';
			foreach ( $cells as $cell ) {
				echo '<td>' . esc_html( $cell ) . '</td>';
			}
			echo '</tr>';
		}
		if ( ! $report['rows'] ) {
			echo '<tr><td colspan="7" class="vwv-empty">' . esc_html__( 'No events on this page match the filters.', 'vaultweave' ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
		$page_filters = array_map( static fn( $value ) => rawurlencode( (string) $value ), $filters );
		self::vwv_pagination( 'reports', $report['pages'], $page_filters ? array( 'vwv_filter' => $page_filters ) : array(), $report['page'] );

		self::vwv_form( 'export_report', 'reports' );
		foreach ( $filters as $key => $value ) {
			echo '<input type="hidden" name="vwv_filter[' . esc_attr( $key ) . ']" value="' . esc_attr( $value ) . '">';
		}
		self::vwv_submit( __( 'Export activity CSV', 'vaultweave' ) );
		echo '</section>';
		self::vwv_summary_controls();
	}

	/**
	 * Renders the applied read-only report criteria.
	 *
	 * @since 1.0.0
	 * @param array $filters Validated browser filter values.
	 * @param array $outcomes Plain outcome labels for retained events.
	 * @return void
	 */
	private static function vwv_report_form( array $filters, array $outcomes ) {
		echo '<form class="vwv-form" method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '"><input type="hidden" name="page" value="vwv-reports">';
		self::vwv_field( 'vwv_filter[file]', __( 'File ID', 'vaultweave' ), $filters['file'] ?? '', 'number', __( 'Leave empty to include all files.', 'vaultweave' ) );
		self::vwv_field( 'vwv_filter[actor]', __( 'Actor account ID', 'vaultweave' ), $filters['actor'] ?? '', 'number' );
		self::vwv_field( 'vwv_filter[recipient]', __( 'Recipient account ID', 'vaultweave' ), $filters['recipient'] ?? '', 'number' );
		$kinds = array(
			''        => __( 'Any identity', 'vaultweave' ),
			'account' => __( 'Current account', 'vaultweave' ),
			'deleted' => __( 'Deleted account', 'vaultweave' ),
			'erased'  => __( 'Erased identity', 'vaultweave' ),
			'unknown' => __( 'Unidentified', 'vaultweave' ),
		);
		self::vwv_field( 'vwv_filter[actor_kind]', __( 'Actor identity', 'vaultweave' ), $filters['actor_kind'] ?? '', 'select', '', $kinds + array( 'guest' => __( 'Guest', 'vaultweave' ) ) );
		self::vwv_field( 'vwv_filter[recipient_kind]', __( 'Recipient identity', 'vaultweave' ), $filters['recipient_kind'] ?? '', 'select', '', $kinds + array( 'unassigned' => __( 'Unassigned', 'vaultweave' ) ) );
		self::vwv_field( 'vwv_filter[outcome]', __( 'Outcome', 'vaultweave' ), $filters['outcome'] ?? '', 'select', '', array( '' => __( 'Any outcome', 'vaultweave' ) ) + $outcomes );
		self::vwv_field( 'vwv_filter[timezone]', __( 'Timezone', 'vaultweave' ), $filters['timezone'] ?? '', 'text', __( 'Leave empty for the site timezone. Enter a timezone name such as Europe/Paris or a UTC offset such as +05:30.', 'vaultweave' ) );
		self::vwv_field( 'vwv_filter[from]', __( 'From date', 'vaultweave' ), $filters['from'] ?? '', 'date' );
		self::vwv_field( 'vwv_filter[to]', __( 'To date', 'vaultweave' ), $filters['to'] ?? '', 'date' );
		echo '<div class="vwv-form-actions"><button class="vwv-button" type="submit">' . esc_html__( 'Apply filters', 'vaultweave' ) . '</button><a class="vwv-button vwv-button-secondary" href="' . esc_url( self::vwv_url( 'reports' ) ) . '">' . esc_html__( 'Clear filters', 'vaultweave' ) . '</a></div></form>';
	}

	/**
	 * Labels an actual account or the recorded type of its absent identity.
	 *
	 * @since 1.0.0
	 * @param int    $id Scoped account identifier.
	 * @param string $kind Validated identity category.
	 * @return string Plain display label.
	 */
	private static function vwv_report_identity( $id, $kind ) {
		return match ( $kind ) {
			/* translators: %d: WordPress user ID. */
			'account'    => sprintf( __( 'Account #%d', 'vaultweave' ), $id ),
			'deleted'    => __( 'Deleted account', 'vaultweave' ),
			'erased'     => __( 'Erased identity', 'vaultweave' ),
			'guest'      => __( 'Guest', 'vaultweave' ),
			'unassigned' => __( 'Unassigned', 'vaultweave' ),
			default      => __( 'Unidentified', 'vaultweave' ),
		};
	}

	/**
	 * Presents safe translations of recorded access and transport outcomes.
	 *
	 * @since 1.0.0
	 * @param string $reason Stored machine reason.
	 * @param string $outcome Stored report outcome.
	 * @return string Plain reason label or empty when no reason applies.
	 */
	private static function vwv_report_reason( $reason, $outcome ) {
		return match ( $reason ) {
			'vwv_policy_password', 'vwv_policy_grant_password' => __( 'Password required or incorrect', 'vaultweave' ),
			'vwv_package_password'                              => __( 'Password incorrect or unavailable', 'vaultweave' ),
			'vwv_policy_password_locked', 'vwv_package_password_locked' => __( 'Password attempts temporarily limited', 'vaultweave' ),
			'vwv_policy_expired'                                  => __( 'Expired', 'vaultweave' ),
			'vwv_policy_window'                               => __( 'Outside the access window', 'vaultweave' ),
			'vwv_link_exhausted'                              => __( 'Download allowance reached', 'vaultweave' ),
			'vwv_invalid_link'                                => __( 'Link unavailable', 'vaultweave' ),
			'incomplete'                                      => __( 'Delivery incomplete', 'vaultweave' ),
			default                                           => 'denied' === $outcome ? __( 'Access denied', 'vaultweave' ) : ( 'error' === $outcome ? __( 'Delivery failed', 'vaultweave' ) : '' ),
		};
	}

	/**
	 * Displays current and immediately preceding observed period totals.
	 *
	 * @since 1.0.0
	 * @param array $totals Scoped event totals and optional prior period.
	 * @return void
	 */
	private static function vwv_report_totals( array $totals ) {
		$periods = array( 'current' => $totals );
		if ( null !== $totals['prior'] ) {
			$periods['prior'] = $totals['prior'];
		}
		echo '<div class="vwv-table-region"><table class="vwv-table"><caption>' . esc_html__( 'Activity totals', 'vaultweave' ) . '</caption><thead><tr>';
		foreach ( array( __( 'Period', 'vaultweave' ), __( 'Events', 'vaultweave' ), __( 'Downloads', 'vaultweave' ), __( 'Denied', 'vaultweave' ), __( 'Errors', 'vaultweave' ) ) as $heading ) {
			echo '<th scope="col">' . esc_html( $heading ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $periods as $key => $period ) {
			$label    = 'current' === $key ? __( 'Selected period', 'vaultweave' ) : __( 'Previous period', 'vaultweave' );
			$interval = $period['interval'];
			if ( 0 !== $interval['from'] && PHP_INT_MAX !== $interval['to'] ) {
				$zone = new DateTimeZone( $interval['timezone'] );
				/* translators: 1: period name, 2: start date, 3: inclusive end date. */
				$label = sprintf( __( '%1$s (%2$s to %3$s)', 'vaultweave' ), $label, wp_date( 'Y-m-d', $interval['from'], $zone ), wp_date( 'Y-m-d', $interval['to'] - 1, $zone ) );
			}
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th>';
			foreach ( array( 'events', 'downloads', 'denied', 'errors' ) as $metric ) {
				echo '<td>' . esc_html( number_format_i18n( $period[ $metric ] ) ) . '</td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table></div>';
	}

	/**
	 * Displays up to ten ranked resources for the applied report filters.
	 *
	 * @since 1.0.0
	 * @param array<array{id: int, count: int}> $ranking Resource IDs and download counts, in rank order.
	 * @param bool                              $accounts Whether the resources are current WordPress accounts.
	 */
	private static function vwv_report_ranking( array $ranking, bool $accounts ): void {
		$caption = $accounts ? __( 'Top users', 'vaultweave' ) : __( 'Top files', 'vaultweave' );
		$column  = $accounts ? __( 'Account', 'vaultweave' ) : __( 'File', 'vaultweave' );
		$empty   = $accounts ? __( 'No downloads by current accounts match the filters.', 'vaultweave' ) : __( 'No file downloads match the filters.', 'vaultweave' );
		$shown   = 0;

		echo '<div class="vwv-table-region"><table class="vwv-table"><caption>' . esc_html( $caption ) . '</caption><thead><tr>';
		echo '<th scope="col">' . esc_html( $column ) . '</th><th scope="col">' . esc_html__( 'Downloads', 'vaultweave' ) . '</th></tr></thead><tbody>';
		foreach ( $ranking as $resource ) {
			$id = $resource['id'];
			if ( $accounts ) {
				if ( $id <= 0 || ! get_userdata( $id ) ) {
					continue;
				}
				$label = self::vwv_report_identity( $id, 'account' );
			} else {
				$label = $id > 0 && 'vwv_file' === get_post_type( $id ) ? sanitize_text_field( get_the_title( $id ) ) : '';
				if ( '' === $label ) {
					$label = __( 'Unavailable file', 'vaultweave' );
				}
			}
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>' . esc_html( number_format_i18n( $resource['count'] ) ) . '</td></tr>';
			++$shown;
			if ( 10 === $shown ) {
				break;
			}
		}
		if ( 0 === $shown ) {
			echo '<tr><td colspan="2" class="vwv-empty">' . esc_html( $empty ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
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
		echo '<section id="vwv-activity-summaries" class="vwv-panel"><h3>' . esc_html__( 'Activity summaries', 'vaultweave' ) . '</h3>';
		echo '<p><a class="vwv-button" href="' . esc_url( self::vwv_url( 'reports', array( 'vwv_summary_preview' => '1' ) ) . '#vwv-activity-summaries' ) . '">' . esc_html__( 'Preview summary', 'vaultweave' ) . '</a></p>';
		if ( isset( $_SERVER['REQUEST_METHOD'] ) && 'GET' === $_SERVER['REQUEST_METHOD'] && '1' === filter_input( INPUT_GET, 'vwv_summary_preview', FILTER_UNSAFE_RAW ) ) {
			self::vwv_summary_preview();
		}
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
	 * Shows the actual retained totals for the saved closed summary period.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_summary_preview(): void {
		$preview = VWV_Reports::vwv_summary_preview();
		echo '<div class="vwv-card"><h4>' . esc_html__( 'Summary preview', 'vaultweave' ) . '</h4>';
		if ( is_wp_error( $preview ) ) {
			echo '<p class="vwv-notice vwv-notice-error" role="alert">' . esc_html__( 'The activity summary preview is unavailable. Check the summary settings and try again.', 'vaultweave' ) . '</p></div>';
			return;
		}
		$frequency = 'weekly' === $preview['config']['frequency'] ? __( 'Weekly', 'vaultweave' ) : __( 'Monthly', 'vaultweave' );
		/* translators: %s: saved weekly or monthly schedule. */
		echo '<p>' . esc_html( sprintf( __( 'Saved frequency: %s', 'vaultweave' ), $frequency ) ) . '</p>';
		foreach ( explode( "\n", VWV_Notifications::vwv_summary_text( $preview, for_email: false ) ) as $line ) {
			echo '<p>' . esc_html( $line ) . '</p>';
		}
		echo '</div>';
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
				echo '<p>' . esc_html__( 'Choose audiences, expiry, password locks and delivery speed on each file. Private links have their own expiry and use allowance.', 'vaultweave' ) . '</p><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Manage file access rules', 'vaultweave' ) . '</a> <a href="#vwv-inherited-rules">' . esc_html__( 'Manage inherited access rules', 'vaultweave' ) . '</a>';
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
				self::vwv_field( 'vwv_settings[retention_days]', __( 'Event and unfinished upload retention (days)', 'vaultweave' ), $settings['retention_days'], 'number', __( 'Choose 0–3650 days. This applies to activity events and temporary parts from unfinished uploads. Zero turns off automatic cleanup for both.', 'vaultweave' ) );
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
		self::vwv_inherited_rules();
	}

	/**
	 * Shows and edits only the selected site-wide, category or folder rule.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_inherited_rules() {
		$choices = array( 'global' => __( 'All protected files', 'vaultweave' ) );
		foreach ( array( 'category', 'folder' ) as $type ) {
			$terms = get_terms(
				array(
					'taxonomy'   => 'vwv_' . $type,
					'hide_empty' => false,
				)
			);
			if ( is_wp_error( $terms ) ) {
				continue;
			}
			foreach ( $terms as $term ) {
				/* translators: 1: Term name. 2: Term ID. */
				$label = 'category' === $type ? __( 'Category %1$s (#%2$d)', 'vaultweave' ) : __( 'Folder %1$s (#%2$d)', 'vaultweave' );
				$key   = $type . ':' . $term->term_id;

				$choices[ $key ] = sprintf( $label, $term->name, $term->term_id );
			}
		}

		$value = filter_input( INPUT_GET, 'vwv_scope', FILTER_UNSAFE_RAW );
		$value = null === $value ? 'global' : $value;
		$scope = is_string( $value ) ? VWV_Actions::vwv_inherited_scope( $value ) : null;
		echo '<section id="vwv-inherited-rules" class="vwv-panel"><h3>' . esc_html__( 'Inherited access rules', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Configure access across all protected files or for one category or folder. Every applicable rule must allow access.', 'vaultweave' ) . '</p>';
		echo '<form class="vwv-form" method="get" action="' . esc_url( admin_url( 'admin.php#vwv-inherited-rules' ) ) . '"><input type="hidden" name="page" value="vwv-advanced">';
		self::vwv_field( 'vwv_scope', __( 'Rule scope', 'vaultweave' ), is_string( $value ) ? $value : '', 'text', __( 'A category or folder rule also applies to its child terms.', 'vaultweave' ), $choices );
		self::vwv_submit( __( 'Open access rules', 'vaultweave' ) );

		if ( ! is_array( $scope ) || ! isset( $choices[ $value ] ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'Choose an available rule scope.', 'vaultweave' ) . '</p></section>';
			return;
		}

		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || ! is_array( $state['policies'] ?? null ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'Inherited access rules are currently unavailable.', 'vaultweave' ) . '</p></section>';
			return;
		}

		$exists = array_key_exists( $value, $state['policies'] );
		$saved  = $exists ? $state['policies'][ $value ] : VWV_Policy::vwv_defaults();
		$policy = is_array( $saved ) && $saved ? VWV_Policy::vwv_validate( $saved ) : null;
		echo '<h4>' . esc_html( $choices[ $value ] ) . '</h4>';
		if ( is_array( $policy ) ) {
			echo '<p>' . esc_html( $exists ? __( 'This scope has an active rule.', 'vaultweave' ) : __( 'This scope has no rule. Saving below adds one.', 'vaultweave' ) ) . '</p>';
			self::vwv_form( 'save_inherited_policy', 'advanced' );
			echo '<input type="hidden" name="vwv_scope" value="' . esc_attr( $value ) . '"><input type="hidden" name="vwv_inherited_operation" value="save">';
			self::vwv_rule_conditions( $policy, false );
			self::vwv_rule_visibility( $policy );
			self::vwv_rule_requirements( $policy );
			self::vwv_submit( __( 'Save inherited rule', 'vaultweave' ) );
		} else {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved rule is invalid and denies access. Review its scope before removing it.', 'vaultweave' ) . '</p>';
		}

		if ( $exists ) {
			echo '<details><summary>' . esc_html__( 'Remove inherited rule', 'vaultweave' ) . '</summary><p>' . esc_html__( 'Files covered by this scope will no longer require this rule. Every other applicable rule still applies.', 'vaultweave' ) . '</p>';
			self::vwv_form( 'save_inherited_policy', 'advanced' );
			echo '<input type="hidden" name="vwv_scope" value="' . esc_attr( $value ) . '"><input type="hidden" name="vwv_inherited_operation" value="clear">';
			self::vwv_submit( __( 'Remove this rule', 'vaultweave' ) );
			echo '</details>';
		}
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
		self::vwv_document_index_tools();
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
			self::vwv_pagination( 'tools', (int) $query->max_num_pages );
		}
		echo '</section>';
		do_action( 'vwv_admin_demos' );
	}

	/**
	 * Lets a manager queue one current file and resume the matching job.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_document_index_tools(): void {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$file = filter_input( INPUT_GET, 'vwv_index_file', FILTER_VALIDATE_INT );
		$file = is_int( $file ) && $file > 0 ? $file : 0;
		echo '<h4 id="vwv-file-index">' . esc_html__( 'File indexing queue', 'vaultweave' ) . '</h4>';
		self::vwv_form( 'queue_document_index', 'tools', 0, false, false );
		self::vwv_field( 'vwv_index_file', __( 'File ID', 'vaultweave' ), $file, 'number', __( 'Queue one file now. Enter the same file ID later to resume its queued work.', 'vaultweave' ) );
		self::vwv_submit( __( 'Queue file indexing', 'vaultweave' ) );
		if ( 0 === $file ) {
			return;
		}
		$result = VWV_Documents::vwv_index_status( $file );
		if ( is_wp_error( $result ) ) {
			echo '<p class="vwv-notice vwv-notice-error" role="alert">' . esc_html( $result->get_error_message() ) . '</p>';
			return;
		}
		$labels = array(
			'not_indexed' => __( 'Not indexed', 'vaultweave' ),
			'queued'      => __( 'Queued', 'vaultweave' ),
			'indexing'    => __( 'Indexing', 'vaultweave' ),
			'indexed'     => __( 'Indexed', 'vaultweave' ),
			'unsupported' => __( 'Unsupported', 'vaultweave' ),
			'failed'      => __( 'Indexing failed', 'vaultweave' ),
			'uncertain'   => __( 'Index status unavailable', 'vaultweave' ),
		);
		/* translators: 1: protected file ID, 2: current index status. */
		echo '<p role="status">' . esc_html( sprintf( __( 'File #%1$d: %2$s', 'vaultweave' ), $file, $labels[ $result['status'] ] ?? $labels['uncertain'] ) ) . '</p>';
		if ( true !== $result['can_run'] || $result['job'] < 1 ) {
			return;
		}
		self::vwv_form( 'run_document_index', 'tools', $file, false, false );
		echo '<input type="hidden" name="vwv_index_job" value="' . esc_attr( $result['job'] ) . '">';
		wp_nonce_field( 'vwv_index_file_' . $file . '_' . $result['job'], 'vwv_index_job_nonce', false );
		self::vwv_submit( __( 'Run queued indexing', 'vaultweave' ) );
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
		$can_manage = current_user_can( 'manage_vwv' );
		$can_upload = $can_manage || current_user_can( 'upload_vwv' );

		echo '<section class="vwv-panel vwv-prose"><p>' . esc_html__( 'VaultWeave protects private files with access rules and controlled downloads. Use this quick reference to deliver files to clients and find permitted resources.', 'vaultweave' ) . '</p>';
		if ( file_exists( VWV_PATH . 'documentation/index.html' ) ) {
			echo '<p><a href="' . esc_url( VWV_URL . 'documentation/index.html' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Read the full guide', 'vaultweave' ) . '<span class="screen-reader-text">' . esc_html__( ' (opens in a new tab)', 'vaultweave' ) . '</span></a></p>';
		}
		echo '<h3>' . esc_html__( 'Quick start', 'vaultweave' ) . '</h3><ol><li><a href="' . esc_url( self::vwv_url( 'files' ) ) . '">' . esc_html__( 'Open Files', 'vaultweave' ) . '</a> ';
		if ( $can_upload ) {
			echo esc_html__( 'and use Protect a new file. Enter its title, choose the file and select Protect file. The file is available only after its storage boundary is verified.', 'vaultweave' );
		} else {
			echo esc_html__( 'and choose a file you may manage.', 'vaultweave' );
		}
		echo '</li><li>' . esc_html__( 'Open Manage file and save its access rules. Owner access and login are required by default; inherited rules also apply.', 'vaultweave' ) . '</li><li><a href="' . esc_url( self::vwv_url( 'links' ) ) . '">' . esc_html__( 'Open Private links', 'vaultweave' ) . '</a> ' . esc_html__( 'to create a recipient or bearer link with an explicit expiry and download quota. Copy the returned secret URL immediately.', 'vaultweave' ) . '</li>';
		if ( $can_manage ) {
			echo '<li><a href="' . esc_url( self::vwv_url( 'reports' ) ) . '">' . esc_html__( 'Open Reports', 'vaultweave' ) . '</a> ' . esc_html__( 'to review recorded activity when logging is enabled. Revoke a private link when it should stop allowing future downloads.', 'vaultweave' ) . '</li>';
		}
		echo '</ol>';
		echo '<h3>' . esc_html__( 'Example: deliver a file to a client', 'vaultweave' ) . '</h3><ol><li>';
		if ( $can_upload ) {
			echo esc_html__( 'Protect the client document in Files, then use Manage file to permit the intended client under its access rules.', 'vaultweave' );
		} else {
			echo esc_html__( 'Open a protected client document you manage in Files, then use Manage file to permit the intended client under its access rules.', 'vaultweave' );
		}
		echo '</li><li>' . esc_html__( 'Choose Create private link for that file. Select Recipient link, enter the client account in Recipient user ID, and set Expires (UTC) and Download quota. For a one-use delivery, set Download quota to 1.', 'vaultweave' ) . '</li><li>' . esc_html__( 'Copy the issued URL once and share it privately with that client. The recipient must sign in as the specified user and satisfy every remaining access rule. Revoke link stops future admissions; it cannot recall bytes already received.', 'vaultweave' ) . '</li></ol>';
		echo '<h3>' . esc_html__( 'Example: find files and document text', 'vaultweave' ) . '</h3><p>' . esc_html__( 'In Files, enter part of a title, such as invoice, in Search files and select Search. In a configured private library or client portal, use Search files with the available Category, Tag and date filters. Results follow current access rules; an empty result does not grant access or prove that a file is absent.', 'vaultweave' ) . '</p>';
		if ( $can_manage ) {
			echo '<p><a href="' . esc_url( self::vwv_url( 'tools' ) ) . '">' . esc_html__( 'Open Tools', 'vaultweave' ) . '</a> ' . esc_html__( 'and use Rebuild file index with the File ID to refresh supported document text. Read the actual result: an unsupported, encrypted or image-only document may have no searchable text. The Files title search and document-text indexing are separate operations.', 'vaultweave' ) . '</p>';
			echo '<p>' . esc_html__( 'Use Categories and folders in Files to organize protected files. In a file’s Details, assign one folder and any relevant categories. The same file can appear under several categories while its access rules still apply.', 'vaultweave' ) . '</p>';
			echo '<h3>' . esc_html__( 'Example: import an approved folder', 'vaultweave' ) . '</h3><ol><li>' . esc_html__( 'When Sources and file transfer is available in Files, choose an approved directory. In Add directory, enter an existing relative directory under its selected native location and select Add disabled directory. It starts disabled and does not create a directory or verify protection.', 'vaultweave' ) . '</li><li>' . esc_html__( 'Review Enable this approved source and select Save source choices. Server boundaries must still be verified before protection or imports can run.', 'vaultweave' ) . '</li><li>' . esc_html__( 'For an enabled directory offering folder pulls, select Prepare folder pull. Read Import progress and use Resume up to 10 import rows when offered. Preparation does not publish files; changed existing paths require review.', 'vaultweave' ) . '</li><li>' . esc_html__( 'For a supplied file metadata document, open Export/Import and use Download sample format. Its source bytes must already exist in the selected approved root or belong to the specified native attachment. Settings import is a separate workflow.', 'vaultweave' ) . '</li></ol><p><a href="' . esc_url( self::vwv_url( 'transfer' ) ) . '">' . esc_html__( 'Open Export/Import', 'vaultweave' ) . '</a> ' . esc_html__( 'for file metadata transfer when available. If source setup is unavailable, ask an administrator to configure trusted roots and verify their server boundaries. You can separately use Protect a new file when its own storage boundary is verified; this does not protect an existing directory.', 'vaultweave' ) . '</p>';
		}
		echo '<h3>' . esc_html__( 'Access rules and private links', 'vaultweave' ) . '</h3><p>' . esc_html__( 'A recipient link requires its specified signed-in user. Anyone possessing a bearer URL may satisfy its possession grant, but passwords, verification, expiry, IP rules, quotas and inherited restrictions remain enforced. Referrer restrictions are complementary and do not replace authentication.', 'vaultweave' ) . '</p>';
		echo '<p>' . esc_html__( 'Use Available from (UTC) and Expires (UTC) in Access rules to schedule delivery. To require agreement, create the text in Terms and conditions, enter its ID in the Terms requirement field under Access rules, and save. Readers must accept again when the text changes.', 'vaultweave' ) . '</p>';
		echo '<h3>' . esc_html__( 'Understand delivery results', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Uses count admitted qualifying payload responses. They do not prove that someone saved the file. A browser allowed to view a document receives bytes that can be saved; view-only controls are not digital rights management.', 'vaultweave' ) . '</p>';
		if ( $can_manage ) {
			echo '<h3>' . esc_html__( 'Maintain the library', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Use Tools for protection, integrity and indexing checks. Read actual findings before retrying. Saving settings does not run a check or change existing original bytes. Deactivation retains files and protection. If restore is unavailable, keep protection in place and ask an administrator to review the result; deactivation does not restore public access.', 'vaultweave' ) . '</p>';
			echo '<h3>' . esc_html__( 'Integrations and privacy', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Optional services require their actual module and setup. Missing credentials, account permissions or dependencies cannot grant file access. Ordinary settings exports exclude credentials. Review IP collection and retention in Advanced before collecting activity.', 'vaultweave' ) . '</p>';
		}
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
