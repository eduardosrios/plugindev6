<?php
/**
 * Local membership and course setup and protected-file assignment controls.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes the native entitlement engine without caching membership authority.
 *
 * @since 1.0.0
 */
final class VWV_Entitlement_UI {

	/**
	 * Unique component sequence.
	 *
	 * @var int
	 */
	private static $vwv_instance = 0;

	/**
	 * Registers scoped assets and dedicated native request callbacks.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		wp_register_style( 'vwv-entitlements', VWV_URL . 'assets/css/entitlements.css', array(), VWV_VERSION );
		wp_register_script( 'vwv-entitlements', VWV_URL . 'assets/js/entitlements.js', array(), VWV_VERSION, true );
		wp_localize_script(
			'vwv-entitlements',
			'vwvEntitlements',
			array(
				'unavailable' => __( 'The membership action is unavailable. Reload and check your current permissions.', 'vaultweave' ),
				'result'      => __( 'Current membership controls could not be loaded.', 'vaultweave' ),
				'permitted'   => __( 'Current central access checks passed. Actual delivery still checks its current request and budgets.', 'vaultweave' ),
				'denied'      => __( 'Current central access checks did not permit this file. Membership alone does not remove other requirements.', 'vaultweave' ),
			)
		);
		add_action( 'admin_post_vwv_entitlements', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_nopriv_vwv_entitlements', array( __CLASS__, 'vwv_handle' ) );
	}

	/**
	 * Returns a safe actionable error without private provider details.
	 *
	 * @since 1.0.0
	 * @param string $code Failure reason.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_entitlement_ui_' . $code, __( 'The membership action could not be completed. Check the selected files, resource IDs and current permissions.', 'vaultweave' ) );
	}

	/**
	 * Requires the actual native account, current cookie and management role.
	 *
	 * @since 1.0.0
	 * @return int|WP_Error
	 */
	private static function vwv_actor() {
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		if ( ! is_int( $actor ) || $actor < 1 || ! get_userdata( $actor ) || ! is_string( $session ) || '' === $session || ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) ) ) {
			return self::vwv_error( 'account' );
		}
		return $actor;
	}

	/**
	 * Checks a bounded strict file list without numeric or boolean coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $files Native file IDs.
	 * @param bool  $allow_empty Whether an empty read list is allowed.
	 * @return bool
	 */
	private static function vwv_files( $files, $allow_empty = false ) {
		if ( ! is_array( $files ) || ! array_is_list( $files ) || count( $files ) > 100 || ( ! $allow_empty && ! $files ) || count( array_unique( $files, SORT_REGULAR ) ) !== count( $files ) ) {
			return false;
		}
		foreach ( $files as $file ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Checks current native management independently of metadata or byte access.
	 *
	 * @since 1.0.0
	 * @param int $file Exact native file.
	 * @param int $actor Actual account.
	 * @return array|WP_Error Internal record, never a public DTO.
	 */
	private static function vwv_managed( $file, $actor ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || get_current_user_id() !== $actor || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || ( $record['owner'] ?? null ) !== $actor ) ) ) {
			return self::vwv_error( 'file' );
		}
		return $record;
	}

	/**
	 * Reads only safe setup choices and explicitly managed direct assignments.
	 *
	 * A configured switch is never provider availability or delivery authority.
	 *
	 * @since 1.0.0
	 * @param array $files At most one hundred explicit native file IDs.
	 * @return array|WP_Error
	 */
	public static function vwv_data( array $files = array() ) {
		$actor = self::vwv_actor();
		if ( is_wp_error( $actor ) || ! self::vwv_files( $files, true ) || ! class_exists( 'VWV_Entitlements' ) ) {
			return self::vwv_error( 'account' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$settings = array_key_exists( 'entitlements', $state ) ? $state['entitlements'] : array(
			'enabled' => array(),
			'files'   => array(),
		);
		$adapters = VWV_Entitlements::vwv_adapters();
		if ( ! is_array( $settings ) || array_diff( array_keys( $settings ), array( 'enabled', 'files' ) ) || ! is_array( $settings['enabled'] ?? null ) || ! is_array( $settings['files'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $settings['enabled'] as $adapter => $enabled ) {
			if ( ! isset( $adapters[ $adapter ] ) || ! is_bool( $enabled ) ) {
				return self::vwv_error( 'state' );
			}
		}
		$result = array(
			'adapters'   => array(),
			'files'      => array(),
			'can_enable' => current_user_can( 'manage_vwv' ) && current_user_can( 'manage_options' ),
		);
		foreach ( $adapters as $adapter => $descriptor ) {
			$enabled                        = $settings['enabled'][ $adapter ] ?? false;
			$result['adapters'][ $adapter ] = $descriptor + array(
				'enabled' => $enabled,
				'state'   => $enabled ? 'enabled_unverified' : 'disabled',
			);
		}
		foreach ( $files as $file ) {
			$record = self::vwv_managed( $file, $actor );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
			$rows = VWV_Entitlements::vwv_assignments( $state, $file );
			if ( is_wp_error( $rows ) ) {
				return $rows;
			}
			$public            = VWV_Policy::vwv_public_record( $file, $actor );
			$visible           = is_array( $public ) && is_string( $public['title'] ?? null );
			$result['files'][] = array(
				'id'               => $file,
				'title'            => $visible ? sanitize_text_field( $public['title'] ) : __( 'File metadata unavailable under current access rules', 'vaultweave' ),
				'metadata_visible' => $visible,
				'assignments'      => $rows,
			);
		}
		return $result;
	}

	/**
	 * Executes one native engine action without returning shared private state.
	 *
	 * @since 1.0.0
	 * @param string $operation enable, assign, unassign or check.
	 * @param array  $input Strict typed data and operation nonce.
	 * @return array|WP_Error
	 */
	public static function vwv_submit( $operation, array $input ) {
		$actor = self::vwv_actor();
		if ( is_wp_error( $actor ) || ! in_array( $operation, array( 'enable', 'assign', 'unassign', 'check' ), true ) || ! is_string( $input['nonce'] ?? null ) || ! wp_verify_nonce( $input['nonce'], 'vwv_entitlements_' . $operation ) || ! class_exists( 'VWV_Entitlements' ) || array_diff( array_keys( $input ), array( 'nonce', 'adapter', 'enabled', 'files', 'rule' ) ) ) {
			return self::vwv_error( 'request' );
		}
		if ( 'enable' === $operation ) {
			if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) || ! is_bool( $input['enabled'] ?? null ) || ! is_string( $input['adapter'] ?? null ) ) {
				return self::vwv_error( 'permission' );
			}
			$result = VWV_Entitlements::vwv_enable( $input['adapter'], $input['enabled'] );
			return is_wp_error( $result ) ? $result : array(
				'state'   => 'saved',
				'message' => __( 'Integration choice saved. Availability and membership are checked live when an assigned rule is used.', 'vaultweave' ),
			);
		}
		$files = $input['files'] ?? null;
		if ( ! self::vwv_files( $files ) || ( 'check' === $operation && 1 !== count( $files ) ) ) {
			return self::vwv_error( 'files' );
		}
		foreach ( $files as $file ) {
			$record = self::vwv_managed( $file, $actor );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
		}
		if ( 'check' === $operation ) {
			return self::vwv_check( $files[0], $actor );
		}
		$adapter = $input['adapter'] ?? null;
		if ( ! is_string( $adapter ) || ! isset( VWV_Entitlements::vwv_adapters()[ $adapter ] ) ) {
			return self::vwv_error( 'adapter' );
		}
		if ( 'assign' === $operation ) {
			if ( ! is_array( $input['rule'] ?? null ) ) {
				return self::vwv_error( 'rule' );
			}
			$result = VWV_Entitlements::vwv_assign( $files, $adapter, $input['rule'] );
		} else {
			$result = VWV_Entitlements::vwv_unassign( $files, $adapter );
		}
		return is_wp_error( $result ) ? $result : array(
			'state'   => 'saved',
			'files'   => count( $files ),
			'message' => __( 'Direct membership mapping saved for every selected file. Other adapters and inherited access rules remain unchanged.', 'vaultweave' ),
		);
	}

	/**
	 * Checks only the current account against real persisted direct assignments.
	 *
	 * No other subject can be selected. A provider result is never a file grant.
	 *
	 * @since 1.0.0
	 * @param int $file Current managed file.
	 * @param int $actor Actual native current account.
	 * @return array|WP_Error
	 */
	private static function vwv_check( $file, $actor ) {
		$data = self::vwv_data( array( $file ) );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		$result = array(
			'state'   => 'checked',
			'checks'  => array(),
			'message' => __( 'These live membership results concern your current account only. They do not grant file access; all current access rules still apply.', 'vaultweave' ),
		);
		foreach ( $data['files'][0]['assignments'] as $row ) {
			$permission         = VWV_Entitlements::vwv_entitled( $row['adapter'], $actor, $file, $row['rule'] );
			$result['checks'][] = array(
				'adapter' => $row['adapter'],
				'label'   => $data['adapters'][ $row['adapter'] ]['label'],
				'state'   => is_wp_error( $permission ) ? 'unavailable' : ( true === $permission ? 'member' : 'not_member' ),
				'code'    => is_wp_error( $permission ) ? $permission->get_error_code() : '',
				'message' => is_wp_error( $permission ) ? $permission->get_error_message() : ( true === $permission ? __( 'Your current account meets this membership rule.', 'vaultweave' ) : __( 'Your current account does not meet this membership rule.', 'vaultweave' ) ),
			);
		}
		$result['file_access'] = true === VWV_Policy::vwv_check( $file, $actor );
		if ( ! $result['checks'] ) {
			$result['message'] = __( 'This file has no direct membership mapping to check. Inherited and other access rules still apply.', 'vaultweave' );
		}
		return $result;
	}

	/**
	 * Defines safe markup for parent admin and editor embedding.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_allowed_html() {
		$base = array(
			'class'                      => true,
			'id'                         => true,
			'role'                       => true,
			'aria-live'                  => true,
			'aria-label'                 => true,
			'data-vwv-entitlement-view'  => true,
			'data-vwv-entitlement-files' => true,
			'data-vwv-entitlement-size'  => true,
		);
		$html = array();
		foreach ( array( 'section', 'div', 'h2', 'h3', 'p', 'strong', 'span', 'ul', 'li', 'code', 'table', 'thead', 'tbody', 'tr', 'th', 'td' ) as $tag ) {
			$html[ $tag ] = $base;
		}
		$html['form']   = $base + array(
			'method'                    => true,
			'action'                    => true,
			'data-vwv-entitlement-form' => true,
		);
		$html['label']  = $base + array( 'for' => true );
		$html['input']  = $base + array(
			'type'      => true,
			'name'      => true,
			'value'     => true,
			'checked'   => true,
			'required'  => true,
			'maxlength' => true,
		);
		$html['select'] = $base + array( 'name' => true );
		$html['option'] = array(
			'value'    => true,
			'selected' => true,
		);
		$html['button'] = $base + array(
			'type'     => true,
			'disabled' => true,
		);
		$html['a']      = $base + array( 'href' => true );
		return $html;
	}

	/**
	 * Builds one native current-session nonce-protected form.
	 *
	 * @since 1.0.0
	 * @param string $operation Fixed operation.
	 * @param array  $hidden Explicit native choices.
	 * @param string $fields Authored escaped control markup.
	 * @param string $label Current action label.
	 * @return string
	 */
	private static function vwv_form( $operation, array $hidden, $fields, $label ) {
		$html = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-vwv-entitlement-form="1"><input type="hidden" name="action" value="vwv_entitlements"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="_vwv_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_entitlements_' . $operation ) ) . '">';
		foreach ( $hidden as $name => $value ) {
			$html .= '<input type="hidden" name="vwv_' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		return $html . $fields . '<button type="submit">' . esc_html( $label ) . '</button><p class="vwv-entitlement-feedback" role="status" aria-live="polite"></p></form>';
	}

	/**
	 * Renders original setup or direct mapping controls in the existing shell.
	 *
	 * @since 1.0.0
	 * @param string $view setup or files.
	 * @param array  $attributes Optional files list and per_page integer1..20.
	 * @return string Safe current-user markup.
	 */
	public static function vwv_render( $view = 'setup', array $attributes = array() ) {
		$actor = self::vwv_actor();
		$files = $attributes['files'] ?? array();
		$size  = $attributes['per_page'] ?? 20;
		if ( is_wp_error( $actor ) || ! in_array( $view, array( 'setup', 'files' ), true ) || array_diff( array_keys( $attributes ), array( 'files', 'per_page' ) ) || ! self::vwv_files( $files, true ) || ! is_int( $size ) || $size < 1 || $size > 20 ) {
			return '<p class="vwv-entitlement-ui">' . esc_html__( 'Sign in with permission to manage these file mappings.', 'vaultweave' ) . '</p>';
		}
		$query = null;
		$page  = 1;
		if ( 'files' === $view && ! $files ) {
			$raw  = filter_input( INPUT_GET, 'vwv_entitlement_page', FILTER_VALIDATE_INT );
			$page = is_int( $raw ) ? min( 10000, max( 1, $raw ) ) : 1;
			$args = array(
				'post_type'      => 'vwv_file',
				'post_status'    => 'private',
				'posts_per_page' => $size,
				'paged'          => $page,
				'fields'         => 'ids',
				'orderby'        => 'ID',
				'order'          => 'DESC',
			);
			if ( ! current_user_can( 'manage_vwv' ) ) {
				$args['author'] = $actor;
			}
			$query = new WP_Query( $args );
			$files = array_map( 'intval', $query->posts );
		}
		$data = self::vwv_data( $files );
		if ( is_wp_error( $data ) ) {
			return '<p class="vwv-entitlement-ui" role="status">' . esc_html( $data->get_error_message() ) . '</p>';
		}
		wp_enqueue_style( 'vwv-entitlements' );
		wp_enqueue_script( 'vwv-entitlements' );
		nocache_headers();
		$instance = 'vwv-entitlement-' . ( ++self::$vwv_instance ) . '-' . wp_generate_password( 8, false, false );
		$html     = '<section class="vwv-entitlement-ui" id="' . esc_attr( $instance ) . '" data-vwv-entitlement-view="' . esc_attr( $view ) . '" data-vwv-entitlement-files="' . esc_attr( implode( ',', $attributes['files'] ?? array() ) ) . '" data-vwv-entitlement-size="' . esc_attr( (string) $size ) . '"><h2>' . esc_html__( 'Membership and course access', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Each integration is independently off by default. Assigned integrations and inherited access rules must all pass; enabling an integration alone grants no access.', 'vaultweave' ) . '</p>';
		if ( 'setup' === $view ) {
			foreach ( $data['adapters'] as $adapter => $descriptor ) {
				$html .= '<section class="vwv-entitlement-panel"><h3>' . esc_html( $descriptor['label'] ) . '</h3><p><strong>' . esc_html( $descriptor['enabled'] ? __( 'Enabled; live provider not yet verified', 'vaultweave' ) : __( 'Off', 'vaultweave' ) ) . '</strong></p><p>' . esc_html__( 'Install and activate the supported native plugin, then configure its memberships or courses there. Check your current account on a file with a saved mapping to see real provider results.', 'vaultweave' ) . '</p>';
				if ( $data['can_enable'] ) {
					$field = '<label><input type="checkbox" name="vwv_enabled" value="1"' . checked( $descriptor['enabled'], true, false ) . '> ' . esc_html__( 'Enable live access checks', 'vaultweave' ) . '</label>';
					$html .= self::vwv_form( 'enable', array( 'adapter' => $adapter ), $field, __( 'Save integration', 'vaultweave' ) );
				} else {
					$html .= '<p>' . esc_html__( 'Only an administrator with plugin-management permission can switch integrations.', 'vaultweave' ) . '</p>';
				}
				$html .= '</section>';
			}
		} else {
			$html .= self::vwv_mapping_form( $data['adapters'], $instance );
			if ( ! $data['files'] ) {
				$html .= '<p>' . esc_html__( 'No manageable files are available. Create a protected file before assigning membership rules.', 'vaultweave' ) . '</p>';
			}
			foreach ( $data['files'] as $file ) {
				$html .= self::vwv_file_html( $file, $data['adapters'], $instance );
			}
			if ( $query ) {
				foreach ( array(
					-1 => __( 'Previous files', 'vaultweave' ),
					1  => __( 'Next files', 'vaultweave' ),
				) as $offset => $label ) {
					if ( $page + $offset > 0 && $page + $offset <= $query->max_num_pages ) {
						$html .= '<a href="' . esc_url(
							add_query_arg(
								array(
									'page'                 => 'vwv-integrations',
									'vwv_entitlement_view' => 'files',
									'vwv_entitlement_page' => $page + $offset,
								),
								admin_url( 'admin.php' )
							)
						) . '">' . esc_html( $label ) . '</a> ';
					}
				}
			}
		}
		return wp_kses( $html . '</section>', self::vwv_allowed_html() );
	}

	/**
	 * Builds one exact individual or bulk assignment form.
	 *
	 * @since 1.0.0
	 * @param array  $adapters Native adapter descriptors.
	 * @param string $instance Unique control IDs.
	 * @param int    $file Optional explicit single file.
	 * @return string
	 */
	private static function vwv_mapping_form( array $adapters, $instance, $file = 0 ) {
		$hidden = array();
		$fields = '';
		if ( $file ) {
			$hidden['files'] = (string) $file;
		} else {
			$fields .= '<label for="' . esc_attr( $instance . '-files' ) . '">' . esc_html__( 'File IDs, separated by commas', 'vaultweave' ) . '</label><input type="text" name="vwv_files" id="' . esc_attr( $instance . '-files' ) . '" maxlength="1200" required><p>' . esc_html__( 'Select up to 100 distinct files you manage. The whole request fails if any file is invalid or belongs to another owner.', 'vaultweave' ) . '</p>';
		}
		$fields .= '<label for="' . esc_attr( $instance . '-adapter' ) . '">' . esc_html__( 'Membership or course integration', 'vaultweave' ) . '</label><select name="vwv_adapter" id="' . esc_attr( $instance . '-adapter' ) . '">';
		foreach ( $adapters as $adapter => $descriptor ) {
			$fields .= '<option value="' . esc_attr( $adapter ) . '">' . esc_html( $descriptor['label'] . ' (' . $descriptor['resource'] . ')' ) . '</option>';
		}
		$fields .= '</select><label for="' . esc_attr( $instance . '-resources' ) . '">' . esc_html__( 'Native resource IDs, separated by commas', 'vaultweave' ) . '</label><input type="text" name="vwv_resources" id="' . esc_attr( $instance . '-resources' ) . '" maxlength="600" required><p>' . esc_html__( 'Use 1 to 50 positive group, level, plan, product or course IDs from the selected plugin. Subscription products may use native product or variation IDs. No membership result is accepted from this form.', 'vaultweave' ) . '</p><label for="' . esc_attr( $instance . '-match' ) . '">' . esc_html__( 'Required resources within this integration', 'vaultweave' ) . '</label><select name="vwv_match" id="' . esc_attr( $instance . '-match' ) . '"><option value="any">' . esc_html__( 'Any selected resource', 'vaultweave' ) . '</option><option value="all">' . esc_html__( 'Every selected resource', 'vaultweave' ) . '</option></select>';
		return self::vwv_form( 'assign', $hidden, $fields, __( 'Save direct mapping', 'vaultweave' ) );
	}

	/**
	 * Renders existing direct rules without claiming inherited rules were removed.
	 *
	 * @since 1.0.0
	 * @param array  $file Safe currently managed file data.
	 * @param array  $adapters Current native labels.
	 * @param string $instance Unique component ID.
	 * @return string
	 */
	private static function vwv_file_html( array $file, array $adapters, $instance ) {
		$instance .= '-' . $file['id'];
		$html      = '<section class="vwv-entitlement-panel"><h3>' . esc_html( $file['title'] ) . '</h3><p>' . esc_html(
			sprintf(
			/* translators: %d: native protected file ID. */
				__( 'File ID: %d', 'vaultweave' ),
				$file['id']
			)
		) . '</p><p>' . esc_html__( 'Direct mappings below are additional requirements. Global, folder, category and other file rules remain active.', 'vaultweave' ) . '</p>';
		if ( ! $file['assignments'] ) {
			$html .= '<p>' . esc_html__( 'No direct membership mapping.', 'vaultweave' ) . '</p>';
		}
		foreach ( $file['assignments'] as $row ) {
			$html .= '<div class="vwv-entitlement-rule"><p><strong>' . esc_html( $adapters[ $row['adapter'] ]['label'] ) . '</strong> <code>' . esc_html( implode( ', ', $row['rule']['ids'] ) ) . '</code>: ' . esc_html( 'all' === $row['rule']['match'] ? __( 'Every selected resource', 'vaultweave' ) : __( 'Any selected resource', 'vaultweave' ) ) . '</p>';
			$html .= self::vwv_form(
				'unassign',
				array(
					'files'   => (string) $file['id'],
					'adapter' => $row['adapter'],
				),
				'<p>' . esc_html__( 'Remove only this direct mapping. Other integrations and inherited rules remain unchanged.', 'vaultweave' ) . '</p>',
				__( 'Remove this direct mapping', 'vaultweave' )
			) . '</div>';
		}
		$html .= self::vwv_mapping_form( $adapters, $instance, $file['id'] );
		$html .= self::vwv_form( 'check', array( 'files' => (string) $file['id'] ), '<p>' . esc_html__( 'Check your own current memberships for these saved direct rules. This cannot issue a download grant or test another account.', 'vaultweave' ) . '</p>', __( 'Check my current membership', 'vaultweave' ) );
		return $html . '</section>';
	}

	/**
	 * Converts canonical positive browser IDs once at the authenticated boundary.
	 *
	 * @since 1.0.0
	 * @param string $value Unslashed sanitized comma-separated IDs.
	 * @param int    $limit Maximum count.
	 * @return array|WP_Error
	 */
	private static function vwv_browser_ids( $value, $limit ) {
		if ( strlen( $value ) > 1200 || ! preg_match( '/^[1-9][0-9]*(?:[ ,]+[1-9][0-9]*)*$/D', trim( $value ) ) ) {
			return self::vwv_error( 'ids' );
		}
		$ids = array();
		foreach ( preg_split( '/[ ,]+/', trim( $value ) ) as $id ) {
			if ( strlen( $id ) > 10 ) {
				return self::vwv_error( 'ids' );
			}
			$ids[] = (int) $id;
		}
		return count( $ids ) <= $limit && self::vwv_files( $ids ) ? $ids : self::vwv_error( 'ids' );
	}

	/**
	 * Reads only an exact scalar browser field after native nonce verification.
	 *
	 * @since 1.0.0
	 * @param string $name Fixed input name.
	 * @return string
	 */
	private static function vwv_text( $name ) {
		$value = filter_input( INPUT_POST, $name, FILTER_UNSAFE_RAW );
		return is_string( $value ) ? sanitize_text_field( $value ) : '';
	}

	/**
	 * Runs actual native POST actions with no arbitrary subject or return route.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$operation = self::vwv_text( 'vwv_operation' );
		$nonce     = self::vwv_text( '_vwv_nonce' );
		$method    = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'post' !== $method || is_wp_error( self::vwv_actor() ) || ! wp_verify_nonce( $nonce, 'vwv_entitlements_' . $operation ) ) {
			wp_die( esc_html__( 'The membership request is unauthorized or expired.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$input  = array( 'nonce' => $nonce );
		$result = null;
		if ( 'enable' === $operation ) {
			$input['adapter'] = self::vwv_text( 'vwv_adapter' );
			$input['enabled'] = '1' === self::vwv_text( 'vwv_enabled' );
		} else {
			$files = self::vwv_browser_ids( self::vwv_text( 'vwv_files' ), 100 );
			if ( is_wp_error( $files ) ) {
				$result = $files;
			} else {
				$input['files'] = $files;
			}
			if ( 'assign' === $operation || 'unassign' === $operation ) {
				$input['adapter'] = self::vwv_text( 'vwv_adapter' );
			}
			if ( 'assign' === $operation ) {
				$resources = self::vwv_browser_ids( self::vwv_text( 'vwv_resources' ), 50 );
				if ( is_wp_error( $resources ) ) {
					$result = $resources;
				} else {
					$input['rule'] = array(
						'ids'   => $resources,
						'match' => self::vwv_text( 'vwv_match' ),
					);
				}
			}
		}
		$result = null === $result ? self::vwv_submit( $operation, $input ) : $result;
		nocache_headers();
		$view       = 'files' === self::vwv_text( 'vwv_view' ) ? 'files' : 'setup';
		$attributes = array();
		$render_ids = self::vwv_text( 'vwv_render_files' );
		if ( '' !== $render_ids ) {
			$render_files = self::vwv_browser_ids( $render_ids, 100 );
			if ( ! is_wp_error( $render_files ) ) {
				$attributes['files'] = $render_files;
			}
		}
		$size = self::vwv_text( 'vwv_render_size' );
		if ( preg_match( '/^[1-9][0-9]?$/D', $size ) && (int) $size <= 20 ) {
			$attributes['per_page'] = (int) $size;
		}
		if ( '1' === self::vwv_text( 'vwv_async' ) ) {
			if ( is_wp_error( $result ) ) {
				wp_send_json_error(
					array(
						'message' => $result->get_error_message(),
						'code'    => $result->get_error_code(),
					),
					400
				);
			}
			wp_send_json_success(
				array(
					'message'     => $result['message'],
					'checks'      => $result['checks'] ?? array(),
					'file_access' => $result['file_access'] ?? null,
					'html'        => self::vwv_render( $view, $attributes ),
				)
			);
		}
		status_header( is_wp_error( $result ) ? 400 : 200 );
		echo '<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>' . esc_html__( 'Membership result', 'vaultweave' ) . '</title></head><body><main><h1>' . esc_html__( 'Membership result', 'vaultweave' ) . '</h1><p role="status">' . esc_html( is_wp_error( $result ) ? $result->get_error_message() : $result['message'] ) . '</p>';
		if ( ! is_wp_error( $result ) ) {
			echo wp_kses( self::vwv_results_html( $result ), self::vwv_allowed_html() );
		}
		echo '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Return to Integrations', 'vaultweave' ) . '</a></p></main></body></html>';
		exit;
	}

	/**
	 * Renders truthful current-account provider results without resource secrets.
	 *
	 * @since 1.0.0
	 * @param array $result Native current-account result.
	 * @return string
	 */
	private static function vwv_results_html( array $result ) {
		$html = '<ul>';
		foreach ( $result['checks'] ?? array() as $check ) {
			$html .= '<li><strong>' . esc_html( $check['label'] ) . '</strong>: ' . esc_html( $check['message'] ) . '</li>';
		}
		$html .= '</ul>';
		if ( array_key_exists( 'file_access', $result ) ) {
			$html .= '<p>' . esc_html( $result['file_access'] ? __( 'Current central access checks passed. Actual delivery still checks the current request and budgets.', 'vaultweave' ) : __( 'Current central access checks did not permit this file. Meeting a membership rule alone does not remove other requirements.', 'vaultweave' ) ) . '</p>';
		}
		return $html;
	}
}
