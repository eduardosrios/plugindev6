<?php
/**
 * Current per-file template controls in the existing file editor.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Connects native management forms to the existing assignment domain.
 *
 * @since 1.0.0
 */
final class VWV_Template_Assignment_UI {

	/**
	 * Registers one existing panel extension and authenticated POST controller.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'vwv_admin_file_library', array( __CLASS__, 'vwv_panel' ) );
		add_action( 'admin_post_vwv_template_assignment', array( __CLASS__, 'vwv_handle' ) );
	}

	/**
	 * Defines the fixed customer-facing choices.
	 *
	 * @since 1.0.0
	 * @return array Supported kind labels.
	 */
	private static function vwv_kinds() {
		return array(
			'package' => __( 'Package template', 'vaultweave' ),
			'page'    => __( 'Page template', 'vaultweave' ),
			'link'    => __( 'Link template', 'vaultweave' ),
			'email'   => __( 'Email template', 'vaultweave' ),
		);
	}

	/**
	 * Returns a safe management failure.
	 *
	 * @since 1.0.0
	 * @param string $code Bounded internal error suffix.
	 * @return WP_Error Customer-facing failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_template_ui_' . $code, __( 'The template choices were not saved. Reopen the file with an authorized account and try again.', 'vaultweave' ) );
	}

	/**
	 * Parses only canonical positive decimal identifiers without overflow.
	 *
	 * @since 1.0.0
	 * @param mixed $value Submitted scalar identifier.
	 * @return int|WP_Error Exact native identifier or failure.
	 */
	private static function vwv_id( $value ) {
		if ( ! is_string( $value ) || ! preg_match( '/^[1-9][0-9]{0,18}$/D', $value ) || strlen( $value ) > strlen( (string) PHP_INT_MAX ) || ( strlen( $value ) === strlen( (string) PHP_INT_MAX ) && strcmp( $value, (string) PHP_INT_MAX ) > 0 ) ) {
			return self::vwv_error( 'input' );
		}
		return (int) $value;
	}

	/**
	 * Requires the actual current native account, session and file authority.
	 *
	 * @since 1.0.0
	 * @param int $file Exact protected file.
	 * @return array|WP_Error Current actor/session binding or denial.
	 */
	private static function vwv_actor( $file ) {
		$actor  = get_current_user_id();
		$user   = get_userdata( $actor );
		$token  = wp_get_session_token();
		$record = is_int( $file ) && $file > 0 ? VWV_Store::vwv_record( $file ) : self::vwv_error( 'file' );
		if ( $actor < 1 || ! $user || (int) $user->ID !== $actor || ! is_string( $token ) || '' === $token || is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || ( $record['owner'] ?? null ) !== $actor ) ) ) {
			return self::vwv_error( 'permission' );
		}
		return array(
			'user'    => $actor,
			'file'    => $file,
			'session' => hash_hmac( 'sha256', $token, wp_salt( 'nonce' ) ),
		);
	}

	/**
	 * Parses all four explicit form choices, without browser-selected kinds.
	 *
	 * @since 1.0.0
	 * @param array $input Unslashed submitted scalar fields.
	 * @return array|WP_Error Typed domain patch or invalid input.
	 */
	private static function vwv_patch( array $input ) {
		$patch = array();
		foreach ( self::vwv_kinds() as $kind => $label ) {
			$value = $input[ 'vwv_template_' . $kind ] ?? null;
			if ( ! is_string( $value ) ) {
				return self::vwv_error( 'input' );
			}
			if ( '' === $value ) {
				$patch[ $kind ] = null;
			} elseif ( 'builtin:' . $kind === $value ) {
				$patch[ $kind ] = $value;
			} else {
				$id = self::vwv_id( $value );
				if ( is_wp_error( $id ) ) {
					return $id;
				}
				$patch[ $kind ] = $id;
			}
		}
		return $patch;
	}

	/**
	 * Validates native form identity before delegating the actual Store CAS.
	 *
	 * @since 1.0.0
	 * @param array $input Unslashed scalar form fields, including native nonce.
	 * @return array|WP_Error Actual current configuration or explicit denial.
	 */
	public static function vwv_submit( array $input ) {
		$allowed = array( 'action', 'vwv_id', 'vwv_revision', '_vwv_nonce', 'vwv_template_package', 'vwv_template_page', 'vwv_template_link', 'vwv_template_email' );
		if ( array_diff( array_keys( $input ), $allowed ) || 'vwv_template_assignment' !== ( $input['action'] ?? null ) ) {
			return self::vwv_error( 'input' );
		}
		$file     = self::vwv_id( $input['vwv_id'] ?? null );
		$revision = $input['vwv_revision'] ?? null;
		$nonce    = $input['_vwv_nonce'] ?? null;
		if ( is_wp_error( $file ) || ! is_string( $revision ) || ! preg_match( '/^[a-f0-9]{64}$/D', $revision ) || ! is_string( $nonce ) ) {
			return self::vwv_error( 'input' );
		}
		$actor = self::vwv_actor( $file );
		if ( is_wp_error( $actor ) || ! wp_verify_nonce( $nonce, 'vwv_template_assignment_save_' . $file ) ) {
			return self::vwv_error( 'permission' );
		}
		$patch = self::vwv_patch( $input );
		if ( is_wp_error( $patch ) ) {
			return $patch;
		}
		if ( self::vwv_actor( $file ) !== $actor ) {
			return self::vwv_error( 'session' );
		}
		return VWV_Template_Runtime::vwv_assign( $file, $patch, $revision );
	}

	/**
	 * Checks a listed saved choice using the domain's actual owner/kind rules.
	 *
	 * @since 1.0.0
	 * @param array  $template Actual authorized Templates result.
	 * @param string $kind Fixed template surface.
	 * @param int    $owner Current file owner.
	 * @return bool Whether this exact saved choice can be offered.
	 */
	private static function vwv_eligible( array $template, $kind, $owner ) {
		$creator = (int) get_post_field( 'post_author', $template['id'] );
		return ( $template['definition']['kind'] ?? null ) === $kind && $creator > 0 && ( $creator === $owner || user_can( $creator, 'manage_vwv' ) );
	}

	/**
	 * Reads a bounded page and retains an authorized current off-page choice.
	 *
	 * @since 1.0.0
	 * @param string $kind Fixed template surface.
	 * @param mixed  $current Actual current configured reference or null.
	 * @param int    $owner Actual current file owner.
	 * @param int    $page Bounded saved-choice page.
	 * @return array|WP_Error At most 21 saved options and pagination.
	 */
	private static function vwv_options( $kind, $current, $owner, $page ) {
		$list = VWV_Templates::vwv_list( $kind, $page );
		if ( is_wp_error( $list ) ) {
			return $list;
		}
		$items = array();
		foreach ( $list['items'] as $template ) {
			if ( self::vwv_eligible( $template, $kind, $owner ) ) {
				$items[ $template['id'] ] = $template['title'];
			}
		}
		if ( is_int( $current ) && ! isset( $items[ $current ] ) ) {
			$template = VWV_Templates::vwv_get( $current );
			if ( ! is_wp_error( $template ) && self::vwv_eligible( $template, $kind, $owner ) ) {
				$items[ $current ] = $template['title'];
			}
		}
		return array(
			'items' => $items,
			'total' => $list['total'],
			'page'  => $list['page'],
			'pages' => $list['pages'],
		);
	}

	/**
	 * Builds the private feedback key for this exact native actor/session/file.
	 *
	 * @since 1.0.0
	 * @param array $actor Actual current server-side identity binding.
	 * @return string Bounded transient key without raw session bytes.
	 */
	private static function vwv_feedback_key( array $actor ) {
		return 'vwv_template_choices_' . hash( 'sha256', wp_json_encode( $actor ) );
	}

	/**
	 * Allows only the markup actually emitted by this panel.
	 *
	 * @since 1.0.0
	 * @return array Native KSES tag/attribute rules.
	 */
	public static function vwv_allowed_html() {
		return array(
			'section' => array( 'class' => true ),
			'h2'      => array(),
			'p'       => array(
				'class' => true,
				'role'  => true,
			),
			'div'     => array( 'class' => true ),
			'form'    => array(
				'method' => true,
				'action' => true,
			),
			'input'   => array(
				'type'  => true,
				'name'  => true,
				'value' => true,
			),
			'label'   => array( 'for' => true ),
			'select'  => array(
				'id'               => true,
				'name'             => true,
				'class'            => true,
				'aria-describedby' => true,
			),
			'option'  => array(
				'value'    => true,
				'selected' => true,
				'disabled' => true,
			),
			'button'  => array(
				'type'  => true,
				'class' => true,
			),
			'a'       => array(
				'href'  => true,
				'class' => true,
			),
			'ul'      => array(),
			'li'      => array(),
		);
	}

	/**
	 * Renders current choices without mutating a file, template or draft.
	 *
	 * @since 1.0.0
	 * @param int $file Exact current file editor identifier.
	 * @return void
	 */
	private static function vwv_content( $file ) {
		$actor = self::vwv_actor( $file );
		if ( is_wp_error( $actor ) ) {
			return;
		}
		$config = VWV_Template_Runtime::vwv_configuration( $file );
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $config ) || is_wp_error( $record ) ) {
			echo '<section class="vwv-panel"><h2>' . esc_html__( 'Template choices', 'vaultweave' ) . '</h2><p>' . esc_html__( 'The current template choices are unavailable. Reopen the file before saving.', 'vaultweave' ) . '</p></section>';
			return;
		}
		$page = 1;
		if ( isset( $_GET['_vwv_template_page_nonce'] ) && is_string( $_GET['_vwv_template_page_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_vwv_template_page_nonce'] ) ), 'vwv_template_choices_' . $file ) ) {
			$page = isset( $_GET['vwv_template_page'] ) && is_string( $_GET['vwv_template_page'] ) ? self::vwv_id( sanitize_text_field( wp_unslash( $_GET['vwv_template_page'] ) ) ) : 1;
		}
		$page    = is_wp_error( $page ) || $page > 25 ? 1 : $page;
		$options = array();
		foreach ( self::vwv_kinds() as $kind => $label ) {
			$options[ $kind ] = self::vwv_options( $kind, $config['references'][ $kind ] ?? null, $record['owner'], $page );
			if ( is_wp_error( $options[ $kind ] ) ) {
				echo '<section class="vwv-panel"><h2>' . esc_html__( 'Template choices', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Saved templates could not be listed. Manage templates, then reopen this file.', 'vaultweave' ) . '</p></section>';
				return;
			}
		}
		if ( self::vwv_actor( $file ) !== $actor || VWV_Template_Runtime::vwv_configuration( $file ) !== $config ) {
			return;
		}
		$feedback = get_transient( self::vwv_feedback_key( $actor ) );
		echo '<section class="vwv-panel"><h2>' . esc_html__( 'Template choices', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Choose the presentation used for this file. Edit saved templates from Templates.', 'vaultweave' ) . '</p>';
		if ( is_array( $feedback ) && ( $feedback['actor'] ?? null ) === $actor && is_int( $feedback['expires'] ?? null ) && $feedback['expires'] > time() && is_bool( $feedback['error'] ?? null ) && is_string( $feedback['message'] ?? null ) ) {
			echo '<p class="vwv-form-status" role="status">' . esc_html( $feedback['message'] ) . '</p>';
			if ( $feedback['error'] && is_array( $feedback['draft'] ?? null ) && is_string( $feedback['revision'] ?? null ) && preg_match( '/^[a-f0-9]{64}$/D', $feedback['revision'] ) ) {
				echo '<p>' . esc_html__( 'Your unsaved choices are listed below for reference. The controls show the current saved choices.', 'vaultweave' ) . '</p><ul>';
				foreach ( self::vwv_kinds() as $kind => $label ) {
					$value = $feedback['draft'][ $kind ] ?? null;
					if ( null === $value || is_int( $value ) || 'builtin:' . $kind === $value ) {
						echo '<li>' . esc_html( $label ) . ': ' . esc_html( null === $value ? __( 'No explicit choice', 'vaultweave' ) : (string) $value ) . '</li>';
					}
				}
				echo '</ul>';
			}
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_template_assignment"><input type="hidden" name="vwv_id" value="' . esc_attr( (string) $file ) . '"><input type="hidden" name="vwv_revision" value="' . esc_attr( $config['revision'] ) . '"><input type="hidden" name="_vwv_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_template_assignment_save_' . $file ) ) . '">';
		foreach ( self::vwv_kinds() as $kind => $label ) {
			$current = $config['references'][ $kind ] ?? null;
			$id      = 'vwv-template-choice-' . $file . '-' . $kind;
			echo '<div class="vwv-field"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><select class="vwv-control" id="' . esc_attr( $id ) . '" name="vwv_template_' . esc_attr( $kind ) . '">';
			echo '<option value=""' . ( null === $current ? ' selected' : '' ) . '>' . esc_html__( 'No explicit choice', 'vaultweave' ) . '</option><option value="builtin:' . esc_attr( $kind ) . '"' . ( 'builtin:' . $kind === $current ? ' selected' : '' ) . '>' . esc_html__( 'Built-in template', 'vaultweave' ) . '</option>';
			if ( is_int( $current ) && ! isset( $options[ $kind ]['items'][ $current ] ) ) {
				echo '<option disabled selected value="' . esc_attr( (string) $current ) . '">' . esc_html__( 'Current choice unavailable: choose a replacement or clear it', 'vaultweave' ) . '</option>';
			}
			foreach ( $options[ $kind ]['items'] as $reference => $title ) {
				echo '<option value="' . esc_attr( (string) $reference ) . '"' . ( $reference === $current ? ' selected' : '' ) . '>' . esc_html( $title ) . '</option>';
			}
			echo '</select></div>';
			if ( $options[ $kind ]['total'] > 20 ) {
				echo '<p class="vwv-help">' . esc_html__( 'Showing up to 20 saved templates from this page and your current authorized choice. Save changes before switching saved-choice pages.', 'vaultweave' ) . '</p>';
			}
		}
		$pages = max( array_column( $options, 'pages' ) );
		if ( $pages > 1 ) {
			echo '<p class="vwv-help">' . esc_html__( 'Saved-choice pages:', 'vaultweave' );
			for ( $number = 1; $number <= $pages; ++$number ) {
				echo ' <a href="' . esc_url(
					VWV_Admin::vwv_url(
						'files',
						array(
							'vwv_id'                   => $file,
							'vwv_template_page'        => $number,
							'_vwv_template_page_nonce' => wp_create_nonce( 'vwv_template_choices_' . $file ),
						)
					)
				) . '">' . esc_html( (string) $number ) . '</a>';
			}
			echo '</p>';
		}
		echo '<p class="vwv-help">' . esc_html__( 'No explicit email choice keeps plain-text notifications. Selecting the built-in or a saved email template explicitly enables that HTML presentation. Other absent choices use their built-in presentation.', 'vaultweave' ) . '</p><div class="vwv-form-actions"><button type="submit" class="vwv-button vwv-button-primary">' . esc_html__( 'Save template choices', 'vaultweave' ) . '</button><a class="vwv-button" href="' . esc_url( VWV_Admin::vwv_url( 'templates' ) ) . '">' . esc_html__( 'Manage templates', 'vaultweave' ) . '</a></div></form></section>';
	}

	/**
	 * Outputs the authorized panel through its exact native KSES allowlist.
	 *
	 * @since 1.0.0
	 * @param int $file Exact current file editor identifier.
	 * @return void
	 */
	public static function vwv_panel( $file ) {
		ob_start();
		self::vwv_content( $file );
		$content = ob_get_clean();
		echo wp_kses( $content, self::vwv_allowed_html() );
	}

	/**
	 * Handles authenticated native POST and returns only to the exact file editor.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
			wp_die( esc_html__( 'Submit the current template form to save choices.', 'vaultweave' ), '', array( 'response' => 405 ) );
		}
		$file = isset( $_POST['vwv_id'] ) && is_string( $_POST['vwv_id'] ) ? self::vwv_id( sanitize_text_field( wp_unslash( $_POST['vwv_id'] ) ) ) : self::vwv_error( 'file' );
		if ( is_wp_error( $file ) || is_wp_error( self::vwv_actor( $file ) ) ) {
			wp_die( esc_html__( 'Reopen this file with an authorized account.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		if ( ! isset( $_POST['_vwv_nonce'] ) || ! is_string( $_POST['_vwv_nonce'] ) || strlen( sanitize_text_field( wp_unslash( $_POST['_vwv_nonce'] ) ) ) > 64 ) {
			wp_die( esc_html__( 'Reopen the current template form.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'vwv_template_assignment_save_' . $file, '_vwv_nonce' );
		$input  = map_deep( wp_unslash( $_POST ), 'sanitize_text_field' );
		$actor  = self::vwv_actor( $file );
		$result = self::vwv_submit( $input );
		if ( is_wp_error( $actor ) || self::vwv_actor( $file ) !== $actor ) {
			wp_die( esc_html__( 'Your session changed. Reopen the file before saving again.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$draft = self::vwv_patch( $input );
		set_transient(
			self::vwv_feedback_key( $actor ),
			array(
				'actor'    => $actor,
				'expires'  => time() + 120,
				'error'    => is_wp_error( $result ),
				'message'  => is_wp_error( $result ) ? $result->get_error_message() : __( 'Template choices saved.', 'vaultweave' ),
				'draft'    => is_wp_error( $draft ) ? null : $draft,
				'revision' => is_string( $input['vwv_revision'] ?? null ) ? $input['vwv_revision'] : '',
			),
			120
		);
		wp_safe_redirect( VWV_Admin::vwv_url( 'files', array( 'vwv_id' => $file ) ) );
		exit;
	}
}
