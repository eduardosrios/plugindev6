<?php
/**
 * Native controls for existing file notifications and document reviews.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes existing domains without owning mail, preferences or access rules.
 *
 * @since 1.0.0
 */
final class VWV_Notice_UI {

	/**
	 * Exact current request's externally associated settings form.
	 *
	 * @var array
	 */
	private static $vwv_form = array();

	/**
	 * Registers existing extension points and one authenticated native route.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'vwv_admin_notifications', array( __CLASS__, 'vwv_settings' ) );
		add_action( 'admin_footer', array( __CLASS__, 'vwv_settings_form' ) );
		add_action( 'vwv_admin_file_library', array( __CLASS__, 'vwv_review' ) );
		add_action( 'admin_post_vwv_notice_settings', array( __CLASS__, 'vwv_handle' ) );
	}

	/**
	 * Returns a safe local error.
	 *
	 * @since 1.0.0
	 * @param string $reason Exact failure category.
	 * @return WP_Error Safe action failure.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_notice_ui_' . $reason, __( 'These notification settings were not saved. Reload the current form and check its fields and your permissions.', 'vaultweave' ) );
	}

	/**
	 * Requires an actual native account, cookie session and management capability.
	 *
	 * @since 1.0.0
	 * @param bool $manager Whether only global managers qualify.
	 * @return int|WP_Error Actual current account.
	 */
	private static function vwv_actor( $manager = true ) {
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		if ( ! is_int( $actor ) || $actor < 1 || ! get_userdata( $actor ) || ! is_string( $session ) || '' === $session || ( ! current_user_can( 'manage_vwv' ) && ( $manager || ! current_user_can( 'manage_own_vwv' ) ) ) ) {
			return self::vwv_error( 'permission' );
		}
		return $actor;
	}

	/**
	 * Resolves a managed file without treating metadata visibility as ownership.
	 *
	 * @since 1.0.0
	 * @param int $file Actual file ID.
	 * @return array|WP_Error Current internal record.
	 */
	private static function vwv_file( $file ) {
		$actor = self::vwv_actor( false );
		if ( is_wp_error( $actor ) || ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'permission' );
		}
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && $record['owner'] !== $actor ) ) {
			return self::vwv_error( 'permission' );
		}
		return $record;
	}

	/**
	 * Parses strict positive decimal native IDs without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Exact submitted scalar.
	 * @return int|WP_Error Positive native ID.
	 */
	private static function vwv_id( $value ) {
		if ( ! is_string( $value ) || ! preg_match( '/^[1-9][0-9]{0,18}$/D', $value ) || strlen( $value ) > strlen( (string) PHP_INT_MAX ) || ( strlen( $value ) === strlen( (string) PHP_INT_MAX ) && strcmp( $value, (string) PHP_INT_MAX ) > 0 ) ) {
			return self::vwv_error( 'input' );
		}
		return (int) $value;
	}

	/**
	 * Parses a bounded exact comma-separated selector list.
	 *
	 * @since 1.0.0
	 * @param mixed $value Exact scalar text.
	 * @param bool  $roles Whether these are role slugs rather than native IDs.
	 * @return array|WP_Error Typed unique list.
	 */
	private static function vwv_list( $value, $roles = false ) {
		if ( ! is_string( $value ) || strlen( $value ) > 6500 ) {
			return self::vwv_error( 'input' );
		}
		if ( '' === trim( $value ) ) {
			return array();
		}
		$parts = array_map( 'trim', explode( ',', $value ) );
		if ( count( $parts ) > 100 ) {
			return self::vwv_error( 'capacity' );
		}
		$result = array();
		foreach ( $parts as $part ) {
			$parsed = $roles ? $part : self::vwv_id( $part );
			if ( is_wp_error( $parsed ) || ( $roles && ! preg_match( '/^[a-z0-9_-]{1,64}$/D', $part ) ) || in_array( $parsed, $result, true ) ) {
				return self::vwv_error( 'input' );
			}
			$result[] = $parsed;
		}
		return $result;
	}

	/**
	 * Parses exact native rule controls without silently removing saved rows.
	 *
	 * @since 1.0.0
	 * @param mixed $rows Submitted native form rows.
	 * @param array $configuration Exact current domain configuration.
	 * @return array|WP_Error Strict domain rules.
	 */
	private static function vwv_rules( $rows, array $configuration ) {
		$expected = min( 20, count( $configuration['rules'] ) + 1 );
		if ( ! is_array( $rows ) || ! array_is_list( $rows ) || count( $rows ) !== $expected ) {
			return self::vwv_error( 'input' );
		}
		$result = array();
		foreach ( $rows as $index => $row ) {
			if ( ! is_array( $row ) || array_diff( array_keys( $row ), array( 'kinds', 'files', 'categories', 'users', 'roles', 'owner', 'remove' ) ) || ! in_array( $row['owner'] ?? null, array( '0', '1' ), true ) || ! in_array( $row['remove'] ?? null, array( '0', '1' ), true ) ) {
				return self::vwv_error( 'input' );
			}
			if ( '1' === $row['remove'] ) {
				if ( ! isset( $configuration['rules'][ $index ] ) ) {
					return self::vwv_error( 'input' );
				}
				continue;
			}
			$rule = array( 'kinds' => $row['kinds'] ?? array() );
			if ( ! is_array( $rule['kinds'] ) || ! array_is_list( $rule['kinds'] ) || count( $rule['kinds'] ) > 5 ) {
				return self::vwv_error( 'input' );
			}
			foreach ( array( 'files', 'categories', 'users', 'roles' ) as $key ) {
				$rule[ $key ] = self::vwv_list( $row[ $key ] ?? null, 'roles' === $key );
				if ( is_wp_error( $rule[ $key ] ) ) {
					return $rule[ $key ];
				}
			}
			$rule['owner'] = '1' === $row['owner'];
			if ( ! isset( $configuration['rules'][ $index ] ) && ! $rule['kinds'] && ! $rule['files'] && ! $rule['categories'] && ! $rule['users'] && ! $rule['roles'] && ! $rule['owner'] ) {
				continue;
			}
			$result[] = $rule;
		}
		return $result;
	}

	/**
	 * Renders a uniquely labeled native input with explicit form ownership.
	 *
	 * @since 1.0.0
	 * @param string $form Exact owning form ID.
	 * @param string $name Exact field name.
	 * @param string $label Visible translated label.
	 * @param string $value Current safe value.
	 * @param string $type Native input type.
	 * @param string $help Translated explanation.
	 * @return void
	 */
	private static function vwv_field( $form, $name, $label, $value, $type = 'text', $help = '' ) {
		$id = wp_unique_id( 'vwv-notice-' );
		echo '<div class="vwv-field"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><div class="vwv-control"><input form="' . esc_attr( $form ) . '" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '" aria-describedby="' . esc_attr( $id . '-help' ) . '"><p class="vwv-help" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( $help ) . '</p></div></div>';
	}

	/**
	 * Renders an explicit boolean with a safe submitted off value.
	 *
	 * @since 1.0.0
	 * @param string $form Owning native form.
	 * @param string $name Exact control name.
	 * @param string $label Visible translated label.
	 * @param bool   $value Current boolean.
	 * @return void
	 */
	private static function vwv_checkbox( $form, $name, $label, $value ) {
		$id = wp_unique_id( 'vwv-notice-' );
		echo '<div class="vwv-field"><input type="hidden" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name ) . '" value="0"><label for="' . esc_attr( $id ) . '"><input type="checkbox" id="' . esc_attr( $id ) . '" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name ) . '" value="1"' . checked( $value, true, false ) . '> ' . esc_html( $label ) . '</label></div>';
	}

	/**
	 * Renders settings controls without introducing a nested native form.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_settings() {
		if ( self::$vwv_form || is_wp_error( self::vwv_actor() ) || ! str_ends_with( get_current_screen()->id ?? '', '_page_vwv-advanced' ) ) {
			return;
		}
		$config = VWV_Notifications::vwv_notice_configuration();
		if ( is_wp_error( $config ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html( $config->get_error_message() ) . '</p>';
			return;
		}
		$form           = wp_unique_id( 'vwv-notice-settings-' );
		self::$vwv_form = array(
			'id'       => $form,
			'actor'    => get_current_user_id(),
			'session'  => wp_get_session_token(),
			'revision' => $config['revision'],
		);
		echo '<h5>' . esc_html__( 'File notifications', 'vaultweave' ) . '</h5><p>' . esc_html__( 'Use Save file notifications for these choices. Save Changes applies general settings only. Saving does not send messages or subscribe readers.', 'vaultweave' ) . '</p>';
		self::vwv_checkbox( $form, 'vwv_enabled', __( 'Email file notifications', 'vaultweave' ), $config['enabled'] );
		echo '<p>' . esc_html__( 'Off stops notice emails. Reader notices, publication markers, subscriptions and document review reminders remain independent. Recipient rules add to an event’s existing selected users, roles or owner; they never grant file access.', 'vaultweave' ) . '</p>';
		$setup = VWV_Workflows::vwv_notice_setup();
		if ( is_wp_error( $setup ) || ! $setup['privacy'] ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html( is_wp_error( $setup ) ? $setup->get_error_message() : $setup['reason'] ) . '</p>';
		}
		if ( is_wp_error( $setup ) || ! $setup['capture'] ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'File event collection is unavailable. Saving email choices does not activate it.', 'vaultweave' ) . '</p>';
		}
		if ( ! VWV_Store::vwv_settings()['logging_enabled'] ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'Activity logging is off. Download notifications are unavailable without genuine collected download events.', 'vaultweave' ) . '</p>';
		}
		echo '<p>' . esc_html__( 'Messages use WordPress mail. Background delivery is unverified on this screen, and transport acceptance does not confirm inbox delivery. Deleted-file notifications contain no removed title.', 'vaultweave' ) . '</p>';
		$rules = $config['rules'];
		if ( count( $rules ) < 20 ) {
			$rules[] = array(
				'kinds'      => array(),
				'files'      => array(),
				'categories' => array(),
				'users'      => array(),
				'roles'      => array(),
				'owner'      => false,
			);
		}
		foreach ( $rules as $index => $rule ) {
			self::vwv_rule( $form, $index, $rule, isset( $config['rules'][ $index ] ) );
		}
		echo '<p>' . esc_html__( 'Up to 20 rules; up to 100 unique values in each selector. Empty file/category lists add no restriction. Both nonempty scopes must match. Save a new rule to reveal the next blank row.', 'vaultweave' ) . '</p><button class="vwv-button" type="submit" form="' . esc_attr( $form ) . '">' . esc_html__( 'Save file notifications', 'vaultweave' ) . '</button>';
	}

	/**
	 * Renders one actual ordered recipient rule.
	 *
	 * @since 1.0.0
	 * @param string $form Exact native form.
	 * @param int    $index Ordered rule offset.
	 * @param array  $rule Exact existing rule.
	 * @param bool   $saved Whether explicit removal is available.
	 * @return void
	 */
	private static function vwv_rule( $form, $index, array $rule, $saved ) {
		$name = 'vwv_rules[' . $index . ']';
		/* translators: %d: Ordered recipient rule number. */
		echo '<fieldset><legend>' . esc_html( $saved ? sprintf( __( 'Rule %d', 'vaultweave' ), $index + 1 ) : __( 'Add a rule (optional)', 'vaultweave' ) ) . '</legend>';
		foreach ( array(
			'assignment' => __( 'Assignment', 'vaultweave' ),
			'upload'     => __( 'Upload', 'vaultweave' ),
			'edit'       => __( 'Edit', 'vaultweave' ),
			'delete'     => __( 'Delete', 'vaultweave' ),
			'download'   => __( 'Download', 'vaultweave' ),
		) as $kind => $label ) {
			$id = wp_unique_id( 'vwv-notice-event-' );
			echo '<label for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name . '[kinds][]' ) . '" value="' . esc_attr( $kind ) . '"' . checked( in_array( $kind, $rule['kinds'], true ), true, false ) . '> ' . esc_html( $label ) . '</label> ';
		}
		foreach ( array(
			'files'      => __( 'File IDs', 'vaultweave' ),
			'categories' => __( 'Category IDs', 'vaultweave' ),
			'users'      => __( 'User IDs', 'vaultweave' ),
			'roles'      => __( 'Roles', 'vaultweave' ),
		) as $key => $label ) {
			self::vwv_field( $form, $name . '[' . $key . ']', $label, implode( ', ', $rule[ $key ] ), 'text', __( 'Comma-separated native IDs or role slugs. At least one event and a user, role or owner recipient are required for a rule.', 'vaultweave' ) );
		}
		self::vwv_checkbox( $form, $name . '[owner]', __( 'Include file owner', 'vaultweave' ), $rule['owner'] );
		if ( $saved ) {
			self::vwv_checkbox( $form, $name . '[remove]', __( 'Remove this rule', 'vaultweave' ), false );
		} else {
			echo '<input type="hidden" form="' . esc_attr( $form ) . '" name="' . esc_attr( $name . '[remove]' ) . '" value="0">';
		}
		echo '</fieldset>';
	}

	/**
	 * Emits only the external native form after the existing settings form closes.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_settings_form() {
		$form           = self::$vwv_form;
		self::$vwv_form = array();
		if ( ! $form || is_wp_error( self::vwv_actor() ) || ! str_ends_with( get_current_screen()->id ?? '', '_page_vwv-advanced' ) || get_current_user_id() !== $form['actor'] || wp_get_session_token() !== $form['session'] ) {
			return;
		}
		echo '<form id="' . esc_attr( $form['id'] ) . '" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		self::vwv_hidden( 'configure', $form['revision'], 0 );
		echo '</form>';
	}

	/**
	 * Renders hidden authority supplements without duplicate input IDs.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact allowlisted operation.
	 * @param string $revision Current expected revision.
	 * @param int    $file Actual file or zero for global settings.
	 * @return void
	 */
	private static function vwv_hidden( $operation, $revision, $file ) {
		$nonce = 'configure' === $operation ? 'vwv_notice_configure_' . $revision : 'vwv_review_save_' . $file . '_' . hash( 'sha256', $revision );
		foreach ( array(
			'action'        => 'vwv_notice_settings',
			'vwv_operation' => $operation,
			'vwv_revision'  => $revision,
			'vwv_id'        => (string) $file,
			'_vwv_nonce'    => wp_create_nonce( $nonce ),
		) as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
	}

	/**
	 * Renders the current authorized document assignment, separate from approval.
	 *
	 * @since 1.0.0
	 * @param int $file Actual native editor file.
	 * @return void
	 */
	public static function vwv_review( $file ) {
		$record = self::vwv_file( $file );
		if ( is_wp_error( $record ) ) {
			return;
		}
		$review   = $record['review'] ?? array();
		$revision = $review['revision'] ?? '';
		if ( ! is_array( $review ) || ! is_string( $revision ) || ( $review && ( ! preg_match( '/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $revision ) || ! is_string( $review['date'] ?? null ) || ! is_int( $review['reviewer'] ?? null ) || ! is_bool( $review['enabled'] ?? null ) ) ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved document review needs repair before editing.', 'vaultweave' ) . '</p>';
			return;
		}
		$form  = wp_unique_id( 'vwv-review-' );
		$owner = get_userdata( $record['owner'] );
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Document review', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Review reminders do not change publication or access expiry. They notify the current owner and assigned reviewer, with duplicate recipients removed. File access still requires every current rule.', 'vaultweave' ) . '</p><p>' . esc_html__( 'Current owner:', 'vaultweave' ) . ' ' . esc_html( $owner ? $owner->display_name . ' (' . $record['owner'] . ')' : __( 'Unavailable account', 'vaultweave' ) ) . '</p><form id="' . esc_attr( $form ) . '" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		self::vwv_hidden( 'review', $revision, $file );
		self::vwv_field( $form, 'vwv_review_date', __( 'Review date', 'vaultweave' ), $review['date'] ?? '', 'date', __( 'Choose a real date to create an assignment. Due dates use the WordPress site date and are separate from access expiry.', 'vaultweave' ) );
		self::vwv_field( $form, 'vwv_reviewer', __( 'Reviewer user ID', 'vaultweave' ), (string) ( $review['reviewer'] ?? $record['owner'] ), 'text', __( 'Choose an existing account. The current owner also receives due reminders.', 'vaultweave' ) );
		$reviewer = get_userdata( $review['reviewer'] ?? $record['owner'] );
		echo '<p>' . esc_html__( 'Selected reviewer:', 'vaultweave' ) . ' ' . esc_html( $reviewer ? $reviewer->display_name . ' (' . $reviewer->ID . ')' : __( 'Unavailable account', 'vaultweave' ) ) . '</p>';
		self::vwv_checkbox( $form, 'vwv_review_enabled', __( 'Email review reminder', 'vaultweave' ), $review['enabled'] ?? false );
		echo '<p>' . esc_html__( 'Off preserves the saved date and reviewer but stops future reminders. Saving sends no message; due reminders use background processing independently of File notifications.', 'vaultweave' ) . '</p><button class="vwv-button" type="submit">' . esc_html__( 'Save document review', 'vaultweave' ) . '</button></form></section>';
	}

	/**
	 * Executes a strictly typed current native request, never a browser proof.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact configure or review action.
	 * @param array  $input Native unslashed form fields.
	 * @return array|WP_Error Genuine saved domain outcome.
	 */
	public static function vwv_submit( $operation, array $input ) {
		if ( ( isset( $input['action'] ) && 'vwv_notice_settings' !== $input['action'] ) || ( isset( $input['vwv_operation'] ) && $input['vwv_operation'] !== $operation ) || ! in_array( $operation, array( 'configure', 'review' ), true ) || is_wp_error( self::vwv_actor( 'configure' === $operation ) ) || ! is_string( $input['vwv_revision'] ?? null ) || ! is_string( $input['_vwv_nonce'] ?? null ) ) {
			return self::vwv_error( 'permission' );
		}
		$revision = $input['vwv_revision'];
		if ( 'configure' === $operation ) {
			if ( array_diff( array_keys( $input ), array( 'action', 'vwv_operation', 'vwv_id', 'vwv_revision', '_vwv_nonce', 'vwv_enabled', 'vwv_rules' ) ) || ! preg_match( '/^[a-f0-9]{64}$/D', $revision ) || ! wp_verify_nonce( $input['_vwv_nonce'], 'vwv_notice_configure_' . $revision ) || ! in_array( $input['vwv_enabled'] ?? null, array( '0', '1' ), true ) ) {
				return self::vwv_error( 'input' );
			}
			$config = VWV_Notifications::vwv_notice_configuration();
			if ( is_wp_error( $config ) || $config['revision'] !== $revision ) {
				return self::vwv_error( 'changed' );
			}
			$rules = self::vwv_rules( $input['vwv_rules'] ?? null, $config );
			return is_wp_error( $rules ) ? $rules : VWV_Notifications::vwv_configure_notices(
				array(
					'enabled' => '1' === $input['vwv_enabled'],
					'rules'   => $rules,
				),
				$revision
			);
		}
		$file = self::vwv_id( $input['vwv_id'] ?? null );
		if ( array_diff( array_keys( $input ), array( 'action', 'vwv_operation', 'vwv_id', 'vwv_revision', '_vwv_nonce', 'vwv_review_date', 'vwv_reviewer', 'vwv_review_enabled' ) ) || is_wp_error( $file ) || is_wp_error( self::vwv_file( $file ) ) || ! wp_verify_nonce( $input['_vwv_nonce'], 'vwv_review_save_' . $file . '_' . hash( 'sha256', $revision ) ) || ! is_string( $input['vwv_review_date'] ?? null ) || ! in_array( $input['vwv_review_enabled'] ?? null, array( '0', '1' ), true ) ) {
			return self::vwv_error( 'input' );
		}
		$reviewer = self::vwv_id( $input['vwv_reviewer'] ?? null );
		return is_wp_error( $reviewer ) ? $reviewer : VWV_Documents::vwv_save_review(
			$file,
			array(
				'date'     => $input['vwv_review_date'],
				'reviewer' => $reviewer,
				'enabled'  => '1' === $input['vwv_review_enabled'],
			),
			get_current_user_id(),
			$revision
		);
	}

	/**
	 * Handles only authenticated native POST and redirects to fixed local screens.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
			wp_die( esc_html__( 'Submit the current notification form to save changes.', 'vaultweave' ), '', array( 'response' => 405 ) );
		}
		$operation = isset( $_POST['vwv_operation'] ) && is_string( $_POST['vwv_operation'] ) ? sanitize_key( wp_unslash( $_POST['vwv_operation'] ) ) : '';
		$revision  = isset( $_POST['vwv_revision'] ) && is_string( $_POST['vwv_revision'] ) ? sanitize_text_field( wp_unslash( $_POST['vwv_revision'] ) ) : '';
		$file      = isset( $_POST['vwv_id'] ) && is_string( $_POST['vwv_id'] ) ? self::vwv_id( sanitize_text_field( wp_unslash( $_POST['vwv_id'] ) ) ) : self::vwv_error( 'input' );
		if ( ! in_array( $operation, array( 'configure', 'review' ), true ) || ( 'review' === $operation && is_wp_error( $file ) ) ) {
			wp_die( esc_html__( 'Reopen the current notification form.', 'vaultweave' ), '', array( 'response' => 400 ) );
		}
		$nonce = 'configure' === $operation ? 'vwv_notice_configure_' . $revision : 'vwv_review_save_' . $file . '_' . hash( 'sha256', $revision );
		check_admin_referer( $nonce, '_vwv_nonce' );
		$input     = map_deep( wp_unslash( $_POST ), 'sanitize_text_field' );
		$operation = is_string( $input['vwv_operation'] ?? null ) ? $input['vwv_operation'] : '';
		$result    = self::vwv_submit( $operation, $input );
		if ( is_wp_error( self::vwv_actor( 'configure' === $operation ) ) ) {
			wp_die( esc_html__( 'Sign in with an authorized account and reopen this form.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		set_transient(
			'vwv_feedback_' . get_current_user_id(),
			array(
				'type'    => is_wp_error( $result ) ? 'error' : 'success',
				'message' => is_wp_error( $result ) ? $result->get_error_message() : ( 'review' === $operation ? __( 'Document review saved. No message was sent by this action.', 'vaultweave' ) : __( 'File notifications saved. No message was sent by this action.', 'vaultweave' ) ),
			),
			2 * MINUTE_IN_SECONDS
		);
		$args = array( 'page' => 'configure' === $operation ? 'vwv-advanced' : 'vwv-files' );
		$file = self::vwv_id( $input['vwv_id'] ?? null );
		if ( 'review' === $operation && ! is_wp_error( $file ) && ! is_wp_error( self::vwv_file( $file ) ) ) {
			$args['vwv_id'] = $file;
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) . ( 'configure' === $operation ? '#vwv-panel-notifications' : '' ) );
		exit;
	}
}
