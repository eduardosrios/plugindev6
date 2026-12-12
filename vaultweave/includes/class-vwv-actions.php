<?php
/**
 * Authenticated, typed administration action boundary.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Connects actual customer forms to the shared domain services.
 *
 * @since 1.0.0
 */
final class VWV_Actions {

	/**
	 * Manager operations for one selected local document index job.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VWV_DOCUMENT_INDEX_OPERATIONS = array( 'queue_document_index', 'run_document_index' );

	/**
	 * Manager-only category and folder operations.
	 *
	 * @var array
	 */
	private const VWV_ORGANIZATION_OPERATIONS = array( 'create_library_term', 'move_library_term', 'save_file_organization' );

	/**
	 * Registers authenticated entry points and one-time feedback consumption.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'admin_post_vwv_action', array( __CLASS__, 'vwv_handle' ) );
		add_filter( 'vwv_admin_feedback', array( __CLASS__, 'vwv_feedback' ), 10, 2 );
	}

	/**
	 * Consumes feedback only for its actual authenticated recipient.
	 *
	 * @since 1.0.0
	 * @param mixed $feedback Previous filter value.
	 * @param int   $actor Recipient user ID.
	 * @return array Safe single-use feedback.
	 */
	public static function vwv_feedback( $feedback, $actor ) {
		if ( get_current_user_id() !== $actor || $actor < 1 ) {
			return array();
		}
		$link  = filter_input( INPUT_GET, 'vwv_link_feedback', FILTER_UNSAFE_RAW );
		$quota = filter_input( INPUT_GET, 'vwv_quota_feedback', FILTER_UNSAFE_RAW );
		if ( null !== $link && null !== $quota ) {
			return array();
		}
		$reference = $link ?? $quota;
		if ( null !== $reference ) {
			if ( ! is_string( $reference ) || ! wp_is_uuid( $reference, 4 ) ) {
				return array();
			}
			$purpose  = null === $link ? 'quota' : 'link';
			$key      = self::vwv_session_feedback_key( $purpose, $actor, $reference );
			$feedback = get_transient( $key );
			return is_array( $feedback ) && delete_transient( $key ) ? $feedback : array();
		}
		$feedback = get_transient( 'vwv_feedback_' . $actor );
		delete_transient( 'vwv_feedback_' . $actor );
		return is_array( $feedback ) ? $feedback : array();
	}

	/**
	 * Scopes private action feedback to its response and authenticated session.
	 *
	 * @since 1.0.0
	 * @param string $purpose Server-selected feedback purpose.
	 * @param int    $actor Recipient user ID.
	 * @param string $reference Exact response reference.
	 * @return string Private transient key.
	 */
	private static function vwv_session_feedback_key( string $purpose, int $actor, string $reference ): string {
		return 'vwv_' . $purpose . '_feedback_' . $actor . '_' . hash( 'sha256', wp_get_session_token() . ':' . $reference );
	}

	/**
	 * Reads one scalar POST field without accepting an array as text.
	 *
	 * @since 1.0.0
	 * @param string $key Expected input key.
	 * @return string Unslashed native POST text, not an authority or safe output.
	 */
	private static function vwv_text( $key ) {
		$value = filter_input( INPUT_POST, $key, FILTER_UNSAFE_RAW );
		return is_string( $value ) ? $value : '';
	}

	/**
	 * Parses a strict nonnegative integer without coercing malformed values.
	 *
	 * @since 1.0.0
	 * @param mixed $value Browser scalar.
	 * @return int|WP_Error Valid integer or error.
	 */
	public static function vwv_integer( $value ) {
		if ( is_int( $value ) && $value >= 0 ) {
			return $value;
		}
		if ( ! is_string( $value ) || ! preg_match( '/^(?:0|[1-9][0-9]*)$/D', $value ) ) {
			return new WP_Error( 'vwv_integer', __( 'Enter a nonnegative whole number.', 'vaultweave' ) );
		}
		$result = filter_var( $value, FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 0 ) ) );
		return false === $result ? new WP_Error( 'vwv_integer', __( 'The number is too large.', 'vaultweave' ) ) : $result;
	}

	/**
	 * Parses a UTC minute value without accepting calendar normalization.
	 *
	 * @since 1.0.0
	 * @param mixed $value UTC datetime-local input.
	 * @return int|WP_Error Unix time, zero for empty, or error.
	 */
	public static function vwv_time( $value ) {
		if ( '' === $value ) {
			return 0;
		}
		if ( ! is_string( $value ) ) {
			return new WP_Error( 'vwv_time', __( 'Enter a valid UTC date and time.', 'vaultweave' ) );
		}
		$format = 19 === strlen( $value ) ? 'Y-m-d\TH:i:s' : 'Y-m-d\TH:i';
		$date   = DateTimeImmutable::createFromFormat( '!' . $format, $value, new DateTimeZone( 'UTC' ) );
		return $date && $date->format( $format ) === $value ? $date->getTimestamp() : new WP_Error( 'vwv_time', __( 'Enter a valid UTC date and time.', 'vaultweave' ) );
	}

	/**
	 * Verifies actual management authority for one file.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @return array|WP_Error Internal record or denied error.
	 */
	private static function vwv_owned( $id ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot manage this file.', 'vaultweave' ) );
		}
		return $record;
	}

	/**
	 * Validates a form policy patch, preserving all absent fields.
	 *
	 * @since 1.0.0
	 * @param array $input Submitted plain values.
	 * @return array|WP_Error Typed patch.
	 */
	public static function vwv_policy_patch( array $input ) {
		$patch   = array();
		$allowed = array( 'audience', 'login_required', 'allow_bearer', 'visibility', 'users', 'roles', 'groups', 'verified_domains', 'ip_allow', 'ip_deny', 'starts', 'expires', 'referrers', 'allow_empty_referrer', 'terms', 'factor', 'form', 'delivery_rate' );
		foreach ( $input as $key => $value ) {
			if ( ! in_array( $key, $allowed, true ) || ! is_string( $value ) ) {
				return new WP_Error( 'vwv_policy_input', __( 'An access rule has an invalid field or value.', 'vaultweave' ) );
			}
			if ( in_array( $key, array( 'login_required', 'allow_bearer', 'allow_empty_referrer' ), true ) ) {
				if ( ! in_array( $value, array( '0', '1' ), true ) ) {
					return new WP_Error( 'vwv_switch', __( 'Choose an on or off value.', 'vaultweave' ) );
				}
				$value = '1' === $value;
			} elseif ( in_array( $key, array( 'starts', 'expires' ), true ) ) {
				$value = self::vwv_time( $value );
			} elseif ( 'delivery_rate' === $key ) {
				$value = self::vwv_integer( $value );
			} elseif ( in_array( $key, array( 'users', 'groups', 'roles', 'verified_domains', 'ip_allow', 'ip_deny', 'referrers' ), true ) ) {
				$value = array_values( array_filter( array_map( 'trim', preg_split( '/[,\r\n]+/', $value ) ), 'strlen' ) );
				if ( in_array( $key, array( 'users', 'groups' ), true ) ) {
					foreach ( $value as $index => $number ) {
						$value[ $index ] = self::vwv_integer( $number );
						if ( is_wp_error( $value[ $index ] ) || $value[ $index ] < 1 ) {
							return new WP_Error( 'vwv_identity', __( 'Choose positive user or group identifiers.', 'vaultweave' ) );
						}
					}
				}
			} else {
				$value = sanitize_text_field( $value );
			}
			if ( is_wp_error( $value ) ) {
				return $value;
			}
			$patch[ $key ] = $value;
		}
		return $patch;
	}

	/**
	 * Parses a canonical inherited access-rule scope without looking up state.
	 *
	 * @since 1.0.0
	 * @param string $value Submitted scope selector.
	 * @return array|WP_Error Scope name and numeric ID, or a validation error.
	 */
	public static function vwv_inherited_scope( string $value ) {
		if ( 'global' === $value ) {
			return array(
				'scope' => 'global',
				'id'    => 0,
			);
		}
		if ( preg_match( '/^(category|folder):([1-9][0-9]*)$/D', $value, $matches ) ) {
			$id = self::vwv_integer( $matches[2] );
			if ( ! is_wp_error( $id ) ) {
				return array(
					'scope' => $matches[1],
					'id'    => $id,
				);
			}
		}
		return new WP_Error( 'vwv_inherited_scope', __( 'Choose a valid global, category or folder access rule.', 'vaultweave' ) );
	}

	/**
	 * Converts only submitted recognized settings using their actual types.
	 *
	 * @since 1.0.0
	 * @param array $input Form values.
	 * @param bool  $form Whether browser string coercion is explicitly allowed.
	 * @return array|WP_Error Validated patch.
	 */
	public static function vwv_settings_patch( array $input, $form = true ) {
		$defaults = VWV_Store::vwv_settings_defaults();
		$patch    = array();
		foreach ( $input as $key => $value ) {
			if ( 'providers' === $key || ! array_key_exists( $key, $defaults ) ) {
				return new WP_Error( 'vwv_setting', __( 'The settings contain an unsupported field.', 'vaultweave' ) );
			}
			if ( $form ) {
				if ( ! is_string( $value ) ) {
					return new WP_Error( 'vwv_setting_type', __( 'The settings contain an invalid value.', 'vaultweave' ), array( 'field' => $key ) );
				}
				if ( is_bool( $defaults[ $key ] ) ) {
					if ( ! in_array( $value, array( '0', '1' ), true ) ) {
						return new WP_Error( 'vwv_switch', __( 'Choose an on or off value.', 'vaultweave' ), array( 'field' => $key ) );
					}
					$value = '1' === $value;
				} elseif ( is_int( $defaults[ $key ] ) ) {
					$value = self::vwv_integer( $value );
				} elseif ( is_array( $defaults[ $key ] ) ) {
					$value = array_values( array_filter( array_map( 'sanitize_key', preg_split( '/[,\r\n]+/', $value ) ) ) );
				} else {
					$value = sanitize_text_field( $value );
				}
			}
			if ( is_wp_error( $value ) || gettype( $defaults[ $key ] ) !== gettype( $value ) ) {
				return new WP_Error( 'vwv_setting_type', __( 'The settings contain an invalid typed value.', 'vaultweave' ), array( 'field' => $key ) );
			}
			$patch[ $key ] = $value;
		}
		$valid = VWV_Store::vwv_validate_settings( array_replace( $defaults, $patch ) );
		return is_wp_error( $valid ) ? $valid : $patch;
	}

	/**
	 * Validates the exact browser payload for editing the ordinary file allowance.
	 *
	 * @since 1.0.0
	 * @param mixed $input Raw PHP POST array, already free of WordPress-added slashes.
	 * @return array|WP_Error Validated action values or an input error.
	 */
	private static function vwv_file_allowance_input( $input ) {
		$fields = array( 'mode', 'bytes', 'period', 'concurrent', 'expected' );
		$error  = new WP_Error( 'vwv_file_allowance_input', __( 'Enter valid download allowance settings and try again.', 'vaultweave' ) );
		if ( ! is_array( $input ) || count( $fields ) !== count( $input ) || array_diff( array_keys( $input ), $fields ) ) {
			return $error;
		}
		foreach ( $input as $value ) {
			if ( ! is_string( $value ) ) {
				return $error;
			}
		}
		if ( ! in_array( $input['mode'], array( 'limit', 'inherit' ), true ) || ! preg_match( '/^[a-f0-9]{64}$/D', $input['expected'] ) ) {
			return $error;
		}
		foreach ( array( 'bytes', 'period', 'concurrent' ) as $field ) {
			$number = self::vwv_integer( $input[ $field ] );
			if ( is_wp_error( $number ) ) {
				return $number;
			}
			$input[ $field ] = $number;
		}
		if ( 'inherit' === $input['mode'] ) {
			return 0 === $input['bytes'] && 0 === $input['period'] && 0 === $input['concurrent'] ? $input : $error;
		}
		if ( $input['bytes'] > 0 && $input['period'] > 0 ) {
			return $input;
		}
		return 0 === $input['bytes'] && 0 === $input['period'] && $input['concurrent'] > 0 ? $input : $error;
	}

	/**
	 * Native manager operations that work on one ordinary download count.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VWV_DOWNLOAD_COUNT_OPERATIONS = array( 'save_file_download_quota', 'review_file_download_count_reset', 'reset_file_download_count' );

	/**
	 * Binds a count reset nonce to its exact file, target and observed counter.
	 *
	 * @since 1.0.0
	 * @param int    $file Protected file ID.
	 * @param string $scope Configured count scope.
	 * @param string $window Total, recurring or native password count.
	 * @param string $target Opaque counter identity or password reference.
	 * @param string $expected Exact reviewed counter fingerprint.
	 * @param int    $expires UTC confirmation deadline.
	 * @return string WordPress nonce action for the current browser session.
	 */
	public static function vwv_download_count_confirmation( int $file, string $scope, string $window, string $target, string $expected, int $expires ): string {
		return 'vwv_download_count_' . $file . '_' . hash( 'sha256', $scope . ':' . $window . ':' . $target . ':' . $expected . ':' . $expires );
	}

	/**
	 * Reads only the complete scalar payload for the selected count action.
	 *
	 * @since 1.0.0
	 * @param string $operation Allowlisted count operation.
	 * @param mixed  $input Native form payload.
	 * @return array|WP_Error Validated input or request error.
	 */
	private static function vwv_download_count_input( string $operation, mixed $input ): array|WP_Error {
		$fields = array(
			'save_file_download_quota'         => array( 'scope', 'window', 'mode', 'count', 'period', 'expected' ),
			'review_file_download_count_reset' => array( 'scope', 'window', 'subject' ),
			'reset_file_download_count'        => array( 'scope', 'window', 'target', 'expected', 'expires', 'confirmation' ),
		);
		$error  = new WP_Error( 'vwv_download_count_input', __( 'Review the download count settings and try again.', 'vaultweave' ) );
		if ( ! is_array( $input ) || count( $fields[ $operation ] ) !== count( $input ) || array_diff( array_keys( $input ), $fields[ $operation ] ) ) {
			return $error;
		}
		foreach ( $input as $value ) {
			if ( ! is_string( $value ) || 200 < strlen( $value ) || str_contains( $value, "\0" ) ) {
				return $error;
			}
		}
		$windows = array( 'total', 'period' );
		if ( 'save_file_download_quota' !== $operation && 'password' === $input['scope'] ) {
			$windows[] = 'password_uses';
		}
		if ( ! in_array( $input['scope'], array( 'file', 'user', 'role', 'ip', 'password' ), true ) || ! in_array( $input['window'], $windows, true ) ) {
			return $error;
		}
		if ( isset( $input['expected'] ) && 1 !== preg_match( '/^[a-f0-9]{64}$/D', $input['expected'] ) ) {
			return $error;
		}
		if ( 'reset_file_download_count' === $operation ) {
			$expires = self::vwv_integer( $input['expires'] );
			if ( is_wp_error( $expires ) || time() >= $expires ) {
				return new WP_Error( 'vwv_download_count_confirmation', __( 'Review the selected count again before resetting it.', 'vaultweave' ) );
			}
			$input['expires'] = $expires;
		}
		if ( 'save_file_download_quota' === $operation ) {
			$input['count']  = self::vwv_integer( $input['count'] );
			$input['period'] = self::vwv_integer( $input['period'] );
			if ( is_wp_error( $input['count'] ) || is_wp_error( $input['period'] ) || ! in_array( $input['mode'], array( 'set', 'remove' ), true ) ) {
				return $error;
			}
		}
		return $input;
	}

	/**
	 * Saves, reviews or resets an ordinary download count for one file.
	 *
	 * @since 1.0.0
	 * @param string $operation Allowlisted count operation.
	 * @param int    $file Protected file ID.
	 * @return array|WP_Error Domain result or request error.
	 */
	private static function vwv_download_count_dispatch( string $operation, int $file ): array|WP_Error {
		$input = self::vwv_download_count_input( $operation, filter_input( INPUT_POST, 'vwv_download_count', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY ) );
		if ( is_wp_error( $input ) ) {
			return $input;
		}
		$actor  = get_current_user_id();
		$scope  = $input['scope'];
		$window = $input['window'];
		switch ( $operation ) {
			case 'save_file_download_quota':
				return VWV_Policy::vwv_save_file_download_quota( $file, $actor, $scope, $window, $input['mode'], $input['count'], $input['period'], $input['expected'] );
			case 'review_file_download_count_reset':
				$state = VWV_Admission::vwv_read();
				return is_wp_error( $state ) ? $state : VWV_Policy::vwv_review_file_download_count_reset( $state, $file, $actor, $scope, $window, $input['subject'] );
			default:
				$action = self::vwv_download_count_confirmation( $file, $scope, $window, $input['target'], $input['expected'], $input['expires'] );
				if ( ! wp_verify_nonce( $input['confirmation'], $action ) ) {
					return new WP_Error( 'vwv_download_count_confirmation', __( 'Review the selected count again before resetting it.', 'vaultweave' ) );
				}
				return VWV_Policy::vwv_reset_file_download_count( $file, $actor, $scope, $window, $input['target'], $input['expected'] );
		}
	}

	/**
	 * Validates one native document field form before passing typed values to storage.
	 *
	 * @since 1.0.0
	 * @param mixed $input Native POST field group.
	 * @return array|WP_Error Typed field and editor state.
	 */
	private static function vwv_document_field_input( mixed $input ): array|WP_Error {
		$error = new WP_Error( 'vwv_document_field_input', __( 'Review the document field values and try again.', 'vaultweave' ) );
		$keys  = array( 'key', 'type', 'label', 'value', 'options', 'visible', 'expected' );
		if ( ! is_array( $input ) || count( $input ) !== count( $keys ) || array_diff( $keys, array_keys( $input ) ) || count( array_filter( $input, 'is_string' ) ) !== count( $keys ) ) {
			return $error;
		}
		if ( ! preg_match( '/^[a-z][a-z0-9_]{0,47}$/D', $input['key'] ) || ! in_array( $input['type'], array( 'text', 'number', 'boolean', 'date', 'choice' ), true ) || ! in_array( $input['visible'], array( '0', '1' ), true ) || ! preg_match( '/^(?:new|[a-f0-9]{64})$/D', $input['expected'] ) ) {
			return $error;
		}
		$type  = $input['type'];
		$value = 'text' === $type ? str_replace( array( "\r\n", "\r" ), "\n", $input['value'] ) : $input['value'];
		$field = array(
			'type'  => $type,
			'label' => $input['label'],
			'value' => $value,
		);
		if ( 'choice' === $type ) {
			if ( strlen( $input['options'] ) > 8100 ) {
				return $error;
			}
			$field['options'] = preg_split( '/\r\n|\r|\n/', $input['options'] );
		} elseif ( '' !== $input['options'] ) {
			return $error;
		}
		if ( 'number' === $type ) {
			$field['value'] = self::vwv_document_number( $value );
			if ( is_wp_error( $field['value'] ) ) {
				return $field['value'];
			}
		} elseif ( 'boolean' === $type ) {
			if ( ! in_array( $value, array( '0', '1' ), true ) ) {
				return $error;
			}
			$field['value'] = '1' === $value;
		}
		return array(
			'key'      => $input['key'],
			'field'    => $field,
			'visible'  => '1' === $input['visible'],
			'expected' => $input['expected'],
		);
	}

	/**
	 * Reads a finite signed number without converting an oversized integer to a float.
	 *
	 * @since 1.0.0
	 * @param string $input Exact submitted number.
	 * @return int|float|WP_Error Numeric value or an input error.
	 */
	private static function vwv_document_number( string $input ): int|float|WP_Error {
		$error = new WP_Error( 'vwv_field_number', __( 'Enter a finite numeric field value.', 'vaultweave' ) );
		if ( strlen( $input ) > 96 || ! preg_match( '/^-?(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE][+\-]?[0-9]+)?$/D', $input, $parts ) ) {
			return $error;
		}
		if ( ! strpbrk( $input, '.eE' ) ) {
			$integer = filter_var( $input, FILTER_VALIDATE_INT );
			return false === $integer ? $error : $integer;
		}
		$value = (float) $input;
		if ( ! is_finite( $value ) || ( 0.0 === $value && preg_match( '/[1-9]/', $parts[1] . ( $parts[2] ?? '' ) ) ) ) {
			return $error;
		}
		return $value;
	}

	/**
	 * Validates native organization fields for the current manager.
	 *
	 * @since 1.0.0
	 * @param string $operation Authorized organization action.
	 * @param int    $id Existing native term, existing file, or zero for creation.
	 * @return true|WP_Error Confirmed change or a private error.
	 */
	private static function vwv_organization_dispatch( string $operation, int $id ): true|WP_Error {
		$kind     = self::vwv_text( 'vwv_organization_kind' );
		$expected = self::vwv_text( 'vwv_organization_expected' );
		$error    = new WP_Error( 'vwv_organization', __( 'Choose valid category or folder settings.', 'vaultweave' ) );
		if ( 'save_file_organization' === $operation ) {
			$terms = filter_input( INPUT_POST, 'vwv_organization_terms', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
			if ( '1' !== self::vwv_text( 'vwv_organization_selection' ) || ( null !== $terms && ! is_array( $terms ) ) || count( $terms ?? array() ) > 100 ) {
				return $error;
			}
			$ids = array();
			foreach ( $terms ?? array() as $term ) {
				$value = self::vwv_integer( $term );
				if ( is_wp_error( $value ) || $value < 1 ) {
					return $error;
				}
				$ids[] = $value;
			}
			return VWV_Organization::vwv_assign( $id, $kind, $expected, $ids );
		}
		$create = 'create_library_term' === $operation;
		$parent = self::vwv_integer( self::vwv_text( 'vwv_organization_parent' ) );
		$old    = $create ? 0 : self::vwv_integer( $expected );
		if ( is_wp_error( $parent ) || is_wp_error( $old ) || ( $create ? 0 !== $id : $id < 1 ) ) {
			return $error;
		}
		return VWV_Organization::vwv_save_term( $kind, $id, $parent, $old, $create ? self::vwv_text( 'vwv_organization_name' ) : '' );
	}

	/**
	 * Manager actions that save a verification definition.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VWV_FACTOR_OPERATIONS = array( 'save_package_factor', 'save_file_factor' );

	/**
	 * Sends form requests through explicit authorization and operation dispatch.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$operation     = sanitize_key( self::vwv_text( 'vwv_operation' ) );
		$factor_action = in_array( $operation, self::VWV_FACTOR_OPERATIONS, true );
		$json          = in_array( $operation, array( 'revoke_link', 'enable_entitlement' ), true ) && 'json' === self::vwv_text( 'vwv_response' );
		$operations    = array( ...self::VWV_DOWNLOAD_COUNT_OPERATIONS, ...self::VWV_DOCUMENT_INDEX_OPERATIONS, ...self::VWV_ORGANIZATION_OPERATIONS, ...self::VWV_FACTOR_OPERATIONS, 'upload', 'save_file', 'save_document_field', 'create_native_form_requirement', 'create_email_requirement', 'save_terms', 'save_policy', 'rotate_file_password', 'save_file_allowance', 'save_inherited_policy', 'issue_link', 'bulk_issue_links', 'regenerate_link', 'edit_link', 'change_link_state', 'revoke_link', 'save_settings', 'integrity', 'rebuild_index', 'boundary_check', 'export_settings', 'import_settings', 'export_report', 'enable_entitlement', 'assign_entitlement', 'unassign_entitlement', 'replace_version', 'finish_version', 'rollback_version', 'checkout', 'release_checkout', 'save_summary', 'test_summary', 'retry_summary', 'retry_job', 'privacy_recover', 'privacy_restart', 'approve_upload' );
		if ( ! is_user_logged_in() || ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) && ! current_user_can( 'upload_vwv' ) ) || ! in_array( $operation, $operations, true ) || ! wp_verify_nonce( self::vwv_text( '_wpnonce' ), 'vwv_' . $operation ) ) {
			if ( $json ) {
				wp_send_json_error( array( 'message' => __( 'The operation was not authorized. Reload the form and try again.', 'vaultweave' ) ), 403 );
			}
			wp_die( esc_html__( 'The operation was not authorized. Reload the form and try again.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$global = array( ...self::VWV_DOWNLOAD_COUNT_OPERATIONS, ...self::VWV_DOCUMENT_INDEX_OPERATIONS, ...self::VWV_ORGANIZATION_OPERATIONS, 'save_settings', 'save_file_allowance', 'save_document_field', 'create_native_form_requirement', 'create_email_requirement', 'save_inherited_policy', 'boundary_check', 'export_settings', 'import_settings', 'export_report', 'enable_entitlement', 'save_summary', 'test_summary', 'retry_summary', 'privacy_recover', 'privacy_restart', 'approve_upload' );
		if ( in_array( $operation, $global, true ) && ! current_user_can( 'manage_vwv' ) ) {
			if ( $json ) {
				wp_send_json_error( array( 'message' => __( 'You cannot configure VaultWeave.', 'vaultweave' ) ), 403 );
			}
			wp_die( esc_html__( 'You cannot configure VaultWeave.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$id_input = self::vwv_text( 'queue_document_index' === $operation ? 'vwv_index_file' : 'vwv_id' );
		$id       = self::vwv_integer( '' === $id_input ? '0' : $id_input );
		$result   = is_wp_error( $id ) ? $id : self::vwv_dispatch( $operation, $id );
		if ( $json ) {
			if ( is_wp_error( $result ) ) {
				wp_send_json_error( array( 'message' => $result->get_error_message() ), 'vwv_forbidden' === $result->get_error_code() ? 403 : 400 );
			}
			$message = 'enable_entitlement' === $operation ? __( 'The connection setting was saved.', 'vaultweave' ) : __( 'The private link was revoked.', 'vaultweave' );
			wp_send_json_success( array( 'message' => $message ), 200 );
		}
		$feedback = array(
			'type'    => 'success',
			'message' => 'rotate_file_password' === $operation ? __( 'The file password was rotated.', 'vaultweave' ) : __( 'The operation completed.', 'vaultweave' ),
		);
		if ( is_wp_error( $result ) ) {
			$feedback = array(
				'type'    => 'error',
				'message' => $result->get_error_message(),
			);
			if ( 'save_settings' === $operation ) {
				$input                     = filter_input( INPUT_POST, 'vwv_settings', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
				$feedback['values']        = self::vwv_settings_draft( is_array( $input ) ? $input : array() );
				$data                      = $result->get_error_data();
				$feedback['setting_field'] = is_array( $data ) && is_string( $data['field'] ?? null ) ? $data['field'] : '';
			}
		} elseif ( 'integrity' === $operation ) {
			$feedback = $result;
		} elseif ( in_array( $operation, self::VWV_DOCUMENT_INDEX_OPERATIONS, true ) ) {
			$feedback['type']    = in_array( $result['status'], array( 'failed', 'uncertain' ), true ) ? 'error' : 'success';
			$feedback['message'] = __( 'See the current file index status below.', 'vaultweave' );
		} elseif ( in_array( $operation, self::VWV_ORGANIZATION_OPERATIONS, true ) ) {
			$feedback['message'] = __( 'The file organization was saved.', 'vaultweave' );
		} elseif ( 'create_native_form_requirement' === $operation ) {
			/* translators: %s: The new form requirement ID. */
			$feedback['message'] = sprintf( __( 'Native form requirement %s was created. Map it in Integrations, then save Access rules.', 'vaultweave' ), $result['id'] );
		} elseif ( 'create_email_requirement' === $operation ) {
			/* translators: %s: The new email requirement ID. */
			$feedback['message'] = sprintf( __( 'Email requirement %s was created. Add it under Form requirement and save Access rules.', 'vaultweave' ), $result['id'] );
		} elseif ( 'save_terms' === $operation ) {
			$feedback['message'] = __( 'The terms were saved.', 'vaultweave' );
		} elseif ( $factor_action ) {
			/* translators: %s: The saved verification requirement ID. */
			$feedback['message'] = sprintf( __( 'Verification requirement %s was saved. To require it, add its ID under Verification requirement and save Access rules.', 'vaultweave' ), $result['id'] );
		} elseif ( 'save_document_field' === $operation ) {
			$feedback['message'] = __( 'The document field was saved.', 'vaultweave' );
		} elseif ( 'review_file_download_count_reset' === $operation ) {
			$result['expires']        = time() + 2 * MINUTE_IN_SECONDS;
			$feedback['quota_review'] = $result;
			$feedback['message']      = __( 'Review the selected download count.', 'vaultweave' );
		} elseif ( 'reset_file_download_count' === $operation ) {
			$feedback['message'] = __( 'The selected download count was reset.', 'vaultweave' );
		} elseif ( 'retry_job' === $operation ) {
			$feedback['message'] = __( 'The reviewed operation was queued for a background retry. It has not completed yet.', 'vaultweave' );
		} elseif ( in_array( $operation, array( 'issue_link', 'regenerate_link' ), true ) && isset( $result['url'] ) ) {
			$feedback['issued_url'] = $result['url'];
			$feedback['message']    = 'regenerate_link' === $operation
				? __( 'The private link was regenerated. Copy its new URL now. The previous URL is no longer valid.', 'vaultweave' )
				: __( 'The private link was created. Copy its secret URL now. It will not be displayed again.', 'vaultweave' );
		} elseif ( in_array( $operation, array( 'privacy_recover', 'privacy_restart' ), true ) ) {
			$feedback['message'] = __( 'The reviewed privacy state was reset. Restart the complete request in WordPress Tools.', 'vaultweave' );
		} elseif ( in_array( $operation, array( 'test_summary', 'retry_summary' ), true ) ) {
			$feedback['message'] = __( 'The notification operation was queued. Its delivery status will update after the background worker runs.', 'vaultweave' );
		} elseif ( isset( $result['details'] ) ) {
			$feedback['details'] = $result['details'];
		}
		$count_action = in_array( $operation, self::VWV_DOWNLOAD_COUNT_OPERATIONS, true );

		$organization_action = in_array( $operation, self::VWV_ORGANIZATION_OPERATIONS, true );

		$return       = in_array( $operation, array( 'save_file_allowance', 'save_document_field', 'create_native_form_requirement', 'create_email_requirement', 'save_terms' ), true ) || $factor_action || $count_action || $organization_action ? 'files' : sanitize_key( self::vwv_text( 'vwv_return' ) );
		$index_action = in_array( $operation, self::VWV_DOCUMENT_INDEX_OPERATIONS, true );
		$return       = $index_action ? 'tools' : $return;
		$pages        = array( 'files', 'links', 'requests', 'reports', 'integrations', 'advanced', 'tools', 'transfer', 'instructions' );
		$return       = in_array( $return, $pages, true ) ? $return : 'files';
		$destination  = array( 'page' => 'vwv-' . $return );
		$actor        = get_current_user_id();
		$key          = 'vwv_feedback_' . $actor;

		$link_feedback  = in_array( $operation, array( 'issue_link', 'regenerate_link' ), true );
		$quota_feedback = isset( $feedback['quota_review'] );
		if ( $link_feedback || $quota_feedback ) {
			$reference                                      = wp_generate_uuid4();
			$purpose                                        = $link_feedback ? 'link' : 'quota';
			$destination[ 'vwv_' . $purpose . '_feedback' ] = $reference;
			$key = self::vwv_session_feedback_key( $purpose, $actor, $reference );
		}
		$saved = set_transient( $key, $feedback, 2 * MINUTE_IN_SECONDS );
		if ( ! $saved && $link_feedback && isset( $feedback['issued_url'] ) ) {
			nocache_headers();
			wp_die(
				'<p>' . esc_html( $feedback['message'] ) . '</p><p><code>' . esc_html( $feedback['issued_url'] ) . '</code></p><p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-links' ) ) . '">' . esc_html__( 'Return to Links', 'vaultweave' ) . '</a></p>',
				esc_html__( 'Private link ready', 'vaultweave' ),
				array( 'response' => 200 )
			);
		}
		if ( ! is_wp_error( $id ) && $id > 0 && ( $factor_action || in_array( $operation, array( ...self::VWV_DOWNLOAD_COUNT_OPERATIONS, 'replace_version', 'finish_version', 'rollback_version', 'checkout', 'release_checkout', 'save_file_allowance', 'save_document_field', 'create_native_form_requirement', 'create_email_requirement', 'save_terms', 'save_file_organization', 'rotate_file_password' ), true ) ) ) {
			$destination['vwv_id'] = $id;
		}
		if ( 'save_inherited_policy' === $operation && 'advanced' === $return ) {
			$scope = self::vwv_text( 'vwv_scope' );
			if ( ! is_wp_error( self::vwv_inherited_scope( $scope ) ) ) {
				$destination['vwv_scope'] = rawurlencode( $scope );
			}
		}
		$fragment = $count_action && isset( $destination['vwv_id'] ) ? '#vwv-download-quotas' : '';
		if ( $organization_action ) {
			$fragment = '#vwv-file-organization';
			$kind     = self::vwv_text( 'vwv_organization_kind' );
			if ( 'move_library_term' === $operation && is_int( $id ) && $id > 0 && '' !== VWV_Organization::vwv_taxonomy( $kind ) ) {
				$destination['vwv_organization_edit'] = rawurlencode( $kind . ':' . $id );
			}
		}
		if ( 'create_native_form_requirement' === $operation && isset( $destination['vwv_id'] ) ) {
			$fragment = '#vwv-native-form-requirement';
		}
		if ( 'create_email_requirement' === $operation && isset( $destination['vwv_id'] ) ) {
			$fragment = '#vwv-email-requirement';
		}
		if ( 'rotate_file_password' === $operation && isset( $destination['vwv_id'] ) ) {
			$fragment = '#vwv-password-rotation';
		}
		if ( 'save_terms' === $operation && isset( $destination['vwv_id'] ) ) {
			if ( ! is_wp_error( $result ) && is_string( $result['id'] ?? null ) ) {
				$destination['vwv_edit_terms'] = $result['id'];
			}
			$fragment = '#vwv-file-terms';
		}
		if ( $factor_action && isset( $destination['vwv_id'] ) ) {
			$package_factor = 'save_package_factor' === $operation;
			if ( ! is_wp_error( $result ) ) {
				$destination[ $package_factor ? 'vwv_edit_package_factor' : 'vwv_edit_file_factor' ] = $result['id'];
			}
			$fragment = $package_factor ? '#vwv-package-factor' : '#vwv-file-factor';
		}
		if ( $index_action && is_int( $id ) && $id > 0 ) {
			$destination['vwv_index_file'] = $id;
			$fragment                      = '#vwv-file-index';
		}
		if ( 'save_document_field' === $operation && isset( $destination['vwv_id'] ) ) {
			if ( ! is_wp_error( $result ) && isset( $result['document_key'] ) ) {
				$destination['vwv_document_key'] = $result['document_key'];
			}
			$fragment = '#vwv-document-fields';
		}
		wp_safe_redirect( add_query_arg( $destination, admin_url( 'admin.php' ) ) . $fragment );
		exit;
	}

	/**
	 * Creates one native form requirement after validating the submitted file nonce.
	 *
	 * @since 1.0.0
	 * @param int    $id Selected file ID.
	 * @param string $required Submitted requirement ID.
	 * @param string $nonce Nonce for the selected file.
	 * @return array|WP_Error Saved definition or error.
	 */
	private static function vwv_create_native_form_requirement( int $id, string $required, string $nonce ) {
		if ( $id < 1 || ! wp_verify_nonce( $nonce, 'vwv_create_native_form_requirement_' . $id ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'Reload this file to create a native form requirement.', 'vaultweave' ) );
		}
		return VWV_Workflows::vwv_create_native_form_requirement( $id, $required );
	}

	/**
	 * Checks whether the current manager may configure a saved local package.
	 *
	 * @since 1.0.0
	 * @param int   $id Requested package ID.
	 * @param array $record Current trusted file record.
	 * @return bool Whether the package is available to this signed-in manager.
	 */
	public static function vwv_package_factor_editable( int $id, array $record ): bool {
		$package = $record['integration']['package'] ?? null;
		return self::vwv_factor_manager( $id, $record )
			&& is_array( $package ) && ! is_wp_error( VWV_Packages::vwv_validate( $package ) );
	}

	/**
	 * Checks whether the current manager may configure an ordinary protected file.
	 *
	 * @since 1.0.0
	 * @param int   $id Requested file ID.
	 * @param array $record Current trusted file record.
	 * @return bool Whether the file is available to this signed-in manager.
	 */
	public static function vwv_file_factor_editable( int $id, array $record ): bool {
		$integration = $record['integration'] ?? array();
		return self::vwv_factor_manager( $id, $record ) && is_array( $integration ) && ! array_key_exists( 'package', $integration );
	}

	/**
	 * Checks the stored protected object and native manager session.
	 *
	 * @since 1.0.0
	 * @param int   $id Requested file ID.
	 * @param array $record Current trusted file record.
	 * @return bool Whether the actor manages this object.
	 */
	private static function vwv_factor_manager( int $id, array $record ): bool {
		$actor = get_current_user_id();
		return $id > 0 && ( $record['id'] ?? null ) === $id && 'protected' === ( $record['status'] ?? null ) && empty( $record['integration']['import_pending'] )
			&& $actor > 0 && '' !== wp_get_session_token()
			&& ( current_user_can( 'manage_vwv' ) || ( ( $record['owner'] ?? null ) === $actor && current_user_can( 'manage_own_vwv' ) ) );
	}

	/**
	 * Saves a file or package verification definition through the existing Workflow authority.
	 *
	 * @since 1.0.0
	 * @param int  $id Selected file ID.
	 * @param bool $package Whether the action is scoped to a package.
	 * @return array|WP_Error Stored definition or an actionable error.
	 */
	private static function vwv_save_factor( int $id, bool $package ) {
		$record   = VWV_Store::vwv_record( $id );
		$editable = ! is_wp_error( $record ) && ( $package ? self::vwv_package_factor_editable( $id, $record ) : self::vwv_file_factor_editable( $id, $record ) );
		if ( ! $editable || ! wp_verify_nonce( self::vwv_text( '_vwv_factor_nonce' ), $package ? 'vwv_save_package_factor_' . $id . '_' . $record['integration']['package']['revision'] : 'vwv_save_file_factor_' . $id ) ) {
			$message = $package ? __( 'Reload the protected package before saving its verification requirement.', 'vaultweave' ) : __( 'Reload the protected file before saving its verification requirement.', 'vaultweave' );
			return new WP_Error( 'vwv_forbidden', $message );
		}
		$required = self::vwv_text( 'vwv_factor_id' );
		$mode     = self::vwv_text( 'vwv_factor_mode' );
		$duration = self::vwv_integer( self::vwv_text( 'vwv_factor_duration' ) );
		$expected = filter_input( INPUT_POST, 'vwv_factor_revision', FILTER_UNSAFE_RAW );
		if ( ! preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $required ) || ! in_array( $mode, array( 'email', 'totp' ), true ) || is_wp_error( $duration ) || MINUTE_IN_SECONDS > $duration || 30 * DAY_IN_SECONDS < $duration || ! is_string( $expected ) || ( '' !== $expected && ! preg_match( '/^[a-f0-9]{32}$/D', $expected ) ) ) {
			return new WP_Error( $package ? 'vwv_package_factor_input' : 'vwv_file_factor_input', __( 'Enter a valid requirement ID, verification method and trusted session duration.', 'vaultweave' ) );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$definitions = $state['workflows']['requirements'][ $id ]['factor'] ?? array();
		$current     = $definitions[ $required ] ?? null;
		if ( ! is_array( $definitions ) || ( '' === $expected && array_key_exists( $required, $definitions ) ) || ( '' !== $expected && ( ! is_array( $current ) || ( $current['revision'] ?? null ) !== $expected ) ) ) {
			$message = $package ? __( 'The verification requirement changed or already exists. Reload the package and review it before saving.', 'vaultweave' ) : __( 'The verification requirement changed or already exists. Reload the file and review it before saving.', 'vaultweave' );
			return new WP_Error( $package ? 'vwv_package_factor_changed' : 'vwv_file_factor_changed', $message );
		}
		$options = array(
			'mode'          => $mode,
			'trust_seconds' => $duration,
		);
		if ( is_array( $current ) ) {
			$options += array_intersect_key( $current, array_fill_keys( array( 'enabled', 'manual', 'text' ), true ) );
		}
		return VWV_Workflows::vwv_configure( $id, 'factor', $required, $options, $expected );
	}

	/**
	 * Builds pathless customer feedback for the selected file health check.
	 *
	 * @since 1.0.0
	 * @param int $id Selected file ID.
	 * @return array|WP_Error Feedback or a safe unavailable error.
	 */
	private static function vwv_integrity_feedback( int $id ) {
		$health = VWV_Documents::vwv_health( array( $id ), 0, false );
		$result = is_wp_error( $health ) ? array() : ( $health[ $id ] ?? array() );
		if ( 'verified' === ( $result['status'] ?? '' ) ) {
			return array(
				'type'    => 'success',
				'message' => __( 'The current file passed the integrity check.', 'vaultweave' ),
			);
		}
		if ( 'attention' !== ( $result['status'] ?? '' ) ) {
			return new WP_Error( 'vwv_health_unavailable', __( 'The file could not be checked. Choose a protected file you can manage.', 'vaultweave' ) );
		}
		$details  = array();
		$verified = 'verified' === $result['integrity'];
		foreach ( $result['findings'] as $finding ) {
			$details[] = match ( $finding ) {
				'vwv_file_services_storage_missing' => __( 'The stored file is missing. Check the storage location and available backups.', 'vaultweave' ),
				'vwv_file_services_storage_mismatch' => __( 'The stored bytes differ from the saved version. Review the file and its version history.', 'vaultweave' ),
				'vwv_file_services_dependency' => __( 'Encrypted storage verification requires PHP Sodium and hash support.', 'vaultweave' ),
				'source_copy_present' => __( 'A retained original copy was found. Review where it is stored and who can access it.', 'vaultweave' ),
				'protection_not_verified' => __( 'The file is not marked protected. Review its status in Files.', 'vaultweave' ),
				'office_extraction_dependency' => __( 'Indexing this document type requires the PHP ZIP and XMLReader extensions.', 'vaultweave' ),
				'index_failed' => __( 'The last index build failed. Review its status in Tools.', 'vaultweave' ),
				default => __( 'The stored file could not be verified. Review protected storage and run the check again.', 'vaultweave' ),
			};
		}
		return array(
			'type'    => $verified ? 'warning' : 'error',
			'message' => $verified
				? __( 'The current file passed the integrity check. Review the findings below.', 'vaultweave' )
				: __( 'The current file did not pass the integrity check. Review the findings below.', 'vaultweave' ),
			'details' => array_values( array_unique( $details ) ),
		);
	}

	/**
	 * Dispatches only an already authenticated allowlisted operation.
	 *
	 * @since 1.0.0
	 * @param string $operation Validated operation.
	 * @param int    $id Validated object identifier.
	 * @return mixed Domain outcome; attachment operations exit.
	 */
	private static function vwv_dispatch( $operation, $id ) {
		switch ( $operation ) {
			case 'privacy_recover':
			case 'privacy_restart':
				$revision = self::vwv_integer( self::vwv_text( 'vwv_privacy_revision' ) );
				if ( is_wp_error( $revision ) || $revision < 1 ) {
					return new WP_Error( 'vwv_privacy_revision', __( 'Reload the privacy status before attempting recovery.', 'vaultweave' ) );
				}
				if ( 'privacy_recover' === $operation ) {
					if ( '1' !== self::vwv_text( 'vwv_worker_stopped' ) ) {
						return new WP_Error( 'vwv_privacy_worker', __( 'Confirm that the previous privacy worker has stopped before recovering its claim.', 'vaultweave' ) );
					}
					return VWV_Reports::vwv_privacy_recover( self::vwv_text( 'vwv_privacy_target' ), $revision, self::vwv_text( 'vwv_privacy_nonce' ) );
				}
				if ( '1' !== self::vwv_text( 'vwv_full_restart' ) ) {
					return new WP_Error( 'vwv_privacy_restart', __( 'Confirm that you will restart the complete request from its first step in WordPress Tools.', 'vaultweave' ) );
				}
				return VWV_Reports::vwv_privacy_restart( self::vwv_text( 'vwv_privacy_target' ), $revision, self::vwv_text( 'vwv_privacy_nonce' ) );
			case 'save_summary':
				$enabled    = self::vwv_text( 'vwv_summary_enabled' );
				$recipients = filter_input( INPUT_POST, 'vwv_summary_recipients', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
				if ( ! in_array( $enabled, array( '0', '1' ), true ) || ( null !== $recipients && ! is_array( $recipients ) ) || count( $recipients ?? array() ) > 20 ) {
					return new WP_Error( 'vwv_summary_input', __( 'Choose valid summary settings and at most twenty recipients.', 'vaultweave' ) );
				}
				$selected = array();
				foreach ( $recipients ?? array() as $recipient ) {
					$recipient = self::vwv_integer( $recipient );
					if ( is_wp_error( $recipient ) || $recipient < 1 ) {
						return new WP_Error( 'vwv_summary_input', __( 'Choose valid administrator recipients.', 'vaultweave' ) );
					}
					$selected[] = $recipient;
				}
				return VWV_Reports::vwv_summary_save(
					array(
						'enabled'    => '1' === $enabled,
						'frequency'  => self::vwv_text( 'vwv_summary_frequency' ),
						'timezone'   => self::vwv_text( 'vwv_summary_timezone' ),
						'recipients' => $selected,
					)
				);
			case 'test_summary':
				$recipient = self::vwv_integer( self::vwv_text( 'vwv_summary_recipient' ) );
				return is_wp_error( $recipient ) ? $recipient : VWV_Reports::vwv_summary_test( $recipient, self::vwv_text( 'vwv_request_key' ) );
			case 'retry_job':
				$expected = self::vwv_text( 'vwv_expected_status' );
				if ( ! current_user_can( 'manage_vwv' ) || '1' !== self::vwv_text( 'vwv_acknowledged' ) || ! in_array( $expected, array( 'error', 'blocked' ), true ) ) {
					return new WP_Error( 'vwv_job_retry', __( 'Review this failed operation and acknowledge its previous effects before retrying.', 'vaultweave' ) );
				}
				return VWV_Jobs::vwv_retry( $id, true, $expected );
			case 'retry_summary':
				return VWV_Notifications::vwv_retry_summary( self::vwv_text( 'vwv_run_key' ), '1' === self::vwv_text( 'vwv_acknowledged' ) );
			case 'upload':
				if ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'upload_vwv' ) ) {
					return new WP_Error( 'vwv_upload_forbidden', __( 'You cannot upload protected files.', 'vaultweave' ) );
				}
				$attachment = self::vwv_stage( 'vwv_upload' );
				return is_wp_error( $attachment ) ? $attachment : VWV_Vault::vwv_import(
					get_attached_file( $attachment, true ),
					array(
						'attachment_id' => $attachment,
						'title'         => sanitize_text_field( self::vwv_text( 'vwv_title' ) ),
						'description'   => wp_kses_post( self::vwv_text( 'vwv_description' ) ),
					)
				);
			case 'create_library_term':
			case 'move_library_term':
			case 'save_file_organization':
				return self::vwv_organization_dispatch( $operation, $id );
			case 'save_file':
				$record = self::vwv_owned( $id );
				return is_wp_error( $record ) ? $record : wp_update_post(
					wp_slash(
						array(
							'ID'           => $id,
							'post_title'   => sanitize_text_field( self::vwv_text( 'vwv_title' ) ),
							'post_content' => wp_kses_post( self::vwv_text( 'vwv_description' ) ),
						)
					),
					true
				);
			case 'save_document_field':
				$input = self::vwv_document_field_input( filter_input( INPUT_POST, 'vwv_document_field', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY ) );
				if ( is_wp_error( $input ) ) {
					return $input;
				}
				$saved = VWV_Documents::vwv_save_document_field( $id, $input['key'], $input['field'], $input['visible'], $input['expected'] );
				return is_wp_error( $saved ) ? $saved : array( 'document_key' => $input['key'] );
			case 'replace_version':
				$record  = self::vwv_owned( $id );
				$allowed = is_wp_error( $record ) ? $record : VWV_Documents::vwv_can_replace( $id );
				if ( is_wp_error( $allowed ) ) {
					return $allowed;
				}
				if ( ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'upload_vwv' ) ) || 'protected' !== ( $record['status'] ?? '' ) || ( $record['current'] ?? '' ) !== self::vwv_text( 'vwv_expected' ) || strlen( self::vwv_text( 'vwv_notes' ) ) > 4000 ) {
					return new WP_Error( 'vwv_version_input', __( 'Reload this file before uploading a replacement.', 'vaultweave' ) );
				}
				$attachment = self::vwv_stage( 'vwv_upload' );
				return is_wp_error( $attachment ) ? $attachment : VWV_Library::vwv_replace( $id, get_attached_file( $attachment, true ), self::vwv_text( 'vwv_expected' ), self::vwv_text( 'vwv_notes' ) );
			case 'finish_version':
				return VWV_Library::vwv_finish_version( $id, self::vwv_text( 'vwv_version' ) );
			case 'rollback_version':
				return VWV_Library::vwv_rollback( $id, self::vwv_text( 'vwv_version' ), self::vwv_text( 'vwv_expected' ) );
			case 'checkout':
				return VWV_Documents::vwv_checkout( $id );
			case 'release_checkout':
				$force = self::vwv_text( 'vwv_force' );
				return in_array( $force, array( '0', '1' ), true ) ? VWV_Documents::vwv_release( $id, '1' === $force ) : new WP_Error( 'vwv_checkout_input', __( 'Choose a valid checkout release.', 'vaultweave' ) );
			case 'create_native_form_requirement':
				return self::vwv_create_native_form_requirement( $id, self::vwv_text( 'vwv_native_form_requirement' ), self::vwv_text( '_vwv_file_nonce' ) );
			case 'create_email_requirement':
				if ( $id < 1 || ! wp_verify_nonce( self::vwv_text( '_vwv_file_nonce' ), 'vwv_create_email_requirement_' . $id ) ) {
					return new WP_Error( 'vwv_forbidden', __( 'Reload this file to create an email requirement.', 'vaultweave' ) );
				}
				return VWV_Workflows::vwv_create_email_requirement( $id, self::vwv_text( 'vwv_email_requirement' ) );
			case 'save_package_factor':
			case 'save_file_factor':
				return self::vwv_save_factor( $id, 'save_package_factor' === $operation );
			case 'save_terms':
				$terms_revision = filter_input( INPUT_POST, 'vwv_terms_revision', FILTER_UNSAFE_RAW );
				if ( $id < 1 || ! is_string( $terms_revision ) || ! wp_verify_nonce( self::vwv_text( '_vwv_terms_nonce' ), 'vwv_save_terms_' . $id ) ) {
					return new WP_Error( 'vwv_forbidden', __( 'Reload this file before saving its terms.', 'vaultweave' ) );
				}
				return VWV_Workflows::vwv_save_terms( $id, self::vwv_text( 'vwv_terms_id' ), self::vwv_text( 'vwv_terms_text' ), $terms_revision );
			case 'rotate_file_password':
				return VWV_Policy::vwv_rotate_password( $id, get_current_user_id(), self::vwv_text( 'vwv_password_selection' ), self::vwv_text( 'vwv_replacement_password' ) );
			case 'save_policy':
				$input = filter_input( INPUT_POST, 'vwv_policy', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
				$patch = is_array( $input ) ? self::vwv_policy_patch( $input ) : new WP_Error( 'vwv_policy_input', __( 'The submitted access rules are invalid.', 'vaultweave' ) );
				if ( is_wp_error( $patch ) ) {
					return $patch;
				}
				$password         = self::vwv_text( 'vwv_password' );
				$passwords_to_add = array();
				if ( '' !== $password ) {
					$owned   = self::vwv_owned( $id );
					$expires = self::vwv_time( self::vwv_text( 'vwv_password_expires' ) );
					$uses    = self::vwv_integer( '' === self::vwv_text( 'vwv_password_uses' ) ? '0' : self::vwv_text( 'vwv_password_uses' ) );
					if ( is_wp_error( $owned ) || is_wp_error( $expires ) || is_wp_error( $uses ) || strlen( $password ) > 1024 ) {
						return new WP_Error( 'vwv_password_input', __( 'The password rule could not be validated.', 'vaultweave' ) );
					}
					$hash = VWV_Policy::vwv_password_hash( $password );
					if ( is_wp_error( $hash ) ) {
						return $hash;
					}
					$passwords_to_add[ 'p_' . bin2hex( random_bytes( 8 ) ) ] = array(
						'hash'     => $hash,
						'starts'   => 0,
						'expires'  => $expires,
						'max_uses' => $uses,
					);
				}
				$move    = self::vwv_text( 'vwv_move_to_draft' );
				$restore = self::vwv_text( 'vwv_restore_draft' );
				if ( ! in_array( $move, array( '', '0', '1' ), true ) || ! in_array( $restore, array( '', '0', '1' ), true ) ) {
					return new WP_Error( 'vwv_draft_input', __( 'Choose valid draft settings.', 'vaultweave' ) );
				}
				return VWV_Policy::vwv_update( $id, $patch, get_current_user_id(), $passwords_to_add, '' === $move ? null : '1' === $move, '1' === $restore );
			case 'save_file_allowance':
				$input = self::vwv_file_allowance_input( filter_input( INPUT_POST, 'vwv_file_allowance', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY ) );
				if ( is_wp_error( $input ) ) {
					return $input;
				}
				return VWV_Policy::vwv_save_file_allowance( $id, get_current_user_id(), $input['mode'], $input['bytes'], $input['period'], $input['concurrent'], $input['expected'] );
			case 'save_file_download_quota':
			case 'review_file_download_count_reset':
			case 'reset_file_download_count':
				return self::vwv_download_count_dispatch( $operation, $id );
			case 'save_inherited_policy':
				$target = self::vwv_inherited_scope( self::vwv_text( 'vwv_scope' ) );
				if ( is_wp_error( $target ) ) {
					return $target;
				}
				$action = self::vwv_text( 'vwv_inherited_operation' );
				$patch  = null;
				if ( 'clear' !== $action ) {
					$input = filter_input( INPUT_POST, 'vwv_policy', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
					if ( 'save' !== $action || ! is_array( $input ) || ! $input ) {
						return new WP_Error( 'vwv_policy_input', __( 'Choose a valid access-rule action and settings.', 'vaultweave' ) );
					}
					$patch = self::vwv_policy_patch( $input );
					if ( is_wp_error( $patch ) ) {
						return $patch;
					}
				}
				$write = static fn() => VWV_Policy::vwv_update_scope( $target['scope'], $target['id'], $patch, get_current_user_id() );
				return 'global' === $target['scope'] ? $write() : VWV_Organization::vwv_write( $write );
			case 'issue_link':
				$mode        = sanitize_key( self::vwv_text( 'vwv_mode' ) );
				$shared      = 'shared' === $mode;
				$max_uses    = $shared ? filter_input( INPUT_POST, 'vwv_max_uses', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR ) : self::vwv_text( 'vwv_max_uses' );
				$constraints = array(
					'mode'     => $mode,
					'user'     => $shared ? 0 : self::vwv_integer( '' === self::vwv_text( 'vwv_user' ) ? '0' : self::vwv_text( 'vwv_user' ) ),
					'expires'  => self::vwv_time( self::vwv_text( 'vwv_expires' ) ),
					'starts'   => self::vwv_time( self::vwv_text( 'vwv_starts' ) ),
					'max_uses' => self::vwv_integer( null === $max_uses || '' === $max_uses ? '0' : $max_uses ),
				);
				foreach ( $constraints as $value ) {
					if ( is_wp_error( $value ) ) {
						return $value;
					}
				}
				if ( $shared ) {
					$minutes = self::vwv_integer( self::vwv_text( 'vwv_shared_minutes' ) );
					if ( ! is_int( $minutes ) || $minutes < 1 ) {
						return new WP_Error( 'vwv_shared_minutes', __( 'Enter a positive whole number of minutes for a shared link.', 'vaultweave' ) );
					}
					$constraints['shared_use'] = array(
						'minutes'  => $minutes,
						'max_uses' => $constraints['max_uses'],
					);
					$constraints['max_uses']   = 0;
				}
				$bound_ip = filter_input( INPUT_POST, 'vwv_link_ip', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
				return VWV_Delivery::vwv_issue( $id, $constraints, $bound_ip );
			case 'bulk_issue_links':
				return self::vwv_bulk_issue_links();
			case 'regenerate_link':
				return VWV_Delivery::vwv_regenerate( $id, self::vwv_text( 'vwv_link_version' ), self::vwv_text( 'vwv_link_prefix' ), self::vwv_text( 'vwv_link_slug' ) );
			case 'edit_link':
				$expires  = self::vwv_time( self::vwv_text( 'vwv_link_expires' ) );
				$max_uses = self::vwv_integer( self::vwv_text( 'vwv_link_max_uses' ) );
				if ( is_wp_error( $expires ) || is_wp_error( $max_uses ) ) {
					return is_wp_error( $expires ) ? $expires : $max_uses;
				}
				$bound_ip = filter_input( INPUT_POST, 'vwv_link_ip', FILTER_UNSAFE_RAW, FILTER_REQUIRE_SCALAR );
				return VWV_Delivery::vwv_edit_link( $id, self::vwv_text( 'vwv_link_version' ), $expires, $max_uses, $bound_ip );
			case 'change_link_state':
				return VWV_Delivery::vwv_change_link_state( $id, self::vwv_text( 'vwv_link_version' ), self::vwv_text( 'vwv_link_state' ) );
			case 'revoke_link':
				return VWV_Delivery::vwv_revoke( $id );
			case 'enable_entitlement':
				$enabled = self::vwv_text( 'vwv_enabled' );
				if ( ! in_array( $enabled, array( '0', '1' ), true ) ) {
					return new WP_Error( 'vwv_switch', __( 'Choose an on or off value.', 'vaultweave' ) );
				}
				return VWV_Entitlements::vwv_enable( sanitize_key( self::vwv_text( 'vwv_adapter' ) ), '1' === $enabled );
			case 'assign_entitlement':
			case 'unassign_entitlement':
				$files = '' === self::vwv_text( 'vwv_files' ) ? array( $id ) : self::vwv_ids( self::vwv_text( 'vwv_files' ), 100 );
				if ( is_wp_error( $files ) ) {
					return $files;
				}
				$adapter = sanitize_key( self::vwv_text( 'vwv_adapter' ) );
				if ( 'unassign_entitlement' === $operation ) {
					return VWV_Entitlements::vwv_unassign( $files, $adapter );
				}
				$resources = self::vwv_ids( self::vwv_text( 'vwv_resources' ), 50 );
				return is_wp_error( $resources ) ? $resources : VWV_Entitlements::vwv_assign(
					$files,
					$adapter,
					array(
						'ids'   => $resources,
						'match' => self::vwv_text( 'vwv_match' ),
					)
				);
			case 'save_settings':
				$input = filter_input( INPUT_POST, 'vwv_settings', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
				$patch = is_array( $input ) ? self::vwv_settings_patch( $input ) : new WP_Error( 'vwv_settings_input', __( 'The submitted settings are invalid.', 'vaultweave' ) );
				return is_wp_error( $patch ) ? $patch : VWV_Store::vwv_save_settings( $patch );
			case 'approve_upload':
				return VWV_Uploads::vwv_approve( $id, self::vwv_text( 'vwv_expected' ) );
			case 'integrity':
				return self::vwv_integrity_feedback( $id );
			case 'rebuild_index':
				$result = VWV_Documents::vwv_index( $id );
				return is_wp_error( $result ) ? $result : array( 'details' => array( __( 'The current file was indexed.', 'vaultweave' ) ) );
			case 'queue_document_index':
				return VWV_Documents::vwv_queue_index( $id );
			case 'run_document_index':
				$job = self::vwv_integer( self::vwv_text( 'vwv_index_job' ) );
				if ( ! is_int( $job ) || $job < 1 || ! wp_verify_nonce( self::vwv_text( 'vwv_index_job_nonce' ), 'vwv_index_file_' . $id . '_' . $job ) ) {
					return new WP_Error( 'vwv_document_index_authorization', __( 'The selected indexing job could not be authorized. Reload Tools and try again.', 'vaultweave' ) );
				}
				return VWV_Documents::vwv_run_index( $id, $job );
			case 'boundary_check':
				$result = VWV_Vault::vwv_prepare();
				return is_wp_error( $result ) ? $result : array( 'details' => array( __( 'The server denied the direct storage probe.', 'vaultweave' ) ) );
			case 'export_settings':
				$settings = VWV_Store::vwv_settings();
				unset( $settings['providers'] );
				nocache_headers();
				header( 'Content-Disposition: attachment; filename="vaultweave-settings.json"' );
				wp_send_json(
					array(
						'format'   => 'vaultweave-settings',
						'schema'   => 1,
						'version'  => VWV_VERSION,
						'settings' => $settings,
					),
					200,
					JSON_PRETTY_PRINT
				);
				break;
			case 'import_settings':
				return self::vwv_import_settings();
			case 'export_report':
				$input   = filter_input( INPUT_POST, 'vwv_filter', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
				$filters = self::vwv_report_filters( $input );
				$result  = is_wp_error( $filters ) ? $filters : VWV_Reports::vwv_export_csv( $filters );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				nocache_headers();
				header( 'Content-Type: text/csv; charset=UTF-8' );
				header( 'Content-Disposition: attachment; filename="vaultweave-activity.csv"' );
				header( 'X-Content-Type-Options: nosniff' );
				$output = new SplFileObject( 'php://output', 'wb' );
				$output->fwrite( $result['csv'] );
				exit;
		}
		return new WP_Error( 'vwv_operation', __( 'The operation is unavailable.', 'vaultweave' ) );
	}

	/**
	 * Parses a bounded explicit list without numeric coercion or zero IDs.
	 *
	 * @since 1.0.0
	 * @param string $text Comma-separated native browser text.
	 * @param int    $maximum Maximum selected item count.
	 * @return int[]|WP_Error Strict positive identifiers.
	 */
	public static function vwv_ids( $text, $maximum ) {
		$values = array_map( 'trim', explode( ',', $text ) );
		if ( count( $values ) > $maximum ) {
			return new WP_Error( 'vwv_selection', __( 'Select fewer items for this operation.', 'vaultweave' ) );
		}
		$ids = array();
		foreach ( $values as $value ) {
			$value = self::vwv_integer( $value );
			if ( is_wp_error( $value ) || $value < 1 ) {
				return new WP_Error( 'vwv_selection', __( 'Choose positive comma-separated identifiers.', 'vaultweave' ) );
			}
			$ids[] = $value;
		}
		return array_values( array_unique( $ids ) );
	}

	/**
	 * Validates one browser batch and shows an uncached receipt to its issuer.
	 *
	 * @since 1.0.0
	 * @return WP_Error Rejected input. Successful results terminate with a receipt.
	 */
	private static function vwv_bulk_issue_links() {
		$input  = filter_input( INPUT_POST, 'vwv_batch', FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
		$ticket = self::vwv_text( 'vwv_batch_ticket' );
		$keys   = array( 'file', 'count', 'expires', 'max_uses', 'mode', 'user' );
		if ( ! is_array( $input ) || ! $input || count( $input ) > 10 ) {
			return new WP_Error( 'vwv_batch_input', __( 'Enter between one and ten file rows.', 'vaultweave' ) );
		}

		$rows = array();
		foreach ( $input as $raw ) {
			if ( ! is_array( $raw ) || count( $raw ) !== count( $keys ) || array_diff( $keys, array_keys( $raw ) ) || count( array_filter( $raw, 'is_string' ) ) !== count( $keys ) ) {
				return new WP_Error( 'vwv_batch_input', __( 'One of the file rows is incomplete or invalid.', 'vaultweave' ) );
			}
			$row = array(
				'file'     => self::vwv_integer( $raw['file'] ),
				'count'    => self::vwv_integer( $raw['count'] ),
				'expires'  => self::vwv_time( $raw['expires'] ),
				'max_uses' => self::vwv_integer( '' === $raw['max_uses'] ? '0' : $raw['max_uses'] ),
				'mode'     => $raw['mode'],
				'user'     => self::vwv_integer( 'bearer' === $raw['mode'] || '' === $raw['user'] ? '0' : $raw['user'] ),
			);
			foreach ( $row as $value ) {
				if ( is_wp_error( $value ) ) {
					return $value;
				}
			}
			$rows[] = $row;
		}

		$result = VWV_Delivery::vwv_batch_issue( $ticket, $rows );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		self::vwv_bulk_link_receipt( $result, $rows, $ticket );
	}

	/**
	 * Shows actual slot results and a same-recipe retry for failed slots.
	 *
	 * @since 1.0.0
	 * @param array  $results Issued, skipped or failed slot results.
	 * @param array  $rows Exact typed recipe sent to Delivery.
	 * @param string $ticket Opaque ticket for the current issuer and session.
	 * @return never
	 */
	private static function vwv_bulk_link_receipt( array $results, array $rows, string $ticket ): never {
		$message = '<p>' . esc_html__( 'Copy the newly issued URLs before leaving. To recover a URL that was already issued, regenerate it in Links.', 'vaultweave' ) . '</p><ol>';
		$retry   = false;
		foreach ( $results as $result ) {
			/* translators: 1: file row number, 2: link number for the row. */
			$label = sprintf( __( 'File row %1$d, link %2$d', 'vaultweave' ), $result['row'] + 1, $result['slot'] + 1 );
			if ( isset( $result['error'] ) ) {
				$detail = esc_html( $result['error'] );
				$retry  = true;
			} elseif ( isset( $result['url'] ) ) {
				$detail = '<code>' . esc_html( $result['url'] ) . '</code>';
			} else {
				/* translators: %d: link ID. */
				$detail = esc_html( sprintf( __( 'Already issued as link #%d.', 'vaultweave' ), $result['id'] ) );
			}
			$message .= '<li><strong>' . esc_html( $label ) . '</strong><p>' . $detail . '</p></li>';
		}
		$message .= '</ol>';
		if ( $retry ) {
			$message .= '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			$message .= '<input type="hidden" name="action" value="vwv_action"><input type="hidden" name="vwv_operation" value="bulk_issue_links"><input type="hidden" name="vwv_return" value="links"><input type="hidden" name="vwv_id" value="0"><input type="hidden" name="vwv_batch_ticket" value="' . esc_attr( $ticket ) . '">';
			$message .= wp_nonce_field( 'vwv_bulk_issue_links', '_wpnonce', false, false );
			foreach ( $rows as $index => $row ) {
				foreach ( $row as $key => $value ) {
					$value    = 'expires' === $key ? gmdate( 'Y-m-d\TH:i:s', $value ) : $value;
					$message .= '<input type="hidden" name="vwv_batch[' . esc_attr( $index ) . '][' . esc_attr( $key ) . ']" value="' . esc_attr( $value ) . '">';
				}
			}
			$message .= '<p><button type="submit">' . esc_html__( 'Retry failed links', 'vaultweave' ) . '</button></p></form>';
		}
		$message .= '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-links' ) ) . '">' . esc_html__( 'Return to Links', 'vaultweave' ) . '</a></p>';
		nocache_headers();
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Referrer-Policy: no-referrer' );
		$allowed           = wp_kses_allowed_html( 'post' );
		$allowed['form']   = array(
			'method' => true,
			'action' => true,
		);
		$allowed['input']  = array(
			'type'  => true,
			'name'  => true,
			'value' => true,
		);
		$allowed['button'] = array( 'type' => true );
		wp_die(
			wp_kses( $message, $allowed ),
			esc_html__( 'Bulk issue results', 'vaultweave' ),
			array( 'response' => 200 )
		);
		exit;
	}

	/**
	 * Converts only recognized report browser filters to domain types.
	 *
	 * @since 1.0.0
	 * @param array|false|null $input Browser scalar filter values, absent or malformed.
	 * @return array|WP_Error Typed filters; empty values are absent.
	 */
	public static function vwv_report_filters( array|false|null $input ) {
		if ( false === $input ) {
			return new WP_Error( 'vwv_report_filter', __( 'The report filters are invalid.', 'vaultweave' ) );
		}
		$filters = array();
		foreach ( $input ?? array() as $key => $value ) {
			if ( ! in_array( $key, array( 'file', 'actor', 'recipient', 'actor_kind', 'recipient_kind', 'version', 'outcome', 'browser', 'referrer', 'from', 'to', 'timezone' ), true ) || ! is_string( $value ) ) {
				return new WP_Error( 'vwv_report_filter', __( 'The report filters are invalid.', 'vaultweave' ) );
			}
			if ( '' === $value ) {
				continue;
			}
			$value = in_array( $key, array( 'file', 'actor', 'recipient' ), true ) ? self::vwv_integer( $value ) : sanitize_text_field( $value );
			if ( is_wp_error( $value ) ) {
				return $value;
			}
			$filters[ $key ] = $value;
		}
		return $filters;
	}

	/**
	 * Uploads through the WordPress media API behind the proven private boundary.
	 *
	 * @since 1.0.0
	 * @param string $field Expected multipart field.
	 * @return int|WP_Error New private-stage attachment ID.
	 */
	private static function vwv_stage( $field ) {
		$boundary = VWV_Vault::vwv_prepare();
		if ( is_wp_error( $boundary ) ) {
			return $boundary;
		}
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/media.php';
		require_once ABSPATH . 'wp-admin/includes/image.php';
		add_filter( 'upload_dir', array( __CLASS__, 'vwv_upload_directory' ) );
		try {
			$overrides = array( 'test_form' => false );
			if ( 'vwv_import' === $field ) {
				$overrides['mimes'] = array( 'json' => 'application/json' );
				add_filter( 'wp_check_filetype_and_ext', array( __CLASS__, 'vwv_settings_filetype' ), 10, 4 );
			}
			$attachment = media_handle_upload( $field, 0, array(), $overrides );
			if ( ! is_wp_error( $attachment ) && '\\' === DIRECTORY_SEPARATOR ) {
				$source = get_post_meta( $attachment, '_wp_attached_file', true );
				if ( is_string( $source ) && VWV_Vault::vwv_contained( $source, VWV_Vault::vwv_root() . '/incoming' ) ) {
					// Core recognizes absolute Windows attachment paths with native separators.
					update_post_meta( $attachment, '_wp_attached_file', wp_slash( str_replace( '/', '\\', $source ) ) );
				}
			}
			return $attachment;
		} finally {
			remove_filter( 'upload_dir', array( __CLASS__, 'vwv_upload_directory' ) );
			remove_filter( 'wp_check_filetype_and_ext', array( __CLASS__, 'vwv_settings_filetype' ), 10 );
		}
	}

	/**
	 * Recognizes only a bounded, typed settings upload during its private staging.
	 *
	 * Core may identify JSON as plain text and excludes it from general media.
	 * This callback never changes the site's general allowed upload types.
	 *
	 * @since 1.0.0
	 * @param array  $type Core's checked file type.
	 * @param string $path Native temporary uploaded file.
	 * @param string $name Submitted filename, never a destination.
	 * @param array  $mimes Exact per-operation MIME map.
	 * @return array Original type or validated settings JSON type.
	 */
	public static function vwv_settings_filetype( array $type, $path, $name, $mimes ) {
		if ( array( 'json' => 'application/json' ) !== $mimes || ! current_user_can( 'manage_vwv' ) || 'json' !== strtolower( pathinfo( $name, PATHINFO_EXTENSION ) ) || ! is_uploaded_file( $path ) || filesize( $path ) > 1048576 ) {
			return $type;
		}
		try {
			$input = new SplFileObject( $path, 'rb' );
			$json  = json_decode( $input->fread( 1048577 ), true, 32 );
			$input = null;
			if ( ! is_array( $json ) || 'vaultweave-settings' !== ( $json['format'] ?? '' ) || 1 !== ( $json['schema'] ?? null ) || ! is_array( $json['settings'] ?? null ) || is_wp_error( self::vwv_settings_patch( $json['settings'], false ) ) ) {
				return $type;
			}
			return array(
				'ext'             => 'json',
				'type'            => 'application/json',
				'proper_filename' => false,
			);
		} catch ( Throwable $error ) {
			return $type;
		}
	}

	/**
	 * Places the current owned upload outside all public upload paths.
	 *
	 * @since 1.0.0
	 * @param array $directory WordPress upload locations.
	 * @return array Private request staging location or upload error.
	 */
	public static function vwv_upload_directory( array $directory ) {
		$name = bin2hex( random_bytes( 12 ) );
		$path = VWV_Vault::vwv_root() . '/incoming/' . $name;
		if ( ! wp_mkdir_p( $path ) ) {
			$directory['error'] = __( 'The private upload directory could not be created.', 'vaultweave' );
			return $directory;
		}
		$directory['path']   = $path;
		$directory['url']    = content_url( '/vaultweave-private/incoming/' . $name );
		$directory['subdir'] = '';
		return $directory;
	}

	/**
	 * Validates a bounded uploaded settings package before any setting changes.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual preview/application result.
	 */
	private static function vwv_import_settings() {
		$attachment = self::vwv_stage( 'vwv_import' );
		if ( is_wp_error( $attachment ) ) {
			return $attachment;
		}
		$path = get_attached_file( $attachment, true );
		if ( ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() . '/incoming' ) || filesize( $path ) > 1048576 ) {
			return new WP_Error( 'vwv_import_size', __( 'Choose a settings JSON file no larger than one megabyte.', 'vaultweave' ) );
		}
		$input = new SplFileObject( $path, 'rb' );
		$json  = json_decode( $input->fread( 1048577 ), true );
		$input = null;
		if ( ! is_array( $json ) || 'vaultweave-settings' !== ( $json['format'] ?? '' ) || 1 !== ( $json['schema'] ?? null ) || ! is_array( $json['settings'] ?? null ) ) {
			return new WP_Error( 'vwv_import_format', __( 'Choose a supported VaultWeave settings package.', 'vaultweave' ) );
		}
		$mode  = self::vwv_text( 'vwv_import_mode' );
		$mode  = '' === $mode ? 'merge' : $mode;
		$patch = self::vwv_settings_candidate( $json['settings'], $mode );
		if ( is_wp_error( $patch ) ) {
			return $patch;
		}
		if ( '1' !== self::vwv_text( 'vwv_preview' ) ) {
			$result = VWV_Store::vwv_save_settings( $patch );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return array( 'details' => array( '1' === self::vwv_text( 'vwv_preview' ) ? __( 'The package is valid. No settings changed. Choose the same file again to apply it.', 'vaultweave' ) : ( 'replace' === $mode ? __( 'Portable settings were replaced. Omitted fields use their defaults; credentials were preserved.', 'vaultweave' ) : __( 'The submitted settings were merged. Missing fields were preserved.', 'vaultweave' ) ) ) );
	}
	/**
	 * Builds the same complete portable candidate for preview and application.
	 *
	 * @since 1.0.0
	 * @param array  $input Typed portable settings from the package.
	 * @param string $mode Merge or replace.
	 * @return array|WP_Error Portable candidate with internal providers excluded.
	 */
	public static function vwv_settings_candidate( array $input, $mode = 'merge' ) {
		if ( ! in_array( $mode, array( 'merge', 'replace' ), true ) ) {
			return new WP_Error( 'vwv_import_mode', __( 'Choose merge or replace.', 'vaultweave' ) );
		}
		$patch = self::vwv_settings_patch( $input, false );
		if ( is_wp_error( $patch ) ) {
			return $patch;
		}
		$current           = VWV_Store::vwv_settings();
		$base              = 'replace' === $mode ? VWV_Store::vwv_settings_defaults() : $current;
		$base['providers'] = $current['providers'];
		$candidate         = VWV_Store::vwv_validate_settings( array_replace( $base, $patch ) );
		if ( ! is_wp_error( $candidate ) ) {
			unset( $candidate['providers'] );
		}
		return $candidate;
	}

	/**
	 * Retains only bounded recognized general form fields after an error.
	 *
	 * @since 1.0.0
	 * @param array $input Submitted general settings only.
	 * @return array Escaped at rendering time; no credentials or other forms.
	 */
	public static function vwv_settings_draft( array $input ) {
		$fields = array( 'auto_protect', 'auto_types', 'auto_roles', 'max_upload_mb', 'allowed_extensions', 'denial_page', 'logging_enabled', 'ip_collection', 'retention_days', 'delete_on_uninstall' );
		$values = array();
		foreach ( $fields as $key ) {
			if ( is_string( $input[ $key ] ?? null ) && strlen( $input[ $key ] ) <= 4096 ) {
				$value = sanitize_text_field( $input[ $key ] );
				if ( in_array( $key, array( 'auto_protect', 'logging_enabled', 'delete_on_uninstall' ), true ) ) {
					if ( ! in_array( $value, array( '0', '1' ), true ) ) {
						continue;
					}
					$value = '1' === $value;
				}
				$values[ 'vwv_settings[' . $key . ']' ] = $value;
			}
		}
		return $values;
	}
}
