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
		$feedback = get_transient( 'vwv_feedback_' . $actor );
		delete_transient( 'vwv_feedback_' . $actor );
		return is_array( $feedback ) ? $feedback : array();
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
		$date = DateTimeImmutable::createFromFormat( '!Y-m-d\TH:i', $value, new DateTimeZone( 'UTC' ) );
		return $date && $date->format( 'Y-m-d\TH:i' ) === $value ? $date->getTimestamp() : new WP_Error( 'vwv_time', __( 'Enter a valid UTC date and time.', 'vaultweave' ) );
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
	 * Converts only submitted recognized settings using their actual types.
	 *
	 * @since 1.0.0
	 * @param array $input Form values.
	 * @param bool  $form Whether browser string coercion is explicitly allowed.
	 * @return array|WP_Error Validated patch.
	 */
	public static function vwv_settings_patch( array $input, $form = true ) {
		$defaults = VWV_Store::vwv_settings();
		$patch    = array();
		foreach ( $input as $key => $value ) {
			if ( 'providers' === $key || ! array_key_exists( $key, $defaults ) ) {
				return new WP_Error( 'vwv_setting', __( 'The settings contain an unsupported field.', 'vaultweave' ) );
			}
			if ( $form ) {
				if ( ! is_string( $value ) ) {
					return new WP_Error( 'vwv_setting_type', __( 'The settings contain an invalid value.', 'vaultweave' ) );
				}
				if ( is_bool( $defaults[ $key ] ) ) {
					if ( ! in_array( $value, array( '0', '1' ), true ) ) {
						return new WP_Error( 'vwv_switch', __( 'Choose an on or off value.', 'vaultweave' ) );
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
				return new WP_Error( 'vwv_setting_type', __( 'The settings contain an invalid typed value.', 'vaultweave' ) );
			}
			$patch[ $key ] = $value;
		}
		return $patch;
	}

	/**
	 * Sends form requests through explicit authorization and operation dispatch.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$operation  = sanitize_key( self::vwv_text( 'vwv_operation' ) );
		$json       = in_array( $operation, array( 'revoke_link', 'enable_entitlement' ), true ) && 'json' === self::vwv_text( 'vwv_response' );
		$operations = array( 'upload', 'save_file', 'save_policy', 'issue_link', 'revoke_link', 'save_settings', 'integrity', 'rebuild_index', 'boundary_check', 'export_settings', 'import_settings', 'export_report', 'enable_entitlement', 'assign_entitlement', 'unassign_entitlement', 'replace_version', 'finish_version', 'rollback_version', 'checkout', 'release_checkout', 'save_summary', 'test_summary', 'retry_summary' );
		if ( ! is_user_logged_in() || ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) && ! current_user_can( 'upload_vwv' ) ) || ! in_array( $operation, $operations, true ) || ! wp_verify_nonce( self::vwv_text( '_wpnonce' ), 'vwv_' . $operation ) ) {
			if ( $json ) {
				wp_send_json_error( array( 'message' => __( 'The operation was not authorized. Reload the form and try again.', 'vaultweave' ) ), 403 );
			}
			wp_die( esc_html__( 'The operation was not authorized. Reload the form and try again.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$global = array( 'save_settings', 'boundary_check', 'export_settings', 'import_settings', 'export_report', 'enable_entitlement', 'save_summary', 'test_summary', 'retry_summary' );
		if ( in_array( $operation, $global, true ) && ! current_user_can( 'manage_vwv' ) ) {
			if ( $json ) {
				wp_send_json_error( array( 'message' => __( 'You cannot configure VaultWeave.', 'vaultweave' ) ), 403 );
			}
			wp_die( esc_html__( 'You cannot configure VaultWeave.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$id     = self::vwv_integer( '' === self::vwv_text( 'vwv_id' ) ? '0' : self::vwv_text( 'vwv_id' ) );
		$result = is_wp_error( $id ) ? $id : self::vwv_dispatch( $operation, $id );
		if ( $json ) {
			if ( is_wp_error( $result ) ) {
				wp_send_json_error( array( 'message' => $result->get_error_message() ), 'vwv_forbidden' === $result->get_error_code() ? 403 : 400 );
			}
			$message = 'enable_entitlement' === $operation ? __( 'The connection setting was saved.', 'vaultweave' ) : __( 'The private link was revoked.', 'vaultweave' );
			wp_send_json_success( array( 'message' => $message ), 200 );
		}
		$feedback = array(
			'type'    => 'success',
			'message' => __( 'The operation completed.', 'vaultweave' ),
		);
		if ( is_wp_error( $result ) ) {
			$feedback = array(
				'type'    => 'error',
				'message' => $result->get_error_message(),
			);
		} elseif ( 'issue_link' === $operation && isset( $result['url'] ) ) {
			$feedback['issued_url'] = $result['url'];
			$feedback['message']    = __( 'The private link was created. Copy its secret URL now; it will not be displayed again.', 'vaultweave' );
		} elseif ( in_array( $operation, array( 'test_summary', 'retry_summary' ), true ) ) {
			$feedback['message'] = __( 'The notification operation was queued. Its delivery status will update after the background worker runs.', 'vaultweave' );
		} elseif ( isset( $result['details'] ) ) {
			$feedback['details'] = $result['details'];
		}
		set_transient( 'vwv_feedback_' . get_current_user_id(), $feedback, 2 * MINUTE_IN_SECONDS );
		$return      = sanitize_key( self::vwv_text( 'vwv_return' ) );
		$pages       = array( 'files', 'links', 'requests', 'reports', 'integrations', 'advanced', 'tools', 'transfer', 'instructions' );
		$return      = in_array( $return, $pages, true ) ? $return : 'files';
		$destination = array( 'page' => 'vwv-' . $return );
		if ( ! is_wp_error( $id ) && $id > 0 && in_array( $operation, array( 'replace_version', 'finish_version', 'rollback_version', 'checkout', 'release_checkout' ), true ) ) {
			$destination['vwv_id'] = $id;
		}
		wp_safe_redirect( add_query_arg( $destination, admin_url( 'admin.php' ) ) );
		exit;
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
					$passwords_to_add[ 'p_' . bin2hex( random_bytes( 8 ) ) ] = array(
						'hash'     => wp_hash_password( $password ),
						'starts'   => 0,
						'expires'  => $expires,
						'max_uses' => $uses,
					);
				}
				return VWV_Policy::vwv_update( $id, $patch, get_current_user_id(), $passwords_to_add );
			case 'issue_link':
				$constraints = array(
					'mode'     => sanitize_key( self::vwv_text( 'vwv_mode' ) ),
					'user'     => self::vwv_integer( '' === self::vwv_text( 'vwv_user' ) ? '0' : self::vwv_text( 'vwv_user' ) ),
					'expires'  => self::vwv_time( self::vwv_text( 'vwv_expires' ) ),
					'starts'   => self::vwv_time( self::vwv_text( 'vwv_starts' ) ),
					'max_uses' => self::vwv_integer( '' === self::vwv_text( 'vwv_max_uses' ) ? '0' : self::vwv_text( 'vwv_max_uses' ) ),
				);
				foreach ( $constraints as $value ) {
					if ( is_wp_error( $value ) ) {
						return $value;
					}
				}
				return VWV_Delivery::vwv_issue( $id, $constraints );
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
			case 'integrity':
				$result = VWV_Documents::vwv_integrity( $id );
				return is_wp_error( $result ) ? $result : array( 'details' => array( sanitize_text_field( $result['status'] ?? '' ) ) );
			case 'rebuild_index':
				$result = VWV_Documents::vwv_index( $id );
				return is_wp_error( $result ) ? $result : array( 'details' => array( __( 'The current file was indexed.', 'vaultweave' ) ) );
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
				$filters = self::vwv_report_filters( is_array( $input ) ? $input : array() );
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
	 * Converts only recognized report browser filters to domain types.
	 *
	 * @since 1.0.0
	 * @param array $input Browser scalar filter values.
	 * @return array|WP_Error Typed filters; empty values are absent.
	 */
	public static function vwv_report_filters( array $input ) {
		$filters = array();
		foreach ( $input as $key => $value ) {
			if ( ! in_array( $key, array( 'file', 'actor', 'recipient', 'version', 'outcome', 'browser', 'referrer', 'from', 'to', 'timezone' ), true ) || ! is_string( $value ) ) {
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
		$patch = self::vwv_settings_patch( $json['settings'], false );
		if ( is_wp_error( $patch ) ) {
			return $patch;
		}
		if ( '1' !== self::vwv_text( 'vwv_preview' ) ) {
			$result = VWV_Store::vwv_save_settings( $patch );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return array( 'details' => array( '1' === self::vwv_text( 'vwv_preview' ) ? __( 'The package is valid. No settings changed. Choose the same file again to apply it.', 'vaultweave' ) : __( 'The submitted settings were applied. Missing fields were preserved.', 'vaultweave' ) ) );
	}
}
