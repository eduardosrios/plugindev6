<?php
/**
 * Validated native form receipts and protected upload mappings.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Converts native successful submissions into scoped, one-use receipts.
 *
 * Registration, private import, grant creation and policy proof sealing belong
 * to the application bridge. A native upload locator is never an import permit.
 *
 * @since 1.0.0
 */
final class VWV_Forms {

	/**
	 * Trusted bootstrap callback; never populated from an HTTP request.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_bridge = null;

	/**
	 * Actual nonce-verified WordPress post saves in this request only.
	 *
	 * @since 1.0.0
	 * @var array<int,int>
	 */
	private static $vwv_acf_saves = array();

	/**
	 * Lists independent adapters and exact native success hook descriptors.
	 *
	 * @since 1.0.0
	 * @return array<string,array<string,int|string>>
	 */
	public static function vwv_hooks() {
		return array(
			'gravity_forms' => array(
				'hook'     => 'gform_after_submission',
				'method'   => 'vwv_gravity',
				'priority' => 20,
				'args'     => 2,
			),
			'cf7'           => array(
				'hook'     => 'wpcf7_mail_sent',
				'method'   => 'vwv_cf7',
				'priority' => 20,
				'args'     => 1,
			),
			'ninja_forms'   => array(
				'hook'     => 'ninja_forms_after_submission',
				'method'   => 'vwv_ninja',
				'priority' => 20,
				'args'     => 1,
			),
			'wpforms'       => array(
				'hook'     => 'wpforms_process_complete',
				'method'   => 'vwv_wpforms',
				'priority' => 20,
				'args'     => 4,
			),
			'acf'           => array(
				'hook'     => 'acf/save_post',
				'method'   => 'vwv_acf',
				'priority' => 20,
				'args'     => 1,
			),
		);
	}

	/**
	 * Lists the extra native ACF front-form and verified admin-save callbacks.
	 *
	 * Main registers these in addition to vwv_hooks(); there are five adapters.
	 * The check_admin_referer callback observes WordPress's actual nonce result.
	 *
	 * @since 1.0.0
	 * @return array<string,array<string,int|string>>
	 */
	public static function vwv_acf_hooks() {
		return array(
			'front' => array(
				'hook'     => 'acf/submit_form',
				'method'   => 'vwv_acf_front',
				'priority' => 20,
				'args'     => 2,
			),
			'guard' => array(
				'hook'     => 'check_admin_referer',
				'method'   => 'vwv_acf_authorize',
				'priority' => 20,
				'args'     => 2,
			),
		);
	}

	/**
	 * Retains only an actual successful core update-post nonce check.
	 *
	 * @since 1.0.0
	 * @param string    $action Native WordPress nonce action.
	 * @param int|false $result Actual wp_verify_nonce result.
	 */
	public static function vwv_acf_authorize( $action, $result ) {
		if ( doing_action( 'check_admin_referer' ) && in_array( $result, array( 1, 2 ), true ) && is_string( $action ) && preg_match( '/^update-post_([1-9][0-9]*)$/D', $action, $match ) ) {
			$id = self::vwv_native_id( $match[1] );
			if ( $id > 0 && current_user_can( 'edit_post', $id ) ) {
				self::$vwv_acf_saves[ $id ] = get_current_user_id();
			}
		}
	}

	/**
	 * Handles ACF's native successful nonce-checked frontend form completion.
	 *
	 * @since 1.0.0
	 * @param array      $form Actual native processed frontend form definition.
	 * @param int|string $post_id Actual saved post ID.
	 * @return array|WP_Error
	 */
	public static function vwv_acf_front( $form, $post_id ) {
		$id = self::vwv_native_id( $post_id );
		if ( ! doing_action( 'acf/submit_form' ) || ! is_array( $form ) || $id < 1 || self::vwv_native_id( $form['post_id'] ?? null ) !== $id || ! did_action( 'acf/validate_save_post' ) || ! self::vwv_loaded( 'acf' ) || ! current_user_can( 'edit_post', $id ) ) {
			return self::vwv_error( 'native' );
		}
		return self::vwv_acf_saved( $id );
	}

	/**
	 * Injects the application's idempotent import and proof bridge at bootstrap.
	 *
	 * The callback receives an internal receipt array and must return strict true
	 * only after every upload is private and every target proof is sealed against
	 * current requirements. Return WP_Error on failure. This is not a browser API.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Trusted application callback.
	 */
	public static function vwv_set_bridge( callable $bridge ) {
		self::$vwv_bridge = $bridge;
	}

	/**
	 * Reads the isolated namespace without enabling missing integrations.
	 *
	 * @since 1.0.0
	 * @param array $state Existing admission state.
	 * @return array|WP_Error
	 */
	private static function vwv_namespace( array $state ) {
		$forms = $state['forms'] ?? array(
			'enabled'  => array(),
			'mappings' => array(),
			'contexts' => array(),
			'receipts' => array(),
		);
		if ( ! is_array( $forms ) || array_diff( array_keys( $forms ), array( 'enabled', 'mappings', 'contexts', 'receipts' ) ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array( 'enabled', 'mappings', 'contexts', 'receipts' ) as $key ) {
			if ( ! is_array( $forms[ $key ] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $forms;
	}

	/**
	 * Switches one adapter independently; every absent switch is disabled.
	 *
	 * @since 1.0.0
	 * @param string $adapter Supported adapter ID.
	 * @param bool   $enabled Explicit administrator choice.
	 * @return array|WP_Error Updated admission state or error.
	 */
	public static function vwv_enable( $adapter, $enabled ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_bool( $enabled ) ) {
			return self::vwv_error( 'mapping' );
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $enabled ) {
				$forms = self::vwv_namespace( $state );
				if ( is_wp_error( $forms ) ) {
					return $forms;
				}
				$forms['enabled'][ $adapter ] = $enabled;
				$state['forms']               = $forms;
				return $state;
			}
		);
	}

	/**
	 * Validates server-owned mapping input without silently coercing IDs.
	 *
	 * @since 1.0.0
	 * @param string $adapter Native adapter ID.
	 * @param int    $form Positive native form ID, or actual ACF post ID.
	 * @param array  $mapping Token field, upload selectors and explicit targets.
	 * @return array|WP_Error Validated defaults and mapping, without revision.
	 */
	public static function vwv_validate_mapping( $adapter, $form, array $mapping ) {
		if ( ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 || array_diff( array_keys( $mapping ), array( 'enabled', 'token_field', 'uploads', 'scope', 'targets' ) ) || ! is_bool( $mapping['enabled'] ?? false ) || ! is_string( $mapping['token_field'] ?? null ) || ! in_array( $mapping['scope'] ?? 'requested', array( 'requested', 'same_form', 'all_forms' ), true ) ) {
			return self::vwv_error( 'mapping' );
		}
		$uploads = $mapping['uploads'] ?? array();
		$targets = $mapping['targets'] ?? null;
		if ( ! is_array( $uploads ) || ! array_is_list( $uploads ) || count( $uploads ) > 30 || ! is_array( $targets ) || ! array_is_list( $targets ) || ! $targets || count( $targets ) > 100 ) {
			return self::vwv_error( 'mapping' );
		}
		$pattern = match ( $adapter ) {
			'acf' => '/^field_[a-zA-Z0-9_]+(?:\.field_[a-zA-Z0-9_]+){0,5}$/D',
			'cf7' => '/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D',
			default => '/^(?:0|[1-9][0-9]{0,8})$/D',
		};
		foreach ( array_merge( array( $mapping['token_field'] ), $uploads ) as $field ) {
			if ( ! is_string( $field ) || strlen( $field ) > 512 || ! preg_match( $pattern, $field ) ) {
				return self::vwv_error( 'mapping' );
			}
		}
		if ( str_contains( $mapping['token_field'], '.' ) || in_array( $mapping['token_field'], $uploads, true ) || count( array_unique( $uploads ) ) !== count( $uploads ) ) {
			return self::vwv_error( 'mapping' );
		}
		$seen = array();
		foreach ( $targets as $target ) {
			if ( ! is_array( $target ) || array_diff( array_keys( $target ), array( 'file', 'required' ) ) || ! is_int( $target['file'] ?? null ) || $target['file'] < 1 || ! is_string( $target['required'] ?? null ) || ! preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $target['required'] ) ) {
				return self::vwv_error( 'mapping' );
			}
			$key = $target['file'] . ':' . $target['required'];
			if ( isset( $seen[ $key ] ) ) {
				return self::vwv_error( 'mapping' );
			}
			$seen[ $key ] = true;
		}
		return array(
			'enabled'     => $mapping['enabled'] ?? false,
			'token_field' => $mapping['token_field'],
			'uploads'     => $uploads,
			'scope'       => $mapping['scope'] ?? 'requested',
			'targets'     => $targets,
		);
	}

	/**
	 * Saves an administrator-owned allowlist; no delivery policy is overwritten.
	 *
	 * @since 1.0.0
	 * @param string $adapter Native adapter ID.
	 * @param int    $form Native form ID or ACF post ID.
	 * @param array  $mapping Validated by the domain layer, never raw POST.
	 * @return array|WP_Error
	 */
	public static function vwv_configure( $adapter, $form, array $mapping ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		$valid = self::vwv_validate_mapping( $adapter, $form, $mapping );
		if ( is_wp_error( $valid ) ) {
			return $valid;
		}
		foreach ( $valid['targets'] as $target ) {
			$record = VWV_Store::vwv_record( $target['file'] );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
		}
		$valid['revision'] = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $form, $valid ) {
				$forms = self::vwv_namespace( $state );
				if ( is_wp_error( $forms ) ) {
					return $forms;
				}
				if ( ! isset( $forms['mappings'][ $adapter ][ $form ] ) && count( $forms['mappings'][ $adapter ] ?? array() ) >= 100 ) {
					return self::vwv_error( 'capacity' );
				}
				$forms['mappings'][ $adapter ][ $form ] = $valid;
				$state['forms']                         = $forms;
				return $state;
			}
		);
	}

	/**
	 * Reads one enabled mapping and confirms its native provider remains active.
	 *
	 * @since 1.0.0
	 * @param array  $state Current admission state.
	 * @param string $adapter Native adapter ID.
	 * @param int    $form Native form ID or ACF post ID.
	 * @return array|WP_Error
	 */
	private static function vwv_mapping( array $state, $adapter, $form ) {
		$forms = self::vwv_namespace( $state );
		if ( is_wp_error( $forms ) ) {
			return $forms;
		}
		$row = $forms['mappings'][ $adapter ][ $form ] ?? null;
		if ( true !== ( $forms['enabled'][ $adapter ] ?? false ) || ! is_array( $row ) || true !== ( $row['enabled'] ?? false ) ) {
			return self::vwv_error( 'disabled' );
		}
		$revision = $row['revision'] ?? null;
		unset( $row['revision'] );
		$valid = self::vwv_validate_mapping( $adapter, $form, $row );
		if ( is_wp_error( $valid ) || ! is_string( $revision ) || ! preg_match( '/^[a-f0-9]{32}$/D', $revision ) ) {
			return self::vwv_error( 'state' );
		}
		if ( ! self::vwv_loaded( $adapter ) ) {
			return self::vwv_error( 'unavailable' );
		}
		$valid['revision'] = $revision;
		return $valid;
	}

	/**
	 * Requires the native API source to belong to a currently active plugin.
	 *
	 * @since 1.0.0
	 * @param string $adapter Valid supported adapter.
	 * @return bool
	 */
	private static function vwv_loaded( $adapter ) {
		$symbols = array(
			'gravity_forms' => array( 'GFAPI', 'get_form' ),
			'cf7'           => array( 'WPCF7_Submission', 'get_instance' ),
			'ninja_forms'   => 'Ninja_Forms',
			'wpforms'       => 'wpforms',
			'acf'           => 'get_field_object',
		);
		if ( ! isset( $symbols[ $adapter ] ) || ! defined( 'WP_PLUGIN_DIR' ) ) {
			return false;
		}
		$symbol = $symbols[ $adapter ];
		if ( is_string( $symbol ) ) {
			if ( ! function_exists( $symbol ) ) {
				return false;
			}
			$reflection = new ReflectionFunction( $symbol );
		} else {
			if ( ! is_callable( $symbol ) ) {
				return false;
			}
			$reflection = new ReflectionMethod( $symbol[0], $symbol[1] );
		}
		$source = $reflection->getFileName();
		$source = $source ? realpath( $source ) : false;
		$active = get_option( 'active_plugins', array() );
		if ( ! $source || ! is_array( $active ) ) {
			return false;
		}
		foreach ( $active as $plugin ) {
			if ( ! is_string( $plugin ) || 0 !== validate_file( $plugin ) ) {
				continue;
			}
			$entry = realpath( WP_PLUGIN_DIR . '/' . $plugin );
			if ( $entry && ( $entry === $source || ( str_contains( $plugin, '/' ) && str_starts_with( $source, dirname( $entry ) . DIRECTORY_SEPARATOR ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Selects only allowlisted targets and fingerprints their current form gates.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission state.
	 * @param array $mapping Current successful mapping.
	 * @param int   $requested Context's original protected file.
	 * @return array|WP_Error
	 */
	private static function vwv_targets( array $state, array $mapping, $requested ) {
		$rows = $mapping['targets'];
		if ( 'all_forms' === $mapping['scope'] ) {
			$forms = self::vwv_namespace( $state );
			if ( is_wp_error( $forms ) ) {
				return $forms;
			}
			$rows = array();
			foreach ( $forms['mappings'] as $adapter => $mappings ) {
				if ( true !== ( $forms['enabled'][ $adapter ] ?? false ) ) {
					continue;
				}
				if ( ! is_array( $mappings ) ) {
					return self::vwv_error( 'state' );
				}
				foreach ( $mappings as $form => $candidate ) {
					if ( is_array( $candidate ) && true === ( $candidate['enabled'] ?? false ) ) {
						$candidate = self::vwv_mapping( $state, $adapter, $form );
						if ( is_wp_error( $candidate ) ) {
							return $candidate;
						}
						$rows = array_merge( $rows, $candidate['targets'] );
					}
				}
			}
		}
		$targets = array();
		foreach ( $rows as $target ) {
			if ( 'requested' === $mapping['scope'] && $requested !== $target['file'] ) {
				continue;
			}
			$fingerprint  = VWV_Policy::vwv_gate_fingerprint( $state, $target['file'], 'form' );
			$requirements = VWV_Policy::vwv_requirements( $state, $target['file'], 'form' );
			$config       = $state['workflows']['requirements'][ $target['file'] ]['form'][ $target['required'] ] ?? null;
			if ( is_wp_error( $fingerprint ) || is_wp_error( $requirements ) || ! in_array( $target['required'], $requirements, true ) || ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) || ! is_string( $config['revision'] ?? null ) ) {
				return self::vwv_error( 'requirements' );
			}
			$record = VWV_Store::vwv_record( $target['file'] );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
			$target['policy_fingerprint']                           = $fingerprint;
			$target['workflow_revision']                            = $config['revision'];
			$targets[ $target['file'] . ':' . $target['required'] ] = $target;
			if ( count( $targets ) > 100 ) {
				return self::vwv_error( 'capacity' );
			}
		}
		if ( ! $targets || ! in_array( $requested, array_column( $mapping['targets'], 'file' ), true ) ) {
			return self::vwv_error( 'scope' );
		}
		ksort( $targets, SORT_STRING );
		return array_values( $targets );
	}

	/**
	 * Verifies an existing incoming grant without converting it to another file.
	 *
	 * @since 1.0.0
	 * @param array  $state Current admission state.
	 * @param int    $file Requested file.
	 * @param int    $user Actual current subject.
	 * @param string $grant Canonical grant ID, or empty for authenticated subjects.
	 * @return string|WP_Error Stable grant fingerprint.
	 */
	private static function vwv_grant( array $state, $file, $user, $grant ) {
		if ( '' === $grant ) {
			return $user > 0 ? '' : self::vwv_error( 'subject' );
		}
		$row = $state['grants'][ $grant ] ?? null;
		if ( ! is_array( $row ) || ( $row['file'] ?? null ) !== $file || false !== ( $row['revoked'] ?? null ) || ! in_array( $row['user'] ?? null, array( 0, $user ), true ) || ! is_int( $row['expires'] ?? null ) || ( 0 !== $row['expires'] && $row['expires'] <= time() ) || ! is_int( $row['starts'] ?? null ) || $row['starts'] > time() ) {
			return self::vwv_error( 'grant' );
		}
		$stable = array_intersect_key( $row, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
		return hash( 'sha256', wp_json_encode( $stable ) );
	}

	/**
	 * Issues the value placed in a configured native hidden/text token field.
	 *
	 * The public application must authorize the requested subject and grant before
	 * calling. The issued secret is returned once; storage retains only its hash.
	 * Logged-in contexts also bind the current WordPress authentication session.
	 *
	 * @since 1.0.0
	 * @param string $adapter Supported adapter.
	 * @param int    $form Actual native form ID or configured ACF post ID.
	 * @param int    $requested_file Allowlisted protected file ID.
	 * @param string $grant_id Optional. Canonical existing grant ID. Default empty.
	 * @return array|WP_Error Token, native field name and expiry, or error.
	 */
	public static function vwv_context( $adapter, $form, $requested_file, $grant_id = '' ) {
		if ( ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 || ! is_int( $requested_file ) || $requested_file < 1 || ! is_string( $grant_id ) || ( '' !== $grant_id && ! preg_match( '/^[1-9][0-9]*$/D', $grant_id ) ) ) {
			return self::vwv_error( 'context' );
		}
		$secret  = bin2hex( random_bytes( 32 ) );
		$digest  = hash( 'sha256', $secret );
		$user    = get_current_user_id();
		$session = hash( 'sha256', wp_get_session_token() );
		$expires = time() + 900;
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $form, $requested_file, $grant_id, $digest, $user, $session, $expires ) {
				$mapping = self::vwv_mapping( $state, $adapter, $form );
				if ( is_wp_error( $mapping ) ) {
					return $mapping;
				}
				$targets = self::vwv_targets( $state, $mapping, $requested_file );
				$grant   = self::vwv_grant( $state, $requested_file, $user, $grant_id );
				if ( is_wp_error( $targets ) || is_wp_error( $grant ) ) {
					return is_wp_error( $targets ) ? $targets : $grant;
				}
				$forms = self::vwv_namespace( $state );
				foreach ( $forms['contexts'] as $key => $context ) {
					if ( ! is_array( $context ) || ( $context['expires'] ?? 0 ) <= time() ) {
						unset( $forms['contexts'][ $key ] );
					}
				}
				if ( count( $forms['contexts'] ) >= 1000 ) {
					return self::vwv_error( 'capacity' );
				}
				$forms['contexts'][ $digest ] = array(
					'adapter'           => $adapter,
					'form'              => $form,
					'file'              => $requested_file,
					'grant'             => $grant_id,
					'grant_fingerprint' => $grant,
					'user'              => $user,
					'session'           => $session,
					'expires'           => $expires,
					'revision'          => $mapping['revision'],
					'targets'           => $targets,
				);
				$state['forms']               = $forms;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return array(
			'token'   => $secret,
			'field'   => $result['forms']['mappings'][ $adapter ][ $form ]['token_field'],
			'expires' => $expires,
		);
	}

	/**
	 * Accepts native Gravity Forms completion, excluding spam and foreign entries.
	 *
	 * @since 1.0.0
	 * @param array $entry Native saved entry.
	 * @param array $form Native form definition.
	 * @return array|WP_Error Internal receipt result.
	 */
	public static function vwv_gravity( $entry, $form ) {
		if ( ! doing_action( 'gform_after_submission' ) || ! self::vwv_loaded( 'gravity_forms' ) || ! is_array( $entry ) || ! is_array( $form ) ) {
			return self::vwv_error( 'native' );
		}
		try {
			$id      = self::vwv_native_id( $form['id'] ?? null );
			$saved   = GFAPI::get_entry( self::vwv_native_id( $entry['id'] ?? null ) );
			$form    = GFAPI::get_form( $id );
			$creator = is_array( $saved ) ? ( $saved['created_by'] ?? null ) : null;
			$creator = in_array( $creator, array( null, 0, '0' ), true ) ? 0 : self::vwv_native_id( $creator );
			if ( ! is_array( $saved ) || ! is_array( $form ) || 'active' !== ( $saved['status'] ?? null ) || self::vwv_native_id( $saved['form_id'] ?? null ) !== $id || get_current_user_id() !== $creator || ( 0 === $creator && ! in_array( $saved['created_by'] ?? null, array( null, 0, '0' ), true ) ) || ! in_array( $form['is_active'] ?? null, array( true, 1, '1' ), true ) || ! in_array( $form['is_trash'] ?? null, array( false, 0, '0' ), true ) ) {
				return self::vwv_error( 'native' );
			}
			$definitions = array();
			foreach ( $form['fields'] ?? array() as $field ) {
				if ( is_object( $field ) && isset( $field->id, $field->type ) ) {
					$definitions[ (string) $field->id ] = $field->type;
				}
			}
			return self::vwv_receive( 'gravity_forms', $id, $definitions, $saved, 'entry:' . $saved['id'] );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'native' );
		}
	}

	/**
	 * Accepts CF7's native validated nonspam mail-success phase.
	 *
	 * Native temporary upload paths are consumed synchronously before CF7 removes
	 * them. Mail success is not evidence that a submitter owns an email address.
	 *
	 * @since 1.0.0
	 * @param WPCF7_ContactForm $form Native successful form object.
	 * @return array|WP_Error
	 */
	public static function vwv_cf7( $form ) {
		if ( ! doing_action( 'wpcf7_mail_sent' ) || ! self::vwv_loaded( 'cf7' ) || ! $form instanceof WPCF7_ContactForm ) {
			return self::vwv_error( 'native' );
		}
		try {
			$submission = WPCF7_Submission::get_instance();
			if ( ! $submission instanceof WPCF7_Submission || $submission->get_contact_form() !== $form || 'mail_sent' !== $submission->get_status() || $submission->get_invalid_fields() || get_current_user_id() !== $submission->get_meta( 'current_user_id' ) ) {
				return self::vwv_error( 'native' );
			}
			$definitions = array();
			foreach ( $form->scan_form_tags() as $tag ) {
				$definitions[ $tag->name ] = $tag->basetype;
			}
			$values  = $submission->get_posted_data();
			$uploads = $submission->uploaded_files();
			foreach ( $uploads as $field => $paths ) {
				$values[ $field ] = $paths;
			}
			return self::vwv_receive( 'cf7', self::vwv_native_id( $form->id() ), $definitions, $values, 'submission:' . $submission->get_posted_data_hash() );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'native' );
		}
	}

	/**
	 * Accepts Ninja Forms' completed server processing with native definitions.
	 *
	 * @since 1.0.0
	 * @param array $data Native processed submission data.
	 * @return array|WP_Error
	 */
	public static function vwv_ninja( $data ) {
		if ( ! doing_action( 'ninja_forms_after_submission' ) || ! self::vwv_loaded( 'ninja_forms' ) || ! is_array( $data ) || ( array_key_exists( 'errors', $data ) && ( ! is_array( $data['errors'] ) || $data['errors'] ) ) ) {
			return self::vwv_error( 'native' );
		}
		try {
			$id    = self::vwv_native_id( $data['form_id'] ?? null );
			$model = Ninja_Forms()->form( $id );
			if ( $id < 1 || self::vwv_native_id( $model->get()->get_id() ) !== $id ) {
				return self::vwv_error( 'native' );
			}
			$definitions = array();
			foreach ( $model->get_fields() as $field ) {
				$definitions[ (string) $field->get_id() ] = $field->get_setting( 'type' );
			}
			$values = array();
			foreach ( $data['fields'] ?? array() as $field ) {
				if ( ! is_array( $field ) || ! isset( $field['id'] ) || ! array_key_exists( 'value', $field ) || array_key_exists( (string) $field['id'], $values ) ) {
					return self::vwv_error( 'native' );
				}
				$values[ (string) $field['id'] ] = $field['value'];
			}
			return self::vwv_receive( 'ninja_forms', $id, $definitions, $values, 'processed' );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'native' );
		}
	}

	/**
	 * Accepts WPForms' successful processed fields, including storage-disabled Lite.
	 *
	 * @since 1.0.0
	 * @param array $fields Native sanitized processed field values.
	 * @param array $entry Original request, deliberately unused as authority.
	 * @param array $form Native processed form data.
	 * @param int   $entry_id Native saved entry ID; zero is valid without storage.
	 * @return array|WP_Error
	 */
	public static function vwv_wpforms( $fields, $entry, $form, $entry_id ) {
		if ( ! doing_action( 'wpforms_process_complete' ) || ! self::vwv_loaded( 'wpforms' ) || ! is_array( $fields ) || ! is_array( $form ) || ! is_int( $entry_id ) || $entry_id < 0 ) {
			return self::vwv_error( 'native' );
		}
		$id   = self::vwv_native_id( $form['id'] ?? null );
		$post = $id > 0 ? get_post( $id ) : null;
		if ( ! $post instanceof WP_Post || 'wpforms' !== $post->post_type || 'publish' !== $post->post_status ) {
			return self::vwv_error( 'native' );
		}
		$saved = json_decode( $post->post_content, true );
		if ( ! is_array( $saved ) || ! is_array( $saved['fields'] ?? null ) ) {
			return self::vwv_error( 'native' );
		}
		$definitions = array();
		$values      = array();
		foreach ( $saved['fields'] as $key => $field ) {
			if ( is_array( $field ) && is_string( $field['type'] ?? null ) ) {
				$definitions[ (string) $key ] = $field['type'];
			}
		}
		foreach ( $fields as $key => $field ) {
			if ( ! is_array( $field ) || ! array_key_exists( 'value', $field ) ) {
				return self::vwv_error( 'native' );
			}
			$values[ (string) $key ] = $field['value'];
		}
		return self::vwv_receive( 'wpforms', $id, $definitions, $values, 'entry:' . $entry_id );
	}

	/**
	 * Reads saved ACF file fields and nested repeater rows on an authorized save.
	 *
	 * Bare programmatic acf/save_post calls have neither a native post-save stack
	 * nor the validated frontend stack and cannot issue a receipt. The configured
	 * context must itself be a saved native text field on this editable post.
	 *
	 * @since 1.0.0
	 * @param int|string $post_id Actual saved native post ID.
	 * @return array|WP_Error
	 */
	public static function vwv_acf( $post_id ) {
		$id = self::vwv_native_id( $post_id );
		if ( ! doing_action( 'acf/save_post' ) || ! doing_action( 'save_post' ) || ! did_action( 'acf/validate_save_post' ) || $id < 1 || get_current_user_id() < 1 || get_current_user_id() !== ( self::$vwv_acf_saves[ $id ] ?? null ) ) {
			return self::vwv_error( 'native' );
		}
		unset( self::$vwv_acf_saves[ $id ] );
		return self::vwv_acf_saved( $id );
	}

	/**
	 * Processes native saved ACF fields after a proven native completion phase.
	 *
	 * @since 1.0.0
	 * @param int $id Actual editable saved post ID.
	 * @return array|WP_Error
	 */
	private static function vwv_acf_saved( $id ) {
		if ( ! self::vwv_loaded( 'acf' ) || ! current_user_can( 'edit_post', $id ) || ! function_exists( 'acf_get_validation_errors' ) || acf_get_validation_errors() ) {
			return self::vwv_error( 'native' );
		}
		$post = get_post( $id );
		if ( ! $post instanceof WP_Post || in_array( $post->post_status, array( 'trash', 'auto-draft', 'inherit' ), true ) ) {
			return self::vwv_error( 'native' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$mapping = self::vwv_mapping( $state, 'acf', $id );
		if ( is_wp_error( $mapping ) ) {
			return $mapping;
		}
		$token = get_field_object( $mapping['token_field'], $id, false, true );
		if ( ! is_array( $token ) || ! in_array( $token['type'] ?? null, array( 'text', 'hidden' ), true ) || ( $token['key'] ?? null ) !== $mapping['token_field'] ) {
			return self::vwv_error( 'field' );
		}
		$uploads = array();
		$budget  = 1000;
		foreach ( $mapping['uploads'] as $selector ) {
			$keys  = explode( '.', $selector );
			$field = get_field_object( $keys[0], $id, false, true );
			if ( ! is_array( $field ) || ( $field['key'] ?? null ) !== $keys[0] ) {
				return self::vwv_error( 'field' );
			}
			$result = self::vwv_acf_walk( $field, $field['value'] ?? null, array_slice( $keys, 1 ), $selector, array(), $uploads, $budget );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return self::vwv_complete( 'acf', $id, $token['value'] ?? null, $uploads, 'post:' . $id );
	}

	/**
	 * Traverses only configured native repeater child definitions and saved rows.
	 *
	 * @since 1.0.0
	 * @param array  $field Native raw field definition.
	 * @param mixed  $value Native saved unformatted value.
	 * @param array  $keys Remaining configured child keys.
	 * @param string $selector Configured complete selector.
	 * @param array  $rows Ancestor zero-based row indexes.
	 * @param array  $uploads Collected native attachment descriptors, by reference.
	 * @param int    $budget Remaining nodes across all selected repeater fields.
	 * @return true|WP_Error
	 */
	private static function vwv_acf_walk( array $field, $value, array $keys, $selector, array $rows, array &$uploads, &$budget ) {
		--$budget;
		if ( $budget < 0 ) {
			return self::vwv_error( 'capacity' );
		}
		if ( ! $keys ) {
			if ( ! in_array( $field['type'] ?? null, array( 'file', 'image' ), true ) ) {
				return self::vwv_error( 'field' );
			}
			if ( in_array( $value, array( false, null, '', 0, '0' ), true ) ) {
				return true;
			}
			$id         = self::vwv_native_id( $value );
			$attachment = $id > 0 ? get_post( $id ) : null;
			if ( ! $attachment instanceof WP_Post || 'attachment' !== $attachment->post_type || ( get_current_user_id() !== self::vwv_native_id( $attachment->post_author ) && ! current_user_can( 'manage_vwv' ) ) ) {
				return self::vwv_error( 'ownership' );
			}
			$uploads[] = array(
				'field'      => $selector,
				'rows'       => $rows,
				'attachment' => $id,
				'locator'    => '',
				'source'     => 'attachment',
			);
			return count( $uploads ) <= 100 ? true : self::vwv_error( 'capacity' );
		}
		if ( 'repeater' !== ( $field['type'] ?? null ) || ! is_array( $field['sub_fields'] ?? null ) ) {
			return self::vwv_error( 'field' );
		}
		if ( in_array( $value, array( false, null, '' ), true ) ) {
			return true;
		}
		if ( ! is_array( $value ) || ! array_is_list( $value ) || count( $value ) > 100 ) {
			return self::vwv_error( 'field' );
		}
		$child_key = array_shift( $keys );
		$child     = null;
		foreach ( $field['sub_fields'] as $candidate ) {
			if ( is_array( $candidate ) && ( $candidate['key'] ?? null ) === $child_key ) {
				$child = $candidate;
				break;
			}
		}
		if ( null === $child ) {
			return self::vwv_error( 'field' );
		}
		foreach ( $value as $index => $row ) {
			if ( ! is_array( $row ) || ! array_key_exists( $child_key, $row ) ) {
				return self::vwv_error( 'field' );
			}
			$result = self::vwv_acf_walk( $child, $row[ $child_key ], $keys, $selector, array_merge( $rows, array( $index ) ), $uploads, $budget );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return true;
	}

	/**
	 * Selects validated native token and upload fields; ignores unrelated fields.
	 *
	 * @since 1.0.0
	 * @param string $adapter Successful adapter.
	 * @param int    $form Native form ID.
	 * @param array  $definitions Native saved field ID to type map.
	 * @param array  $values Native processed values, never original request fields.
	 * @param string $native_id Internal native receipt identifier.
	 * @return array|WP_Error
	 */
	private static function vwv_receive( $adapter, $form, array $definitions, array $values, $native_id ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$mapping = self::vwv_mapping( $state, $adapter, $form );
		if ( is_wp_error( $mapping ) ) {
			return $mapping;
		}
		if ( ! in_array( $definitions[ $mapping['token_field'] ] ?? null, array( 'hidden', 'text', 'textbox' ), true ) ) {
			return self::vwv_error( 'field' );
		}
		$uploads      = array();
		$native_bytes = 0;
		foreach ( $mapping['uploads'] as $field ) {
			$type = $definitions[ $field ] ?? null;
			if ( ! in_array( $type, array( 'file', 'fileupload', 'file_upload', 'file-upload' ), true ) ) {
				return self::vwv_error( 'field' );
			}
			$value = $values[ $field ] ?? '';
			if ( 'gravity_forms' === $adapter && is_string( $value ) && str_starts_with( $value, '[' ) ) {
				$value = json_decode( $value, true );
			}
			if ( 'wpforms' === $adapter && is_string( $value ) && str_contains( $value, "\n" ) ) {
				$value = explode( "\n", $value );
			}
			if ( in_array( $value, array( '', null, false ), true ) ) {
				continue;
			}
			if ( 'ninja_forms' === $adapter && ( is_array( $value ) || is_int( $value ) ) ) {
				$elements = 0;
				if ( ! self::vwv_native_value( $value, 0, $elements ) ) {
					return self::vwv_error( 'upload' );
				}
				$encoded = wp_json_encode( $value );
				if ( ! is_string( $encoded ) ) {
					return self::vwv_error( 'upload' );
				}
				$native_bytes += strlen( $encoded );
				if ( $native_bytes > 65536 ) {
					return self::vwv_error( 'capacity' );
				}
				$value = is_array( $value ) && array_is_list( $value ) ? $value : array( $value );
				foreach ( $value as $index => $item ) {
					if ( count( $uploads ) >= 100 ) {
						return self::vwv_error( 'capacity' );
					}
					$uploads[] = array(
						'field'        => $field,
						'rows'         => array( $index ),
						'attachment'   => 0,
						'locator'      => '',
						'source'       => 'native_value',
						'native_value' => $item,
					);
				}
				continue;
			}
			$value = is_string( $value ) ? array( $value ) : $value;
			if ( ! is_array( $value ) || ! array_is_list( $value ) || count( $value ) > 100 ) {
				return self::vwv_error( 'upload' );
			}
			foreach ( $value as $index => $locator ) {
				if ( ! is_string( $locator ) || '' === $locator || strlen( $locator ) > 2048 || str_contains( $locator, "\0" ) || count( $uploads ) >= 100 ) {
					return self::vwv_error( 'upload' );
				}
				$uploads[] = array(
					'field'      => $field,
					'rows'       => array( $index ),
					'attachment' => 0,
					'locator'    => $locator,
					'source'     => 'cf7' === $adapter ? 'native_temporary' : 'native_locator',
				);
			}
		}
		return self::vwv_complete( $adapter, $form, $values[ $mapping['token_field'] ] ?? null, $uploads, $native_id );
	}

	/**
	 * Bounds native structured upload hints without inventing provider semantics.
	 *
	 * Only JSON scalars and arrays survive. Unknown installed-addon shapes remain
	 * the bridge's explicit retryable error; they are never an import authority.
	 *
	 * @since 1.0.0
	 * @param mixed $value One configured native upload field's processed value.
	 * @param int   $depth Current nested array depth, starting at zero.
	 * @param int   $elements Shared count of visited values, by reference.
	 * @return bool
	 */
	private static function vwv_native_value( $value, $depth, &$elements ) {
		++$elements;
		if ( $depth > 6 || $elements > 1000 ) {
			return false;
		}
		if ( is_array( $value ) ) {
			if ( count( $value ) > 100 ) {
				return false;
			}
			foreach ( $value as $key => $item ) {
				if ( ( is_string( $key ) && strlen( $key ) > 128 ) || ! self::vwv_native_value( $item, $depth + 1, $elements ) ) {
					return false;
				}
			}
			return true;
		}
		return null === $value || is_bool( $value ) || is_int( $value ) || ( is_float( $value ) && is_finite( $value ) ) || ( is_string( $value ) && strlen( $value ) <= 2048 && ! str_contains( $value, "\0" ) );
	}

	/**
	 * Consumes one context atomically, then invokes the bridge outside the CAS.
	 *
	 * @since 1.0.0
	 * @param string $adapter Validated native adapter.
	 * @param int    $form Native successful form ID.
	 * @param mixed  $secret Value from the configured native validated field.
	 * @param array  $uploads Native descriptors requiring import authorization.
	 * @param string $native_id Native receipt identifier, not a browser claim.
	 * @return array|WP_Error
	 */
	private static function vwv_complete( $adapter, $form, $secret, array $uploads, $native_id ) {
		if ( ! is_string( $secret ) || ! preg_match( '/^[a-f0-9]{64}$/D', $secret ) ) {
			return self::vwv_error( 'context' );
		}
		$digest  = hash( 'sha256', $secret );
		$user    = get_current_user_id();
		$session = hash( 'sha256', wp_get_session_token() );
		$now     = time();
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $form, $digest, $user, $session, $uploads, $native_id, $now ) {
				$forms = self::vwv_namespace( $state );
				if ( is_wp_error( $forms ) ) {
					return $forms;
				}
				$context = $forms['contexts'][ $digest ] ?? null;
				$mapping = self::vwv_mapping( $state, $adapter, $form );
				if ( is_wp_error( $mapping ) ) {
					return $mapping;
				}
				if ( ! is_array( $context ) || ( $context['adapter'] ?? null ) !== $adapter || ( $context['form'] ?? null ) !== $form || ( $context['user'] ?? null ) !== $user || ! hash_equals( $context['session'] ?? '', $session ) || ( $context['expires'] ?? 0 ) <= $now || ( $context['revision'] ?? null ) !== $mapping['revision'] ) {
					return self::vwv_error( 'context' );
				}
				$targets = self::vwv_targets( $state, $mapping, $context['file'] );
				$grant   = self::vwv_grant( $state, $context['file'], $user, $context['grant'] );
				if ( is_wp_error( $targets ) || is_wp_error( $grant ) || $targets !== $context['targets'] || ! hash_equals( $context['grant_fingerprint'], $grant ) ) {
					return self::vwv_error( 'requirements' );
				}
				foreach ( $forms['receipts'] as $key => $receipt ) {
					if ( is_array( $receipt ) && ( $receipt['expires'] ?? 0 ) <= $now ) {
						unset( $forms['receipts'][ $key ] );
					}
				}
				if ( count( $forms['receipts'] ) >= 1000 ) {
					return self::vwv_error( 'capacity' );
				}
				unset( $forms['contexts'][ $digest ] );
				$forms['receipts'][ $digest ] = array_merge(
					$context,
					array(
						'id'        => $digest,
						'native_id' => $native_id,
						'uploads'   => $uploads,
						'created'   => $now,
						'expires'   => $now + 900,
						'status'    => 'pending',
					)
				);
				$state['forms']               = $forms;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return self::vwv_process( $digest );
	}

	/**
	 * Retries an internal receipt for its actual subject or an administrator.
	 *
	 * The bridge must be idempotent by receipt ID, recheck current requirements,
	 * authorize each source, protect all uploads, and seal proofs last. CF7's
	 * temporary sources may no longer exist on a later request; that is a failure,
	 * never an instruction to skip a selected upload or fabricate completion.
	 *
	 * @since 1.0.0
	 * @param string $receipt_id Opaque internal SHA256 receipt ID.
	 * @return array|WP_Error Internal receipt status, without upload paths.
	 */
	public static function vwv_process( $receipt_id ) {
		if ( ! is_string( $receipt_id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $receipt_id ) ) {
			return self::vwv_error( 'receipt' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$forms = self::vwv_namespace( $state );
		if ( is_wp_error( $forms ) ) {
			return $forms;
		}
		$receipt = $forms['receipts'][ $receipt_id ] ?? null;
		if ( ! is_array( $receipt ) || ( $receipt['expires'] ?? 0 ) <= time() || ( ! current_user_can( 'manage_vwv' ) && ( get_current_user_id() !== ( $receipt['user'] ?? null ) || ! hash_equals( $receipt['session'] ?? '', hash( 'sha256', wp_get_session_token() ) ) ) ) ) {
			return self::vwv_error( 'receipt' );
		}
		if ( 'complete' === ( $receipt['status'] ?? null ) ) {
			return array(
				'id'     => $receipt_id,
				'status' => 'complete',
			);
		}
		$mapping = self::vwv_mapping( $state, $receipt['adapter'], $receipt['form'] );
		if ( is_wp_error( $mapping ) ) {
			return $mapping;
		}
		$targets = self::vwv_targets( $state, $mapping, $receipt['file'] );
		$grant   = self::vwv_grant( $state, $receipt['file'], $receipt['user'], $receipt['grant'] );
		if ( is_wp_error( $targets ) || is_wp_error( $grant ) || $targets !== $receipt['targets'] || $mapping['revision'] !== $receipt['revision'] || ! hash_equals( $receipt['grant_fingerprint'], $grant ) ) {
			return self::vwv_error( 'requirements' );
		}
		if ( ! is_callable( self::$vwv_bridge ) ) {
			return self::vwv_error( 'bridge' );
		}
		try {
			$accepted = call_user_func( self::$vwv_bridge, $receipt );
		} catch ( Throwable $error ) {
			$accepted = self::vwv_error( 'bridge' );
		}
		$status = true === $accepted ? 'complete' : 'failed';
		$saved  = VWV_Admission::vwv_change(
			static function ( $current ) use ( $receipt_id, $status ) {
				$forms = self::vwv_namespace( $current );
				if ( is_wp_error( $forms ) ) {
					return $forms;
				}
				if ( ! isset( $forms['receipts'][ $receipt_id ] ) ) {
					return self::vwv_error( 'receipt' );
				}
				if ( 'complete' !== ( $forms['receipts'][ $receipt_id ]['status'] ?? null ) ) {
					$forms['receipts'][ $receipt_id ]['status'] = $status;
				}
				$current['forms'] = $forms;
				return $current;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		if ( true !== $accepted ) {
			return is_wp_error( $accepted ) ? $accepted : self::vwv_error( 'bridge' );
		}
		return array(
			'id'     => $receipt_id,
			'status' => 'complete',
		);
	}

	/**
	 * Normalizes only actual provider integer representations, without absint.
	 *
	 * @since 1.0.0
	 * @param mixed $id Provider integer or canonical numeric string.
	 * @return int Positive ID, or zero for an invalid native representation.
	 */
	private static function vwv_native_id( $id ) {
		if ( is_int( $id ) && $id > 0 ) {
			return $id;
		}
		if ( is_string( $id ) && preg_match( '/^[1-9][0-9]*$/D', $id ) && (string) (int) $id === $id ) {
			return (int) $id;
		}
		return 0;
	}

	/**
	 * Returns a safe actionable error without submission fields or local paths.
	 *
	 * @since 1.0.0
	 * @param string $code Bounded internal failure reason.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_forms_' . $code, __( 'The form could not authorize this request. Check the enabled integration, field mapping and current access requirements, then submit again.', 'vaultweave' ) );
	}
}
