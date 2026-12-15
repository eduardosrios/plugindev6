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
	 * Physical identities of selected PHP uploads observed in this request.
	 *
	 * @since 1.0.0
	 * @var array<string,array>
	 */
	private static $vwv_gravity_witnesses = array();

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
		$forms = $state['forms'] ?? array();
		if ( ! is_array( $forms ) || array_diff( array_keys( $forms ), array( 'enabled', 'mappings', 'contexts', 'receipts' ) ) ) {
			return self::vwv_error( 'state' );
		}
		$forms = array_merge(
			array(
				'enabled'  => array(),
				'mappings' => array(),
				'contexts' => array(),
				'receipts' => array(),
			),
			$forms
		);
		foreach ( $forms as $collection ) {
			if ( ! is_array( $collection ) ) {
				return self::vwv_error( 'state' );
			}
		}
		$nodes = 0;
		if ( count( $forms['contexts'] ) > 1000 || count( $forms['receipts'] ) > 1000 || ! self::vwv_tree( $forms, 0, $nodes ) || strlen( maybe_serialize( $forms ) ) > 1048576 ) {
			return self::vwv_error( 'capacity' );
		}
		foreach ( $forms['enabled'] as $adapter => $enabled ) {
			if ( ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_bool( $enabled ) ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $forms['mappings'] as $adapter => $mappings ) {
			if ( ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_array( $mappings ) || count( $mappings ) > 100 ) {
				return self::vwv_error( 'state' );
			}
			foreach ( $mappings as $form => $mapping ) {
				if ( ! is_array( $mapping ) || ! self::vwv_hex( $mapping['revision'] ?? null, 32 ) ) {
					return self::vwv_error( 'state' );
				}
				unset( $mapping['revision'] );
				$legacy_owner = ! array_key_exists( 'upload_owner', $mapping ) && ! empty( $mapping['uploads'] );
				if ( $legacy_owner ) {
					if ( ! is_bool( $mapping['enabled'] ?? null ) || ! is_array( $mapping['targets'] ?? null ) || ! is_array( $mapping['uploads'] ?? null ) || ! is_string( $mapping['token_field'] ?? null ) ) {
						return self::vwv_error( 'state' );
					}
					continue;
				}
				if ( is_wp_error( self::vwv_validate_mapping( $adapter, $form, $mapping ) ) ) {
					return self::vwv_error( 'state' );
				}
			}
		}
		foreach ( $forms['contexts'] as $key => $row ) {
			if ( ! self::vwv_hex( $key, 64 ) || ! self::vwv_context_row( $row ) || array_diff( array_keys( $row ), array( 'user', 'session', 'continuity', 'adapter', 'form', 'file', 'grant', 'grant_fingerprint', 'expires', 'revision', 'targets', 'subject', 'privacy_epoch' ) ) ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $forms['receipts'] as $key => $row ) {
			if ( is_string( $key ) && str_starts_with( $key, 'subject:' ) ) {
				if ( ! is_array( $row ) || array_keys( $row ) !== array( 'kind', 'subject', 'epoch' ) || 'suppression' !== $row['kind'] || ! self::vwv_hex( $row['subject'], 64 ) || 'subject:' . $row['subject'] !== $key || ! is_int( $row['epoch'] ) || $row['epoch'] < 0 ) {
					return self::vwv_error( 'state' );
				}
			} elseif ( ! self::vwv_hex( $key, 64 ) || ! self::vwv_receipt_row( $row, $key ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $forms;
	}

	/**
	 * Switches one adapter independently; every absent switch is disabled.
	 *
	 * @since 1.0.0
	 * @param string      $adapter Supported adapter ID.
	 * @param bool        $enabled Explicit administrator choice.
	 * @param string|null $expected Optional exact current configuration digest.
	 * @return array|WP_Error Updated admission state or error.
	 */
	public static function vwv_enable( $adapter, $enabled, $expected = null ) {
		$actor = self::vwv_manager();
		if ( is_wp_error( $actor ) || ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_bool( $enabled ) || ( null !== $expected && ! self::vwv_hex( $expected, 64 ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$revision = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $actor, $adapter, $enabled, $expected, $revision ) {
				$forms = self::vwv_namespace( $state );
				if ( is_wp_error( $forms ) || self::vwv_manager() !== $actor || ( null !== $expected && ! hash_equals( $expected, self::vwv_configuration_digest( $forms, $adapter ) ) ) ) {
					return self::vwv_error( 'revision' );
				}
				if ( ( $forms['enabled'][ $adapter ] ?? false ) !== $enabled ) {
					foreach ( $forms['mappings'][ $adapter ] ?? array() as $form => $row ) {
						$forms['mappings'][ $adapter ][ $form ]['revision'] = $revision;
					}
				}
				$forms['enabled'][ $adapter ] = $enabled;
				return self::vwv_store_state( $state, $forms );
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
		$allowed = array( 'enabled', 'token_field', 'uploads', 'scope', 'targets', 'upload_owner', 'email' );
		if ( ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 || array_diff( array_keys( $mapping ), $allowed ) ) {
			return self::vwv_error( 'configuration' );
		}
		$mapping = array_merge(
			array(
				'enabled'      => false,
				'token_field'  => '',
				'uploads'      => array(),
				'scope'        => 'requested',
				'targets'      => array(),
				'upload_owner' => 0,
				'email'        => array(),
			),
			$mapping
		);
		if ( ! is_bool( $mapping['enabled'] ) || ! self::vwv_selector( $adapter, $mapping['token_field'], false ) || ! is_array( $mapping['uploads'] ) || ! array_is_list( $mapping['uploads'] ) || count( $mapping['uploads'] ) > 30 || ! is_array( $mapping['targets'] ) || ! array_is_list( $mapping['targets'] ) || count( $mapping['targets'] ) > 100 || ! in_array( $mapping['scope'], array( 'requested', 'same_form', 'all_forms' ), true ) || ! is_int( $mapping['upload_owner'] ) || $mapping['upload_owner'] < 0 || ! is_array( $mapping['email'] ) ) {
			return self::vwv_error( 'configuration' );
		}
		if ( ( ! $mapping['targets'] && ! $mapping['uploads'] ) || ( $mapping['uploads'] && ! $mapping['upload_owner'] ) ) {
			return self::vwv_error( 'owner' );
		}
		$selectors = array( $mapping['token_field'] );
		foreach ( $mapping['uploads'] as $selector ) {
			if ( ! self::vwv_selector( $adapter, $selector, true ) || in_array( $selector, $selectors, true ) ) {
				return self::vwv_error( 'field' );
			}
			$selectors[] = $selector;
		}
		$email = $mapping['email'];
		if ( array_diff( array_keys( $email ), array( 'enabled', 'field', 'access', 'expires_seconds', 'max_uses' ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$email = array_merge(
			array(
				'enabled'         => false,
				'field'           => '',
				'access'          => 'account',
				'expires_seconds' => 86400,
				'max_uses'        => 1,
			),
			$email
		);
		if ( ! is_bool( $email['enabled'] ) || ! is_string( $email['field'] ) || ! in_array( $email['access'], array( 'account', 'bearer' ), true ) || ! is_int( $email['expires_seconds'] ) || $email['expires_seconds'] < 60 || $email['expires_seconds'] > 2592000 || ! is_int( $email['max_uses'] ) || $email['max_uses'] < 0 || $email['max_uses'] > 1000000 || ( '' !== $email['field'] && ( ! self::vwv_selector( $adapter, $email['field'], false ) || in_array( $email['field'], $selectors, true ) ) ) || ( $email['enabled'] && '' === $email['field'] ) ) {
			return self::vwv_error( 'email' );
		}
		$targets = array();
		foreach ( $mapping['targets'] as $target ) {
			if ( ! is_array( $target ) || count( $target ) !== 2 || ! is_int( $target['file'] ?? null ) || $target['file'] < 1 || ! is_string( $target['required'] ?? null ) || ! preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $target['required'] ) ) {
				return self::vwv_error( 'target' );
			}
			$key = $target['file'] . ':' . $target['required'];
			if ( isset( $targets[ $key ] ) ) {
				return self::vwv_error( 'target' );
			}
			$targets[ $key ] = $target;
		}
		$mapping['email'] = $email;
		return $mapping;
	}

	/**
	 * Saves an administrator-owned allowlist; no delivery policy is overwritten.
	 *
	 * @since 1.0.0
	 * @param string      $adapter Native adapter ID.
	 * @param int         $form Native form ID or ACF post ID.
	 * @param array       $mapping Validated by the domain layer, never raw POST.
	 * @param string|null $expected Optional exact current revision, or empty for creation.
	 * @return array|WP_Error
	 */
	public static function vwv_configure( $adapter, $form, array $mapping, $expected = null ) {
		$actor = self::vwv_manager();
		$valid = self::vwv_validate_mapping( $adapter, $form, $mapping );
		if ( is_wp_error( $actor ) || is_wp_error( $valid ) || ( null !== $expected && '' !== $expected && ! self::vwv_hex( $expected, 32 ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$valid['revision'] = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $actor, $adapter, $form, $valid, $expected ) {
				$forms = self::vwv_namespace( $state );
				if ( is_wp_error( $forms ) || self::vwv_manager() !== $actor || ( null !== $expected && ( $forms['mappings'][ $adapter ][ $form ]['revision'] ?? '' ) !== $expected ) || ( $valid['upload_owner'] && ! get_userdata( $valid['upload_owner'] ) ) ) {
					return self::vwv_error( 'revision' );
				}
				foreach ( $valid['targets'] as $target ) {
					if ( is_wp_error( VWV_Store::vwv_record( $target['file'] ) ) ) {
						return self::vwv_error( 'target' );
					}
				}
				if ( ! isset( $forms['mappings'][ $adapter ][ $form ] ) && count( $forms['mappings'][ $adapter ] ?? array() ) >= 100 ) {
					return self::vwv_error( 'capacity' );
				}
				$forms['mappings'][ $adapter ][ $form ] = $valid;
				return self::vwv_store_state( $state, $forms );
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
		if ( null !== self::$vwv_runtime_scope ) {
			$scope = self::$vwv_runtime_scope;
			return isset( $scope['providers'][ $adapter ] ) && self::vwv_runtime_native_current( $scope );
		}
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
				if ( self::$vwv_runtime_preparing ) {
					self::$vwv_runtime_providers[ $adapter ] = array(
						'source' => $source,
						'entry'  => $entry,
						'plugin' => $plugin,
					);
				}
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
		if ( ! $mapping['targets'] ) {
			return 0 === $requested && $mapping['uploads'] ? array() : self::vwv_error( 'scope' );
		}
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
			if ( is_wp_error( $fingerprint ) || is_wp_error( $requirements ) || ! in_array( $target['required'], $requirements, true ) || ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) || 'native_form' !== ( $config['source'] ?? 'email' ) || ! is_string( $config['revision'] ?? null ) ) {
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
		if ( ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 || ! is_int( $requested_file ) || $requested_file < 0 || ! self::vwv_grant_id( $grant_id ) || ( 0 === $requested_file && '' !== $grant_id ) ) {
			return self::vwv_error( 'context' );
		}
		$identity = self::vwv_identity( $adapter, $form );
		if ( is_wp_error( $identity ) ) {
			return $identity;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$opening = self::vwv_opening_prepare(
			$state,
			'context',
			array(
				'adapter' => $adapter,
				'form'    => $form,
				'file'    => $requested_file,
				'grant'   => $grant_id,
			)
		);
		if ( is_wp_error( $opening ) ) {
			return $opening;
		}
		$secret  = bin2hex( random_bytes( 32 ) );
		$digest  = hash( 'sha256', $secret );
		$expires = time() + 900;
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $form, $requested_file, $grant_id, $identity, $digest, $expires, $opening ) {
				return self::vwv_opening_with(
					$state,
					$opening,
					static function () use ( $state, $adapter, $form, $requested_file, $grant_id, $identity, $digest, $expires ) {
						$mapping = self::vwv_mapping( $state, $adapter, $form );
						if ( is_wp_error( $mapping ) || self::vwv_identity( $adapter, $form ) !== $identity || ( $mapping['email']['enabled'] && 'account' === $mapping['email']['access'] && ! $identity['user'] ) ) {
							return self::vwv_error( 'subject' );
						}
						$targets = self::vwv_targets( $state, $mapping, $requested_file );
						$grant   = 0 === $requested_file ? '' : self::vwv_grant( $state, $requested_file, $identity['user'], $grant_id );
						$subject = self::vwv_subject( $identity['user'], $identity['continuity'] );
						$privacy = self::vwv_privacy( $state, array( $subject ), 'context' );
						if ( is_wp_error( $targets ) || is_wp_error( $grant ) || is_wp_error( $privacy ) || ! self::vwv_entry( $state, $requested_file, $grant_id, $grant, $identity ) ) {
							return self::vwv_error( 'context' );
						}
						$forms = self::vwv_namespace( $state );
						foreach ( $forms['contexts'] as $key => $context ) {
							if ( $context['expires'] <= time() ) {
								unset( $forms['contexts'][ $key ] );
							}
						}
						if ( count( $forms['contexts'] ) >= 1000 ) {
							return self::vwv_error( 'capacity' );
						}
						$forms['contexts'][ $digest ] = array_merge(
							$identity,
							array(
								'adapter'           => $adapter,
								'form'              => $form,
								'file'              => $requested_file,
								'grant'             => $grant_id,
								'grant_fingerprint' => $grant,
								'expires'           => $expires,
								'revision'          => $mapping['revision'],
								'targets'           => $targets,
								'subject'           => $subject,
								'privacy_epoch'     => $privacy['epoch'],
							)
						);
						return self::vwv_store_state( $state, $forms );
					}
				);
			}
		);
		return is_wp_error( $result ) ? $result : array(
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
	 * Observes one real PHP upload for a configured Gravity Forms field.
	 *
	 * @since 1.0.0
	 * @param array               $files Native files before the provider moves them.
	 * @param GF_Field_FileUpload $field Native upload field.
	 * @param array               $entry Entry being saved.
	 * @param array               $form Native form definition.
	 * @return array Original provider data.
	 */
	public static function vwv_gravity_capture_upload( $files, $field, $entry, $form ) {
		if ( ! doing_filter( 'gform_submission_files_pre_save_field_value' ) || ! is_array( $files ) || ! $field instanceof GF_Field_FileUpload || ! is_array( $entry ) || ! is_array( $form ) ) {
			return $files;
		}
		$definition = get_object_vars( $field );
		$form_id    = self::vwv_native_id( $form['id'] ?? null );
		$entry_id   = self::vwv_native_id( $entry['id'] ?? null );
		$field_id   = (string) self::vwv_native_id( $definition['id'] ?? null );
		if ( $form_id < 1 || $entry_id < 1 || '0' === $field_id || self::vwv_native_id( $entry['form_id'] ?? null ) !== $form_id || self::vwv_native_id( $definition['formId'] ?? null ) !== $form_id || 'fileupload' !== ( $definition['type'] ?? null ) ) {
			return $files;
		}
		$key = $form_id . ':' . $entry_id . ':' . $field_id;
		if ( isset( self::$vwv_gravity_witnesses[ $key ] ) ) {
			self::$vwv_gravity_witnesses[ $key ] = array();
			return $files;
		}
		if ( count( self::$vwv_gravity_witnesses ) >= 100 || array() !== ( $files['existing'] ?? null ) || ! is_array( $files['new'] ?? null ) || 1 !== count( $files['new'] ) ) {
			return $files;
		}
		$file = reset( $files['new'] );
		$path = is_array( $file ) ? ( $file['tmp_name'] ?? null ) : null;
		if ( ! is_string( $path ) || '' === $path || strlen( $path ) > 4096 || str_contains( $path, "\0" ) || UPLOAD_ERR_OK !== ( $file['error'] ?? null ) || ! is_uploaded_file( $path ) ) {
			return $files;
		}
		$state   = VWV_Admission::vwv_read();
		$mapping = is_wp_error( $state ) ? $state : self::vwv_mapping( $state, 'gravity_forms', $form_id );
		if ( is_wp_error( $mapping ) || ! in_array( $field_id, $mapping['uploads'], true ) ) {
			return $files;
		}
		$identity = self::vwv_gravity_file_identity( $path );
		if ( $identity && ( $file['size'] ?? null ) === $identity['size'] ) {
			self::$vwv_gravity_witnesses[ $key ] = array(
				'actor'    => get_current_user_id(),
				'revision' => $mapping['revision'],
				'path'     => $path,
				'identity' => $identity,
			);
		}
		return $files;
	}

	/**
	 * Reads a local regular file's physical identity and exact contents digest.
	 *
	 * @since 1.0.0
	 * @param string $path Provider-owned temporary or saved path.
	 * @return array The identity, or an empty array if the filesystem cannot prove it.
	 */
	private static function vwv_gravity_file_identity( string $path ): array {
		clearstatcache( true, $path );
		$stat = is_file( $path ) && ! is_link( $path ) && is_readable( $path ) ? stat( $path ) : false;
		if ( ! is_array( $stat ) || ! is_int( $stat['dev'] ) || ! is_int( $stat['ino'] ) || 0 === $stat['ino'] || 1 !== $stat['nlink'] || ! is_int( $stat['size'] ) || $stat['size'] < 0 ) {
			return array();
		}
		$sha = hash_file( 'sha256', $path );
		return self::vwv_hex( $sha, 64 ) ? array(
			'device' => $stat['dev'],
			'inode'  => $stat['ino'],
			'size'   => $stat['size'],
			'sha256' => $sha,
		) : array();
	}

	/**
	 * Resolves the exact saved Gravity Forms item against the observed PHP upload.
	 *
	 * @since 1.0.0
	 * @param array $receipt Current native claim receipt.
	 * @param array $upload Exact selected upload descriptor.
	 * @return array|WP_Error Local source, form root and observed contents identity.
	 */
	public static function vwv_gravity_source( array $receipt, array $upload ): array|WP_Error {
		$form   = $receipt['form'] ?? 0;
		$native = $receipt['native_id'] ?? '';
		$field  = $upload['field'] ?? '';
		$entry  = is_string( $native ) && str_starts_with( $native, 'entry:' ) ? self::vwv_native_id( substr( $native, 6 ) ) : 0;
		if ( ! doing_action( 'gform_after_submission' ) || 'gravity_forms' !== ( $receipt['adapter'] ?? null ) || ! is_int( $form ) || $form < 1 || $entry < 1 || 'entry:' . $entry !== $native || ! is_string( $field ) || 'native_locator' !== ( $upload['source'] ?? null ) || 0 !== ( $upload['attachment'] ?? null ) || array( 0 ) !== ( $upload['rows'] ?? null ) ) {
			return self::vwv_error( 'native_source' );
		}
		$key     = $form . ':' . $entry . ':' . $field;
		$witness = self::$vwv_gravity_witnesses[ $key ] ?? array();
		if ( ! $witness || get_current_user_id() !== $witness['actor'] || ( $receipt['user'] ?? null ) !== $witness['actor'] || ( $receipt['revision'] ?? null ) !== $witness['revision'] ) {
			return self::vwv_error( 'native_source' );
		}
		self::$vwv_gravity_witnesses[ $key ] = array();

		$urls = self::vwv_gravity_uploads( $form, $entry, $field );
		if ( is_wp_error( $urls ) || 1 !== count( $urls ) || ( $upload['locator'] ?? null ) !== $urls[0] ) {
			return self::vwv_error( 'native_source' );
		}
		try {
			$source    = GFFormsModel::get_physical_file_path( $urls[0] );
			$directory = wp_get_upload_dir();
			$base      = is_string( $directory['basedir'] ?? null ) && empty( $directory['error'] ) ? rtrim( $directory['basedir'], '/\\' ) . '/gravity_forms' : '';
			$root      = GFFormsModel::get_upload_path( $form );
			$boundary  = '' !== $base ? realpath( $base ) : false;
			$per_form  = is_string( $root ) ? realpath( $root ) : false;
			if ( ! is_string( $source ) || ! is_string( $root ) || ! $boundary || ! $per_form || ! is_dir( $boundary ) || ! is_dir( $per_form ) || is_link( $base ) || is_link( $root ) || wp_normalize_path( rtrim( $root, '/\\' ) ) !== wp_normalize_path( $per_form ) || ! str_starts_with( wp_normalize_path( $per_form ), trailingslashit( wp_normalize_path( $boundary ) ) ) || ! VWV_Vault::vwv_contained( $source, $base ) || ! VWV_Vault::vwv_contained( $source, $root ) ) {
				return self::vwv_error( 'native_source' );
			}
			clearstatcache( true, $witness['path'] );
			if ( file_exists( $witness['path'] ) || self::vwv_gravity_file_identity( $source ) !== $witness['identity'] ) {
				return self::vwv_error( 'native_source' );
			}
			return array(
				'source'   => $source,
				'root'     => $root,
				'identity' => $witness['identity'],
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'native_source' );
		}
	}

	/**
	 * Re-reads only the selected saved Gravity Forms upload field.
	 *
	 * @since 1.0.0
	 * @param int    $form Actual native form ID.
	 * @param int    $entry Actual saved entry ID.
	 * @param string $field Exact configured FileUpload field ID.
	 * @return string[]|WP_Error Ordered native saved URLs or a safe refusal.
	 */
	public static function vwv_gravity_uploads( $form, $entry, $field ) {
		if ( ! is_int( $form ) || $form < 1 || ! is_int( $entry ) || $entry < 1 || ! is_string( $field ) || 1 > self::vwv_native_id( $field ) || (string) self::vwv_native_id( $field ) !== $field || ! self::vwv_gravity_provider() ) {
			return self::vwv_error( 'upload_tool' );
		}
		try {
			$saved   = GFAPI::get_entry( $entry );
			$native  = GFAPI::get_form( $form );
			$creator = is_array( $saved ) ? ( $saved['created_by'] ?? null ) : null;
			$creator = in_array( $creator, array( null, 0, '0' ), true ) ? 0 : self::vwv_native_id( $creator );
			if ( ! is_array( $saved ) || self::vwv_native_id( $saved['id'] ?? null ) !== $entry || 'active' !== ( $saved['status'] ?? null ) || self::vwv_native_id( $saved['form_id'] ?? null ) !== $form || get_current_user_id() !== $creator || ( 0 === $creator && ! in_array( $saved['created_by'] ?? null, array( null, 0, '0' ), true ) ) || ! is_array( $native ) || self::vwv_native_id( $native['id'] ?? null ) !== $form || ! in_array( $native['is_active'] ?? null, array( true, 1, '1' ), true ) || ! in_array( $native['is_trash'] ?? null, array( false, 0, '0' ), true ) ) {
				return self::vwv_error( 'native_source' );
			}
			$selected = GFAPI::get_field( $native, $field );
			if ( ! $selected instanceof GF_Field_FileUpload || GF_Field_FileUpload::class !== get_class( $selected ) ) {
				return self::vwv_error( 'field' );
			}
			$definition = get_object_vars( $selected );
			if ( self::vwv_native_id( $definition['id'] ?? null ) !== self::vwv_native_id( $field ) || self::vwv_native_id( $definition['formId'] ?? null ) !== $form || 'fileupload' !== ( $definition['type'] ?? null ) ) {
				return self::vwv_error( 'field' );
			}
			$urls = $selected->to_array( $saved[ $field ] ?? '' );
			if ( ! is_array( $urls ) || ! array_is_list( $urls ) || count( $urls ) > 100 ) {
				return self::vwv_error( 'upload' );
			}
			foreach ( $urls as $url ) {
				if ( ! is_string( $url ) || strlen( $url ) > 2048 || str_contains( $url, "\0" ) || ! preg_match( '#\Ahttps?://#D', $url ) ) {
					return self::vwv_error( 'upload' );
				}
			}
			return $urls;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'upload_tool' );
		}
	}

	/**
	 * Requires all resolver APIs to originate in the same active provider.
	 *
	 * @since 1.0.0
	 * @return bool Whether the exact loaded native methods share that origin.
	 */
	private static function vwv_gravity_provider() {
		if ( ! self::vwv_loaded( 'gravity_forms' ) || ! class_exists( 'GFFormsModel', false ) || ! class_exists( 'GF_Field_FileUpload', false ) ) {
			return false;
		}
		try {
			$source = ( new ReflectionMethod( 'GFAPI', 'get_form' ) )->getFileName();
			$active = get_option( 'active_plugins', array() );
			$root   = '';
			foreach ( is_array( $active ) ? $active : array() as $plugin ) {
				if ( ! is_string( $plugin ) || 0 !== validate_file( $plugin ) || ! str_contains( $plugin, '/' ) ) {
					continue;
				}
				$entry = WP_PLUGIN_DIR . '/' . $plugin;
				if ( is_file( $entry ) && ! is_link( $entry ) && is_string( $source ) && VWV_Vault::vwv_contained( $source, dirname( $entry ) ) ) {
					$root = dirname( $entry );
					break;
				}
			}
			if ( '' === $root ) {
				return false;
			}
			$methods = array( array( 'GFAPI', 'get_form' ), array( 'GFAPI', 'get_entry' ), array( 'GFAPI', 'get_field' ), array( 'GFFormsModel', 'get_physical_file_path' ), array( 'GFFormsModel', 'get_upload_path' ), array( 'GF_Field_FileUpload', 'to_array' ) );
			foreach ( $methods as $method ) {
				$reflection = new ReflectionMethod( $method[0], $method[1] );
				$file       = $reflection->getFileName();
				if ( ! $reflection->isPublic() || ( 'GF_Field_FileUpload' !== $method[0] && ! $reflection->isStatic() ) || ! is_string( $file ) || ! VWV_Vault::vwv_contained( $file, $root ) ) {
					return false;
				}
			}
			return true;
		} catch ( Throwable $error ) {
			return false;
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
	 * Checks one live, scoped WPForms continuation without consuming it.
	 *
	 * Native WPForms must still validate and complete the submitted form.
	 *
	 * @since 1.0.0
	 * @param int    $form Saved native WPForms ID.
	 * @param int    $file Requested protected file or zero.
	 * @param string $secret Incoming continuation value.
	 * @return bool
	 */
	public static function vwv_wpforms_submission_current( int $form, int $file, string $secret ): bool {
		if ( $form < 1 || $file < 0 || ! self::vwv_hex( $secret, 64 ) ) {
			return false;
		}
		$state   = VWV_Admission::vwv_read();
		$forms   = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		$digest  = hash( 'sha256', $secret );
		$context = is_wp_error( $forms ) ? null : ( $forms['contexts'][ $digest ] ?? null );
		return is_array( $context ) && 'wpforms' === $context['adapter'] && $form === $context['form'] && $file === $context['file']
			&& $context['expires'] > time() && ! isset( $forms['receipts'][ $digest ] )
			&& ! is_wp_error( self::vwv_current( $state, $context ) );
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
	 * Reports whether the installed ACF Pro Repeater API is available.
	 *
	 * @since 1.0.0
	 * @return bool Whether ACF exposes the native Repeater field type.
	 */
	public static function vwv_acf_repeater_available(): bool {
		return function_exists( 'acf_is_pro' ) && acf_is_pro()
			&& function_exists( 'acf_get_field_type' ) && class_exists( 'acf_field_repeater' )
			&& acf_get_field_type( 'repeater' ) instanceof acf_field_repeater;
	}

	/**
	 * Resolves one configured ACF field-key chain and optional saved row path.
	 *
	 * Definitions and unformatted values come only from the active native API.
	 * Row indexes never select siblings or replace the configured child keys.
	 *
	 * @since 1.0.0
	 * @param string     $selector Exact scalar or dotted upload field selector.
	 * @param int        $post Actual editable saved post ID.
	 * @param array|null $rows Optional zero-based index for each repeater ancestor.
	 * @return array|WP_Error Exact terminal native field and selected raw value.
	 */
	public static function vwv_acf_field( $selector, $post, $rows = null ) {
		if ( ! self::vwv_selector( 'acf', $selector, true ) || ! is_int( $post ) || $post < 1 || ! self::vwv_loaded( 'acf' ) || ! current_user_can( 'edit_post', $post ) ) {
			return self::vwv_error( 'field' );
		}
		$keys = explode( '.', $selector );
		if ( null !== $rows && ( ! is_array( $rows ) || ! array_is_list( $rows ) || count( $rows ) !== count( $keys ) - 1 ) ) {
			return self::vwv_error( 'field' );
		}
		foreach ( $rows ?? array() as $index ) {
			if ( ! is_int( $index ) || $index < 0 || $index >= 100 ) {
				return self::vwv_error( 'field' );
			}
		}
		if ( count( $keys ) > 1 && ! self::vwv_acf_repeater_available() ) {
			return self::vwv_error( 'repeater_tool' );
		}
		$field = get_field_object( $keys[0], $post, false, null !== $rows );
		if ( ! is_array( $field ) || ( $field['key'] ?? null ) !== $keys[0] ) {
			return self::vwv_error( 'field' );
		}
		$value = $field['value'] ?? null;
		foreach ( array_slice( $keys, 1 ) as $depth => $key ) {
			if ( 'repeater' !== ( $field['type'] ?? null ) || ! is_array( $field['sub_fields'] ?? null ) ) {
				return self::vwv_error( 'field' );
			}
			$child = null;
			foreach ( $field['sub_fields'] as $candidate ) {
				if ( is_array( $candidate ) && ( $candidate['key'] ?? null ) === $key ) {
					$child = $candidate;
					break;
				}
			}
			if ( null === $child ) {
				return self::vwv_error( 'field' );
			}
			if ( null !== $rows ) {
				if ( ! is_array( $value ) || ! array_is_list( $value ) || count( $value ) > 100 || ! isset( $value[ $rows[ $depth ] ] ) || ! is_array( $value[ $rows[ $depth ] ] ) || ! array_key_exists( $key, $value[ $rows[ $depth ] ] ) ) {
					return self::vwv_error( 'field' );
				}
				$value = $value[ $rows[ $depth ] ][ $key ];
			}
			$field = $child;
		}
		if ( count( $keys ) > 1 && ! in_array( $field['type'] ?? null, array( 'file', 'image' ), true ) ) {
			return self::vwv_error( 'field' );
		}
		if ( null !== $rows ) {
			$field['value'] = $value;
		}
		return $field;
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
		$destination = '';
		if ( $mapping['email']['enabled'] ) {
			$email = get_field_object( $mapping['email']['field'], $id, false, true );
			if ( ! is_array( $email ) || ( $email['key'] ?? null ) !== $mapping['email']['field'] || 'email' !== ( $email['type'] ?? null ) ) {
				return self::vwv_error( 'email' );
			}
			$destination = self::vwv_email( $email['value'] ?? null );
			if ( is_wp_error( $destination ) ) {
				return $destination;
			}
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
		return self::vwv_complete_native( 'acf', $id, $token['value'] ?? null, $uploads, 'post:' . $id, $destination );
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
		$destination = self::vwv_destination( $mapping, $definitions, $values );
		if ( is_wp_error( $destination ) ) {
			return $destination;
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
		return self::vwv_complete_native( $adapter, $form, $values[ $mapping['token_field'] ] ?? null, $uploads, $native_id, $destination );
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
		if ( ! self::vwv_hex( $secret, 64 ) || ! is_string( $native_id ) || '' === $native_id || strlen( $native_id ) > 128 || ! self::vwv_uploads( $uploads ) ) {
			return self::vwv_error( 'context' );
		}
		$digest      = hash( 'sha256', $secret );
		$destination = self::$vwv_destination;
		$state       = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$opening = self::vwv_opening_prepare(
			$state,
			'submission',
			array(
				'adapter'     => $adapter,
				'form'        => $form,
				'digest'      => $digest,
				'destination' => $destination,
				'uploads'     => $uploads,
				'native_id'   => $native_id,
			)
		);
		if ( is_wp_error( $opening ) ) {
			return $opening;
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $adapter, $form, $digest, $uploads, $native_id, $destination, $opening ) {
				return self::vwv_opening_with(
					$state,
					$opening,
					static function () use ( $state, $adapter, $form, $digest, $uploads, $native_id, $destination ) {
						$forms = self::vwv_namespace( $state );
						if ( is_wp_error( $forms ) ) {
							return $forms;
						}
						$context = $forms['contexts'][ $digest ] ?? null;
						if ( ! is_array( $context ) || $context['adapter'] !== $adapter || $context['form'] !== $form || $context['expires'] <= time() || isset( $forms['receipts'][ $digest ] ) ) {
							return self::vwv_error( 'context' );
						}
						$mapping = self::vwv_current( $state, $context );
						if ( is_wp_error( $mapping ) || ( $mapping['email']['enabled'] && is_wp_error( self::vwv_email( $destination ) ) ) || ( ! $mapping['email']['enabled'] && '' !== $destination ) ) {
							return self::vwv_error( 'requirements' );
						}
						$address  = '' !== $destination ? self::vwv_email_subject( $destination ) : '';
						$subjects = array_filter( array( $context['subject'], $address ) );
						$privacy  = self::vwv_privacy( $state, $subjects, 'complete' );
						if ( is_wp_error( $privacy ) || ( $address && self::vwv_floor( $forms, $address ) > $context['privacy_epoch'] ) || count( $forms['receipts'] ) >= 1000 ) {
							return self::vwv_error( 'privacy' );
						}
						unset( $forms['contexts'][ $digest ] );
						$forms['receipts'][ $digest ] = array_merge(
							$context,
							array(
								'id'                       => $digest,
								'native_id'                => $native_id,
								'uploads'                  => $uploads,
								'created'                  => time(),
								'status'                   => 'pending',
								'destination'              => $destination,
								'address_subject'          => $address,
								'account_subject'          => $context['user'] ? $context['subject'] : '',
								'suppressed_subject_epoch' => 0,
								'suppressed_email_epoch'   => 0,
								'terminal'                 => 0,
								'effect'                   => null,
							)
						);
						return self::vwv_store_state( $state, $forms );
					}
				);
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_process( $digest );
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
		if ( ! self::vwv_hex( $receipt_id, 64 ) ) {
			return self::vwv_error( 'receipt' );
		}
		$state = VWV_Admission::vwv_read();
		$forms = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $forms ) ) {
			return $forms;
		}
		$row = $forms['receipts'][ $receipt_id ] ?? null;
		if ( ! is_array( $row ) || is_wp_error( self::vwv_current( $state, $row ) ) ) {
			return self::vwv_error( 'receipt' );
		}
		if ( 'complete' === $row['status'] ) {
			return array(
				'id'     => $receipt_id,
				'status' => 'complete',
			);
		}
		if ( 'pending' !== $row['status'] || null !== ( $row['effect'] ?? null ) ) {
			return self::vwv_error( 'uncertain' );
		}
		if ( ! is_callable( self::$vwv_bridge ) || ! is_callable( self::$vwv_validator ) ) {
			return self::vwv_error( 'bridge' );
		}
		$opening = self::vwv_opening_prepare( $state, 'claim', array( 'receipt' => $receipt_id ) );
		if ( is_wp_error( $opening ) ) {
			return $opening;
		}
		$claim   = bin2hex( random_bytes( 16 ) );
		$claimed = VWV_Admission::vwv_change(
			static function ( $current ) use ( $receipt_id, $claim, $opening ) {
				return self::vwv_opening_with(
					$current,
					$opening,
					static function () use ( $current, $receipt_id, $claim ) {
						return self::vwv_claim_state( $current, $receipt_id, $claim );
					}
				);
			}
		);
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		try {
			$result = call_user_func( self::$vwv_bridge, $claimed['forms']['receipts'][ $receipt_id ] );
		} catch ( Throwable $error ) {
			$result = self::vwv_error( 'bridge' );
		}
		$saved = VWV_Admission::vwv_change(
			static function ( $current ) use ( $receipt_id, $claim ) {
				$forms = self::vwv_namespace( $current );
				$row   = is_wp_error( $forms ) ? null : ( $forms['receipts'][ $receipt_id ] ?? null );
				if ( ! is_array( $row ) || ( $row['effect']['id'] ?? null ) !== $claim ) {
					return self::vwv_error( 'uncertain' );
				}
				if ( 'complete' !== $row['status'] ) {
					$forms['receipts'][ $receipt_id ]['status']          = 'uncertain';
					$forms['receipts'][ $receipt_id ]['effect']['phase'] = 'uncertain';
				}
				return self::vwv_store_state( $current, $forms );
			}
		);
		if ( is_wp_error( $saved ) || 'complete' !== ( $saved['forms']['receipts'][ $receipt_id ]['status'] ?? null ) ) {
			return is_wp_error( $result ) ? $result : self::vwv_error( 'uncertain' );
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
	/**
	 * Trusted request-local continuity composition.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_continuity = null;

	/**
	 * Trusted request-local validator composition.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_validator = null;

	/**
	 * Trusted request-local privacy composition.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_privacy = null;

	/**
	 * Trusted request-local destination composition.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private static $vwv_destination = '';

	/**
	 * Reads a bounded scalar/array tree without accepting objects.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate value.
	 * @param int   $depth Current nesting depth.
	 * @param int   $nodes Visited element count.
	 * @return bool
	 */
	private static function vwv_tree( $value, $depth, &$nodes ) {
		++$nodes;
		if ( $depth > 24 || $nodes > 40000 ) {
			return false;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $item ) {
				if ( ! self::vwv_tree( $item, $depth + 1, $nodes ) ) {
					return false;
				}
			}
			return true;
		}
		return null === $value || is_string( $value ) || is_int( $value ) || is_bool( $value );
	}

	/**
	 * Checks an exact lowercase hexadecimal identifier.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @param int   $length Exact character count.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Checks a canonical native grant identity or the no-grant sentinel.
	 *
	 * @since 1.0.0
	 * @param mixed $value Grant identifier.
	 * @return bool
	 */
	private static function vwv_grant_id( $value ) {
		return is_string( $value ) && ( '' === $value || ( strlen( $value ) <= 19 && 1 === preg_match( '/^[1-9][0-9]*$/D', $value ) && (string) (int) $value === $value ) );
	}

	/**
	 * Validates configured native field selectors.
	 *
	 * @since 1.0.0
	 * @param string $adapter Adapter identifier.
	 * @param mixed  $value Selector value.
	 * @param bool   $nested Whether nested fields are allowed.
	 * @return bool
	 */
	private static function vwv_selector( $adapter, $value, $nested ) {
		if ( ! is_string( $value ) || strlen( $value ) > 512 ) {
			return false;
		}
		$pattern = 'acf' === $adapter ? ( $nested ? '/^field_[a-zA-Z0-9_]+(?:\.field_[a-zA-Z0-9_]+){0,5}$/D' : '/^field_[a-zA-Z0-9_]+$/D' ) : ( 'cf7' === $adapter ? '/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D' : '/^(?:0|[1-9][0-9]{0,8})$/D' );
		return 1 === preg_match( $pattern, $value );
	}

	/**
	 * Reads the actual manager and current native cookie session.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	private static function vwv_manager() {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		return $user > 0 && is_string( $session ) && '' !== $session && current_user_can( 'manage_vwv' ) && current_user_can( 'manage_options' ) ? array(
			'user'    => $user,
			'session' => hash( 'sha256', $session ),
		) : self::vwv_error( 'permission' );
	}

	/**
	 * Installs the pure server-owned current guest-cookie reader.
	 *
	 * @since 1.0.0
	 * @param callable $reader Genuine current continuity reader.
	 * @return void
	 */
	public static function vwv_set_continuity( callable $reader ) {
		self::$vwv_continuity = $reader;
	}

	/**
	 * Installs the pure native operation evidence verifier.
	 *
	 * @since 1.0.0
	 * @param callable $validator Current immutable evidence verifier.
	 * @return void
	 */
	public static function vwv_set_validator( callable $validator ) {
		self::$vwv_validator = $validator;
	}

	/**
	 * Installs the real registered privacy composition issuer.
	 *
	 * @since 1.0.0
	 * @param callable $issuer Exact candidate privacy issuer.
	 * @return void
	 */
	public static function vwv_set_privacy( callable $issuer ) {
		self::$vwv_privacy = $issuer;
	}

	/**
	 * Derives current account or strictly attested guest continuity.
	 *
	 * @since 1.0.0
	 * @param string $adapter Adapter identifier.
	 * @param int    $form Native form identifier.
	 * @return array|WP_Error
	 */
	private static function vwv_identity( $adapter, $form ) {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		if ( $user > 0 ) {
			return is_string( $session ) && '' !== $session ? array(
				'user'       => $user,
				'session'    => hash( 'sha256', $session ),
				'continuity' => '',
			) : self::vwv_error( 'subject' );
		}
		if ( null !== self::$vwv_runtime_scope ) {
			$scope = self::$vwv_runtime_scope;
			if ( true === ( $scope['identity_error'] ?? false ) ) {
				return self::vwv_error( 'subject' );
			}
			if ( $scope['adapter'] !== $adapter || $scope['form'] !== $form || $scope['identity']['user'] !== $user || $scope['continuity'] !== self::$vwv_continuity || ! hash_equals( $scope['cookies'], self::vwv_runtime_cookies() ) ) {
				return self::vwv_error( 'subject' );
			}
			return $scope['identity'];
		}
		if ( ! is_callable( self::$vwv_continuity ) ) {
			return self::vwv_error( 'subject' );
		}
		try {
			$continuity = call_user_func( self::$vwv_continuity, $adapter, $form );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'subject' );
		}
		return self::vwv_hex( $continuity, 64 ) ? array(
			'user'       => 0,
			'session'    => '',
			'continuity' => $continuity,
		) : self::vwv_error( 'subject' );
	}

	/**
	 * Derives a purpose-separated private account or continuity subject key.
	 *
	 * @since 1.0.0
	 * @param int    $user Actual account identifier or zero.
	 * @param string $continuity Attested guest digest.
	 * @return string
	 */
	private static function vwv_subject( $user, $continuity ) {
		return hash_hmac( 'sha256', $user ? 'forms-account:' . $user : 'forms-guest:' . $continuity, wp_salt( 'auth' ) );
	}

	/**
	 * Derives the exact validated delivery-address privacy key.
	 *
	 * @since 1.0.0
	 * @param string $email Validated address.
	 * @return string
	 */
	public static function vwv_email_subject( $email ) {
		return is_wp_error( self::vwv_email( $email ) ) ? '' : hash_hmac( 'sha256', 'forms-email:' . strtolower( $email ), wp_salt( 'auth' ) );
	}

	/**
	 * Derives the exact native account privacy key without authorizing it.
	 *
	 * @since 1.0.0
	 * @param int $user Native account identifier.
	 * @return string
	 */
	public static function vwv_account_subject( $user ) {
		return is_int( $user ) && $user > 0 ? self::vwv_subject( $user, '' ) : '';
	}

	/**
	 * Validates a single destination without treating it as verified identity.
	 *
	 * @since 1.0.0
	 * @param mixed $value Native processed field value.
	 * @return string|WP_Error
	 */
	private static function vwv_email( $value ) {
		return is_string( $value ) && strlen( $value ) <= 254 && ! preg_match( '/[\r\n\x00]/', $value ) && is_email( $value ) ? strtolower( $value ) : self::vwv_error( 'email' );
	}

	/**
	 * Reads only the configured native scalar email field.
	 *
	 * @since 1.0.0
	 * @param array $mapping Current server mapping.
	 * @param array $definitions Native validated field definitions.
	 * @param array $values Native processed values.
	 * @return string|WP_Error
	 */
	private static function vwv_destination( array $mapping, array $definitions, array $values ) {
		if ( ! $mapping['email']['enabled'] ) {
			return '';
		}
		$field = $mapping['email']['field'];
		return 'email' === ( $definitions[ $field ] ?? null ) ? self::vwv_email( $values[ $field ] ?? null ) : self::vwv_error( 'email' );
	}

	/**
	 * Keeps the native destination request-local during genuine completion.
	 *
	 * @since 1.0.0
	 * @param string $adapter Native adapter.
	 * @param int    $form Native form.
	 * @param mixed  $secret Native processed context.
	 * @param array  $uploads Native upload descriptors.
	 * @param string $native_id Genuine submission identifier.
	 * @param string $destination Native delivery address.
	 * @return array|WP_Error
	 */
	private static function vwv_complete_native( $adapter, $form, $secret, array $uploads, $native_id, $destination ) {
		$previous              = self::$vwv_destination;
		self::$vwv_destination = $destination;
		try {
			return self::vwv_complete( $adapter, $form, $secret, $uploads, $native_id );
		} finally {
			self::$vwv_destination = $previous;
		}
	}

	/**
	 * Validates namespace bounds before returning a pure candidate.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @param array $forms Proposed namespace.
	 * @return array|WP_Error
	 */
	private static function vwv_store_state( array $state, array $forms ) {
		$state['forms'] = $forms;
		$valid          = self::vwv_namespace( $state );
		return is_wp_error( $valid ) ? $valid : $state;
	}

	/**
	 * Fingerprints one adapter flag and its configured mapping revisions.
	 *
	 * @since 1.0.0
	 * @param array  $forms Normalized namespace.
	 * @param string $adapter Adapter identifier.
	 * @return string
	 */
	private static function vwv_configuration_digest( array $forms, $adapter ) {
		return hash( 'sha256', wp_json_encode( array( $forms['enabled'][ $adapter ] ?? false, $forms['mappings'][ $adapter ] ?? array() ) ) );
	}

	/**
	 * Validates retained context types without reviving legacy identity.
	 *
	 * @since 1.0.0
	 * @param mixed $row Context or receipt.
	 * @return bool
	 */
	private static function vwv_context_row( $row ) {
		if ( ! is_array( $row ) || ! is_string( $row['adapter'] ?? null ) || ! isset( self::vwv_hooks()[ $row['adapter'] ] ) || ! is_int( $row['form'] ?? null ) || $row['form'] < 1 || ! is_int( $row['file'] ?? null ) || $row['file'] < 0 || ! self::vwv_grant_id( $row['grant'] ?? null ) || ! is_int( $row['user'] ?? null ) || $row['user'] < 0 || ! is_string( $row['session'] ?? null ) || ! is_string( $row['grant_fingerprint'] ?? null ) || ! self::vwv_hex( $row['revision'] ?? null, 32 ) || ! is_int( $row['expires'] ?? null ) || ! is_array( $row['targets'] ?? null ) || ! array_is_list( $row['targets'] ) || count( $row['targets'] ) > 100 ) {
			return false;
		}
		foreach ( array( 'subject', 'continuity' ) as $key ) {
			if ( isset( $row[ $key ] ) && '' !== $row[ $key ] && ! self::vwv_hex( $row[ $key ], 64 ) ) {
				return false;
			}
		}
		$seen = array();
		foreach ( $row['targets'] as $target ) {
			if ( ! is_array( $target ) || count( $target ) !== 4 || ! is_int( $target['file'] ?? null ) || $target['file'] < 1 || ! is_string( $target['required'] ?? null ) || ! preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $target['required'] ) || ! self::vwv_hex( $target['policy_fingerprint'] ?? null, 64 ) || ! is_string( $target['workflow_revision'] ?? null ) || strlen( $target['workflow_revision'] ) > 128 ) {
				return false;
			}
			$key = $target['file'] . ':' . $target['required'];
			if ( isset( $seen[ $key ] ) ) {
				return false;
			}
			$seen[ $key ] = true;
		}
		return ! isset( $row['privacy_epoch'] ) || ( is_int( $row['privacy_epoch'] ) && $row['privacy_epoch'] >= 0 );
	}

	/**
	 * Validates retained native upload descriptors and association bounds.
	 *
	 * @since 1.0.0
	 * @param mixed $uploads Native descriptors.
	 * @return bool
	 */
	private static function vwv_uploads( $uploads ) {
		if ( ! is_array( $uploads ) || ! array_is_list( $uploads ) || count( $uploads ) > 100 ) {
			return false;
		}
		$bytes = 0;
		foreach ( $uploads as $upload ) {
			if ( ! is_array( $upload ) || array_diff( array_keys( $upload ), array( 'field', 'rows', 'attachment', 'locator', 'source', 'native_value' ) ) || ! is_string( $upload['field'] ?? null ) || strlen( $upload['field'] ) > 512 || ! is_array( $upload['rows'] ?? null ) || ! array_is_list( $upload['rows'] ) || count( $upload['rows'] ) > 8 || ! is_int( $upload['attachment'] ?? null ) || $upload['attachment'] < 0 || ! is_string( $upload['locator'] ?? null ) || strlen( $upload['locator'] ) > 2048 || str_contains( $upload['locator'], "\0" ) || ! in_array( $upload['source'] ?? null, array( 'native_value', 'native_temporary', 'native_locator', 'attachment' ), true ) ) {
				return false;
			}
			foreach ( $upload['rows'] as $index ) {
				if ( ! is_int( $index ) || $index < 0 || $index > 1000 ) {
					return false;
				}
			}
			if ( 'native_value' === $upload['source'] ) {
				$nodes = 0;
				if ( ! array_key_exists( 'native_value', $upload ) || ! self::vwv_native_value( $upload['native_value'], 0, $nodes ) ) {
					return false;
				}
				$bytes += strlen( wp_json_encode( $upload['native_value'] ) );
			}
		}
		return $bytes <= 65536;
	}

	/**
	 * Validates receipt and durable effect types without treating them as evidence.
	 *
	 * @since 1.0.0
	 * @param mixed  $row Retained receipt.
	 * @param string $key Receipt identifier.
	 * @return bool
	 */
	private static function vwv_receipt_row( $row, $key ) {
		if ( ! self::vwv_context_row( $row ) || array_diff( array_keys( $row ), array( 'user', 'session', 'continuity', 'adapter', 'form', 'file', 'grant', 'grant_fingerprint', 'expires', 'revision', 'targets', 'subject', 'privacy_epoch', 'id', 'native_id', 'uploads', 'created', 'status', 'destination', 'address_subject', 'account_subject', 'suppressed_subject_epoch', 'suppressed_email_epoch', 'terminal', 'effect' ) ) || ( $row['id'] ?? null ) !== $key || ! is_string( $row['native_id'] ?? null ) || '' === $row['native_id'] || strlen( $row['native_id'] ) > 128 || ! self::vwv_uploads( $row['uploads'] ?? null ) || ! is_int( $row['created'] ?? null ) || $row['created'] < 0 || ! in_array( $row['status'] ?? null, array( 'pending', 'claimed', 'uncertain', 'complete', 'failed', 'suppressed' ), true ) ) {
			return false;
		}
		foreach ( array( 'account_subject', 'address_subject' ) as $subject ) {
			if ( isset( $row[ $subject ] ) && '' !== $row[ $subject ] && ! self::vwv_hex( $row[ $subject ], 64 ) ) {
				return false;
			}
		}
		foreach ( array( 'suppressed_subject_epoch', 'suppressed_email_epoch', 'terminal' ) as $integer ) {
			if ( isset( $row[ $integer ] ) && ( ! is_int( $row[ $integer ] ) || $row[ $integer ] < 0 ) ) {
				return false;
			}
		}
		if ( isset( $row['destination'] ) && ( ! is_string( $row['destination'] ) || ( '' !== $row['destination'] && is_wp_error( self::vwv_email( $row['destination'] ) ) ) ) ) {
			return false;
		}
		$effect = $row['effect'] ?? null;
		if ( null !== $effect && ( ! is_array( $effect ) || ! self::vwv_hex( $effect['id'] ?? null, 32 ) || ! self::vwv_hex( $effect['fingerprint'] ?? null, 64 ) || ! is_int( $effect['started'] ?? null ) || ! in_array( $effect['phase'] ?? null, array( 'claimed', 'uncertain', 'complete' ), true ) || ! is_array( $effect['items'] ?? null ) || ! array_is_list( $effect['items'] ) || count( $effect['items'] ) > 100 || ! is_array( $effect['links'] ?? null ) || ! array_key_exists( 'job', $effect ) ) ) {
			return false;
		}
		if ( null !== $effect && ( count( $effect['items'] ) !== count( $row['uploads'] ) || ( 'complete' === $row['status'] && 'complete' !== $effect['phase'] ) || ( 'pending' === $row['status'] ) ) ) {
			return false;
		}
		return null === $effect || self::vwv_effect_row( $effect );
	}

	/**
	 * Reads the existing privacy epoch and preserves malformed-present failures.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @param bool  $lease Whether the current privacy lease is allowed.
	 * @return int|WP_Error
	 */
	private static function vwv_epoch( array $state, $lease = false ) {
		if ( array_key_exists( 'reports', $state ) && ! is_array( $state['reports'] ) ) {
			return self::vwv_error( 'privacy' );
		}
		$reports = $state['reports'] ?? array();
		$work    = array_key_exists( 'privacy_work', $reports ) ? $reports['privacy_work'] : array(
			'schema' => 1,
			'epoch'  => 0,
			'lease'  => null,
			'runs'   => array(),
		);
		if ( ! is_array( $work ) || 1 !== ( $work['schema'] ?? null ) || ! is_int( $work['epoch'] ?? null ) || $work['epoch'] < 0 || $work['epoch'] >= PHP_INT_MAX - 1 || ! is_array( $work['runs'] ?? null ) || count( $work['runs'] ) > 8 || ! array_key_exists( 'lease', $work ) || ( ! $lease && null !== $work['lease'] ) ) {
			return self::vwv_error( 'privacy' );
		}
		return $work['epoch'];
	}

	/**
	 * Requires exact real privacy composition for the current namespace.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param array  $subjects Actual purpose-separated subjects.
	 * @param string $operation Current personal operation.
	 * @return array|WP_Error
	 */
	private static function vwv_privacy( array $state, array $subjects, $operation ) {
		$epoch    = self::vwv_epoch( $state );
		$subjects = array_values( array_unique( $subjects ) );
		sort( $subjects, SORT_STRING );
		if ( is_wp_error( $epoch ) || ! is_callable( self::$vwv_privacy ) || count( $subjects ) > 102 ) {
			return self::vwv_error( 'privacy' );
		}
		foreach ( $subjects as $subject ) {
			if ( ! self::vwv_hex( $subject, 64 ) ) {
				return self::vwv_error( 'privacy' );
			}
		}
		$expected = array(
			'schema'    => 1,
			'epoch'     => $epoch,
			'namespace' => hash( 'sha256', maybe_serialize( $state['forms'] ?? array() ) ),
			'subjects'  => $subjects,
		);
		if ( null !== self::$vwv_runtime_scope ) {
			$scope  = self::$vwv_runtime_scope;
			$key    = hash( 'sha256', maybe_serialize( array( $operation, $subjects ) ) );
			$actual = $scope['privacy'][ $key ] ?? null;
			return $scope['issuer'] === self::$vwv_privacy && $actual === $expected ? $expected : self::vwv_error( 'privacy' );
		}
		try {
			$actual = call_user_func( self::$vwv_privacy, $state, $subjects, $operation );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'privacy' );
		}
		return $actual === $expected ? $expected : self::vwv_error( 'privacy' );
	}

	/**
	 * Reads a monotonic exact-subject suppression floor.
	 *
	 * @since 1.0.0
	 * @param array  $forms Normalized namespace.
	 * @param string $subject Purpose-separated subject key.
	 * @return int
	 */
	private static function vwv_floor( array $forms, $subject ) {
		return $forms['receipts'][ 'subject:' . $subject ]['epoch'] ?? 0;
	}

	/**
	 * Checks the actual actor, mapping, scope and privacy on a candidate.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @param array $row Context or receipt.
	 * @param bool  $promotion Whether delivery-address promotion is required.
	 * @param bool  $actor Whether the actual submitter must be current.
	 * @return array|WP_Error
	 */
	private static function vwv_current( array $state, array $row, $promotion = true, $actor = true ) {
		$identity = self::vwv_identity( $row['adapter'], $row['form'] );
		$forms    = self::vwv_namespace( $state );
		$mapping  = self::vwv_mapping( $state, $row['adapter'], $row['form'] );
		if ( ( $actor && is_wp_error( $identity ) ) || is_wp_error( $forms ) || is_wp_error( $mapping ) || ! isset( $row['privacy_epoch'], $row['subject'], $row['continuity'] ) || ( $actor && array_intersect_key( $row, $identity ) !== $identity ) || $mapping['revision'] !== $row['revision'] || self::vwv_floor( $forms, $row['subject'] ) > $row['privacy_epoch'] || ( $row['suppressed_subject_epoch'] ?? 0 ) > 0 || ( $mapping['upload_owner'] && ! get_userdata( $mapping['upload_owner'] ) ) ) {
			return self::vwv_error( 'subject' );
		}
		$targets = self::vwv_targets( $state, $mapping, $row['file'] );
		$grant   = 0 === $row['file'] ? '' : self::vwv_grant( $state, $row['file'], $row['user'], $row['grant'] );
		if ( is_wp_error( $targets ) || is_wp_error( $grant ) || $targets !== $row['targets'] || ! hash_equals( $row['grant_fingerprint'], $grant ) ) {
			return self::vwv_error( 'requirements' );
		}
		$address = $row['address_subject'] ?? '';
		if ( $promotion && ( ( $row['suppressed_email_epoch'] ?? 0 ) > 0 || ( $address && self::vwv_floor( $forms, $address ) > $row['privacy_epoch'] ) ) ) {
			return self::vwv_error( 'privacy' );
		}
		$privacy = self::vwv_privacy( $state, array_filter( array( $row['subject'], $promotion ? $address : '' ) ), 'current' );
		return is_wp_error( $privacy ) ? $privacy : $mapping;
	}

	/**
	 * Claims one existing receipt without external effects or expiry takeover.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param string $receipt Receipt identifier.
	 * @param string $claim Server-generated claim identifier.
	 * @return array|WP_Error
	 */
	private static function vwv_claim_state( array $state, $receipt, $claim ) {
		$forms = self::vwv_namespace( $state );
		$row   = is_wp_error( $forms ) ? null : ( $forms['receipts'][ $receipt ] ?? null );
		if ( ! is_array( $row ) || 'pending' !== $row['status'] || null !== ( $row['effect'] ?? null ) || is_wp_error( self::vwv_current( $state, $row ) ) ) {
			return self::vwv_error( 'uncertain' );
		}
		$items = array();
		foreach ( $row['uploads'] as $ordinal => $upload ) {
			$item    = hash( 'sha256', wp_json_encode( array( $upload['field'], $upload['rows'], $ordinal ) ) );
			$items[] = array(
				'item'      => $item,
				'operation' => substr( hash_hmac( 'sha256', $claim . ':' . $item, wp_salt( 'auth' ) ), 0, 32 ),
				'status'    => 'reserved',
			);
		}
		$forms['receipts'][ $receipt ]['status'] = 'claimed';
		$forms['receipts'][ $receipt ]['effect'] = array(
			'id'          => $claim,
			'fingerprint' => hash( 'sha256', maybe_serialize( $row ) ),
			'started'     => time(),
			'phase'       => 'claimed',
			'items'       => $items,
			'links'       => array(),
			'job'         => null,
		);
		return self::vwv_store_state( $state, $forms );
	}

	/**
	 * Validates a request-local proof through the real pure native verifier.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param array  $row Claimed receipt.
	 * @param string $proof Opaque request-local proof handle.
	 * @param string $phase Exact native verification phase.
	 * @return array|WP_Error
	 */
	private static function vwv_evidence( array $state, array $row, $proof, $phase ) {
		if ( ! self::vwv_hex( $proof, 64 ) || ! is_callable( self::$vwv_validator ) || ! is_array( $row['effect'] ?? null ) || is_wp_error( self::vwv_current( $state, $row, true, 'job' !== $phase ) ) ) {
			return self::vwv_error( 'proof' );
		}
		try {
			$facts = call_user_func( self::$vwv_validator, $state, $row, $row['effect'], $proof, $phase );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'proof' );
		}
		if ( ! is_array( $facts ) || 1 !== ( $facts['schema'] ?? null ) || ! is_int( $facts['issued'] ?? null ) || ! is_int( $facts['expires'] ?? null ) || $facts['issued'] > time() || $facts['issued'] < time() - 30 || $facts['expires'] <= time() || $facts['expires'] > $facts['issued'] + 30 || ( $facts['receipt'] ?? null ) !== $row['id'] || ( $facts['effect'] ?? null ) !== $row['effect']['id'] || ( $facts['fingerprint'] ?? null ) !== $row['effect']['fingerprint'] ) {
			return self::vwv_error( 'proof' );
		}
		$nodes = 0;
		return self::vwv_tree( $facts, 0, $nodes ) ? $facts : self::vwv_error( 'proof' );
	}

	/**
	 * Persists verified exact source reservations in the same candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param string $receipt Claimed receipt identifier.
	 * @param string $claim Exact durable claim.
	 * @param string $proof Opaque native evidence handle.
	 * @return array|WP_Error
	 */
	public static function vwv_effect_state( array $state, $receipt, $claim, $proof ) {
		if ( null === self::$vwv_runtime_scope ) {
			return self::vwv_runtime_with(
				$state,
				$receipt,
				$claim,
				static function () use ( $state, $receipt, $claim, $proof ) {
					return self::vwv_effect_state( $state, $receipt, $claim, $proof );
				}
			);
		}
		$prepared = self::vwv_runtime_snapshot( $state, $receipt, $claim );
		if ( is_wp_error( $prepared ) || self::$vwv_runtime_scope['key'] !== $prepared['key'] || self::$vwv_runtime_scope['deadline'] !== $prepared['deadline'] ) {
			return self::vwv_error( 'candidate' );
		}
		$forms = self::vwv_namespace( $state );
		$row   = is_wp_error( $forms ) ? null : ( $forms['receipts'][ $receipt ] ?? null );
		if ( ! is_array( $row ) || ! self::vwv_hex( $claim, 32 ) || ( $row['effect']['id'] ?? null ) !== $claim || ! in_array( $row['status'], array( 'claimed', 'uncertain' ), true ) ) {
			return self::vwv_error( 'claim' );
		}
		$facts = self::vwv_evidence( $state, $row, $proof, 'reserve' );
		if ( is_wp_error( $facts ) || ! is_array( $facts['items'] ?? null ) || ! array_is_list( $facts['items'] ) || count( $facts['items'] ) !== count( $row['effect']['items'] ) || array_diff( array_keys( $facts ), array( 'schema', 'issued', 'expires', 'receipt', 'effect', 'fingerprint', 'items' ) ) ) {
			return self::vwv_error( 'proof' );
		}
		foreach ( $facts['items'] as $index => $item ) {
			$original = $row['effect']['items'][ $index ];
			$source   = $item['source'] ?? null;
			if ( ! is_array( $item ) || array_diff( array_keys( $item ), array( 'item', 'operation', 'source' ) ) || ( $item['item'] ?? null ) !== $original['item'] || ( $item['operation'] ?? null ) !== $original['operation'] || ! is_array( $source ) || count( $source ) !== 3 || ! is_string( $source['original'] ?? null ) || '' === $source['original'] || strlen( $source['original'] ) > 4096 || str_contains( $source['original'], "\0" ) || ! is_int( $source['size'] ?? null ) || $source['size'] < 0 || ! self::vwv_hex( $source['sha256'] ?? null, 64 ) || ( isset( $original['source'] ) && $original['source'] !== $source ) ) {
				return self::vwv_error( 'source' );
			}
			$forms['receipts'][ $receipt ]['effect']['items'][ $index ]['source'] = $source;
		}
		return self::vwv_store_state( $state, $forms );
	}

	/**
	 * Commits only actual verified publications and scoped native grants.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param string $receipt Claimed receipt identifier.
	 * @param string $claim Exact durable claim.
	 * @param string $proof Opaque native completion handle.
	 * @return array|WP_Error
	 */
	public static function vwv_finalize_state( array $state, $receipt, $claim, $proof ) {
		if ( null === self::$vwv_runtime_scope ) {
			return self::vwv_runtime_with(
				$state,
				$receipt,
				$claim,
				static function () use ( $state, $receipt, $claim, $proof ) {
					return self::vwv_finalize_state( $state, $receipt, $claim, $proof );
				}
			);
		}
		$prepared = self::vwv_runtime_snapshot( $state, $receipt, $claim );
		if ( is_wp_error( $prepared ) || self::$vwv_runtime_scope['key'] !== $prepared['key'] || self::$vwv_runtime_scope['deadline'] !== $prepared['deadline'] ) {
			return self::vwv_error( 'candidate' );
		}
		$forms = self::vwv_namespace( $state );
		$row   = is_wp_error( $forms ) ? null : ( $forms['receipts'][ $receipt ] ?? null );
		if ( ! is_array( $row ) || ( $row['effect']['id'] ?? null ) !== $claim || ! in_array( $row['status'], array( 'claimed', 'uncertain' ), true ) ) {
			return self::vwv_error( 'claim' );
		}
		$facts = self::vwv_evidence( $state, $row, $proof, 'complete' );
		if ( is_wp_error( $facts ) || array_diff( array_keys( $facts ), array( 'schema', 'issued', 'expires', 'receipt', 'effect', 'fingerprint', 'outputs', 'grants', 'job' ) ) || ! is_array( $facts['outputs'] ?? null ) || ! array_is_list( $facts['outputs'] ) || count( $facts['outputs'] ) !== count( $row['effect']['items'] ) || ! is_array( $facts['grants'] ?? null ) || ! array_is_list( $facts['grants'] ) || count( $facts['grants'] ) > 200 || ! array_key_exists( 'job', $facts ) || ! self::vwv_job( $facts['job'] ) || ( null !== $facts['job'] && ! self::vwv_job_binding( $state, $row, $facts['job'] ) ) ) {
			return self::vwv_error( 'proof' );
		}
		$mapping  = self::vwv_mapping( $state, $row['adapter'], $row['form'] );
		$expected = array();
		foreach ( $row['targets'] as $target ) {
			$expected[ $target['file'] . ':' . $target['required'] ] = true;
		}
		$files = array();
		foreach ( $facts['outputs'] as $index => $output ) {
			$item = $row['effect']['items'][ $index ];
			if ( ! self::vwv_publication( $output, $item ) || isset( $files[ $output['file'] ] ) || in_array( $output['file'], array_column( $row['targets'], 'file' ), true ) ) {
				return self::vwv_error( 'publication' );
			}
			$files[ $output['file'] ] = true;
			if ( $mapping['email']['enabled'] ) {
				$expected[ $output['file'] . ':' ] = true;
			}
			$forms['receipts'][ $receipt ]['effect']['items'][ $index ]['status']      = 'published';
			$forms['receipts'][ $receipt ]['effect']['items'][ $index ]['publication'] = array_diff_key( $output, array_flip( array( 'item', 'operation' ) ) );
		}
		$grant_files = array();
		foreach ( $facts['grants'] as $link ) {
			if ( ! is_array( $link ) || ! is_int( $link['file'] ?? null ) || ! is_string( $link['required'] ?? null ) ) {
				return self::vwv_error( 'grant' );
			}
			$key = $link['file'] . ':' . $link['required'];
			if ( ! isset( $expected[ $key ] ) || count( $link ) !== 3 || ! self::vwv_grant_id( $link['grant'] ?? null ) || '' === $link['grant'] || is_wp_error( self::vwv_grant( $state, $link['file'], $row['user'], $link['grant'] ) ) ) {
				return self::vwv_error( 'grant' );
			}
			if ( isset( $grant_files[ $link['file'] ] ) && $grant_files[ $link['file'] ] !== $link['grant'] ) {
				return self::vwv_error( 'grant' );
			}
			$grant_files[ $link['file'] ] = $link['grant'];
			unset( $expected[ $key ] );
		}
		if ( $expected ) {
			return self::vwv_error( 'grant' );
		}
		$forms['receipts'][ $receipt ]['effect']['links'] = $facts['grants'];
		$forms['receipts'][ $receipt ]['effect']['job']   = $facts['job'];
		$forms['receipts'][ $receipt ]['effect']['phase'] = 'complete';
		$forms['receipts'][ $receipt ]['status']          = 'complete';
		$mapping = self::vwv_mapping( $state, $row['adapter'], $row['form'] );
		$mail    = $mapping['email']['enabled'] && $facts['grants'] ? ( null === $facts['job'] ? 'pending' : 'queued' ) : 'off';
		$forms['receipts'][ $receipt ]['effect']['mail'] = $mail;
		$forms['receipts'][ $receipt ]['terminal']       = 'off' === $mail ? time() : 0;
		return self::vwv_store_state( $state, $forms );
	}

	/**
	 * Validates actual immutable output fields against reserved source bytes.
	 *
	 * @since 1.0.0
	 * @param mixed $output Verified native publication fields.
	 * @param array $item Durable source reservation.
	 * @return bool
	 */
	private static function vwv_publication( $output, array $item ) {
		return is_array( $output ) && count( $output ) === 7 && ( $output['item'] ?? null ) === $item['item'] && ( $output['operation'] ?? null ) === $item['operation'] && is_int( $output['file'] ?? null ) && $output['file'] > 0 && self::vwv_hex( $output['version'] ?? null, 24 ) && self::vwv_hex( $output['member'] ?? null, 24 ) && is_array( $item['source'] ?? null ) && ( $output['sha256'] ?? null ) === $item['source']['sha256'] && ( $output['size'] ?? null ) === $item['source']['size'];
	}

	/**
	 * Checks a native queue receipt shape without fabricating enqueue authority.
	 *
	 * @since 1.0.0
	 * @param mixed $job Actual verified job receipt or null.
	 * @return bool
	 */
	private static function vwv_job( $job ) {
		return null === $job || ( is_array( $job ) && count( $job ) === 3 && is_int( $job['id'] ?? null ) && $job['id'] > 0 && self::vwv_hex( $job['key'] ?? null, 64 ) && self::vwv_hex( $job['payload_digest'] ?? null, 64 ) );
	}

	/**
	 * Checks an existing native-form proof against the current receipt candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param array  $proof Existing Workflow proof.
	 * @param int    $file Exact protected file.
	 * @param int    $user Actual subject.
	 * @param string $required Exact requirement.
	 * @param string $grant Exact native grant.
	 * @return bool
	 */
	public static function vwv_native_proof( array $state, array $proof, $file, $user, $required, $grant ) {
		$binding = $proof['native'] ?? null;
		$forms   = self::vwv_namespace( $state );
		$row     = is_array( $binding ) && ! is_wp_error( $forms ) ? ( $forms['receipts'][ $binding['receipt'] ?? '' ] ?? null ) : null;
		if ( ! is_array( $row ) || 'complete' !== $row['status'] || 'complete' !== ( $row['effect']['phase'] ?? null ) || ( $binding['effect'] ?? null ) !== $row['effect']['id'] || ( $binding['revision'] ?? null ) !== $row['revision'] || $row['user'] !== $user || '' !== ( $proof['email'] ?? null ) || is_wp_error( self::vwv_current( $state, $row, false, false ) ) || ( ! $user && ( $row['suppressed_email_epoch'] ?? 0 ) > 0 ) ) {
			return false;
		}
		foreach ( $row['effect']['links'] as $link ) {
			if ( $link['file'] === $file && $link['required'] === $required && $link['grant'] === $grant ) {
				$fingerprint = self::vwv_grant( $state, $file, $user, $grant );
				return is_string( $fingerprint ) && hash_equals( $binding['grant_fingerprint'] ?? '', $fingerprint );
			}
		}
		return false;
	}

	/**
	 * Returns exact-subject safe privacy data without authorizing disclosure.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission candidate.
	 * @param string $subject Genuine Reports subject key.
	 * @return array|WP_Error
	 */
	public static function vwv_inventory( array $state, $subject ) {
		$forms = self::vwv_namespace( $state );
		$epoch = self::vwv_epoch( $state, true );
		if ( ! self::vwv_hex( $subject, 64 ) || is_wp_error( $forms ) || is_wp_error( $epoch ) ) {
			return self::vwv_error( 'privacy' );
		}
		$result = array(
			'schema'   => 1,
			'subject'  => $subject,
			'epoch'    => $epoch,
			'floor'    => self::vwv_floor( $forms, $subject ),
			'contexts' => array(),
			'receipts' => array(),
		);
		foreach ( $forms['contexts'] as $key => $context ) {
			if ( ( $context['subject'] ?? null ) === $subject ) {
				$result['contexts'][ $key ] = array_intersect_key( $context, array_flip( array( 'adapter', 'form', 'file', 'expires', 'privacy_epoch' ) ) );
			}
		}
		foreach ( $forms['receipts'] as $key => $row ) {
			$account = ( $row['account_subject'] ?? null ) === $subject;
			$address = ( $row['address_subject'] ?? null ) === $subject;
			if ( ! $account && ! $address ) {
				continue;
			}
			$projection                 = array_intersect_key( $row, array_flip( array( 'adapter', 'form', 'file', 'created', 'status', 'privacy_epoch', 'suppressed_subject_epoch', 'suppressed_email_epoch', 'terminal' ) ) );
			$projection['binding']      = $account ? array(
				'kind' => 'account',
				'user' => $row['user'],
			) : array(
				'kind'        => 'email',
				'destination' => $row['destination'],
			);
			$projection['effect']       = null === ( $row['effect'] ?? null ) ? null : array(
				'id'    => $row['effect']['id'],
				'phase' => $row['effect']['phase'],
			);
			$result['receipts'][ $key ] = $projection;
		}
		return $result;
	}

	/**
	 * Suppresses one exact personal binding under genuine Reports authorization.
	 *
	 * @since 1.0.0
	 * @param array  $state Genuine Reports erase candidate.
	 * @param string $subject Exact authorized subject key.
	 * @return array|WP_Error
	 */
	public static function vwv_erase_state( array $state, $subject ) {
		$forms = self::vwv_namespace( $state );
		$epoch = self::vwv_epoch( $state, true );
		if ( ! self::vwv_hex( $subject, 64 ) || is_wp_error( $forms ) || is_wp_error( $epoch ) ) {
			return self::vwv_error( 'privacy' );
		}
		$floor = max( self::vwv_floor( $forms, $subject ), $epoch + 1 );
		foreach ( $forms['contexts'] as $key => $row ) {
			if ( ( $row['subject'] ?? null ) === $subject ) {
				unset( $forms['contexts'][ $key ] );
			}
		}
		foreach ( $forms['receipts'] as $key => $row ) {
			if ( ( $row['account_subject'] ?? null ) === $subject ) {
				$forms['receipts'][ $key ]['user']                     = 0;
				$forms['receipts'][ $key ]['session']                  = '';
				$forms['receipts'][ $key ]['continuity']               = '';
				$forms['receipts'][ $key ]['subject']                  = '';
				$forms['receipts'][ $key ]['account_subject']          = '';
				$forms['receipts'][ $key ]['suppressed_subject_epoch'] = max( $row['suppressed_subject_epoch'], $floor );
			}
			if ( ( $row['address_subject'] ?? null ) === $subject ) {
				$forms['receipts'][ $key ]['destination']            = '';
				$forms['receipts'][ $key ]['address_subject']        = '';
				$forms['receipts'][ $key ]['suppressed_email_epoch'] = max( $row['suppressed_email_epoch'], $floor );
				if ( ! $row['user'] ) {
					$forms['receipts'][ $key ]['continuity']               = '';
					$forms['receipts'][ $key ]['subject']                  = '';
					$forms['receipts'][ $key ]['suppressed_subject_epoch'] = max( $row['suppressed_subject_epoch'], $floor );
				}
			}
		}
		$forms['receipts'][ 'subject:' . $subject ] = array(
			'kind'    => 'suppression',
			'subject' => $subject,
			'epoch'   => $floor,
		);
		return self::vwv_store_state( $state, $forms );
	}

	/**
	 * Returns manager-only configuration without receipt or credential data.
	 *
	 * @since 1.0.0
	 * @param string $adapter Adapter identifier.
	 * @param int    $form Optional native form identifier.
	 * @return array|WP_Error
	 */
	public static function vwv_configuration( $adapter, $form = 0 ) {
		if ( is_wp_error( self::vwv_manager() ) || ! is_string( $adapter ) || ! isset( self::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 0 ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		$forms = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $forms ) ) {
			return $forms;
		}
		return array(
			'enabled'            => $forms['enabled'][ $adapter ] ?? false,
			'digest'             => self::vwv_configuration_digest( $forms, $adapter ),
			'mapping'            => $form ? ( $forms['mappings'][ $adapter ][ $form ] ?? null ) : null,
			'installed_active'   => self::vwv_loaded( $adapter ),
			'privacy_configured' => is_callable( self::$vwv_privacy ),
			'runtime_configured' => is_callable( self::$vwv_bridge ) && is_callable( self::$vwv_validator ),
		);
	}

	/**
	 * Prunes only known terminal unreferenced receipts under existing retention.
	 *
	 * @since 1.0.0
	 * @param int $limit Maximum terminal rows to remove.
	 * @return array|WP_Error
	 */
	public static function vwv_prune( $limit = 50 ) {
		$actor = self::vwv_manager();
		$days  = VWV_Store::vwv_settings()['retention_days'] ?? null;
		if ( is_wp_error( $actor ) || ! is_int( $limit ) || $limit < 1 || $limit > 100 || ! is_int( $days ) || $days < 0 || $days > 3650 ) {
			return self::vwv_error( 'permission' );
		}
		$removed = 0;
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $actor, $days, $limit, &$removed ) {
				$removed = 0;
				$forms   = self::vwv_namespace( $state );
				if ( is_wp_error( $forms ) || self::vwv_manager() !== $actor || ( VWV_Store::vwv_settings()['retention_days'] ?? null ) !== $days ) {
					return self::vwv_error( 'revision' );
				}
				foreach ( $forms['receipts'] as $key => $row ) {
					if ( ! $days || $removed >= $limit || ! self::vwv_hex( $key, 64 ) || 'complete' !== $row['status'] || ! is_int( $row['terminal'] ?? null ) || ! $row['terminal'] || $row['terminal'] > time() - $days * DAY_IN_SECONDS || ( null !== ( $row['effect']['job'] ?? null ) && ! in_array( $row['effect']['mail'] ?? '', array( 'accepted', 'failed' ), true ) ) ) {
						continue;
					}
					$mapping = self::vwv_mapping( $state, $row['adapter'], $row['form'] );
					if ( is_wp_error( $mapping ) || ( $mapping['email']['enabled'] && ! in_array( $row['effect']['mail'] ?? '', array( 'accepted', 'failed' ), true ) ) ) {
						continue;
					}
					$referenced = false;
					foreach ( $state['workflows']['proofs'] ?? array() as $proof ) {
						if ( ( $proof['native']['receipt'] ?? null ) === $key && ( $proof['expires'] ?? PHP_INT_MAX ) > time() ) {
							$referenced = true;
						}
					}
					if ( ! $referenced ) {
						unset( $forms['receipts'][ $key ] );
						++$removed;
					}
				}
				return self::vwv_store_state( $state, $forms );
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'removed'        => $removed,
			'retained'       => count( $result['forms']['receipts'] ),
			'retention_days' => $days,
		);
	}
	/**
	 * Installs the pure existing-file entry authority verifier.
	 *
	 * @since 1.0.0
	 * @param callable $validator Actual verified account or scoped-grant entry reader.
	 * @return void
	 */
	public static function vwv_set_entry( callable $validator ) {
		self::$vwv_entry = $validator;
	}

	/**
	 * Requires actual existing-file entry authority rather than a known grant ID.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param int    $file Exact requested protected file.
	 * @param string $grant Native grant or no-grant sentinel.
	 * @param string $fingerprint Current stable grant fingerprint.
	 * @param array  $identity Actual current subject.
	 * @return bool
	 */
	private static function vwv_entry( array $state, $file, $grant, $fingerprint, array $identity ) {
		if ( 0 === $file ) {
			return '' === $grant;
		}
		if ( ! is_callable( self::$vwv_entry ) ) {
			return false;
		}
		$expected = array_merge(
			array(
				'schema'      => 1,
				'file'        => $file,
				'grant'       => $grant,
				'fingerprint' => $fingerprint,
			),
			$identity
		);
		if ( null !== self::$vwv_runtime_scope ) {
			$scope = self::$vwv_runtime_scope;
			return isset( $scope['opening_entry'], $scope['entry'] ) && $scope['entry'] === self::$vwv_entry && $scope['opening_entry'] === $expected && self::vwv_opening_current( $state, $scope );
		}
		try {
			return call_user_func( self::$vwv_entry, $state, $file, $grant, $identity ) === $expected;
		} catch ( Throwable $error ) {
			return false;
		}
	}

	/**
	 * Checks every durable effect field before any consumer reads it.
	 *
	 * @since 1.0.0
	 * @param array $effect Durable effect candidate.
	 * @return bool
	 */
	private static function vwv_effect_row( array $effect ) {
		if ( array_diff( array_keys( $effect ), array( 'id', 'fingerprint', 'started', 'phase', 'items', 'links', 'job', 'mail', 'mail_attempt' ) ) || count( $effect['links'] ) > 200 || ! array_is_list( $effect['links'] ) || ! self::vwv_job( $effect['job'] ) || ( isset( $effect['mail'] ) && ! in_array( $effect['mail'], array( 'off', 'pending', 'queued', 'accepted', 'failed', 'uncertain', 'suppressed' ), true ) ) ) {
			return false;
		}
		if ( array_key_exists( 'mail_attempt', $effect ) && ( ! is_int( $effect['mail_attempt'] ) || $effect['mail_attempt'] < 1 ) ) {
			return false;
		}
		$seen = array();
		foreach ( $effect['items'] as $item ) {
			if ( ! is_array( $item ) || array_diff( array_keys( $item ), array( 'item', 'operation', 'status', 'source', 'publication' ) ) || ! self::vwv_hex( $item['item'] ?? null, 64 ) || ! self::vwv_hex( $item['operation'] ?? null, 32 ) || isset( $seen[ $item['item'] ] ) || ! in_array( $item['status'] ?? null, array( 'reserved', 'published' ), true ) ) {
				return false;
			}
			$seen[ $item['item'] ] = true;
			if ( isset( $item['source'] ) ) {
				$source = $item['source'];
				if ( ! is_array( $source ) || count( $source ) !== 3 || ! is_string( $source['original'] ?? null ) || '' === $source['original'] || strlen( $source['original'] ) > 4096 || str_contains( $source['original'], "\0" ) || ! is_int( $source['size'] ?? null ) || $source['size'] < 0 || ! self::vwv_hex( $source['sha256'] ?? null, 64 ) ) {
					return false;
				}
			}
			if ( 'published' === $item['status'] && ( ! is_array( $item['publication'] ?? null ) || ! self::vwv_publication(
				array_merge(
					array(
						'item'      => $item['item'],
						'operation' => $item['operation'],
					),
					$item['publication']
				),
				$item
			) ) ) {
				return false;
			}
			if ( 'complete' === $effect['phase'] && 'published' !== $item['status'] ) {
				return false;
			}
		}
		foreach ( $effect['links'] as $link ) {
			if ( ! is_array( $link ) || count( $link ) !== 3 || ! is_int( $link['file'] ?? null ) || $link['file'] < 1 || ! is_string( $link['required'] ?? null ) || ( '' !== $link['required'] && ! preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $link['required'] ) ) || ! self::vwv_grant_id( $link['grant'] ?? null ) || '' === $link['grant'] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Records only verified existing job outcomes without enqueueing or sending.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param string $receipt Completed receipt identifier.
	 * @param string $claim Exact durable effect identifier.
	 * @param string $proof Opaque actual Jobs outcome proof.
	 * @return array|WP_Error
	 */
	public static function vwv_job_state( array $state, $receipt, $claim, $proof ) {
		if ( null === self::$vwv_runtime_scope ) {
			return self::vwv_runtime_with(
				$state,
				$receipt,
				$claim,
				static function () use ( $state, $receipt, $claim, $proof ) {
					return self::vwv_job_state( $state, $receipt, $claim, $proof );
				}
			);
		}
		$prepared = self::vwv_runtime_snapshot( $state, $receipt, $claim );
		if ( is_wp_error( $prepared ) || ! in_array( $prepared['purpose'] ?? '', array( 'queue', 'mail_send' ), true ) || self::$vwv_runtime_scope['key'] !== $prepared['key'] || self::$vwv_runtime_scope['deadline'] !== $prepared['deadline'] ) {
			return self::vwv_error( 'candidate' );
		}
		$forms = self::vwv_namespace( $state );
		$row   = is_wp_error( $forms ) ? null : ( $forms['receipts'][ $receipt ] ?? null );
		if ( ! is_array( $row ) || 'complete' !== $row['status'] || ( $row['effect']['id'] ?? null ) !== $claim ) {
			return self::vwv_error( 'claim' );
		}
		$facts = self::vwv_evidence( $state, $row, $proof, 'job' );
		if ( is_wp_error( $facts ) || array_diff( array_keys( $facts ), array( 'schema', 'issued', 'expires', 'receipt', 'effect', 'fingerprint', 'job', 'outcome' ) ) || ! self::vwv_job( $facts['job'] ?? null ) || null === ( $facts['job'] ?? null ) || ! self::vwv_job_binding( $state, $row, $facts['job'] ) || ! in_array( $facts['outcome'] ?? null, array( 'queued', 'accepted', 'failed', 'uncertain' ), true ) || ( null !== $row['effect']['job'] && $row['effect']['job'] !== $facts['job'] ) ) {
			return self::vwv_error( 'job' );
		}
		if ( ! self::vwv_job_authority( $row, $facts ) ) {
			return self::vwv_error( 'job' );
		}
		$native = null;
		if ( 'mail_send' === $prepared['purpose'] ) {
			$native = self::vwv_runtime_job( $state, $row, $prepared['job'], 'mail_send' );
			if ( is_wp_error( $native ) ) {
				return $native;
			}
		}
		$before = $row['effect']['mail'] ?? 'pending';
		$retry  = is_array( $native ) && in_array( $facts['outcome'], array( 'accepted', 'failed' ), true ) && self::vwv_mail_retry( $row, $native );
		if ( 'off' === $before || ( 'failed' === $before && ! $retry ) || ( in_array( $before, array( 'accepted', 'uncertain' ), true ) && $before !== $facts['outcome'] ) ) {
			return self::vwv_error( 'job' );
		}
		if ( is_array( $native ) && in_array( $facts['outcome'], array( 'accepted', 'failed' ), true ) ) {
			$forms['receipts'][ $receipt ]['effect']['mail_attempt'] = $native['attempts'];
		}
		$forms['receipts'][ $receipt ]['effect']['job']  = $facts['job'];
		$forms['receipts'][ $receipt ]['effect']['mail'] = $facts['outcome'];
		$forms['receipts'][ $receipt ]['terminal']       = in_array( $facts['outcome'], array( 'accepted', 'failed' ), true ) ? time() : 0;
		return self::vwv_store_state( $state, $forms );
	}

	/**
	 * Trusted existing-file entry authority reader.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_entry = null;

	/**
	 * Registers actual native hooks with silent independently disabled defaults.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return;
		}
		self::$vwv_registered = true;
		add_filter( 'gform_submission_files_pre_save_field_value', array( __CLASS__, 'vwv_gravity_capture_upload' ), PHP_INT_MAX, 4 );
		foreach ( self::vwv_hooks() as $adapter => $descriptor ) {
			self::vwv_register_hook( $adapter, $descriptor );
		}
		foreach ( self::vwv_acf_hooks() as $descriptor ) {
			self::vwv_register_hook( 'acf', $descriptor );
		}
	}

	/**
	 * Adds one trusted descriptor without calling a disabled provider API.
	 *
	 * @since 1.0.0
	 * @param string $adapter Independent adapter identifier.
	 * @param array  $descriptor Fixed native hook descriptor.
	 * @return void
	 */
	private static function vwv_register_hook( $adapter, array $descriptor ) {
		add_action(
			$descriptor['hook'],
			static function ( ...$arguments ) use ( $adapter, $descriptor ) {
				$state = VWV_Admission::vwv_read();
				$forms = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
				if ( ! is_wp_error( $forms ) && true === ( $forms['enabled'][ $adapter ] ?? false ) ) {
					return call_user_func_array( array( __CLASS__, $descriptor['method'] ), $arguments );
				}
				return null;
			},
			$descriptor['priority'],
			$descriptor['args']
		);
	}

	/**
	 * Native hook registration in the current request only.
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private static $vwv_registered = false;

	/**
	 * Requires the genuine current native mail claim or an exact terminal review.
	 *
	 * @since 1.0.0
	 * @param array $row Current completed receipt.
	 * @param array $facts Verified existing job facts.
	 * @return bool
	 */
	private static function vwv_job_authority( array $row, array $facts ) {
		$identity = self::vwv_identity( $row['adapter'], $row['form'] );
		if ( 'queued' === $facts['outcome'] && is_array( $identity ) && array_intersect_key( $row, $identity ) === $identity ) {
			return true;
		}
		$payload = array(
			'receipt'  => $row['id'],
			'effect'   => $row['effect']['id'],
			'revision' => $row['revision'],
		);
		if ( ! is_callable( array( 'VWV_Jobs', 'vwv_is_executing_identity' ) ) ) {
			return false;
		}
		if ( VWV_Jobs::vwv_is_executing_identity( 'form_link_email', $facts['job']['id'], $payload ) ) {
			return true;
		}
		if ( is_wp_error( self::vwv_manager() ) ) {
			return false;
		}
		$status   = VWV_Jobs::vwv_status( $facts['job']['id'], 'form_link_email', $payload );
		$expected = array(
			'accepted'  => 'complete',
			'failed'    => 'error',
			'uncertain' => 'uncertain',
			'queued'    => 'pending',
		);
		return is_array( $status ) && ( $status['status'] ?? null ) === $expected[ $facts['outcome'] ];
	}

	/**
	 * Binds the exact existing native job registry, payload and deduplication key.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @param array $row Completed or completing receipt.
	 * @param array $job Verified native queue receipt.
	 * @return bool
	 */
	private static function vwv_job_binding( array $state, array $row, array $job ) {
		$payload       = array(
			'receipt'  => $row['id'],
			'effect'   => $row['effect']['id'],
			'revision' => $row['revision'],
		);
		$deduplication = 'forms:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $row['revision'];
		$key           = hash( 'sha256', 'form_link_email:' . $deduplication );
		return $job['key'] === $key && ( $state['jobs'][ $key ] ?? null ) === $job['id'] && hash_equals( hash( 'sha256', wp_json_encode( $payload ) ), $job['payload_digest'] );
	}
	/**
	 * Reads an exact private runtime receipt under the existing current validators.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission candidate.
	 * @param string $receipt Existing receipt SHA256.
	 * @param string $claim Existing nonexpiring effect ID.
	 * @param string $purpose effect|queue|result|mail_prepare|mail_send|reconcile.
	 * @param array  $job Exact native job ID and immutable payload when required.
	 * @return array|WP_Error Private receipt, mapping, epoch and optional native job.
	 */
	public static function vwv_runtime_state( array $state, $receipt, $claim, $purpose, array $job = array() ) {
		$forms = self::vwv_namespace( $state );
		if ( is_wp_error( $forms ) ) {
			return $forms; }
		if ( ! self::vwv_hex( $receipt, 64 ) || ! self::vwv_hex( $claim, 32 ) ) {
			return self::vwv_error( 'claim' ); }
		$row = $forms['receipts'][ $receipt ] ?? null;
		if ( ! self::vwv_hex( $receipt, 64 ) || ! self::vwv_hex( $claim, 32 ) || ! in_array( $purpose, array( 'effect', 'queue', 'result', 'mail_prepare', 'mail_send', 'reconcile' ), true ) || ! is_array( $row ) || ( $row['effect']['id'] ?? null ) !== $claim ) {
			return self::vwv_error( 'claim' );
		}
		$epoch = self::vwv_epoch( $state );
		if ( is_wp_error( $epoch ) ) {
			return $epoch; }
		$manager = ! is_wp_error( self::vwv_manager() );
		if ( 'reconcile' === $purpose ) {
			return $manager ? array(
				'receipt' => $row,
				'mapping' => null,
				'epoch'   => $epoch,
				'job'     => null,
			) : self::vwv_error( 'permission' );
		}
		$identity = self::vwv_identity( $row['adapter'], $row['form'] );
		$own      = is_array( $identity ) && array_intersect_key( $row, $identity ) === $identity;
		$mail     = in_array( $purpose, array( 'mail_prepare', 'mail_send' ), true );
		$mapping  = self::vwv_current( $state, $row, $mail || 'queue' === $purpose, ! $mail && ! ( 'queue' === $purpose && $manager ) );
		if ( is_wp_error( $mapping ) || ( ! $mail && ! $own && ! ( 'queue' === $purpose && $manager ) ) ) {
			return self::vwv_error( 'subject' );
		}
		if ( 'effect' === $purpose ) {
			return in_array( $row['status'], array( 'claimed', 'uncertain' ), true ) ? array(
				'receipt' => $row,
				'mapping' => $mapping,
				'epoch'   => $epoch,
				'job'     => null,
			) : self::vwv_error( 'claim' );
		}
		if ( 'result' === $purpose ) {
			return array(
				'receipt' => $row,
				'mapping' => $mapping,
				'epoch'   => $epoch,
				'job'     => null,
			);
		}
		if ( 'complete' !== $row['status'] || 'complete' !== $row['effect']['phase'] ) {
			return self::vwv_error( 'uncertain' );
		}
		if ( ! $mapping['email']['enabled'] || is_wp_error( self::vwv_email( $row['destination'] ?? '' ) ) || ! in_array( $row['effect']['mail'], $mail ? array( 'pending', 'queued', 'failed' ) : array( 'pending', 'queued' ), true ) ) {
			return self::vwv_error( 'job' );
		}
		if ( ! $mail && ! $job ) {
			return array(
				'receipt' => $row,
				'mapping' => $mapping,
				'epoch'   => $epoch,
				'job'     => null,
			);
		}
		$native = self::vwv_runtime_job( $state, $row, $job, $purpose );
		if ( ! is_wp_error( $native ) && 'failed' === $row['effect']['mail'] && ! self::vwv_mail_retry( $row, $native ) ) {
			return self::vwv_error( 'job' );
		}
		return is_wp_error( $native ) ? $native : array(
			'receipt' => $row,
			'mapping' => $mapping,
			'epoch'   => $epoch,
			'job'     => $native,
		);
	}

	/**
	 * Admits only a newly claimed retry after a settled failed mail attempt.
	 *
	 * The native job must already pass vwv_runtime_job(). The optional durable
	 * attempt watermark prevents another send within the same failed claim,
	 * including when two acknowledgements occur in the same clock second.
	 * Legacy failed receipts predate the watermark and represent at least one
	 * completed attempt; the existing Jobs retry retains its finish timestamp.
	 *
	 * @since 1.0.0
	 * @param array $row Current completed Forms receipt.
	 * @param array $native Exact validated running native job.
	 * @return bool Whether this is a later failed-mail retry.
	 */
	private static function vwv_mail_retry( array $row, array $native ) {
		$previous = $row['effect']['mail_attempt'] ?? 1;
		return 'failed' === $row['effect']['mail'] && $native['attempts'] > $previous && $native['attempts'] > 1 && is_int( $native['finished'] ?? null ) && $native['finished'] > 0 && $native['finished'] <= $native['due'] && is_int( $row['terminal'] ?? null ) && $row['terminal'] > 0 && $row['terminal'] <= $native['finished'];
	}

	/**
	 * Validates existing native job metadata without creating a worker or claim.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact Admission candidate.
	 * @param array  $row Current completed Forms receipt.
	 * @param array  $input Exact ID and canonical payload.
	 * @param string $purpose Requested current runtime phase.
	 * @return array|WP_Error Native metadata, bound to the current registry.
	 */
	private static function vwv_runtime_job( array $state, array $row, array $input, $purpose ) {
		$payload = array(
			'receipt'  => $row['id'],
			'effect'   => $row['effect']['id'],
			'revision' => $row['revision'],
		);
		$key     = hash( 'sha256', 'form_link_email:forms:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $row['revision'] );
		$id      = $input['id'] ?? null;
		if ( count( $input ) !== 2 || ! is_int( $id ) || $id < 1 || ( $input['payload'] ?? null ) !== $payload || ( $state['jobs'][ $key ] ?? null ) !== $id || 'vwv_job' !== get_post_type( $id ) ) {
			return self::vwv_error( 'job' );
		}
		wp_cache_delete( $id, 'post_meta' );
		$rows   = get_post_meta( $id, '_vwv_job', false );
		$native = 1 === count( $rows ) ? $rows[0] : null;
		if ( ! is_array( $native ) || ( $native['type'] ?? null ) !== 'form_link_email' || ( $native['payload'] ?? null ) !== $payload || ( $native['key'] ?? null ) !== $key || ! is_int( $native['due'] ?? null ) || ! is_int( $native['attempts'] ?? null ) || $native['attempts'] < 0 || ! in_array( $native['status'] ?? '', array( 'pending', 'running', 'complete', 'error', 'uncertain', 'blocked' ), true ) ) {
			return self::vwv_error( 'job' );
		}
		if ( 'queue' === $purpose ) {
			return in_array( $native['status'], array( 'pending', 'running', 'blocked' ), true ) ? $native : self::vwv_error( 'job' );
		}
		if ( ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) || 'running' !== $native['status'] || ! self::vwv_hex( $native['claim'] ?? null, 32 ) || ! is_int( $native['lease'] ?? null ) || $native['lease'] <= time() || ! in_array( $native['phase'] ?? '', array( 'prepared', 'effect' ), true ) || ( 'mail_send' === $purpose && ( 'effect' !== $native['phase'] || ! VWV_Jobs::vwv_is_executing_identity( 'form_link_email', $id, $payload ) ) ) ) {
			return self::vwv_error( 'job' );
		}
		return $native;
	}


	/**
	 * Private request-only native observations, never persisted or exported.
	 *
	 * @var array
	 */
	private static $vwv_runtime_snapshots = array();

	/**
	 * Currently validated pure candidate scope.
	 *
	 * @var array|null
	 */
	private static $vwv_runtime_scope = null;

	/**
	 * Prevents recursive outside-CAS preparation.
	 *
	 * @var bool
	 */
	private static $vwv_runtime_preparing = false;

	/**
	 * Actual resolved provider provenance collected during preparation.
	 *
	 * @var array
	 */
	private static $vwv_runtime_providers = array();

	/**
	 * Prepares actual native callback and provider evidence outside metadata CAS.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact current Admission state, not a proposed candidate.
	 * @param string $receipt Existing receipt SHA256 identity.
	 * @param string $effect Existing nonexpiring effect claim.
	 * @param string $purpose Optional. Exact effect, queue or mail_send operation.
	 * @param array  $job Optional. Exact current native job identity and payload.
	 * @return true|WP_Error Prepared request evidence or an explicit denial.
	 */
	public static function vwv_runtime_prepare( array $state, string $receipt, string $effect, string $purpose = 'effect', array $job = array() ) {
		if ( null !== self::$vwv_runtime_scope || self::$vwv_runtime_preparing || ! self::vwv_hex( $receipt, 64 ) || ! self::vwv_hex( $effect, 32 ) || VWV_Admission::vwv_read() !== $state ) {
			return self::vwv_error( 'candidate' );
		}
		if ( ! in_array( $purpose, array( 'effect', 'queue', 'mail_send' ), true ) || ( 'effect' === $purpose && $job ) || ( 'mail_send' === $purpose && ! $job ) || ( 'effect' !== $purpose && ( ! is_callable( array( __CLASS__, 'vwv_runtime_immutable' ) ) || ! self::vwv_runtime_immutable( $state ) ) ) ) {
			return self::vwv_error( 'candidate' );
		}
		$clock = hrtime( true );
		if ( ! is_int( $clock ) ) {
			return self::vwv_error( 'candidate' );
		}
		foreach ( self::$vwv_runtime_snapshots as $key => $snapshot ) {
			if ( $snapshot['deadline'] <= $clock || $snapshot['expires'] <= time() ) {
				unset( self::$vwv_runtime_snapshots[ $key ] );
			}
		}
		$key = hash( 'sha256', $receipt . ':' . $effect );
		if ( ! isset( self::$vwv_runtime_snapshots[ $key ] ) && count( self::$vwv_runtime_snapshots ) >= 1024 ) {
			return self::vwv_error( 'capacity' );
		}
		unset( self::$vwv_runtime_snapshots[ $key ] );
		self::$vwv_runtime_preparing = true;
		self::$vwv_runtime_providers = array();
		try {
			$live = self::vwv_runtime_state( $state, $receipt, $effect, $purpose, $job );
			if ( is_wp_error( $live ) ) {
				return $live;
			}
			$row      = $live['receipt'];
			$forms    = self::vwv_namespace( $state );
			$work     = self::vwv_runtime_work( $state );
			$identity = self::vwv_identity( $row['adapter'], $row['form'] );
			$active   = get_option( 'active_plugins', array() );
			$cookies  = self::vwv_runtime_cookies();
			if ( is_wp_error( $forms ) || is_wp_error( $work ) || ( 'effect' === $purpose && ( is_wp_error( $identity ) || array_intersect_key( $row, $identity ) !== $identity ) ) || ! is_array( $active ) || count( $active ) > 1000 || strlen( maybe_serialize( $active ) ) > 131072 || '' === $cookies || ! defined( 'WP_PLUGIN_DIR' ) ) {
				return self::vwv_error( 'candidate' );
			}
			$adapters = array( $row['adapter'] => true );
			if ( 'all_forms' === $live['mapping']['scope'] ) {
				foreach ( $forms['mappings'] as $adapter => $mappings ) {
					if ( true !== ( $forms['enabled'][ $adapter ] ?? false ) ) {
						continue;
					}
					foreach ( $mappings as $mapping ) {
						if ( true === ( $mapping['enabled'] ?? false ) ) {
							$adapters[ $adapter ] = true;
						}
					}
				}
			}
			foreach ( array_keys( $adapters ) as $adapter ) {
				if ( ! self::vwv_loaded( $adapter ) || ! isset( self::$vwv_runtime_providers[ $adapter ] ) ) {
					return self::vwv_error( 'unavailable' );
				}
			}
			$privacy = array();
			$sets    = array( array( $row['subject'] ), array_filter( array( $row['subject'], $row['address_subject'] ?? '' ) ) );
			foreach ( $sets as $subjects ) {
				$subjects = array_values( array_unique( $subjects ) );
				sort( $subjects, SORT_STRING );
				$certificate = self::vwv_privacy( $state, $subjects, 'current' );
				if ( is_wp_error( $certificate ) ) {
					return $certificate;
				}
				$privacy[ hash( 'sha256', maybe_serialize( array( 'current', $subjects ) ) ) ] = $certificate;
			}
			$now      = time();
			$snapshot = array(
				'key'         => $key,
				'receipt'     => $receipt,
				'effect'      => $effect,
				'adapter'     => $row['adapter'],
				'form'        => $row['form'],
				'fingerprint' => $row['effect']['fingerprint'],
				'namespace'   => hash( 'sha256', maybe_serialize( $state['forms'] ?? array() ) ),
				'work'        => $work,
				'identity'    => $identity,
				'cookies'     => $cookies,
				'continuity'  => self::$vwv_continuity,
				'issuer'      => self::$vwv_privacy,
				'privacy'     => $privacy,
				'providers'   => array_intersect_key( self::$vwv_runtime_providers, $adapters ),
				'active'      => $active,
				'root'        => WP_PLUGIN_DIR,
				'issued'      => $now,
				'expires'     => $now + 30,
				'deadline'    => $clock + 30000000000,
			);
			if ( 'effect' !== $purpose ) {
				$snapshot['purpose']        = $purpose;
				$snapshot['job']            = $job;
				$snapshot['state']          = $state;
				$snapshot['worker']         = self::vwv_runtime_worker();
				$snapshot['identity_error'] = is_wp_error( $identity );
				if ( is_wp_error( $snapshot['worker'] ) ) {
					return self::vwv_error( 'candidate' );
				}
			}
			if ( VWV_Admission::vwv_read() !== $state || ! self::vwv_runtime_native_current( $snapshot ) || ( 'effect' === $purpose && self::vwv_identity( $row['adapter'], $row['form'] ) !== $identity ) ) {
				return self::vwv_error( 'candidate' );
			}
			self::$vwv_runtime_snapshots[ $key ] = $snapshot;
			return true;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'candidate' );
		} finally {
			self::$vwv_runtime_preparing = false;
			self::$vwv_runtime_providers = array();
		}
	}

	/**
	 * Reuses the real effect reader under prepared pure callback evidence.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual fresh CAS candidate.
	 * @param string $receipt Existing receipt identity.
	 * @param string $effect Existing effect claim.
	 * @param string $purpose Exact prepared effect, queue or mail_send operation.
	 * @param array  $job Optional. Exact prepared native job identity and payload.
	 * @return array|WP_Error Existing receipt, mapping, epoch and validated nullable job.
	 */
	public static function vwv_runtime_candidate( array $state, string $receipt, string $effect, string $purpose = 'effect', array $job = array() ) {
		if ( ! in_array( $purpose, array( 'effect', 'queue', 'mail_send' ), true ) || ( 'effect' === $purpose && $job ) ) {
			return self::vwv_error( 'candidate' );
		}
		$snapshot = self::vwv_runtime_snapshot( $state, $receipt, $effect );
		if ( is_wp_error( $snapshot ) || ( $snapshot['purpose'] ?? 'effect' ) !== $purpose || ( $snapshot['job'] ?? array() ) !== $job ) {
			return self::vwv_error( 'candidate' );
		}
		return self::vwv_runtime_with(
			$state,
			$receipt,
			$effect,
			static function () use ( $state, $receipt, $effect, $purpose, $job ) {
				return self::vwv_runtime_state( $state, $receipt, $effect, $purpose, $job );
			}
		);
	}

	/**
	 * Runs existing validation in a bounded request-local pure scope.
	 *
	 * @since 1.0.0
	 * @param array    $state Current candidate.
	 * @param string   $receipt Exact receipt.
	 * @param string   $effect Exact effect.
	 * @param callable $consume Existing validation or transition only, no effects.
	 * @return mixed Existing consumer result or WP_Error.
	 */
	private static function vwv_runtime_with( array $state, $receipt, $effect, callable $consume ) {
		$snapshot = self::vwv_runtime_snapshot( $state, $receipt, $effect );
		if ( is_wp_error( $snapshot ) ) {
			return $snapshot;
		}
		$previous = self::$vwv_runtime_scope;
		if ( null !== $previous && ( $previous['key'] !== $snapshot['key'] || $previous['deadline'] !== $snapshot['deadline'] ) ) {
			return self::vwv_error( 'candidate' );
		}
		self::$vwv_runtime_scope = $snapshot;
		try {
			return $consume();
		} finally {
			self::$vwv_runtime_scope = $previous;
		}
	}

	/**
	 * Reads private evidence without provider discovery, callback invocation or I/O.
	 *
	 * @since 1.0.0
	 * @param array  $state Fresh candidate.
	 * @param string $receipt Exact receipt.
	 * @param string $effect Exact effect.
	 * @return array|WP_Error Matching request-only snapshot.
	 */
	private static function vwv_runtime_snapshot( array $state, $receipt, $effect ) {
		if ( ! self::vwv_hex( $receipt, 64 ) || ! self::vwv_hex( $effect, 32 ) ) {
			return self::vwv_error( 'candidate' );
		}
		$key      = hash( 'sha256', $receipt . ':' . $effect );
		$snapshot = self::$vwv_runtime_snapshots[ $key ] ?? null;
		if ( isset( $snapshot['purpose'] ) && ( ! in_array( $snapshot['purpose'], array( 'queue', 'mail_send' ), true ) || ! isset( $snapshot['state'] ) || $snapshot['state'] !== $state ) ) {
			return self::vwv_error( 'candidate' );
		}
		$forms = self::vwv_namespace( $state );
		$work  = self::vwv_runtime_work( $state );
		if ( is_wp_error( $forms ) || is_wp_error( $work ) ) {
			return self::vwv_error( 'candidate' );
		}
		$row = $state['forms']['receipts'][ $receipt ] ?? null;
		if ( ! is_array( $snapshot ) || ! is_array( $row ) || $snapshot['receipt'] !== $receipt || $snapshot['effect'] !== $effect || ( $row['effect']['id'] ?? null ) !== $effect || ( $row['effect']['fingerprint'] ?? null ) !== $snapshot['fingerprint'] || hash( 'sha256', maybe_serialize( $state['forms'] ?? array() ) ) !== $snapshot['namespace'] || $work !== $snapshot['work'] || ! self::vwv_runtime_native_current( $snapshot ) ) {
			return self::vwv_error( 'candidate' );
		}
		return $snapshot;
	}

	/**
	 * Rechecks request inputs and live native read-only configuration.
	 *
	 * @since 1.0.0
	 * @param array $snapshot Actual prepared private entry.
	 * @return bool Whether the exact request/native bindings remain current.
	 */
	private static function vwv_runtime_native_current( array $snapshot ) {
		$clock = hrtime( true );
		if ( ! is_int( $clock ) || $clock >= $snapshot['deadline'] || $snapshot['issued'] > time() || $snapshot['expires'] <= time() || ! defined( 'WP_PLUGIN_DIR' ) || WP_PLUGIN_DIR !== $snapshot['root'] || get_option( 'active_plugins', array() ) !== $snapshot['active'] || self::$vwv_continuity !== $snapshot['continuity'] || self::$vwv_privacy !== $snapshot['issuer'] || get_current_user_id() !== ( $snapshot['worker']['user'] ?? $snapshot['identity']['user'] ) ) {
			return false;
		}
		if ( isset( $snapshot['worker'] ) ) {
			return self::vwv_runtime_worker() === $snapshot['worker'];
		}
		if ( $snapshot['identity']['user'] > 0 ) {
			$session = wp_get_session_token();
			return is_string( $session ) && '' !== $session && hash_equals( $snapshot['identity']['session'], hash( 'sha256', $session ) );
		}
		return hash_equals( $snapshot['cookies'], self::vwv_runtime_cookies() );
	}

	/**
	 * Fingerprints existing guest cookie inputs without inventing continuity.
	 *
	 * @since 1.0.0
	 * @return string SHA256 input fingerprint or empty on malformed/large data.
	 */
	private static function vwv_runtime_cookies() {
		$cookies = $_COOKIE;
		if ( ! is_array( $cookies ) || count( $cookies ) > 256 ) {
			return '';
		}
		foreach ( $cookies as $name => $value ) {
			if ( ! is_string( $name ) || ! is_string( $value ) ) {
				return '';
			}
		}
		ksort( $cookies, SORT_STRING );
		$encoded = maybe_serialize( $cookies );
		return strlen( $encoded ) <= 65536 ? hash( 'sha256', $encoded ) : '';
	}

	/**
	 * Fingerprint only validated, bounded current privacy work.
	 *
	 * @since 1.0.0
	 * @param array $state Current admission candidate.
	 * @return string|WP_Error Exact private work digest or a validation error.
	 */
	private static function vwv_runtime_work( array $state ) {
		if ( is_wp_error( self::vwv_epoch( $state ) ) ) {
			return self::vwv_error( 'privacy' );
		}
		$reports = $state['reports'] ?? array();
		$present = array_key_exists( 'privacy_work', $reports );
		$work    = $present ? $reports['privacy_work'] : null;
		$nodes   = 0;
		if ( ! self::vwv_tree( $work, 0, $nodes ) ) {
			return self::vwv_error( 'privacy' );
		}
		$encoded = maybe_serialize( array( $present, $work ) );
		if ( strlen( $encoded ) > 1048576 ) {
			return self::vwv_error( 'capacity' );
		}
		return hash( 'sha256', $encoded );
	}
	/**
	 * Prepares real native leaves before one early Admission transition.
	 *
	 * No effect exists yet. The observation stays in its caller's local closure,
	 * never the effect registry, a browser response or persistent metadata.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current Admission input.
	 * @param string $phase Context, submission or pending claim.
	 * @param array  $input Genuine native entry or completion inputs.
	 * @return array|WP_Error Private observation or a safe error.
	 */
	private static function vwv_opening_prepare( array $state, string $phase, array $input ) {
		if ( null !== self::$vwv_runtime_scope || self::$vwv_runtime_preparing || ! in_array( $phase, array( 'context', 'submission', 'claim' ), true ) || ! self::vwv_runtime_immutable( $state ) || VWV_Admission::vwv_read() !== $state ) {
			return self::vwv_error( 'candidate' );
		}
		$clock = hrtime( true );
		if ( ! is_int( $clock ) ) {
			return self::vwv_error( 'candidate' );
		}
		self::$vwv_runtime_preparing = true;
		self::$vwv_runtime_providers = array();
		try {
			$forms = self::vwv_namespace( $state );
			$work  = self::vwv_runtime_work( $state );
			if ( is_wp_error( $forms ) || is_wp_error( $work ) ) {
				return self::vwv_error( 'candidate' );
			}
			$entry          = self::$vwv_entry;
			$entry_evidence = null;
			if ( 'context' === $phase ) {
				$adapter  = $input['adapter'];
				$form     = $input['form'];
				$identity = self::vwv_identity( $adapter, $form );
				$mapping  = self::vwv_mapping( $state, $adapter, $form );
				if ( is_wp_error( $identity ) || is_wp_error( $mapping ) ) {
					return self::vwv_error( 'candidate' );
				}
				$targets = self::vwv_targets( $state, $mapping, $input['file'] );
				$grant   = 0 === $input['file'] ? '' : self::vwv_grant( $state, $input['file'], $identity['user'], $input['grant'] );
				if ( is_wp_error( $targets ) || is_wp_error( $grant ) || ! self::vwv_entry( $state, $input['file'], $input['grant'], $grant, $identity ) ) {
					return self::vwv_error( 'context' );
				}
				$entry_evidence = array_merge(
					array(
						'schema'      => 1,
						'file'        => $input['file'],
						'grant'       => $input['grant'],
						'fingerprint' => $grant,
					),
					$identity
				);
				$subject        = self::vwv_subject( $identity['user'], $identity['continuity'] );
				$requests       = array( 'context' => array( $subject ) );
			} else {
				$row = 'submission' === $phase ? ( $forms['contexts'][ $input['digest'] ] ?? null ) : ( $forms['receipts'][ $input['receipt'] ] ?? null );
				if ( ! is_array( $row ) || ( 'submission' === $phase && ( $row['adapter'] !== $input['adapter'] || $row['form'] !== $input['form'] || $row['expires'] <= time() || isset( $forms['receipts'][ $input['digest'] ] ) ) ) || ( 'claim' === $phase && ( 'pending' !== $row['status'] || null !== ( $row['effect'] ?? null ) ) ) ) {
					return self::vwv_error( 'candidate' );
				}
				$adapter  = $row['adapter'];
				$form     = $row['form'];
				$mapping  = self::vwv_current( $state, $row );
				$identity = self::vwv_identity( $adapter, $form );
				if ( is_wp_error( $mapping ) || is_wp_error( $identity ) ) {
					return self::vwv_error( 'candidate' );
				}
				$requests = array( 'current' => array_filter( array( $row['subject'], $row['address_subject'] ?? '' ) ) );
				if ( 'submission' === $phase ) {
					if ( ( $mapping['email']['enabled'] && is_wp_error( self::vwv_email( $input['destination'] ) ) ) || ( ! $mapping['email']['enabled'] && '' !== $input['destination'] ) ) {
						return self::vwv_error( 'requirements' );
					}
					$address              = '' === $input['destination'] ? '' : self::vwv_email_subject( $input['destination'] );
					$requests['complete'] = array_filter( array( $row['subject'], $address ) );
				}
			}
			$adapters = array( $adapter => true );
			if ( 'all_forms' === $mapping['scope'] ) {
				foreach ( $forms['mappings'] as $other => $mappings ) {
					if ( true !== ( $forms['enabled'][ $other ] ?? false ) ) {
						continue;
					}
					foreach ( $mappings as $configured ) {
						if ( true === ( $configured['enabled'] ?? false ) ) {
							$adapters[ $other ] = true;
						}
					}
				}
			}
			foreach ( array_keys( $adapters ) as $other ) {
				if ( ! self::vwv_loaded( $other ) || ! isset( self::$vwv_runtime_providers[ $other ] ) ) {
					return self::vwv_error( 'unavailable' );
				}
			}
			$privacy = array();
			foreach ( $requests as $operation => $subjects ) {
				$subjects = array_values( array_unique( $subjects ) );
				sort( $subjects, SORT_STRING );
				$certificate = self::vwv_privacy( $state, $subjects, $operation );
				if ( is_wp_error( $certificate ) ) {
					return $certificate;
				}
				$privacy[ hash( 'sha256', maybe_serialize( array( $operation, $subjects ) ) ) ] = $certificate;
			}
			$active  = get_option( 'active_plugins', array() );
			$cookies = self::vwv_runtime_cookies();
			$nodes   = 0;
			if ( ! is_array( $active ) || count( $active ) > 1000 || ! self::vwv_tree( $active, 0, $nodes ) || strlen( maybe_serialize( $active ) ) > 131072 || '' === $cookies || ! defined( 'WP_PLUGIN_DIR' ) ) {
				return self::vwv_error( 'candidate' );
			}
			$now      = time();
			$snapshot = array(
				'key'           => 'opening:' . $phase,
				'opening_phase' => $phase,
				'opening_state' => $state,
				'opening_input' => $input,
				'opening_entry' => $entry_evidence,
				'entry'         => $entry,
				'adapter'       => $adapter,
				'form'          => $form,
				'identity'      => $identity,
				'cookies'       => $cookies,
				'continuity'    => self::$vwv_continuity,
				'issuer'        => self::$vwv_privacy,
				'privacy'       => $privacy,
				'providers'     => array_intersect_key( self::$vwv_runtime_providers, $adapters ),
				'active'        => $active,
				'root'          => WP_PLUGIN_DIR,
				'issued'        => $now,
				'expires'       => $now + 30,
				'deadline'      => $clock + 30000000000,
			);
			if ( self::vwv_identity( $adapter, $form ) !== $identity || VWV_Admission::vwv_read() !== $state || ! self::vwv_opening_current( $state, $snapshot ) ) {
				return self::vwv_error( 'candidate' );
			}
			return $snapshot;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'candidate' );
		} finally {
			self::$vwv_runtime_preparing = false;
			self::$vwv_runtime_providers = array();
		}
	}

	/**
	 * Checks the complete original input and live native bindings without refresh.
	 *
	 * @since 1.0.0
	 * @param array $state Actual candidate input, never the resulting mutation.
	 * @param array $snapshot Private observation prepared by this request.
	 * @return bool Whether this exact short-lived opening is still current.
	 */
	private static function vwv_opening_current( array $state, array $snapshot ) {
		return isset( $snapshot['opening_state'], $snapshot['opening_phase'] ) && $snapshot['opening_state'] === $state && $snapshot['entry'] === self::$vwv_entry && self::vwv_runtime_native_current( $snapshot );
	}

	/**
	 * Runs only the existing early transition under the same private pure scope.
	 *
	 * @since 1.0.0
	 * @param array    $state Fresh original Admission candidate.
	 * @param array    $snapshot Genuine caller-local native observation.
	 * @param callable $consume Internal original transition, with no effects.
	 * @return mixed Original transition result or a safe stale-input error.
	 */
	private static function vwv_opening_with( array $state, array $snapshot, callable $consume ) {
		if ( null !== self::$vwv_runtime_scope || ! self::vwv_opening_current( $state, $snapshot ) ) {
			return self::vwv_error( 'candidate' );
		}
		$previous                = self::$vwv_runtime_scope;
		self::$vwv_runtime_scope = $snapshot;
		try {
			$result = $consume();
			return self::vwv_opening_current( $state, $snapshot ) ? $result : self::vwv_error( 'candidate' );
		} finally {
			self::$vwv_runtime_scope = $previous;
		}
	}

	/**
	 * Rejects mutable aliases without imposing another global Admission size cap.
	 *
	 * References are rejected before descent, so a recursive array cannot enter
	 * the work list. Existing allocated ordinary scalar trees are walked once.
	 * Forms' own namespace schema and limits remain independently enforced.
	 *
	 * @since 1.0.0
	 * @param array $state Native Admission tree to pin by value.
	 * @return bool Whether every value is immutable and safe to compare.
	 */
	private static function vwv_runtime_immutable( array $state ) {
		$pending = array( $state );
		while ( $pending ) {
			$current = array_pop( $pending );
			foreach ( $current as $key => $value ) {
				if ( null !== ReflectionReference::fromArrayElement( $current, $key ) ) {
					return false;
				}
				if ( is_array( $value ) ) {
					$pending[] = $value;
				} elseif ( ! ( null === $value || is_bool( $value ) || is_int( $value ) || is_string( $value ) || ( is_float( $value ) && is_finite( $value ) ) ) ) {
					return false;
				}
			}
		}
		return true;
	}
	/**
	 * Observes the real request executor without inventing submitter continuity.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual current user, native session and cookie digest.
	 */
	private static function vwv_runtime_worker() {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		$cookies = self::vwv_runtime_cookies();
		if ( ! is_int( $user ) || $user < 0 || ! is_string( $session ) || '' === $cookies ) {
			return self::vwv_error( 'candidate' );
		}
		return array(
			'user'    => $user,
			'session' => hash( 'sha256', $session ),
			'cookies' => $cookies,
		);
	}
}
