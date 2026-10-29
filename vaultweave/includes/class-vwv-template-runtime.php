<?php
/**
 * Current per-file template choices and trusted presentation composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Selects presentation without creating metadata or download authority.
 *
 * @since 1.0.0
 */
final class VWV_Template_Runtime {

	/**
	 * Returns a nondisclosing assignment or presentation failure.
	 *
	 * @since 1.0.0
	 * @param string $code Internal bounded error suffix.
	 * @return WP_Error Safe customer-facing failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_template_assignment_' . $code, __( 'The template choice is unavailable or changed. Reopen the file and try again.', 'vaultweave' ) );
	}

	/**
	 * Checks an exact supported presentation kind.
	 *
	 * @since 1.0.0
	 * @param mixed $kind Untrusted kind value.
	 * @return bool Whether the value names one existing template surface.
	 */
	private static function vwv_kind( $kind ) {
		return is_string( $kind ) && in_array( $kind, array( 'package', 'page', 'link', 'email' ), true );
	}

	/**
	 * Checks current management authority over the exact current file owner.
	 *
	 * @since 1.0.0
	 * @param array $record Fresh internal file record.
	 * @return bool Whether the current actor can manage this file.
	 */
	private static function vwv_manage( array $record ) {
		$actor = get_current_user_id();
		return $actor > 0 && ( current_user_can( 'manage_vwv' ) || ( current_user_can( 'manage_own_vwv' ) && ( $record['owner'] ?? null ) === $actor ) );
	}

	/**
	 * Parses only the existing record's strictly shaped presentation field.
	 *
	 * Missing state means no explicit choices, including no HTML email opt-in.
	 * Configured invalid state never silently becomes an immutable default.
	 *
	 * @since 1.0.0
	 * @param array $record Fresh internal file record.
	 * @return array|WP_Error Explicit kind/reference pairs or invalid state.
	 */
	private static function vwv_choices( array $record ) {
		if ( ! array_key_exists( 'template', $record ) ) {
			return array();
		}
		$value = $record['template'];
		if ( ! is_array( $value ) || array_diff( array_keys( $value ), array( 'schema', 'references' ) ) || 1 !== ( $value['schema'] ?? null ) || ! is_array( $value['references'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $value['references'] as $kind => $reference ) {
			if ( ! self::vwv_kind( $kind ) || ( ! ( is_int( $reference ) && $reference > 0 ) && 'builtin:' . $kind !== $reference ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $value['references'];
	}

	/**
	 * Binds the conditional update to the exact existing presentation state.
	 *
	 * @since 1.0.0
	 * @param array $record Fresh internal file record.
	 * @return string SHA256 revision, preserving absent versus explicitly empty.
	 */
	private static function vwv_revision( array $record ) {
		return hash( 'sha256', maybe_serialize( array_key_exists( 'template', $record ) ? array( 'present', $record['template'] ) : array( 'absent' ) ) );
	}

	/**
	 * Reads typed file state without permitting an invalid identifier alias.
	 *
	 * @since 1.0.0
	 * @param mixed $file Exact positive integer protected-file identifier.
	 * @return array|WP_Error Current internal record or safe failure.
	 */
	private static function vwv_record( $file ) {
		if ( ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'file' );
		}
		return VWV_Store::vwv_record( $file );
	}

	/**
	 * Returns only authorized current choices and their update revision.
	 *
	 * @since 1.0.0
	 * @param int $file Exact protected-file identifier.
	 * @return array|WP_Error Revision and explicit references, or safe denial.
	 */
	public static function vwv_configuration( $file ) {
		$record = self::vwv_record( $file );
		if ( is_wp_error( $record ) || ! self::vwv_manage( $record ) ) {
			return self::vwv_error( 'permission' );
		}
		$choices = self::vwv_choices( $record );
		return is_wp_error( $choices ) ? $choices : array(
			'revision'   => self::vwv_revision( $record ),
			'references' => $choices,
		);
	}

	/**
	 * Validates a deliberate managed reference against its actual file and kind.
	 *
	 * @since 1.0.0
	 * @param string     $kind Exact supported kind.
	 * @param int|string $reference Managed saved identifier or exact builtin key.
	 * @param array      $record Current target file, including its current owner.
	 * @return true|WP_Error Whether this actor may assign this actual template.
	 */
	private static function vwv_managed_reference( $kind, $reference, array $record ) {
		if ( 'builtin:' . $kind === $reference ) {
			return true;
		}
		if ( ! is_int( $reference ) || $reference < 1 ) {
			return self::vwv_error( 'reference' );
		}
		$template = VWV_Templates::vwv_get( $reference );
		if ( is_wp_error( $template ) || ( $template['definition']['kind'] ?? null ) !== $kind ) {
			return self::vwv_error( 'reference' );
		}
		$owner = (int) get_post_field( 'post_author', $reference );
		if ( $owner < 1 || ( $record['owner'] !== $owner && ! user_can( $owner, 'manage_vwv' ) ) ) {
			return self::vwv_error( 'reference' );
		}
		return true;
	}

	/**
	 * Patches choices against their exact revision without touching other fields.
	 *
	 * Browser controllers supply their own operation nonce before this domain API.
	 * Null removes an explicit choice; selecting builtin:email explicitly opts
	 * into that email template, while absence preserves existing plain-text mail.
	 * The pure Store callback rechecks current actor, owner and template authority
	 * on every CAS attempt. It does not send messages or manipulate file bytes.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact protected-file identifier.
	 * @param array  $patch Supported kind keys and typed references or null.
	 * @param string $expected_revision Exact displayed 64-character SHA256 revision.
	 * @return array|WP_Error Current authorized configuration or failed transition.
	 */
	public static function vwv_assign( $file, array $patch, $expected_revision ) {
		$configuration = self::vwv_configuration( $file );
		if ( is_wp_error( $configuration ) ) {
			return $configuration;
		}
		if ( ! is_string( $expected_revision ) || ! preg_match( '/^[a-f0-9]{64}$/D', $expected_revision ) ) {
			return self::vwv_error( 'revision' );
		}
		foreach ( $patch as $kind => $reference ) {
			if ( ! self::vwv_kind( $kind ) || ( null !== $reference && ! ( is_int( $reference ) && $reference > 0 ) && 'builtin:' . $kind !== $reference ) ) {
				return self::vwv_error( 'input' );
			}
		}
		$actor  = get_current_user_id();
		$result = VWV_Store::vwv_mutate_record(
			$file,
			static function ( $record ) use ( $actor, $patch, $expected_revision ) {
				if ( get_current_user_id() !== $actor || ! self::vwv_manage( $record ) ) {
					return self::vwv_error( 'permission' );
				}
				if ( ! hash_equals( $expected_revision, self::vwv_revision( $record ) ) ) {
					return self::vwv_error( 'stale' );
				}
				$choices = self::vwv_choices( $record );
				if ( is_wp_error( $choices ) ) {
					return $choices;
				}
				$next = $choices;
				foreach ( $patch as $kind => $reference ) {
					if ( null === $reference ) {
						unset( $next[ $kind ] );
						continue;
					}
					$allowed = self::vwv_managed_reference( $kind, $reference, $record );
					if ( is_wp_error( $allowed ) ) {
						return $allowed;
					}
					$next[ $kind ] = $reference;
				}
				return $next === $choices ? array() : array(
					'template' => array(
						'schema'     => 1,
						'references' => $next,
					),
				);
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_configuration( $file );
	}

	/**
	 * Distinguishes explicit server-selected presentation from existing defaults.
	 *
	 * This internal consumer seam grants no metadata visibility or byte access.
	 *
	 * @since 1.0.0
	 * @param string $kind Exact supported output kind.
	 * @param int    $file Exact protected-file identifier.
	 * @return bool|WP_Error Whether that choice is explicit, or invalid state.
	 */
	public static function vwv_has_assignment( $kind, $file ) {
		if ( ! self::vwv_kind( $kind ) ) {
			return self::vwv_error( 'kind' );
		}
		$record = self::vwv_record( $file );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$choices = self::vwv_choices( $record );
		return is_wp_error( $choices ) ? $choices : array_key_exists( $kind, $choices );
	}

	/**
	 * Renders only the actual file's current same-kind presentation choice.
	 *
	 * The caller is trusted PHP choosing the workflow's real viewer or recipient.
	 * It must never forward browser-selected identities, references or callbacks.
	 * The existing engine independently enforces current template-owner authority,
	 * metadata visibility and delivery checks. No context is fabricated here.
	 *
	 * @since 1.0.0
	 * @param string   $kind Fixed server-selected output surface.
	 * @param int      $file Exact protected file chosen by the authorized workflow.
	 * @param int      $user Actual intended viewer or recipient, zero for a guest.
	 * @param callable $resolver Existing trusted engine resolver; never browser data.
	 * @return string|WP_Error Safe engine output or nondisclosing current denial.
	 */
	public static function vwv_render( $kind, $file, $user, callable $resolver ) {
		if ( ! self::vwv_kind( $kind ) || ! is_int( $user ) || $user < 0 ) {
			return self::vwv_error( 'kind' );
		}
		$record = self::vwv_record( $file );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$choices = self::vwv_choices( $record );
		if ( is_wp_error( $choices ) ) {
			return $choices;
		}
		$reference = $choices[ $kind ] ?? 'builtin:' . $kind;
		if ( is_int( $reference ) ) {
			$rows = get_post_meta( $reference, '_vwv_template', false );
			if ( 1 !== count( $rows ) || ! is_array( $rows[0] ) ) {
				return self::vwv_error( 'reference' );
			}
			$definition = VWV_Templates::vwv_validate( $rows[0] );
			if ( is_wp_error( $definition ) || $kind !== $definition['kind'] ) {
				return self::vwv_error( 'reference' );
			}
		}
		return VWV_Templates::vwv_render( $reference, $file, $user, $resolver );
	}
	/**
	 * Renders the stored pending confirmation email without caller metadata.
	 *
	 * @since 1.0.0
	 * @param string $subscription Persisted subscription ID.
	 * @param string $revision Exact persisted revision.
	 * @return string|WP_Error Selected private fragment or refusal.
	 */
	public static function vwv_publication_consent( string $subscription, string $revision ) {
		return VWV_Templates::vwv_publication_consent( $subscription, $revision );
	}
}
