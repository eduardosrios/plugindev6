<?php
/**
 * Scoped verification, terms, second factors and reader digest workflows.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Persists proofs and workflow cursors through the shared admission boundary.
 *
 * @since 1.0.0
 */
final class VWV_Workflows {
	/**
	 * Request-local native observations; never persisted permissions.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_gate_prepared = array();

	/**
	 * Live workflow observations owned by one synchronous transfer.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_transfer_gates = array();

	/**
	 * Exact nested candidate observation, restored after each scope read.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_gate_context = null;


	/**
	 * Trusted purpose composition callback; never a browser authorization flag.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_email_purpose = null;

	/**
	 * Exact nested purpose observation, limited to the current request.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_purpose_context = null;

	/**
	 * Installs the real Audience/Social composition and privacy validator.
	 *
	 * @since 1.0.0
	 * @param callable $boundary Pure typed current-candidate validator.
	 * @return void
	 */
	public static function vwv_set_email_purpose( callable $boundary ) {
		self::$vwv_email_purpose = $boundary;
	}

	/**
	 * Recognizes the two email purposes without extending delivery gates.
	 *
	 * @since 1.0.0
	 * @param mixed $kind Candidate purpose.
	 * @return bool Whether this is a selected email purpose.
	 */
	private static function vwv_purpose_kind( $kind ) {
		return in_array( $kind, array( 'audience_email', 'social_registration' ), true );
	}

	/**
	 * Recognizes an exact lowercase SHA256 value.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @return bool Whether the value is canonical.
	 */
	private static function vwv_purpose_digest( $value ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $value );
	}

	/**
	 * Validates hash references without copying domain permission logic.
	 *
	 * @since 1.0.0
	 * @param string $kind Selected purpose.
	 * @param array  $binding Server-derived immutable operation references.
	 * @return bool Whether the shape is exact.
	 */
	private static function vwv_purpose_binding( $kind, array $binding ) {
		if ( ! self::vwv_purpose_kind( $kind ) || array_keys( $binding ) !== array( 'schema', 'file', 'receipt', 'purpose', 'targets', 'configuration', 'operation' ) || 1 !== $binding['schema'] || ! is_int( $binding['file'] ) || ( 'audience_email' === $kind ? $binding['file'] < 1 : 0 !== $binding['file'] ) ) {
			return false;
		}
		foreach ( array( 'receipt', 'purpose', 'targets', 'configuration', 'operation' ) as $field ) {
			if ( ! self::vwv_purpose_digest( $binding[ $field ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Checks the native interactive subject or original mail recipient.
	 *
	 * @since 1.0.0
	 * @param array  $subject Exact private subject.
	 * @param string $phase Current purpose phase.
	 * @return bool Whether native account facts remain current.
	 */
	private static function vwv_purpose_subject( array $subject, $phase ) {
		if ( array_keys( $subject ) !== array( 'user', 'email', 'session' ) || ! is_int( $subject['user'] ) || $subject['user'] < 0 || ! is_string( $subject['email'] ) || strtolower( $subject['email'] ) !== $subject['email'] || ! is_email( $subject['email'] ) || strlen( $subject['email'] ) > 254 || ! self::vwv_purpose_digest( $subject['session'] ) ) {
			return false;
		}
		$account = $subject['user'] ? get_userdata( $subject['user'] ) : false;
		if ( $subject['user'] && ( ! $account || strtolower( $account->user_email ) !== $subject['email'] ) ) {
			return false;
		}
		if ( 'mail' !== $phase ) {
			if ( get_current_user_id() !== $subject['user'] || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
				return false;
			}
			if ( $subject['user'] ) {
				$session = wp_get_session_token();
				if ( '' === $session || ! hash_equals( $subject['session'], hash( 'sha256', $session ) ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Reads typed current domain/privacy evidence from its real composition.
	 *
	 * The callback must be pure inside a metadata candidate. Guest continuity
	 * resolution is allowed only for the initial outside-CAS request seed.
	 *
	 * @since 1.0.0
	 * @param array  $state Current candidate.
	 * @param string $phase Current phase.
	 * @param string $kind Selected purpose.
	 * @param array  $binding Exact server references.
	 * @param array  $subject Native subject or initial guest seed.
	 * @param bool   $resolve Whether this is the initial outside-CAS guest seed.
	 * @return array|WP_Error Exact typed evidence.
	 */
	private static function vwv_purpose_boundary( array $state, $phase, $kind, array $binding, array $subject, $resolve = false ) {
		if ( ! is_callable( self::$vwv_email_purpose ) || ! in_array( $phase, array( 'request', 'resend', 'confirm', 'proof', 'mail' ), true ) || ! self::vwv_purpose_binding( $kind, $binding ) || ( 'social_registration' === $kind && 0 !== ( $subject['user'] ?? null ) ) ) {
			return self::vwv_error( 'purpose_unavailable' );
		}
		$seed = $resolve && null === self::$vwv_purpose_context && 'request' === $phase && 0 === ( $subject['user'] ?? null ) && '' === ( $subject['session'] ?? null );
		if ( $seed ) {
			if ( array_keys( $subject ) !== array( 'user', 'email', 'session' ) || 0 !== get_current_user_id() || ( defined( 'WP_CLI' ) && WP_CLI ) || ! is_string( $subject['email'] ) || strtolower( $subject['email'] ) !== $subject['email'] || ! is_email( $subject['email'] ) || strlen( $subject['email'] ) > 254 ) {
				return self::vwv_error( 'identity' );
			}
		} elseif ( ! self::vwv_purpose_subject( $subject, $phase ) ) {
			return self::vwv_error( 'identity' );
		}
		$evidence = call_user_func( self::$vwv_email_purpose, $state, $phase, $kind, $binding, $subject );
		if ( is_wp_error( $evidence ) ) {
			return $evidence;
		}
		if ( ! is_array( $evidence ) || array_keys( $evidence ) !== array( 'schema', 'kind', 'binding', 'user', 'email', 'session', 'configuration', 'privacy' ) || 1 !== $evidence['schema'] || $kind !== $evidence['kind'] || hash( 'sha256', wp_json_encode( $binding ) ) !== $evidence['binding'] || $binding['configuration'] !== $evidence['configuration'] || ! is_array( $evidence['privacy'] ) || array_keys( $evidence['privacy'] ) !== array( 'schema', 'epoch', 'namespace' ) || 1 !== $evidence['privacy']['schema'] || ! is_int( $evidence['privacy']['epoch'] ) || $evidence['privacy']['epoch'] < 0 || $evidence['privacy']['epoch'] >= PHP_INT_MAX - 1 || hash( 'sha256', wp_json_encode( $state['workflows'] ?? array() ) ) !== $evidence['privacy']['namespace'] ) {
			return self::vwv_error( 'purpose_boundary' );
		}
		$resolved = array(
			'user'    => $evidence['user'],
			'email'   => $evidence['email'],
			'session' => $evidence['session'],
		);
		if ( ! self::vwv_purpose_subject( $resolved, $phase ) || ( $seed ? ( $subject['user'] !== $resolved['user'] || $subject['email'] !== $resolved['email'] ) : $subject !== $resolved ) ) {
			return self::vwv_error( 'identity' );
		}
		$work = $state['reports']['privacy_work'] ?? array(
			'schema' => 1,
			'epoch'  => 0,
			'lease'  => null,
			'runs'   => array(),
		);
		if ( ! is_array( $work ) || 1 !== ( $work['schema'] ?? null ) || ! array_key_exists( 'lease', $work ) || null !== $work['lease'] || ( $work['epoch'] ?? null ) !== $evidence['privacy']['epoch'] ) {
			return self::vwv_error( 'privacy_busy' );
		}
		return $evidence;
	}

	/**
	 * Advances the genuine attested privacy epoch in the same mutation.
	 *
	 * @since 1.0.0
	 * @param array $state Unmodified candidate before the workflow write.
	 * @param array $config Current purpose scope evidence.
	 * @return array|WP_Error Candidate with one epoch advancement.
	 */
	private static function vwv_purpose_advance( array $state, array $config ) {
		$privacy = $config['purpose_privacy'] ?? null;
		$work    = $state['reports']['privacy_work'] ?? array(
			'schema' => 1,
			'epoch'  => 0,
			'lease'  => null,
			'runs'   => array(),
		);
		if ( ! is_array( $privacy ) || ! is_array( $work ) || ! array_key_exists( 'lease', $work ) || null !== $work['lease'] || ( $work['epoch'] ?? null ) !== $privacy['epoch'] || hash( 'sha256', wp_json_encode( $state['workflows'] ?? array() ) ) !== $privacy['namespace'] ) {
			return self::vwv_error( 'privacy_busy' );
		}
		$work['epoch']                    = $privacy['epoch'] + 1;
		$state['reports']['privacy_work'] = $work;
		return $state;
	}

	/**
	 * Runs one exact purpose scope, restoring any enclosing observation.
	 *
	 * @since 1.0.0
	 * @param string   $kind Selected purpose.
	 * @param array    $binding Exact server references.
	 * @param array    $subject Exact native subject.
	 * @param string   $phase Current phase.
	 * @param callable $callback Internal engine operation.
	 * @return mixed Actual engine result.
	 */
	private static function vwv_purpose_with( $kind, array $binding, array $subject, $phase, callable $callback ) {
		$previous                  = self::$vwv_purpose_context;
		self::$vwv_purpose_context = array(
			'kind'     => $kind,
			'binding'  => $binding,
			'subject'  => $subject,
			'phase'    => $phase,
			'boundary' => self::$vwv_email_purpose,
			'deadline' => hrtime( true ) + 30 * 1000000000,
		);
		try {
			return $callback();
		} finally {
			self::$vwv_purpose_context = $previous;
		}
	}

	/**
	 * Produces the compatible existing email config from a private purpose.
	 *
	 * @since 1.0.0
	 * @param array  $state Current candidate.
	 * @param string $kind Purpose kind.
	 * @param int    $file Bound file or zero registration scope.
	 * @param int    $user Original native subject.
	 * @param string $required Binding digest.
	 * @param string $grant Must remain empty.
	 * @return array|WP_Error Compatible email config.
	 */
	private static function vwv_purpose_scope( array $state, $kind, $file, $user, $required, $grant ) {
		$context = self::$vwv_purpose_context;
		if ( ! is_array( $context ) || $context['deadline'] < hrtime( true ) || self::$vwv_email_purpose !== $context['boundary'] || $kind !== $context['kind'] || $file !== $context['binding']['file'] || $user !== $context['subject']['user'] || '' !== $grant || hash( 'sha256', wp_json_encode( $context['binding'] ) ) !== $required ) {
			return self::vwv_error( 'purpose_scope' );
		}
		$evidence = self::vwv_purpose_boundary( $state, $context['phase'], $kind, $context['binding'], $context['subject'] );
		if ( is_wp_error( $evidence ) ) {
			return $evidence;
		}
		return array(
			'mode'            => 'email',
			'manual'          => false,
			'trust_seconds'   => 600,
			'fingerprint'     => hash( 'sha256', wp_json_encode( array( $kind, $context['binding'], $context['subject'], $evidence['configuration'] ) ) ),
			'purpose_privacy' => $evidence['privacy'],
		);
	}

	/**
	 * Requests the existing email challenge for an exact customer purpose.
	 *
	 * @since 1.0.0
	 * @param string $kind audience_email or social_registration.
	 * @param array  $binding Server-built operation references.
	 * @param string $email Recipient address; account address wins.
	 * @return array|WP_Error Existing challenge/job references.
	 */
	public static function vwv_email_purpose_request( $kind, array $binding, $email ) {
		if ( ! self::vwv_purpose_binding( $kind, $binding ) || ! is_string( $email ) ) {
			return self::vwv_error( 'purpose' );
		}
		$user    = get_current_user_id();
		$account = $user ? get_userdata( $user ) : false;
		$session = $user ? wp_get_session_token() : '';
		$subject = array(
			'user'    => $user,
			'email'   => strtolower( $account ? $account->user_email : $email ),
			'session' => '' !== $session ? hash( 'sha256', $session ) : '',
		);
		$state   = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$evidence = self::vwv_purpose_boundary( $state, 'request', $kind, $binding, $subject, true );
		if ( is_wp_error( $evidence ) ) {
			return $evidence;
		}
		$subject['session'] = $evidence['session'];
		return self::vwv_purpose_with(
			$kind,
			$binding,
			$subject,
			'request',
			static function () use ( $kind, $binding, $subject ) {
				return self::vwv_email_request( $binding['file'], hash( 'sha256', wp_json_encode( $binding ) ), '', $subject['email'], $kind );
			}
		);
	}

	/**
	 * Enters a stored challenge scope without accepting caller identity flags.
	 *
	 * @since 1.0.0
	 * @param string   $id Existing challenge ID.
	 * @param string   $phase Current phase.
	 * @param callable $callback Internal same-method invocation.
	 * @return mixed Null for ordinary challenges; actual purpose result otherwise.
	 */
	private static function vwv_purpose_challenge( $id, $phase, callable $callback ) {
		if ( null !== self::$vwv_purpose_context ) {
			return null;
		}
		$state = VWV_Admission::vwv_read();
		$row   = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $id ] ?? null );
		if ( ! is_array( $row ) || ! self::vwv_purpose_kind( $row['kind'] ?? null ) ) {
			return null;
		}
		if ( ! is_array( $row['purpose'] ?? null ) || ! self::vwv_purpose_binding( $row['kind'], $row['purpose'] ) ) {
			return self::vwv_error( 'purpose' );
		}
		$subject = array(
			'user'    => $row['user'] ?? null,
			'email'   => $row['email'] ?? null,
			'session' => $row['session'] ?? null,
		);
		$checked = self::vwv_purpose_boundary( $state, $phase, $row['kind'], $row['purpose'], $subject );
		if ( is_wp_error( $checked ) ) {
			return $checked;
		}
		return self::vwv_purpose_with( $row['kind'], $row['purpose'], $subject, $phase, $callback );
	}

	/**
	 * Reads an exact email/purpose proof without granting delivery authority.
	 *
	 * @since 1.0.0
	 * @param array  $state Current supplied candidate.
	 * @param string $kind Selected purpose.
	 * @param array  $binding Exact server operation references.
	 * @param array  $subject Exact current native subject.
	 * @return array|WP_Error Scoped confirmation facts only.
	 */
	public static function vwv_email_purpose_verified( array $state, $kind, array $binding, array $subject ) {
		if ( ! self::vwv_purpose_binding( $kind, $binding ) || ! self::vwv_purpose_subject( $subject, 'proof' ) ) {
			return self::vwv_error( 'purpose' );
		}
		return self::vwv_purpose_with(
			$kind,
			$binding,
			$subject,
			'proof',
			static function () use ( $state, $kind, $binding, $subject ) {
				$required = hash( 'sha256', wp_json_encode( $binding ) );
				$config   = self::vwv_scope( $state, $kind, $binding['file'], $subject['user'] ?? null, $required, '' );
				$key      = hash( 'sha256', 'purpose:' . self::vwv_key( $kind, $binding['file'], $subject['user'] ?? null, $required, '' ) );
				$proof    = $state['workflows']['proofs'][ $key ] ?? null;
				if ( is_wp_error( $config ) || ! is_array( $proof ) || ( $proof['kind'] ?? null ) !== $kind || ( $proof['file'] ?? null ) !== $binding['file'] || ( $proof['required'] ?? null ) !== $required || '' !== ( $proof['grant'] ?? null ) || ( $proof['purpose'] ?? null ) !== $binding || ( $proof['user'] ?? null ) !== ( $subject['user'] ?? null ) || ( $proof['email'] ?? null ) !== ( $subject['email'] ?? null ) || ( $proof['session'] ?? null ) !== ( $subject['session'] ?? null ) || ! is_int( $proof['expires'] ?? null ) || $proof['expires'] <= time() || ! is_int( $proof['accepted'] ?? null ) || $proof['accepted'] < 0 || $proof['accepted'] > time() || ! is_string( $proof['fingerprint'] ?? null ) || ! hash_equals( $config['fingerprint'], $proof['fingerprint'] ?? '' ) ) {
					return self::vwv_error( 'purpose_proof' );
				}
				return array(
					'user'        => $subject['user'],
					'email'       => $subject['email'],
					'session'     => $subject['session'],
					'receipt'     => $binding['receipt'],
					'purpose'     => $binding['purpose'],
					'verified_at' => $proof['accepted'],
					'expires'     => $proof['expires'],
				);
			}
		);
	}


	/**
	 * Rechecks the stored row against the exact private subject and references.
	 *
	 * @since 1.0.0
	 * @param array $row Fresh existing challenge.
	 * @return bool Whether no candidate replacement changed its authority facts.
	 */
	private static function vwv_purpose_row( array $row ) {
		$context = self::$vwv_purpose_context;
		return is_array( $context ) && self::vwv_purpose_digest( $row['fingerprint'] ?? null ) && ( $row['kind'] ?? null ) === $context['kind'] && ( $row['purpose'] ?? null ) === $context['binding'] && ( $row['file'] ?? null ) === $context['binding']['file'] && ( $row['user'] ?? null ) === $context['subject']['user'] && ( $row['email'] ?? null ) === $context['subject']['email'] && ( $row['session'] ?? null ) === $context['subject']['session'] && '' === ( $row['grant'] ?? null ) && hash( 'sha256', wp_json_encode( $context['binding'] ) ) === ( $row['required'] ?? null );
	}

	/**
	 * Builds a localized domain error without exposing secrets.
	 *
	 * @since 1.0.0
	 * @param string $code Machine-readable error suffix.
	 * @return WP_Error Safe workflow failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_workflow_' . $code, __( 'This verification or subscription operation is unavailable, invalid or expired.', 'vaultweave' ) );
	}

	/**
	 * Recognizes canonical configured requirement identifiers.
	 *
	 * @since 1.0.0
	 * @param mixed $id Candidate identifier.
	 * @return bool Whether the identifier is canonical.
	 */
	private static function vwv_identifier( $id ) {
		return is_string( $id ) && 1 === preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $id );
	}

	/**
	 * Authorizes a publisher, preserving the distinction from delivery access.
	 *
	 * @since 1.0.0
	 * @param int $file File ID.
	 * @return true|WP_Error Actual management permission.
	 */
	private static function vwv_manage( $file ) {
		if ( ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'scope' );
		}
		$record = VWV_Store::vwv_record( $file );
		$user   = get_current_user_id();
		if ( is_wp_error( $record ) || ! $user || ( ! user_can( $user, 'manage_vwv' ) && ( $record['owner'] !== $user || ! user_can( $user, 'manage_own_vwv' ) ) ) ) {
			return self::vwv_error( 'permission' );
		}
		return true;
	}

	/**
	 * Checks the native manager and selected file for form requirement creation.
	 *
	 * @since 1.0.0
	 * @param int   $file Selected file ID.
	 * @param array $record Current file record.
	 * @return bool Whether the creation control is available.
	 */
	public static function vwv_native_form_setup_available( int $file, array $record ): bool {
		$session = wp_get_session_token();
		return $file > 0 && ( $record['id'] ?? null ) === $file
			&& in_array( $record['status'] ?? '', array( 'protected', 'pending_review' ), true )
			&& ! isset( $record['integration']['package'] ) && empty( $record['integration']['import_pending'] )
			&& get_current_user_id() > 0 && is_string( $session ) && '' !== $session
			&& current_user_can( 'manage_vwv' ) && current_user_can( 'manage_options' );
	}

	/**
	 * Creates an unreferenced native form requirement from the file manager.
	 *
	 * @since 1.0.0
	 * @param int    $file Selected file ID.
	 * @param string $required Canonical requirement ID.
	 * @return array|WP_Error Created definition or error.
	 */
	public static function vwv_create_native_form_requirement( int $file, string $required ) {
		return self::vwv_create_form_requirement( $file, $required, 'native_form' );
	}

	/**
	 * Creates an unreferenced email requirement for verification and manual approval.
	 *
	 * @since 1.0.0
	 * @param int    $file Selected file ID.
	 * @param string $required Canonical requirement ID.
	 * @return array|WP_Error Created definition or error.
	 */
	public static function vwv_create_email_requirement( int $file, string $required ) {
		return self::vwv_create_form_requirement( $file, $required, 'email' );
	}

	/**
	 * Creates a new form definition without changing the policy.
	 *
	 * @since 1.0.0
	 * @param int    $file Selected file ID.
	 * @param string $required Canonical requirement ID.
	 * @param string $source Trusted form source selected by the manager action.
	 * @return array|WP_Error Created definition or error.
	 */
	private static function vwv_create_form_requirement( int $file, string $required, string $source ) {
		if ( ! self::vwv_identifier( $required ) ) {
			return new WP_Error( 'vwv_workflow_requirement_id', __( 'Enter an ID of 1 to 128 lowercase letters, digits, hyphens or underscores. Start with a letter or digit.', 'vaultweave' ) );
		}
		return self::vwv_configure_requirement(
			$file,
			'form',
			$required,
			array(
				'source' => $source,
				'manual' => 'email' === $source,
			),
			'',
			true
		);
	}

	/**
	 * Resolves workflow permission using the current record for either configuration path.
	 *
	 * @since 1.0.0
	 * @param int  $file Selected file ID.
	 * @param bool $manager_setup Whether the file manager requested a new form definition.
	 * @param bool $email_setup Whether this is a first-party email definition.
	 * @return true|WP_Error Workflow configuration permission.
	 */
	private static function vwv_configure_permission( $file, bool $manager_setup, bool $email_setup ) {
		if ( ! $manager_setup ) {
			return self::vwv_manage( $file );
		}
		$record = VWV_Store::vwv_record( $file );
		if ( is_array( $record ) && self::vwv_native_form_setup_available( $file, $record ) ) {
			return true;
		}
		$message = $email_setup ? __( 'You cannot create a form requirement for this file.', 'vaultweave' ) : __( 'You cannot create a native form requirement for this file.', 'vaultweave' );
		return new WP_Error( 'vwv_forbidden', $message );
	}

	/**
	 * Distinguishes an unused key from a present definition, regardless of its stored value.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param int    $file File ID.
	 * @param string $kind Workflow kind.
	 * @param string $required Requirement ID.
	 * @return bool|WP_Error Whether the key exists, or malformed containing state.
	 */
	private static function vwv_definition_exists( array $state, $file, $kind, $required ) {
		foreach ( array( 'workflows', 'requirements', $file, $kind ) as $key ) {
			if ( ! array_key_exists( $key, $state ) ) {
				return false;
			}
			$state = $state[ $key ];
			if ( ! is_array( $state ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		return array_key_exists( $required, $state );
	}

	/**
	 * Configures one file's workflow without changing its authoritative policy.
	 *
	 * Terms use text; forms use email/manual approval or a native form; factors use email or totp.
	 * Main must separately set the same requirement ID in the policy layer.
	 *
	 * @since 1.0.0
	 * @param int         $file File ID.
	 * @param string      $kind Terms, factor or form gate.
	 * @param string      $required Canonical requirement ID.
	 * @param array       $options Optional. Enabled/mode/manual/text/trust_seconds/source patch.
	 * @param string|null $expected Optional. Exact prior revision, empty for create-only, null for existing overwrite behavior.
	 * @return array|WP_Error Saved requirement definition.
	 */
	public static function vwv_configure( $file, $kind, $required, array $options = array(), $expected = null ) {
		return self::vwv_configure_requirement( $file, $kind, $required, $options, $expected, false );
	}

	/**
	 * Saves one terms definition without changing the file's access rule.
	 *
	 * @since 1.0.0
	 * @param int    $file Selected file or package ID.
	 * @param string $required Canonical requirement ID.
	 * @param string $text Submitted terms.
	 * @param string $expected Prior revision, empty for creation only.
	 * @return array|WP_Error Saved definition or error.
	 */
	public static function vwv_save_terms( int $file, string $required, string $text, string $expected ) {
		$allowed = self::vwv_manage( $file );
		$session = wp_get_session_token();
		if ( is_wp_error( $allowed ) || ! is_string( $session ) || '' === $session ) {
			return self::vwv_error( 'permission' );
		}
		if ( ! self::vwv_identifier( $required ) ) {
			return new WP_Error( 'vwv_workflow_requirement_id', __( 'Enter an ID of 1 to 128 lowercase letters, digits, hyphens or underscores. Start with a letter or digit.', 'vaultweave' ) );
		}
		$sanitized = strlen( $text ) <= 32768 ? wp_kses_post( $text ) : '';
		if ( '' === trim( wp_strip_all_tags( $sanitized ) ) ) {
			return new WP_Error( 'vwv_terms_text', __( 'Enter the terms using up to 32,768 bytes of text.', 'vaultweave' ) );
		}
		$options = array( 'text' => $text );
		if ( '' !== $expected ) {
			$state = VWV_Admission::vwv_read();
			if ( is_wp_error( $state ) ) {
				return $state;
			}
			$saved = $state['workflows']['requirements'][ $file ]['terms'][ $required ] ?? null;
			if ( ! preg_match( '/^[a-f0-9]{32}$/D', $expected ) || ! is_array( $saved ) || ( $saved['revision'] ?? null ) !== $expected ) {
				return new WP_Error( 'vwv_terms_revision', __( 'The terms changed. Reload the file and review the latest text before saving.', 'vaultweave' ) );
			}
			if ( ( $saved['text'] ?? null ) === $sanitized ) {
				return $saved;
			}
			$options += array_intersect_key( $saved, array_fill_keys( array( 'enabled', 'mode', 'manual', 'trust_seconds' ), true ) );
		}
		return self::vwv_configure( $file, 'terms', $required, $options, $expected );
	}

	/**
	 * Saves one definition in the shared Admission transaction.
	 *
	 * @since 1.0.0
	 * @param int         $file File ID.
	 * @param string      $kind Terms, factor or form gate.
	 * @param string      $required Canonical requirement ID.
	 * @param array       $options Workflow options.
	 * @param string|null $expected Exact revision, empty for create-only or null for overwrite.
	 * @param bool        $manager_setup Whether to require a new, unreferenced form definition.
	 * @return array|WP_Error Saved requirement definition.
	 */
	private static function vwv_configure_requirement( $file, $kind, $required, array $options, $expected, bool $manager_setup ) {
		$email_setup = 'email' === ( $options['source'] ?? null );
		$permission  = self::vwv_configure_permission( $file, $manager_setup, $email_setup );
		$actor       = get_current_user_id();
		$session     = wp_get_session_token();
		if ( is_wp_error( $permission ) || ! is_string( $session ) ) {
			return is_wp_error( $permission ) ? $permission : self::vwv_error( 'permission' );
		}
		if ( ! in_array( $kind, array( 'terms', 'factor', 'form' ), true ) || ! self::vwv_identifier( $required ) || array_diff( array_keys( $options ), array( 'enabled', 'mode', 'manual', 'text', 'trust_seconds', 'source' ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$config = array_merge(
			array(
				'enabled'       => true,
				'mode'          => 'email',
				'manual'        => false,
				'text'          => '',
				'trust_seconds' => 'terms' === $kind ? DAY_IN_SECONDS : 900,
			),
			$options
		);
		if ( ! is_bool( $config['enabled'] ) || ! is_bool( $config['manual'] ) || ! in_array( $config['mode'], array( 'email', 'totp' ), true ) || ! is_string( $config['text'] ) || strlen( $config['text'] ) > 32768 || ! is_int( $config['trust_seconds'] ) || $config['trust_seconds'] < 60 || $config['trust_seconds'] > 30 * DAY_IN_SECONDS || ( 'factor' !== $kind && 'email' !== $config['mode'] ) || ( 'terms' === $kind && '' === trim( $config['text'] ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$source = $options['source'] ?? 'email';
		if ( ! in_array( $source, array( 'email', 'native_form' ), true ) || ( 'form' !== $kind && array_key_exists( 'source', $options ) ) || ( 'native_form' === $source && $config['manual'] ) || ( null !== $expected && '' !== $expected && ( ! is_string( $expected ) || ! preg_match( '/^[a-f0-9]{32}$/D', $expected ) ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		if ( 'form' === $kind ) {
			$config['source'] = $source;
		}
		$config['text']     = wp_kses_post( $config['text'] );
		$config['id']       = $required;
		$config['revision'] = bin2hex( random_bytes( 16 ) );
		$result             = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $kind, $config, $actor, $session, $expected, $manager_setup, $email_setup ) {
				if ( get_current_user_id() !== $actor || wp_get_session_token() !== $session || is_wp_error( self::vwv_configure_permission( $file, $manager_setup, $email_setup ) ) ) {
					return self::vwv_error( 'revision' );
				}
				if ( '' === $expected ) {
					$exists = self::vwv_definition_exists( $state, $file, $kind, $config['id'] );
					if ( is_wp_error( $exists ) ) {
						return $exists;
					}
					if ( $exists ) {
						return $manager_setup ? new WP_Error( 'vwv_workflow_requirement_exists', __( 'This ID already has a definition for this file. Choose an unused requirement ID.', 'vaultweave' ) ) : self::vwv_error( 'revision' );
					}
				} elseif ( null !== $expected && ( $state['workflows']['requirements'][ $file ][ $kind ][ $config['id'] ]['revision'] ?? '' ) !== $expected ) {
					return self::vwv_error( 'revision' );
				}
				$requirements = VWV_Policy::vwv_requirements( $state, $file, $kind );
				if ( is_wp_error( $requirements ) ) {
					return $requirements;
				}
				if ( $manager_setup && in_array( $config['id'], $requirements, true ) ) {
					return new WP_Error( 'vwv_workflow_requirement_referenced', __( 'Access rules already use this ID. Creating it would change which form completion can grant access. Choose an unused requirement ID.', 'vaultweave' ) );
				}
				foreach ( $requirements as $scope => $required ) {
					if ( $required === $config['id'] && 'file:' . $file !== $scope && ! current_user_can( 'manage_vwv' ) ) {
						return self::vwv_error( 'permission' );
					}
				}
				$state['workflows']['requirements'][ $file ][ $kind ][ $config['id'] ] = $config;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $config;
	}

	/**
	 * Resolves exact server scope and the active workflow requirement.
	 *
	 * A guest must already have a server-validated scoped private grant.
	 * This does not itself authorize payload or bypass any policy condition.
	 *
	 * @since 1.0.0
	 * @param array  $state Existing admission state.
	 * @param string $kind Requirement kind.
	 * @param int    $file File ID.
	 * @param int    $user Actual subject ID, or zero with a private grant.
	 * @param string $required Current configured requirement ID.
	 * @param string $grant Existing grant ID, or empty for an account subject.
	 * @return array|WP_Error Config and stable effective-scope fingerprint.
	 */
	private static function vwv_scope( array $state, $kind, $file, $user, $required, $grant ) {
		if ( self::vwv_purpose_kind( $kind ) ) {
			return self::vwv_purpose_scope( $state, $kind, $file, $user, $required, $grant );
		}
		if ( ! is_int( $file ) || $file < 1 || ! is_int( $user ) || $user < 0 || ! is_string( $grant ) || ( '' !== $grant && ! self::vwv_identifier( $grant ) ) || ! in_array( $kind, array( 'terms', 'factor', 'form' ), true ) || ! self::vwv_identifier( $required ) || ( ! $user && '' === $grant ) ) {
			return self::vwv_gate_scope_error( 'scope' );
		}
		$config = $state['workflows']['requirements'][ $file ][ $kind ][ $required ] ?? null;
		if ( ! is_array( $config ) || true !== ( $config['enabled'] ?? false ) || ( $config['id'] ?? null ) !== $required ) {
			return self::vwv_gate_scope_error( 'disabled' );
		}
		if ( 'form' === $kind && ( ! in_array( $config['source'] ?? 'email', array( 'email', 'native_form' ), true ) || ( 'native_form' === ( $config['source'] ?? 'email' ) && true === ( $config['manual'] ?? false ) ) ) ) {
			return self::vwv_gate_scope_error( 'configuration' );
		}
		$prepared = self::$vwv_gate_context;
		if ( null !== $prepared ) {
			$requirements = $prepared['requirements'];
			$fingerprint  = $prepared['fingerprint'];
			if ( ! is_string( $config['revision'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $config['revision'] ) || ! in_array( $config['mode'] ?? null, array( 'email', 'totp' ), true ) ) {
				return self::vwv_gate_scope_error( 'configuration' );
			}
		} else {
			$requirements = VWV_Policy::vwv_requirements( $state, $file, $kind );
			$fingerprint  = VWV_Policy::vwv_gate_fingerprint( $state, $file, $kind );
		}
		$invalid = null !== $prepared ? $requirements instanceof WP_Error || $fingerprint instanceof WP_Error : is_wp_error( $requirements ) || is_wp_error( $fingerprint );
		if ( $invalid || ! in_array( $required, $requirements, true ) ) {
			return self::vwv_gate_scope_error( 'revision' );
		}
		$grant_data = array();
		if ( '' !== $grant ) {
			$grant_data = $state['grants'][ $grant ] ?? null;
			if ( ! is_array( $grant_data ) || ( $grant_data['file'] ?? null ) !== $file || false !== ( $grant_data['revoked'] ?? null ) || ! is_int( $grant_data['user'] ?? null ) || ( $grant_data['user'] && $user !== $grant_data['user'] ) || ! is_int( $grant_data['expires'] ?? null ) || ( $grant_data['expires'] && $grant_data['expires'] <= time() ) ) {
				return self::vwv_gate_scope_error( 'grant' );
			}
		}
		$factor_revision       = 'factor' === $kind && 'totp' === $config['mode'] ? ( $state['workflows']['factors'][ $user ]['revision'] ?? '' ) : '';
		$stable_grant          = array_intersect_key( $grant_data, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
		$config['fingerprint'] = hash( 'sha256', wp_json_encode( array( $fingerprint, $config['revision'], $stable_grant, $factor_revision ) ) );
		return $config;
	}

	/**
	 * Constructs a stable file/user/requirement/grant proof identity.
	 *
	 * @since 1.0.0
	 * @param string $kind Gate kind.
	 * @param int    $file File ID.
	 * @param int    $user Subject ID.
	 * @param string $required Requirement ID.
	 * @param string $grant Grant ID.
	 * @return string Opaque internal lookup key.
	 */
	private static function vwv_key( $kind, $file, $user, $required, $grant ) {
		return hash( 'sha256', wp_json_encode( array( $kind, $file, $user, $required, $grant ) ) );
	}

	/**
	 * Adds a scoped proof only inside an authorized successful CAS transition.
	 *
	 * @since 1.0.0
	 * @param array  $state Candidate state.
	 * @param array  $subject File/user/required/grant/kind values.
	 * @param array  $config Current validated workflow definition.
	 * @param string $email Optional. Server-verified matching email. Default empty.
	 * @return array Candidate state with a time-bounded proof.
	 */
	private static function vwv_prove( array $state, array $subject, array $config, $email = '' ) {
		$session = '';
		if ( 'factor' === $subject['kind'] ) {
			$native  = get_current_user_id() === $subject['user'] ? wp_get_session_token() : '';
			$session = 'email' === $config['mode'] ? ( $subject['session'] ?? '' ) : ( '' !== $native ? hash( 'sha256', $native ) : '' );
			if ( ! $subject['user'] || ! is_string( $session ) || ! preg_match( '/^[a-f0-9]{64}$/D', $session ) ) {
				return $state;
			}
		}
		$key                                  = self::vwv_key( $subject['kind'], $subject['file'], $subject['user'], $subject['required'], $subject['grant'] );
		$state['workflows']['proofs'][ $key ] = array_merge(
			array_intersect_key( $subject, array_flip( array( 'kind', 'file', 'user', 'required', 'grant' ) ) ),
			array(
				'fingerprint' => $config['fingerprint'],
				'accepted'    => time(),
				'expires'     => time() + $config['trust_seconds'],
				'email'       => $email,
				'session'     => $session,
			)
		);
		if ( self::vwv_purpose_kind( $subject['kind'] ) ) {
			$proof = $state['workflows']['proofs'][ $key ];
			unset( $state['workflows']['proofs'][ $key ] );
			$proof['purpose'] = $subject['purpose'];
			$proof['session'] = $subject['session'];
			$proof['expires'] = min( $subject['expires'], $proof['expires'] );
			$state['workflows']['proofs'][ hash( 'sha256', 'purpose:' . $key ) ] = $proof;
		}
		return $state;
	}

	/**
	 * Checks a server-persisted proof for the sealed policy evaluator.
	 *
	 * @since 1.0.0
	 * @param string $kind Terms, factor or form.
	 * @param int    $file File ID.
	 * @param int    $user Server subject ID.
	 * @param string $required Required revision identifier.
	 * @param string $grant Server-validated grant ID.
	 * @return bool Strict current scoped proof result.
	 */
	public static function vwv_verified_gate( $kind, $file, $user, $required, $grant ) {
		$state = VWV_Admission::vwv_read();
		return ! is_wp_error( $state ) && self::vwv_verified_gate_in_state( $state, $kind, $file, $user, $required, $grant );
	}

	/**
	 * Verifies an ordinary workflow proof in the supplied current Admission state.
	 *
	 * @since 1.0.0
	 * @param array  $state Authoritative Admission state for this check.
	 * @param string $kind Terms, factor or form.
	 * @param int    $file File ID.
	 * @param int    $user Server subject ID.
	 * @param string $required Required revision identifier.
	 * @param string $grant Server-validated grant ID.
	 * @return bool Strict current scoped proof result.
	 */
	public static function vwv_verified_gate_in_state( array $state, $kind, $file, $user, $required, $grant ): bool {
		$config = self::vwv_scope( $state, $kind, $file, $user, $required, $grant );
		if ( is_wp_error( $config ) ) {
			return false;
		}
		$key   = self::vwv_key( $kind, $file, $user, $required, $grant );
		$proof = $state['workflows']['proofs'][ $key ] ?? null;
		if ( 'form' === $kind && 'native_form' === ( $config['source'] ?? 'email' ) ) {
			return self::vwv_form_gate_state( $state, $file, $user, $required, $grant );
		} elseif ( is_array( $proof ) && isset( $proof['native'] ) ) {
			return false;
		}
		$session = '';
		if ( 'factor' === $kind ) {
			$session = get_current_user_id() === $user && $user ? wp_get_session_token() : '';
			if ( ( defined( 'WP_CLI' ) && WP_CLI ) || '' === $session || ! is_array( $proof ) || ! is_string( $proof['session'] ?? null ) || ! hash_equals( $proof['session'], hash( 'sha256', $session ) ) ) {
				return false;
			}
		}
		$email = null;
		if ( is_array( $proof ) && $user && '' !== ( $proof['email'] ?? '' ) ) {
			$account = get_userdata( $user );
			$email   = $account ? strtolower( $account->user_email ) : null;
		}
		return self::vwv_gate_proof( $config, $proof, $kind, $user, '' !== $session ? hash( 'sha256', $session ) : '', $email );
	}

	/**
	 * Returns only a currently verified matching email for the exact scope.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param int    $user Subject ID.
	 * @param string $grant Server-validated grant ID.
	 * @return string Verified email, or empty when unverified or changed.
	 */
	public static function vwv_verified_email( $file, $user, $grant ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return '';
		}
		$requirements = VWV_Policy::vwv_requirements( $state, $file, 'form' );
		if ( is_wp_error( $requirements ) ) {
			return '';
		}
		foreach ( array_unique( $requirements ) as $required ) {
			if ( ! self::vwv_verified_gate( 'form', $file, $user, $required, $grant ) ) {
				continue;
			}
			$key   = self::vwv_key( 'form', $file, $user, $required, $grant );
			$email = $state['workflows']['proofs'][ $key ]['email'] ?? '';
			$actor = $user ? get_userdata( $user ) : false;
			if ( is_string( $email ) && is_email( $email ) && ( ! $user || ( $actor && strtolower( $actor->user_email ) === $email ) ) ) {
				return $email;
			}
		}
		return '';
	}

	/**
	 * Resolves an email proof for ordinary grant-free metadata visibility.
	 *
	 * Native form receipts cannot attest an email address. Only the existing
	 * confirmed email-form proof qualifies, from the supplied claim state.
	 *
	 * @since 1.0.0
	 * @param array $state Original Admission claim candidate.
	 * @param int   $file Actual protected file.
	 * @param int   $user Actual current user.
	 * @return string Verified address or empty string.
	 */
	public static function vwv_verified_email_state( array $state, int $file, int $user ): string {
		$requirements = VWV_Policy::vwv_requirements( $state, $file, 'form' );
		if ( is_wp_error( $requirements ) ) {
			return '';
		}
		foreach ( array_unique( $requirements ) as $required ) {
			$key   = self::vwv_key( 'form', $file, $user, $required, '' );
			$proof = $state['workflows']['proofs'][ $key ] ?? null;
			$email = $proof['email'] ?? '';
			if ( ! is_string( $email ) || ! is_email( $email ) || isset( $proof['native'] ) ) {
				continue;
			}
			$config  = self::vwv_scope( $state, 'form', $file, $user, $required, '' );
			$account = $user ? get_userdata( $user ) : false;
			if ( ! is_wp_error( $config ) && 'email' === ( $config['source'] ?? 'email' ) && ( ! $user || ( $account && strtolower( $account->user_email ) === $email ) )
				&& self::vwv_gate_proof( $config, $proof, 'form', $user, '', $account ? strtolower( $account->user_email ) : null ) ) {
				return $email;
			}
		}
		return '';
	}

	/**
	 * Accepts the actual current terms revision without bypassing other gates.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $required Current terms requirement ID.
	 * @param string $grant Optional. Scoped private grant. Default empty.
	 * @param string $revision Optional. Exact displayed definition revision. Default empty for trusted legacy callers.
	 * @return true|WP_Error Recorded current acceptance or error.
	 */
	public static function vwv_accept_terms( $file, $required, $grant = '', $revision = '' ) {
		if ( ! is_string( $revision ) || ( '' !== $revision && ! preg_match( '/^[a-f0-9]{32}$/D', $revision ) ) ) {
			return self::vwv_error( 'revision' );
		}
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $required, $grant, $user, $revision ) {
				$config = self::vwv_scope( $state, 'terms', $file, $user, $required, $grant );
				if ( is_wp_error( $config ) ) {
					return $config;
				}
				if ( '' !== $revision && ! hash_equals( $config['revision'], $revision ) ) {
					return self::vwv_error( 'revision' );
				}
				return self::vwv_prove(
					$state,
					array(
						'kind'     => 'terms',
						'file'     => $file,
						'user'     => $user,
						'required' => $required,
						'grant'    => $grant,
					),
					$config
				);
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Derives an email code from an opaque reference and the private site key.
	 *
	 * @since 1.0.0
	 * @param string $id Random challenge ID.
	 * @return string Six-digit code; never persisted in jobs or logs.
	 */
	private static function vwv_code( $id ) {
		return str_pad( (string) ( hexdec( substr( hash_hmac( 'sha256', 'email:' . $id, wp_salt( 'auth' ) ), 0, 8 ) ) % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Hashes exact secrets using the private site key.
	 *
	 * @since 1.0.0
	 * @param string $secret Exact secret.
	 * @return string Secret digest.
	 */
	private static function vwv_digest( $secret ) {
		return hash_hmac( 'sha256', $secret, wp_salt( 'auth' ) );
	}

	/**
	 * Requests scoped email verification or an email second factor.
	 *
	 * Account addresses derive from WordPress; guests use an explicit submitted
	 * email and an existing private grant. Verification never trusts that claim.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $required Form/factor requirement ID.
	 * @param string $grant Optional. Existing grant ID. Default empty.
	 * @param string $email Optional. Guest-only submitted email. Default empty.
	 * @param string $kind Optional. Form email gate or factor. Default form.
	 * @return array|WP_Error Opaque challenge/job IDs; no usable unverified proof.
	 */
	public static function vwv_email_request( $file, $required, $grant = '', $email = '', $kind = 'form' ) {
		$user    = get_current_user_id();
		$purpose = self::vwv_purpose_kind( $kind );
		$session = $purpose ? ( self::$vwv_purpose_context['subject']['session'] ?? '' ) : ( 'factor' === $kind ? wp_get_session_token() : '' );
		if ( 'factor' === $kind && ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! $user || '' === $session ) ) {
			return self::vwv_error( 'identity' );
		}
		$session = $purpose ? $session : ( '' !== $session ? hash( 'sha256', $session ) : '' );
		if ( ( ! $purpose && ! in_array( $kind, array( 'form', 'factor' ), true ) ) || ! is_string( $email ) ) {
			return self::vwv_error( 'email' );
		}
		$account = $user ? get_userdata( $user ) : false;
		$email   = $account ? strtolower( $account->user_email ) : strtolower( $email );
		if ( 'factor' === $kind && ! $user ) {
			$email = self::vwv_verified_email( $file, $user, $grant );
		}
		if ( ! is_email( $email ) || strlen( $email ) > 254 ) {
			return self::vwv_error( 'email' );
		}
		$id     = bin2hex( random_bytes( 16 ) );
		$hash   = self::vwv_digest( self::vwv_code( $id ) );
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $required, $grant, $kind, $user, $email, $id, $hash, $session, $purpose ) {
				$config = self::vwv_scope( $state, $kind, $file, $user, $required, $grant );
				if ( is_wp_error( $config ) || 'email' !== ( $config['mode'] ?? '' ) ) {
					return self::vwv_error( 'disabled' );
				}
				$key      = self::vwv_key( $kind, $file, $user, $required, $grant );
				$rate_key = $purpose ? hash( 'sha256', wp_json_encode( array( $kind, $file, $user, $session, $email ) ) ) : $key;
				$rate     = $state['workflows']['rates'][ $rate_key ] ?? array(
					'started' => time(),
					'count'   => 0,
				);
				if ( $purpose && ( ! is_array( $rate ) || ! is_int( $rate['started'] ?? null ) || $rate['started'] < 0 || $rate['started'] > time() || ! is_int( $rate['count'] ?? null ) || $rate['count'] < 0 ) ) {
					return self::vwv_error( 'rate' );
				}
				if ( time() - $rate['started'] >= 900 ) {
					$rate = array(
						'started' => time(),
						'count'   => 0,
					);
				}
				if ( $rate['count'] >= 5 ) {
					return self::vwv_error( 'rate' );
				}
				if ( $purpose ) {
					$state = self::vwv_purpose_advance( $state, $config );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
					foreach ( array( 'challenges', 'proofs' ) as $collection ) {
						foreach ( $state['workflows'][ $collection ] ?? array() as $previous => $row ) {
							if ( ( $row['kind'] ?? null ) === $kind && ( $row['file'] ?? null ) === $file && ( $row['user'] ?? null ) === $user && ( $row['email'] ?? null ) === $email && ( $row['session'] ?? null ) === $session ) {
								unset( $state['workflows'][ $collection ][ $previous ] );
							}
						}
					}
				}
				foreach ( $state['workflows']['challenges'] ?? array() as $previous => $challenge ) {
					if ( ( $challenge['key'] ?? '' ) === $key ) {
						unset( $state['workflows']['challenges'][ $previous ] );
					}
				}
				++$rate['count'];
				$state['workflows']['rates'][ $rate_key ] = $rate;
				$state['workflows']['challenges'][ $id ]  = array(
					'key'         => $key,
					'kind'        => $kind,
					'file'        => $file,
					'user'        => $user,
					'required'    => $required,
					'grant'       => $grant,
					'email'       => $email,
					'hash'        => $hash,
					'fingerprint' => $config['fingerprint'],
					'expires'     => time() + 600,
					'attempts'    => 0,
					'verified'    => false,
					'approved'    => ! $config['manual'],
					'declined'    => false,
					'resends'     => 0,
					'last_mail'   => time(),
					'session'     => $session,
				);
				if ( $purpose ) {
					$state['workflows']['challenges'][ $id ]['purpose'] = self::$vwv_purpose_context['binding'];
				}
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_queue_challenge( $id );
	}

	/**
	 * Enqueues a reference-only mail job and reports its actual persistence.
	 *
	 * @since 1.0.0
	 * @param string $id Existing opaque challenge ID.
	 * @return array|WP_Error Challenge and durable job identifiers.
	 */
	public static function vwv_queue_challenge( $id ) {
		if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) ) {
			return self::vwv_error( 'challenge' );
		}
		$state     = VWV_Admission::vwv_read();
		$challenge = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $id ] ?? null );
		if ( ! is_array( $challenge ) || $challenge['expires'] <= time() || $challenge['verified'] || $challenge['declined'] ) {
			return self::vwv_error( 'challenge' );
		}
		$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $challenge['user'], $challenge['required'], $challenge['grant'] );
		if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
			return self::vwv_error( 'disabled' );
		}
		$job = VWV_Store::vwv_job(
			'workflow_email',
			array(
				'challenge' => $id,
				'resend'    => $challenge['resends'],
			),
			$id . ':' . $challenge['resends']
		);
		return is_wp_error( $job ) ? $job : array(
			'challenge' => $id,
			'job'       => $job,
		);
	}

	/**
	 * Resends a challenge with bounded cooldown and no duplicate grant.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque challenge ID.
	 * @return array|WP_Error Actual new mail job or throttled/invalid result.
	 */
	public static function vwv_resend( $id ) {
		if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) ) {
			return self::vwv_error( 'challenge' );
		}

		$scoped = self::vwv_purpose_challenge(
			$id,
			'resend',
			static function () use ( $id ) {
				return self::vwv_resend( $id );
			}
		);
		if ( null !== $scoped ) {
			return $scoped;
		}
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $user, $session ) {
				$challenge = $state['workflows']['challenges'][ $id ] ?? null;
				if ( ! is_array( $challenge ) || $challenge['user'] !== $user || $challenge['verified'] || $challenge['declined'] || $challenge['expires'] <= time() || $challenge['last_mail'] > time() - 60 || $challenge['resends'] >= 3 ) {
					return self::vwv_error( 'resend' );
				}
				if ( 'factor' === $challenge['kind'] && ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! $user || '' === $session || ! is_string( $challenge['session'] ?? null ) || ! hash_equals( $challenge['session'], hash( 'sha256', $session ) ) ) ) {
					return self::vwv_error( 'identity' );
				}
				if ( self::vwv_purpose_kind( $challenge['kind'] ) ) {
					if ( ! self::vwv_purpose_row( $challenge ) ) {
						return self::vwv_error( 'purpose' );
					}
					$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $user, $challenge['required'], $challenge['grant'] );
					if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
						return self::vwv_error( 'revision' );
					}
					$state = self::vwv_purpose_advance( $state, $config );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				++$challenge['resends'];
				$challenge['last_mail']                  = time();
				$state['workflows']['challenges'][ $id ] = $challenge;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_queue_challenge( $id );
	}

	/**
	 * Atomically consumes a correct email code or persists a failed attempt.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque challenge ID.
	 * @param string $code Exact six-digit submitted code.
	 * @return string|WP_Error Verified, pending_approval, or failure.
	 */
	public static function vwv_confirm_email( $id, $code ) {
		if ( ! is_string( $id ) || ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/D', $code ) ) {
			return self::vwv_error( 'code' );
		}

		$scoped = self::vwv_purpose_challenge(
			$id,
			'confirm',
			static function () use ( $id, $code ) {
				return self::vwv_confirm_email( $id, $code );
			}
		);
		if ( null !== $scoped ) {
			return $scoped;
		}
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		$digest  = self::vwv_digest( $code );
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $user, $digest, $session ) {
				$challenge = $state['workflows']['challenges'][ $id ] ?? null;
				if ( ! is_array( $challenge ) || $user !== $challenge['user'] || $challenge['verified'] || $challenge['declined'] || $challenge['expires'] <= time() || $challenge['attempts'] >= 5 ) {
					return self::vwv_error( 'challenge' );
				}
				if ( 'factor' === $challenge['kind'] && ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! $user || '' === $session || ! is_string( $challenge['session'] ?? null ) || ! hash_equals( $challenge['session'], hash( 'sha256', $session ) ) ) ) {
					return self::vwv_error( 'identity' );
				}
				if ( self::vwv_purpose_kind( $challenge['kind'] ) && ! self::vwv_purpose_row( $challenge ) ) {
					return self::vwv_error( 'purpose' );
				}
				$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $user, $challenge['required'], $challenge['grant'] );
				if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
					return self::vwv_error( 'revision' );
				}
				$account = $user ? get_userdata( $user ) : false;
				if ( $user && ( ! $account || strtolower( $account->user_email ) !== $challenge['email'] ) ) {
					return self::vwv_error( 'identity' );
				}
				if ( self::vwv_purpose_kind( $challenge['kind'] ) ) {
					$state = self::vwv_purpose_advance( $state, $config );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				++$challenge['attempts'];
				$challenge['verified'] = hash_equals( $challenge['hash'], $digest );
				if ( $challenge['verified'] ) {
					$challenge['verified_at'] = time();
				}
				$state['workflows']['challenges'][ $id ] = $challenge;
				if ( $challenge['verified'] && $challenge['approved'] ) {
					$state = self::vwv_prove( $state, $challenge, $config, $challenge['email'] );
				}
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$challenge = $result['workflows']['challenges'][ $id ];
		return $challenge['verified'] ? ( $challenge['approved'] ? 'verified' : 'pending_approval' ) : self::vwv_error( 'code' );
	}

	/**
	 * Approves or declines an existing verified request for an owned file.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $id Opaque challenge ID.
	 * @param bool   $approve Explicit approval or decline.
	 * @return true|WP_Error Recorded decision, without automatic payload bypass.
	 */
	public static function vwv_approve( $file, $id, $approve ) {
		$permission = self::vwv_manage( $file );
		if ( is_wp_error( $permission ) || ! is_bool( $approve ) || ! is_string( $id ) ) {
			return self::vwv_error( 'permission' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $id, $approve ) {
				$challenge = $state['workflows']['challenges'][ $id ] ?? null;
				if ( ! is_array( $challenge ) || $file !== $challenge['file'] || ! $challenge['verified'] || ( $challenge['verified_at'] ?? 0 ) <= time() - 7 * DAY_IN_SECONDS ) {
					return self::vwv_error( 'approval' );
				}
				$config = self::vwv_scope( $state, $challenge['kind'], $file, $challenge['user'], $challenge['required'], $challenge['grant'] );
				if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
					return self::vwv_error( 'revision' );
				}
				if ( $challenge['approved'] === $approve && $challenge['declined'] !== $approve ) {
					return $state;
				}
				$challenge['approved'] = $approve;
				$challenge['declined'] = ! $approve;
				unset( $state['workflows']['proofs'][ $challenge['key'] ] );
				if ( $approve ) {
					$state = self::vwv_prove( $state, $challenge, $config, $challenge['email'] );
				}
				$state['workflows']['challenges'][ $id ] = $challenge;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Exports authorized email request status without codes, hashes or grants.
	 *
	 * @since 1.0.0
	 * @param int $file File ID.
	 * @return array|WP_Error Safe request rows for publisher CSV formatting.
	 */
	public static function vwv_email_export( $file ) {
		$permission = self::vwv_manage( $file );
		$state      = VWV_Admission::vwv_read();
		if ( is_wp_error( $permission ) || is_wp_error( $state ) ) {
			return self::vwv_error( 'permission' );
		}
		$rows = array();
		foreach ( $state['workflows']['challenges'] ?? array() as $challenge ) {
			if ( $file === $challenge['file'] && 'form' === $challenge['kind'] ) {
				$rows[] = array(
					'email'    => $challenge['email'],
					'verified' => $challenge['verified'],
					'approved' => $challenge['approved'],
					'declined' => $challenge['declined'],
				);
			}
		}
		return $rows;
	}

	/**
	 * Allows secret material only to the real local mail executor.
	 *
	 * @since 1.0.0
	 * @return bool Whether this is an administrator, cron or CLI context.
	 */
	private static function vwv_executor() {
		return current_user_can( 'manage_vwv' ) || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Resolves an opaque challenge job into its current private mail payload.
	 *
	 * @since 1.0.0
	 * @param string $id Challenge ID from an internal durable job.
	 * @param int    $resend Optional. Exact persisted job resend counter. Default zero.
	 * @return array|WP_Error Current recipient/code, never an assertion of send.
	 */
	public static function vwv_mail_payload( $id, $resend = 0 ) {
		if ( ! self::vwv_executor() || ! is_string( $id ) || ! is_int( $resend ) ) {
			return self::vwv_error( 'permission' );
		}

		$scoped = self::vwv_purpose_challenge(
			$id,
			'mail',
			static function () use ( $id, $resend ) {
				return self::vwv_mail_payload( $id, $resend );
			}
		);
		if ( null !== $scoped ) {
			return $scoped;
		}
		$state     = VWV_Admission::vwv_read();
		$challenge = is_wp_error( $state ) ? null : ( $state['workflows']['challenges'][ $id ] ?? null );
		if ( ! is_array( $challenge ) || $challenge['resends'] !== $resend || $challenge['expires'] <= time() || $challenge['attempts'] >= 5 || $challenge['verified'] || $challenge['declined'] ) {
			return self::vwv_error( 'challenge' );
		}
		if ( self::vwv_purpose_kind( $challenge['kind'] ) && ! self::vwv_purpose_row( $challenge ) ) {
			return self::vwv_error( 'purpose' );
		}
		$config = self::vwv_scope( $state, $challenge['kind'], $challenge['file'], $challenge['user'], $challenge['required'], $challenge['grant'] );
		if ( is_wp_error( $config ) || ! hash_equals( $config['fingerprint'], $challenge['fingerprint'] ) ) {
			return self::vwv_error( 'disabled' );
		}
		$account = $challenge['user'] ? get_userdata( $challenge['user'] ) : false;
		if ( $challenge['user'] && ( ! $account || strtolower( $account->user_email ) !== $challenge['email'] ) ) {
			return self::vwv_error( 'identity' );
		}
		return array(
			'recipient' => $challenge['email'],
			'code'      => self::vwv_code( $id ),
			'expires'   => $challenge['expires'],
		);
	}

	/**
	 * Encrypts or authenticates a TOTP seed using the private site key.
	 *
	 * TOTP seeds must be recoverable for HMAC verification; recovery codes and
	 * one-time email secrets are hashed. Seeds use authenticated AES-256-GCM.
	 *
	 * @since 1.0.0
	 * @param string $value Plain seed or hexadecimal encrypted envelope.
	 * @param bool   $decrypt Optional. Decrypt instead of encrypt. Default false.
	 * @return string|WP_Error Encrypted envelope/plain seed or dependency error.
	 */
	private static function vwv_seed( $value, $decrypt = false ) {
		if ( ! function_exists( 'openssl_encrypt' ) || ! function_exists( 'openssl_decrypt' ) || ! in_array( 'aes-256-gcm', openssl_get_cipher_methods(), true ) ) {
			return self::vwv_error( 'crypto' );
		}
		$key = hash( 'sha256', wp_salt( 'auth' ), true );
		if ( $decrypt ) {
			if ( ! is_string( $value ) || ! preg_match( '/^[a-f0-9]{96}$/D', $value ) ) {
				return self::vwv_error( 'crypto' );
			}
			$bytes = hex2bin( $value );
			if ( ! is_string( $bytes ) || strlen( $bytes ) < 29 ) {
				return self::vwv_error( 'crypto' );
			}
			$plain = openssl_decrypt( substr( $bytes, 28 ), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr( $bytes, 0, 12 ), substr( $bytes, 12, 16 ), 'vaultweave-totp' );
			return is_string( $plain ) && 20 === strlen( $plain ) ? $plain : self::vwv_error( 'crypto' );
		}
		$nonce  = random_bytes( 12 );
		$tag    = '';
		$cipher = openssl_encrypt( $value, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, 'vaultweave-totp' );
		return is_string( $cipher ) ? bin2hex( $nonce . $tag . $cipher ) : self::vwv_error( 'crypto' );
	}

	/**
	 * Encodes a raw TOTP seed for standard authenticator enrollment.
	 *
	 * @since 1.0.0
	 * @param string $seed Twenty random bytes.
	 * @return string Standard base32 secret.
	 */
	private static function vwv_base32( $seed ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits     = '';
		$result   = '';
		foreach ( str_split( $seed ) as $byte ) {
			$bits .= str_pad( decbin( ord( $byte ) ), 8, '0', STR_PAD_LEFT );
		}
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$result .= $alphabet[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $result;
	}

	/**
	 * Computes an RFC6238 six-digit SHA1 TOTP for a known counter.
	 *
	 * @since 1.0.0
	 * @param string $seed Raw secret bytes.
	 * @param int    $counter Thirty-second counter.
	 * @return string Six-digit code.
	 */
	private static function vwv_totp( $seed, $counter ) {
		$binary = pack( 'N2', intdiv( $counter, 4294967296 ), $counter % 4294967296 );
		$hash   = hash_hmac( 'sha1', $binary, $seed, true );
		$offset = ord( $hash[19] ) & 15;
		$number = unpack( 'Nvalue', substr( $hash, $offset, 4 ) );
		return str_pad( (string) ( ( $number['value'] & 2147483647 ) % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Begins account-owned TOTP enrollment and returns secrets exactly once.
	 *
	 * @since 1.0.0
	 * @param string $account_gate Genuine prepared Account challenge when selected.
	 * @return array|WP_Error Base32 seed/recovery codes and enrollment expiry.
	 */
	public static function vwv_totp_begin( string $account_gate = '' ) {
		$user = get_current_user_id();
		if ( ! $user || ! get_userdata( $user ) ) {
			return self::vwv_error( 'identity' );
		}
		$opening = VWV_Admission::vwv_read();
		if ( is_wp_error( $opening ) ) {
			return $opening;
		}
		$provider = VWV_Gate_Runtime::vwv_account_selection( $opening );
		if ( is_wp_error( $provider ) || ( 'none' === $provider ) !== ( '' === $account_gate ) ) {
			return self::vwv_error( 'account_gate' );
		}
		$gate_configuration = array( array_key_exists( 'gate_configuration', $opening ), $opening['gate_configuration'] ?? null );
		$seed               = random_bytes( 20 );
		$encrypted          = self::vwv_seed( $seed );
		if ( is_wp_error( $encrypted ) ) {
			return $encrypted;
		}
		$codes  = array();
		$hashes = array();
		for ( $i = 0; $i < 8; ++$i ) {
			$codes[]  = bin2hex( random_bytes( 8 ) );
			$hashes[] = self::vwv_digest( $codes[ $i ] );
		}
		$pending = array(
			'seed'     => $encrypted,
			'recovery' => $hashes,
			'expires'  => time() + 600,
			'attempts' => 0,
		);
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $user, $pending, $account_gate, $gate_configuration ) {
				if ( array( array_key_exists( 'gate_configuration', $state ), $state['gate_configuration'] ?? null ) !== $gate_configuration ) {
					return self::vwv_error( 'account_gate' );
				}
				$active = $state['workflows']['factors'][ $user ] ?? array();
				if ( isset( $active['seed'] ) && ( $active['verified_at'] ?? 0 ) < time() - 300 ) {
					return self::vwv_error( 'reauthenticate' );
				}
				if ( '' !== $account_gate ) {
					$state = VWV_Gate_Runtime::vwv_account_candidate( $state, $account_gate );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				$state['workflows']['factors'][ $user ]['pending'] = $pending;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'secret'   => self::vwv_base32( $seed ),
			'recovery' => $codes,
			'expires'  => $pending['expires'],
		);
	}

	/**
	 * Finds one fresh TOTP counter within one adjacent time step.
	 *
	 * @since 1.0.0
	 * @param string $seed Raw seed.
	 * @param string $code Submitted code.
	 * @param int    $last Highest previously consumed counter.
	 * @return int Matching counter, or minus one.
	 */
	private static function vwv_totp_counter( $seed, $code, $last ) {
		$now = intdiv( time(), 30 );
		for ( $counter = $now - 1; $counter <= $now + 1; ++$counter ) {
			if ( $counter > $last && hash_equals( self::vwv_totp( $seed, $counter ), $code ) ) {
				return $counter;
			}
		}
		return -1;
	}

	/**
	 * Confirms the pending seed before replacing an active authenticator.
	 *
	 * @since 1.0.0
	 * @param string $code Current six-digit TOTP.
	 * @param string $account_gate Genuine prepared Account decision when selected.
	 * @return true|WP_Error Activated enrollment or persisted attempt failure.
	 */
	public static function vwv_totp_activate( $code, string $account_gate = '' ) {
		if ( ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/D', $code ) || ! get_current_user_id() ) {
			return self::vwv_error( 'code' );
		}
		$user               = get_current_user_id();
		$gate_configuration = self::vwv_account_configuration( $account_gate );
		if ( is_wp_error( $gate_configuration ) ) {
			return $gate_configuration;
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $user, $code, $account_gate, $gate_configuration ) {
				if ( array( array_key_exists( 'gate_configuration', $state ), $state['gate_configuration'] ?? null ) !== $gate_configuration ) {
					return self::vwv_error( 'account_gate' );
				}
				$pending = $state['workflows']['factors'][ $user ]['pending'] ?? null;
				if ( ! is_array( $pending ) || $pending['expires'] <= time() || $pending['attempts'] >= 5 ) {
					return self::vwv_error( 'enrollment' );
				}
				$seed = self::vwv_seed( $pending['seed'], true );
				if ( is_wp_error( $seed ) ) {
					return $seed;
				}
				if ( '' !== $account_gate ) {
					$state = VWV_Gate_Runtime::vwv_account_candidate( $state, $account_gate, 'totp_activate' );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				$counter = self::vwv_totp_counter( $seed, $code, -1 );
				++$pending['attempts'];
				if ( $counter >= 0 ) {
					$state['workflows']['factors'][ $user ] = array(
						'seed'         => $pending['seed'],
						'recovery'     => $pending['recovery'],
						'last_counter' => $counter,
						'revision'     => hash( 'sha256', $pending['seed'] ),
						'attempts'     => 0,
						'window'       => time(),
					);
				} else {
					$state['workflows']['factors'][ $user ]['pending'] = $pending;
				}
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : ( isset( $result['workflows']['factors'][ $user ]['pending'] ) ? self::vwv_error( 'code' ) : true );
	}

	/**
	 * Consumes a fresh TOTP or one recovery code for one exact requirement.
	 *
	 * @since 1.0.0
	 * @param int    $file File ID.
	 * @param string $required Factor requirement ID.
	 * @param string $code Exact TOTP/recovery code.
	 * @param string $grant Optional. Scoped grant. Default empty.
	 * @param bool   $recovery Optional. Use recovery code. Default false.
	 * @param string $account_gate Genuine prepared Account decision when selected.
	 * @return true|WP_Error Scoped trusted proof or persisted failure.
	 */
	public static function vwv_factor_verify( $file, $required, $code, $grant = '', $recovery = false, string $account_gate = '' ) {
		$user = get_current_user_id();
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! $user || '' === wp_get_session_token() || ! is_string( $code ) || ! is_bool( $recovery ) || ! preg_match( $recovery ? '/^[a-f0-9]{16}$/D' : '/^[0-9]{6}$/D', $code ) ) {
			return self::vwv_error( 'code' );
		}
		$gate_configuration = self::vwv_account_configuration( $account_gate );
		if ( is_wp_error( $gate_configuration ) ) {
			return $gate_configuration;
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $required, $code, $grant, $recovery, $user, $account_gate, $gate_configuration ) {
				if ( array( array_key_exists( 'gate_configuration', $state ), $state['gate_configuration'] ?? null ) !== $gate_configuration ) {
					return self::vwv_error( 'account_gate' );
				}
				$config = self::vwv_scope( $state, 'factor', $file, $user, $required, $grant );
				$factor = $state['workflows']['factors'][ $user ] ?? null;
				if ( is_wp_error( $config ) || 'totp' !== $config['mode'] || ! is_array( $factor ) || ! isset( $factor['seed'], $factor['window'], $factor['last_counter'] ) ) {
					return self::vwv_error( 'factor' );
				}
				if ( time() - $factor['window'] >= 900 ) {
					$factor['attempts'] = 0;
					$factor['window']   = time();
				}
				if ( $factor['attempts'] >= 5 ) {
					return self::vwv_error( 'locked' );
				}
				if ( '' !== $account_gate ) {
					$state = VWV_Gate_Runtime::vwv_account_candidate( $state, $account_gate, 'factor', array( $file, $required, $grant ) );
					if ( is_wp_error( $state ) ) {
						return $state;
					}
				}
				$valid = false;
				if ( $recovery ) {
					$digest = self::vwv_digest( $code );
					foreach ( $factor['recovery'] as $index => $hash ) {
						if ( hash_equals( $hash, $digest ) ) {
							unset( $factor['recovery'][ $index ] );
							$valid = true;
							break;
						}
					}
				} else {
					$seed = self::vwv_seed( $factor['seed'], true );
					if ( is_wp_error( $seed ) ) {
						return $seed;
					}
					$counter = self::vwv_totp_counter( $seed, $code, $factor['last_counter'] );
					if ( $counter >= 0 ) {
						$factor['last_counter'] = $counter;
						$valid                  = true;
					}
				}
				$factor['attempts'] = $valid ? 0 : $factor['attempts'] + 1;
				if ( $valid ) {
					$factor['verified_at'] = time();
				}
				$factor['last_valid']                   = $valid;
				$state['workflows']['factors'][ $user ] = $factor;
				if ( $valid ) {
					$state = self::vwv_prove(
						$state,
						array(
							'kind'     => 'factor',
							'file'     => $file,
							'user'     => $user,
							'required' => $required,
							'grant'    => $grant,
						),
						$config
					);
				}
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : ( true === $result['workflows']['factors'][ $user ]['last_valid'] ? true : self::vwv_error( 'code' ) );
	}

	/**
	 * Requests reader-owned file/category subscription with double opt-in.
	 *
	 * @since 1.0.0
	 * @param string $kind File or category.
	 * @param int    $target Existing resource ID.
	 * @param string $frequency Optional. Daily or weekly. Default daily.
	 * @return array|WP_Error Opaque confirmation reference and persisted job ID.
	 */
	public static function vwv_subscribe( $kind, $target, $frequency = 'daily' ) {
		$user    = get_current_user_id();
		$account = $user ? get_userdata( $user ) : false;
		if ( ! $account || ! is_email( $account->user_email ) || ! is_int( $target ) || $target < 1 || ! in_array( $kind, array( 'file', 'category' ), true ) || ! in_array( $frequency, array( 'daily', 'weekly' ), true ) ) {
			return self::vwv_error( 'subscription' );
		}
		if ( 'category' === $kind ) {
			$term = get_term( $target, 'vwv_category' );
			if ( ! $term || is_wp_error( $term ) ) {
				return self::vwv_error( 'subscription' );
			}
		}
		$id        = hash( 'sha256', $user . ':' . $kind . ':' . $target );
		$revision  = bin2hex( random_bytes( 16 ) );
		$email     = strtolower( $account->user_email );
		$code_hash = self::vwv_digest( self::vwv_code( $revision ) );
		$errors    = array(
			'rate'         => self::vwv_error( 'rate' ),
			'subscription' => self::vwv_error( 'subscription' ),
		);
		$run       = static function ( $prepared = null ) use ( $id, $user, $kind, $target, $frequency, $revision, $email, $code_hash, $errors ) {
			if ( null !== $prepared && strtolower( $prepared['native']['account']->user_email ) !== $email ) {
				return self::vwv_error( 'subscription' );
			}
			$result = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $user, $kind, $target, $frequency, $revision, $email, $code_hash, $prepared, $errors ) {
					if ( null !== $prepared && ! self::vwv_subscription_current( $state, $prepared ) ) {
						return $errors['subscription'];
					}
					$existing = $state['workflows']['subscriptions'][ $id ] ?? null;
					if ( is_array( $existing ) && $existing['email'] === $email && 'active' === $existing['status'] ) {
						$existing['frequency']                      = $frequency;
						$state['workflows']['subscriptions'][ $id ] = $existing;
						return $state;
					}
					if ( is_array( $existing ) && $existing['email'] === $email && 'pending' === $existing['status'] && $existing['expires'] > time() && $existing['attempts'] < 5 ) {
						$state['workflows']['subscriptions'][ $id ]['frequency'] = $frequency;
						return $state;
					}
					$rate = $state['workflows']['subscription_rates'][ $id ] ?? array(
						'started' => time(),
						'count'   => 0,
					);
					if ( time() - $rate['started'] >= 900 ) {
						$rate = array(
							'started' => time(),
							'count'   => 0,
						);
					}
					if ( $rate['count'] >= 5 || ( is_array( $existing ) && 'pending' === $existing['status'] && $existing['attempts'] >= 5 && time() - ( $existing['expires'] - DAY_IN_SECONDS ) < 900 ) ) {
						return $errors['rate'];
					}
					++$rate['count'];
					$state['workflows']['subscription_rates'][ $id ] = $rate;
					$state['workflows']['subscriptions'][ $id ]      = array(
						'user'      => $user,
						'kind'      => $kind,
						'target'    => $target,
						'frequency' => $frequency,
						'email'     => $email,
						'revision'  => $revision,
						'hash'      => $code_hash,
						'expires'   => time() + DAY_IN_SECONDS,
						'attempts'  => 0,
						'status'    => 'pending',
						'cursor'    => $state['workflows']['sequence'] ?? 0,
						'next_due'  => time() + ( 'daily' === $frequency ? DAY_IN_SECONDS : 7 * DAY_IN_SECONDS ),
					);
					return $state;
				}
			);
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			if ( null !== $prepared && ! self::vwv_subscription_recheck( $result, $id, $prepared, $prepared['initial'], true ) ) {
				return self::vwv_error( 'subscription' );
			}
			$subscription = $result['workflows']['subscriptions'][ $id ];
			if ( 'active' === $subscription['status'] ) {
				return array(
					'subscription' => $id,
					'status'       => 'active',
					'job'          => 0,
				);
			}
			$job = VWV_Store::vwv_job(
				'subscription_confirm',
				array(
					'subscription' => $id,
					'revision'     => $subscription['revision'],
				),
				$id . ':' . $subscription['revision']
			);
			return is_wp_error( $job ) ? $job : array(
				'subscription' => $id,
				'status'       => 'pending',
				'job'          => $job,
			);
		};
		if ( 'category' === $kind ) {
			return $run();
		}
		$state = VWV_Admission::vwv_read();
		if ( $state instanceof WP_Error ) {
			return $state;
		}
		$existing = $state['workflows']['subscriptions'][ $id ] ?? null;
		$reuse    = is_array( $existing ) && ( $existing['user'] ?? null ) === $user && ( $existing['kind'] ?? null ) === 'file' && ( $existing['target'] ?? null ) === $target && ( $existing['email'] ?? null ) === $email && ( 'active' === ( $existing['status'] ?? null ) || ( 'pending' === ( $existing['status'] ?? null ) && is_int( $existing['expires'] ?? null ) && $existing['expires'] > time() && is_int( $existing['attempts'] ?? null ) && $existing['attempts'] < 5 ) );
		return self::vwv_subscription_file(
			$state,
			$target,
			$user,
			! $reuse,
			true,
			static function ( $prepared ) use ( $run, $reuse ) {
				$prepared['initial'] = ! $reuse;
				return $run( $prepared );
			}
		);
	}

	/**
	 * Confirms only the current account's subscription and one-time code.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque subscription ID.
	 * @param string $code Six-digit confirmation code.
	 * @return true|WP_Error Active subscription or persisted attempt failure.
	 */
	public static function vwv_confirm_subscription( $id, $code ) {
		if ( ! is_string( $id ) || ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/D', $code ) ) {
			return self::vwv_error( 'code' );
		}
		$user      = get_current_user_id();
		$account   = $user ? get_userdata( $user ) : false;
		$email     = $account ? strtolower( $account->user_email ) : null;
		$code_hash = self::vwv_digest( $code );
		$error     = self::vwv_error( 'subscription' );
		$run       = static function ( $prepared = null ) use ( $id, $user, $account, $email, $code_hash, $error ) {
			if ( null !== $prepared ) {
				$account = $prepared['native']['account'];
				$email   = strtolower( $account->user_email );
			}
			$result = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $user, $account, $email, $code_hash, $prepared, $error ) {
					if ( null !== $prepared && ! self::vwv_subscription_current( $state, $prepared ) ) {
						return $error;
					}
					$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
					if ( ! is_array( $sub ) || ! $account || $user !== $sub['user'] || $email !== $sub['email'] || 'pending' !== $sub['status'] || $sub['expires'] <= time() || $sub['attempts'] >= 5 ) {
						return $error;
					}
					++$sub['attempts'];
					if ( hash_equals( $sub['hash'], $code_hash ) ) {
						$sub['status'] = 'active';
					}
					$state['workflows']['subscriptions'][ $id ] = $sub;
					return $state;
				}
			);
			if ( ! $result instanceof WP_Error && null !== $prepared && ! self::vwv_subscription_recheck( $result, $id, $prepared, false, true ) ) {
				return self::vwv_error( 'subscription' );
			}
			return is_wp_error( $result ) ? $result : ( 'active' === $result['workflows']['subscriptions'][ $id ]['status'] ? true : self::vwv_error( 'code' ) );
		};
		$state     = VWV_Admission::vwv_read();
		$sub       = $state instanceof WP_Error ? null : ( $state['workflows']['subscriptions'][ $id ] ?? null );
		if ( is_array( $sub ) && 'file' === ( $sub['kind'] ?? null ) ) {
			if ( ! is_int( $sub['target'] ?? null ) || $sub['target'] < 1 || ( $sub['user'] ?? null ) !== $user ) {
				return self::vwv_error( 'subscription' );
			}
			return self::vwv_subscription_file( $state, $sub['target'], $user, false, true, $run );
		}
		return $run();
	}

	/**
	 * Resolves confirmation or digest data for the private mail executor.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque subscription ID.
	 * @param string $revision Exact revision from the persisted job.
	 * @param string $operation Optional. Exact digest operation, empty for confirmation.
	 * @return array|WP_Error Actual current safe recipient/data, never send success.
	 */
	public static function vwv_subscription_payload( $id, $revision, $operation = '' ) {
		if ( ! self::vwv_executor() || ! is_string( $id ) || ! is_string( $revision ) || ! is_string( $operation ) ) {
			return self::vwv_error( 'permission' );
		}
		$state   = VWV_Admission::vwv_read();
		$sub     = is_wp_error( $state ) ? null : ( $state['workflows']['subscriptions'][ $id ] ?? null );
		$account = is_array( $sub ) ? get_userdata( $sub['user'] ) : false;
		if ( ! $account || strtolower( $account->user_email ) !== $sub['email'] || $sub['revision'] !== $revision || ! in_array( $sub['status'], array( 'pending', 'active' ), true ) ) {
			return self::vwv_error( 'subscription' );
		}
		if ( 'pending' === $sub['status'] && 'file' === ( $sub['kind'] ?? null ) ) {
			if ( ! is_int( $sub['target'] ?? null ) || $sub['target'] < 1 || ! is_int( $sub['user'] ?? null ) || $sub['user'] < 1 ) {
				return self::vwv_error( 'subscription' );
			}
			return self::vwv_subscription_file(
				$state,
				$sub['target'],
				$sub['user'],
				false,
				false,
				static function ( $prepared ) use ( $state, $sub, $id, $revision, $operation ) {
					$account = $prepared['native']['account'];
					if ( $sub['revision'] !== $revision || strtolower( $account->user_email ) !== $sub['email'] || '' !== $operation || $sub['expires'] <= time() || $sub['attempts'] >= 5 ) {
						return self::vwv_error( 'expired' );
					}
					$data = array(
						'recipient'   => $sub['email'],
						'revision'    => $sub['revision'],
						'unsubscribe' => hash_hmac( 'sha256', 'unsubscribe:' . $id . ':' . $sub['revision'], wp_salt( 'auth' ) ),
						'code'        => self::vwv_code( $sub['revision'] ),
					);
					return self::vwv_subscription_recheck( $state, $id, $prepared, false, false ) && time() < $sub['expires'] ? $data : self::vwv_error( 'subscription' );
				}
			);
		}
		$data = array(
			'recipient'   => $sub['email'],
			'revision'    => $sub['revision'],
			'unsubscribe' => hash_hmac( 'sha256', 'unsubscribe:' . $id . ':' . $sub['revision'], wp_salt( 'auth' ) ),
		);
		if ( 'pending' === $sub['status'] ) {
			if ( '' !== $operation || $sub['expires'] <= time() || $sub['attempts'] >= 5 ) {
				return self::vwv_error( 'expired' );
			}
			$data['code'] = self::vwv_code( $sub['revision'] );
		} else {
			if ( '' === $operation || ( $sub['digest']['id'] ?? '' ) !== $operation || ( $sub['digest']['revision'] ?? '' ) !== $revision ) {
				return self::vwv_error( 'completion' );
			}
			$data['files'] = array();
			foreach ( $sub['digest']['files'] ?? array() as $file ) {
				$matches = 'file' === $sub['kind'] ? $file === $sub['target'] : has_term( $sub['target'], 'vwv_category', $file );
				if ( $matches && VWV_Policy::vwv_visible( $file, $sub['user'] ) && true === VWV_Policy::vwv_check( $file, $sub['user'] ) ) {
					$public = VWV_Policy::vwv_public_record( $file, $sub['user'] );
					if ( ! is_wp_error( $public ) ) {
						$data['files'][] = $public;
					}
				}
			}
		}
		return $data;
	}

	/**
	 * Unsubscribes the owner or a current one-click opaque email token.
	 *
	 * @since 1.0.0
	 * @param string $id Subscription ID.
	 * @param string $token Optional. Exact one-click token. Default empty.
	 * @return true|WP_Error Recorded opt-out; no pending digest remains valid.
	 */
	public static function vwv_unsubscribe( $id, $token = '' ) {
		if ( ! is_string( $id ) || ! is_string( $token ) ) {
			return self::vwv_error( 'subscription' );
		}
		$user   = get_current_user_id();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $token, $user ) {
				$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
				if ( ! is_array( $sub ) || ( $user !== $sub['user'] && ! hash_equals( hash_hmac( 'sha256', 'unsubscribe:' . $id . ':' . $sub['revision'], wp_salt( 'auth' ) ), $token ) ) ) {
					return self::vwv_error( 'permission' );
				}
				$sub['status'] = 'unsubscribed';
				unset( $sub['digest'] );
				$state['workflows']['subscriptions'][ $id ] = $sub;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Records one actual newly published protected file transition once.
	 *
	 * @since 1.0.0
	 * @param int $file Existing protected file ID.
	 * @return int|WP_Error Actual event sequence, reused on republish/import retry.
	 */
	public static function vwv_new_file_event( $file ) {
		$record  = VWV_Store::vwv_record( $file );
		$key     = is_wp_error( $record ) ? null : ( $record['integration']['notices']['first'] ?? null );
		$receipt = is_string( $key ) ? ( $record['integration']['notices']['operations'][ $key ] ?? null ) : null;
		if ( ! is_int( $file ) || $file < 1 || is_wp_error( $record ) || 'protected' !== $record['status'] || ! is_array( $receipt ) || true !== ( $receipt['first'] ?? null ) || ! VWV_Store::vwv_notice_receipt( $file, $receipt ) ) {
			return self::vwv_error( 'event' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $key, $receipt ) {
				$current = VWV_Store::vwv_record( $file );
				if ( is_wp_error( $current ) || 'protected' !== $current['status'] || ( $current['integration']['notices']['operations'][ $key ] ?? null ) !== $receipt ) {
					return self::vwv_error( 'event' );
				}
				if ( isset( $state['workflows']['events'][ $file ] ) ) {
					return $state;
				}
				$sequence = $state['workflows']['sequence'] ?? 0;
				if ( ! is_int( $sequence ) || $sequence < 0 || $sequence >= PHP_INT_MAX - 1 ) {
					return self::vwv_error( 'cursor' );
				}
				++$sequence;
				$state['workflows']['sequence']        = $sequence;
				$state['workflows']['events'][ $file ] = array(
					'file'     => $file,
					'sequence' => $sequence,
					'created'  => $receipt['time'],
				);
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['workflows']['events'][ $file ]['sequence'];
	}

	/**
	 * Queues due reader digests from actual events, with quiet empty intervals.
	 *
	 * Pending cursors advance only after the real executor acknowledges success.
	 * Existing pending operations reuse the same durable job key on retry.
	 *
	 * @since 1.0.0
	 * @param array $ids Explicit subscription IDs, at most100 per scheduler batch.
	 * @return array|WP_Error Actual subscription-to-job IDs; empty means quiet.
	 */
	public static function vwv_digest_jobs( array $ids ) {
		if ( ! self::vwv_executor() || count( $ids ) > 100 ) {
			return self::vwv_error( 'permission' );
		}
		$jobs = array();
		foreach ( $ids as $id ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $id ) ) {
				return self::vwv_error( 'subscription' );
			}
			$state = VWV_Admission::vwv_read();
			if ( $state instanceof WP_Error ) {
				$jobs[ $id ] = $state;
				continue;
			}
			$prepared = self::vwv_digest_prepare( $state, $id );
			if ( $prepared instanceof WP_Error ) {
				$jobs[ $id ] = $prepared;
				continue;
			}
			$operation = bin2hex( random_bytes( 16 ) );
			$result    = VWV_Policy::vwv_with_entitlements(
				$state,
				$prepared['targets'],
				static function () use ( $id, $operation, $prepared ) {
					return VWV_Admission::vwv_change(
						static function ( $state ) use ( $id, $operation, $prepared ) {
							if ( self::vwv_digest_selection( $state, $id ) !== $prepared['selection'] || ! self::vwv_digest_records_current( $prepared['records'] ) ) {
								return self::vwv_digest_observation_error();
							}
							$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
							if ( ! is_array( $sub ) || 'active' !== $sub['status'] || isset( $sub['digest'] ) || $sub['next_due'] > time() ) {
								return $state;
							}
							$files   = array();
							$cursor  = $sub['cursor'];
							$scanned = 0;
							foreach ( $state['workflows']['events'] ?? array() as $event ) {
								if ( $event['sequence'] <= $sub['cursor'] ) {
									continue;
								}
								$cursor = max( $cursor, $event['sequence'] );
								++$scanned;
								$file  = $event['file'];
								$match = 'file' === $sub['kind'] ? $file === $sub['target'] : has_term( $sub['target'], 'vwv_category', $file );
								if ( $match && VWV_Policy::vwv_visible( $file, $sub['user'] ) && true === VWV_Policy::vwv_check( $file, $sub['user'] ) ) {
									$files[] = $file;
								}
								if ( count( $files ) >= 50 || $scanned >= 200 ) {
									break;
								}
							}
							if ( $files ) {
								$sub['digest'] = array(
									'id'       => $operation,
									'cursor'   => $cursor,
									'files'    => $files,
									'revision' => $sub['revision'],
									'more'     => $cursor < ( $state['workflows']['sequence'] ?? 0 ),
								);
							} else {
								$sub['cursor']   = $cursor;
								$sub['next_due'] = $cursor < ( $state['workflows']['sequence'] ?? 0 ) ? time() : time() + ( 'daily' === $sub['frequency'] ? DAY_IN_SECONDS : 7 * DAY_IN_SECONDS );
							}
							$state['workflows']['subscriptions'][ $id ] = $sub;
							return $state;
						}
					);
				}
			);
			if ( is_wp_error( $result ) ) {
				$jobs[ $id ] = $result;
				continue;
			}
			$sub = $result['workflows']['subscriptions'][ $id ] ?? null;
			if ( is_array( $sub ) && isset( $sub['digest'] ) ) {
				$jobs[ $id ] = VWV_Store::vwv_job(
					'reader_digest',
					array(
						'subscription' => $id,
						'operation'    => $sub['digest']['id'],
						'revision'     => $sub['revision'],
					),
					$id . ':' . $sub['digest']['id']
				);
			}
		}
		return $jobs;
	}

	/**
	 * Advances one pending digest only after actual executor success or quiet.
	 *
	 * @since 1.0.0
	 * @param string $id Subscription ID.
	 * @param string $operation Exact pending operation ID.
	 * @param bool   $completed Real successful send or rechecked empty payload.
	 * @return true|WP_Error Recorded acknowledgement; failure keeps retry state.
	 */
	public static function vwv_digest_complete( $id, $operation, $completed ) {
		if ( ! self::vwv_executor() || ! is_string( $id ) || ! is_string( $operation ) || true !== $completed ) {
			return self::vwv_error( 'completion' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $operation ) {
				$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
				if ( ! is_array( $sub ) || 'active' !== $sub['status'] || ( $sub['digest']['id'] ?? '' ) !== $operation || $sub['revision'] !== $sub['digest']['revision'] ) {
					return self::vwv_error( 'completion' );
				}
				$sub['cursor']   = $sub['digest']['cursor'];
				$sub['next_due'] = ( $sub['digest']['more'] ?? false ) ? time() : time() + ( 'daily' === $sub['frequency'] ? DAY_IN_SECONDS : 7 * DAY_IN_SECONDS );
				unset( $sub['digest'] );
				$state['workflows']['subscriptions'][ $id ] = $sub;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Binds an approved current form proof to its exact operation-issued grant.
	 *
	 * Terms and factor are never transferred. Existing source and target expiry
	 * bounds remain authoritative; binding cannot refresh or extend a proof.
	 *
	 * @since 1.0.0
	 * @param string $id Actual approved email challenge.
	 * @param int    $grant_id Existing operation-bound native grant.
	 * @param string $opaque Current trusted manager issuance authorization.
	 * @return true|WP_Error Genuine target-grant form binding.
	 */
	public static function vwv_bind_approved( $id, $grant_id, $opaque ) {
		if ( ! is_callable( array( 'VWV_Access_Runtime', 'vwv_operation_current' ) ) || ! is_string( $id ) || ! is_int( $grant_id ) || $grant_id < 1 ) {
			return self::vwv_error( 'approval' );
		}
		$owned = VWV_Access_Runtime::vwv_operation_current( $opaque, 'issuance' );
		if ( is_wp_error( $owned ) || $id !== $owned['context']['challenge'] || is_wp_error( self::vwv_manage( $owned['context']['file'] ) ) ) {
			return self::vwv_error( 'approval' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $grant_id, $opaque, $owned ) {
				if ( is_wp_error( VWV_Access_Runtime::vwv_operation_current( $opaque, 'issuance' ) ) ) {
					return self::vwv_error( 'approval' );
				}
				$subject = $state['workflows']['challenges'][ $id ] ?? null;
				$grant   = $state['grants'][ $grant_id ] ?? null;
				$context = $owned['context'];
				if ( ! is_array( $subject ) || 'form' !== ( $subject['kind'] ?? '' ) || ( $subject['file'] ?? null ) !== $context['file'] || ( $subject['user'] ?? null ) !== $context['recipient'] || true !== ( $subject['verified'] ?? null ) || true !== ( $subject['approved'] ?? null ) || false !== ( $subject['declined'] ?? null ) || ! is_string( $subject['grant'] ?? null ) || ! is_string( $subject['required'] ?? null ) || ! is_array( $grant ) || ( $grant['file'] ?? null ) !== $context['file'] || ( $grant['user'] ?? null ) !== $context['recipient'] || false !== ( $grant['revoked'] ?? null ) || ! is_int( $grant['expires'] ?? null ) || $grant['expires'] <= time() || ! is_int( $grant['starts'] ?? null ) || $grant['starts'] > time() || 'vwv_link' !== get_post_type( $grant_id ) || ( $grant['access']['request'] ?? null ) !== $context['request'] || ( $grant['access']['operation'] ?? null ) !== $context['operation'] || ( $grant['access']['challenge'] ?? null ) !== $id || ( $grant['access']['fingerprint'] ?? null ) !== $owned['receipt']['fingerprint'] ) {
					return self::vwv_error( 'approval' );
				}
				$config   = self::vwv_scope( $state, 'form', $subject['file'], $subject['user'], $subject['required'], $subject['grant'] );
				$old_key  = self::vwv_key( 'form', $subject['file'], $subject['user'], $subject['required'], $subject['grant'] );
				$previous = $state['workflows']['proofs'][ $old_key ] ?? null;
				$account  = $subject['user'] ? get_userdata( $subject['user'] ) : false;
				if ( is_wp_error( $config ) || ! is_array( $previous ) || ! is_int( $previous['expires'] ?? null ) || $previous['expires'] <= time() || ! is_int( $previous['accepted'] ?? null ) || ! is_string( $previous['fingerprint'] ?? null ) || ! hash_equals( $config['fingerprint'], $previous['fingerprint'] ) || ( $previous['email'] ?? null ) !== ( $subject['email'] ?? null ) || ( $subject['user'] && ( ! $account || strtolower( $account->user_email ) !== $subject['email'] ) ) ) {
					return self::vwv_error( 'revision' );
				}
				$subject['grant'] = (string) $grant_id;
				$target           = self::vwv_scope( $state, 'form', $subject['file'], $subject['user'], $subject['required'], $subject['grant'] );
				if ( is_wp_error( $target ) ) {
					return $target;
				}
				$state = self::vwv_prove( $state, $subject, $target, $previous['email'] );
				$key   = self::vwv_key( 'form', $subject['file'], $subject['user'], $subject['required'], $subject['grant'] );
				$state['workflows']['proofs'][ $key ]['expires']  = min( $previous['expires'], $grant['expires'], $state['workflows']['proofs'][ $key ]['expires'] );
				$state['workflows']['proofs'][ $key ]['accepted'] = $previous['accepted'];
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Trusted private Reports composition certificate issuer.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_notice_privacy = null;

	/**
	 * Whether native notice production was explicitly registered by the loader.
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private static $vwv_notice_active = false;

	/**
	 * Current request's opaque freshly produced download receipts.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_download_proofs = array();

	/**
	 * Native operations observed in this actual request, indexed by file/kind.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_notice_native = array();

	/**
	 * Registers the private actual Reports integration certificate issuer.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Pure candidate/subjects/operation certificate issuer.
	 */
	public static function vwv_set_notice_privacy( callable $bridge ) {
		self::$vwv_notice_privacy = $bridge;
	}

	/**
	 * Returns the stable pseudonymous erasure suppression locator.
	 *
	 * @since 1.0.0
	 * @param int $subject Native account ID.
	 * @return string Private HMAC locator, never browser authority.
	 */
	private static function vwv_notice_subject( $subject ) {
		return hash_hmac( 'sha256', 'vwv-notice-subject:' . $subject, wp_salt( 'auth' ) );
	}

	/**
	 * Validates the bounded private notice namespace without inventing state.
	 *
	 * @since 1.0.0
	 * @param array $state Exact Admission candidate.
	 * @return array|WP_Error Valid namespace or actionable capacity/state failure.
	 */
	private static function vwv_notice_state( array $state ) {
		$notice = $state['workflows']['notices'] ?? array(
			'schema'   => 1,
			'enabled'  => false,
			'rules'    => array(),
			'revision' => hash( 'sha256', 'vwv-notices:1' ),
			'facts'    => array(),
			'rows'     => array(),
			'rates'    => array(),
			'erased'   => array(),
		);
		if ( ! is_array( $notice ) || array_diff( array_keys( $notice ), array( 'schema', 'enabled', 'rules', 'revision', 'facts', 'rows', 'rates', 'erased' ) ) || 1 !== ( $notice['schema'] ?? null ) || ! is_bool( $notice['enabled'] ?? null ) || ! self::vwv_notice_hash( $notice['revision'] ?? null ) ) {
			return self::vwv_error( 'notice_state' );
		}
		foreach ( array(
			'facts'  => 1000,
			'rows'   => 5000,
			'rates'  => 5000,
			'erased' => 5000,
			'rules'  => 20,
		) as $key => $limit ) {
			if ( ! is_array( $notice[ $key ] ?? null ) || count( $notice[ $key ] ) > $limit ) {
				return self::vwv_error( 'notice_capacity' );
			}
		}
		if ( strlen( maybe_serialize( $notice ) ) > 1048576 ) {
			return self::vwv_error( 'notice_capacity' );
		}
		if ( ! self::vwv_notice_rules( $notice['rules'] ) ) {
			return self::vwv_error( 'notice_state' );
		}
		foreach ( $notice['facts'] as $key => $fact ) {
			if ( ! self::vwv_notice_hash( $key ) || ! is_array( $fact ) || 20 !== count( $fact ) || array_diff( array_keys( $fact ), array( 'key', 'kind', 'file', 'scope', 'target', 'operation', 'result', 'time', 'epoch', 'users', 'roles', 'owner', 'grant', 'file_cursor', 'user_cursor', 'done', 'confirmed', 'revision', 'file_high', 'user_high' ) ) || ( $fact['key'] ?? null ) !== $key || ! in_array( $fact['kind'] ?? null, array( 'assignment', 'upload', 'edit', 'delete', 'download' ), true ) || ! in_array( $fact['scope'] ?? null, array( 'file', 'category', 'folder', 'global' ), true ) || ! is_int( $fact['file'] ?? null ) || $fact['file'] < 0 || ! is_int( $fact['target'] ?? null ) || $fact['target'] < 0 || ! self::vwv_notice_hash( $fact['result'] ?? null ) || ! is_string( $fact['operation'] ?? null ) || strlen( $fact['operation'] ) > 128 || ! is_int( $fact['time'] ?? null ) || $fact['time'] < 1 || ! is_int( $fact['epoch'] ?? null ) || $fact['epoch'] < 0 || ! is_bool( $fact['done'] ?? null ) || ! is_bool( $fact['confirmed'] ?? null ) || ! is_bool( $fact['owner'] ?? null ) || ! is_int( $fact['grant'] ?? null ) || $fact['grant'] < 0 || ! self::vwv_notice_hash( $fact['revision'] ?? null ) ) {
				return self::vwv_error( 'notice_state' );
			}
			if ( 'file' === $fact['scope'] ? ( $fact['file'] < 1 || $fact['file'] !== $fact['target'] ) : ( 0 !== $fact['file'] || ( 'global' === $fact['scope'] ? 0 !== $fact['target'] : $fact['target'] < 1 ) ) ) {
				return self::vwv_error( 'notice_state' );
			}
			foreach ( array( 'file_cursor', 'user_cursor', 'file_high', 'user_high' ) as $cursor ) {
				if ( ! is_int( $fact[ $cursor ] ?? null ) || $fact[ $cursor ] < 0 ) {
					return self::vwv_error( 'notice_state' );
				}
			}
			if ( ! self::vwv_notice_selectors( $fact['users'] ?? null, $fact['roles'] ?? null ) ) {
				return self::vwv_error( 'notice_state' );
			}
		}
		foreach ( $notice['rows'] as $key => $row ) {
			if ( ! self::vwv_notice_hash( $key ) || ! is_array( $row ) || 9 !== count( $row ) || array_diff( array_keys( $row ), array( 'key', 'kind', 'file', 'time', 'user', 'fact', 'binding', 'generation', 'mailed' ) ) || ( $row['key'] ?? null ) !== $key || ! is_int( $row['user'] ?? null ) || $row['user'] < 1 || ! is_int( $row['file'] ?? null ) || $row['file'] < 1 || ! self::vwv_notice_hash( $row['fact'] ?? null ) || ! isset( $notice['facts'][ $row['fact'] ] ) || ! is_int( $row['generation'] ?? null ) || $row['generation'] < 0 || ! is_int( $row['time'] ?? null ) || $row['time'] < 1 || ! is_bool( $row['mailed'] ?? null ) || ! in_array( $row['kind'] ?? null, array( 'assignment', 'upload', 'edit', 'delete', 'download' ), true ) || ! is_array( $row['binding'] ?? null ) || 4 !== count( $row['binding'] ) || array_diff( array_keys( $row['binding'] ), array( 'users', 'roles', 'owner', 'grant' ) ) || ! self::vwv_notice_selectors( $row['binding']['users'] ?? null, $row['binding']['roles'] ?? null ) || ! is_int( $row['binding']['owner'] ?? null ) || $row['binding']['owner'] < 0 || ! is_int( $row['binding']['grant'] ?? null ) || $row['binding']['grant'] < 0 ) {
				return self::vwv_error( 'notice_state' );
			}
		}
		foreach ( $notice['erased'] as $key => $epoch ) {
			if ( ! self::vwv_notice_hash( $key ) || ! is_int( $epoch ) || $epoch < 0 ) {
				return self::vwv_error( 'notice_state' );
			}
		}
		foreach ( $notice['rates'] as $subject => $rate ) {
			if ( ! is_int( $subject ) || $subject < 1 || ! is_array( $rate ) || count( $rate ) !== 2 || array_diff( array_keys( $rate ), array( 'hour', 'count' ) ) || ! is_int( $rate['hour'] ?? null ) || $rate['hour'] < 0 || ! is_int( $rate['count'] ?? null ) || $rate['count'] < 0 || $rate['count'] > 20 ) {
				return self::vwv_error( 'notice_state' );
			}
		}
		return $notice;
	}

	/**
	 * Checks a fixed lowercase opaque digest.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate digest.
	 * @return bool Whether exactly 64 lowercase hexadecimal characters.
	 */
	private static function vwv_notice_hash( $value ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $value );
	}

	/**
	 * Checks bounded exact native account and role selectors.
	 *
	 * @since 1.0.0
	 * @param mixed $users Native account IDs.
	 * @param mixed $roles Native role slugs.
	 * @return bool Whether both lists are bounded and typed.
	 */
	private static function vwv_notice_selectors( $users, $roles ) {
		if ( ! is_array( $users ) || ! array_is_list( $users ) || count( $users ) > 100 || ! is_array( $roles ) || ! array_is_list( $roles ) || count( $roles ) > 100 ) {
			return false;
		}
		foreach ( $users as $user ) {
			if ( ! is_int( $user ) || $user < 1 ) {
				return false;
			}
		}
		foreach ( $roles as $role ) {
			if ( ! is_string( $role ) || ! preg_match( '/^[a-z0-9_\-]{1,64}$/D', $role ) ) {
				return false;
			}
		}
		return count( array_unique( $users ) ) === count( $users ) && count( array_unique( $roles ) ) === count( $roles );
	}

	/**
	 * Checks the real private Reports composition and current privacy lease.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact Admission candidate.
	 * @param array  $subjects Actual affected native account IDs.
	 * @param string $operation Stable internal operation label.
	 * @return int|WP_Error Actual current epoch, never browser readiness.
	 */
	private static function vwv_notice_privacy( array $state, array $subjects, $operation ) {
		if ( array_key_exists( 'reports', $state ) && ! is_array( $state['reports'] ) ) {
			return self::vwv_error( 'notice_privacy' );
		}
		$reports = $state['reports'] ?? array();
		$work    = array_key_exists( 'privacy_work', $reports ) ? $reports['privacy_work'] : array(
			'schema' => 1,
			'epoch'  => 0,
			'lease'  => null,
			'runs'   => array(),
		);
		if ( null === self::$vwv_notice_privacy || ! is_array( $work ) || 1 !== ( $work['schema'] ?? null ) || ! is_int( $work['epoch'] ?? null ) || $work['epoch'] < 0 || $work['epoch'] >= PHP_INT_MAX - 1 || ! is_array( $work['runs'] ?? null ) || count( $work['runs'] ) > 8 || ! array_key_exists( 'lease', $work ) || null !== $work['lease'] ) {
			return self::vwv_error( 'notice_privacy' );
		}
		try {
			$certificate = call_user_func( self::$vwv_notice_privacy, $state, $subjects, $operation );
		} catch ( Throwable $error ) {
			return self::vwv_error( 'notice_privacy' );
		}
		$expected = array(
			'schema'    => 1,
			'epoch'     => $work['epoch'],
			'namespace' => hash( 'sha256', maybe_serialize( $state['workflows']['notices'] ?? array() ) ),
			'subjects'  => $subjects,
		);
		return $certificate === $expected ? $work['epoch'] : self::vwv_error( 'notice_privacy' );
	}

	/**
	 * Persists a validated personal namespace in the same Admission candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact current candidate.
	 * @param array  $notice Proposed notice namespace.
	 * @param array  $subjects Actual affected accounts.
	 * @param string $operation Stable internal operation label.
	 * @return array|WP_Error Pure next candidate with existing privacy epoch advanced.
	 */
	private static function vwv_notice_save( array $state, array $notice, array $subjects, $operation ) {
		$epoch = self::vwv_notice_privacy( $state, $subjects, $operation );
		if ( is_wp_error( $epoch ) ) {
			return $epoch;
		}
		$state['workflows']['notices'] = $notice;
		$valid                         = self::vwv_notice_state( $state );
		if ( is_wp_error( $valid ) ) {
			return $valid;
		}
		if ( ! array_key_exists( 'reports', $state ) ) {
			$state['reports'] = array();
		}
		if ( ! array_key_exists( 'privacy_work', $state['reports'] ) ) {
			$state['reports']['privacy_work'] = array(
				'schema' => 1,
				'epoch'  => 0,
				'lease'  => null,
				'runs'   => array(),
			);
		}
		$state['reports']['privacy_work']['epoch'] = $epoch + 1;
		return $state;
	}

	/**
	 * Inventories only one subject's existing private notice associations.
	 *
	 * The Reports caller owns actual claim authorization. This pure helper adds
	 * no endpoint, permission, database read or cross-subject export authority.
	 *
	 * @since 1.0.0
	 * @param array $state Exact Reports snapshot candidate.
	 * @param int   $subject Actual Reports claim subject.
	 * @return array|WP_Error Subject rows, explicit associations, rate and floor.
	 */
	public static function vwv_notice_inventory( array $state, int $subject ) {
		$notice = self::vwv_notice_state( $state );
		if ( $subject < 1 || is_wp_error( $notice ) ) {
			return self::vwv_error( 'notice_state' );
		}
		$result = array(
			'rows'   => array(),
			'facts'  => array(),
			'rate'   => $notice['rates'][ $subject ] ?? null,
			'erased' => $notice['erased'][ self::vwv_notice_subject( $subject ) ] ?? null,
		);
		foreach ( $notice['rows'] as $key => $row ) {
			if ( $row['user'] === $subject ) {
				$result['rows'][ $key ] = $row;
			}
		}
		foreach ( $notice['facts'] as $key => $fact ) {
			if ( in_array( $subject, $fact['users'], true ) ) {
				$result['facts'][ $key ] = array(
					'kind' => $fact['kind'],
					'file' => $fact['file'],
					'time' => $fact['time'],
				);
			}
		}
		return $result;
	}

	/**
	 * Removes one Reports subject without erasing other recipients or operations.
	 *
	 * Reports must authorize its real claim and advance its existing privacy
	 * epoch after this pure transformation. The floor prevents stale fanout.
	 *
	 * @since 1.0.0
	 * @param array $state Exact Reports erase candidate.
	 * @param int   $subject Actual Reports claim subject.
	 * @return array|WP_Error Pure next state with operational facts preserved.
	 */
	public static function vwv_notice_erase( array $state, int $subject ) {
		$notice = self::vwv_notice_state( $state );
		$epoch  = $state['reports']['privacy_work']['epoch'] ?? null;
		if ( $subject < 1 || is_wp_error( $notice ) || ! is_int( $epoch ) || $epoch < 0 ) {
			return self::vwv_error( 'notice_state' );
		}
		foreach ( $notice['rows'] as $key => $row ) {
			if ( $row['user'] === $subject ) {
				unset( $notice['rows'][ $key ] );
			}
		}
		foreach ( $notice['facts'] as $key => $fact ) {
			$notice['facts'][ $key ]['users'] = array_values( array_diff( $fact['users'], array( $subject ) ) );
		}
		unset( $notice['rates'][ $subject ] );
		$locator                       = self::vwv_notice_subject( $subject );
		$notice['erased'][ $locator ]  = max( $notice['erased'][ $locator ] ?? 0, $epoch );
		$state['workflows']['notices'] = $notice;
		$valid                         = self::vwv_notice_state( $state );
		return is_wp_error( $valid ) ? $valid : $state;
	}


	/**
	 * Creates a typed source fact from actual native operation evidence.
	 *
	 * @since 1.0.0
	 * @param array $state Exact Admission candidate.
	 * @param array $source Validated native source, never a request DTO.
	 * @return array|WP_Error Pure next candidate with a deduplicated durable fact.
	 */
	private static function vwv_notice_fact( array $state, array $source ) {
		$notice = self::vwv_notice_state( $state );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$key = hash( 'sha256', maybe_serialize( array( $source['kind'], $source['scope'], $source['target'], $source['operation'], $source['result'] ) ) );
		if ( isset( $notice['facts'][ $key ] ) ) {
			return $state;
		}
		$epoch = self::vwv_notice_privacy( $state, $source['users'], 'event' );
		if ( is_wp_error( $epoch ) ) {
			return $epoch;
		}
		$high_users              = get_users(
			array(
				'fields'  => 'ID',
				'number'  => 1,
				'orderby' => 'ID',
				'order'   => 'DESC',
			)
		);
		$notice['facts'][ $key ] = array_merge(
			array(
				'key'         => $key,
				'file'        => 0,
				'time'        => time(),
				'epoch'       => $epoch,
				'users'       => array(),
				'roles'       => array(),
				'owner'       => false,
				'grant'       => 0,
				'file_cursor' => 0,
				'user_cursor' => 0,
				'file_high'   => self::vwv_notice_highwater( 'vwv_file' ),
				'user_high'   => $high_users ? (int) $high_users[0] : 0,
				'done'        => false,
				'confirmed'   => true,
				'revision'    => $notice['revision'],
			),
			$source
		);
		return self::vwv_notice_save( $state, $notice, $source['users'], 'event' );
	}

	/**
	 * Appends assignment evidence to the same real policy or grant candidate.
	 *
	 * Registration is explicit. Before production registration this returns the
	 * unchanged candidate, preserving ordinary file access configuration.
	 *
	 * @since 1.0.0
	 * @param array $state Actual post-mutation Admission candidate.
	 * @param array $source Actual native scope/grant mutation descriptor.
	 * @return array|WP_Error Pure next candidate, never an access grant.
	 */
	public static function vwv_notice_candidate( array $state, array $source ) {
		if ( ! self::$vwv_notice_active ) {
			return $state;
		}
		if ( 'assignment' !== ( $source['kind'] ?? null ) || ! is_int( $source['file'] ?? null ) || $source['file'] < 0 || ! is_int( $source['target'] ?? null ) || $source['target'] < 0 || ! in_array( $source['scope'] ?? null, array( 'file', 'category', 'folder', 'global' ), true ) || ! is_string( $source['operation'] ?? null ) || ! preg_match( '/^[a-zA-Z0-9_.:\-]{1,128}$/D', $source['operation'] ) || ! is_int( $source['grant'] ?? null ) || $source['grant'] < 0 ) {
			return self::vwv_error( 'notice_source' );
		}
		if ( $source['grant'] ) {
			$grant = $state['grants'][ $source['grant'] ] ?? null;
			if ( ! is_array( $grant ) || ( $grant['file'] ?? null ) !== $source['file'] || ! is_int( $grant['user'] ?? null ) || $grant['user'] < 1 || true === ( $grant['revoked'] ?? true ) || 'bearer' === ( $grant['mode'] ?? null ) || (string) $source['grant'] !== $source['operation'] || 'file' !== $source['scope'] || $source['target'] !== $source['file'] ) {
				return self::vwv_error( 'notice_source' );
			}
			$users  = array( $grant['user'] );
			$roles  = array();
			$result = hash( 'sha256', maybe_serialize( array( $grant['file'], $grant['user'], $grant['mode'], $grant['created'] ?? null ) ) );
		} else {
			$key    = 'file' === $source['scope'] ? $source['target'] : ( 'global' === $source['scope'] ? 'global' : $source['scope'] . ':' . $source['target'] );
			$policy = $state['policies'][ $key ] ?? null;
			$users  = $source['users'] ?? array();
			$roles  = $source['roles'] ?? array();
			if ( ! is_array( $policy ) || 'selected' !== ( $policy['audience'] ?? null ) || ! self::vwv_notice_selectors( $users, $roles ) || array_diff( $users, $policy['users'] ?? array() ) || array_diff( $roles, $policy['roles'] ?? array() ) || ( 'file' === $source['scope'] && ( $source['file'] < 1 || $source['file'] !== $source['target'] ) ) ) {
				return self::vwv_error( 'notice_source' );
			}
			if ( ! $users && ! $roles ) {
				return $state;
			}
			$result = hash( 'sha256', maybe_serialize( $policy ) );
		}
		return self::vwv_notice_fact(
			$state,
			array(
				'kind'      => 'assignment',
				'file'      => $source['file'],
				'scope'     => $source['scope'],
				'target'    => $source['target'],
				'operation' => $source['operation'],
				'result'    => $result,
				'users'     => $users,
				'roles'     => $roles,
				'grant'     => $source['grant'],
				'owner'     => false,
			)
		);
	}

	/**
	 * Records actual signed publication evidence, then acknowledges independently.
	 *
	 * @since 1.0.0
	 * @param int           $file Native file ID.
	 * @param string        $operation Persisted 64-character operation key.
	 * @param callable|null $witness Optional native append CAS witness. Default null.
	 * @return array|WP_Error Actual sequence/fact receipt or explicit recovery need.
	 */
	public static function vwv_commit_record_event( int $file, string $operation, ?callable $witness = null ) {
		$record  = VWV_Store::vwv_record( $file );
		$receipt = is_wp_error( $record ) ? null : ( $record['integration']['notices']['operations'][ $operation ] ?? null );
		if ( ! self::vwv_notice_hash( $operation ) || ! is_array( $receipt ) || ! VWV_Store::vwv_notice_receipt( $file, $receipt ) || 'protected' !== ( $record['status'] ?? null ) ) {
			return self::vwv_error( 'notice_source' );
		}
		$sequence = true === $receipt['first'] ? self::vwv_new_file_event( $file ) : 0;
		if ( is_wp_error( $sequence ) ) {
			return $sequence;
		}
		if ( true === ( $receipt['ack'] ?? null ) ) {
			return array(
				'sequence'  => $sequence,
				'operation' => $operation,
			);
		}
		if ( ! self::$vwv_notice_active ) {
			return self::vwv_error( 'notice_unavailable' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $operation, $receipt ) {
				$fresh = VWV_Store::vwv_record( $file );
				if ( is_wp_error( $fresh ) || 'protected' !== $fresh['status'] || ( $fresh['integration']['notices']['operations'][ $operation ] ?? null ) !== $receipt ) {
					return self::vwv_error( 'notice_changed' );
				}
				$policy = $state['policies'][ $file ] ?? VWV_Policy::vwv_defaults();
				return self::vwv_notice_fact(
					$state,
					array(
						'kind'      => $receipt['kind'],
						'file'      => $file,
						'scope'     => 'file',
						'target'    => $file,
						'operation' => $operation,
						'result'    => $receipt['result'],
						'time'      => $receipt['time'],
						'users'     => 'selected' === ( $policy['audience'] ?? null ) ? $policy['users'] : array(),
						'roles'     => 'selected' === ( $policy['audience'] ?? null ) ? $policy['roles'] : array(),
						'owner'     => true,
					)
				);
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$saved = VWV_Store::vwv_mutate_record(
			$file,
			static function ( $candidate ) use ( $operation, $receipt ) {
				$actual = $candidate['integration']['notices']['operations'][ $operation ] ?? null;
				if ( ! is_array( $actual ) ) {
					return self::vwv_error( 'notice_changed' );
				}
				$expected        = $receipt;
				$expected['ack'] = $actual['ack'];
				if ( $actual !== $expected ) {
					return self::vwv_error( 'notice_changed' );
				}
				$integration = $candidate['integration'];
				$integration['notices']['operations'][ $operation ]['ack'] = true;
				return array( 'integration' => $integration );
			},
			$witness
		);
		return is_wp_error( $saved ) ? $saved : array(
			'sequence'  => $sequence,
			'operation' => $operation,
		);
	}

	/**
	 * Reserves a request-local receipt immediately before real outcome insertion.
	 *
	 * @since 1.0.0
	 * @param string $request_id Actual native response operation ID.
	 * @return string|WP_Error Opaque one-use receipt, never browser proof.
	 */
	public static function vwv_download_begin( string $request_id ) {
		if ( ! self::$vwv_notice_active || ! preg_match( '/^[a-f0-9]{32,128}$/D', $request_id ) || count( self::$vwv_download_proofs ) >= 100 ) {
			return self::vwv_error( 'notice_unavailable' );
		}
		$proof                               = bin2hex( random_bytes( 32 ) );
		self::$vwv_download_proofs[ $proof ] = array(
			'request' => $request_id,
			'actor'   => get_current_user_id(),
			'session' => hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'auth' ) ),
			'started' => time(),
			'before'  => self::vwv_notice_highwater( 'vwv_event' ),
		);
		return $proof;
	}

	/**
	 * Consumes only the current freshly inserted privacy-permitted outcome.
	 *
	 * @since 1.0.0
	 * @param int    $event_id Actual positive Store event receipt ID.
	 * @param string $proof Request-local opaque producer reservation.
	 * @return array|WP_Error Actual fact commit or denied stale/forged outcome.
	 */
	public static function vwv_download_notice( int $event_id, string $proof ) {
		$producer = self::$vwv_download_proofs[ $proof ] ?? null;
		unset( self::$vwv_download_proofs[ $proof ] );
		$post            = get_post( $event_id );
		$event           = get_post_meta( $event_id, '_vwv_event', true );
		$settings        = VWV_Store::vwv_settings();
		$current_actor   = get_current_user_id();
		$current_session = hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'auth' ) );
		if ( ! is_array( $producer ) || ! $post || 'vwv_event' !== $post->post_type || 'private' !== $post->post_status || ! $settings['logging_enabled'] || ! is_array( $event ) || ( $event['request_id'] ?? null ) !== $producer['request'] || ( $event['actor'] ?? null ) !== $producer['actor'] || $producer['actor'] !== $current_actor || $producer['session'] !== $current_session || 30 < time() - $producer['started'] || ( $event['time'] ?? 0 ) < $producer['started'] || 'GET' !== ( $event['method'] ?? null ) || 'success' !== ( $event['outcome'] ?? null ) || 'preview' === ( $event['delivery'] ?? null ) || ! is_int( $event['bytes'] ?? null ) || $event['bytes'] < 1 || ! is_int( $event['file'] ?? null ) || $event['file'] < 1 || $event_id <= $producer['before'] ) {
			return self::vwv_error( 'notice_source' );
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $event_id, $event, $producer ) {
				if ( get_current_user_id() !== $producer['actor'] || ! hash_equals( $producer['session'], hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'auth' ) ) ) || ! VWV_Store::vwv_settings()['logging_enabled'] || get_post_meta( $event_id, '_vwv_event', true ) !== $event || is_wp_error( VWV_Store::vwv_record( $event['file'] ) ) ) {
					return self::vwv_error( 'notice_changed' );
				}
				return self::vwv_notice_fact(
					$state,
					array(
						'kind'      => 'download',
						'file'      => $event['file'],
						'scope'     => 'file',
						'target'    => $event['file'],
						'operation' => 'download:' . $event['request_id'],
						'result'    => hash( 'sha256', maybe_serialize( array( $event['request_id'], $event['file'] ) ) ),
						'time'      => $event['time'],
						'users'     => array(),
						'roles'     => array(),
						'owner'     => true,
					)
				);
			}
		);
	}

	/**
	 * Reads the actual native ID high-water mark before fresh event production.
	 *
	 * @since 1.0.0
	 * @param string $type Exact internal native post type.
	 * @return int Highest native private post ID, or zero for none.
	 */
	private static function vwv_notice_highwater( $type ) {
		$ids = get_posts(
			array(
				'post_type'      => $type,
				'post_status'    => 'private',
				'posts_per_page' => 1,
				'fields'         => 'ids',
				'orderby'        => 'ID',
				'order'          => 'DESC',
			)
		);
		return $ids ? (int) $ids[0] : 0;
	}


	/**
	 * Reads current selectors for one file without granting access.
	 *
	 * @since 1.0.0
	 * @param array $notice Current namespace.
	 * @param array $fact Actual source fact.
	 * @param int   $file Native file being expanded.
	 * @param array $state Exact current Admission candidate.
	 * @return array Native users/roles and current-owner selection.
	 */
	private static function vwv_notice_targets( array $notice, array $fact, $file, array $state ) {
		if ( class_exists( 'VWV_Demos' ) && true !== VWV_Demos::vwv_notice_eligible( $state, $fact, $file ) ) {
			return array(
				'users' => array(),
				'roles' => array(),
				'owner' => false,
			);
		}
		$scope    = 'file' === $fact['scope'] ? $file : ( 'global' === $fact['scope'] ? 'global' : $fact['scope'] . ':' . $fact['target'] );
		$policy   = $state['policies'][ $scope ] ?? VWV_Policy::vwv_defaults();
		$selected = is_array( $policy ) && 'selected' === ( $policy['audience'] ?? null );
		$targets  = array(
			'users' => ( $fact['grant'] ?? 0 ) ? $fact['users'] : array_values( array_intersect( $fact['users'], $selected ? $policy['users'] : array() ) ),
			'roles' => array_values( array_intersect( $fact['roles'], $selected ? $policy['roles'] : array() ) ),
			'owner' => $fact['owner'],
		);
		foreach ( $notice['rules'] as $rule ) {
			if ( ! in_array( $fact['kind'], $rule['kinds'], true ) || ( $rule['files'] && ! in_array( $file, $rule['files'], true ) ) ) {
				continue;
			}
			if ( $rule['categories'] && ! has_term( $rule['categories'], 'vwv_category', $file ) ) {
				continue;
			}
			$targets['users'] = array_values( array_unique( array_merge( $targets['users'], $rule['users'] ) ) );
			$targets['roles'] = array_values( array_unique( array_merge( $targets['roles'], $rule['roles'] ) ) );
			$targets['owner'] = $targets['owner'] || $rule['owner'];
		}
		return $targets;
	}

	/**
	 * Rechecks a persisted recipient binding without treating it as file authority.
	 *
	 * @since 1.0.0
	 * @param array $state Current exact Admission snapshot.
	 * @param array $row Persisted subject receipt.
	 * @return bool Current subject binding and safe metadata/deletion eligibility.
	 */
	private static function vwv_notice_allowed( array $state, array $row ) {
		$notice  = self::vwv_notice_state( $state );
		$account = get_userdata( $row['user'] );
		$fact    = is_wp_error( $notice ) ? null : ( $notice['facts'][ $row['fact'] ] ?? null );
		if ( ! $account || ! is_array( $fact ) || ! $fact['confirmed'] || $row['generation'] <= ( $notice['erased'][ self::vwv_notice_subject( $row['user'] ) ] ?? -1 ) ) {
			return false;
		}
		$binding = $row['binding'];
		if ( 'delete' !== $row['kind'] ) {
			$current_targets  = self::vwv_notice_targets( $notice, $fact, $row['file'], $state );
			$binding['users'] = array_values( array_intersect( $binding['users'], $current_targets['users'] ) );
			$binding['roles'] = array_values( array_intersect( $binding['roles'], $current_targets['roles'] ) );
			$binding['owner'] = $current_targets['owner'] ? $binding['owner'] : 0;
		}

		$record = VWV_Store::vwv_record( $row['file'] );
		$match  = in_array( $row['user'], $binding['users'], true ) || array_intersect( $account->roles, $binding['roles'] );
		if ( $binding['owner'] && ! is_wp_error( $record ) && $record['owner'] === $row['user'] && $binding['owner'] === $row['user'] ) {
			$match = true;
		}
		if ( 'assignment' === $fact['kind'] && ! $binding['grant'] ) {
			if ( in_array( $fact['scope'], array( 'category', 'folder' ), true ) ) {
				$children = get_term_children( $fact['target'], 'vwv_' . $fact['scope'] );
				if ( is_wp_error( $children ) || count( $children ) > 1000 || ! has_term( array_merge( array( $fact['target'] ), array_map( 'intval', $children ) ), 'vwv_' . $fact['scope'], $row['file'] ) ) {
					return false;
				}
			}
			$scope  = 'file' === $fact['scope'] ? $fact['target'] : ( 'global' === $fact['scope'] ? 'global' : $fact['scope'] . ':' . $fact['target'] );
			$policy = $state['policies'][ $scope ] ?? null;
			$match  = is_array( $policy ) && 'selected' === ( $policy['audience'] ?? null ) && ( in_array( $row['user'], array_intersect( $binding['users'], $policy['users'] ?? array() ), true ) || array_intersect( $account->roles, $binding['roles'], $policy['roles'] ?? array() ) );
		}
		if ( $binding['grant'] ) {
			$grant = $state['grants'][ $binding['grant'] ] ?? null;
			$match = is_array( $grant ) && ( $grant['file'] ?? null ) === $row['file'] && ( $grant['user'] ?? null ) === $row['user'] && false === ( $grant['revoked'] ?? null ) && ( ! ( $grant['starts'] ?? 0 ) || $grant['starts'] <= time() ) && ( ! ( $grant['expires'] ?? 0 ) || $grant['expires'] > time() );
		}
		if ( ! $match ) {
			return false;
		}
		if ( 'delete' === $row['kind'] ) {
			return ! get_post( $row['file'] ) && 'delete' === $fact['kind'];
		}
		return ! is_wp_error( $record ) && 'protected' === $record['status'] && ! is_wp_error( VWV_Policy::vwv_public_record( $row['file'], $row['user'] ) );
	}

	/**
	 * Projects actual current account receipts to the existing four-key bridge.
	 *
	 * @since 1.0.0
	 * @param int $subject Actual current native account.
	 * @return array|WP_Error Current-policy-safe rows or unavailable state.
	 */
	public static function vwv_notice_rows( int $subject ) {
		if ( $subject < 1 || get_current_user_id() !== $subject || ! self::$vwv_notice_active ) {
			return self::vwv_error( 'notice_unavailable' );
		}
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$result = array();
		foreach ( $notice['rows'] as $row ) {
			if ( $row['user'] === $subject && self::vwv_notice_allowed( $state, $row ) ) {
				$result[] = array(
					'key'  => $row['key'],
					'kind' => $row['kind'],
					'file' => $row['file'],
					'time' => $row['time'],
				);
			}
		}
		return count( $result ) > 200 ? self::vwv_error( 'notice_capacity' ) : $result;
	}

	/**
	 * Authorizes only a genuine generic deletion receipt for the actual subject.
	 *
	 * @since 1.0.0
	 * @param string $key Persisted opaque recipient receipt key.
	 * @param int    $file Deleted native file ID.
	 * @param int    $subject Actual current account.
	 * @return bool|WP_Error Generic deletion eligibility, never removed metadata.
	 */
	public static function vwv_deletion_notice( string $key, int $file, int $subject ) {
		if ( $subject < 1 || get_current_user_id() !== $subject || ! self::vwv_notice_hash( $key ) || ! self::$vwv_notice_active ) {
			return false;
		}
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		$row    = is_wp_error( $notice ) ? null : ( $notice['rows'][ $key ] ?? null );
		return is_array( $row ) && $row['user'] === $subject && $row['file'] === $file && 'delete' === $row['kind'] && self::vwv_notice_allowed( $state, $row );
	}

	/**
	 * Reads bounded native recipients after an actual account ID cursor.
	 *
	 * @since 1.0.0
	 * @param array $targets Actual native users/roles/owner selectors.
	 * @param int   $owner Actual native file owner.
	 * @param int   $after Exclusive native account ID cursor.
	 * @param int   $high Inclusive source-time native account upper bound.
	 * @return array Native account IDs, at most 100 per step.
	 */
	private static function vwv_notice_users( array $targets, $owner, $after, $high = PHP_INT_MAX ) {
		$users = $targets['users'];
		if ( $targets['owner'] && $owner > 0 ) {
			$users[] = $owner;
		}
		$users  = array_values( array_unique( $users ) );
		$token  = bin2hex( random_bytes( 16 ) );
		$filter = static function ( $query ) use ( $token, $after, $high ) {
			global $wpdb;
			if ( ( $query->query_vars['vwv_notice_cursor'] ?? null ) !== $token ) {
				return;
			}
			$query->query_where .= $wpdb->prepare( " AND {$wpdb->users}.ID > %d AND {$wpdb->users}.ID <= %d", $after, $high );
		};
		if ( ! $users && ! $targets['roles'] ) {
			return array();
		}
		add_action( 'pre_user_query', $filter );
		try {
			$args = array(
				'fields'            => 'ID',
				'number'            => 100,
				'orderby'           => 'ID',
				'order'             => 'ASC',
				'vwv_notice_cursor' => $token,
			);
			if ( ! $targets['roles'] ) {
				$args['include'] = $users;
			}
			if ( $targets['roles'] ) {
				$args['role__in'] = $targets['roles'];
			}
			$ids = array_map( 'intval', get_users( $args ) );
			foreach ( $users as $id ) {
				if ( $id > $after && $id <= $high && get_userdata( $id ) ) {
					$ids[] = $id;
				}
			}
			$ids = array_values( array_unique( $ids ) );
			sort( $ids, SORT_NUMERIC );
			return array_slice( $ids, 0, 100 );
		} finally {
			remove_action( 'pre_user_query', $filter );
		}
	}

	/**
	 * Finds one actual scoped file after the persistent native ID cursor.
	 *
	 * @since 1.0.0
	 * @param array $fact Actual source fact and cursor.
	 * @return int Next native file ID, or zero at the end.
	 */
	private static function vwv_notice_file( array $fact ) {
		if ( 'file' === $fact['scope'] ) {
			return $fact['file_cursor'] < $fact['file'] ? $fact['file'] : 0;
		}
		$token  = bin2hex( random_bytes( 16 ) );
		$filter = static function ( $where, $query ) use ( $token, $fact ) {
			global $wpdb;
			if ( $query->get( 'vwv_notice_cursor' ) === $token ) {
				$where .= $wpdb->prepare( " AND {$wpdb->posts}.ID > %d AND {$wpdb->posts}.ID <= %d", $fact['file_cursor'], $fact['file_high'] );
			}
			return $where;
		};
		$args   = array(
			'post_type'         => 'vwv_file',
			'post_status'       => 'private',
			'posts_per_page'    => 1,
			'orderby'           => 'ID',
			'order'             => 'ASC',
			'fields'            => 'ids',
			'suppress_filters'  => false,
			'vwv_notice_cursor' => $token,
		);
		add_filter( 'posts_where', $filter, 10, 2 );
		try {
			$ids = get_posts( $args );
			return $ids ? (int) $ids[0] : 0;
		} finally {
			remove_filter( 'posts_where', $filter, 10 );
		}
	}

	/**
	 * Derives a live native selector binding without creating byte permission.
	 *
	 * @since 1.0.0
	 * @param int   $user Actual native recipient.
	 * @param array $targets Actual current selectors.
	 * @param array $record Actual native file record.
	 * @param array $fact Actual source fact.
	 * @return array|false Live selector binding or no match.
	 */
	private static function vwv_notice_binding( $user, array $targets, array $record, array $fact ) {
		$account = get_userdata( $user );
		if ( ! $account || is_wp_error( VWV_Policy::vwv_public_record( $record['id'], $user ) ) ) {
			return false;
		}
		$binding = array(
			'users' => in_array( $user, $targets['users'], true ) ? array( $user ) : array(),
			'roles' => array_values( array_intersect( $account->roles, $targets['roles'] ) ),
			'owner' => $targets['owner'] && $record['owner'] === $user ? $user : 0,
			'grant' => $fact['grant'],
		);
		return $binding['users'] || $binding['roles'] || $binding['owner'] || $binding['grant'] ? $binding : false;
	}

	/**
	 * Advances one genuine source fact through bounded native recipient expansion.
	 *
	 * @since 1.0.0
	 * @param string $key Actual persisted source fact key.
	 * @return array|WP_Error Actual committed progress and receipt count.
	 */
	private static function vwv_notice_expand( $key ) {
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		$fact   = is_wp_error( $notice ) ? null : ( $notice['facts'][ $key ] ?? null );
		if ( ! is_array( $fact ) || $fact['done'] || ! $fact['confirmed'] ) {
			return is_wp_error( $notice ) ? $notice : array( 'created' => 0 );
		}
		$file   = self::vwv_notice_file( $fact );
		$record = $file ? VWV_Store::vwv_record( $file ) : null;
		if ( $file && in_array( $fact['scope'], array( 'category', 'folder' ), true ) ) {
			$children = get_term_children( $fact['target'], 'vwv_' . $fact['scope'] );
			if ( is_wp_error( $children ) || count( $children ) > 1000 ) {
				return self::vwv_error( 'notice_scope' );
			}
			$terms = array_merge( array( $fact['target'] ), array_map( 'intval', $children ) );
			if ( ! has_term( $terms, 'vwv_' . $fact['scope'], $file ) ) {
				$record = null;
			}
		}

		$targets  = $file ? self::vwv_notice_targets( $notice, $fact, $file, $state ) : array(
			'users' => array(),
			'roles' => array(),
			'owner' => false,
		);
		$users    = is_array( $record ) && 'protected' === $record['status'] ? self::vwv_notice_users( $targets, $record['owner'], $fact['user_cursor'], $fact['user_high'] ) : array();
		$bindings = array();
		foreach ( $users as $user ) {
			$binding = self::vwv_notice_binding( $user, $targets, $record, $fact );
			if ( $binding ) {
				$bindings[ $user ] = $binding;
			}
		}
		$result = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $key, $fact, $file, $record, $users, $bindings ) {
				$next = self::vwv_notice_state( $candidate );
				if ( is_wp_error( $next ) || ( $next['facts'][ $key ] ?? null ) !== $fact || ( is_array( $record ) && VWV_Store::vwv_record( $file ) !== $record ) ) {
					return self::vwv_error( 'notice_changed' );
				}
				if ( $fact['revision'] !== $next['revision'] ) {
					$next['facts'][ $key ]['done'] = true;
					return self::vwv_notice_save( $candidate, $next, array(), 'cancel_fanout' );
				}
				foreach ( $bindings as $user => $binding ) {
					if ( $fact['epoch'] <= ( $next['erased'][ self::vwv_notice_subject( $user ) ] ?? -1 ) ) {
						continue;
					}
					$row_key = hash( 'sha256', $key . ':' . $file . ':' . $user );
					$row     = array(
						'key'        => $row_key,
						'kind'       => $fact['kind'],
						'file'       => $file,
						'time'       => $fact['time'],
						'user'       => $user,
						'fact'       => $key,
						'binding'    => $binding,
						'generation' => $fact['epoch'],
						'mailed'     => false,
					);
					if ( self::vwv_notice_allowed( array_replace_recursive( $candidate, array( 'workflows' => array( 'notices' => $next ) ) ), $row ) ) {
						$count = count(
							array_filter(
								$next['rows'],
								static function ( $existing ) use ( $user ) {
									return $existing['user'] === $user;
								}
							)
						);
						if ( ! isset( $next['rows'][ $row_key ] ) && $count >= 200 ) {
							return self::vwv_error( 'notice_capacity' );
						}
						$next['rows'][ $row_key ] = $next['rows'][ $row_key ] ?? $row;
					}
				}
				if ( $fact['revision'] !== $next['revision'] ) {
					$next['facts'][ $key ]['done'] = true;
				} elseif ( ! $file ) {
					$next['facts'][ $key ]['done'] = true;
				} elseif ( count( $users ) < 100 ) {
					$next['facts'][ $key ]['file_cursor'] = $file;
					$next['facts'][ $key ]['user_cursor'] = 0;
					$next['facts'][ $key ]['done']        = 'file' === $fact['scope'];
				} else {
					$next['facts'][ $key ]['user_cursor'] = max( $users );
				}
				return self::vwv_notice_save( $candidate, $next, array_keys( $bindings ), 'fanout' );
			}
		);
		return is_wp_error( $result ) ? $result : array( 'created' => count( $result['workflows']['notices']['rows'] ) - count( $notice['rows'] ) );
	}


	/**
	 * Installs structural hooks while every effect requires current privacy authority.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error Current readiness result; hooks remain installed on privacy failure.
	 */
	public static function vwv_register_notice_hooks() {
		if ( ! self::$vwv_notice_active ) {
			self::$vwv_notice_active = true;
			add_action( 'pre_post_update', array( __CLASS__, 'vwv_notice_pre_edit' ), 10, 2 );
			add_action( 'post_updated', array( __CLASS__, 'vwv_notice_post_edit' ), 10, 3 );
			add_action( 'before_delete_post', array( __CLASS__, 'vwv_notice_pre_delete' ), 10, 2 );
			add_action( 'after_delete_post', array( __CLASS__, 'vwv_notice_post_delete' ), 10, 2 );
		}
		$state   = VWV_Admission::vwv_read();
		$privacy = is_wp_error( $state ) ? $state : self::vwv_notice_privacy( $state, array(), 'register' );
		return is_wp_error( $privacy ) ? $privacy : true;
	}

	/**
	 * Hashes exact unslashed native editable post metadata.
	 *
	 * @since 1.0.0
	 * @param array $data Actual native title/content/author values.
	 * @return string Metadata identity without retaining removed private text.
	 */
	private static function vwv_notice_post_result( array $data ) {
		return hash( 'sha256', maybe_serialize( array( $data['post_title'] ?? '', $data['post_content'] ?? '', (int) ( $data['post_author'] ?? 0 ) ) ) );
	}

	/**
	 * Captures genuine native post-update intent before its database write.
	 *
	 * The native pre_post_update data is already unslashed by WordPress.
	 *
	 * @since 1.0.0
	 * @param int   $file Native post ID supplied by WordPress.
	 * @param array $data Actual intended unslashed native post fields.
	 */
	public static function vwv_notice_pre_edit( $file, $data ) {
		$record = VWV_Store::vwv_record( $file );
		$post   = get_post( $file );
		if ( ! self::$vwv_notice_active || ! is_array( $data ) || is_wp_error( $record ) || ! $post || 'protected' !== $record['status'] || is_wp_error( self::vwv_manage( $file ) ) ) {
			return;
		}
		$result = self::vwv_notice_post_result( $data );
		$before = self::vwv_notice_post_result(
			array(
				'post_title'   => $post->post_title,
				'post_content' => $post->post_content,
				'post_author'  => $post->post_author,
			)
		);
		if ( $result === $before ) {
			return;
		}
		$operation = 'post:' . wp_generate_uuid4();
		$saved     = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $result, $operation ) {
				$policy = $state['policies'][ $file ] ?? VWV_Policy::vwv_defaults();
				return self::vwv_notice_fact(
					$state,
					array(
						'kind'      => 'edit',
						'file'      => $file,
						'scope'     => 'file',
						'target'    => $file,
						'operation' => $operation,
						'result'    => $result,
						'confirmed' => false,
						'users'     => 'selected' === $policy['audience'] ? $policy['users'] : array(),
						'roles'     => 'selected' === $policy['audience'] ? $policy['roles'] : array(),
						'owner'     => true,
					)
				);
			}
		);
		if ( is_wp_error( $saved ) ) {
			wp_die( esc_html( $saved->get_error_message() ), '', array( 'response' => 409 ) );
		}
		self::$vwv_notice_native[ $file ]['edit'] = $operation;
	}

	/**
	 * Confirms native metadata only after the actual completed post update.
	 *
	 * @since 1.0.0
	 * @param int     $file Actual native file ID.
	 * @param WP_Post $after Actual saved post.
	 * @param WP_Post $before Native previous post, supplied by WordPress.
	 */
	public static function vwv_notice_post_edit( $file, $after, $before ) {
		if ( ! self::$vwv_notice_active || ! $after instanceof WP_Post || ! $before instanceof WP_Post || 'vwv_file' !== $after->post_type || $after->ID !== $file ) {
			return;
		}
		self::vwv_notice_confirm_native( $file, false, self::$vwv_notice_native[ $file ]['edit'] ?? '' );
		unset( self::$vwv_notice_native[ $file ]['edit'] );
	}

	/**
	 * Captures exact authorized generic recipients before actual native deletion.
	 *
	 * A bounded snapshot must finish before deletion; capacity failure is visible
	 * and blocks this native mutation rather than silently dropping recipients.
	 *
	 * @since 1.0.0
	 * @param int     $file Actual native post ID.
	 * @param WP_Post $post Actual native post being deleted.
	 */
	public static function vwv_notice_pre_delete( $file, $post ) {
		$record = VWV_Store::vwv_record( $file );
		if ( ! self::$vwv_notice_active || ! $post instanceof WP_Post || 'vwv_file' !== $post->post_type || is_wp_error( $record ) || 'protected' !== $record['status'] || is_wp_error( self::vwv_manage( $file ) ) ) {
			return;
		}
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		if ( is_wp_error( $notice ) ) {
			wp_die( esc_html( $notice->get_error_message() ), '', array( 'response' => 409 ) );
		}
		$policy  = $state['policies'][ $file ] ?? VWV_Policy::vwv_defaults();
		$source  = array(
			'kind'      => 'delete',
			'file'      => $file,
			'scope'     => 'file',
			'target'    => $file,
			'operation' => 'delete:' . wp_generate_uuid4(),
			'result'    => self::vwv_notice_post_result(
				array(
					'post_title'   => $post->post_title,
					'post_content' => $post->post_content,
					'post_author'  => $post->post_author,
				)
			),
			'confirmed' => false,
			'users'     => 'selected' === $policy['audience'] ? $policy['users'] : array(),
			'roles'     => 'selected' === $policy['audience'] ? $policy['roles'] : array(),
			'owner'     => true,
		);
		$targets = self::vwv_notice_targets( $notice, $source, $file, $state );
		$users   = self::vwv_notice_users( $targets, $record['owner'], 0 );
		if ( count( $users ) === 100 && self::vwv_notice_users( $targets, $record['owner'], max( $users ) ) ) {
			wp_die( esc_html__( 'The deletion recipient snapshot exceeds its safe bound. Narrow the recipient scope before retrying.', 'vaultweave' ), '', array( 'response' => 409 ) );
		}
		$bindings = array();
		foreach ( $users as $user ) {
			$binding = self::vwv_notice_binding( $user, $targets, $record, array( 'grant' => 0 ) );
			if ( $binding ) {
				if ( $binding['owner'] ) {
					$binding['users'] = array_values( array_unique( array_merge( $binding['users'], array( $user ) ) ) );
				}
				$bindings[ $user ] = $binding;
			}
		}
		$saved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $source, $record, $file, $bindings ) {
				if ( VWV_Store::vwv_record( $file ) !== $record ) {
					return self::vwv_error( 'notice_changed' );
				}
				$next = self::vwv_notice_fact( $candidate, $source );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				$notice = self::vwv_notice_state( $next );
				$key    = hash( 'sha256', maybe_serialize( array( $source['kind'], $source['scope'], $source['target'], $source['operation'], $source['result'] ) ) );
				$fact   = $notice['facts'][ $key ];
				foreach ( $bindings as $user => $binding ) {
					if ( $fact['epoch'] <= ( $notice['erased'][ self::vwv_notice_subject( $user ) ] ?? -1 ) ) {
						continue;
					}
					$count = count(
						array_filter(
							$notice['rows'],
							static function ( $row ) use ( $user ) {
								return $row['user'] === $user;
							}
						)
					);
					if ( $count >= 200 ) {
						return self::vwv_error( 'notice_capacity' );
					}
					$row_key                    = hash( 'sha256', $key . ':' . $file . ':' . $user );
					$notice['rows'][ $row_key ] = array(
						'key'        => $row_key,
						'kind'       => 'delete',
						'file'       => $file,
						'time'       => $fact['time'],
						'user'       => $user,
						'fact'       => $key,
						'binding'    => $binding,
						'generation' => $fact['epoch'],
						'mailed'     => false,
					);
				}
				$notice['facts'][ $key ]['done'] = true;
				return self::vwv_notice_save( $next, $notice, array_keys( $bindings ), 'delete_snapshot' );
			}
		);
		if ( is_wp_error( $saved ) ) {
			wp_die( esc_html( $saved->get_error_message() ), '', array( 'response' => 409 ) );
		}
		self::$vwv_notice_native[ $file ]['delete'] = $source['operation'];
	}

	/**
	 * Confirms native deletion after WordPress has cleared its post cache.
	 *
	 * @since 1.0.0
	 * @param int     $file Native deleted post ID.
	 * @param WP_Post $post Actual former post, never rendered or retained.
	 */
	public static function vwv_notice_post_delete( $file, $post ) {
		if ( self::$vwv_notice_active && $post instanceof WP_Post && 'vwv_file' === $post->post_type && $post->ID === $file && ! get_post( $file ) ) {
			self::vwv_notice_confirm_native( $file, true, self::$vwv_notice_native[ $file ]['delete'] ?? '' );
			unset( self::$vwv_notice_native[ $file ]['delete'] );
		}
	}

	/**
	 * Reconciles only a genuine pre-hook intent against the actual native result.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native file identity.
	 * @param bool   $deleted Whether checking the actual deletion boundary.
	 * @param string $operation Exact request-local native intent, empty is not proof.
	 * @return array|WP_Error Pure-confirmed actual outcome or recovery failure.
	 */
	private static function vwv_notice_confirm_native( $file, $deleted, $operation ) {
		if ( '' === $operation ) {
			return self::vwv_error( 'notice_uncertain' );
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $deleted, $operation ) {
				$notice = self::vwv_notice_state( $state );
				if ( is_wp_error( $notice ) ) {
					return $notice;
				}
				$post = get_post( $file );
				foreach ( $notice['facts'] as $key => $fact ) {
					if ( $fact['file'] !== $file || $fact['operation'] !== $operation || $fact['confirmed'] || ! str_starts_with( $fact['operation'], $deleted ? 'delete:' : 'post:' ) ) {
						continue;
					}
					$matches = $deleted ? ! $post : $post && self::vwv_notice_post_result(
						array(
							'post_title'   => $post->post_title,
							'post_content' => $post->post_content,
							'post_author'  => $post->post_author,
						)
					) === $fact['result'];
					if ( $matches ) {
						$notice['facts'][ $key ]['confirmed'] = true;
					}
				}
				return self::vwv_notice_save( $state, $notice, array(), 'native_confirm' );
			}
		);
	}


	/**
	 * Repairs pending confirmations with their existing native deduplication key.
	 *
	 * @since 1.0.0
	 * @param int $limit Optional. Bounded scan count, default 25, maximum 100.
	 * @return array|WP_Error Actual queued native jobs, not delivery success.
	 */
	public static function vwv_reconcile_subscriptions( int $limit = 25 ) {
		if ( ! self::vwv_executor() || $limit < 1 || $limit > 100 ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$subscriptions = $state['workflows']['subscriptions'] ?? array();
		$after         = $state['maintenance']['confirmation_cursor'] ?? '';
		if ( ! is_array( $subscriptions ) || count( $subscriptions ) > 10000 || ! is_string( $after ) ) {
			return self::vwv_error( 'subscription' );
		}
		ksort( $subscriptions, SORT_STRING );
		$result = array();
		$last   = '';
		$count  = 0;
		foreach ( $subscriptions as $key => $sub ) {
			if ( strcmp( $key, $after ) <= 0 ) {
				continue;
			}
			$last = $key;
			++$count;
			$account = is_array( $sub ) ? get_userdata( $sub['user'] ?? 0 ) : false;
			if ( $account && 'pending' === ( $sub['status'] ?? null ) && ( $sub['expires'] ?? 0 ) > time() && ( $sub['attempts'] ?? 5 ) < 5 && strtolower( $account->user_email ) === ( $sub['email'] ?? null ) ) {
				$result[ $key ] = VWV_Store::vwv_job(
					'subscription_confirm',
					array(
						'subscription' => $key,
						'revision'     => $sub['revision'],
					),
					$key . ':' . $sub['revision']
				);
			}
			if ( $count >= $limit ) {
				break;
			}
		}
		$next  = $count >= $limit ? $last : '';
		$saved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $next ) {
				$candidate['maintenance']['confirmation_cursor'] = $next;
				return $candidate;
			}
		);
		return is_wp_error( $saved ) ? $saved : $result;
	}

	/**
	 * Reconciles durable real producers and queues their actual recipient jobs.
	 *
	 * @since 1.0.0
	 * @param int $limit Optional. At most 100 native records/facts/rows, default 25.
	 * @return array|WP_Error Actual bounded progress, jobs and preserved errors.
	 */
	public static function vwv_reconcile_notices( int $limit = 25 ) {
		if ( ! self::vwv_executor() || $limit < 1 || $limit > 100 ) {
			return self::vwv_error( 'permission' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$offset = $state['maintenance']['notice_record_offset'] ?? 0;
		if ( ! is_int( $offset ) || $offset < 0 ) {
			return self::vwv_error( 'notice_state' );
		}
		$ids    = get_posts(
			array(
				'post_type'      => 'vwv_file',
				'post_status'    => 'private',
				'fields'         => 'ids',
				'posts_per_page' => $limit,
				'offset'         => $offset,
				'orderby'        => 'ID',
				'order'          => 'ASC',
			)
		);
		$result = array(
			'records' => array(),
			'facts'   => array(),
			'jobs'    => array(),
		);
		foreach ( $ids as $id ) {
			$id     = (int) $id;
			$record = VWV_Store::vwv_record( $id );
			foreach ( is_wp_error( $record ) ? array() : ( $record['integration']['notices']['operations'] ?? array() ) as $key => $receipt ) {
				if ( false === ( $receipt['ack'] ?? null ) ) {
					$result['records'][ $key ] = self::vwv_commit_record_event( $id, $key );
				}
			}
		}
		$next_offset = count( $ids ) < $limit ? 0 : $offset + count( $ids );
		$saved       = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $next_offset ) {
				$candidate['maintenance']['notice_record_offset'] = $next_offset;
				return $candidate;
			}
		);
		if ( is_wp_error( $saved ) || ! self::$vwv_notice_active ) {
			return is_wp_error( $saved ) ? $saved : $result;
		}
		$notice = self::vwv_notice_state( $saved );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$after_fact = $saved['maintenance']['notice_fact_cursor'] ?? '';
		if ( ! is_string( $after_fact ) ) {
			return self::vwv_error( 'notice_state' );
		}
		ksort( $notice['facts'], SORT_STRING );
		$scanned   = 0;
		$last_fact = '';
		foreach ( $notice['facts'] as $key => $fact ) {
			if ( strcmp( $key, $after_fact ) <= 0 ) {
				continue;
			}
			$last_fact = $key;
			if ( ! $fact['done'] && $fact['confirmed'] ) {
				$result['facts'][ $key ] = self::vwv_notice_expand( $key );
			}
			if ( ++$scanned >= $limit ) {
				break;
			}
		}
		$fact_progress = self::vwv_notice_cursor( 'notice_fact_cursor', $after_fact, $scanned >= $limit ? $last_fact : '' );
		if ( is_wp_error( $fact_progress ) ) {
			return $fact_progress;
		}
		$current = VWV_Admission::vwv_read();
		$notice  = is_wp_error( $current ) ? $current : self::vwv_notice_state( $current );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$after_row = $current['maintenance']['notice_row_cursor'] ?? '';
		if ( ! is_string( $after_row ) ) {
			return self::vwv_error( 'notice_state' );
		}
		ksort( $notice['rows'], SORT_STRING );
		$scanned  = 0;
		$last_row = '';
		foreach ( $notice['rows'] as $key => $row ) {
			if ( strcmp( $key, $after_row ) <= 0 ) {
				continue;
			}
			$last_row = $key;
			++$scanned;
			$fact = $notice['facts'][ $row['fact'] ];
			if ( ! $row['mailed'] && $notice['enabled'] && $fact['revision'] === $notice['revision'] && self::vwv_notice_allowed( $current, $row ) ) {
				$payload                = array(
					'notice'   => $key,
					'revision' => $fact['revision'],
				);
				$rate                   = $notice['rates'][ $row['user'] ] ?? null;
				$hour                   = intdiv( time(), HOUR_IN_SECONDS );
				$due                    = is_array( $rate ) && $rate['hour'] === $hour && $rate['count'] >= 20 ? ( $hour + 1 ) * HOUR_IN_SECONDS : 0;
				$job                    = VWV_Store::vwv_job( 'reader_notice', $payload, 'notice:' . $key, $due );
				$status                 = is_wp_error( $job ) ? $job : VWV_Jobs::vwv_status( $job, 'reader_notice', $payload );
				$result['jobs'][ $key ] = is_wp_error( $status ) ? $status : $job;
			}
			if ( $scanned >= $limit ) {
				break;
			}
		}
		$row_progress = self::vwv_notice_cursor( 'notice_row_cursor', $after_row, $scanned >= $limit ? $last_row : '' );
		if ( is_wp_error( $row_progress ) ) {
			return $row_progress;
		}
		return $result;
	}

	/**
	 * Resolves one genuine current notice for the native job executor.
	 *
	 * @since 1.0.0
	 * @param string $key Native persisted recipient receipt key.
	 * @param string $revision Exact configuration revision in the native job.
	 * @return array|WP_Error Safe current mail model or explicit quiet result.
	 */
	public static function vwv_notice_mail_payload( string $key, string $revision ) {
		if ( ! self::vwv_executor() || ! self::vwv_notice_hash( $key ) || ! self::vwv_notice_hash( $revision ) ) {
			return self::vwv_error( 'permission' );
		}
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$row = $notice['rows'][ $key ] ?? null;
		if ( ! is_array( $row ) || $row['mailed'] || ! $notice['enabled'] || $notice['revision'] !== $revision || $notice['facts'][ $row['fact'] ]['revision'] !== $revision || ! self::vwv_notice_allowed( $state, $row ) ) {
			return array( 'quiet' => true );
		}
		$account = get_userdata( $row['user'] );
		if ( ! $account || ! is_email( $account->user_email ) ) {
			return self::vwv_error( 'notice_recipient' );
		}
		$data = array(
			'quiet'     => false,
			'recipient' => $account->user_email,
			'user'      => $row['user'],
			'key'       => $key,
			'kind'      => $row['kind'],
			'time'      => $row['time'],
			'title'     => '',
			'url'       => '',
		);
		if ( 'delete' !== $row['kind'] ) {
			$public = VWV_Policy::vwv_public_record( $row['file'], $row['user'] );
			if ( is_wp_error( $public ) ) {
				return array( 'quiet' => true );
			}
			$data['title'] = $public['title'];
			$data['url']   = VWV_Delivery::vwv_url( $row['file'] );
		}
		return $data;
	}

	/**
	 * Applies the fixed recipient rate cap only within the exact native job.
	 *
	 * @since 1.0.0
	 * @param string $key Actual recipient receipt key.
	 * @param int    $job Exact native executing job ID.
	 * @param array  $payload Exact native job payload.
	 * @return true|WP_Error Reserved actual attempt or explicit safe rate hold.
	 */
	public static function vwv_notice_mail_attempt( string $key, int $job, array $payload ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'reader_notice', $job, $payload ) || ( $payload['notice'] ?? null ) !== $key ) {
			return self::vwv_error( 'permission' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $job, $payload ) {
				$notice = self::vwv_notice_state( $state );
				$row    = is_wp_error( $notice ) ? null : ( $notice['rows'][ $key ] ?? null );
				if ( ! is_array( $row ) || ! VWV_Jobs::vwv_is_executing_identity( 'reader_notice', $job, $payload ) || ! $notice['enabled'] || ( $payload['revision'] ?? null ) !== $notice['revision'] || $row['mailed'] || ! self::vwv_notice_allowed( $state, $row ) ) {
					return self::vwv_error( 'notice_changed' );
				}
				$hour = intdiv( time(), HOUR_IN_SECONDS );
				$rate = $notice['rates'][ $row['user'] ] ?? array(
					'hour'  => $hour,
					'count' => 0,
				);
				if ( $rate['hour'] !== $hour ) {
					$rate = array(
						'hour'  => $hour,
						'count' => 0,
					);
				}
				if ( $rate['count'] >= 20 ) {
					return self::vwv_error( 'notice_rate' );
				}
				++$rate['count'];
				$notice['rates'][ $row['user'] ] = $rate;
				return self::vwv_notice_save( $state, $notice, array( $row['user'] ), 'mail_attempt' );
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Acknowledges only actual transport acceptance under the exact native job.
	 *
	 * @since 1.0.0
	 * @param string $key Actual persisted recipient receipt.
	 * @param int    $job Exact native executing job ID.
	 * @param array  $payload Exact native job payload.
	 * @return true|WP_Error Actual acknowledgement or retained uncertain effect.
	 */
	public static function vwv_notice_mail_complete( string $key, int $job, array $payload ) {
		if ( ! VWV_Jobs::vwv_is_executing_identity( 'reader_notice', $job, $payload ) || ( $payload['notice'] ?? null ) !== $key ) {
			return self::vwv_error( 'permission' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $job, $payload ) {
				$notice = self::vwv_notice_state( $state );
				if ( is_wp_error( $notice ) || ! VWV_Jobs::vwv_is_executing_identity( 'reader_notice', $job, $payload ) || ! isset( $notice['rows'][ $key ] ) ) {
					return self::vwv_error( 'notice_uncertain' );
				}
				$notice['rows'][ $key ]['mailed'] = true;
				return self::vwv_notice_save( $state, $notice, array( $notice['rows'][ $key ]['user'] ), 'mail_ack' );
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Advances only one exact existing maintenance cursor with no effects.
	 *
	 * @since 1.0.0
	 * @param string $key Fixed internal maintenance cursor name.
	 * @param string $before Exact previously observed cursor.
	 * @param string $after Next bounded source position, empty wraps naturally.
	 * @return array|WP_Error Actual committed progress or a concurrent change.
	 */
	private static function vwv_notice_cursor( $key, $before, $after ) {
		return VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $key, $before, $after ) {
				if ( ( $candidate['maintenance'][ $key ] ?? '' ) !== $before ) {
					return self::vwv_error( 'notice_changed' );
				}
				$candidate['maintenance'][ $key ] = $after;
				return $candidate;
			}
		);
	}


	/**
	 * Checks only the frozen selected rule representation.
	 *
	 * @since 1.0.0
	 * @param array $rules Bounded typed rules, with native IDs and role slugs.
	 * @return bool Whether no unknown or malformed rule is present.
	 */
	private static function vwv_notice_rules( array $rules ) {
		if ( ! array_is_list( $rules ) || count( $rules ) > 20 ) {
			return false;
		}
		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || count( $rule ) !== 6 || array_diff( array_keys( $rule ), array( 'kinds', 'files', 'categories', 'users', 'roles', 'owner' ) ) || ! is_bool( $rule['owner'] ?? null ) || ! self::vwv_notice_selectors( $rule['users'] ?? null, $rule['roles'] ?? null ) || ! self::vwv_notice_selectors( $rule['files'] ?? null, array() ) || ! self::vwv_notice_selectors( $rule['categories'] ?? null, array() ) || ! is_array( $rule['kinds'] ?? null ) || ! array_is_list( $rule['kinds'] ) || ! $rule['kinds'] || count( $rule['kinds'] ) > 5 ) {
				return false;
			}
			foreach ( $rule['kinds'] as $kind ) {
				if ( ! in_array( $kind, array( 'assignment', 'upload', 'edit', 'delete', 'download' ), true ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Reads or saves the sole real manager-owned event configuration.
	 *
	 * @since 1.0.0
	 * @param array|null  $configuration Optional. Validated enabled/rules, null reads.
	 * @param string|null $expected_revision Optional. Exact revision plus current browser session fence.
	 * @return array|WP_Error Current typed configuration or explicit denied state.
	 */
	public static function vwv_notice_configure( ?array $configuration = null, $expected_revision = null ) {
		if ( get_current_user_id() < 1 || ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( null === $configuration ) {
			$state  = VWV_Admission::vwv_read();
			$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
			return is_wp_error( $notice ) ? $notice : array_intersect_key( $notice, array_flip( array( 'enabled', 'rules', 'revision' ) ) );
		}
		if ( ( null !== $expected_revision && ( ! self::vwv_notice_hash( $expected_revision ) || '' === wp_get_session_token() ) ) || count( $configuration ) !== 2 || ! is_bool( $configuration['enabled'] ?? null ) || ! is_array( $configuration['rules'] ?? null ) || ! self::vwv_notice_rules( $configuration['rules'] ) ) {
			return self::vwv_error( 'notice_configuration' );
		}
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $configuration, $actor, $session, $expected_revision ) {
				$notice = self::vwv_notice_state( $state );
				if ( is_wp_error( $notice ) || get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) ) {
					return self::vwv_error( 'permission' );
				}
				if ( null !== $expected_revision && ( $notice['revision'] !== $expected_revision || '' === $session || wp_get_session_token() !== $session ) ) {
					return self::vwv_error( 'notice_changed' );
				}
				$notice['enabled']  = $configuration['enabled'];
				$notice['rules']    = $configuration['rules'];
				$notice['revision'] = hash( 'sha256', maybe_serialize( $configuration ) );
				return self::vwv_notice_save( $state, $notice, array(), 'configure' );
			}
		);
		return is_wp_error( $result ) ? $result : array_intersect_key( $result['workflows']['notices'], array_flip( array( 'enabled', 'rules', 'revision' ) ) );
	}

	/**
	 * Prunes only provably terminal receipts under the existing retention choice.
	 *
	 * Pending/uncertain effects and erasure suppression floors are never evicted.
	 * Native job identity remains the effect receipt even after a terminal row.
	 *
	 * @since 1.0.0
	 * @param int $limit Optional. Maximum 100 receipts, default 25.
	 * @return array|WP_Error Actual removed keys or retained-state failure.
	 */
	public static function vwv_prune_notices( int $limit = 25 ) {
		if ( ! self::vwv_executor() || $limit < 1 || $limit > 100 ) {
			return self::vwv_error( 'permission' );
		}
		$settings = VWV_Store::vwv_settings();
		$days     = $settings['retention_days'] ?? null;
		if ( ! is_int( $days ) || $days < 0 ) {
			return self::vwv_error( 'notice_state' );
		}
		if ( 0 === $days ) {
			return array();
		}
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$cutoff = time() - $days * DAY_IN_SECONDS;
		$remove = array();
		foreach ( $notice['rows'] as $key => $row ) {
			$fact = $notice['facts'][ $row['fact'] ];
			if ( $row['time'] >= $cutoff || ! $fact['done'] || ! $fact['confirmed'] ) {
				continue;
			}
			$job    = $state['jobs'][ hash( 'sha256', 'reader_notice:notice:' . $key ) ] ?? null;
			$quiet  = null === $job && ( ! $notice['enabled'] || $fact['revision'] !== $notice['revision'] );
			$status = is_int( $job ) ? VWV_Jobs::vwv_status(
				$job,
				'reader_notice',
				array(
					'notice'   => $key,
					'revision' => $fact['revision'],
				)
			) : null;
			if ( $quiet || ( is_array( $status ) && 'complete' === $status['status'] ) ) {
				$remove[ $key ] = $row;
			}
			if ( count( $remove ) >= $limit ) {
				break;
			}
		}
		$result = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $remove, $cutoff, $limit ) {
				$notice = self::vwv_notice_state( $candidate );
				if ( is_wp_error( $notice ) ) {
					return $notice;
				}
				$subjects = array();
				foreach ( $remove as $key => $row ) {
					if ( ( $notice['rows'][ $key ] ?? null ) !== $row ) {
						return self::vwv_error( 'notice_changed' );
					}
					$subjects[] = $row['user'];
					unset( $notice['rows'][ $key ] );
				}
				$pruned_facts = 0;
				foreach ( $notice['facts'] as $key => $fact ) {
					$has_rows = array_filter(
						$notice['rows'],
						static function ( $row ) use ( $key ) {
							return $row['fact'] === $key;
						}
					);
					$upstream = true;
					if ( in_array( $fact['kind'], array( 'upload', 'edit' ), true ) && self::vwv_notice_hash( $fact['operation'] ) ) {
						$record   = VWV_Store::vwv_record( $fact['file'] );
						$receipt  = is_wp_error( $record ) ? null : ( $record['integration']['notices']['operations'][ $fact['operation'] ] ?? null );
						$upstream = is_array( $receipt ) && true === ( $receipt['ack'] ?? null ) && VWV_Store::vwv_notice_receipt( $fact['file'], $receipt );
					}
					if ( $pruned_facts < $limit && $upstream && $fact['done'] && $fact['confirmed'] && $fact['time'] < $cutoff && ! $has_rows ) {
						unset( $notice['facts'][ $key ] );
						++$pruned_facts;
					}
				}
				return self::vwv_notice_save( $candidate, $notice, array_values( array_unique( $subjects ) ), 'prune' );
			}
		);
		return is_wp_error( $result ) ? $result : array_keys( $remove );
	}

	/**
	 * Reads actual notice setup without granting configuration or mail authority.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe actual manager setup snapshot.
	 */
	public static function vwv_notice_setup() {
		if ( get_current_user_id() < 1 || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return self::vwv_error( 'permission' );
		}
		$state  = VWV_Admission::vwv_read();
		$notice = is_wp_error( $state ) ? $state : self::vwv_notice_state( $state );
		if ( is_wp_error( $notice ) ) {
			return $notice;
		}
		$privacy = self::vwv_notice_privacy( $state, array(), 'settings' );
		$capture = self::$vwv_notice_active && false !== has_action( 'pre_post_update', array( __CLASS__, 'vwv_notice_pre_edit' ) ) && false !== has_action( 'post_updated', array( __CLASS__, 'vwv_notice_post_edit' ) ) && false !== has_action( 'before_delete_post', array( __CLASS__, 'vwv_notice_pre_delete' ) ) && false !== has_action( 'after_delete_post', array( __CLASS__, 'vwv_notice_post_delete' ) );
		return array(
			'enabled' => $notice['enabled'],
			'capture' => $capture,
			'privacy' => ! is_wp_error( $privacy ),
			'reason'  => is_wp_error( $privacy ) ? $privacy->get_error_message() : '',
		);
	}
	/**
	 * Copies only bounded scalar arrays without retaining caller references.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate value.
	 * @param bool  $valid Whether every value is plain and bounded.
	 * @param int   $nodes Number of visited values.
	 * @param int   $depth Current nesting depth.
	 * @return mixed Independent plain value, or null on failure.
	 */
	private static function vwv_gate_copy( $value, &$valid, &$nodes, $depth = 0 ) {
		++$nodes;
		if ( $depth > 16 || $nodes > 100000 || is_object( $value ) || is_resource( $value ) || ( is_float( $value ) && ! is_finite( $value ) ) || ( is_string( $value ) && 1 !== preg_match( '//u', $value ) ) ) {
			$valid = false;
			return null;
		}
		if ( ! is_array( $value ) ) {
			return $value;
		}
		$copy = array();
		foreach ( $value as $key => $item ) {
			if ( is_string( $key ) && 1 !== preg_match( '//u', $key ) ) {
				$valid = false;
				return null;
			}
			$copy[ $key ] = self::vwv_gate_copy( $item, $valid, $nodes, $depth + 1 );
			if ( ! $valid ) {
				return null;
			}
		}
		return $copy;
	}

	/**
	 * Preserves ordinary errors while avoiding hooks in candidate scope failures.
	 *
	 * @since 1.0.0
	 * @param string $code Existing workflow error suffix.
	 * @return WP_Error Existing public error or empty private failure.
	 */
	private static function vwv_gate_scope_error( $code ) {
		return null === self::$vwv_gate_context ? self::vwv_error( $code ) : new WP_Error();
	}

	/**
	 * Applies the original proof/session/email checks to a current scope.
	 *
	 * @since 1.0.0
	 * @param array       $config Current recomputed scope.
	 * @param mixed       $proof Current persisted proof.
	 * @param string      $kind Existing gate kind.
	 * @param int         $user Exact subject.
	 * @param string      $session Observed native session digest.
	 * @param string|null $email Observed current account email, if needed.
	 * @return bool Whether the existing proof is current.
	 */
	private static function vwv_gate_proof( array $config, $proof, $kind, $user, $session, $email ) {
		if ( 'factor' === $kind && ( ( defined( 'WP_CLI' ) && WP_CLI ) || '' === $session || ! is_array( $proof ) || ! is_string( $proof['session'] ?? null ) || ! hash_equals( $proof['session'], $session ) ) ) {
			return false;
		}
		if ( is_array( $proof ) && $user && '' !== ( $proof['email'] ?? '' ) && $email !== $proof['email'] ) {
			return false;
		}
		return is_array( $proof ) && is_int( $proof['expires'] ?? null ) && $proof['expires'] > time() && is_string( $proof['fingerprint'] ?? null ) && hash_equals( $config['fingerprint'], $proof['fingerprint'] );
	}

	/**
	 * Observes native identity, Policy scope and real Forms proof outside retries.
	 *
	 * @since 1.0.0
	 * @param string $kind Terms, factor or form.
	 * @param int    $file Exact protected file.
	 * @param int    $user Actual current native user, including guest zero.
	 * @param string $required Existing requirement ID.
	 * @param string $grant Existing server-validated grant ID or empty string.
	 * @return object|WP_Error Opaque native observation, never permission.
	 */
	public static function vwv_prepare_gate( $kind, $file, $user, $required, $grant ) {
		if ( ! isset( $_COOKIE ) || ! is_array( $_COOKIE ) || ! in_array( $kind, array( 'terms', 'factor', 'form' ), true ) || count( self::$vwv_gate_prepared ) >= 16 ) {
			return self::vwv_error( 'gate_preparation' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return self::vwv_error( 'gate_identity' );
		}
		$entry = self::vwv_prepare_gate_entry( $state, $kind, $file, $user, $required, $grant );
		if ( is_wp_error( $entry ) ) {
			return $entry;
		}
		$object = new stdClass();
		self::$vwv_gate_prepared[ spl_object_id( $object ) ] = array( 'object' => $object ) + $entry;
		return $object;
	}

	/**
	 * Collects the native facts shared by the original and transfer verifiers.
	 *
	 * @since 1.0.0
	 * @param array  $state Original outside Admission snapshot.
	 * @param string $kind Original workflow kind.
	 * @param int    $file Actual protected file.
	 * @param int    $user Actual current actor.
	 * @param string $required Exact scoped requirement.
	 * @param string $grant Original scoped grant or empty string.
	 * @param bool   $transfer Whether Policy will supply the exact effective requirements.
	 * @return array|WP_Error Observed native inputs or denial.
	 */
	private static function vwv_prepare_gate_entry( array $state, $kind, $file, $user, $required, $grant, bool $transfer = false ) {
		$native = $GLOBALS['current_user'] ?? null;
		if ( ! isset( $_COOKIE ) || ! is_array( $_COOKIE ) || ! ( $native instanceof WP_User ) || ! is_int( $user ) || $user < 0 || get_current_user_id() !== $user || $native->ID !== $user || ! ( $native->data instanceof stdClass ) || 'stdClass' !== get_class( $native->data ) ) {
			return self::vwv_error( 'gate_identity' );
		}
		$data_id_present = property_exists( $native->data, 'ID' );
		$data_id         = $data_id_present ? $native->data->ID : null;
		$email_present   = property_exists( $native->data, 'user_email' );
		$native_email    = $email_present ? $native->data->user_email : null;
		if ( ( $user && ! $data_id_present ) || ( $data_id_present && ( ( ! is_int( $data_id ) && ( ! is_string( $data_id ) || ! ctype_digit( $data_id ) ) ) || (int) $data_id !== $user ) ) || ( $email_present && ! is_string( $native_email ) ) ) {
			return self::vwv_error( 'gate_identity' );
		}
		$config = self::vwv_scope( $state, $kind, $file, $user, $required, $grant );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		$defined = defined( 'LOGGED_IN_COOKIE' );
		$name    = $defined ? LOGGED_IN_COOKIE : '';
		$present = $defined && array_key_exists( $name, $_COOKIE );
		$cookie  = null;
		if ( $present ) {
			if ( ! is_string( $_COOKIE[ $name ] ) ) {
				return self::vwv_error( 'gate_identity' );
			}
			$encoded = filter_var( wp_unslash( $_COOKIE[ $name ] ), FILTER_SANITIZE_ENCODED );
			$cookie  = wp_slash( rawurldecode( $encoded ) );
			if ( $_COOKIE[ $name ] !== $cookie ) {
				return self::vwv_error( 'gate_identity' );
			}
		}
		$session = wp_get_session_token();
		$account = $user ? get_userdata( $user ) : null;
		$email   = $account ? $account->user_email : '';
		if ( ( $present && ! is_string( $cookie ) ) || ! is_string( $session ) || ( $user && ( ! $present || '' === $cookie || '' === $session || ! $account || ! is_string( $email ) || ( $native->data->user_email ?? null ) !== $email ) ) ) {
			return self::vwv_error( 'gate_identity' );
		}
		$valid        = true;
		$nodes        = 0;
		$policies     = $transfer ? null : self::vwv_gate_copy( $state['policies'] ?? null, $valid, $nodes );
		$required_map = VWV_Policy::vwv_requirements( $state, $file, $kind );
		$fingerprint  = VWV_Policy::vwv_gate_fingerprint( $state, $file, $kind );
		if ( ! $valid || ( ! $transfer && ! is_array( $policies ) ) || is_wp_error( $required_map ) || ! is_array( $required_map ) || is_wp_error( $fingerprint ) || ! is_string( $fingerprint ) || ! preg_match( '/^[a-f0-9]{64}$/D', $fingerprint ) ) {
			return self::vwv_error( 'gate_policy' );
		}
		$native_form = null;
		$deadline    = time() + 30;
		if ( 'form' === $kind && 'native_form' === ( $config['source'] ?? 'email' ) ) {
			$key   = self::vwv_key( $kind, $file, $user, $required, $grant );
			$proof = $state['workflows']['proofs'][ $key ] ?? null;
			if ( ! is_array( $proof ) || ! self::vwv_form_gate_state( $state, $file, $user, $required, $grant ) ) {
				return self::vwv_error( 'gate_native_form' );
			}
			$native_form = self::vwv_gate_native_snapshot( $state, $proof, $file, $required, $grant );
			if ( null === $native_form ) {
				return self::vwv_error( 'gate_native_form' );
			}
			$deadline = min( $deadline, $native_form['expires'] );
		}
		return array(
			'scope'            => array( $kind, $file, $user, $required, $grant ),
			'native'           => $native,
			'data'             => $native->data,
			'data_id_present'  => $data_id_present,
			'data_id'          => $data_id,
			'email_present'    => $email_present,
			'native_email'     => $native_email,
			'email'            => $email,
			'cookie_defined'   => $defined,
			'cookie_name'      => $name,
			'cookie_present'   => $present,
			'cookie'           => $cookie,
			'session'          => '' !== $session ? hash( 'sha256', $session ) : '',
			'policies_present' => array_key_exists( 'policies', $state ),
			'policies'         => $policies,
			'requirements'     => $required_map,
			'fingerprint'      => $fingerprint,
			'deadline'         => $deadline,
			'native_form'      => $native_form,
		);
	}

	/**
	 * Checks native observations without getters, hooks or session derivation.
	 *
	 * @since 1.0.0
	 * @param array $prepared Private prepared observation.
	 * @param int   $user Actual subject.
	 * @return bool Whether native identity and cookie observations still match.
	 */
	private static function vwv_gate_identity( array $prepared, $user ) {
		$native = $GLOBALS['current_user'] ?? null;
		if ( ! isset( $_COOKIE ) || ! is_array( $_COOKIE ) || ! ( $native instanceof WP_User ) || $native !== $prepared['native'] || $native->ID !== $user || $native->data !== $prepared['data'] || property_exists( $native->data, 'ID' ) !== $prepared['data_id_present'] || ( $native->data->ID ?? null ) !== $prepared['data_id'] || property_exists( $native->data, 'user_email' ) !== $prepared['email_present'] || ( $native->data->user_email ?? null ) !== $prepared['native_email'] || defined( 'LOGGED_IN_COOKIE' ) !== $prepared['cookie_defined'] ) {
			return false;
		}
		$present = $prepared['cookie_defined'] && array_key_exists( $prepared['cookie_name'], $_COOKIE );
		return $present === $prepared['cookie_present'] && ( ! $present || ( is_string( $_COOKIE[ $prepared['cookie_name'] ] ) && $prepared['cookie'] === $_COOKIE[ $prepared['cookie_name'] ] ) );
	}

	/**
	 * Holds workflow observations for one controlled transfer.
	 *
	 * Policy supplies only subjects derived from sealed transfer contexts and
	 * effective rules. The same handle covers all held package targets.
	 *
	 * @since 1.0.0
	 * @param array    $state Current outside Admission snapshot.
	 * @param array    $targets Distinct effective workflow subjects.
	 * @param callable $consume Original transfer reservation.
	 * @return mixed Original reservation result.
	 */
	public static function vwv_with_transfer_gates( array $state, array $targets, callable $consume ) {
		$object  = new stdClass();
		$key     = spl_object_id( $object );
		$entries = array();
		foreach ( $targets as list( $kind, $file, $user, $required, $grant ) ) {
			$entry = self::vwv_prepare_gate_entry( $state, $kind, $file, $user, $required, $grant, true );
			if ( ! is_wp_error( $entry ) ) {
				$entries[ self::vwv_key( $kind, $file, $user, $required, $grant ) ] = $entry;
			}
		}
		self::$vwv_transfer_gates[ $key ] = array(
			'object'  => $object,
			'entries' => $entries,
		);
		try {
			return $consume( $object );
		} finally {
			unset( self::$vwv_transfer_gates[ $key ] );
		}
	}

	/**
	 * Validates one prepared scope against the original transfer candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Original Admission CAS candidate.
	 * @param string $kind Existing gate kind.
	 * @param int    $file Actual protected file.
	 * @param int    $user Actual current user.
	 * @param string $required Exact scoped requirement.
	 * @param string $grant Original grant or empty string.
	 * @param array  $requirements Current effective requirements for this kind.
	 * @param object $gates Exact transfer-owned observation.
	 * @return bool Whether the current proof meets the requirement.
	 */
	public static function vwv_verified_transfer_gate_state( array $state, $kind, $file, $user, $required, $grant, array $requirements, object $gates ): bool {
		$group    = self::$vwv_transfer_gates[ spl_object_id( $gates ) ] ?? null;
		$key      = self::vwv_key( $kind, $file, $user, $required, $grant );
		$prepared = $group['entries'][ $key ] ?? null;
		return ( $group['object'] ?? null ) === $gates && is_array( $prepared ) && $requirements === $prepared['requirements']
			&& self::vwv_verified_gate_entry( $state, $kind, $file, $user, $required, $grant, $prepared );
	}

	/**
	 * Reads the current proof and exact native dependencies without callbacks.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual Admission candidate.
	 * @param string $kind Existing terms, factor or form kind.
	 * @param int    $file Exact file.
	 * @param int    $user Actual native subject.
	 * @param string $required Exact requirement ID.
	 * @param string $grant Original validated grant ID or empty string.
	 * @param object $observation Exact private native observation.
	 * @return bool Whether the current proof satisfies this existing gate.
	 */
	public static function vwv_verified_gate_state( array $state, $kind, $file, $user, $required, $grant, object $observation ) {
		$valid    = true;
		$nodes    = 0;
		$policies = self::vwv_gate_copy( $state['policies'] ?? null, $valid, $nodes );
		$prepared = self::$vwv_gate_prepared[ spl_object_id( $observation ) ] ?? null;
		if ( ! $valid || ! is_array( $prepared ) || $prepared['object'] !== $observation || array_key_exists( 'policies', $state ) !== $prepared['policies_present'] || $policies !== $prepared['policies'] ) {
			return false;
		}
		return self::vwv_verified_gate_entry( $state, $kind, $file, $user, $required, $grant, $prepared );
	}

	/**
	 * Validates an exact current workflow proof with prepared native facts.
	 *
	 * @since 1.0.0
	 * @param array  $state Original Admission candidate.
	 * @param string $kind Existing workflow kind.
	 * @param int    $file Actual protected file.
	 * @param int    $user Actual current user.
	 * @param string $required Exact scoped requirement.
	 * @param string $grant Original grant or empty string.
	 * @param array  $prepared Previously observed native facts.
	 * @return bool Whether the exact current proof qualifies.
	 */
	private static function vwv_verified_gate_entry( array $state, $kind, $file, $user, $required, $grant, array $prepared ): bool {
		if ( array( $kind, $file, $user, $required, $grant ) !== $prepared['scope'] || $prepared['deadline'] <= time() || ! self::vwv_gate_identity( $prepared, $user ) || 1 !== ( $state['schema'] ?? null ) ) {
			return false;
		}
		$workflows = $state['workflows'] ?? null;
		if ( ! is_array( $workflows ) || ! is_array( $workflows['requirements'] ?? null ) || ! is_array( $workflows['requirements'][ $file ] ?? null ) || ! is_array( $workflows['requirements'][ $file ][ $kind ] ?? null ) || ! is_array( $workflows['proofs'] ?? null ) || ! is_array( $state['grants'] ?? null ) || ( array_key_exists( 'factors', $workflows ) && ! is_array( $workflows['factors'] ) ) ) {
			return false;
		}
		$key   = self::vwv_key( $kind, $file, $user, $required, $grant );
		$proof = $workflows['proofs'][ $key ] ?? null;
		$valid = true;
		$nodes = 0;
		self::vwv_gate_copy( array( $workflows['requirements'][ $file ][ $kind ][ $required ] ?? null, $proof, $workflows['factors'][ $user ] ?? null, '' !== $grant ? ( $state['grants'][ $grant ] ?? null ) : null ), $valid, $nodes );
		if ( ! $valid || ! is_array( $proof ) || ( $proof['kind'] ?? null ) !== $kind || ( $proof['file'] ?? null ) !== $file || ( $proof['user'] ?? null ) !== $user || ( $proof['required'] ?? null ) !== $required || ( $proof['grant'] ?? null ) !== $grant || ! is_int( $proof['accepted'] ?? null ) || $proof['accepted'] < 0 || $proof['accepted'] > time() ) {
			return false;
		}
		$native_form = 'form' === $kind && 'native_form' === ( $workflows['requirements'][ $file ][ $kind ][ $required ]['source'] ?? 'email' );
		if ( $native_form ) {
			$snapshot = self::vwv_gate_native_snapshot( $state, $proof, $file, $required, $grant );
			if ( ! is_array( $prepared['native_form'] ?? null ) || null === $snapshot || $snapshot !== $prepared['native_form'] || $snapshot['expires'] <= time() ) {
				return false;
			}
		} elseif ( null !== ( $prepared['native_form'] ?? null ) || isset( $proof['native'] ) ) {
			return false;
		}
		$previous               = self::$vwv_gate_context;
		self::$vwv_gate_context = $prepared;
		try {
			$config = self::vwv_scope( $state, $kind, $file, $user, $required, $grant );
			return ! ( $config instanceof WP_Error ) && self::vwv_gate_proof( $config, $proof, $kind, $user, $prepared['session'], $user ? strtolower( $prepared['email'] ) : null );
		} finally {
			self::$vwv_gate_context = $previous;
		}
	}

	/**
	 * Releases only the exact request-owned native observation.
	 *
	 * @since 1.0.0
	 * @param object $observation Existing native observation.
	 * @return void
	 */
	public static function vwv_gate_forget( object $observation ) {
		$key = spl_object_id( $observation );
		if ( ( self::$vwv_gate_prepared[ $key ]['object'] ?? null ) === $observation ) {
			unset( self::$vwv_gate_prepared[ $key ] );
		}
	}
	/**
	 * Selects only the original bounded possible digest event window.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual supplied Admission state.
	 * @param string $id Original subscription identifier.
	 * @return array|null Detached selection, or unsupported current data.
	 */
	private static function vwv_digest_selection( array $state, string $id ): ?array {
		$workflows = $state['workflows'] ?? array();
		if ( ! is_array( $workflows ) || ! is_array( $workflows['subscriptions'] ?? array() ) || ! is_array( $workflows['events'] ?? array() ) ) {
			return null;
		}
		$sub      = $workflows['subscriptions'][ $id ] ?? null;
		$sequence = array( array_key_exists( 'sequence', $workflows ), $workflows['sequence'] ?? null );
		$events   = array();
		if ( is_array( $sub ) && 'active' === ( $sub['status'] ?? null ) && ! isset( $sub['digest'] ) ) {
			if ( ! is_int( $sub['next_due'] ?? null ) || ! is_int( $sub['cursor'] ?? null ) || $sub['cursor'] < 0 || ! is_int( $sub['user'] ?? null ) || $sub['user'] < 1 || ! in_array( $sub['kind'] ?? null, array( 'file', 'category' ), true ) || ! is_int( $sub['target'] ?? null ) || $sub['target'] < 1 || ! in_array( $sub['frequency'] ?? null, array( 'daily', 'weekly' ), true ) ) {
				return null;
			}
			if ( $sub['next_due'] <= time() ) {
				foreach ( $workflows['events'] ?? array() as $key => $event ) {
					if ( ! is_array( $event ) || ! is_int( $event['sequence'] ?? null ) || $event['sequence'] < 1 || ! is_int( $event['file'] ?? null ) || $event['file'] < 1 ) {
						return null;
					}
					if ( $event['sequence'] <= $sub['cursor'] ) {
						continue;
					}
					$events[ $key ] = $event;
					if ( count( $events ) >= 200 ) {
						break;
					}
				}
			}
		}
		$valid = true;
		$nodes = 0;
		$copy  = self::vwv_gate_copy(
			array(
				'subscription' => $sub,
				'sequence'     => $sequence,
				'events'       => $events,
			),
			$valid,
			$nodes
		);
		return $valid ? $copy : null;
	}

	/**
	 * Prepares exact existing sources and native entitlement targets outside CAS.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual freshly read Admission state.
	 * @param string $id Subscription identifier.
	 * @return array|WP_Error Prepared bounded selection or safe error.
	 */
	private static function vwv_digest_prepare( array $state, string $id ) {
		$selection = self::vwv_digest_selection( $state, $id );
		if ( null === $selection ) {
			return self::vwv_digest_observation_error();
		}
		$records = array();
		$targets = array();
		foreach ( $selection['events'] as $event ) {
			$file = $event['file'];
			if ( 'file' === $selection['subscription']['kind'] && $file !== $selection['subscription']['target'] ) {
				continue;
			}
			if ( array_key_exists( $file, $records ) ) {
				continue;
			}
			$record = VWV_Store::vwv_record( $file );
			if ( $record instanceof WP_Error ) {
				$records[ $file ] = null;
				continue;
			}
			if ( ! is_array( $record ) || ! self::vwv_digest_immutable( $record ) ) {
				return self::vwv_digest_observation_error();
			}
			$records[ $file ] = $record;
			$targets[]        = array(
				'file' => $file,
				'user' => $selection['subscription']['user'],
			);
		}
		return array(
			'selection' => $selection,
			'records'   => $records,
			'targets'   => $targets,
		);
	}

	/**
	 * Rejects a changed or resurrected event source before original selection.
	 *
	 * @since 1.0.0
	 * @param array $records Exact prepared current records, with null for absence.
	 * @return bool Whether all bounded native current records remain exact.
	 */
	private static function vwv_digest_records_current( array $records ): bool {
		foreach ( $records as $file => $expected ) {
			$current = VWV_Store::vwv_record( $file );
			if ( $current instanceof WP_Error ) {
				if ( null !== $expected ) {
					return false;
				}
			} elseif ( ! self::vwv_digest_immutable( $current ) || $current !== $expected ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Checks only selected record trees without imposing global size limits.
	 *
	 * @since 1.0.0
	 * @param mixed $value Exact selected native record.
	 * @return bool Whether the value contains no mutable aliases or objects.
	 */
	private static function vwv_digest_immutable( $value ): bool {
		$pending = array( $value );
		while ( $pending ) {
			$item = array_pop( $pending );
			if ( is_array( $item ) ) {
				foreach ( array_keys( $item ) as $key ) {
					if ( null !== ReflectionReference::fromArrayElement( $item, $key ) ) {
						return false;
					}
					$pending[] = $item[ $key ];
				}
			} elseif ( ! is_null( $item ) && ! is_bool( $item ) && ! is_int( $item ) && ! is_string( $item ) && ( ! is_float( $item ) || ! is_finite( $item ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Returns a fixed candidate error without translation or error hooks.
	 *
	 * @since 1.0.0
	 * @return WP_Error A stale or unsupported preparation error.
	 */
	private static function vwv_digest_observation_error(): WP_Error {
		$error         = new WP_Error();
		$error->errors = array( 'vwv_workflow_entitlement_selection' => array( '' ) );
		return $error;
	}
	/**
	 * Installs exact native-form proofs after all real publication/grant checks.
	 *
	 * @since 1.0.0
	 * @param array  $state Admission candidate.
	 * @param string $receipt Existing Forms receipt.
	 * @param string $claim Existing durable effect identity.
	 * @param string $proof Opaque current native completion handle.
	 * @return array|WP_Error
	 */
	public static function vwv_form_complete_state( array $state, $receipt, $claim, $proof ) {
		if ( ! class_exists( 'VWV_Forms' ) ) {
			return self::vwv_error( 'native_form' );
		}
		$next = VWV_Forms::vwv_finalize_state( $state, $receipt, $claim, $proof );
		if ( is_wp_error( $next ) ) {
			return $next;
		}
		$row = $next['forms']['receipts'][ $receipt ];
		foreach ( $row['effect']['links'] as $link ) {
			if ( '' === $link['required'] ) {
				continue;
			}
			$config = self::vwv_scope( $next, 'form', $link['file'], $row['user'], $link['required'], $link['grant'] );
			if ( is_wp_error( $config ) || 'native_form' !== ( $config['source'] ?? 'email' ) ) {
				return self::vwv_error( 'native_form' );
			}
			$subject   = array(
				'kind'     => 'form',
				'file'     => $link['file'],
				'user'     => $row['user'],
				'required' => $link['required'],
				'grant'    => $link['grant'],
			);
			$next      = self::vwv_prove( $next, $subject, $config, '' );
			$key       = self::vwv_key( 'form', $link['file'], $row['user'], $link['required'], $link['grant'] );
			$grant_row = $next['grants'][ $link['grant'] ];
			$stable    = array_intersect_key( $grant_row, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
			$next['workflows']['proofs'][ $key ]['native'] = array(
				'receipt'           => $receipt,
				'effect'            => $claim,
				'revision'          => $row['revision'],
				'grant_fingerprint' => hash( 'sha256', wp_json_encode( $stable ) ),
			);
		}
		return $next;
	}


	/**
	 * Checks a native-form gate against the exact supplied Admission candidate.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission candidate.
	 * @param int    $file Exact protected file.
	 * @param int    $user Actual subject.
	 * @param string $required Canonical native-form requirement.
	 * @param string $grant Exact scoped grant.
	 * @return bool
	 */
	public static function vwv_form_gate_state( array $state, $file, $user, $required, $grant ) {
		$config = self::vwv_scope( $state, 'form', $file, $user, $required, $grant );
		if ( is_wp_error( $config ) || 'native_form' !== ( $config['source'] ?? 'email' ) || ! class_exists( 'VWV_Forms' ) ) {
			return false;
		}
		$key   = self::vwv_key( 'form', $file, $user, $required, $grant );
		$proof = $state['workflows']['proofs'][ $key ] ?? null;
		return is_array( $proof ) && is_int( $proof['expires'] ?? null ) && $proof['expires'] > time() && is_string( $proof['fingerprint'] ?? null ) && hash_equals( $config['fingerprint'], $proof['fingerprint'] ) && VWV_Forms::vwv_native_proof( $state, $proof, $file, $user, $required, $grant );
	}
	/**
	 * Copy a native-proof dependency without mutable aliases or a new state limit.
	 *
	 * @since 1.0.0
	 * @param mixed $value Dependency value.
	 * @param bool  $valid Whether every visited value is immutable.
	 * @return mixed Independent value, or null for an unsupported tree.
	 */
	private static function vwv_gate_native_copy( $value, bool &$valid ) {
		$valid = true;
		$stack = array( $value );
		while ( $stack ) {
			$node = array_pop( $stack );
			if ( is_array( $node ) ) {
				foreach ( $node as $key => $item ) {
					if ( null !== ReflectionReference::fromArrayElement( $node, $key ) ) {
						$valid = false;
						return null;
					}
					$stack[] = $item;
				}
			} elseif ( is_object( $node ) || is_resource( $node ) || ( is_float( $node ) && ! is_finite( $node ) ) ) {
				$valid = false;
				return null;
			}
		}
		return $value;
	}

	/**
	 * Project only the state inputs of an already observed native Forms proof.
	 *
	 * This method does not certify a receipt or call Forms. Only the existing
	 * private observation can attest that real native verification succeeded.
	 *
	 * @since 1.0.0
	 * @param array  $state Current supplied Admission candidate.
	 * @param array  $proof Exact Workflow proof.
	 * @param int    $file Protected target.
	 * @param string $required Required native-form identifier.
	 * @param string $grant Output grant identifier, or the account-only empty value.
	 * @return array|null Immutable projection and actual hard expiry, or null.
	 */
	private static function vwv_gate_native_snapshot( array $state, array $proof, int $file, string $required, string $grant ): ?array {
		if ( ! is_array( $state['forms'] ?? null ) || ! is_array( $state['forms']['receipts'] ?? null ) || ! is_array( $proof['native'] ?? null ) || ! is_string( $proof['native']['receipt'] ?? null ) || ! is_int( $proof['expires'] ?? null ) || ( array_key_exists( 'reports', $state ) && ! is_array( $state['reports'] ) ) ) {
			return null;
		}
		$row = $state['forms']['receipts'][ $proof['native']['receipt'] ] ?? null;
		if ( ! is_array( $row ) || ! is_int( $row['file'] ?? null ) || ! is_string( $row['grant'] ?? null ) || ! is_array( $row['targets'] ?? null ) || ! array_is_list( $row['targets'] ) || count( $row['targets'] ) > 100 || ! is_array( $state['workflows']['requirements'] ?? null ) || ! is_array( $state['grants'] ?? null ) ) {
			return null;
		}
		$definitions = array();
		$targets     = $row['targets'];
		$targets[]   = array(
			'file'     => $file,
			'required' => $required,
		);
		foreach ( $targets as $target ) {
			if ( ! is_array( $target ) || ! is_int( $target['file'] ?? null ) || $target['file'] < 1 || ! is_string( $target['required'] ?? null ) || ! self::vwv_identifier( $target['required'] ) || ! is_array( $state['workflows']['requirements'][ $target['file'] ] ?? null ) || ! is_array( $state['workflows']['requirements'][ $target['file'] ]['form'] ?? null ) ) {
				return null;
			}
			$map = $state['workflows']['requirements'][ $target['file'] ]['form'];
			$definitions[ $target['file'] . ':' . $target['required'] ] = array(
				'present' => array_key_exists( $target['required'], $map ),
				'value'   => $map[ $target['required'] ] ?? null,
			);
		}
		$ids = array();
		if ( $row['file'] > 0 && '' !== $row['grant'] ) {
			$ids[] = $row['grant'];
		}
		if ( '' !== $grant && ! in_array( $grant, $ids, true ) ) {
			$ids[] = $grant;
		}
		$grants  = array();
		$expires = $proof['expires'];
		foreach ( $ids as $id ) {
			$data = $state['grants'][ $id ] ?? null;
			if ( ! is_array( $data ) || ! is_int( $data['expires'] ?? null ) ) {
				return null;
			}
			$grants[ $id ] = array_intersect_key( $data, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
			if ( $data['expires'] > 0 ) {
				$expires = min( $expires, $data['expires'] );
			}
		}
		$reports = $state['reports'] ?? array();
		$values  = array(
			'forms'           => $state['forms'],
			'privacy_present' => array_key_exists( 'privacy_work', $reports ),
			'privacy_work'    => $reports['privacy_work'] ?? null,
			'proof'           => $proof,
			'definitions'     => $definitions,
			'grants'          => $grants,
			'expires'         => $expires,
		);
		$valid   = true;
		$copy    = self::vwv_gate_native_copy( $values, $valid );
		return $valid ? $copy : null;
	}
	/**
	 * Projects current native mail subjects for private template composition.
	 *
	 * @since 1.0.0
	 * @param string $type Existing workflow mail operation.
	 * @param array  $payload Original native job payload.
	 * @param array  $current Exact freshly prepared mail model.
	 * @return array|WP_Error Private recipient and ordered file parts.
	 */
	public static function vwv_template_mail_subject( string $type, array $payload, array $current ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$row = null;
		if ( 'workflow_email' === $type ) {
			if ( array_diff( array_keys( $payload ), array( 'challenge', 'resend' ) ) || ! is_string( $payload['challenge'] ?? null ) || ! is_int( $payload['resend'] ?? null ) ) {
				return self::vwv_error( 'template_mail' );
			}
			$fresh = self::vwv_mail_payload( $payload['challenge'] ?? null, $payload['resend'] ?? null );
			$row   = $state['workflows']['challenges'][ $payload['challenge'] ?? '' ] ?? null;
		} elseif ( in_array( $type, array( 'subscription_confirm', 'reader_digest' ), true ) ) {
			$keys = 'reader_digest' === $type ? array( 'subscription', 'revision', 'operation' ) : array( 'subscription', 'revision' );
			if ( array_diff( array_keys( $payload ), $keys ) || ! is_string( $payload['subscription'] ?? null ) || ! is_string( $payload['revision'] ?? null ) || ( 'reader_digest' === $type && ! is_string( $payload['operation'] ?? null ) ) ) {
				return self::vwv_error( 'template_mail' );
			}
			$fresh = self::vwv_subscription_payload( $payload['subscription'] ?? null, $payload['revision'] ?? null, 'reader_digest' === $type ? ( $payload['operation'] ?? null ) : '' );
			$row   = $state['workflows']['subscriptions'][ $payload['subscription'] ?? '' ] ?? null;
		} elseif ( 'reader_notice' === $type ) {
			if ( array_diff( array_keys( $payload ), array( 'notice', 'revision' ) ) || ! is_string( $payload['notice'] ?? null ) || ! is_string( $payload['revision'] ?? null ) ) {
				return self::vwv_error( 'template_mail' );
			}
			$fresh = self::vwv_notice_mail_payload( $payload['notice'], $payload['revision'] );
			$row   = $state['workflows']['notices']['rows'][ $payload['notice'] ] ?? null;
		} else {
			return self::vwv_error( 'template_mail' );
		}
		$after = VWV_Admission::vwv_read();
		if ( is_wp_error( $fresh ) || $fresh !== $current || ! is_array( $row ) || ! is_email( $fresh['recipient'] ?? '' ) || is_wp_error( $after ) || ( $after['workflows'] ?? null ) !== ( $state['workflows'] ?? null ) ) {
			return self::vwv_error( 'template_mail' );
		}
		$user = $row['user'] ?? null;
		if ( ! is_int( $user ) || $user < 0 || ( $user && ! get_userdata( $user ) ) ) {
			return self::vwv_error( 'template_mail' );
		}
		$parts = array();
		if ( 'reader_digest' === $type ) {
			foreach ( $fresh['files'] as $file ) {
				$part = self::vwv_template_mail_part( $file['id'] ?? null, $user, VWV_Delivery::vwv_url( $file['id'] ?? 0 ), $file['title'] ?? null );
				if ( is_wp_error( $part ) ) {
					return $part;
				}
				$parts[] = $part;
			}
		} else {
			$file = 'subscription_confirm' === $type ? ( 'file' === ( $row['kind'] ?? null ) ? ( $row['target'] ?? null ) : 0 ) : ( $row['file'] ?? null );
			if ( 'reader_notice' === $type && 'delete' === $row['kind'] ) {
				$file = 0;
			}
			if ( ! is_int( $file ) || $file < 0 ) {
				return self::vwv_error( 'template_mail' );
			}
			if ( $file > 0 ) {
				/* translators: %s: one-time verification code. */
				$message = 'reader_notice' === $type ? $fresh['title'] : sprintf( __( 'Your VaultWeave verification code is: %s', 'vaultweave' ), $fresh['code'] );
				$url     = 'reader_notice' === $type ? $fresh['url'] : VWV_Delivery::vwv_url( $file );
				$part    = self::vwv_template_mail_part( $file, $user, $url, $message );
				if ( is_wp_error( $part ) ) {
					return $part;
				}
				$parts[] = $part;
			}
		}
		return array(
			'recipient' => $fresh['recipient'],
			'parts'     => $parts,
		);
	}

	/**
	 * Checks one already validated file subject without granting access.
	 *
	 * @since 1.0.0
	 * @param mixed $file Native file ID.
	 * @param int   $user Actual native recipient, zero for a genuine guest.
	 * @param mixed $url Existing same-file controlled URL.
	 * @param mixed $message Original per-file text.
	 * @return array|WP_Error Private immutable scalar projection.
	 */
	private static function vwv_template_mail_part( $file, int $user, $url, $message ) {
		if ( ! is_int( $file ) || $file < 1 || 'vwv_file' !== get_post_type( $file ) || is_wp_error( VWV_Store::vwv_record( $file ) ) || ! is_string( $url ) || VWV_Delivery::vwv_url( $file ) !== $url || ! is_string( $message ) ) {
			return self::vwv_error( 'template_mail' );
		}
		return array(
			'file'    => $file,
			'user'    => $user,
			'url'     => $url,
			'message' => $message,
		);
	}

	/**
	 * Copies only the native account's public scalar fields without getters.
	 *
	 * @since 1.0.0
	 * @param WP_User $account Actual prepared native account object.
	 * @return array|null Detached fields, or unsupported mutable data.
	 */
	private static function vwv_subscription_account( WP_User $account ): ?array {
		$fields = get_object_vars( $account );
		if ( ! is_object( $fields['data'] ?? null ) ) {
			return null;
		}
		$fields['data'] = get_object_vars( $fields['data'] );
		return self::vwv_digest_immutable( $fields ) ? $fields : null;
	}

	/**
	 * Refreshes real file-consent inputs outside retryable mutations.
	 *
	 * These reads do not lock native records or providers. Complete native
	 * equality is checked again after CAS before any job or success result.
	 *
	 * @since 1.0.0
	 * @param int  $file Existing target file.
	 * @param int  $reader Persisted recipient account.
	 * @param bool $browser Whether the actual actor must be the signed-in reader.
	 * @return array|WP_Error Native objects and immutable facts, or safe refusal.
	 */
	private static function vwv_subscription_native( int $file, int $reader, bool $browser ) {
		clean_user_cache( $reader );
		wp_cache_delete( $reader, 'user_meta' );
		clean_post_cache( $file );
		wp_cache_delete( $file, 'post_meta' );
		clean_object_term_cache( $file, 'vwv_file' );
		$actor   = wp_get_current_user();
		$account = get_userdata( $reader );
		$post    = get_post( $file );
		$record  = VWV_Store::vwv_record( $file );
		$session = wp_get_session_token();
		if ( ! $actor instanceof WP_User || ! $account instanceof WP_User || ! $post instanceof WP_Post || $record instanceof WP_Error || ! user_can( $account, 'read' ) || ! is_email( $account->user_email ) || ! is_string( $session ) || ( $browser && ( $actor->ID !== $reader || '' === $session || ( defined( 'WP_CLI' ) && WP_CLI ) ) ) ) {
			return self::vwv_error( 'subscription' );
		}
		$parents = array();
		$keys    = array( 'global' );
		foreach ( array( 'category', 'folder' ) as $kind ) {
			$taxonomy = 'vwv_' . $kind;
			$terms    = wp_get_object_terms( $file, $taxonomy, array( 'fields' => 'ids' ) );
			if ( ! is_array( $terms ) ) {
				return self::vwv_error( 'subscription' );
			}
			$parents[ $kind ] = array();
			foreach ( $terms as $term ) {
				if ( ! is_int( $term ) || $term < 1 ) {
					return self::vwv_error( 'subscription' );
				}
				$parent = $term;
				$seen   = array();
				while ( $parent > 0 ) {
					if ( isset( $seen[ $parent ] ) ) {
						return self::vwv_error( 'subscription' );
					}
					$seen[ $parent ] = true;
					wp_cache_delete( $parent, 'terms' );
					$node = get_term( $parent, $taxonomy );
					if ( ! $node instanceof WP_Term || ! is_int( $node->parent ) || $node->parent < 0 ) {
						return self::vwv_error( 'subscription' );
					}
					$parent = $node->parent;
				}
				$ancestors = get_ancestors( $term, $taxonomy, 'taxonomy' );
				if ( ! is_array( $ancestors ) ) {
					return self::vwv_error( 'subscription' );
				}
				$parents[ $kind ][ $term ] = $ancestors;
				foreach ( array_merge( array_reverse( $ancestors ), array( $term ) ) as $parent ) {
					if ( ! is_int( $parent ) || $parent < 1 ) {
						return self::vwv_error( 'subscription' );
					}
					$keys[] = $kind . ':' . $parent;
				}
			}
		}
		$keys[] = $file;
		$facts  = array(
			'actor'   => self::vwv_subscription_account( $actor ),
			'account' => self::vwv_subscription_account( $account ),
			'meta'    => get_user_meta( $reader ),
			'post'    => get_object_vars( $post ),
			'record'  => $record,
			'parents' => $parents,
			'keys'    => array_values( array_unique( $keys, SORT_REGULAR ) ),
			'session' => $session,
			'cookies' => $_COOKIE ?? null,
			'peer'    => self::vwv_subscription_peer(),
		);
		if ( null === $facts['actor'] || null === $facts['account'] || null === $facts['peer'] || ! self::vwv_digest_immutable( $facts ) ) {
			return self::vwv_error( 'subscription' );
		}
		return array(
			'actor'   => $actor,
			'account' => $account,
			'post'    => $post,
			'facts'   => $facts,
		);
	}

	/**
	 * Runs one file-consent consumer in the original native observation frame.
	 *
	 * Policy and all native getters run outside CAS. Prepared rules below are
	 * only exact original observation bindings, never a second permission engine.
	 *
	 * @since 1.0.0
	 * @param array    $state Exact outside Admission snapshot.
	 * @param int      $file Actual target file.
	 * @param int      $reader Actual recipient account.
	 * @param bool     $initial Whether a new or replacement row is requested.
	 * @param bool     $browser Whether the current actor must be that reader.
	 * @param callable $consume Synchronous consumer of private prepared facts.
	 * @return mixed Original consumer result or safe refusal.
	 */
	private static function vwv_subscription_file( array $state, int $file, int $reader, bool $initial, bool $browser, callable $consume ): mixed {
		$id  = hash( 'sha256', $reader . ':file:' . $file );
		$sub = $state['workflows']['subscriptions'][ $id ] ?? null;
		if ( null !== $sub && ( ! is_array( $sub ) || ( $sub['user'] ?? null ) !== $reader || ( $sub['kind'] ?? null ) !== 'file' || ( $sub['target'] ?? null ) !== $file || ! in_array( $sub['frequency'] ?? null, array( 'daily', 'weekly' ), true ) || ! is_string( $sub['email'] ?? null ) || ! is_email( $sub['email'] ) || ! is_string( $sub['revision'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/D', $sub['revision'] ) || ! is_string( $sub['hash'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $sub['hash'] ) || ! is_int( $sub['expires'] ?? null ) || ! is_int( $sub['attempts'] ?? null ) || $sub['attempts'] < 0 || ! in_array( $sub['status'] ?? null, array( 'pending', 'active', 'unsubscribed' ), true ) || ! is_int( $sub['cursor'] ?? null ) || $sub['cursor'] < 0 || ! is_int( $sub['next_due'] ?? null ) ) ) {
			return self::vwv_error( 'subscription' );
		}
		$deadline = time() + 30;
		$native   = self::vwv_subscription_native( $file, $reader, $browser );
		if ( $native instanceof WP_Error || ! self::vwv_digest_immutable( $state ) ) {
			return self::vwv_error( 'subscription' );
		}
		return VWV_Policy::vwv_with_entitlements(
			$state,
			array(
				array(
					'file' => $file,
					'user' => $reader,
				),
			),
			static function () use ( $state, $file, $reader, $initial, $browser, $consume, $native, $deadline ) {
				$record = $native['facts']['record'];
				if ( 'pending_review' === ( $record['status'] ?? null ) ) {
					$allowed = VWV_Policy::vwv_publication_consent_state( $state, $file, $reader );
				} else {
					$id      = hash( 'sha256', $reader . ':file:' . $file );
					$sub     = $state['workflows']['subscriptions'][ $id ] ?? null;
					$event   = $state['workflows']['events'][ $file ] ?? null;
					$window  = is_array( $sub ) && ( 'active' === ( $sub['status'] ?? null ) || ( 'pending' === ( $sub['status'] ?? null ) && is_int( $sub['cursor'] ?? null ) && is_array( $event ) && ( $event['file'] ?? null ) === $file && is_int( $event['sequence'] ?? null ) && $event['sequence'] > $sub['cursor'] ) );
					$allowed = ! $initial && $window && 'protected' === ( $record['status'] ?? null ) && VWV_Policy::vwv_visible_state( $state, $file, $reader );
				}
				if ( ! $allowed ) {
					return self::vwv_error( $initial ? 'publication_consent' : 'permission' );
				}
				$rules = array();
				foreach ( $native['facts']['keys'] as $key ) {
					$policy = $state['policies'][ $key ] ?? null;
					if ( is_array( $policy ) ) {
						foreach ( $policy['entitlements'] ?? array() as $rule ) {
							$rules[] = $rule;
						}
						if ( ( $policy['expires'] ?? 0 ) > 0 ) {
							$deadline = min( $deadline, $policy['expires'] );
						}
					}
				}
				$purchase = null;
				if ( is_callable( array( 'VWV_Commerce_Runtime', 'vwv_requirements' ) ) ) {
					$required = VWV_Commerce_Runtime::vwv_requirements( $state, $file );
					if ( $required instanceof WP_Error ) {
						return $required;
					}
					if ( $required['commerce'] || $required['paypal'] ) {
						$purchase = VWV_Commerce_Runtime::vwv_prepared_context( $file );
						if ( $purchase instanceof WP_Error ) {
							return $purchase;
						}
					}
				}
				$prepared = array(
					'state'    => $state,
					'file'     => $file,
					'reader'   => $reader,
					'native'   => $native,
					'deadline' => $deadline,
					'rules'    => $rules,
					'purchase' => $purchase,
				);
				$current  = VWV_Admission::vwv_read();
				if ( ! is_array( $current ) || ! self::vwv_subscription_current( $current, $prepared ) ) {
					return self::vwv_error( 'subscription' );
				}
				return $consume( $prepared );
			}
		);
	}

	/**
	 * Checks exact prepared state and original pure native observations in CAS.
	 *
	 * Native storage remains independently refreshed after the mutation; these
	 * in-memory bindings do not claim to observe concurrent database writes.
	 *
	 * @since 1.0.0
	 * @param array $state Current retry candidate.
	 * @param array $prepared Private synchronous file-consent preparation.
	 * @return bool Whether the exact bounded preparation is still applicable.
	 */
	private static function vwv_subscription_current( array $state, array $prepared ): bool {
		$native = $prepared['native'];
		$facts  = $native['facts'];
		if ( $state !== $prepared['state'] || time() >= $prepared['deadline'] || ( $GLOBALS['current_user'] ?? null ) !== $native['actor'] || self::vwv_subscription_account( $native['actor'] ) !== $facts['actor'] || self::vwv_subscription_account( $native['account'] ) !== $facts['account'] || get_object_vars( $native['post'] ) !== $facts['post'] || ( $_COOKIE ?? null ) !== $facts['cookies'] || self::vwv_subscription_peer() !== $facts['peer'] ) {
			return false;
		}
		foreach ( $prepared['rules'] as $rule ) {
			if ( ! VWV_Entitlements::vwv_observed( $state, $rule['adapter'], $prepared['reader'], $prepared['file'], $rule['rule'], $facts['record'] ) ) {
				return false;
			}
		}
		if ( ! VWV_Entitlements::vwv_observed_assignments( $state, $prepared['file'], $prepared['reader'], $facts['record'] ) ) {
			return false;
		}
		return null === $prepared['purchase'] || ! VWV_Commerce_Runtime::vwv_limits_candidate( $state, $prepared['file'], $prepared['reader'], $prepared['purchase'] ) instanceof WP_Error;
	}

	/**
	 * Rechecks actual native caches and permission after the caller's own CAS.
	 *
	 * Only the exact returned Admission state is accepted. Refusal retains any
	 * committed partial row and never deletes, rewinds or queues a replacement.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact returned CAS state, or original payload snapshot.
	 * @param string $id Owned subscription identifier.
	 * @param array  $prepared Original private native preparation.
	 * @param bool   $initial Whether creation required pending first publication.
	 * @param bool   $browser Whether this is an actual reader mutation.
	 * @return bool Whether fresh native target/account/policy still agree.
	 */
	private static function vwv_subscription_recheck( array $state, string $id, array $prepared, bool $initial, bool $browser ): bool {
		$current = VWV_Admission::vwv_read();
		$sub     = $state['workflows']['subscriptions'][ $id ] ?? null;
		if ( $current !== $state || ! is_array( $sub ) || ( $sub['user'] ?? null ) !== $prepared['reader'] || ( $sub['kind'] ?? null ) !== 'file' || ( $sub['target'] ?? null ) !== $prepared['file'] || ( $sub['email'] ?? null ) !== strtolower( $prepared['native']['account']->user_email ) || time() >= $prepared['deadline'] ) {
			return false;
		}
		$result = self::vwv_subscription_file(
			$state,
			$prepared['file'],
			$prepared['reader'],
			$initial,
			$browser,
			static function ( $fresh ) use ( $prepared ) {
				return time() < $prepared['deadline'] && $fresh['native']['facts'] === $prepared['native']['facts'];
			}
		);
		return true === $result && VWV_Admission::vwv_read() === $state;
	}
	/**
	 * Validates actual peer fields without filters or policy evaluation.
	 *
	 * @since 1.0.0
	 * @return array|null Exact unslashed IP/URL representations and presence, or invalid input.
	 */
	private static function vwv_subscription_peer(): ?array {
		$address  = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? filter_var( wp_unslash( $_SERVER['REMOTE_ADDR'] ), FILTER_VALIDATE_IP ) : null;
		$referrer = isset( $_SERVER['HTTP_REFERER'] ) && is_string( $_SERVER['HTTP_REFERER'] ) ? filter_var( wp_unslash( $_SERVER['HTTP_REFERER'] ), FILTER_VALIDATE_URL ) : null;
		if ( false === $address || false === $referrer || ( isset( $_SERVER['REMOTE_ADDR'] ) && null === $address ) || ( isset( $_SERVER['HTTP_REFERER'] ) && null === $referrer ) ) {
			return null;
		}
		return array( isset( $_SERVER['REMOTE_ADDR'] ), $address, isset( $_SERVER['HTTP_REFERER'] ), $referrer );
	}

	/**
	 * Captures Account mode for the winning native authenticator operation.
	 *
	 * @since 1.0.0
	 * @param string $account_gate Prepared native decision, or empty in Off mode.
	 * @return array|WP_Error Current configuration pin or safe rejection.
	 */
	private static function vwv_account_configuration( string $account_gate ): array|WP_Error {
		$opening = VWV_Admission::vwv_read();
		if ( is_wp_error( $opening ) ) {
			return $opening;
		}
		$provider = VWV_Gate_Runtime::vwv_account_selection( $opening );
		if ( is_wp_error( $provider ) || ( 'none' === $provider ) !== ( '' === $account_gate ) ) {
			return self::vwv_error( 'account_gate' );
		}
		return array( array_key_exists( 'gate_configuration', $opening ), $opening['gate_configuration'] ?? null );
	}
}
