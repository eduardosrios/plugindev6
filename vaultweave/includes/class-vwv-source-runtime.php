<?php
/**
 * Trusted composition of configured sources and existing import engines.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Connects native source jobs without changing the executing account.
 *
 * @since 1.0.0
 */
final class VWV_Source_Runtime {

	/**
	 * Main-installed native configuration and evidence callbacks.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_bridge = array();

	/**
	 * Request-local opaque proof identities and immutable captured requests.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_proofs = array();

	/**
	 * Private native producer execution owners.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_storage_executions = array();

	/**
	 * Private one-member storage children, never persisted.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_storage_children = array();

	/**
	 * Actual current Jobs execution facts, never browser claims.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_job = array();

	/**
	 * Main-installed proof of drained old workers and the current native rollout.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_fence_readiness = null;

	/**
	 * Strong native handle, opaque owner and exact nested execution frames.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_fence = array();

	/**
	 * Opaque manager reviews owned by the same live native fence.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_import_recovery = array();

	/**
	 * Installs server-owned rollout evidence; an active owner cannot be replaced.
	 *
	 * The callback must prove old unfenced executors were drained and the target
	 * SAPI implements independent nonblocking exclusion. Class existence, an idle
	 * queue and lease age are not evidence. It returns a current SHA256 generation.
	 *
	 * @since 1.0.0
	 * @param callable $readiness Current server rollout verifier without arguments.
	 * @return true|WP_Error
	 */
	public static function vwv_set_fence_readiness( callable $readiness ) {
		if ( self::$vwv_fence ) {
			return self::vwv_error( 'fence_active' );
		}
		self::$vwv_fence_readiness = $readiness;
		return true;
	}

	/**
	 * Holds one persistent native exclusion handle through a complete mutation.
	 *
	 * Nested calls reuse only the same current actor, session, source configuration
	 * and exact Jobs execution. The callback receives no transferable authority.
	 * The sentinel is never truncated, deleted, replaced or taken over by age.
	 *
	 * @since 1.0.0
	 * @param string   $domain Existing imports or protection engine.
	 * @param string   $operation Existing native operation.
	 * @param int      $actor Original genuine account.
	 * @param string   $selector Current server root selector.
	 * @param mixed    $subject Exact batch, attachment or retained recovery tuple.
	 * @param callable $consume Complete synchronous native operation.
	 * @return mixed|WP_Error Actual callback result or explicit exclusion error.
	 */
	public static function vwv_with_fence( $domain, $operation, $actor, $selector, $subject, callable $consume ) {
		$scope = self::vwv_fence_scope( $domain, $operation, $actor, $selector, $subject );
		if ( is_wp_error( $scope ) ) {
			return $scope;
		}
		if ( self::$vwv_fence ) {
			$verified = self::vwv_fence_current();
			if ( is_wp_error( $verified ) || 1 !== count( self::$vwv_fence['frames'] ) || self::$vwv_fence['frames'][0]['identity'] !== $scope['identity'] || 'imports' !== $domain || 'step' !== $operation || 'protection' !== self::$vwv_fence['frames'][0]['domain'] || 'step' !== self::$vwv_fence['frames'][0]['operation'] || self::$vwv_fence['frames'][0]['object'] !== $subject ) {
				return self::vwv_error( 'fence_nested' );
			}
			self::$vwv_fence['frames'][] = $scope;
			try {
				$result = $consume();
				$after  = self::vwv_fence_current();
				return is_wp_error( $after ) ? $after : $result;
			} finally {
				array_pop( self::$vwv_fence['frames'] );
			}
		}
		$opened = self::vwv_fence_open();
		if ( is_wp_error( $opened ) ) {
			return $opened;
		}
		self::$vwv_fence           = $opened;
		self::$vwv_fence['owner']  = new stdClass();
		self::$vwv_fence['frames'] = array( $scope );
		try {
			$verified = self::vwv_fence_current();
			if ( is_wp_error( $verified ) ) {
				return $verified;
			}
			$result = $consume();
			$after  = self::vwv_fence_current();
			return is_wp_error( $after ) ? $after : $result;
		} finally {
			$handle          = self::$vwv_fence['handle'];
			self::$vwv_fence = array();
			$handle->flock( LOCK_UN );
		}
	}

	/**
	 * Requires the actual enclosing Imports batch before publication or absence.
	 *
	 * @since 1.0.0
	 * @param array $request Existing immutable Imports callback request.
	 * @return true|WP_Error
	 */
	private static function vwv_fence_request( array $request ) {
		$verified = self::vwv_fence_current();
		$frame    = self::$vwv_fence['frames'][ count( self::$vwv_fence['frames'] ?? array() ) - 1 ] ?? array();
		return ! is_wp_error( $verified ) && 'imports' === ( $frame['domain'] ?? null ) && ( $frame['object'] ?? null ) === ( $request['batch'] ?? null ) && ( $frame['actor'] ?? null ) === ( $request['actor'] ?? null ) && ( $frame['selector'] ?? null ) === ( $request['root'] ?? null ) && ( $frame['revision'] ?? null ) === ( $request['revision'] ?? null ) ? true : self::vwv_error( 'fence_request' );
	}

	/**
	 * Resolves existing domain authority and immutable native execution identity.
	 *
	 * @since 1.0.0
	 * @param string $domain Existing engine.
	 * @param string $operation Existing operation.
	 * @param int    $actor Original subject.
	 * @param string $selector Server selector.
	 * @param mixed  $subject Native operation identity.
	 * @return array|WP_Error
	 */
	private static function vwv_fence_scope( $domain, $operation, $actor, $selector, $subject ) {
		if ( 'forms' === $domain && 'import' === $operation ) {
			return self::vwv_form_scope( $actor, $selector, $subject );
		}
		if ( ! in_array( $domain, array( 'imports', 'protection' ), true ) || ! in_array( $operation, 'imports' === $domain ? array( 'step', 'apply' ) : array( 'protect', 'step', 'unprotect', 'recover' ), true ) || ! is_int( $actor ) || $actor < 1 || ! is_string( $selector ) || ! is_callable( self::$vwv_fence_readiness ) ) {
			return self::vwv_error( 'fence_setup' );
		}
		try {
			$generation = call_user_func( self::$vwv_fence_readiness );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'fence_setup' );
		}
		if ( ! self::vwv_hex( $generation, 64 ) ) {
			return self::vwv_error( 'fence_setup' );
		}
		$state      = VWV_Admission::vwv_read();
		$attachment = 0;
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( 'imports' === $domain || 'step' === $operation ) {
			$batch = is_string( $subject ) ? ( $state['imports']['batches'][ $subject ] ?? null ) : null;
			if ( ! is_array( $batch ) || ( $batch['actor'] ?? null ) !== $actor || ( $batch['root'] ?? null ) !== $selector ) {
				return self::vwv_error( 'fence_batch' );
			}
			if ( 'protection' === $domain ) {
				$matches = array();
				foreach ( $state['protection']['entries'] ?? array() as $entry ) {
					if ( in_array( $subject, $entry['batches'] ?? array(), true ) && 'unprotected' !== ( $entry['status'] ?? null ) && ( $entry['selector'] ?? null ) === $selector ) {
						$matches[] = $entry;
					}
				}
				if ( 1 !== count( $matches ) ) {
					return self::vwv_error( 'fence_batch' );
				}
				$attachment = $matches[0]['attachment'];
			}
		} elseif ( 'recover' === $operation ) {
			$lease    = $state['protection']['lease'] ?? array();
			$held     = self::$vwv_fence['frames'][0] ?? array();
			$released = is_array( $subject ) && $held && 'recover' === $held['operation'] && $held['object'] === $subject && array() === $lease && ( $state['protection']['revision'] ?? null ) === $subject['revision'] + 1;
			if ( ! $released && ( ! is_array( $subject ) || array_keys( $subject ) !== array( 'claim', 'revision' ) || ( $lease['claim'] ?? null ) !== $subject['claim'] || ( $state['protection']['revision'] ?? null ) !== $subject['revision'] || ( $lease['selector'] ?? null ) !== $selector ) ) {
				return self::vwv_error( 'fence_recovery' );
			}
			$attachment = $released ? $held['attachment'] : $lease['attachment'];
		} elseif ( ! is_int( $subject ) || $subject < 0 ) {
			return self::vwv_error( 'fence_object' );
		} else {
			$attachment = $subject;
		}
		$context = 'imports' === $domain ? self::vwv_import_context( 'step', $actor, $selector ) : self::vwv_protection_context( 'recover' === $operation ? 'status' : $operation, $actor, $selector, $attachment );
		$current = get_current_user_id();
		$session = wp_get_session_token();
		if ( is_wp_error( $context ) || ( $current && ( $current !== $actor || '' === $session ) ) || ( 0 === $current && ( '' === ( $context['job'] ?? '' ) || is_wp_error( self::vwv_job_proof( $context['job_facts'] ?? array() ) ) ) ) || ( isset( $batch ) && $batch['revision'] !== $context['revision'] ) ) {
			return self::vwv_error( 'fence_identity' );
		}
		$owner = $context['owner'];
		if ( 'media' === $selector && ! ( $context['external'] ?? false ) ) {
			$roots = self::vwv_roots( $actor );
			if ( is_wp_error( $roots ) || ! isset( $roots['media']['owner'] ) ) {
				return self::vwv_error( 'fence_identity' );
			}
			$owner = $roots['media']['owner'];
		}
		$identity = array( home_url( '/' ), VWV_Vault::vwv_root(), self::vwv_digest( wp_salt( 'auth' ) ), $owner, $actor, $current, $session, $selector, $context['root'], $context['revision'], $context['configuration'], $context['policy'], $context['base_url'] ?? '', $context['job'] ?? '', $context['job_facts'] ?? array(), $context['external'] ?? false, $context['target'] ?? array(), $generation );
		return array(
			'domain'     => $domain,
			'operation'  => $operation,
			'actor'      => $actor,
			'selector'   => $selector,
			'object'     => $subject,
			'attachment' => $attachment,
			'identity'   => self::vwv_digest( $identity ),
			'revision'   => $context['revision'],
			'generation' => $generation,
		);
	}

	/**
	 * Opens one authenticated persistent sentinel without an empty-file takeover.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Native owned handle or explicit review/busy error.
	 */
	private static function vwv_fence_open() {
		$root     = VWV_Vault::vwv_root();
		$sentinel = $root . '/.vwv-source-fence';

		// Verify private storage before the first writer creates its sentinel.
		if ( ! file_exists( $sentinel ) && ! is_link( $sentinel ) ) {
			$directory = file_exists( $root ) || is_link( $root ) ? $root : dirname( $root );
			$resolved  = realpath( $directory );
			$expected  = untrailingslashit( wp_normalize_path( $directory ) );
			$actual    = false === $resolved ? '' : wp_normalize_path( $resolved );
			$matches   = '\\' === DIRECTORY_SEPARATOR ? 0 === strcasecmp( $actual, $expected ) : $actual === $expected;
			if ( ! $matches || is_link( $directory ) || ! is_dir( $directory ) ) {
				return self::vwv_error( 'fence_directory' );
			}

			$prepared = VWV_Vault::vwv_prepare();
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}

			clearstatcache( true, $root );
		}

		$real = realpath( $root );
		if ( false === $real || is_link( $root ) || ! is_dir( $root ) || strtolower( wp_normalize_path( $real ) ) !== strtolower( untrailingslashit( wp_normalize_path( $root ) ) ) ) {
			return self::vwv_error( 'fence_directory' );
		}
		$path = wp_normalize_path( $real ) . '/.vwv-source-fence';
		if ( is_link( $path ) || ( file_exists( $path ) && ! is_file( $path ) ) ) {
			return self::vwv_error( 'fence_sentinel' );
		}
		$created = ! file_exists( $path );
		$handle  = null;
		$locked  = false;
		try {
			$handle  = new SplFileObject( $path, $created ? 'x+b' : 'r+b' );
			$blocked = 0;
			if ( ! $handle->flock( LOCK_EX | LOCK_NB, $blocked ) ) {
				return self::vwv_error( 'fence_busy' );
			}
			$locked  = true;
			$binding = array(
				'schema' => 1,
				'site'   => home_url( '/' ),
				'path'   => $path,
			);
			$marker  = wp_json_encode(
				array(
					'binding'   => $binding,
					'signature' => hash_hmac( 'sha256', self::vwv_digest( $binding ), wp_salt( 'auth' ) ),
				)
			) . "\n";
			if ( $created && ( $handle->fwrite( $marker ) !== strlen( $marker ) || ! $handle->fflush() ) ) {
				return self::vwv_error( 'fence_sentinel' );
			}
			$stat = $handle->fstat();
			$handle->rewind();
			if ( ! is_array( $stat ) || strlen( $marker ) !== $stat['size'] || $handle->fread( 4096 ) !== $marker || ! VWV_Vault::vwv_contained( $path, $root ) ) {
				return self::vwv_error( 'fence_sentinel' );
			}
			$locked = false;
			return array(
				'handle' => $handle,
				'path'   => $path,
				'stat'   => $stat,
				'marker' => $marker,
			);
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'fence_sentinel' );
		} finally {
			if ( $locked && $handle instanceof SplFileObject ) {
				$handle->flock( LOCK_UN );
			}
		}
	}

	/**
	 * Rechecks the live descriptor, authenticated marker and every nested identity.
	 *
	 * This performs native reads and must never run inside a metadata CAS callback.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error
	 */
	private static function vwv_fence_current() {
		if ( ! self::$vwv_fence || ! ( self::$vwv_fence['handle'] instanceof SplFileObject ) || ! ( self::$vwv_fence['owner'] instanceof stdClass ) ) {
			return self::vwv_error( 'fence_missing' );
		}
		try {
			$handle = self::$vwv_fence['handle'];
			$path   = self::$vwv_fence['path'];
			clearstatcache( true, $path );
			$info = new SplFileInfo( $path );
			$stat = $handle->fstat();
			$handle->rewind();
			if ( ! is_array( $stat ) || $info->isLink() || ! $info->isFile() || ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || $info->getInode() !== $stat['ino'] || $info->getSize() !== $stat['size'] || array_intersect_key( $stat, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) !== array_intersect_key( self::$vwv_fence['stat'], array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) || $handle->fread( 4096 ) !== self::$vwv_fence['marker'] ) {
				return self::vwv_error( 'fence_changed' );
			}
			foreach ( self::$vwv_fence['frames'] as $frame ) {
				$fresh = self::vwv_fence_scope( $frame['domain'], $frame['operation'], $frame['actor'], $frame['selector'], $frame['object'] );
				if ( is_wp_error( $fresh ) || $fresh !== $frame ) {
					return self::vwv_error( 'fence_changed' );
				}
			}
			return true;
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'fence_changed' );
		}
	}

	/**
	 * Produces quiescence evidence only while the exact native owner remains held.
	 *
	 * A detached result never authorizes another operation. Consumers must invoke
	 * this verifier again during their still-held outer lifetime.
	 *
	 * @since 1.0.0
	 * @param array $binding Exact native claim/request binding.
	 * @return array|WP_Error
	 */
	public static function vwv_fence_evidence( array $binding ) {
		$verified = self::vwv_fence_current();
		$state    = VWV_Admission::vwv_read();
		$lease    = is_array( $state ) ? ( $state['protection']['lease'] ?? array() ) : array();
		$frame    = self::$vwv_fence['frames'][0] ?? array();
		if ( is_wp_error( $verified ) || 'protection' !== ( $frame['domain'] ?? null ) || ( ( $binding['operation'] ?? null ) !== $frame['operation'] && ( isset( $binding['receipt'] ) || 'step' !== $frame['operation'] || 'protect' !== ( $binding['operation'] ?? null ) ) ) || ( $binding['actor'] ?? null ) !== $frame['actor'] || ( $binding['selector'] ?? null ) !== $frame['selector'] || ( $binding['revision'] ?? null ) !== $frame['revision'] || ( $binding['claim'] ?? null ) !== ( $lease['claim'] ?? null ) || ! self::vwv_hex( $binding['claim'] ?? null, 64 ) || ( $lease['selector'] ?? null ) !== $frame['selector'] || ( $lease['attachment'] ?? null ) !== $frame['attachment'] ) {
			return self::vwv_error( 'fence_claim' );
		}
		$receipt = $state['protection']['entries'][ $lease['entry'] ] ?? null;
		if ( ! is_array( $receipt ) ) {
			return self::vwv_error( 'fence_receipt' );
		}
		$immutable = $receipt;
		unset( $immutable['status'], $immutable['batches'], $immutable['maps'] );
		$claim_identity = array( $lease, $immutable );
		if ( isset( self::$vwv_fence['claim'] ) && self::$vwv_fence['claim'] !== $claim_identity ) {
			return self::vwv_error( 'fence_claim' );
		}
		self::$vwv_fence['claim'] = $claim_identity;
		if ( isset( $binding['receipt'] ) && ( $state['protection']['entries'][ $lease['entry'] ] ?? null ) !== $binding['receipt'] ) {
			return self::vwv_error( 'fence_receipt' );
		}
		return array(
			'binding'   => self::vwv_digest( $binding ),
			'quiescent' => true,
			'evidence'  => self::vwv_digest( array( spl_object_id( self::$vwv_fence['owner'] ), $frame, $lease, $state['protection']['revision'], $state['protection']['entries'][ $lease['entry'] ] ?? null ) ),
		);
	}

	/**
	 * Installs native root discovery, certificates and reviewed worker evidence.
	 *
	 * @since 1.0.0
	 * @param callable      $roots Server-owned root definitions by actor.
	 * @param callable      $certificate Actual mapping/private HTTP evidence verifier.
	 * @param callable      $quiescence Actual stopped/fenced worker evidence verifier.
	 * @param callable|null $external Optional exact external Imports context resolver.
	 * @return void
	 */
	public static function vwv_set_bridge( callable $roots, callable $certificate, callable $quiescence, ?callable $external = null ) {
		self::$vwv_bridge = array( $roots, $certificate, $quiescence, $external );
	}

	/**
	 * Registers the existing UI, boundary and transfer engines' sole adapters.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error
	 */
	public static function vwv_register() {
		VWV_Source_UI::vwv_set_bridge( array( __CLASS__, 'vwv_catalog' ), array( __CLASS__, 'vwv_queue' ) );
		VWV_Protection::vwv_set_bridge( array( __CLASS__, 'vwv_protection_context' ), array( __CLASS__, 'vwv_transition' ) );
		VWV_Imports::vwv_set_bridge( array( __CLASS__, 'vwv_import_context' ), array( __CLASS__, 'vwv_apply' ), array( __CLASS__, 'vwv_reconcile' ) );
		foreach ( array( 'source_import', 'source_protection' ) as $type ) {
			$result = VWV_Jobs::vwv_register_handler( $type, array( __CLASS__, 'vwv_prepare_job' ), array( __CLASS__, 'vwv_execute_job' ) );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return true;
	}

	/**
	 * Returns customer-safe approved selectors without private server locations.
	 *
	 * @since 1.0.0
	 * @param int $actor Actual current manager.
	 * @return array|WP_Error
	 */
	public static function vwv_catalog( $actor ) {
		if ( get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) ) {
			return self::vwv_error( 'actor' );
		}
		$roots = self::vwv_roots( $actor );
		if ( is_wp_error( $roots ) ) {
			return $roots;
		}
		$result = array(
			'automatic' => isset( $roots['media'] ),
			'roots'     => array(),
		);
		foreach ( $roots as $selector => $root ) {
			$result['roots'][ $selector ] = array_intersect_key( $root, array_flip( array( 'label', 'revision', 'protection', 'imports', 'pull' ) ) );
		}
		return $result;
	}

	/**
	 * Reads bounded server-installed definitions without accepting browser paths.
	 *
	 * @since 1.0.0
	 * @param int $actor Actual subject.
	 * @return array|WP_Error
	 */
	private static function vwv_roots( $actor ) {
		if ( ! isset( self::$vwv_bridge[0] ) ) {
			return self::vwv_error( 'setup' );
		}
		try {
			$roots = call_user_func( self::$vwv_bridge[0], $actor );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'setup' );
		}
		if ( ! is_array( $roots ) || count( $roots ) > 21 ) {
			return self::vwv_error( 'roots' );
		}
		foreach ( $roots as $selector => $root ) {
			if ( ! is_string( $selector ) || ! preg_match( '/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D', $selector ) || ! is_array( $root ) || ! is_string( $root['label'] ?? null ) || '' === $root['label'] || strlen( $root['label'] ) > 160 || sanitize_text_field( $root['label'] ) !== $root['label'] || ! self::vwv_hex( $root['revision'] ?? null, 32 ) || ! is_string( $root['root'] ?? null ) || ! is_int( $root['owner'] ?? null ) || ! get_userdata( $root['owner'] ) || ! is_array( $root['policy'] ?? null ) || is_wp_error( VWV_Policy::vwv_validate( $root['policy'] ) ) ) {
				return self::vwv_error( 'roots' );
			}
			foreach ( array( 'protection', 'imports', 'pull' ) as $flag ) {
				if ( ! is_bool( $root[ $flag ] ?? null ) ) {
					return self::vwv_error( 'roots' );
				}
			}
		}
		return $roots;
	}

	/**
	 * Verifies exact current Jobs identity instead of trusting a digest-shaped flag.
	 *
	 * @since 1.0.0
	 * @param array $facts Actual internal job ID/type/payload.
	 * @return string|WP_Error Nonsecret identity digest or failure.
	 */
	private static function vwv_job_proof( array $facts ) {
		if ( ! is_int( $facts['id'] ?? null ) || ! is_string( $facts['type'] ?? null ) || ! is_array( $facts['payload'] ?? null ) || ! VWV_Jobs::vwv_is_executing_identity( $facts['type'], $facts['id'], $facts['payload'] ) ) {
			return self::vwv_error( 'job' );
		}
		return self::vwv_digest( $facts );
	}

	/**
	 * Keeps native directory configuration separate from external import context.
	 *
	 * The external resolver returns worker and import metadata alongside the
	 * directory fields. Only the directory fields describe its certificate;
	 * the full original context remains available to the import operation.
	 *
	 * @since 1.0.0
	 * @param array $config Validated current source or external import context.
	 * @param bool  $remote_context Whether the exact built-in Remote resolver supplied it.
	 * @return array|WP_Error Exact certificate configuration or unknown shape.
	 */
	private static function vwv_certificate_config( array $config, bool $remote_context ): array|WP_Error {
		if ( ! $remote_context ) {
			return $config;
		}
		$required = array( 'enabled', 'actor', 'revision', 'job', 'context', 'root', 'owner', 'policy', 'job_facts', 'private_boundary', 'configuration' );
		$allowed  = array_merge( $required, array( 'target' ) );
		if ( array_diff( array_keys( $config ), $allowed ) || array_diff( $required, array_keys( $config ) ) ) {
			return self::vwv_error( 'certificate' );
		}
		return array(
			'root'          => $config['root'],
			'revision'      => $config['revision'],
			'configuration' => $config['configuration'],
			'base_url'      => '',
			'owner'         => $config['owner'],
			'policy'        => $config['policy'],
		);
	}

	/**
	 * Obtains a fresh exact native mapping or denied-private-boundary certificate.
	 *
	 * @since 1.0.0
	 * @param string $kind Mapping or private.
	 * @param string $selector Approved server selector.
	 * @param array  $config Trusted current root definition.
	 * @param int    $configuration Current customer choice generation.
	 * @return true|WP_Error
	 */
	private static function vwv_certificate( $kind, $selector, array $config, $configuration ) {
		if ( ! isset( self::$vwv_bridge[1] ) ) {
			return self::vwv_error( 'certificate' );
		}
		$binding = array(
			'kind'            => $kind,
			'selector'        => $selector,
			'revision'        => $config['revision'],
			'root_digest'     => self::vwv_digest( $config['root'] ),
			'base_url_digest' => self::vwv_digest( $config['base_url'] ?? '' ),
			'configuration'   => $configuration,
		);
		try {
			$certificate = call_user_func( self::$vwv_bridge[1], $kind, $binding, $config );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'certificate' );
		}
		if ( ! is_array( $certificate ) || array_intersect_key( $certificate, $binding ) !== $binding || ! is_int( $certificate['checked'] ?? null ) || $certificate['checked'] > time() || $certificate['checked'] < time() - 300 || ! self::vwv_hex( $certificate['evidence'] ?? null, 64 ) ) {
			return self::vwv_error( 'certificate' );
		}
		return true;
	}

	/**
	 * Builds genuine Imports context for configured or independently owned roots.
	 *
	 * @since 1.0.0
	 * @param string $operation Existing Imports operation.
	 * @param int    $actor Original actual account.
	 * @param string $selector Server-owned selector.
	 * @param int    $file Optional target file.
	 * @return array|WP_Error
	 */
	public static function vwv_import_context( $operation, $actor, $selector, $file = 0 ) {
		if ( 'media' === $selector ) {
			// The Media manager can read its own batch progress before opening a write fence.
			if ( 'status' === $operation && 0 === $file && array() === self::$vwv_fence && is_int( $actor ) && 0 < $actor && get_current_user_id() === $actor && user_can( $actor, 'manage_vwv' ) && '' !== wp_get_session_token() ) {
				return self::vwv_protection_context( 'status', $actor, 'media' );
			}

			$attachment = self::vwv_media_fence( $actor );
			if ( is_wp_error( $attachment ) || ! in_array( $operation, array( 'prepare', 'step', 'apply', 'reconcile', 'verify', 'status' ), true ) || $file ) {
				return self::vwv_error( 'media_import' ); }
			return self::vwv_protection_context( 'protect', $actor, 'media', $attachment );
		}
		return self::vwv_context( $operation, $actor, $selector, $file, false );
	}

	/**
	 * Builds actual Protection context with mandatory root-to-URL evidence.
	 *
	 * @since 1.0.0
	 * @param string $operation Existing Protection operation.
	 * @param int    $actor Original actual account.
	 * @param string $selector Server-owned selector.
	 * @param int    $attachment Optional native attachment.
	 * @return array|WP_Error
	 */
	public static function vwv_protection_context( $operation, $actor, $selector, $attachment = 0 ) {
		return self::vwv_context( $operation, $actor, $selector, $attachment, true );
	}

	/**
	 * Rechecks configuration, real identity and native execution before delegation.
	 *
	 * @since 1.0.0
	 * @param string $operation Domain operation.
	 * @param int    $actor Original actual account.
	 * @param string $selector Approved selector.
	 * @param int    $file Native attachment or file.
	 * @param bool   $protection Whether public mapping evidence is required.
	 * @return array|WP_Error
	 */
	private static function vwv_context( $operation, $actor, $selector, $file, $protection ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || ! is_int( $actor ) || $actor < 0 || ( 0 === $actor && ( ! $protection || 'render' !== $operation ) ) || ( $actor && ! get_userdata( $actor ) ) ) {
			return self::vwv_error( 'actor' );
		}
		$config   = null;
		$external = false;
		if ( ! $protection && isset( self::$vwv_bridge[3] ) && is_callable( self::$vwv_bridge[3] ) ) {
			$config = call_user_func( self::$vwv_bridge[3], $operation, $actor, $selector, $file );
			if ( is_wp_error( $config ) ) {
				return $config;
			}
			$external = null !== $config;
		}
		if ( $external && '' === $selector && 'export' === $operation && $file > 0 ) {
			$record = VWV_Store::vwv_record( $file );
			$job    = is_array( $config['job_facts'] ?? null ) ? self::vwv_job_proof( $config['job_facts'] ) : self::vwv_error( 'job' );
			if ( is_wp_error( $job ) || ! is_array( $record ) || ! self::vwv_hex( $config['revision'] ?? null, 32 ) || ( ! user_can( $actor, 'manage_vwv' ) && ( $record['owner'] !== $actor || ! user_can( $actor, 'manage_own_vwv' ) ) ) || ( get_current_user_id() !== $actor && 0 !== get_current_user_id() ) ) {
				return self::vwv_error( 'export' );
			}
			return array(
				'enabled'  => true,
				'actor'    => $actor,
				'revision' => $config['revision'],
				'job'      => $job,
				'context'  => array(),
			);
		}
		$choices = $state['sources'] ?? array();
		$choice  = $choices['roots'][ $selector ] ?? array();
		if ( ! $external ) {
			$roots  = self::vwv_roots( $actor );
			$config = is_wp_error( $roots ) ? null : ( $roots[ $selector ] ?? null );
			if ( '' === $selector && ! $protection && get_current_user_id() === $actor ) {
				return array(
					'enabled'  => true,
					'actor'    => $actor,
					'revision' => str_repeat( '0', 32 ),
					'job'      => '',
					'context'  => array(),
				);
			}
			if ( ! is_array( $config ) || ( true !== ( $choice['enabled'] ?? null ) || ( $choice['revision'] ?? null ) !== $config['revision'] ) || ( $protection && 'render' === $operation && true !== ( $choices['url_replacement'] ?? null ) ) || true !== ( $config[ $protection ? 'protection' : 'imports' ] ?? null ) ) {
				return self::vwv_error( 'disabled' );
			}
		}
		if ( ! is_array( $config ) || ! self::vwv_hex( $config['revision'] ?? null, 32 ) || ! is_string( $config['root'] ?? null ) || is_link( $config['root'] ) || ! is_dir( $config['root'] ) || ! is_int( $config['owner'] ?? null ) || ! get_userdata( $config['owner'] ) || ! is_array( $config['policy'] ?? null ) || is_wp_error( VWV_Policy::vwv_validate( $config['policy'] ) ) ) {
			return self::vwv_error( 'root' );
		}
		$actual = realpath( $config['root'] );
		if ( false === $actual || dirname( $actual ) === $actual || strtolower( wp_normalize_path( $actual ) ) !== strtolower( untrailingslashit( wp_normalize_path( $config['root'] ) ) ) ) {
			return self::vwv_error( 'root' );
		}
		$config['root'] = wp_normalize_path( $actual );
		$facts          = $external ? ( $config['job_facts'] ?? array() ) : self::$vwv_job;
		$job            = $facts ? self::vwv_job_proof( $facts ) : '';
		if ( is_wp_error( $job ) || ( get_current_user_id() !== $actor && ( 0 !== get_current_user_id() || '' === $job ) ) || ( 'render' !== $operation && ! user_can( $actor, 'manage_vwv' ) && ( ! user_can( $actor, 'upload_vwv' ) || ! user_can( $actor, 'manage_own_vwv' ) || $config['owner'] !== $actor ) ) ) {
			return self::vwv_error( 'actor' );
		}
		if ( $protection && 'media' === $selector && $file ) {
			$post = get_post( $file );
			if ( ! $post || 'attachment' !== $post->post_type ) {
				return self::vwv_error( 'attachment' );
			}
			$config['owner'] = (int) $post->post_author;
		}
		$generation         = $external ? ( $config['configuration'] ?? 0 ) : ( $choices['revision'] ?? 0 );
		$kind               = $protection || ( ! $external && true !== ( $config['private'] ?? false ) ) ? 'mapping' : 'private';
		$certificate_config = self::vwv_certificate_config( $config, $external && array( 'VWV_Remote_Runtime', 'vwv_import_context' ) === self::$vwv_bridge[3] );
		if ( is_wp_error( $certificate_config ) || ! is_int( $generation ) || $generation < 0 || ( ( $protection || $external || 'status' !== $operation ) && is_wp_error( self::vwv_certificate( $kind, $selector, $certificate_config, $generation ) ) ) ) {
			return self::vwv_error( 'certificate' );
		}
		if ( $protection && 'unprotect' === $operation && ( ! class_exists( 'VWV_Source_Host' ) || is_wp_error( VWV_Source_Host::vwv_restore_guard( $actor, $selector, $file, $config, $generation ) ) ) ) {
			return self::vwv_error( 'restore_unavailable' );
		}
		$config['enabled']          = true;
		$config['mapping_verified'] = $protection;
		$config['actor']            = $actor;
		$config['job']              = $job;
		$config['job_facts']        = $facts;
		$config['context']          = array();
		$config['configuration']    = $generation;
		$config['external']         = $external;
		if ( 'recover' === $operation ) {
			$claim = $state['protection']['lease']['claim'] ?? '';
			$proof = self::vwv_quiescence(
				array(
					'operation' => 'recover',
					'claim'     => $claim,
					'actor'     => $actor,
					'selector'  => $selector,
					'revision'  => $config['revision'],
				)
			);
			if ( is_wp_error( $proof ) ) {
				return $proof;
			}
			$config['quiescent_claim'] = $claim;
		}
		return $config;
	}

	/**
	 * Checks a real current worker claim and captures an unforgeable local handle.
	 *
	 * @since 1.0.0
	 * @param array          $request Actual existing Imports apply request.
	 * @param object|null    $review Optional live reviewed successor proof.
	 * @param int|float|null $deadline Optional original Imports deadline; it can only shorten the local proof budget.
	 * @return int|WP_Error Native imported file or truthful failure.
	 */
	public static function vwv_apply( array $request, ?object $review = null, $deadline = null ) {
		if ( ! self::vwv_request( $request ) ) {
			return self::vwv_error( 'request' );
		}
		$held = self::vwv_fence_request( $request );
		if ( is_wp_error( $held ) ) {
			return $held;
		}
		$reviewed = null;
		if ( null !== $review ) {
			$reviewed = self::vwv_import_recovery_current( $review, $request, 'rotated' );
			if ( is_wp_error( $reviewed ) ) {
				return $reviewed;
			}
		}
		$proof_deadline = is_array( $reviewed ) ? $reviewed['deadline'] : microtime( true ) + 20;
		if ( null !== $deadline ) {
			if ( ( ! is_int( $deadline ) && ! is_float( $deadline ) ) || ! is_finite( (float) $deadline ) || $deadline <= microtime( true ) ) {
				return self::vwv_error( 'source_deadline' );
			}
			$proof_deadline = min( $proof_deadline, $deadline );
		}
		$proof                                       = new stdClass();
		self::$vwv_proofs[ spl_object_id( $proof ) ] = array(
			'object'   => $proof,
			'fence'    => self::$vwv_fence['owner'],
			'request'  => $request,
			'session'  => wp_get_session_token(),
			'deadline' => $proof_deadline,
		);
		try {
			$verification_error = null;
			$target             = $request['context']['target']['id'] ?? 0;
			// Vault verifies the same proof at entry while retaining its direct-call errors.
			$result = $target ? VWV_Vault::vwv_append_document( $target, $request, $proof, $verification_error ) : VWV_Vault::vwv_import_document( $request, $proof, $verification_error );
			return $verification_error ?? $result;
		} finally {
			unset( self::$vwv_proofs[ spl_object_id( $proof ) ] );
		}
	}

	/**
	 * Validates a local handle against the exact fresh candidate Imports row.
	 *
	 * Candidate evaluation does not read files, invoke bridges or create IDs.
	 *
	 * @since 1.0.0
	 * @param object     $proof Request-local opaque native publication proof.
	 * @param array|null $candidate Optional fresh Admission CAS candidate.
	 * @param int        $file Optional native pending target.
	 * @return array|WP_Error Exact internally captured request.
	 */
	public static function vwv_import_authority( object $proof, ?array $candidate = null, $file = 0 ) {
		if ( 'forms' === ( self::$vwv_proofs[ spl_object_id( $proof ) ]['domain'] ?? null ) ) {
			return self::vwv_form_authority( $proof, $candidate, $file );
		}
		$entry = self::$vwv_proofs[ spl_object_id( $proof ) ] ?? null;
		if ( ! is_array( $entry ) || $entry['object'] !== $proof || ! self::$vwv_fence || ( $entry['fence'] ?? null ) !== self::$vwv_fence['owner'] || microtime( true ) > $entry['deadline'] ) {
			return self::vwv_error( 'proof' );
		}
		$request = $entry['request'];
		$state   = null === $candidate ? VWV_Admission::vwv_read() : $candidate;
		if ( is_wp_error( $state ) || ! is_int( $request['actor'] ?? null ) || ! get_userdata( $request['actor'] ) || ( ! user_can( $request['actor'], 'manage_vwv' ) && ( ! user_can( $request['actor'], 'upload_vwv' ) || ! user_can( $request['actor'], 'manage_own_vwv' ) || ( $request['row']['owner'] ?? null ) !== $request['actor'] ) ) ) {
			return self::vwv_error( 'actor' );
		}
		$current = get_current_user_id();
		$session = wp_get_session_token();
		if ( ( $current !== $request['actor'] && ( 0 !== $current || '' === ( $request['context']['job'] ?? '' ) ) ) || ( $current && ( '' === $entry['session'] || $entry['session'] !== $session ) ) ) {
			return self::vwv_error( 'session' );
		}
		if ( 0 === $current && is_wp_error( self::vwv_job_proof( $request['context']['job_facts'] ?? array() ) ) ) {
			return self::vwv_error( 'job' );
		}
		$row = $state['imports']['batches'][ $request['batch'] ?? '' ]['rows'][ $request['index'] ?? -1 ] ?? null;
		if ( ! is_array( $row ) || 'processing' !== ( $row['status'] ?? '' ) || ( $row['operation'] ?? null ) !== ( $request['operation'] ?? null ) || ( $row['claim'] ?? null ) !== ( $request['claim'] ?? null ) || ( $row['row'] ?? null ) !== ( $request['row'] ?? null ) || ( $row['review'] ?? null ) !== ( $request['review'] ?? null ) || ( $row['source_metadata'] ?? null ) !== ( $request['source_metadata'] ?? null ) ) {
			return self::vwv_error( 'claim' );
		}
		$sources = $request['sources'] ?? null;
		if ( ! is_array( $sources ) || ! array_is_list( $sources ) || count( $sources ) > 100 ) {
			return self::vwv_error( 'source' );
		}
		foreach ( $sources as &$source ) {
			unset( $source['absolute_path'] );
		}
		unset( $source );
		$expected_sources = $row['sources'] ?? null;
		if ( $sources !== $expected_sources ) {
			return self::vwv_error( 'source' );
		}
		$batch = $state['imports']['batches'][ $request['batch'] ];
		if ( $batch['actor'] !== $request['actor'] || $batch['root'] !== $request['root'] || $batch['revision'] !== $request['revision'] || ( ! ( $request['context']['external'] ?? false ) && 'media' !== $request['root'] && ( ( $state['sources']['revision'] ?? null ) !== $request['context']['configuration'] || true !== ( $state['sources']['roots'][ $request['root'] ]['enabled'] ?? null ) || ( $state['sources']['roots'][ $request['root'] ]['revision'] ?? null ) !== $request['revision'] ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		$mapping = $state['imports']['mappings'][ $row['mapping'] ?? '' ] ?? null;
		if ( ! is_array( $mapping ) || ( $mapping['operation'] ?? null ) !== $request['operation'] || ( $mapping['claim'] ?? null ) !== $request['claim'] || ( $mapping['batch'] ?? null ) !== $request['batch'] ) {
			return self::vwv_error( 'claim' );
		}
		if ( ! user_can( $request['actor'], 'manage_vwv' ) ) {
			foreach ( $request['sources'] as $source ) {
				if ( $source['attachment'] ) {
					$post = get_post( $source['attachment'] );
					if ( ! $post || 'attachment' !== $post->post_type || (int) $post->post_author !== $request['actor'] ) {
						return self::vwv_error( 'attachment' );
					}
				}
			}
		}
		if ( $file ) {
			$record = VWV_Store::vwv_record( $file );
			if ( ! is_array( $record ) || $record['owner'] !== $request['row']['owner'] || 'private' !== get_post_status( $file ) ) {
				return self::vwv_error( 'record' );
			}
		}
		return $request;
	}

	/**
	 * Captures the exact original append record under the existing live fence.
	 *
	 * @since 1.0.0
	 * @param object $proof Current opaque import proof.
	 * @param array  $manifest Native validated publication manifest.
	 * @param int    $file Existing append target.
	 * @return true|WP_Error Whether the request-local comparison scope was opened.
	 */
	private static function vwv_append_open( object $proof, array $manifest, int $file ) {
		$request = self::vwv_import_authority( $proof, null, $file );
		$record  = VWV_Store::vwv_record( $file );
		$target  = is_array( $request ) ? ( $request['context']['target'] ?? array() ) : array();
		if ( is_wp_error( $request ) || is_wp_error( $record ) || isset( self::$vwv_fence['append'] ) || ( $target['id'] ?? null ) !== $file || ( $target['operation'] ?? null ) !== $request['operation'] || ( $target['expected_current'] ?? null ) !== $record['current'] || ( $target['expected_manifest_sha256'] ?? null ) !== self::vwv_digest( $record ) ) {
			return self::vwv_error( 'append_scope' );
		}
		self::$vwv_fence['append'] = array(
			'owner'    => self::$vwv_fence['owner'],
			'proof'    => $proof,
			'request'  => $request,
			'manifest' => $manifest,
			'record'   => $record,
			'phase'    => 'original',
		);
		return true;
	}

	/**
	 * Provides a native append witness for computed successful metadata CAS writes.
	 *
	 * The Store supplies its winning candidate, never an arbitrary record reread.
	 * Normal imports have no existing-target scope and retain their original path.
	 *
	 * @since 1.0.0
	 * @param object $proof Current opaque import proof.
	 * @param string $phase pending, published or ack native write.
	 * @return callable|WP_Error|null Scoped CAS witness, failure or no append scope.
	 */
	public static function vwv_append_witness( object $proof, string $phase ) {
		$entry = self::$vwv_proofs[ spl_object_id( $proof ) ] ?? null;
		if ( ! is_array( $entry ) || $entry['object'] !== $proof ) {
			return isset( self::$vwv_fence['append'] ) ? self::vwv_error( 'append_scope' ) : null;
		}
		if ( empty( $entry['request']['context']['target']['id'] ) ) {
			return null;
		}
		if ( ! in_array( $phase, array( 'pending', 'published', 'ack' ), true ) || ( self::$vwv_fence['append']['proof'] ?? null ) !== $proof ) {
			return self::vwv_error( 'append_scope' );
		}
		return static function ( array $before, array $after, bool $committed, array $detail = array() ) use ( $proof, $phase ) {
			$scope   = self::$vwv_fence['append'] ?? null;
			$request = self::vwv_import_authority( $proof );
			if ( ! is_array( $scope ) || ( self::$vwv_fence['owner'] ?? null ) !== $scope['owner'] || $scope['proof'] !== $proof || is_wp_error( $request ) || $request !== $scope['request'] || $before !== $scope['record'] ) {
				return self::vwv_error( 'append_changed' );
			}
			$expected = $before;
			if ( 'pending' === $phase && 'original' === $scope['phase'] && array() === $detail ) {
				$expected['integration']['import_pending'] = array(
					'operation' => $request['operation'],
					'claim'     => $request['claim'],
					'manifest'  => $scope['manifest'],
				);
			} elseif ( 'published' === $phase && 'pending' === $scope['phase'] && array( 'notices' ) === array_keys( $detail ) && is_array( $detail['notices'] ) ) {
				$expected['versions'] = $scope['manifest']['versions'];
				$expected['current']  = $scope['manifest']['current'];
				unset( $expected['integration']['import_pending'] );
				$expected['integration']['import']             = $scope['manifest']['integration']['import'];
				$expected['integration']['import']['complete'] = true;
				// These are the actual native notice builder's computed CAS values.
				$expected['integration']['notices'] = $detail['notices'];
			} elseif ( 'ack' === $phase && in_array( $scope['phase'], array( 'published', 'ack' ), true ) && array( 'operation' ) === array_keys( $detail ) && is_string( $detail['operation'] ) && isset( $before['integration']['notices']['operations'][ $detail['operation'] ] ) ) {
				$expected['integration']['notices']['operations'][ $detail['operation'] ]['ack'] = true;
			} else {
				return self::vwv_error( 'append_phase' );
			}
			if ( $after !== $expected ) {
				return self::vwv_error( 'append_changed' );
			}
			if ( $committed ) {
				self::$vwv_fence['append']['record'] = $after;
				self::$vwv_fence['append']['phase']  = $phase;
			}
			return true;
		};
	}

	/**
	 * Compares an owned in-flight append without re-entering authority resolution.
	 *
	 * Host has already checked the actual live worker, connection and actor. This
	 * pure comparison keeps the original target immutable through the outer fence.
	 *
	 * @since 1.0.0
	 * @param array $operation Exact active native Remote operation.
	 * @param array $facts Existing genuine worker facts.
	 * @param array $record Current full enriched target record.
	 * @param array $state Current Admission snapshot.
	 * @return bool Whether the exact held append owns this full record expectation.
	 */
	public static function vwv_append_target( array $operation, array $facts, array $record, array $state ): bool {
		$scope = self::$vwv_fence['append'] ?? null;
		$frame = self::$vwv_fence['frames'][ count( self::$vwv_fence['frames'] ?? array() ) - 1 ] ?? array();
		if ( ! is_array( $scope ) || ( self::$vwv_fence['owner'] ?? null ) !== $scope['owner'] || ! in_array( $scope['phase'], array( 'pending', 'published', 'ack' ), true ) || $record !== $scope['record'] ) {
			return false;
		}
		$request             = $scope['request'];
		$target              = $request['context']['target'];
		$batch               = $state['imports']['batches'][ $request['batch'] ] ?? null;
		$row                 = is_array( $batch ) ? ( $batch['rows'][ $request['index'] ] ?? null ) : null;
		$mapping             = is_array( $row ) ? ( $state['imports']['mappings'][ $row['mapping'] ] ?? null ) : null;
		$effect              = $state['source_runtime']['effects'][ $request['operation'] ] ?? null;
		$native              = $operation['progress']['target'] ?? array();
		$native['operation'] = $request['operation'];
		$job                 = array(
			'type'    => $facts['type'] ?? null,
			'id'      => $facts['id'] ?? null,
			'payload' => $facts['payload'] ?? null,
		);
		return 'imports' === ( $frame['domain'] ?? null ) && 'step' === ( $frame['operation'] ?? null ) && ( $frame['object'] ?? null ) === $request['batch'] && ( $frame['actor'] ?? null ) === $request['actor'] && ( $frame['selector'] ?? null ) === $request['root'] && ( $frame['revision'] ?? null ) === $request['revision'] && 'import' === ( $operation['command'] ?? null ) && 'import' === ( $operation['phase'] ?? null ) && ( $operation['actor'] ?? null ) === $request['actor'] && ( $operation['target']['file'] ?? null ) === $record['id'] && ( $operation['target']['expected_current'] ?? null ) === $target['expected_current'] && ( $operation['target']['expected_manifest_sha256'] ?? null ) === $target['expected_manifest_sha256'] && ( $operation['progress']['batch'] ?? null ) === $request['batch'] && 'remote-' . substr( $operation['id'], 0, 48 ) === $request['root'] && $native === $target && ( $state['remote_runtime']['operations'][ $operation['id'] ] ?? null ) === $operation && $job === $request['context']['job_facts'] && ( $batch['actor'] ?? null ) === $request['actor'] && ( $batch['root'] ?? null ) === $request['root'] && ( $batch['revision'] ?? null ) === $request['revision'] && in_array( $row['status'] ?? null, array( 'processing', 'complete' ), true ) && ( $row['operation'] ?? null ) === $request['operation'] && ( $row['claim'] ?? null ) === $request['claim'] && ( $row['row'] ?? null ) === $request['row'] && ( $row['review'] ?? null ) === $request['review'] && ( $row['source_metadata'] ?? null ) === $request['source_metadata'] && ( $mapping['operation'] ?? null ) === $request['operation'] && ( $mapping['claim'] ?? null ) === $request['claim'] && ( $mapping['batch'] ?? null ) === $request['batch'] && ( $effect['claim'] ?? null ) === $request['claim'] && ( $effect['file'] ?? null ) === $record['id'] && ( $effect['digest'] ?? null ) === self::vwv_digest( array( $request['row'], $request['revision'], $request['source_metadata'] ) ) && ( $effect['manifest'] ?? null ) === self::vwv_digest( $scope['manifest'] ) && in_array( $effect['phase'] ?? null, array( 'started', 'complete' ), true ) && ( $state['policies'][ $record['id'] ] ?? null ) === $request['row']['policy']['file'];
	}

	/**
	 * Rechecks live executor, configuration and actual source bytes outside CAS.
	 *
	 * @since 1.0.0
	 * @param object   $proof Genuine local proof.
	 * @param int|null $source_index Bound request index for one private copy. Null verifies the full source inventory.
	 * @return array|WP_Error Verified exact request.
	 */
	public static function vwv_verify_import( object $proof, $source_index = null ) {
		$held = self::vwv_fence_current();
		if ( is_wp_error( $held ) ) {
			return $held;
		}
		$request = self::vwv_import_authority( $proof );
		if ( is_wp_error( $request ) ) {
			return $request;
		}
		$context = self::vwv_import_context( 'apply', $request['actor'], $request['root'] );
		if ( is_wp_error( $context ) || $context !== $request['context'] ) {
			return self::vwv_error( 'configuration' );
		}
		$sources = $request['sources'];
		if ( null !== $source_index ) {
			if ( ! is_int( $source_index ) || ! isset( $sources[ $source_index ] ) ) {
				return self::vwv_error( 'source' );
			}
			$sources = array( $sources[ $source_index ] );
		}

		$bytes    = 0;
		$deadline = self::$vwv_proofs[ spl_object_id( $proof ) ]['deadline'];
		foreach ( $sources as $source ) {
			if ( ! is_int( $source['size'] ?? null ) || $source['size'] < 0 || $source['size'] > 67108864 ) {
				return self::vwv_error( 'source' );
			}
			$bytes      += $source['size'];
			$source_root = $source['attachment'] ? wp_get_upload_dir()['basedir'] : $context['root'];
			$actual      = wp_normalize_path( false !== realpath( $source['absolute_path'] ) ? realpath( $source['absolute_path'] ) : '' );
			if ( $bytes > 268435456 || ! VWV_Vault::vwv_contained( $source['absolute_path'], $source_root ) || strtolower( $actual ) !== strtolower( wp_normalize_path( $source['absolute_path'] ) ) || self::vwv_digest( strtolower( $actual ) ) !== $source['identity'] ) {
				return self::vwv_error( 'source' );
			}
			$hash = self::vwv_hash( $source['absolute_path'], $source['size'], $deadline );
			if ( microtime( true ) > $deadline ) {
				return self::vwv_error( 'source_deadline' );
			}
			if ( $hash !== $source['sha256'] || ( $source['attachment'] && wp_normalize_path( get_attached_file( $source['attachment'] ) ) !== $actual ) ) {
				return self::vwv_error( 'source' );
			}
		}
		return $request;
	}

	/**
	 * Streams a bounded member digest without unbounded allocation.
	 *
	 * @since 1.0.0
	 * @param string     $path Native contained member path.
	 * @param int        $size Expected bounded byte length.
	 * @param float|null $deadline Optional cooperative absolute deadline.
	 * @return string|WP_Error
	 */
	public static function vwv_hash( $path, $size, $deadline = null ) {
		if ( ! is_string( $path ) || '' === $path || strlen( $path ) > 4096 || str_contains( $path, "\0" ) || ! is_int( $size ) || $size < 0 || $size > 67108864 || ( null !== $deadline && ( ( ! is_int( $deadline ) && ! is_float( $deadline ) ) || ! is_finite( (float) $deadline ) ) ) ) {
			return self::vwv_error( 'size' );
		}
		$deadline = null === $deadline ? microtime( true ) + 20 : min( microtime( true ) + 20, $deadline );
		try {
			$stream = new SplFileObject( $path, 'rb' );
			$hash   = hash_init( 'sha256' );
			$read   = 0;
			while ( ! $stream->eof() ) {
				$chunk = $stream->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $stream->eof() ) || strlen( $chunk ) > $size - $read || microtime( true ) > $deadline ) {
					return self::vwv_error( 'bytes' );
				}
				$read += strlen( $chunk );
				hash_update( $hash, $chunk );
			}
			return $size === $read ? hash_final( $hash ) : self::vwv_error( 'bytes' );
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'bytes' );
		}
	}

	/**
	 * Reserves a nonexpiring initial native publication effect before creating posts.
	 *
	 * @since 1.0.0
	 * @param object $proof Genuine local proof.
	 * @param array  $manifest Initial complete private pending manifest.
	 * @param int    $file Existing append target, or zero for new publication.
	 * @return true|WP_Error
	 */
	public static function vwv_begin_import( object $proof, array $manifest, $file = 0 ) {
		$request = self::vwv_verify_import( $proof );
		if ( is_wp_error( $request ) ) {
			return $request;
		}
		$receipt = array(
			'claim'    => $request['claim'],
			'digest'   => self::vwv_digest( array( $request['row'], $request['revision'], $request['source_metadata'] ) ),
			'manifest' => self::vwv_digest( $manifest ),
			'file'     => $file,
			'phase'    => 'started',
		);
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $proof, $request, $receipt ) {
				$authority = self::vwv_import_authority( $proof, $state );
				$runtime   = self::vwv_state( $state );
				if ( is_wp_error( $authority ) || is_wp_error( $runtime ) || isset( $runtime['effects'][ $request['operation'] ] ) || count( $runtime['effects'] ) >= 2000 ) {
					return self::vwv_error( 'effect_claim' );
				}
				$runtime['effects'][ $request['operation'] ] = $receipt;
				$state['source_runtime']                     = $runtime;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : ( $file ? self::vwv_append_open( $proof, $manifest, $file ) : true );
	}

	/**
	 * Records only the exact initial effect's actual native ID and completion.
	 *
	 * @since 1.0.0
	 * @param object $proof Genuine local proof.
	 * @param int    $file Actual native file.
	 * @param bool   $complete Whether verified publication completed.
	 * @return true|WP_Error
	 */
	public static function vwv_finish_import( object $proof, $file, $complete = false ) {
		$request = self::vwv_import_authority( $proof, null, $file );
		if ( is_wp_error( $request ) ) {
			return $request;
		}
		if ( ! is_int( $file ) || $file < 1 || ! is_bool( $complete ) ) {
			return self::vwv_error( 'effect' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $proof, $request, $file, $complete ) {
				$runtime   = self::vwv_state( $state );
				$receipt   = is_array( $runtime ) ? ( $runtime['effects'][ $request['operation'] ] ?? null ) : null;
				$authority = self::vwv_import_authority( $proof, $state, $file );
				if ( is_wp_error( $authority ) ) {
					return $authority;
				}
				if ( ! is_array( $receipt ) || $receipt['claim'] !== $request['claim'] || ! in_array( $receipt['file'], array( 0, $file ), true ) ) {
					return self::vwv_error( 'effect' );
				}
				$receipt['file']                             = $file;
				$receipt['phase']                            = $complete || 'complete' === $receipt['phase'] ? 'complete' : 'started';
				$runtime['effects'][ $request['operation'] ] = $receipt;
				$state['source_runtime']                     = $runtime;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : true;
	}


	/**
	 * Holds a manager's live no-publication review within the original fence.
	 *
	 * The complete prior Admission value is captured before inventory. No browser
	 * value, detached receipt or serialized object can recreate this authority.
	 *
	 * @since 1.0.0
	 * @param array    $request Original nonfresh Imports callback request.
	 * @param float    $deadline Original Imports execution deadline.
	 * @param callable $consume Synchronous consumer of the opaque handle.
	 * @return mixed|WP_Error Actual consumer result or a truthful refusal.
	 */
	public static function vwv_with_import_recovery_review( array $request, $deadline, callable $consume ) {
		if ( ! self::vwv_request( $request ) || false !== $request['fresh'] || ! is_float( $deadline ) || ! is_finite( $deadline ) || $deadline <= microtime( true ) || $deadline > microtime( true ) + 20 || get_current_user_id() !== $request['actor'] || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() || ! empty( $request['context']['job'] ) || ! empty( $request['context']['external'] ) || is_wp_error( self::vwv_fence_request( $request ) ) ) {
			return self::vwv_error( 'recovery_review' );
		}
		$frames = self::$vwv_fence['frames'];
		if ( 2 !== count( $frames ) || 'protection' !== $frames[0]['domain'] || 'step' !== $frames[0]['operation'] || 'imports' !== $frames[1]['domain'] || 'step' !== $frames[1]['operation'] || $frames[0]['object'] !== $request['batch'] || $frames[1]['object'] !== $request['batch'] ) {
			return self::vwv_error( 'recovery_fence' );
		}
		$prior    = VWV_Admission::vwv_read();
		$row      = is_array( $prior ) ? ( $prior['imports']['batches'][ $request['batch'] ]['rows'][ $request['index'] ] ?? null ) : null;
		$mapping  = is_array( $row ) ? ( $prior['imports']['mappings'][ $row['mapping'] ?? '' ] ?? null ) : null;
		$runtime  = is_array( $prior ) ? self::vwv_state( $prior ) : self::vwv_error( 'state' );
		$capacity = is_array( $prior ) ? VWV_Imports::vwv_capacity( $prior ) : self::vwv_error( 'state' );
		$lease    = is_array( $prior ) ? ( $prior['protection']['lease'] ?? null ) : null;
		$binding  = array(
			'operation' => 'protect',
			'claim'     => is_array( $lease ) ? ( $lease['claim'] ?? '' ) : '',
			'actor'     => $request['actor'],
			'selector'  => $request['root'],
			'revision'  => $frames[0]['revision'],
		);
		$boundary = self::vwv_fence_evidence( $binding );
		if ( is_wp_error( $capacity ) || ! is_array( $row ) || ! in_array( $row['status'] ?? null, array( 'processing', 'uncertain' ), true ) || 0 !== ( $row['file'] ?? null ) || ( $row['operation'] ?? null ) !== $request['operation'] || ( $row['claim'] ?? null ) !== $request['claim'] || ( $row['row'] ?? null ) !== $request['row'] || ( $row['review'] ?? null ) !== $request['review'] || ( $row['source_metadata'] ?? null ) !== $request['source_metadata'] || ! is_string( $row['error'] ?? null ) || strlen( $row['error'] ) > 128 || ! is_array( $row['recovery_history'] ?? array() ) || count( $row['recovery_history'] ?? array() ) >= 16 || ! is_array( $mapping ) || array_keys( $mapping ) !== array( 'operation', 'batch', 'claim', 'status', 'file', 'pull_hash' ) || ( $mapping['operation'] ?? null ) !== $request['operation'] || ( $mapping['claim'] ?? null ) !== $request['claim'] || ( $mapping['batch'] ?? null ) !== $request['batch'] || ( $mapping['status'] ?? null ) !== $row['status'] || ( $mapping['pull_hash'] ?? null ) !== ( 1 === count( $row['sources'] ) ? $row['sources'][0]['sha256'] : '' ) || 0 !== ( $mapping['file'] ?? null ) || is_wp_error( $runtime ) || is_wp_error( $boundary ) || ! is_array( $lease ) || array_keys( $lease ) !== array( 'claim', 'selector', 'attachment', 'actor', 'entry', 'config' ) || ( $lease['actor'] ?? null ) !== $request['actor'] || ! self::vwv_hex( $lease['claim'] ?? null, 64 ) || ! self::vwv_hex( $lease['entry'] ?? null, 64 ) || ! self::vwv_hex( $lease['config'] ?? null, 64 ) || array() !== ( $prior['file_services']['lease'] ?? array() ) ) {
			return self::vwv_error( 'recovery_prior' );
		}
		$comparison = $request['sources'];
		if ( ! array_is_list( $comparison ) || count( $comparison ) > 100 ) {
			return self::vwv_error( 'recovery_source' );
		}
		foreach ( $comparison as &$source ) {
			if ( ! is_array( $source ) ) {
				return self::vwv_error( 'recovery_source' );
			}
			unset( $source['absolute_path'] );
		}
		unset( $source );
		if ( $comparison !== $row['sources'] ) {
			return self::vwv_error( 'recovery_source' );
		}
		if ( isset( $runtime['effects'][ $request['operation'] ] ) ) {
			$positive = self::vwv_reconcile( $request );
			return is_int( $positive ) && $positive > 0 ? $consume( null ) : self::vwv_error( 'unknown_effect' );
		}
		if ( ! is_callable( array( 'VWV_Store', 'vwv_import_publication_inventory' ) ) || ! is_callable( array( 'VWV_Vault', 'vwv_import_artifact_inventory' ) ) ) {
			return self::vwv_error( 'recovery_inventory' );
		}
		$append    = array_key_exists( 'target', $request['context'] ) && array() !== $request['context']['target'];
		$inventory = VWV_Store::vwv_import_publication_inventory( $request, $deadline );
		if ( is_wp_error( $inventory ) ) {
			return $inventory;
		}
		if ( ! is_array( $inventory ) || array_keys( $inventory ) !== array( 'schema', 'operation', 'records', 'selected', 'append' ) || 1 !== $inventory['schema'] || $inventory['operation'] !== $request['operation'] || ! is_array( $inventory['records'] ) || ! array_is_list( $inventory['records'] ) || array() !== $inventory['selected'] || ( ! $append ? null !== $inventory['append'] : ( ! is_array( $inventory['append'] ) || array_keys( $inventory['append'] ) !== array( 'target', 'entry' ) || $inventory['append']['target'] !== $request['context']['target'] ) ) ) {
			return self::vwv_error( 'recovery_inventory' );
		}
		$physical = VWV_Vault::vwv_import_artifact_inventory( $inventory, $request['context'], $deadline );
		if ( true !== $physical ) {
			return is_wp_error( $physical ) ? $physical : self::vwv_error( 'recovery_inventory' );
		}
		$context = self::vwv_import_context( 'verify', $request['actor'], $request['root'] );
		if ( is_wp_error( $context ) || $context !== $request['context'] || VWV_Admission::vwv_read() !== $prior || is_wp_error( self::vwv_fence_request( $request ) ) || microtime( true ) > $deadline ) {
			return self::vwv_error( 'recovery_changed' );
		}
		$proof = new stdClass();
		self::$vwv_import_recovery[ spl_object_id( $proof ) ] = array(
			'object'    => $proof,
			'owner'     => self::$vwv_fence['owner'],
			'handle'    => self::$vwv_fence['handle'],
			'frames'    => $frames,
			'binding'   => $binding,
			'boundary'  => $boundary,
			'request'   => $request,
			'prior'     => $prior,
			'session'   => wp_get_session_token(),
			'deadline'  => $deadline,
			'reviewed'  => time(),
			'phase'     => 'reviewed',
			'successor' => '',
			'history'   => null,
			'after'     => null,
		);
		try {
			return $consume( $proof );
		} finally {
			unset( self::$vwv_import_recovery[ spl_object_id( $proof ) ] );
		}
	}

	/**
	 * Revalidates a local review outside Admission callbacks.
	 *
	 * @since 1.0.0
	 * @param object $proof Actual request-local review object.
	 * @param array  $request Exact old or successor request.
	 * @param string $phase Required local phase.
	 * @return array|WP_Error Captured review or refusal.
	 */
	private static function vwv_import_recovery_current( object $proof, array $request, $phase ) {
		$entry = self::$vwv_import_recovery[ spl_object_id( $proof ) ] ?? null;
		if ( ! is_array( $entry ) || $entry['object'] !== $proof || $entry['phase'] !== $phase || ! self::$vwv_fence || $entry['owner'] !== self::$vwv_fence['owner'] || $entry['handle'] !== self::$vwv_fence['handle'] || $entry['frames'] !== self::$vwv_fence['frames'] || microtime( true ) > $entry['deadline'] || get_current_user_id() !== $entry['request']['actor'] || ! current_user_can( 'manage_vwv' ) || '' === $entry['session'] || wp_get_session_token() !== $entry['session'] || is_wp_error( self::vwv_fence_request( $request ) ) ) {
			return self::vwv_error( 'recovery_proof' );
		}
		$expected = $entry['request'];
		if ( 'rotated' === $phase ) {
			$expected['claim'] = $entry['successor'];
		}
		if ( $request !== $expected || VWV_Admission::vwv_read() !== ( 'rotated' === $phase ? $entry['after'] : $entry['prior'] ) || self::vwv_fence_evidence( $entry['binding'] ) !== $entry['boundary'] || self::vwv_import_context( 'verify', $request['actor'], $request['root'] ) !== $request['context'] ) {
			return self::vwv_error( 'recovery_changed' );
		}
		return $entry;
	}

	/**
	 * Consumes one exact candidate without native reads or CAS rebasing.
	 *
	 * @since 1.0.0
	 * @param object $proof Live opaque review.
	 * @param array  $candidate First complete Admission CAS candidate.
	 * @param array  $request Exact original request.
	 * @param string $successor Newly generated successor claim.
	 * @return array|WP_Error Typed immutable historical receipt.
	 */
	public static function vwv_import_recovery_claim( object $proof, array $candidate, array $request, $successor ) {
		$key   = spl_object_id( $proof );
		$entry = self::$vwv_import_recovery[ $key ] ?? null;
		if ( is_array( $entry ) ) {
			self::$vwv_import_recovery[ $key ]['phase'] = 'invalid';
		}
		if ( ! is_array( $entry ) || $entry['object'] !== $proof || 'reviewed' !== $entry['phase'] || ! self::$vwv_fence || $entry['owner'] !== self::$vwv_fence['owner'] || $entry['handle'] !== self::$vwv_fence['handle'] || $entry['frames'] !== self::$vwv_fence['frames'] || microtime( true ) > $entry['deadline'] || $candidate !== $entry['prior'] || $request !== $entry['request'] || ! self::vwv_hex( $successor, 64 ) || $successor === $request['claim'] ) {
			return self::vwv_error( 'recovery_conflict' );
		}
		$row = $candidate['imports']['batches'][ $request['batch'] ]['rows'][ $request['index'] ];
		foreach ( $row['recovery_history'] ?? array() as $previous ) {
			if ( $successor === $previous['prior_claim'] || $successor === $previous['successor_claim'] ) {
				return self::vwv_error( 'recovery_conflict' );
			}
		}
		$history                                        = array(
			'schema'          => 1,
			'manager'         => $request['actor'],
			'reviewed_at'     => $entry['reviewed'],
			'operation'       => $request['operation'],
			'mapping'         => $row['mapping'],
			'prior_claim'     => $row['claim'],
			'prior_status'    => $row['status'],
			'prior_error'     => $row['error'],
			'successor_claim' => $successor,
		);
		self::$vwv_import_recovery[ $key ]['phase']     = 'consumed';
		self::$vwv_import_recovery[ $key ]['successor'] = $successor;
		self::$vwv_import_recovery[ $key ]['history']   = $history;
		return $history;
	}

	/**
	 * Verifies the exact committed rotation before normal successor application.
	 *
	 * @since 1.0.0
	 * @param object $proof Consumed old-claim review.
	 * @param array  $rotated Actual successful Admission return value.
	 * @param string $successor Exact newly committed claim.
	 * @return true|WP_Error Live successor authority or a retained interruption.
	 */
	public static function vwv_import_recovery_rotated( object $proof, array $rotated, $successor ) {
		$key   = spl_object_id( $proof );
		$entry = self::$vwv_import_recovery[ $key ] ?? null;
		if ( ! is_array( $entry ) || $entry['object'] !== $proof || 'consumed' !== $entry['phase'] || $successor !== $entry['successor'] ) {
			return self::vwv_error( 'recovery_conflict' );
		}
		self::$vwv_import_recovery[ $key ]['phase'] = 'invalid';
		$request                                    = $entry['request'];
		$expected                                   = $entry['prior'];
		$row                                        = $expected['imports']['batches'][ $request['batch'] ]['rows'][ $request['index'] ];
		$row['recovery_history']                    = $row['recovery_history'] ?? array();
		$row['recovery_history'][]                  = $entry['history'];
		$row['claim']                               = $successor;
		$row['status']                              = 'processing';
		$row['error']                               = '';
		$expected['imports']['batches'][ $request['batch'] ]['rows'][ $request['index'] ] = $row;
		$expected['imports']['mappings'][ $row['mapping'] ]                               = array(
			'operation' => $row['operation'],
			'batch'     => $request['batch'],
			'claim'     => $successor,
			'status'    => 'processing',
			'file'      => 0,
			'pull_hash' => 1 === count( $row['sources'] ) ? $row['sources'][0]['sha256'] : '',
		);
		$expected['revision'] = $entry['prior']['revision'] + 1;
		if ( $rotated !== $expected ) {
			return self::vwv_error( 'recovery_conflict' );
		}
		self::$vwv_import_recovery[ $key ]['phase'] = 'rotated';
		self::$vwv_import_recovery[ $key ]['after'] = $rotated;
		$request['claim']                           = $successor;
		$verified                                   = self::vwv_import_recovery_current( $proof, $request, 'rotated' );
		if ( is_wp_error( $verified ) ) {
			self::$vwv_import_recovery[ $key ]['phase'] = 'invalid';
			return $verified;
		}
		return true;
	}

	/**
	 * Reconciles by reading immutable native receipts; never repeats unknown effects.
	 *
	 * @since 1.0.0
	 * @param array       $request Actual Imports reconciliation request.
	 * @param object|null $review Optional live reviewed old-claim proof.
	 * @return int|array|WP_Error Actual native result or proved fresh absence.
	 */
	public static function vwv_reconcile( array $request, ?object $review = null ) {
		if ( ! self::vwv_request( $request ) || is_wp_error( self::vwv_fence_request( $request ) ) ) {
			return self::vwv_error( 'request' );
		}
		$state            = VWV_Admission::vwv_read();
		$context          = self::vwv_import_context( 'verify', $request['actor'] ?? 0, $request['root'] ?? '' );
		$entry            = is_array( $state ) ? ( $state['imports']['batches'][ $request['batch'] ?? '' ]['rows'][ $request['index'] ?? -1 ] ?? null ) : null;
		$expected_context = $request['context'] ?? null;
		if ( is_wp_error( $context ) || $context !== $expected_context || ! is_array( $entry ) || ! in_array( $entry['status'] ?? null, array( 'processing', 'uncertain' ), true ) || ( $entry['operation'] ?? null ) !== ( $request['operation'] ?? null ) || ( $entry['claim'] ?? null ) !== ( $request['claim'] ?? null ) || ( $entry['row'] ?? null ) !== ( $request['row'] ?? null ) ) {
			return self::vwv_error( 'reconcile' );
		}
		$runtime = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		$effect  = is_array( $runtime ) ? ( $runtime['effects'][ $request['operation'] ?? '' ] ?? null ) : null;
		if ( is_wp_error( $runtime ) || ! self::vwv_hex( $request['claim'] ?? null, 64 ) ) {
			return self::vwv_error( 'reconcile' );
		}
		if ( null === $effect ) {
			if ( false === $request['fresh'] && null !== $review ) {
				$verified = self::vwv_import_recovery_current( $review, $request, 'reviewed' );
				if ( is_wp_error( $verified ) ) {
					return $verified;
				}
				return array(
					'absent'    => true,
					'quiescent' => true,
					'claim'     => $request['claim'],
				);
			}
			return true === ( $request['fresh'] ?? null ) ? array(
				'absent'    => true,
				'quiescent' => true,
				'claim'     => $request['claim'],
			) : self::vwv_error( 'unknown_effect' );
		}
		if ( self::vwv_digest( array( $request['row'], $request['revision'], $request['source_metadata'] ) ) !== $effect['digest'] ) {
			return self::vwv_error( 'reconcile' );
		}
		$ids = $effect['file'] ? array( $effect['file'] ) : get_posts(
			array(
				'post_type'      => 'vwv_file',
				'post_status'    => 'private',
				'name'           => 'vwv-import-' . $request['operation'],
				'posts_per_page' => 2,
				'fields'         => 'ids',
				'no_found_rows'  => true,
			)
		);
		if ( 1 !== count( $ids ) ) {
			return self::vwv_error( 'unknown_effect' );
		}
		$record  = VWV_Store::vwv_record( (int) $ids[0] );
		$receipt = is_array( $record ) ? ( $record['integration']['import'] ?? null ) : null;
		return is_array( $receipt ) && ( $receipt['operation'] ?? null ) === $request['operation'] && true === ( $receipt['complete'] ?? null ) ? (int) $ids[0] : self::vwv_error( 'unknown_effect' );
	}

	/**
	 * Saves actual automatic choices or queues an exact generation-bound native job.
	 *
	 * @since 1.0.0
	 * @param string $operation Automatic, queue or schedule.
	 * @param int    $actor Actual manager.
	 * @param array  $request Typed existing Source UI request.
	 * @return array|WP_Error Actual existing native receipt.
	 */
	public static function vwv_queue( $operation, $actor, array $request ) {
		if ( get_current_user_id() !== $actor || ! user_can( $actor, 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return self::vwv_error( 'actor' );
		}
		if ( 'automatic' === $operation ) {
			if ( array_diff( array_keys( $request ), array( 'auto_protect', 'auto_types', 'auto_roles' ) ) ) {
				return self::vwv_error( 'settings' );
			}
			return VWV_Store::vwv_save_settings( $request );
		}
		if ( ! in_array( $operation, array( 'queue', 'schedule' ), true ) || is_wp_error( self::vwv_payload( $request ) ) || $request['actor'] !== $actor || ( 'schedule' === $operation ) !== ( '' === $request['batch'] ) ) {
			return self::vwv_error( 'queue' );
		}
		if ( 'schedule' === $operation ) {
			$state   = VWV_Admission::vwv_read();
			$runtime = is_array( $state ) ? self::vwv_state( $state ) : self::vwv_error( 'state' );
			if ( is_wp_error( $runtime ) ) {
				return $runtime;
			}
			$id = $runtime['schedules'][ self::vwv_digest( $request ) ] ?? 0;
			if ( $id ) {
				$status = VWV_Jobs::vwv_status( $id, 'source_import', $request );
				if ( ! is_wp_error( $status ) && in_array( $status['status'], array( 'pending', 'running' ), true ) ) {
					return array(
						'id'      => $id,
						'type'    => 'source_import',
						'payload' => $request,
					);
				}
				return new WP_Error( 'vwv_source_runtime_schedule_retained', __( 'Review the existing folder pull before scheduling another run.', 'vaultweave' ) );
			}
		}
		return self::vwv_enqueue( $request, 'initial', 'schedule' === $operation ? time() + $request['interval'] : 0 );
	}

	/**
	 * Checks or queues the current manager's ordinary local import batch via WP-CLI.
	 *
	 * @since 1.0.0
	 * @param array  $principal Request-local operator principal for the current CLI actor.
	 * @param string $root      Configured local root identifier.
	 * @param string $batch     Immutable prepared batch digest.
	 * @param bool   $queue     Register the ordinary source job after operator admission.
	 * @return array|WP_Error Retained batch progress with a queue receipt when requested.
	 */
	public static function vwv_cli_apply_import( array $principal, string $root, string $batch, bool $queue ): array|WP_Error {
		if ( ! defined( 'WP_CLI' ) || ! WP_CLI || ! class_exists( 'WP_CLI' ) || 'cli' !== ( $principal['channel'] ?? null ) || '' !== ( $principal['key'] ?? null ) || ! current_user_can( 'manage_vwv' ) || is_wp_error( VWV_API::vwv_verify_principal( $principal, 'import' ) ) ) {
			return self::vwv_error( 'actor' );
		}
		$user = WP_CLI::get_config( 'user' );
		if ( ( ! is_string( $user ) && ! is_int( $user ) ) || '' === (string) $user || 'media' === $root || str_starts_with( $root, 'remote-' ) || ! preg_match( '/^[a-z][a-z0-9_-]{0,63}$/D', $root ) || ! self::vwv_hex( $batch, 64 ) ) {
			return self::vwv_error( 'job_input' );
		}
		// The ordinary web worker still proves the Apache mapping and opens the import fence.
		$actor   = $principal['user'];
		$context = self::vwv_import_context( 'status', $actor, $root );
		if ( is_wp_error( $context ) || false !== ( $context['external'] ?? null ) ) {
			return self::vwv_error( 'job_configuration' );
		}
		$progress = VWV_Imports::vwv_status( $batch, $actor, $root, true );
		if ( is_wp_error( $progress ) || ! $queue ) {
			return $progress;
		}
		if ( ! $progress['pending'] ) {
			return $progress + array(
				'job'        => 0,
				'job_status' => 'not_needed',
			);
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$payload = array(
			'actor'         => $actor,
			'root'          => $root,
			'revision'      => $context['revision'],
			'configuration' => $context['configuration'],
			'interval'      => $state['sources']['roots'][ $root ]['interval'] ?? null,
			'batch'         => $batch,
			'engine'        => 'imports',
		);
		if ( is_wp_error( self::vwv_payload( $payload ) ) ) {
			return self::vwv_error( 'job_configuration' );
		}
		$receipt = self::vwv_enqueue( $payload, 'initial', 0 );
		if ( is_wp_error( $receipt ) ) {
			return $receipt;
		}
		$status = VWV_Jobs::vwv_status( $receipt['id'], $receipt['type'], $payload );
		return is_wp_error( $status ) ? $status : $progress + array(
			'job'        => $receipt['id'],
			'job_status' => $status['status'],
		);
	}

	/**
	 * Validates exact immutable native scheduling inputs.
	 *
	 * @since 1.0.0
	 * @param array $payload Existing typed source request.
	 * @return true|WP_Error
	 */
	private static function vwv_payload( array $payload ) {
		if ( isset( $payload['kind'] ) ) {
			return self::vwv_media_payload( $payload ); }
		if ( array_diff( array_keys( $payload ), array( 'actor', 'root', 'revision', 'configuration', 'interval', 'batch', 'engine' ) ) || ! is_int( $payload['actor'] ?? null ) || $payload['actor'] < 1 || ! get_userdata( $payload['actor'] ) || ! user_can( $payload['actor'], 'manage_vwv' ) || ! is_string( $payload['root'] ?? null ) || ! self::vwv_hex( $payload['revision'] ?? null, 32 ) || ! is_int( $payload['configuration'] ?? null ) || ! in_array( $payload['interval'] ?? null, array( 3600, 86400 ), true ) || ! is_string( $payload['batch'] ?? null ) || ( '' !== $payload['batch'] && ! self::vwv_hex( $payload['batch'], 64 ) ) || ! in_array( $payload['engine'] ?? null, array( 'imports', 'protection' ), true ) ) {
			return self::vwv_error( 'job_input' );
		}
		$state  = VWV_Admission::vwv_read();
		$choice = is_array( $state ) ? ( $state['sources']['roots'][ $payload['root'] ] ?? null ) : null;
		return is_array( $choice ) && true === ( $choice['enabled'] ?? null ) && ( $choice['revision'] ?? null ) === $payload['revision'] && ( $state['sources']['revision'] ?? null ) === $payload['configuration'] && ( '' !== $payload['batch'] || ( 'imports' === $payload['engine'] && true === ( $choice['pull_enabled'] ?? null ) && ( $choice['interval'] ?? null ) === $payload['interval'] ) ) ? true : self::vwv_error( 'job_configuration' );
	}

	/**
	 * Creates a real due-aware existing Store job and verifies exact native input.
	 *
	 * @since 1.0.0
	 * @param array  $payload Exact original UI request.
	 * @param string $predecessor Stable predecessor identity for bounded continuation.
	 * @param int    $due Initial native due timestamp or zero.
	 * @param array  $cycle Optional original recurring pull request.
	 * @return array|WP_Error
	 */
	private static function vwv_enqueue( array $payload, $predecessor, $due, array $cycle = array() ) {
		$type     = 'protection' === $payload['engine'] ? 'source_protection' : 'source_import';
		$id       = VWV_Store::vwv_job( $type, $payload, 'source:' . self::vwv_digest( array( $payload, $predecessor ) ), $due );
		$verified = is_wp_error( $id ) ? $id : ( isset( $payload['kind'] ) ? self::vwv_media_job( $id, $payload ) : VWV_Jobs::vwv_status( $id, $type, $payload ) );
		if ( is_wp_error( $verified ) ) {
			return self::vwv_error( 'job_save' );
		}
		if ( ! isset( $payload['kind'] ) && 'initial' === $predecessor && '' === $payload['batch'] && ! $cycle && ! in_array( $verified['status'] ?? null, array( 'pending', 'running' ), true ) ) {
			return new WP_Error( 'vwv_source_runtime_schedule_retained', __( 'Review the existing folder pull before scheduling another run.', 'vaultweave' ) );
		}
		if ( ! isset( $payload['kind'] ) && ( '' === $payload['batch'] || ( $cycle && 'complete' !== ( $verified['status'] ?? null ) ) ) ) {
			$saved = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $payload, $cycle, $predecessor ) {
					$runtime = self::vwv_state( $state );
					if ( is_wp_error( $runtime ) ) {
						return self::vwv_error( 'schedule_capacity' );
					}
					$registry = $cycle ? 'continuations' : 'schedules';
					$key      = $cycle ? $id : self::vwv_digest( $payload );
					$value    = $cycle ? $cycle : $id;
					$previous = $runtime[ $registry ][ $key ] ?? null;
					if ( null === $previous && count( $runtime[ $registry ] ) >= 2000 ) {
						$completed = $cycle ? VWV_Jobs::vwv_completed_source_continuations( $runtime['continuations'] ) : array();
						if ( ! $completed ) {
							return self::vwv_error( 'schedule_capacity' );
						}
						foreach ( $completed as $completed_id ) {
							unset( $runtime['continuations'][ $completed_id ] );
						}
					}
					if ( 'initial' === $predecessor && ! $cycle && null !== $previous && $previous !== $id ) {
						return new WP_Error( 'vwv_source_runtime_schedule_retained', __( 'Review the existing folder pull before scheduling another run.', 'vaultweave' ) );
					}
					$runtime[ $registry ][ $key ] = $value;
					$state['source_runtime']      = $runtime;
					return $state;
				}
			);
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
		}
		return array(
			'id'      => $id,
			'type'    => $type,
			'payload' => $payload,
		);
	}

	/**
	 * Prepares current native job input before entering the existing effect claim.
	 *
	 * @since 1.0.0
	 * @param array $payload Immutable original request.
	 * @param int   $id Native job ID.
	 * @return array|WP_Error
	 */
	public static function vwv_prepare_job( array $payload, $id ) {
		return is_wp_error( self::vwv_payload( $payload ) ) ? self::vwv_error( 'job_configuration' ) : array(
			'id'      => $id,
			'payload' => $payload,
		);
	}

	/**
	 * Executes existing bounded engines under genuine Jobs authority and continues.
	 *
	 * @since 1.0.0
	 * @param array $prepared Exact prepared internal job identity.
	 * @param array $payload Immutable original request.
	 * @param int   $id Current native job ID.
	 * @return true|WP_Error
	 */
	public static function vwv_execute_job( array $prepared, array $payload, $id ) {
		$type              = 'protection' === ( $payload['engine'] ?? null ) ? 'source_protection' : 'source_import';
		$facts             = array(
			'id'      => $id,
			'type'    => $type,
			'payload' => $payload,
		);
		$expected_prepared = array(
			'id'      => $id,
			'payload' => $payload,
		);
		if ( $prepared !== $expected_prepared || is_wp_error( self::vwv_payload( $payload ) ) || is_wp_error( self::vwv_job_proof( $facts ) ) || self::$vwv_job ) {
			return self::vwv_error( 'job' );
		}
		self::$vwv_job = $facts;
		try {
			if ( isset( $payload['kind'] ) ) {
				return self::vwv_media_execute( $payload, $id ); }
			$state = VWV_Admission::vwv_read();
			$cycle = '' === $payload['batch'] ? $payload : ( is_array( $state ) ? ( $state['source_runtime']['continuations'][ $id ] ?? array() ) : array() );
			$batch = $payload['batch'];
			if ( '' === $batch ) {
				$runtime = is_array( $state ) ? self::vwv_state( $state ) : $state;
				if ( ! is_array( $runtime ) || ( $runtime['schedules'][ self::vwv_digest( $payload ) ] ?? 0 ) !== $id ) {
					return self::vwv_error( 'schedule_registration' );
				}
				$result = VWV_Imports::vwv_pull( $payload['root'], $payload['actor'] );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$batch = $result['id'] ?? ( $result['batch'] ?? '' );
			}
			if ( ! self::vwv_hex( $batch, 64 ) ) {
				return self::vwv_error( 'batch' );
			}
			$execution = self::vwv_storage_begin( $batch );
			if ( is_wp_error( $execution ) ) {
				return $execution;
			}
			$result  = 'protection' === $payload['engine'] ? VWV_Protection::vwv_step( $batch, $payload['actor'], 10 ) : VWV_Imports::vwv_step( $batch, $payload['actor'], 10 );
			$storage = self::vwv_storage_after( $execution, $batch, $result );
			if ( is_wp_error( $storage ) ) {
				if ( is_array( $result ) && ! empty( $result['complete'] ) && empty( $result['uncertain'] ) && empty( $result['processing'] ) && empty( $result['review'] ) && empty( $result['error'] ) ) {
					return self::vwv_error( 'job_encryption_review' );
				}
				return $storage;
			}
			if ( is_wp_error( $result ) || ( $result['uncertain'] ?? 0 ) || ( $result['processing'] ?? 0 ) ) {
				return self::vwv_error( 'batch_review' );
			}
			if ( ( $result['pending'] ?? 0 ) > 0 ) {
				$next          = $payload;
				$next['batch'] = $batch;
				$queued        = self::vwv_enqueue( $next, (string) $id, 0, $cycle );
				return is_wp_error( $queued ) ? $queued : true;
			}
			if ( $cycle ) {
				$queued = self::vwv_enqueue( $cycle, (string) $id, time() + $cycle['interval'] );
				return is_wp_error( $queued ) ? $queued : true;
			}
			return true;
		} finally {
			self::$vwv_job                = array();
			self::$vwv_storage_executions = array();
		}
	}

	/**
	 * Requires genuine exact stopped-worker evidence, never an elapsed timeout.
	 *
	 * @since 1.0.0
	 * @param array $binding Exact current retained operation and claim.
	 * @return true|WP_Error
	 */
	private static function vwv_quiescence( array $binding ) {
		if ( ! isset( self::$vwv_bridge[2] ) || is_wp_error( self::vwv_fence_evidence( $binding ) ) ) {
			return self::vwv_error( 'quiescence' );
		}
		$result = call_user_func( self::$vwv_bridge[2], $binding );
		return is_array( $result ) && ( $result['binding'] ?? null ) === self::vwv_digest( $binding ) && true === ( $result['quiescent'] ?? null ) && self::vwv_hex( $result['evidence'] ?? null, 64 ) ? true : self::vwv_error( 'quiescence' );
	}

	/**
	 * Changes only native delivery lifecycle after real reviewed quiescence.
	 *
	 * @since 1.0.0
	 * @param array $request Exact current Protection transition request.
	 * @return array|WP_Error Actual native status transition receipt.
	 */
	public static function vwv_transition( array $request ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || get_current_user_id() !== ( $request['actor'] ?? null ) || ! current_user_can( 'manage_vwv' ) || ! in_array( $request['operation'] ?? null, array( 'protect', 'unprotect' ), true ) || ( $state['protection']['lease']['claim'] ?? null ) !== ( $request['claim'] ?? null ) || is_wp_error( self::vwv_quiescence( $request ) ) ) {
			return self::vwv_error( 'transition' );
		}
		$status = 'unprotect' === $request['operation'] ? 'pending' : 'protected';
		foreach ( $request['receipt']['maps'] as $map ) {
			if ( is_wp_error( self::vwv_fence_evidence( $request ) ) ) {
				return self::vwv_error( 'fence_changed' );
			}
			$record = VWV_Store::vwv_record( $map['file'] );
			if ( ! is_array( $record ) || ( $record['current'] ?? null ) !== $map['version'] || ! in_array( $record['status'] ?? null, array( 'protected', 'pending' ), true ) ) {
				return self::vwv_error( 'transition' );
			}
			$saved = VWV_Store::vwv_mutate_record(
				$map['file'],
				static function ( $candidate ) use ( $record, $status ) {
					return $candidate === $record ? array( 'status' => $status ) : self::vwv_error( 'transition_changed' );
				}
			);
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
		}
		return array(
			'claim'       => $request['claim'],
			'quiescent'   => true,
			'unprotected' => 'pending' === $status,
			'protected'   => 'protected' === $status,
		);
	}

	/**
	 * Validates the bounded receipt namespace while preserving unrelated state.
	 *
	 * @since 1.0.0
	 * @param array $state Fresh Admission state.
	 * @return array|WP_Error
	 */
	private static function vwv_state( array $state ) {
		$value = $state['source_runtime'] ?? array(
			'schema'  => 1,
			'effects' => array(),
		);
		if ( ! is_array( $value ) || 1 !== ( $value['schema'] ?? null ) || ! is_array( $value['effects'] ?? null ) || count( $value['effects'] ) > 2000 || strlen( wp_json_encode( $value ) ) > 2097152 ) {
			return self::vwv_error( 'state' );
		}
		$value += array(
			'schedules'     => array(),
			'continuations' => array(),
		);
		if ( ! is_array( $value['schedules'] ) || ! is_array( $value['continuations'] ) || count( $value['schedules'] ) > 2000 || count( $value['continuations'] ) > 2000 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $value['effects'] as $operation => $effect ) {
			if ( ! self::vwv_hex( $operation, 64 ) || ! is_array( $effect ) || ! self::vwv_hex( $effect['claim'] ?? null, 64 ) || ! self::vwv_hex( $effect['digest'] ?? null, 64 ) || ! self::vwv_hex( $effect['manifest'] ?? null, 64 ) || ! is_int( $effect['file'] ?? null ) || $effect['file'] < 0 || ! in_array( $effect['phase'] ?? null, array( 'started', 'complete' ), true ) ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $value['schedules'] as $key => $id ) {
			if ( ! self::vwv_hex( $key, 64 ) || ! is_int( $id ) || $id < 1 ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $value['continuations'] as $id => $payload ) {
			if ( ! is_int( $id ) || $id < 1 || ! is_array( $payload ) || '' !== ( $payload['batch'] ?? null ) || strlen( wp_json_encode( $payload ) ) > 65536 ) {
				return self::vwv_error( 'state' );
			}
		}
		return $value;
	}

	/**
	 * Checks the fixed trusted Imports callback envelope before dereferencing it.
	 *
	 * @since 1.0.0
	 * @param array $request Internal callback request, never browser authority.
	 * @return bool
	 */
	private static function vwv_request( array $request ) {
		$keys = array( 'batch', 'index', 'operation', 'claim', 'fresh', 'actor', 'root', 'revision', 'row', 'review', 'source_metadata', 'sources', 'references', 'context' );
		if ( array_diff( array_keys( $request ), $keys ) || array_diff( $keys, array_keys( $request ) ) || ! self::vwv_hex( $request['batch'], 64 ) || ! self::vwv_hex( $request['operation'], 64 ) || ! self::vwv_hex( $request['claim'], 64 ) || ! self::vwv_hex( $request['revision'], 32 ) || ! is_int( $request['index'] ) || $request['index'] < 0 || ! is_int( $request['actor'] ) || $request['actor'] < 1 || ! is_bool( $request['fresh'] ) || ! is_string( $request['root'] ) || strlen( wp_json_encode( $request ) ) > 4194304 ) {
			return false;
		}
		foreach ( array( 'row', 'review', 'source_metadata', 'sources', 'references', 'context' ) as $key ) {
			if ( ! is_array( $request[ $key ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Tests an exact lowercase hexadecimal internal identity.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate.
	 * @param int   $length Required length.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value );
	}

	/**
	 * Digests private typed identities without exporting their data.
	 *
	 * @since 1.0.0
	 * @param mixed $value Internal native value.
	 * @return string
	 */
	public static function vwv_digest( $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Returns a translated error without private root or credential disclosure.
	 *
	 * @since 1.0.0
	 * @param string $code Stable diagnostic suffix.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_source_runtime_' . $code, __( 'The source operation needs current configuration, permission or recovery evidence before it can continue.', 'vaultweave' ) );
	}
	/**
	 * Digests immutable candidate intent without mutable progress fields.
	 *
	 * @param array $receipt Validated attachment receipt.
	 * @return string
	 */
	private static function vwv_media_digest( array $receipt ) {
		return self::vwv_digest( array_diff_key( $receipt, array_flip( array( 'phase', 'job', 'payload_digest', 'reason', 'batch' ) ) ) );
	}

	/**
	 * Verifies only the exact newly queued native candidate job for its uploader.
	 *
	 * This is not a general Jobs-status endpoint. Native Jobs still owns claiming,
	 * execution and uncertain-effect recovery.
	 *
	 * @param int   $id Existing Store job ID.
	 * @param array $payload Exact server-built candidate payload.
	 * @return true|WP_Error
	 */
	private static function vwv_media_job( $id, array $payload ) {
		$state = VWV_Admission::vwv_read();
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, '_vwv_job', false );
		$job  = 1 === count( $rows ) ? $rows[0] : null;
		return ! is_wp_error( $state ) && is_int( $id ) && $id > 0 && 'vwv_job' === get_post_type( $id ) && is_array( $job ) && self::vwv_hex( $job['key'] ?? null, 64 ) && ( $state['jobs'][ $job['key'] ] ?? null ) === $id && 'source_protection' === ( $job['type'] ?? null ) && ( $job['payload'] ?? null ) === $payload && in_array( $job['status'] ?? null, array( 'pending', 'running', 'complete' ), true ) ? true : self::vwv_error( 'candidate_job' );
	}

	/**
	 * Verifies the actual held Media Protection fence without recursive contexts.
	 *
	 * The complete existing fence verifier still checks every nested identity at
	 * effect entry and exit. This narrow context bridge cannot open a fence.
	 *
	 * @param int $actor Original current or genuinely claimed-job subject.
	 * @return int|WP_Error Exact actual native attachment or failure.
	 */
	private static function vwv_media_fence( $actor ) {
		$held   = self::$vwv_fence;
		$frames = $held['frames'] ?? array();
		$frame  = $frames[0] ?? array();
		if ( ! $held || ! ( $held['handle'] instanceof SplFileObject ) || ! ( $held['owner'] instanceof stdClass ) || count( $frames ) < 1 || count( $frames ) > 2 || 'protection' !== ( $frame['domain'] ?? null ) || ! in_array( $frame['operation'] ?? null, array( 'protect', 'step' ), true ) || 'media' !== ( $frame['selector'] ?? null ) || ( $frame['actor'] ?? null ) !== $actor || ! is_int( $frame['attachment'] ?? null ) || $frame['attachment'] < 1 ) {
			return self::vwv_error( 'media_fence' ); }
		try {
			$path   = $held['path'];
			$handle = $held['handle'];
			clearstatcache( true, $path );
			$info = new SplFileInfo( $path );
			$stat = $handle->fstat();
			$handle->rewind();
			if ( ! is_array( $stat ) || $info->isLink() || ! $info->isFile() || ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || $info->getInode() !== $stat['ino'] || $info->getSize() !== $stat['size'] || array_intersect_key( $stat, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) !== array_intersect_key( $held['stat'], array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) || $handle->fread( 4096 ) !== $held['marker'] ) {
				return self::vwv_error( 'media_fence' ); }
			$fresh = self::vwv_fence_scope( 'protection', $frame['operation'], $actor, 'media', $frame['object'] );
			$state = VWV_Admission::vwv_read();
			$lease = is_array( $state ) ? ( $state['protection']['lease'] ?? array() ) : array();
			$entry = is_array( $state ) ? ( $state['protection']['entries'][ $lease['entry'] ?? '' ] ?? array() ) : array();
			if ( is_wp_error( $fresh ) || $fresh !== $frame || ! self::vwv_hex( $lease['claim'] ?? null, 64 ) || ( $lease['actor'] ?? null ) !== $actor || ( $lease['selector'] ?? null ) !== 'media' || ( $lease['attachment'] ?? null ) !== $frame['attachment'] || ( $lease['config'] ?? null ) !== ( $entry['config'] ?? null ) || ( $entry['selector'] ?? null ) !== 'media' || ( $entry['attachment'] ?? null ) !== $frame['attachment'] || ( $entry['revision'] ?? null ) !== $frame['revision'] || ! in_array( $entry['status'] ?? null, array( 'prepared', 'protected' ), true ) ) {
				return self::vwv_error( 'media_fence' ); }
			if ( 2 === count( $frames ) && ( 'step' !== $frame['operation'] || 'imports' !== ( $frames[1]['domain'] ?? null ) || 'step' !== ( $frames[1]['operation'] ?? null ) || ( $frames[1]['object'] ?? null ) !== $frame['object'] || ( $frames[1]['identity'] ?? null ) !== $frame['identity'] || ( $frames[1]['actor'] ?? null ) !== $actor || ( $frames[1]['selector'] ?? null ) !== 'media' || ( $frames[1]['revision'] ?? null ) !== $frame['revision'] || ( $frames[1]['generation'] ?? null ) !== $frame['generation'] ) ) {
				return self::vwv_error( 'media_fence' ); }
			return $frame['attachment'];
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'media_fence' );
		}
	}

	/**
	 * Validates finite candidate input and actual current native ownership.
	 *
	 * @param array $payload Immutable existing Jobs payload.
	 * @return true|WP_Error
	 */
	private static function vwv_media_payload( array $payload ) {
		$keys = array( 'schema', 'engine', 'kind', 'actor', 'root', 'revision', 'configuration', 'candidates' );
		if ( array_diff( array_keys( $payload ), $keys ) || array_diff( $keys, array_keys( $payload ) ) || 1 !== $payload['schema'] || 'protection' !== $payload['engine'] || 'candidates' !== $payload['kind'] || 'media' !== $payload['root'] || ! is_int( $payload['actor'] ) || $payload['actor'] < 1 || ! get_userdata( $payload['actor'] ) || ! self::vwv_hex( $payload['revision'], 32 ) || ! is_int( $payload['configuration'] ) || ! is_array( $payload['candidates'] ) || ! array_is_list( $payload['candidates'] ) || ! $payload['candidates'] || count( $payload['candidates'] ) > 10 ) {
			return self::vwv_error( 'candidate_payload' ); }
		$choices = VWV_Source_UI::vwv_configuration();
		if ( is_wp_error( $choices ) || true !== ( $choices['roots']['media']['enabled'] ?? false ) || ( $choices['roots']['media']['revision'] ?? null ) !== $payload['revision'] || $choices['revision'] !== $payload['configuration'] ) {
			return self::vwv_error( 'candidate_configuration' ); }
		$seen = array();
		foreach ( $payload['candidates'] as $candidate ) {
			if ( ! is_array( $candidate ) || array_keys( $candidate ) !== array( 'attachment', 'receipt', 'digest' ) || ! is_int( $candidate['attachment'] ) || $candidate['attachment'] < 1 || isset( $seen[ $candidate['attachment'] ] ) || ! self::vwv_hex( $candidate['receipt'], 64 ) || ! self::vwv_hex( $candidate['digest'], 64 ) ) {
				return self::vwv_error( 'candidate_input' ); }
			$seen[ $candidate['attachment'] ] = true;
			$post                             = get_post( $candidate['attachment'] );
			$receipt                          = VWV_Source_Upload::vwv_receipt( $candidate['attachment'] );
			if ( ! $post || 'attachment' !== $post->post_type || ! user_can( $payload['actor'], 'upload_files' ) || ! user_can( $payload['actor'], 'edit_post', $candidate['attachment'] ) || ! is_array( $receipt ) || ( $receipt['receipt'] ?? null ) !== $candidate['receipt'] || self::vwv_media_digest( $receipt ) !== $candidate['digest'] || $receipt['revision'] !== $payload['revision'] || $receipt['configuration'] !== $payload['configuration'] || '' === $receipt['generation'] || ( ! user_can( $payload['actor'], 'manage_vwv' ) && ( (int) $post->post_author !== $payload['actor'] || ! user_can( $payload['actor'], 'upload_vwv' ) || ! user_can( $payload['actor'], 'manage_own_vwv' ) ) ) || is_wp_error( VWV_Source_Upload::vwv_current( $candidate['attachment'], $receipt ) ) ) {
				return self::vwv_error( 'candidate_changed' ); }
		}
		return true;
	}

	/**
	 * Queues one exact ready attachment through the existing native Jobs engine.
	 *
	 * @param int   $attachment Actual native attachment.
	 * @param array $receipt Exact current ready receipt.
	 * @return array|WP_Error
	 */
	public static function vwv_media_queue( $attachment, array $receipt ) {
		$actor = get_current_user_id();
		if ( ! $actor && self::$vwv_job && ! is_wp_error( self::vwv_job_proof( self::$vwv_job ) ) ) {
			$actor = self::$vwv_job['payload']['actor']; }
		if ( VWV_Source_Upload::vwv_receipt( $attachment ) !== $receipt || 'ready' !== ( $receipt['phase'] ?? null ) || ( get_current_user_id() && '' === wp_get_session_token() ) ) {
			return self::vwv_error( 'candidate_queue' ); }
		$payload = array(
			'schema'        => 1,
			'engine'        => 'protection',
			'kind'          => 'candidates',
			'actor'         => $actor,
			'root'          => 'media',
			'revision'      => $receipt['revision'],
			'configuration' => $receipt['configuration'],
			'candidates'    => array(
				array(
					'attachment' => $attachment,
					'receipt'    => $receipt['receipt'],
					'digest'     => self::vwv_media_digest( $receipt ),
				),
			),
		);
		if ( is_wp_error( self::vwv_media_payload( $payload ) ) ) {
			return self::vwv_error( 'candidate_queue' ); }
		$predecessor = $receipt['job'] ? (string) $receipt['job'] : 'initial';
		$job         = self::vwv_enqueue( $payload, $predecessor, 0 );
		$next        = $receipt;
		if ( is_wp_error( $job ) ) {
			$next['phase']  = 'queue_failed';
			$next['reason'] = 'queue_unavailable'; } else {
			$next['phase']          = 'queued';
			$next['job']            = $job['id'];
			$next['payload_digest'] = self::vwv_digest( $payload ); }
			if ( ! VWV_Store::vwv_compare_metadata( $attachment, '_vwv_source_upload', $next, $receipt ) ) {
				return self::vwv_error( 'candidate_queue_changed' ); }
			return is_wp_error( $job ) ? $job : array(
				'phase' => 'queued',
				'job'   => $job['id'],
			);
	}

	/**
	 * Runs bounded exact candidate work under the existing active native job.
	 *
	 * @param array $payload Exact immutable Jobs payload.
	 * @param int   $id Current native job ID.
	 * @return true|WP_Error
	 */
	private static function vwv_media_execute( array $payload, $id ) {
		foreach ( $payload['candidates'] as $candidate ) {
			$attachment = $candidate['attachment'];
			$receipt    = VWV_Source_Upload::vwv_receipt( $attachment );
			if ( is_wp_error( self::vwv_job_proof( self::$vwv_job ) ) || ! is_array( $receipt ) || ( $receipt['job'] ?? null ) !== $id || ( $receipt['payload_digest'] ?? null ) !== self::vwv_digest( $payload ) || is_wp_error( VWV_Source_Upload::vwv_current( $attachment, $receipt ) ) ) {
				return self::vwv_error( 'candidate_job' ); }
			if ( 'complete' === $receipt['phase'] ) {
				continue; }
			if ( 'queued' !== $receipt['phase'] || is_wp_error( self::vwv_protection_context( 'protect', $payload['actor'], 'media', $attachment ) ) ) {
				return self::vwv_error( 'candidate_review' ); }
			$active          = $receipt;
			$active['phase'] = 'processing';
			if ( ! VWV_Store::vwv_compare_metadata( $attachment, '_vwv_source_upload', $active, $receipt ) ) {
				return self::vwv_error( 'candidate_changed' ); }
			$batch  = $active['batch'];
			$result = array();
			if ( '' === $batch ) {
				$result  = VWV_Protection::vwv_media( $attachment, $payload['actor'] );
				$batches = array();
				foreach ( is_array( $result ) ? ( $result['receipts'] ?? array() ) : array() as $entry ) {
					foreach ( $entry['batches'] as $value ) {
						$batches[] = $value; }
				}
				if ( 1 === count( array_unique( $batches ) ) ) {
					$batch = $batches[0]; }
				if ( ! is_wp_error( $result ) && ! self::vwv_hex( $batch, 64 ) ) {
					$result = self::vwv_error( 'candidate_batch' ); }
			}
			if ( ! is_wp_error( $result ) ) {
				$execution = self::vwv_storage_begin( $batch );
				if ( is_wp_error( $execution ) ) {
					$result = $execution;
				} else {
					$result  = VWV_Protection::vwv_step( $batch, $payload['actor'], 10 );
					$storage = self::vwv_storage_after( $execution, $batch, $result );
					if ( is_wp_error( $storage ) ) {
						$result = $storage;
					}
				}
			}
			if ( is_wp_error( self::vwv_job_proof( self::$vwv_job ) ) || is_wp_error( VWV_Source_Upload::vwv_current( $attachment, $active ) ) || is_wp_error( self::vwv_media_payload( $payload ) ) ) {
				return self::vwv_error( 'candidate_uncertain' ); }
			$next           = $active;
			$next['batch']  = $batch;
			$next['phase']  = is_wp_error( $result ) || ( $result['uncertain'] ?? 0 ) || ( $result['processing'] ?? 0 ) || ( $result['review'] ?? 0 ) || ( $result['error'] ?? 0 ) ? 'review' : ( ( $result['pending'] ?? 0 ) > 0 ? 'ready' : 'complete' );
			$next['reason'] = 'review' === $next['phase'] ? 'effect_review' : '';
			if ( 'complete' === $next['phase'] ) {
				$status  = VWV_Protection::vwv_status( 'media', $payload['actor'], $attachment );
				$entries = is_array( $status ) ? ( $status['receipts'] ?? array() ) : array();
				if ( 1 !== count( $entries ) || 'protected' !== ( $entries[0]['status'] ?? null ) || ( $entries[0]['members'] ?? 0 ) < 1 || $entries[0]['members'] !== $entries[0]['mapped'] ) {
					$next['phase']  = 'review';
					$next['reason'] = 'effect_unverified'; }
			}
			if ( ! VWV_Store::vwv_compare_metadata( $attachment, '_vwv_source_upload', $next, $active ) ) {
				return self::vwv_error( 'candidate_uncertain' ); }
			if ( 'ready' === $next['phase'] ) {
				$queued = self::vwv_media_queue( $attachment, $next );
				if ( is_wp_error( $queued ) ) {
					return $queued; }
			} elseif ( 'review' === $next['phase'] ) {
				return self::vwv_error( 'candidate_review' ); }
		}
		return true;
	}
	/**
	 * Verifies the actual enclosing protection fence for completed compaction.
	 *
	 * A returned digest is diagnostic and cannot replace another live call.
	 *
	 * @since 1.0.0
	 * @param int    $actor Actual current subject or claimed-job owner.
	 * @param string $selector Current approved source selector.
	 * @return array|WP_Error Exact current held-frame evidence or safe refusal.
	 */
	public static function vwv_compaction_fence( $actor, $selector ) {
		$verified = self::vwv_fence_current();
		$frames   = self::$vwv_fence['frames'] ?? array();
		$frame    = $frames[0] ?? array();
		$state    = VWV_Admission::vwv_read();
		$lease    = is_array( $state ) ? ( $state['protection']['lease'] ?? null ) : null;
		if ( is_wp_error( $verified ) || ! is_int( $actor ) || 1 > $actor || ! is_string( $selector ) || 1 !== count( $frames ) || 'protection' !== ( $frame['domain'] ?? null ) || 'protect' !== ( $frame['operation'] ?? null ) || ( $frame['actor'] ?? null ) !== $actor || ( $frame['selector'] ?? null ) !== $selector || ! is_array( $lease ) || ( $lease['actor'] ?? null ) !== $actor ) {
			return self::vwv_error( 'compaction_fence' );
		}
		$evidence = self::vwv_fence_evidence(
			array(
				'operation' => 'protect',
				'actor'     => $actor,
				'selector'  => $selector,
				'revision'  => $frame['revision'],
				'claim'     => $lease['claim'] ?? null,
			)
		);
		return is_wp_error( $evidence ) ? $evidence : array(
			'binding'    => self::vwv_digest( array( $frame, $evidence ) ),
			'generation' => $frame['generation'],
		);
	}
	/**
	 * Holds the existing native Source exclusion for one current Forms operation.
	 *
	 * @since 1.0.0
	 * @param string   $proof Request-local Runtime handle.
	 * @param callable $consume Entire synchronous native publication.
	 * @return mixed|WP_Error
	 */
	public static function vwv_with_form_fence( $proof, callable $consume ) {
		if ( ! self::vwv_hex( $proof, 64 ) ) {
			return self::vwv_error( 'form_proof' );
		}
		try {
			return self::vwv_with_fence( 'forms', 'import', get_current_user_id(), 'forms', $proof, $consume );
		} finally {
			foreach ( self::$vwv_proofs as $key => $entry ) {
				if ( 'forms' === ( $entry['domain'] ?? null ) && ( $entry['handle'] ?? null ) === $proof ) {
					unset( self::$vwv_proofs[ $key ] );
				}
			}
		}
	}

	/**
	 * Revalidates the actual held native fence outside a metadata CAS callback.
	 *
	 * @since 1.0.0
	 * @param string $proof Request-local Runtime handle.
	 * @return array|WP_Error Private exact frame evidence, never browser authority.
	 */
	public static function vwv_form_fence_evidence( $proof ) {
		$verified = self::vwv_fence_current();
		$frame    = self::$vwv_fence['frames'][0] ?? null;
		if ( is_wp_error( $verified ) || ! is_array( $frame ) || 1 !== count( self::$vwv_fence['frames'] ) || 'forms' !== $frame['domain'] || 'import' !== $frame['operation'] || $proof !== $frame['object'] ) {
			return self::vwv_error( 'form_fence' );
		}
		$live = VWV_Forms_Runtime::vwv_operation_current( $proof, 'import' );
		if ( is_wp_error( $live ) ) {
			return $live;
		}
		return array(
			'schema'      => 1,
			'receipt'     => $live['receipt']['id'],
			'effect'      => $live['receipt']['effect']['id'],
			'revision'    => $live['receipt']['revision'],
			'fingerprint' => $live['receipt']['effect']['fingerprint'],
			'generation'  => $frame['generation'],
			'identity'    => $frame['identity'],
		);
	}

	/**
	 * Derives a Forms frame without manufacturing an import batch or identity.
	 *
	 * @since 1.0.0
	 * @param int    $actor Actual native account, including a verified guest zero.
	 * @param string $selector Fixed Forms selector.
	 * @param string $proof Request-local Runtime handle.
	 * @return array|WP_Error
	 */
	private static function vwv_form_scope( $actor, $selector, $proof ) {
		if ( ! is_int( $actor ) || $actor < 0 || get_current_user_id() !== $actor || 'forms' !== $selector || ! self::vwv_hex( $proof, 64 ) || ! is_callable( self::$vwv_fence_readiness ) || ! is_callable( array( 'VWV_Forms_Runtime', 'vwv_operation_current' ) ) ) {
			return self::vwv_error( 'form_setup' );
		}
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms_Runtime::vwv_operation_current( $proof, 'import' );
		if ( is_wp_error( $live ) || ( $live['receipt']['user'] ?? null ) !== $actor || ! is_int( $live['mapping']['upload_owner'] ?? null ) || $live['mapping']['upload_owner'] < 1 || ! get_userdata( $live['mapping']['upload_owner'] ) || ! is_array( $live['sources'] ?? null ) || ! array_is_list( $live['sources'] ) || ! $live['sources'] || count( $live['sources'] ) > 100 ) {
			return self::vwv_error( 'form_subject' );
		}
		$session = wp_get_session_token();
		if ( $actor && '' === $session ) {
			return self::vwv_error( 'form_session' );
		}
		foreach ( $live['sources'] as $source ) {
			$base = is_string( $source['root'] ?? null ) ? realpath( $source['root'] ) : false;
			if ( ! $base || is_link( $source['root'] ) || wp_normalize_path( $base ) !== $source['root'] || ! is_string( $source['original'] ?? null ) || strlen( $source['original'] ) > 4096 || ! str_starts_with( $source['original'], rtrim( $source['root'], '/' ) . '/' ) ) {
				return self::vwv_error( 'form_source' );
			}
		}
		try {
			$generation = call_user_func( self::$vwv_fence_readiness );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'fence_setup' );
		}
		if ( ! self::vwv_hex( $generation, 64 ) ) {
			return self::vwv_error( 'fence_setup' );
		}
		$row      = $live['receipt'];
		$identity = self::vwv_digest( array( home_url( '/' ), VWV_Vault::vwv_root(), hash( 'sha256', wp_salt( 'auth' ) ), $actor, $session, $row['subject'], $row['continuity'], $row['id'], $row['effect']['id'], $row['effect']['fingerprint'], $row['revision'], $row['privacy_epoch'], $live['mapping'], $live['sources'], $live['facts']['items'], $generation ) );
		return array(
			'domain'     => 'forms',
			'operation'  => 'import',
			'actor'      => $actor,
			'selector'   => 'forms',
			'object'     => $proof,
			'attachment' => 0,
			'identity'   => $identity,
			'revision'   => $row['revision'],
			'generation' => $generation,
		);
	}

	/**
	 * Mints existing Store publication authority only after native byte checks.
	 *
	 * This method performs filesystem checks before Store's metadata callback.
	 * The opaque object is usable only during this exact real Source fence.
	 *
	 * @since 1.0.0
	 * @param string $handle Current Runtime handle.
	 * @param int    $file Actual pending native record.
	 * @param string $version Immutable native generation.
	 * @param array  $manifest Exact already-copied native version entry.
	 * @return object|WP_Error
	 */
	public static function vwv_form_publication_proof( $handle, $file, $version, array $manifest ) {
		$evidence = self::vwv_form_fence_evidence( $handle );
		$state    = VWV_Admission::vwv_read();
		$live     = is_wp_error( $state ) ? $state : VWV_Forms_Runtime::vwv_operation_current( $handle, 'import' );
		$record   = is_int( $file ) && $file > 0 ? VWV_Store::vwv_record( $file ) : null;
		$marker   = is_array( $record ) ? ( $record['integration']['forms'] ?? null ) : null;
		if ( is_wp_error( $evidence ) || is_wp_error( $live ) || ! is_array( $record ) || 'private' !== get_post_status( $file ) || 'pending' !== ( $record['status'] ?? null ) || ( $record['owner'] ?? null ) !== $live['mapping']['upload_owner'] || ( $record['current'] ?? null ) !== $version || ( $record['versions'][ $version ] ?? null ) !== $manifest || ! is_array( $marker ) || array_keys( $marker ) !== array( 'schema', 'receipt', 'effect', 'item', 'operation', 'revision', 'fingerprint', 'source_sha256', 'source_size', 'source_original', 'manifest' ) || 1 !== $marker['schema'] || $marker['receipt'] !== $live['receipt']['id'] || $marker['effect'] !== $live['receipt']['effect']['id'] || $marker['revision'] !== $live['receipt']['revision'] || $marker['fingerprint'] !== $live['receipt']['effect']['fingerprint'] || self::vwv_digest( $manifest ) !== $marker['manifest'] || ( $state['policies'][ $file ] ?? null ) !== VWV_Policy::vwv_defaults() || ! is_array( $manifest['members'] ?? null ) || ! $manifest['members'] || count( $manifest['members'] ) > 1000 || count( self::$vwv_proofs ) >= 1024 ) {
			return self::vwv_error( 'form_publication' );
		}
		$matches = 0;
		foreach ( $live['receipt']['effect']['items'] as $item ) {
			if ( $item['item'] === $marker['item'] && $item['operation'] === $marker['operation'] && ( $item['source'] ?? null ) === array(
				'original' => $marker['source_original'],
				'size'     => $marker['source_size'],
				'sha256'   => $marker['source_sha256'],
			) ) {
				++$matches;
			}
		}
		if ( 1 !== $matches ) {
			return self::vwv_error( 'form_source' );
		}
		foreach ( $manifest['members'] as $member ) {
			$path = VWV_Vault::vwv_root() . '/' . ( $member['path'] ?? '' );
			if ( ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) || ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || filesize( $path ) !== $member['size'] || hash_file( 'sha256', $path ) !== $member['sha256'] || file_exists( $member['original'] ) || is_link( $member['original'] ) ) {
				return self::vwv_error( 'form_integrity' );
			}
		}
		$object                                       = new stdClass();
		self::$vwv_proofs[ spl_object_id( $object ) ] = array(
			'domain'   => 'forms',
			'object'   => $object,
			'fence'    => self::$vwv_fence['owner'],
			'handle'   => $handle,
			'deadline' => microtime( true ) + 30,
			'evidence' => $evidence,
			'file'     => $file,
			'record'   => $record,
			'policy'   => $state['policies'][ $file ],
		);
		return $object;
	}

	/**
	 * Pure metadata authority from prevalidated native evidence, never fresh I/O.
	 *
	 * @since 1.0.0
	 * @param object     $proof Actual request-local opaque Source object.
	 * @param array|null $candidate Existing same-candidate Admission state.
	 * @param int        $file Optional exact expected native record.
	 * @return array|WP_Error
	 */
	private static function vwv_form_authority( object $proof, ?array $candidate, $file ) {
		$entry = self::$vwv_proofs[ spl_object_id( $proof ) ] ?? null;
		$frame = self::$vwv_fence['frames'][0] ?? null;
		if ( ! is_array( $entry ) || 'forms' !== $entry['domain'] || $entry['object'] !== $proof || ! is_array( $frame ) || ( self::$vwv_fence['owner'] ?? null ) !== $entry['fence'] || 'forms' !== $frame['domain'] || $frame['object'] !== $entry['handle'] || $frame['identity'] !== $entry['evidence']['identity'] || $frame['generation'] !== $entry['evidence']['generation'] || microtime( true ) > $entry['deadline'] || ! is_int( $file ) || $file < 0 || ( $file && $file !== $entry['file'] ) || get_current_user_id() !== $frame['actor'] ) {
			return self::vwv_error( 'form_proof' );
		}
		$state = null === $candidate ? VWV_Admission::vwv_read() : $candidate;
		$live  = is_wp_error( $state ) ? $state : ( is_callable( array( 'VWV_Forms_Runtime', 'vwv_operation_candidate' ) ) ? VWV_Forms_Runtime::vwv_operation_candidate( $entry['handle'], 'import', $state ) : self::vwv_error( 'form_candidate_bridge' ) );
		if ( is_wp_error( $live ) || $live['receipt']['id'] !== $entry['evidence']['receipt'] || $live['receipt']['effect']['id'] !== $entry['evidence']['effect'] || $live['receipt']['effect']['fingerprint'] !== $entry['evidence']['fingerprint'] || $live['receipt']['revision'] !== $entry['evidence']['revision'] || ( $state['policies'][ $entry['file'] ] ?? null ) !== $entry['policy'] || $live['mapping']['upload_owner'] !== $entry['record']['owner'] ) {
			return self::vwv_error( 'form_changed' );
		}
		return array(
			'file'     => $entry['file'],
			'record'   => $entry['record'],
			'policy'   => $entry['policy'],
			'evidence' => $entry['evidence'],
		);
	}

	/**
	 * Checks only the current candidate and already-held frame, without native I/O.
	 *
	 * @since 1.0.0
	 * @param string $handle Runtime handle validated before entering the callback.
	 * @param array  $state Actual existing Admission candidate.
	 * @param array  $evidence Prevalidated exact Source frame.
	 * @return array|WP_Error Current private Runtime facts.
	 */
	public static function vwv_form_candidate( $handle, array $state, array $evidence ) {
		$frame = self::$vwv_fence['frames'][0] ?? null;
		if ( ! is_array( $frame ) || 1 !== count( self::$vwv_fence['frames'] ) || ! is_object( self::$vwv_fence['owner'] ?? null ) || 'forms' !== $frame['domain'] || 'import' !== $frame['operation'] || $frame['object'] !== $handle || get_current_user_id() !== $frame['actor'] || ( $evidence['schema'] ?? null ) !== 1 || ( $evidence['identity'] ?? null ) !== $frame['identity'] || ( $evidence['generation'] ?? null ) !== $frame['generation'] ) {
			return self::vwv_error( 'form_fence' );
		}
		$live = is_callable( array( 'VWV_Forms_Runtime', 'vwv_operation_candidate' ) ) ? VWV_Forms_Runtime::vwv_operation_candidate( $handle, 'import', $state ) : self::vwv_error( 'form_candidate_bridge' );
		if ( is_wp_error( $live ) || ( $evidence['receipt'] ?? null ) !== $live['receipt']['id'] || ( $evidence['effect'] ?? null ) !== $live['receipt']['effect']['id'] || ( $evidence['revision'] ?? null ) !== $live['receipt']['revision'] || ( $evidence['fingerprint'] ?? null ) !== $live['receipt']['effect']['fingerprint'] ) {
			return self::vwv_error( 'form_changed' );
		}
		return $live;
	}

	/**
	 * Captures existing logical tuples before the actual native producer step.
	 *
	 * @param string $batch Actual batch.
	 * @return object|WP_Error Private execution owner.
	 */
	private static function vwv_storage_begin( string $batch ) {
		$state = VWV_Admission::vwv_read();
		$input = is_array( $state ) ? ( $state['imports']['batches'][ $batch ] ?? null ) : null;
		if ( ! is_array( $input ) || is_wp_error( self::vwv_job_proof( self::$vwv_job ) ) ) {
			return self::vwv_error( 'storage_execution' );
		}
		$before = array();
		foreach ( $input['rows'] as $row ) {
			$file = 0 < $row['file'] ? $row['file'] : ( $state['imports']['mappings'][ $row['mapping'] ?? '' ]['file'] ?? 0 );
			if ( $file > 0 ) {
				$record = VWV_Store::vwv_record( $file );
				if ( ! is_array( $record ) ) {
					return self::vwv_error( 'storage_record' );
				}
				foreach ( $record['versions'] ?? array() as $version => $entry ) {
					foreach ( $entry['members'] ?? array() as $member ) {
						$before[ $file . ':' . $version . ':' . $member['id'] ] = true;
					}
				}
			}
		}
		$owner = new stdClass();
		self::$vwv_storage_executions[ spl_object_id( $owner ) ] = array(
			'owner'     => $owner,
			'batch'     => $batch,
			'before'    => $before,
			'job'       => self::$vwv_job,
			'selection' => null,
			'terminal'  => false,
		);
		return $owner;
	}

	/**
	 * Selects only newly published members after the actual terminal producer return.
	 *
	 * @param object $execution Exact private execution owner.
	 * @param string $batch Actual batch.
	 * @return array|WP_Error Complete bounded new-member set.
	 */
	private static function vwv_storage_selection( object $execution, string $batch ) {
		$key   = spl_object_id( $execution );
		$owned = self::$vwv_storage_executions[ $key ] ?? null;
		$state = VWV_Admission::vwv_read();
		$input = is_array( $state ) ? ( $state['imports']['batches'][ $batch ] ?? null ) : null;
		if ( ! is_array( $owned ) || $owned['owner'] !== $execution || ! $owned['terminal'] || $owned['batch'] !== $batch || $owned['job'] !== self::$vwv_job || is_wp_error( self::vwv_job_proof( self::$vwv_job ) ) || ! is_array( $input ) ) {
			return self::vwv_error( 'storage_selection' );
		}
		$selected = array();
		$seen     = array();
		foreach ( $input['rows'] as $index => $row ) {
			if ( 'complete' !== $row['status'] ) {
				continue;
			}
			$publication = VWV_Imports::vwv_storage_publication( $batch, $index, $row['operation'], $row['claim'], $row['file'] );
			if ( is_wp_error( $publication ) ) {
				return $publication;
			}
			if ( 'protection' === self::$vwv_job['payload']['engine'] || isset( self::$vwv_job['payload']['kind'] ) ) {
				$protected = VWV_Protection::vwv_storage_publication( $batch, $input['actor'], $row['file'] );
				if ( is_wp_error( $protected ) ) {
					return $protected;
				}
			}
			foreach ( $publication['members'] as $member ) {
				$identity = $row['file'] . ':' . $member['version'] . ':' . $member['member'];
				if ( isset( $owned['before'][ $identity ] ) ) {
					continue;
				}
				if ( isset( $seen[ $identity ] ) || count( $selected ) >= 100 ) {
					return self::vwv_error( 'storage_member_limit' );
				}
				$seen[ $identity ] = true;
				$selected[]        = array(
					'batch'        => $batch,
					'index'        => $index,
					'operation'    => $row['operation'],
					'source_claim' => $row['claim'],
					'mapping'      => $row['mapping'],
					'file'         => $row['file'],
					'owner'        => $publication['owner'],
					'version'      => $member['version'],
					'member'       => $member['member'],
					'binding'      => $member['binding'],
					'size'         => $member['size'],
					'sha256'       => $member['sha256'],
				);
			}
		}
		self::$vwv_storage_executions[ $key ]['selection'] = $selected;
		self::$vwv_storage_executions[ $key ]['state']     = $state;
		return $selected;
	}

	/**
	 * Runs one fresh fenced storage effect and one postterminal metadata finalization.
	 *
	 * @param object $execution Private execution owner.
	 * @param int    $file Exact new file.
	 * @param string $version Exact new version.
	 * @param string $member Exact new member.
	 * @return array|WP_Error Actual finalized result.
	 */
	private static function vwv_with_storage( object $execution, int $file, string $version, string $member ) {
		$key   = spl_object_id( $execution );
		$owned = self::$vwv_storage_executions[ $key ] ?? null;
		$match = array();
		foreach ( is_array( $owned ) ? ( $owned['selection'] ?? array() ) : array() as $selected ) {
			if ( $selected['file'] === $file && $selected['version'] === $version && $selected['member'] === $member ) {
				$match[] = $selected;
			}
		}
		if ( ! is_array( $owned ) || $owned['owner'] !== $execution || 1 !== count( $match ) || $owned['job'] !== self::$vwv_job || 0 !== get_current_user_id() ) {
			return self::vwv_error( 'storage_execution' );
		}
		$selected = $match[0];
		$state    = VWV_Admission::vwv_read();
		$input    = is_array( $state ) ? ( $state['imports']['batches'][ $owned['batch'] ] ?? null ) : null;
		$domain   = 'protection' === self::$vwv_job['payload']['engine'] || isset( self::$vwv_job['payload']['kind'] ) ? 'protection' : 'imports';
		if ( ! is_array( $input ) || ( $owned['state'] ?? null ) !== $state ) {
			return self::vwv_error( 'storage_batch' );
		}
		$expected_state = $state;
		$proof          = new stdClass();
		$id             = spl_object_id( $proof );
		try {
			$result = self::vwv_with_fence(
				$domain,
				'step',
				$input['actor'],
				$input['root'],
				$owned['batch'],
				static function () use ( $proof, $id, $selected, $domain, $input, $execution, $expected_state ) {
					$state  = VWV_Admission::vwv_read();
					$record = VWV_Store::vwv_record( $selected['file'] );
					$scope  = self::vwv_fence_scope( $domain, 'step', $input['actor'], $input['root'], $selected['batch'] );
					$flags  = is_array( $state ) ? ( $state['file_services'] ?? null ) : null;
					if ( $state !== $expected_state || ! is_array( $flags ) || ! $flags['encryption'] || ! $flags['auto_encrypt'] || $flags['lease'] || ! is_array( $record ) || is_wp_error( $scope ) ) {
						return self::vwv_error( 'storage_setup' );
					}
					$source      = VWV_File_Services::vwv_storage( $selected['file'], $selected['version'], $selected['member'] );
					$publication = VWV_Imports::vwv_storage_publication( $selected['batch'], $selected['index'], $selected['operation'], $selected['source_claim'], $selected['file'] );
					if ( is_wp_error( $source ) || is_wp_error( $publication ) || $source['binding'] !== $selected['binding'] || $publication['owner'] !== $selected['owner'] || ( 'protection' === $domain && is_wp_error( VWV_Protection::vwv_storage_publication( $selected['batch'], $input['actor'], $selected['file'] ) ) ) ) {
						return self::vwv_error( 'storage_source' );
					}
					if ( null !== $source['storage'] ) {
						return array( array( 'already_encrypted' => true ) );
					}
					$lease                             = array(
						'claim'     => bin2hex( random_bytes( 16 ) ),
						'actor'     => 0,
						'session'   => hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) ),
						'operation' => 'encrypt',
						'file'      => $selected['file'],
						'binding'   => $selected['binding'],
						'authority' => array(
							'kind'             => 'source_storage_v1',
							'principal'        => $input['actor'],
							'job_id'           => self::$vwv_job['id'],
							'job_type'         => self::$vwv_job['type'],
							'payload_sha256'   => self::vwv_digest( self::$vwv_job['payload'] ),
							'execution_sha256' => self::vwv_digest( array( spl_object_id( $execution ), bin2hex( random_bytes( 16 ) ) ) ),
							'scope_sha256'     => self::vwv_digest( array( $selected, $scope, $state, $record ) ),
						),
					);
					self::$vwv_storage_children[ $id ] = array(
						'proof'       => $proof,
						'phase'       => 'effect',
						'deadline'    => microtime( true ) + 120,
						'selected'    => $selected,
						'job'         => self::$vwv_job,
						'scope'       => $scope,
						'fence'       => self::$vwv_fence['owner'],
						'base_state'  => $state,
						'base_record' => $record,
						'claim'       => array(
							'lease'    => $lease,
							'revision' => $flags['revision'] + 1,
						),
						'observation' => null,
					);
					return VWV_File_Runtime::vwv_automatic(
						$selected['file'],
						array(
							array(
								'version' => $selected['version'],
								'member'  => $selected['member'],
							),
						),
						$proof
					);
				}
			);
			if ( is_wp_error( $result ) || ! is_array( $result ) || 1 !== count( $result ) ) {
				return is_wp_error( $result ) ? $result : self::vwv_error( 'storage_effect' );
			}
			if ( array( 'already_encrypted' => true ) === $result[0] ) {
				if ( VWV_Admission::vwv_read() !== $state ) {
					return self::vwv_error( 'storage_progression' );
				}
				return $result[0];
			}
			$pending = $result[0];
			if ( 'storage_publication_pending' !== ( $pending['kind'] ?? null ) || ( $pending['claim'] ?? null ) !== ( self::$vwv_storage_children[ $id ]['claim'] ?? null ) || ( $pending['file'] ?? null ) !== $file ) {
				return self::vwv_error( 'storage_pending' );
			}
			self::$vwv_storage_children[ $id ]['phase'] = 'finalize';
			$finished                                   = VWV_File_Services::vwv_finish_storage( $proof, $file, $version, $member, $selected['binding'], $pending['claim'], $pending['publication'] );
			if ( is_wp_error( $finished ) ) {
				return $finished;
			}
			$after                                  = VWV_Admission::vwv_read();
			$expected                               = $state;
			$expected['revision']                  += 2;
			$expected['file_services']['revision'] += 2;
			if ( $after !== $expected ) {
				return self::vwv_error( 'storage_progression' );
			}
			self::$vwv_storage_executions[ $key ]['state'] = $after;
			return $finished;
		} finally {
			unset( self::$vwv_storage_children[ $id ] );
		}
	}

	/**
	 * Normalizes only this storage transaction's mutable namespace fields.
	 *
	 * @param array $state Actual Admission state.
	 * @return array Exact invariant projection.
	 */
	private static function vwv_storage_state_projection( array $state ) {
		unset( $state['revision'], $state['file_services']['lease'], $state['file_services']['revision'] );
		return $state;
	}

	/**
	 * Normalizes only the selected storage slot and publication receipt.
	 *
	 * @param array  $record Actual native record.
	 * @param string $key Selected immutable tuple.
	 * @return array Exact invariant projection.
	 */
	private static function vwv_storage_record_projection( array $record, string $key ) {
		unset( $record['integration']['file_services']['storage'][ $key ], $record['integration']['file_services']['publication'] );
		if ( empty( $record['integration']['file_services']['storage'] ) ) {
			unset( $record['integration']['file_services']['storage'] );
		}
		if ( empty( $record['integration']['file_services'] ) ) {
			unset( $record['integration']['file_services'] );
		}
		return $record;
	}

	/**
	 * Refreshes genuine native storage authority outside conditional callbacks.
	 *
	 * @param object $proof Exact privately retained child.
	 * @param int    $file Actual file.
	 * @param string $version Actual version.
	 * @param string $member Actual member.
	 * @param string $binding Actual logical binding.
	 * @param string $purpose Effect or metadata finalization.
	 * @return array|WP_Error Storage-only authority.
	 */
	public static function vwv_verify_storage( object $proof, int $file, string $version, string $member, string $binding, string $purpose ) {
		$id    = spl_object_id( $proof );
		$child = self::$vwv_storage_children[ $id ] ?? null;
		if ( ! is_array( $child ) || $child['proof'] !== $proof || ! in_array( $purpose, array( 'effect', 'finalize' ), true ) || $child['phase'] !== $purpose || microtime( true ) > $child['deadline'] || $child['job'] !== self::$vwv_job || 0 !== get_current_user_id() || is_wp_error( self::vwv_job_proof( self::$vwv_job ) ) ) {
			return self::vwv_error( 'storage_authority' );
		}
		$selected = $child['selected'];
		if ( array( $file, $version, $member, $binding ) !== array( $selected['file'], $selected['version'], $selected['member'], $selected['binding'] ) || ( 'effect' === $purpose && ( ( self::$vwv_fence['owner'] ?? null ) !== $child['fence'] || is_wp_error( self::vwv_fence_current() ) ) ) || ( 'finalize' === $purpose && self::$vwv_fence ) ) {
			return self::vwv_error( 'storage_scope' );
		}
		$scope       = self::vwv_fence_scope( $child['scope']['domain'], 'step', $child['scope']['actor'], $child['scope']['selector'], $selected['batch'] );
		$state       = VWV_Admission::vwv_read();
		$record      = VWV_Store::vwv_record( $file );
		$source      = VWV_File_Services::vwv_storage( $file, $version, $member );
		$publication = VWV_Imports::vwv_storage_publication( $selected['batch'], $selected['index'], $selected['operation'], $selected['source_claim'], $file );
		if ( is_wp_error( $scope ) || $scope !== $child['scope'] || ! is_array( $state ) || ! is_array( $record ) || is_wp_error( $source ) || $source['binding'] !== $binding || is_wp_error( $publication ) || $publication['owner'] !== $selected['owner'] || self::vwv_storage_state_projection( $state ) !== self::vwv_storage_state_projection( $child['base_state'] ) || self::vwv_storage_record_projection( $record, $version . ':' . $member ) !== self::vwv_storage_record_projection( $child['base_record'], $version . ':' . $member ) ) {
			return self::vwv_error( 'storage_changed' );
		}
		if ( 'protection' === $child['scope']['domain'] && is_wp_error( VWV_Protection::vwv_storage_publication( $selected['batch'], $child['scope']['actor'], $file ) ) ) {
			return self::vwv_error( 'storage_source' );
		}
		$flags  = $state['file_services'] ?? array();
		$base   = $child['base_state']['file_services'];
		$before = $flags === $base;
		$held   = ( $flags['lease'] ?? null ) === $child['claim']['lease'] && ( $flags['revision'] ?? null ) === $child['claim']['revision'];
		if ( ( ! $before && ! $held ) || ( 'finalize' === $purpose && ! $held ) ) {
			return self::vwv_error( 'storage_claim' );
		}
		$receipt = $record['integration']['file_services']['publication'] ?? null;
		$prior   = $child['base_record']['integration']['file_services']['publication'] ?? null;
		if ( $receipt !== $prior && ( ! is_array( $receipt ) || ( $receipt['claim'] ?? null ) !== $child['claim']['lease']['claim'] || ( $receipt['revision'] ?? null ) !== $child['claim']['revision'] || ( $receipt['operation'] ?? null ) !== 'encrypt' || ( $receipt['version'] ?? null ) !== $version || ( $receipt['member'] ?? null ) !== $member || ( $receipt['binding'] ?? null ) !== $binding || ! in_array( $receipt['phase'] ?? null, array( 'reserved', 'cutover', 'complete' ), true ) ) ) {
			return self::vwv_error( 'storage_publication' );
		}
		self::$vwv_storage_children[ $id ]['observation'] = array(
			'state'   => $state,
			'record'  => $record,
			'purpose' => $purpose,
		);
		return self::vwv_storage_authority( $proof, $state, $file, $record, $child['claim'], $purpose );
	}

	/**
	 * Compares an explicit candidate to fresh privately captured native observations.
	 *
	 * This method has no native, provider, filesystem or persistence effects.
	 *
	 * @param object $proof Exact retained child.
	 * @param array  $state Actual Admission candidate.
	 * @param int    $file Actual file.
	 * @param array  $record Actual native record candidate.
	 * @param array  $claim Exact preallocated worker claim.
	 * @param string $purpose Effect or finalization.
	 * @return array|WP_Error Pure storage-only authority.
	 */
	public static function vwv_storage_authority( object $proof, array $state, int $file, array $record, array $claim, string $purpose ) {
		$child = self::$vwv_storage_children[ spl_object_id( $proof ) ] ?? null;
		$seen  = is_array( $child ) ? $child['observation'] : null;
		if ( ! is_array( $child ) || $child['proof'] !== $proof || $child['phase'] !== $purpose || microtime( true ) > $child['deadline'] || ! is_array( $seen ) || $seen['purpose'] !== $purpose || $state !== $seen['state'] || $record !== $seen['record'] || $claim !== $child['claim'] || $file !== $child['selected']['file'] ) {
			return self::vwv_error( 'storage_candidate' );
		}
		return array(
			'operation' => 'encrypt',
			'file'      => $file,
			'version'   => $child['selected']['version'],
			'member'    => $child['selected']['member'],
			'binding'   => $child['selected']['binding'],
			'owner'     => $child['selected']['owner'],
			'principal' => $child['scope']['actor'],
			'claim'     => $claim,
		);
	}

	/**
	 * Performs selected automatic storage only after the original terminal result.
	 *
	 * @param object $execution Private execution owner.
	 * @param string $batch Actual batch.
	 * @param mixed  $result Actual returned native result.
	 * @return true|WP_Error Complete automatic selection result.
	 */
	private static function vwv_storage_after( object $execution, string $batch, $result ) {
		$key = spl_object_id( $execution );
		try {
			if ( is_wp_error( $result ) || ! is_array( $result ) || ( $result['uncertain'] ?? 0 ) || ( $result['processing'] ?? 0 ) || self::$vwv_fence ) {
				return self::vwv_error( 'storage_producer_terminal' );
			}
			$state = VWV_Admission::vwv_read();
			if ( ! is_array( $state ) ) {
				return self::vwv_error( 'storage_state' );
			}
			if ( empty( $state['file_services']['encryption'] ) || empty( $state['file_services']['auto_encrypt'] ) ) {
				return true;
			}
			if ( ( $result['review'] ?? 0 ) || ( $result['error'] ?? 0 ) ) {
				return self::vwv_error( 'storage_producer_terminal' );
			}
			self::$vwv_storage_executions[ $key ]['terminal'] = true;
			$selection                                        = self::vwv_storage_selection( $execution, $batch );
			if ( is_wp_error( $selection ) ) {
				return $selection;
			}
			foreach ( $selection as $selected ) {
				$encrypted = 0 === get_current_user_id() ? self::vwv_with_storage( $execution, $selected['file'], $selected['version'], $selected['member'] ) : VWV_File_Runtime::vwv_automatic(
					$selected['file'],
					array(
						array(
							'version' => $selected['version'],
							'member'  => $selected['member'],
						),
					)
				);
				if ( is_wp_error( $encrypted ) ) {
					return $encrypted;
				}
			}
			return true;
		} finally {
			unset( self::$vwv_storage_executions[ $key ] );
		}
	}
}
