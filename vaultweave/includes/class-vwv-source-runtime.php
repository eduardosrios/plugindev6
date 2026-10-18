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
		$root = VWV_Vault::vwv_root();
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
		$generation = $external ? ( $config['configuration'] ?? 0 ) : ( $choices['revision'] ?? 0 );
		$kind       = $protection || ( ! $external && true !== ( $config['private'] ?? false ) ) ? 'mapping' : 'private';
		if ( ! is_int( $generation ) || $generation < 0 || is_wp_error( self::vwv_certificate( $kind, $selector, $config, $generation ) ) ) {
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
	 * @param array $request Actual existing Imports apply request.
	 * @return int|WP_Error Native imported file or truthful failure.
	 */
	public static function vwv_apply( array $request ) {
		if ( ! self::vwv_request( $request ) ) {
			return self::vwv_error( 'request' );
		}
		$held = self::vwv_fence_request( $request );
		if ( is_wp_error( $held ) ) {
			return $held;
		}
		$proof                                       = new stdClass();
		self::$vwv_proofs[ spl_object_id( $proof ) ] = array(
			'object'   => $proof,
			'fence'    => self::$vwv_fence['owner'],
			'request'  => $request,
			'session'  => wp_get_session_token(),
			'deadline' => microtime( true ) + 20,
		);
		try {
			$verified = self::vwv_verify_import( $proof );
			if ( is_wp_error( $verified ) ) {
				return $verified;
			}
			$target = $request['context']['target']['id'] ?? 0;
			return $target ? VWV_Vault::vwv_append_document( $target, $request, $proof ) : VWV_Vault::vwv_import_document( $request, $proof );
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
	 * Rechecks live executor, configuration and actual source bytes outside CAS.
	 *
	 * @since 1.0.0
	 * @param object $proof Genuine local proof.
	 * @return array|WP_Error Verified exact request.
	 */
	public static function vwv_verify_import( object $proof ) {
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
		$bytes    = 0;
		$deadline = self::$vwv_proofs[ spl_object_id( $proof ) ]['deadline'];
		foreach ( $request['sources'] as $source ) {
			if ( ! is_int( $source['size'] ?? null ) || $source['size'] < 0 || $source['size'] > 67108864 ) {
				return self::vwv_error( 'source' );
			}
			$bytes      += $source['size'];
			$source_root = $source['attachment'] ? wp_get_upload_dir()['basedir'] : $context['root'];
			$actual      = wp_normalize_path( false !== realpath( $source['absolute_path'] ) ? realpath( $source['absolute_path'] ) : '' );
			if ( $bytes > 268435456 || ! VWV_Vault::vwv_contained( $source['absolute_path'], $source_root ) || strtolower( $actual ) !== strtolower( wp_normalize_path( $source['absolute_path'] ) ) || self::vwv_digest( strtolower( $actual ) ) !== $source['identity'] || self::vwv_hash( $source['absolute_path'], $source['size'], $deadline ) !== $source['sha256'] || microtime( true ) > $deadline || ( $source['attachment'] && wp_normalize_path( get_attached_file( $source['attachment'] ) ) !== $actual ) ) {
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
		return is_wp_error( $result ) ? $result : true;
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
		if ( is_wp_error( $request ) || ! is_int( $file ) || $file < 1 || ! is_bool( $complete ) ) {
			return self::vwv_error( 'effect' );
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $proof, $request, $file, $complete ) {
				$runtime = self::vwv_state( $state );
				$receipt = is_array( $runtime ) ? ( $runtime['effects'][ $request['operation'] ] ?? null ) : null;
				if ( is_wp_error( self::vwv_import_authority( $proof, $state, $file ) ) || ! is_array( $receipt ) || $receipt['claim'] !== $request['claim'] || ! in_array( $receipt['file'], array( 0, $file ), true ) ) {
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
	 * Reconciles by reading immutable native receipts; never repeats unknown effects.
	 *
	 * @since 1.0.0
	 * @param array $request Actual Imports reconciliation request.
	 * @return int|array|WP_Error Actual native result or proved fresh absence.
	 */
	public static function vwv_reconcile( array $request ) {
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
			$state = VWV_Admission::vwv_read();
			$id    = is_array( $state ) ? ( $state['source_runtime']['schedules'][ self::vwv_digest( $request ) ] ?? 0 ) : 0;
			if ( $id ) {
				$status = VWV_Jobs::vwv_status( $id, 'source_import', $request );
				if ( ! is_wp_error( $status ) && in_array( $status['status'], array( 'pending', 'running' ), true ) ) {
					return array(
						'id'      => $id,
						'type'    => 'source_import',
						'payload' => $request,
					);
				}
			}
		}
		return self::vwv_enqueue( $request, 'initial', 'schedule' === $operation ? time() + $request['interval'] : 0 );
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
		if ( ! isset( $payload['kind'] ) && ( '' === $payload['batch'] || $cycle ) ) {
			$saved = VWV_Admission::vwv_change(
				static function ( $state ) use ( $id, $payload, $cycle ) {
					$runtime = self::vwv_state( $state );
					if ( is_wp_error( $runtime ) || count( $runtime['continuations'] ) >= 2000 || count( $runtime['schedules'] ) >= 2000 ) {
						return self::vwv_error( 'schedule_capacity' );
					}
					if ( $cycle ) {
						$runtime['continuations'][ $id ] = $cycle;
					} else {
						$runtime['schedules'][ self::vwv_digest( $payload ) ] = $id;
					}
					$state['source_runtime'] = $runtime;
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
				$result = VWV_Imports::vwv_pull( $payload['root'], $payload['actor'] );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$batch = $result['id'] ?? ( $result['batch'] ?? '' );
			}
			if ( ! self::vwv_hex( $batch, 64 ) ) {
				return self::vwv_error( 'batch' );
			}
			$result = 'protection' === $payload['engine'] ? VWV_Protection::vwv_step( $batch, $payload['actor'], 10 ) : VWV_Imports::vwv_step( $batch, $payload['actor'], 10 );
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
			self::$vwv_job = array();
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
				$result = VWV_Protection::vwv_step( $batch, $payload['actor'], 10 ); }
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
}
