<?php
/**
 * Immutable private package archives with current per-member authorization.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Builds bytes only; package persistence and atomic delivery admission belong to main.
 *
 * @since 1.0.0
 */
final class VWV_Packages {

	/**
	 * Trusted current session and sealed Policy context resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_context = null;

	/**
	 * Callback-local proofs for direct REST archives.
	 *
	 * @var WeakMap|null
	 */
	private static $vwv_zips = null;

	/**
	 * Sets the trusted bootstrap resolver, never a browser-supplied callback.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Receives package ID, child ID and actual actor.
	 * @return void
	 */
	public static function vwv_set_context( callable $resolver ) {
		self::$vwv_context = $resolver;
	}

	/**
	 * Returns default limits, which are also the immutable hard ceilings.
	 *
	 * Time checks are cooperative, including native ZIP cancellation when closing.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_limits() {
		return array(
			'members'      => 100,
			'member_bytes' => 67108864,
			'total_bytes'  => 268435456,
			'seconds'      => 30,
		);
	}

	/**
	 * Validates the exact ordered metadata owned by the package editor.
	 *
	 * Passwords and counts remain current child Policy/admission concerns.
	 *
	 * @since 1.0.0
	 * @param array $definition Schema/revision and ordered native source references.
	 * @return array|WP_Error
	 */
	public static function vwv_validate( array $definition ) {
		if ( array_diff( array_keys( $definition ), array( 'schema', 'revision', 'members' ) ) || 1 !== ( $definition['schema'] ?? null ) || ! self::vwv_hex( $definition['revision'] ?? null, 32 ) || ! is_array( $definition['members'] ?? null ) || ! array_is_list( $definition['members'] ) || ! $definition['members'] || 100 < count( $definition['members'] ) ) {
			return self::vwv_error( 'definition' );
		}
		$ids        = array();
		$names      = array();
		$references = array();
		foreach ( $definition['members'] as $entry ) {
			if ( ! is_array( $entry ) || array_diff( array_keys( $entry ), array( 'id', 'file', 'version', 'member', 'name', 'title' ) ) || ! self::vwv_hex( $entry['id'] ?? null, 24 ) || ! is_int( $entry['file'] ?? null ) || 1 > $entry['file'] || ! is_string( $entry['version'] ?? null ) || ( '' !== $entry['version'] && ! self::vwv_hex( $entry['version'], 24 ) ) || ! is_string( $entry['member'] ?? null ) || ( '' !== $entry['member'] && ! self::vwv_hex( $entry['member'], 24 ) ) || ! self::vwv_text( $entry['title'] ?? null, 255 ) || isset( $ids[ $entry['id'] ] ) ) {
				return self::vwv_error( 'member' );
			}
			$name = self::vwv_name( $entry['name'] ?? null );
			if ( is_wp_error( $name ) ) {
				return $name;
			}
			foreach ( $names as $previous ) {
				if ( $previous === $name || str_starts_with( $previous, $name . '/' ) || str_starts_with( $name, $previous . '/' ) ) {
					return self::vwv_error( 'ambiguous_name' );
				}
			}
			$reference = $entry['file'] . ':' . $entry['version'] . ':' . $entry['member'];
			if ( isset( $references[ $reference ] ) ) {
				return self::vwv_error( 'duplicate_source' );
			}
			$ids[ $entry['id'] ]      = true;
			$references[ $reference ] = true;
			$names[]                  = $name;
		}
		return $definition;
	}

	/**
	 * Builds an immutable private archive and returns an internal descriptor only.
	 *
	 * No source is removed. Failed private workspaces remain for owned recovery.
	 * Empty selection means every defined member; explicit IDs form a unique subset.
	 *
	 * @since 1.0.0
	 * @param int   $package Existing package record.
	 * @param int   $actor Actual current WordPress user, or zero for a proven guest.
	 * @param array $selection Optional member IDs; stored order is preserved. Default every member.
	 * @param array $limits Optional lower limits. Defaults are hard ceilings.
	 * @return array|WP_Error Internal descriptor, never a download credential.
	 */
	public static function vwv_build( $package, $actor, array $selection = array(), array $limits = array() ) {
		$parent = self::vwv_parent_download( $package );
		if ( is_wp_error( $parent ) ) {
			return $parent;
		}
		$limits = self::vwv_bound( $limits );
		if ( is_wp_error( $limits ) || ! class_exists( 'ZipArchive' ) || ! method_exists( 'ZipArchive', 'registerCancelCallback' ) ) {
			return is_wp_error( $limits ) ? $limits : self::vwv_error( 'zip_unavailable' );
		}
		$deadline = microtime( true ) + $limits['seconds'];
		$snapshot = self::vwv_snapshot( $package, $actor, $selection, $limits, $deadline );
		if ( is_wp_error( $snapshot ) ) {
			return $snapshot;
		}
		$workspace = self::vwv_build_workspace( array_column( $snapshot['sources'], 'id' ), $deadline );
		if ( is_wp_error( $workspace ) ) {
			return $workspace;
		}
		try {
			$built = self::vwv_assemble(
				$snapshot['sources'],
				$workspace,
				$limits,
				$deadline,
				static function ( array $source, string $staged ) use ( $package, $actor, $snapshot, $deadline, $limits ) {
					$context = call_user_func( self::$vwv_context, $package, $source['file'], $actor );
					if ( ! is_array( $context ) || ! is_array( $context['member'] ?? null ) || ! is_array( $context['package'] ?? null ) || ( $context['session'] ?? null ) !== $snapshot['session'] || get_current_user_id() !== $actor || true !== VWV_Policy::vwv_check( $package, $actor, $context['package'] ) ) {
						return self::vwv_error( 'context_changed' );
					}
					return self::vwv_stage_member( $source, $context['member'], $staged, $deadline, $limits );
				}
			);
			if ( is_wp_error( $built ) ) {
				return $built;
			}
			$current = self::vwv_snapshot( $package, $actor, $snapshot['selection'], $limits, $deadline );
			if ( is_wp_error( $current ) || self::vwv_parent_download( $package ) !== $parent || self::vwv_serial( $snapshot ) !== self::vwv_serial( $current ) ) {
				return is_wp_error( $current ) ? $current : self::vwv_error( 'source_changed' );
			}
			$sources = $snapshot['sources'];
			foreach ( $sources as &$source ) {
				unset( $source['absolute_path'] );
			}
			unset( $source );
			$archive         = array(
				'schema'      => 1,
				'package'     => $package,
				'revision'    => $snapshot['revision'],
				'fingerprint' => $snapshot['fingerprint'],
				'actor'       => $actor,
				'session'     => $snapshot['session'],
				'selection'   => $snapshot['selection'],
				'sources'     => $sources,
				'outputs'     => $built['outputs'],
				'total'       => $snapshot['total'],
				'path'        => $built['path'],
				'size'        => $built['size'],
				'sha256'      => $built['sha256'],
				'created'     => time(),
			);
			$archive['seal'] = hash_hmac( 'sha256', wp_json_encode( $archive ), wp_salt( 'auth' ) );
			$terminal        = self::vwv_artifact_terminal( $workspace['operation'], $archive );
			return is_wp_error( $terminal ) ? $terminal : $archive;
		} finally {
			self::vwv_artifact_release( $workspace['operation'] );
		}
	}

	/**
	 * Opens the existing private ZIP workspace and reserves its exact layout.
	 *
	 * @since 1.0.0
	 * @param array $members Internal archive member identifiers.
	 * @param float $deadline Cooperative build deadline.
	 * @return array|WP_Error Private workspace and held journal.
	 */
	private static function vwv_build_workspace( array $members, float $deadline ) {
		$root = VWV_Vault::vwv_root();
		if ( ! is_dir( $root ) || is_link( $root ) ) {
			return self::vwv_error( 'private_storage' );
		}
		$base = $root . '/packages';
		if ( ( file_exists( $base ) && ! self::vwv_directory( $base, $root ) ) || ! wp_mkdir_p( $base ) || ! self::vwv_directory( $base, $root ) ) {
			return self::vwv_error( 'private_storage' );
		}
		$directory = 'packages/' . bin2hex( random_bytes( 16 ) );
		$workspace = $root . '/' . $directory;
		if ( file_exists( $workspace ) || is_link( $root . '/packages' ) || ! is_callable( self::$vwv_boundary ) ) {
			return self::vwv_error( 'private_storage' );
		}

		$relative = $directory . '/' . bin2hex( random_bytes( 16 ) ) . '.zip';
		$layout   = array(
			'zip'     => basename( $relative ),
			'members' => $members,
		);
		try {
			$certificate = call_user_func( self::$vwv_boundary, $workspace, null, $layout );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'package_boundary' );
		}
		if ( ! is_array( $certificate ) || 1 !== ( $certificate['schema'] ?? null ) || ( $certificate['workspace'] ?? null ) !== $workspace || '' !== ( $certificate['archive_sha256'] ?? null ) || ! self::vwv_hex( $certificate['generation'] ?? null, 64 ) || ! is_int( $certificate['checked'] ?? null ) || time() < $certificate['checked'] || time() - 30 > $certificate['checked'] || ! self::vwv_directory( $workspace, $root ) || microtime( true ) > $deadline ) {
			return self::vwv_error( 'package_boundary' );
		}
		$operation = self::vwv_artifact_begin( $workspace, $layout, $deadline );
		if ( is_wp_error( $operation ) ) {
			return $operation;
		}
		return array(
			'root'      => $root,
			'workspace' => $workspace,
			'path'      => $relative,
			'operation' => $operation,
		);
	}

	/**
	 * Uses the current entitled, stamped or encrypted file bytes in ZIP staging.
	 *
	 * @since 1.0.0
	 * @param array  $source Pinned source selection and safe member name.
	 * @param array  $context Existing sealed file policy.
	 * @param string $staged Exclusive authorized staging path.
	 * @param float  $deadline Cooperative build deadline.
	 * @param array  $limits Existing package size bounds.
	 * @return array|WP_Error Exact post-transformation bytes.
	 */
	private static function vwv_stage_member( array $source, array $context, string $staged, float $deadline, array $limits ) {
		return VWV_File_Runtime::vwv_with_plaintext(
			$source['file'],
			$source['version'],
			$source['member'],
			'zip',
			$context,
			static function ( $bytes ) use ( $source, $staged, $deadline, $limits ) {
				if ( $bytes['size'] > $limits['member_bytes'] ) {
					return self::vwv_error( 'member_limit' );
				}
				$copy   = array_replace(
					$source,
					array(
						'absolute_path' => $bytes['path'],
						'size'          => $bytes['size'],
						'sha256'        => $bytes['sha256'],
					)
				);
				$result = self::vwv_copy( $copy, $staged, $deadline );
				return is_wp_error( $result ) ? $result : array(
					'id'     => $source['id'],
					'name'   => $source['name'],
					'size'   => $bytes['size'],
					'sha256' => $bytes['sha256'],
				);
			}
		);
	}

	/**
	 * Builds and verifies the bounded private archive from staged member bytes.
	 *
	 * @since 1.0.0
	 * @param array    $sources Ordered internal member selections.
	 * @param array    $workspace Current verified private workspace.
	 * @param array    $limits Existing archive bounds.
	 * @param float    $deadline Cooperative build deadline.
	 * @param callable $stage Stages one currently authorized member.
	 * @return array|WP_Error Authorized archive bytes and member facts.
	 */
	private static function vwv_assemble( array $sources, array $workspace, array $limits, float $deadline, callable $stage ) {
		$path = $workspace['root'] . '/' . $workspace['path'];
		try {
			$zip = new ZipArchive();
			if ( true !== $zip->open( $path, ZipArchive::CREATE | ZipArchive::EXCL ) ) {
				return self::vwv_error( 'zip_open' );
			}
			if ( ! $zip->registerCancelCallback(
				static function () use ( $deadline ) {
					return microtime( true ) > $deadline ? 1 : 0; }
			) ) {
				$zip->close();
				return self::vwv_error( 'zip_cancel' );
			}
			$outputs      = array();
			$actual_total = 0;
			foreach ( $sources as $index => $source ) {
				$staged = $workspace['workspace'] . '/' . $source['id'] . '.bin';
				$copied = $stage( $source, $staged );
				if ( ! is_wp_error( $copied ) ) {
					$actual_total += $copied['size'];
					$outputs[]     = $copied;
					if ( $actual_total > $limits['total_bytes'] ) {
						$zip->close();
						return self::vwv_error( 'total_limit' );
					}
				}
				if ( is_wp_error( $copied ) || ! $zip->addFile( $staged, $source['name'] ) || ! $zip->setCompressionIndex( $index, ZipArchive::CM_STORE ) || ! $zip->setExternalAttributesIndex( $index, ZipArchive::OPSYS_UNIX, 0100644 << 16 ) ) {
					$zip->close();
					return is_wp_error( $copied ) ? $copied : self::vwv_error( 'zip_entry' );
				}
			}
			if ( ! $zip->close() || microtime( true ) > $deadline || ! VWV_Vault::vwv_contained( $path, $workspace['root'] ) || ! self::vwv_unredirected( $path, $workspace['root'] ) ) {
				return self::vwv_error( 'zip_close' );
			}
			$size = filesize( $path );
			if ( ! is_int( $size ) || $size > $actual_total + 1048576 ) {
				return self::vwv_error( 'archive_size' );
			}
			$hash      = self::vwv_hash( $path, $size, $deadline );
			$inspected = self::vwv_inspect( $path, $outputs, $deadline );
			if ( is_wp_error( $hash ) || is_wp_error( $inspected ) ) {
				return is_wp_error( $hash ) ? $hash : $inspected;
			}
			return array(
				'outputs' => $outputs,
				'path'    => $workspace['path'],
				'size'    => $size,
				'sha256'  => $hash,
			);
		} finally {
			unset( $zip );
		}
	}

	/**
	 * Builds and holds one private ZIP of the exact authorized ordinary files.
	 *
	 * @since 1.0.0
	 * @param array    $operator Validated exact REST list.
	 * @param array    $contexts Current sealed Policy contexts keyed by file.
	 * @param callable $consume Synchronous private binary consumer.
	 * @return mixed Consumer result or safe refusal.
	 */
	public static function vwv_with_zip( array $operator, array $contexts, callable $consume ) {
		$check = VWV_API::vwv_zip_principal( $operator );
		if ( is_wp_error( $check ) || array_keys( $contexts ) !== $operator['files'] || ! class_exists( 'ZipArchive' ) || ! method_exists( 'ZipArchive', 'registerCancelCallback' ) ) {
			return is_wp_error( $check ) ? $check : self::vwv_error( 'zip_unavailable' );
		}
		$limits   = self::vwv_limits();
		$deadline = microtime( true ) + $limits['seconds'];
		$sources  = array();
		$identity = array();
		$names    = array();
		$total    = 0;
		foreach ( $contexts as $file => $context ) {
			$allowed  = VWV_API::vwv_zip_allowed( $file, $context );
			$settings = is_wp_error( $allowed ) ? $allowed : VWV_File_Services::vwv_settings( $file );
			if ( is_wp_error( $settings ) || $settings['view_only'] ) {
				return is_wp_error( $settings ) ? $settings : self::vwv_error( 'current_policy' );
			}
			$current = VWV_File_Runtime::vwv_identity( $file );
			if ( is_wp_error( $current ) || ! is_int( $current['size'] ?? null ) || $current['size'] < 0 || $current['size'] > $limits['member_bytes'] ) {
				return is_wp_error( $current ) ? $current : self::vwv_error( 'member_limit' );
			}
			$name   = self::vwv_name( $current['name'] ?? null );
			$total += $current['size'];
			if ( is_wp_error( $name ) || str_contains( $current['name'], '/' ) || isset( $names[ $name ] ) || $total > $limits['total_bytes'] || microtime( true ) > $deadline ) {
				return self::vwv_error( 'archive_members' );
			}
			$names[ $name ]    = true;
			$identity[ $file ] = $current;
			$sources[]         = array(
				'id'      => bin2hex( random_bytes( 12 ) ),
				'file'    => $file,
				'name'    => $current['name'],
				'version' => $current['version'],
				'member'  => $current['id'],
			);
		}
		$workspace = self::vwv_build_workspace( array_column( $sources, 'id' ), $deadline );
		if ( is_wp_error( $workspace ) ) {
			return $workspace;
		}
		try {
			$archive = self::vwv_assemble(
				$sources,
				$workspace,
				$limits,
				$deadline,
				static function ( array $source, string $staged ) use ( $operator, $contexts, $deadline, $limits ) {
					$current = VWV_API::vwv_zip_principal( $operator );
					return is_wp_error( $current ) ? $current : self::vwv_stage_member( $source, $contexts[ $source['file'] ], $staged, $deadline, $limits );
				}
			);
			if ( is_wp_error( $archive ) ) {
				return $archive;
			}
			$terminal = self::vwv_artifact_terminal( $workspace['operation'], $archive );
			if ( is_wp_error( $terminal ) ) {
				return $terminal;
			}
		} finally {
			self::vwv_artifact_release( $workspace['operation'] );
		}
		return self::vwv_artifact_delivery(
			$archive,
			static function () use ( $archive, $operator, $contexts, $identity, $deadline, $consume ) {
				return self::vwv_zip_consume( $archive, $operator, $contexts, $identity, $deadline, $consume );
			}
		);
	}

	/**
	 * Opens the exact authenticated archive during this synchronous REST response.
	 *
	 * @since 1.0.0
	 * @param array    $archive Verified existing private ZIP descriptor.
	 * @param array    $operator Exact REST request.
	 * @param array    $contexts Exact file Policy contexts.
	 * @param array    $identity Exact current ordinary sources.
	 * @param float    $deadline Cooperative build and inspection deadline.
	 * @param callable $consume Native private response consumer.
	 * @return mixed Consumer result or safe refusal.
	 */
	private static function vwv_zip_consume( array $archive, array $operator, array $contexts, array $identity, float $deadline, callable $consume ) {
		$root = VWV_Vault::vwv_root();
		$path = $root . '/' . $archive['path'];
		if ( ! self::vwv_unredirected( $path, $root ) || microtime( true ) > $deadline ) {
			return self::vwv_error( 'delivery_boundary' );
		}
		try {
			$certificate = call_user_func( self::$vwv_boundary, dirname( $path ), $archive );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'package_boundary' );
		}
		if ( ! is_array( $certificate ) || 1 !== ( $certificate['schema'] ?? null ) || ( $certificate['workspace'] ?? null ) !== dirname( $path ) || ( $certificate['archive_sha256'] ?? null ) !== $archive['sha256'] || ! self::vwv_hex( $certificate['generation'] ?? null, 64 ) || ! is_int( $certificate['checked'] ?? null ) || time() < $certificate['checked'] || time() - 30 > $certificate['checked'] ) {
			return self::vwv_error( 'package_boundary' );
		}
		$intervals = self::vwv_zip_intervals( $path, $archive['outputs'], $archive['size'] );
		$stream    = self::vwv_open_archive( $path, $archive, $deadline );
		if ( is_wp_error( $intervals ) || is_wp_error( $stream ) ) {
			return is_wp_error( $intervals ) ? $intervals : $stream;
		}
		$proof                    = new stdClass();
		self::$vwv_zips         ??= new WeakMap();
		self::$vwv_zips[ $proof ] = array(
			'operator'   => $operator,
			'contexts'   => $contexts,
			'identities' => $identity,
			'intervals'  => array_combine( $operator['files'], $intervals ),
			'size'       => $archive['size'],
			'identity'   => self::vwv_serial( array( $operator['request'], $identity, $archive['sha256'] ) ),
			'path'       => $path,
			'expires'    => microtime( true ) + 30,
		);
		$bytes                    = array(
			'name'               => 'vaultweave-files.zip',
			'mime'               => 'application/zip',
			'size'               => $archive['size'],
			'sha256'             => $archive['sha256'],
			'ranges'             => false,
			'stream'             => $stream,
			'completion_binding' => new stdClass(),
		);
		try {
			return call_user_func( $consume, $bytes, $proof );
		} finally {
			unset( self::$vwv_zips[ $proof ] );
		}
	}

	/**
	 * Revalidates the exact current ordinary version of every live ZIP member.
	 *
	 * @since 1.0.0
	 * @param object $proof Callback-owned live archive.
	 * @return true|WP_Error Same-frame source freshness.
	 */
	public static function vwv_zip_sources( object $proof ) {
		$value = self::$vwv_zips[ $proof ] ?? null;
		if ( ! is_array( $value ) || microtime( true ) > $value['expires'] || ! self::vwv_unredirected( $value['path'], VWV_Vault::vwv_root() ) ) {
			return self::vwv_error( 'delivery_changed' );
		}
		foreach ( $value['identities'] as $file => $identity ) {
			if ( VWV_File_Runtime::vwv_identity( $file ) !== $identity ) {
				return self::vwv_error( 'source_changed' );
			}
		}
		if ( microtime( true ) > $value['expires'] ) {
			return self::vwv_error( 'delivery_changed' );
		}
		self::$vwv_zips[ $proof ]['expires'] = microtime( true ) + 30;
		return true;
	}

	/**
	 * Holds existing entitlements and gate observations for one atomic ZIP reserve.
	 *
	 * @since 1.0.0
	 * @param object   $proof Callback-owned live archive.
	 * @param callable $consume Admission transaction.
	 * @return mixed Reservation or safe refusal.
	 */
	public static function vwv_zip_entitlements( object $proof, callable $consume ) {
		$value = self::$vwv_zips[ $proof ] ?? null;
		$check = self::vwv_zip_sources( $proof );
		$state = is_wp_error( $check ) ? $check : VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$actor    = $value['operator']['principal']['user'];
		$subjects = array();
		foreach ( array_keys( $value['contexts'] ) as $file ) {
			$subjects[] = array(
				'file' => $file,
				'user' => $actor,
			);
		}
		return VWV_Policy::vwv_with_entitlements(
			$state,
			$subjects,
			static function () use ( $state, $actor, $value, $consume ) {
				return VWV_Policy::vwv_with_transfer_gates( $state, $actor, $value['contexts'], $consume );
			}
		);
	}

	/**
	 * Resolves current access and member allowance intervals from the held ZIP.
	 *
	 * @since 1.0.0
	 * @param object      $proof Callback-owned live archive.
	 * @param array       $state Exact allowance candidate.
	 * @param array       $range Full binary response.
	 * @param object|null $gates Existing native gate observations.
	 * @return array|WP_Error Complete allowance plan or safe refusal.
	 */
	public static function vwv_zip_admission( object $proof, array $state, array $range, ?object $gates = null ) {
		$value = self::$vwv_zips[ $proof ] ?? null;
		if ( ! is_array( $value ) || microtime( true ) > $value['expires'] || 0 !== ( $range['offset'] ?? null ) || ( $range['length'] ?? null ) !== $value['size'] || 200 !== ( $range['status'] ?? null ) ) {
			return self::vwv_error( 'admission' );
		}
		$check = VWV_API::vwv_zip_principal( $value['operator'], $state );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$actor  = $value['operator']['principal']['user'];
		$limits = array();
		$rate   = 0;
		foreach ( $value['contexts'] as $file => $context ) {
			$allowed = VWV_Policy::vwv_check_state( $state, $file, $actor, $context, $gates );
			$visible = null === $gates
				? VWV_Policy::vwv_visible( $file, $actor )
				: VWV_Policy::vwv_transfer_visible_state( $state, $file, $actor );
			if ( true !== $allowed || ! $visible ) {
				return self::vwv_error( 'current_policy' );
			}
			$rows    = VWV_Policy::vwv_limits( $state, $file, $actor, $context );
			$current = VWV_Policy::vwv_rate( $state, $file );
			if ( is_wp_error( $rows ) || is_wp_error( $current ) ) {
				return is_wp_error( $rows ) ? $rows : $current;
			}
			$rate   = $current && ( ! $rate || $current < $rate ) ? $current : $rate;
			$limits = self::vwv_merge_limits( $limits, $rows, array( $value['intervals'][ $file ] ) );
			if ( is_wp_error( $limits ) ) {
				return $limits;
			}
		}
		ksort( $limits, SORT_STRING );
		return array(
			'kind'        => 'operator_zip',
			'file'        => $value['operator']['files'][0],
			'user'        => $actor,
			'grant'       => '',
			'bytes'       => $value['size'],
			'rate'        => $rate,
			'limits'      => array_values( $limits ),
			'fingerprint' => $value['identity'],
		);
	}

	/**
	 * Projects one native operator debit using the exact held ZIP request.
	 *
	 * @since 1.0.0
	 * @param object $proof Callback-owned live archive.
	 * @param array  $state Exact Admission state.
	 * @return array|WP_Error Candidate or denial.
	 */
	public static function vwv_zip_charge( object $proof, array $state ) {
		$value = self::$vwv_zips[ $proof ] ?? null;
		return is_array( $value ) ? VWV_API::vwv_zip_charge( $state, $value['operator'] ) : self::vwv_error( 'admission' );
	}

	/**
	 * Pins and verifies the same stream that will write the archive response.
	 *
	 * @since 1.0.0
	 * @param string     $path Actual contained archive.
	 * @param array      $bytes Exact archive size and digest.
	 * @param float|null $deadline Optional cooperative verification deadline. Default none.
	 * @return SplFileObject|WP_Error Held verified stream.
	 */
	private static function vwv_open_archive( string $path, array $bytes, ?float $deadline = null ) {
		try {
			$stream = new SplFileObject( $path, 'rb' );
			$hash   = hash_init( 'sha256' );
			$read   = 0;
			while ( ! $stream->eof() ) {
				if ( null !== $deadline && microtime( true ) > $deadline ) {
					return self::vwv_error( 'delivery_read' );
				}
				$chunk = $stream->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $stream->eof() ) || strlen( $chunk ) > $bytes['size'] - $read ) {
					return self::vwv_error( 'delivery_read' );
				}
				$read += strlen( $chunk );
				hash_update( $hash, $chunk );
			}
			if ( $read !== $bytes['size'] || ! hash_equals( $bytes['sha256'], hash_final( $hash ) ) || 0 !== $stream->fseek( 0 ) ) {
				return self::vwv_error( 'delivery_changed' );
			}
			return $stream;
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'delivery_read' );
		}
	}

	/**
	 * Unions actual member byte intervals under the strictest shared allowance.
	 *
	 * @since 1.0.0
	 * @param array $limits Existing keyed scope rows.
	 * @param array $rows New scope rows for one authorized file.
	 * @param array $relative Half-open byte intervals in this response.
	 * @return array|WP_Error Keyed allowance rows or inconsistent scopes.
	 */
	private static function vwv_merge_limits( array $limits, array $rows, array $relative ) {
		foreach ( $rows as $row ) {
			$key = $row['key'];
			if ( isset( $limits[ $key ] ) ) {
				$previous = $limits[ $key ];
				if ( $previous['period'] !== $row['period'] || ( $previous['password_scope'] ?? null ) !== ( $row['password_scope'] ?? null ) || ( $previous['password_id'] ?? null ) !== ( $row['password_id'] ?? null ) ) {
					return self::vwv_error( 'budget_identity' );
				}
				foreach ( array( 'count', 'bytes', 'concurrent' ) as $field ) {
					$row[ $field ] = $row[ $field ] && $previous[ $field ] ? min( $row[ $field ], $previous[ $field ] ) : max( $row[ $field ], $previous[ $field ] );
				}
				$row['intervals'] = array_merge( $previous['intervals'], $relative );
			} else {
				$row['intervals'] = $relative;
			}
			$limits[ $key ] = $row;
			if ( count( $limits ) > 2048 ) {
				return self::vwv_error( 'budget_limit' );
			}
		}
		return $limits;
	}

	/**
	 * Rechecks every current permission and byte before main may admit delivery.
	 *
	 * Main must atomically admit all child budgets again immediately before HTTP.
	 * The returned absolute path is internal only and never public metadata.
	 *
	 * @since 1.0.0
	 * @param array $archive Main-persisted immutable internal descriptor.
	 * @param int   $actor Actual current WordPress actor.
	 * @return array|WP_Error Internal byte manifest, without any access grant.
	 */
	public static function vwv_authorize( array $archive, $actor ) {
		$keys = array( 'schema', 'package', 'revision', 'fingerprint', 'actor', 'session', 'selection', 'sources', 'outputs', 'total', 'path', 'size', 'sha256', 'created', 'seal' );
		if ( array_diff( array_keys( $archive ), $keys ) || count( $archive ) !== count( $keys ) || 1 !== $archive['schema'] || ! is_int( $archive['package'] ) || 1 > $archive['package'] || ! is_int( $actor ) || get_current_user_id() !== $actor || $archive['actor'] !== $actor || ! self::vwv_hex( $archive['revision'], 32 ) || ! self::vwv_hex( $archive['fingerprint'], 64 ) || ! self::vwv_hex( $archive['session'], 64 ) || ! self::vwv_hex( $archive['sha256'], 64 ) || ! is_array( $archive['selection'] ) || ! is_array( $archive['sources'] ) || ! is_array( $archive['outputs'] ) || ! array_is_list( $archive['outputs'] ) || count( $archive['outputs'] ) !== count( $archive['sources'] ) || ! is_int( $archive['total'] ) || 0 > $archive['total'] || ! is_int( $archive['size'] ) || 1 > $archive['size'] || ! is_int( $archive['created'] ) || ! is_string( $archive['path'] ) || ! preg_match( '#^packages/[a-f0-9]{32}/[a-f0-9]{32}\.zip$#D', $archive['path'] ) ) {
			return self::vwv_error( 'descriptor' );
		}
		$unsigned = $archive;
		unset( $unsigned['seal'] );
		if ( ! self::vwv_hex( $archive['seal'], 64 ) || ! hash_equals( hash_hmac( 'sha256', wp_json_encode( $unsigned ), wp_salt( 'auth' ) ), $archive['seal'] ) ) {
			return self::vwv_error( 'archive_seal' );
		}
		$limits   = self::vwv_limits();
		$deadline = microtime( true ) + $limits['seconds'];
		$current  = self::vwv_snapshot( $archive['package'], $actor, $archive['selection'], $limits, $deadline );
		if ( is_wp_error( $current ) ) {
			return $current;
		}
		$sources = $current['sources'];
		foreach ( $sources as &$source ) {
			unset( $source['absolute_path'] );
		}
		unset( $source );
		foreach ( array( 'revision', 'fingerprint', 'session', 'selection', 'total' ) as $field ) {
			if ( $current[ $field ] !== $archive[ $field ] ) {
				return self::vwv_error( 'source_changed' );
			}
		}
		if ( $sources !== $archive['sources'] ) {
			return self::vwv_error( 'source_changed' );
		}
		$actual_total = 0;
		foreach ( $archive['outputs'] as $index => $output ) {
			$source = $sources[ $index ] ?? null;
			if ( ! is_array( $output ) || array_keys( $output ) !== array( 'id', 'name', 'size', 'sha256' ) || ! is_array( $source ) || $output['id'] !== $source['id'] || $output['name'] !== $source['name'] || ! is_int( $output['size'] ) || $output['size'] < 0 || $output['size'] > $limits['member_bytes'] || ! self::vwv_hex( $output['sha256'], 64 ) ) {
				return self::vwv_error( 'output' );
			}
			$settings = VWV_File_Services::vwv_settings( $source['file'] );
			if ( is_wp_error( $settings ) || $settings['view_only'] || ( ! $settings['stamp'] && ( $output['size'] !== $source['size'] || $output['sha256'] !== $source['sha256'] ) ) ) {
				return self::vwv_error( 'output_policy' );
			}
			$actual_total += $output['size'];
		}
		if ( $actual_total > $limits['total_bytes'] || $archive['size'] > $actual_total + 1048576 ) {
			return self::vwv_error( 'output_limit' );
		}
		$path = VWV_Vault::vwv_root() . '/' . $archive['path'];
		if ( ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || ! self::vwv_unredirected( $path, VWV_Vault::vwv_root() ) ) {
			return self::vwv_error( 'archive_path' );
		}
		$hash = self::vwv_hash( $path, $archive['size'], $deadline );
		if ( is_wp_error( $hash ) || ! hash_equals( $archive['sha256'], $hash ) ) {
			return is_wp_error( $hash ) ? $hash : self::vwv_error( 'archive_integrity' );
		}
		$inspected = self::vwv_inspect( $path, $archive['outputs'], $deadline );
		$rechecked = self::vwv_snapshot( $archive['package'], $actor, $archive['selection'], $limits, $deadline );
		if ( is_wp_error( $inspected ) || is_wp_error( $rechecked ) || self::vwv_serial( $current ) !== self::vwv_serial( $rechecked ) ) {
			return is_wp_error( $inspected ) ? $inspected : ( is_wp_error( $rechecked ) ? $rechecked : self::vwv_error( 'source_changed' ) );
		}
		return array(
			'absolute_path' => wp_normalize_path( realpath( $path ) ),
			'name'          => 'package-' . $archive['package'] . '.zip',
			'mime'          => 'application/zip',
			'size'          => $archive['size'],
			'sha256'        => $hash,
			'package'       => $archive['package'],
			'selection'     => $archive['selection'],
			'sources'       => $sources,
		);
	}

	/**
	 * Resolves the current exact actor, package and selected immutable source set.
	 *
	 * @since 1.0.0
	 * @param int   $package Package ID.
	 * @param int   $actor Actual actor.
	 * @param array $selection Ordered member IDs.
	 * @param array $limits Validated lower limits.
	 * @param float $deadline Cooperative wall-clock deadline.
	 * @param bool  $metadata_only Whether to observe ZIP intent without a physical read. Default false.
	 * @return array|WP_Error
	 */
	private static function vwv_snapshot( $package, $actor, array $selection, array $limits, $deadline, bool $metadata_only = false ) {
		if ( ! is_int( $package ) || 1 > $package || ! is_int( $actor ) || 0 > $actor || get_current_user_id() !== $actor || ! is_callable( self::$vwv_context ) || ! array_is_list( $selection ) || count( $selection ) > $limits['members'] || microtime( true ) > $deadline ) {
			return self::vwv_error( 'authority' );
		}
		$record     = VWV_Store::vwv_record( $package );
		$definition = is_array( $record ) ? ( $record['integration']['package'] ?? null ) : null;
		$definition = is_array( $definition ) ? self::vwv_validate( $definition ) : self::vwv_error( 'definition' );
		if ( is_wp_error( $record ) || is_wp_error( $definition ) || 'protected' !== ( $record['status'] ?? null ) ) {
			return is_wp_error( $definition ) ? $definition : self::vwv_error( 'package' );
		}
		$selected = array();
		foreach ( $selection as $id ) {
			if ( ! self::vwv_hex( $id, 24 ) || isset( $selected[ $id ] ) ) {
				return self::vwv_error( 'selection' );
			}
			$selected[ $id ] = true;
		}
		$entries = array();
		foreach ( $definition['members'] as $entry ) {
			if ( ! $selection || isset( $selected[ $entry['id'] ] ) ) {
				$entries[] = $entry;
			}
		}
		if ( ! $entries || ( $selection && count( $entries ) !== count( $selection ) ) || count( $entries ) > $limits['members'] ) {
			return self::vwv_error( 'selection' );
		}
		$sources  = array();
		$resolved = array();
		$session  = '';
		$total    = 0;
		foreach ( $entries as $entry ) {
			if ( $entry['file'] === $package || microtime( true ) > $deadline ) {
				return self::vwv_error( 'nested_package' );
			}
			$context = call_user_func( self::$vwv_context, $package, $entry['file'], $actor );
			if ( ! is_array( $context ) || ! self::vwv_hex( $context['session'] ?? null, 64 ) || ! is_array( $context['package'] ?? null ) || ! is_array( $context['member'] ?? null ) || ( '' !== $session && $session !== $context['session'] ) || get_current_user_id() !== $actor ) {
				return self::vwv_error( 'context' );
			}
			$session = $context['session'];
			foreach ( array(
				$package       => $context['package'],
				$entry['file'] => $context['member'],
			) as $id => $proof ) {
				if ( true !== VWV_Policy::vwv_visible( $id, $actor ) || true !== VWV_Policy::vwv_check( $id, $actor, $proof ) ) {
					return self::vwv_error( 'denied' );
				}
			}
			$child  = VWV_Store::vwv_record( $entry['file'] );
			$member = $metadata_only ? self::vwv_zip_source_identity( $child, $entry ) : VWV_File_Runtime::vwv_identity( $entry['file'], $entry['version'], $entry['member'] );
			if ( is_wp_error( $child ) || is_wp_error( $member ) || ! is_array( $member ) || ! VWV_Vault::vwv_valid_member( $member ) || ! self::vwv_hex( $member['version'] ?? null, 24 ) || ( '' !== $entry['version'] && $member['version'] !== $entry['version'] ) || ( '' !== $entry['member'] && $member['id'] !== $entry['member'] ) || $member['size'] > $limits['member_bytes'] || $total > $limits['total_bytes'] - $member['size'] ) {
				return self::vwv_error( 'source' );
			}
			$identity = $member['source_fingerprint'];
			if ( isset( $resolved[ $identity ] ) ) {
				return self::vwv_error( 'duplicate_source' );
			}
			$hash                          = $member['sha256'];
			$resolved[ $identity ]         = true;
			$total                        += $member['size'];
			$source                        = $entry;
			$source['version']             = $member['version'];
			$source['member']              = $member['id'];
			$source['size']                = $member['size'];
			$source['sha256']              = $hash;
			$source['record']              = self::vwv_serial(
				array(
					'owner'   => $child['owner'] ?? null,
					'status'  => $child['status'] ?? null,
					'current' => $child['current'] ?? null,
					'version' => $child['versions'][ $member['version'] ] ?? null,
					'package' => $child['integration']['package'] ?? null,
				)
			);
			$source['storage_fingerprint'] = $member['storage_fingerprint'];
			$source['config_fingerprint']  = $member['config_fingerprint'];
			$sources[]                     = $source;
		}
		$latest = VWV_Store::vwv_record( $package );
		if ( ! is_array( $latest ) || ( $latest['integration']['package'] ?? null ) !== $definition || ( $latest['owner'] ?? null ) !== ( $record['owner'] ?? null ) || 'protected' !== ( $latest['status'] ?? null ) || get_current_user_id() !== $actor || microtime( true ) > $deadline ) {
			return self::vwv_error( 'source_changed' );
		}
		return array(
			'revision'    => $definition['revision'],
			'fingerprint' => self::vwv_serial( array( $definition, $record['owner'] ?? null, $record['status'] ) ),
			'session'     => $session,
			'selection'   => array_column( $entries, 'id' ),
			'sources'     => $sources,
			'total'       => $total,
		);
	}

	/**
	 * Copies an authorized pinned source into exclusive private staging.
	 *
	 * @since 1.0.0
	 * @param array  $source Internal validated source.
	 * @param string $destination Exclusive owned staging path.
	 * @param float  $deadline Cooperative deadline.
	 * @return true|WP_Error
	 */
	private static function vwv_copy( array $source, $destination, $deadline ) {
		try {
			$input  = new SplFileObject( $source['absolute_path'], 'rb' );
			$output = new SplFileObject( $destination, 'xb' );
			$hash   = hash_init( 'sha256' );
			$read   = 0;
			while ( ! $input->eof() ) {
				if ( microtime( true ) > $deadline ) {
					return self::vwv_error( 'deadline' );
				}
				$chunk = $input->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $input->eof() ) || strlen( $chunk ) > $source['size'] - $read ) {
					return self::vwv_error( 'source_changed' );
				}
				$read += strlen( $chunk );
				hash_update( $hash, $chunk );
				$length = strlen( $chunk );
				$offset = 0;
				while ( $offset < $length ) {
					$written = $output->fwrite( substr( $chunk, $offset ) );
					if ( ! is_int( $written ) || 1 > $written || microtime( true ) > $deadline ) {
						return self::vwv_error( 'staging' );
					}
					$offset += $written;
				}
			}
			if ( ! $output->fflush() || $read !== $source['size'] || ! hash_equals( $source['sha256'], hash_final( $hash ) ) || ! VWV_Vault::vwv_contained( $source['absolute_path'], VWV_Vault::vwv_root() ) ) {
				return self::vwv_error( 'source_changed' );
			}
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'staging' );
		}
		return true;
	}

	/**
	 * Hashes exact bounded bytes using native streams and cooperative checks.
	 *
	 * @since 1.0.0
	 * @param string $path Already contained source/archive path.
	 * @param int    $size Exact expected size.
	 * @param float  $deadline Cooperative deadline.
	 * @return string|WP_Error
	 */
	private static function vwv_hash( $path, $size, $deadline ) {
		try {
			$input = new SplFileObject( $path, 'rb' );
			$hash  = hash_init( 'sha256' );
			$read  = 0;
			while ( ! $input->eof() ) {
				if ( microtime( true ) > $deadline ) {
					return self::vwv_error( 'deadline' );
				}
				$chunk = $input->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $input->eof() ) || strlen( $chunk ) > $size - $read ) {
					return self::vwv_error( 'integrity' );
				}
				$read += strlen( $chunk );
				hash_update( $hash, $chunk );
			}
			return $read === $size ? hash_final( $hash ) : self::vwv_error( 'integrity' );
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'read' );
		}
	}

	/**
	 * Inspects actual native ZIP entries and every uncompressed member hash.
	 *
	 * @since 1.0.0
	 * @param string $path Contained archive path.
	 * @param array  $sources Exact expected sources in stored order.
	 * @param float  $deadline Cooperative deadline.
	 * @return true|WP_Error
	 */
	private static function vwv_inspect( $path, array $sources, $deadline ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $path, ZipArchive::RDONLY ) ) {
			return self::vwv_error( 'archive_integrity' );
		}
		$result = true;
		if ( count( $zip ) !== count( $sources ) ) {
			$result = self::vwv_error( 'archive_members' );
		}
		foreach ( $sources as $index => $source ) {
			$stat       = $zip->statIndex( $index );
			$system     = 0;
			$attributes = 0;
			if ( is_wp_error( $result ) || microtime( true ) > $deadline || ! is_array( $stat ) || $zip->getNameIndex( $index ) !== $source['name'] || ( $stat['size'] ?? null ) !== $source['size'] || ZipArchive::CM_STORE !== ( $stat['comp_method'] ?? null ) || ! $zip->getExternalAttributesIndex( $index, $system, $attributes ) || ZipArchive::OPSYS_UNIX !== $system || 0100000 !== ( ( $attributes >> 16 ) & 0170000 ) ) {
				$result = self::vwv_error( 'archive_members' );
				break;
			}
			$hash = self::vwv_hash( 'zip://' . $path . '#' . $source['name'], $source['size'], $deadline );
			if ( is_wp_error( $hash ) || ! hash_equals( $source['sha256'], $hash ) ) {
				$result = self::vwv_error( 'archive_integrity' );
			}
			if ( is_wp_error( $result ) ) {
				break;
			}
		}
		$zip->close();
		return $result;
	}

	/**
	 * Validates only lower positive integer execution bounds.
	 *
	 * @since 1.0.0
	 * @param array $limits Requested lower limits.
	 * @return array|WP_Error
	 */
	private static function vwv_bound( array $limits ) {
		$maximum = self::vwv_limits();
		if ( array_diff( array_keys( $limits ), array_keys( $maximum ) ) ) {
			return self::vwv_error( 'limits' );
		}
		foreach ( $limits as $key => $value ) {
			if ( ! is_int( $value ) || 1 > $value || $value > $maximum[ $key ] ) {
				return self::vwv_error( 'limits' );
			}
		}
		return array_merge( $maximum, $limits );
	}

	/**
	 * Rejects path traversal, reserved names and Unicode/case ambiguities.
	 *
	 * @since 1.0.0
	 * @param mixed $name Exact ZIP entry name, never a local filesystem path.
	 * @return string|WP_Error Normalized collision key, without renaming the entry.
	 */
	private static function vwv_name( $name ) {
		if ( ! self::vwv_text( $name, 240 ) || preg_match( '#[\\\\:<>"|?*]#', $name ) || str_starts_with( $name, '/' ) || 8 < count( explode( '/', $name ) ) ) {
			return self::vwv_error( 'name' );
		}
		foreach ( explode( '/', $name ) as $part ) {
			if ( '' === $part || trim( $part ) !== $part || preg_match( '/^\p{Z}|\p{Z}$/uD', $part ) || '.' === $part || '..' === $part || 100 < strlen( $part ) || preg_match( '/[. ]$/D', $part ) || preg_match( '/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iD', $part ) ) {
				return self::vwv_error( 'name' );
			}
		}
		if ( preg_match( '/[^\x20-\x7e]/', $name ) ) {
			if ( ! class_exists( 'Normalizer' ) || ! function_exists( 'mb_convert_case' ) || Normalizer::normalize( $name, Normalizer::FORM_C ) !== $name || Normalizer::normalize( $name, Normalizer::FORM_KC ) !== $name ) {
				return self::vwv_error( 'name_normalization' );
			}
			return mb_convert_case( Normalizer::normalize( $name, Normalizer::FORM_KC ), MB_CASE_FOLD, 'UTF-8' );
		}
		return strtolower( $name );
	}

	/**
	 * Proves an owned workspace remains below the existing private root.
	 *
	 * @since 1.0.0
	 * @param string $directory Newly created workspace.
	 * @param string $root Existing trusted private root.
	 * @return bool
	 */
	private static function vwv_directory( $directory, $root ) {
		$actual   = realpath( $directory );
		$boundary = realpath( $root );
		if ( false === $actual || false === $boundary || is_link( $root ) || is_link( dirname( $directory ) ) || is_link( $directory ) || ! is_dir( $actual ) || ! self::vwv_unredirected( $directory, $root ) ) {
			return false;
		}
		return str_starts_with( strtolower( wp_normalize_path( $actual ) ), trailingslashit( strtolower( wp_normalize_path( $boundary ) ) ) );
	}

	/**
	 * Rejects redirected descendants, including Windows junctions within the root.
	 *
	 * The root itself remains the existing trusted Vault boundary.
	 *
	 * @since 1.0.0
	 * @param string $path Expected exact native descendant path.
	 * @param string $root Existing private root.
	 * @return bool
	 */
	private static function vwv_unredirected( $path, $root ) {
		$base   = trailingslashit( wp_normalize_path( $root ) );
		$path   = wp_normalize_path( $path );
		$actual = realpath( $path );
		$anchor = realpath( $root );
		if ( false === $actual || false === $anchor || ! str_starts_with( $path, $base ) ) {
			return false;
		}
		$expected = trailingslashit( wp_normalize_path( $anchor ) ) . substr( $path, strlen( $base ) );
		return strtolower( wp_normalize_path( $actual ) ) === strtolower( $expected );
	}

	/**
	 * Validates bounded UTF-8 display text without changing its bytes.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate text.
	 * @param int   $maximum Maximum encoded byte length.
	 * @return bool
	 */
	private static function vwv_text( $value, $maximum ) {
		return is_string( $value ) && '' !== $value && strlen( $value ) <= $maximum && 1 === preg_match( '//u', $value ) && ! preg_match( '/[\p{C}]/u', $value );
	}

	/**
	 * Checks exact lowercase opaque identifiers and hashes.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @param int   $length Exact length.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Hashes stable internal metadata without exposing its source paths.
	 *
	 * @since 1.0.0
	 * @param array $value Typed internal metadata.
	 * @return string
	 */
	private static function vwv_serial( array $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Returns an actionable safe error without source paths or file contents.
	 *
	 * @since 1.0.0
	 * @param string $code Safe internal failure code.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_package_' . $code, __( 'The package archive is unavailable. Check its current members, permissions, names and size limits.', 'vaultweave' ) );
	}

	/**
	 * Request-local package byte and authority bindings, never persisted grants.
	 *
	 * @var array
	 */
	private static $vwv_delivery = array();

	/**
	 * Pure trusted current guest-session reader, installed only by bootstrap.
	 *
	 * @var callable|null
	 */
	private static $vwv_session = null;

	/**
	 * Keeps one verified archive and its admission proof in a callback lifetime.
	 *
	 * @since 1.0.0
	 * @param array    $archive Existing private immutable archive descriptor.
	 * @param int      $actor Actual current user, or independently proven guest.
	 * @param callable $consume Receives byte descriptor and opaque admission proof.
	 * @return mixed Consumer result or safe denial before transport.
	 */
	public static function vwv_with_delivery( array $archive, $actor, callable $consume ) {
		return self::vwv_artifact_delivery(
			$archive,
			static function () use ( $archive, $actor, $consume ) {
				$parent = self::vwv_parent_download( $archive['package'] ?? null );
				if ( is_wp_error( $parent ) ) {
					return $parent;
				}
				$bytes = self::vwv_authorize( $archive, $actor );
				if ( is_wp_error( $bytes ) ) {
					return $bytes;
				}

				$directory = wp_normalize_path( dirname( $bytes['absolute_path'] ) );
				if ( ! is_callable( self::$vwv_boundary ) ) {
					return self::vwv_error( 'package_boundary' );
				}
				try {
					$certificate = call_user_func( self::$vwv_boundary, $directory, $archive );
				} catch ( Throwable $exception ) {
					return self::vwv_error( 'package_boundary' );
				}
				if ( ! is_array( $certificate ) || 1 !== ( $certificate['schema'] ?? null ) || ( $certificate['workspace'] ?? null ) !== $directory || ( $certificate['archive_sha256'] ?? null ) !== $archive['sha256'] || ! self::vwv_hex( $certificate['generation'] ?? null, 64 ) || ! is_int( $certificate['checked'] ?? null ) || time() < $certificate['checked'] || time() - 30 > $certificate['checked'] ) {
					return self::vwv_error( 'package_boundary' );
				}
				$workspace = VWV_File_Runtime::vwv_workspace();
				$native    = self::vwv_delivery_session( $archive, $actor );
				if ( is_wp_error( $workspace ) || is_wp_error( $native ) ) {
					return self::vwv_error( 'delivery_boundary' );
				}
				$contexts = array();
				foreach ( $archive['sources'] as $source ) {
					$current = call_user_func( self::$vwv_context, $archive['package'], $source['file'], $actor );
					if ( ! is_array( $current ) || ( $current['session'] ?? null ) !== $archive['session'] || ! is_array( $current['package'] ?? null ) || ! is_array( $current['member'] ?? null ) ) {
						return self::vwv_error( 'delivery_context' );
					}
					foreach ( array(
						$archive['package'] => $current['package'],
						$source['file']     => $current['member'],
					) as $file => $context ) {
						if ( ( isset( $contexts[ $file ] ) && $contexts[ $file ] !== $context ) || true !== VWV_Policy::vwv_check( $file, $actor, $context ) ) {
							return self::vwv_error( 'delivery_context' );
						}
						$contexts[ $file ] = $context;
					}
				}
				$intervals = self::vwv_zip_intervals( $bytes['absolute_path'], $archive['outputs'], $archive['size'] );
				$identity  = self::vwv_delivery_fingerprint( $archive, $actor );
				if ( is_wp_error( $intervals ) || is_wp_error( $identity ) ) {
					return is_wp_error( $intervals ) ? $intervals : $identity;
				}
				$stream = self::vwv_open_archive( $bytes['absolute_path'], $bytes );
				if ( is_wp_error( $stream ) || self::vwv_delivery_session( $archive, $actor ) !== $native || self::vwv_delivery_fingerprint( $archive, $actor ) !== $identity || self::vwv_parent_download( $archive['package'] ) !== $parent ) {
					return is_wp_error( $stream ) ? $stream : self::vwv_error( 'delivery_changed' );
				}
				try {
					$handle = bin2hex( random_bytes( 16 ) );
				} catch ( Throwable $exception ) {
					return self::vwv_error( 'delivery_read' );
				}
				self::$vwv_delivery[ $handle ] = array(
					'parent'    => $parent,
					'archive'   => $archive,
					'actor'     => $actor,
					'session'   => $native,
					'contexts'  => $contexts,
					'intervals' => $intervals,
					'identity'  => $identity,
					'expires'   => microtime( true ) + 30,
					'stat'      => $stream->fstat(),
					'stream'    => $stream,
				);
				$record                        = VWV_Store::vwv_record( $archive['package'] );
				$bytes['version']              = is_array( $record ) ? ( $record['current'] ?? '' ) : '';
				$bytes['ranges']               = true;
				$bytes['stream']               = $stream;
				$bytes['selection']            = $archive['selection'];
				try {
					return call_user_func( $consume, $bytes, array( 'handle' => $handle ) );
				} finally {
					unset( self::$vwv_delivery[ $handle ] );
				}
			}
		);
	}

	/**
	 * Renews only a genuinely live original pinned delivery observation.
	 *
	 * This is source freshness, never permission or a quota reservation. The
	 * original callback owns the handle, source, contexts and pinned stream.
	 * An expired or changed frame is invalidated rather than resurrected.
	 *
	 * @since 1.0.0
	 * @param array $proof Original callback-local opaque package proof.
	 * @param int   $actual_actor Actual current native request actor.
	 * @return true|WP_Error Same-frame renewal or safe denial.
	 */
	public static function vwv_refresh_delivery( array $proof, int $actual_actor ) {
		$handle = $proof['handle'] ?? null;
		try {
			$value = self::vwv_delivery_proof( $proof, $actual_actor );
		} catch ( Throwable $exception ) {
			$value = self::vwv_error( 'proof_changed' );
		}
		if ( is_wp_error( $value ) ) {
			if ( is_string( $handle ) && isset( self::$vwv_delivery[ $handle ] ) ) {
				unset( self::$vwv_delivery[ $handle ] );
			}
			return $value;
		}
		$now = microtime( true );
		if ( ! isset( self::$vwv_delivery[ $handle ] ) || self::$vwv_delivery[ $handle ] !== $value || $now >= $value['expires'] ) {
			unset( self::$vwv_delivery[ $handle ] );
			return self::vwv_error( 'proof_changed' );
		}
		self::$vwv_delivery[ $handle ]['expires'] = $now + 30;
		return true;
	}

	/**
	 * Observes native entitlements for only the current held package targets.
	 *
	 * The original proof remains private and is revalidated by admission.
	 * This observation does not reserve usage or renew the proof lifetime.
	 *
	 * @since 1.0.0
	 * @param array    $proof Opaque live callback-local proof.
	 * @param int      $actor Actual current user.
	 * @param callable $consume Original reservation or current-policy consumer.
	 * @param bool     $reserve Whether to prepare workflow observations for the reservation.
	 * @return mixed Original consumer result or denied preparation.
	 */
	public static function vwv_with_entitlements( array $proof, $actor, callable $consume, bool $reserve = false ) {
		$value = self::vwv_delivery_proof( $proof, $actor );
		if ( is_wp_error( $value ) ) {
			return $value;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$targets = array();
		foreach ( array_keys( $value['contexts'] ) as $file ) {
			$targets[] = array(
				'file' => $file,
				'user' => $actor,
			);
		}
		return VWV_Policy::vwv_with_entitlements(
			$state,
			$targets,
			$reserve ? static function () use ( $state, $actor, $value, $consume ) {
				return VWV_Policy::vwv_with_transfer_gates( $state, $actor, $value['contexts'], $consume );
			} : $consume
		);
	}

	/**
	 * Resolves all selected allowances against one exact Admission candidate.
	 *
	 * @since 1.0.0
	 * @param array       $proof Opaque live callback-local proof.
	 * @param array       $state Exact Admission CAS candidate.
	 * @param int         $actor Actual current user.
	 * @param array       $range Normalized offset and length, without transport effects.
	 * @param object|null $gates Exact workflow observations during a reservation.
	 * @return array|WP_Error Complete pathless charge plan or denial.
	 */
	public static function vwv_admission( array $proof, array $state, $actor, array $range, ?object $gates = null ) {
		$value = self::vwv_delivery_proof( $proof, $actor );
		return is_wp_error( $value ) ? self::vwv_error( 'admission' ) : self::vwv_admission_plan( $value, $state, $actor, $range, $gates );
	}

	/**
	 * Applies the native package charge plan to a previously validated callback value.
	 *
	 * @since 1.0.0
	 * @param array       $value Exact current archive or raw member callback value.
	 * @param array       $state Actual Admission candidate.
	 * @param int         $actor Actual native actor.
	 * @param array       $range Normalized response geometry.
	 * @param object|null $gates Exact reserved Workflow observations when applicable.
	 * @return array|WP_Error Candidate charge plan or safe refusal.
	 */
	private static function vwv_admission_plan( array $value, array $state, int $actor, array $range, ?object $gates ) {
		$payload = self::vwv_delivery_payload( $value );
		if ( is_wp_error( $payload ) || array_diff( array_keys( $range ), array( 'offset', 'length', 'status' ) ) || ! is_int( $range['offset'] ?? null ) || ! is_int( $range['length'] ?? null ) || $range['offset'] < 0 || $range['length'] < 0 || ( 0 === $range['length'] && ( 0 !== $payload['size'] || 0 !== $range['offset'] || 200 !== ( $range['status'] ?? 200 ) ) ) || ( isset( $range['status'] ) && ( ! in_array( $range['status'], array( 200, 206 ), true ) || ( 200 === $range['status'] && ( 0 !== $range['offset'] || $range['length'] !== $payload['size'] ) ) ) ) || $range['offset'] > $payload['size'] || $range['length'] > $payload['size'] - $range['offset'] ) {
			return self::vwv_error( 'admission' );
		}
		if ( 'member' === ( $payload['kind'] ?? null ) && ! $payload['ranges'] && ( 0 !== $range['offset'] || $range['length'] !== $payload['size'] ) ) {
			return self::vwv_error( 'member_range' );
		}
		$archive = $payload;
		$limits  = array();
		$rate    = 0;
		$grant   = '';
		foreach ( $value['contexts'] as $file => $context ) {
			$allowed = VWV_Policy::vwv_check_state( $state, $file, $actor, $context, $gates );
			$rows    = VWV_Policy::vwv_limits( $state, $file, $actor, $context );
			$current = VWV_Policy::vwv_rate( $state, $file );
			if ( true !== $allowed || is_wp_error( $rows ) || is_wp_error( $current ) ) {
				return self::vwv_error( 'current_policy' );
			}
			$visible = null === $gates
				? VWV_Policy::vwv_visible( $file, $actor )
				: VWV_Policy::vwv_transfer_visible_state( $state, $file, $actor );
			if ( ! $visible ) {
				return self::vwv_error( 'current_policy' );
			}
			if ( $current && ( ! $rate || $current < $rate ) ) {
				$rate = $current;
			}
			$link = $context['claims']['grant_id'] ?? '';
			if ( '' !== $link ) {
				$entry = $state['grants'][ $link ] ?? null;
				if ( ! is_array( $entry ) || ( $entry['file'] ?? null ) !== $file || ! is_int( $entry['max_uses'] ?? null ) || $entry['max_uses'] < 0 || ( 1 === ( $entry['shared_use']['max_uses'] ?? $entry['max_uses'] ) && ( 0 !== $range['offset'] || $range['length'] !== $archive['size'] ) ) ) {
					return self::vwv_error( 'link_range' );
				}
				$rows[] = array(
					'key'        => 'link:' . $link,
					'count'      => $entry['max_uses'],
					'bytes'      => 0,
					'period'     => 0,
					'concurrent' => 0,
				);
				if ( $file === $archive['package'] ) {
					$grant = $link;
				}
			}
			$intervals = array();
			if ( $file === $archive['package'] ) {
				$intervals[] = array( 0, $archive['size'] );
			} else {
				foreach ( $archive['sources'] as $index => $source ) {
					if ( $source['file'] === $file ) {
						$intervals[] = $value['intervals'][ $index ];
					}
				}
			}
			$relative = array();
			foreach ( $intervals as $interval ) {
				$left  = max( $interval[0], $range['offset'] );
				$right = min( $interval[1], $range['offset'] + $range['length'] );
				if ( $left < $right ) {
					$relative[] = array( $left - $range['offset'], $right - $range['offset'] );
				}
			}
			$limits = self::vwv_merge_limits( $limits, $rows, $relative );
			if ( is_wp_error( $limits ) ) {
				return $limits;
			}
		}
		ksort( $limits, SORT_STRING );
		return array(
			'kind'        => 'package',
			'file'        => $archive['package'],
			'user'        => $actor,
			'grant'       => $grant,
			'bytes'       => $range['length'],
			'rate'        => $rate,
			'limits'      => array_values( $limits ),
			'fingerprint' => $value['identity'],
		);
	}

	/**
	 * Prepares one gated ZIP charge in its exact native archive callback lifetime.
	 *
	 * @since 1.0.0
	 * @param array    $proof Opaque live native archive callback proof.
	 * @param int      $actor Actual signed-in requester.
	 * @param array    $range Exact full attachment response.
	 * @param object   $zip Exact verified hold preparation.
	 * @param callable $consume Native Admission consumer of the retryable proposal.
	 * @return mixed Native Admission result or safe refusal.
	 */
	public static function vwv_with_package_zip_reservation( array $proof, int $actor, array $range, object $zip, callable $consume ): mixed {
		return VWV_Gate_Runtime::vwv_with_package_zip_scope(
			$zip,
			static function ( array $expected, string $browser ) use ( $proof, $actor, $range, $zip, $consume ) {
				$value   = self::vwv_delivery_proof( $proof, $actor );
				$archive = is_array( $value ) ? ( $value['archive'] ?? null ) : null;
				if ( ! is_array( $archive ) || $expected['package'] !== $archive['package'] || $expected['revision'] !== $archive['revision'] || 0 !== ( $range['offset'] ?? null ) || 200 !== ( $range['status'] ?? null ) || ( $range['length'] ?? null ) !== $archive['size'] ) {
					return self::vwv_error( 'admission' );
				}

				$state = VWV_Admission::vwv_read();
				$pins  = self::vwv_package_zip_metadata( $value );
				if ( is_wp_error( $pins ) || is_wp_error( $state ) ) {
					return self::vwv_error( 'proof_changed' );
				}

				return VWV_Entitlements::vwv_with_observation(
					$state,
					array(),
					static function () use ( $state, $archive, $expected, $browser, $value, $proof, $actor, $range, $zip, $pins, $consume ) {
						$intent = self::vwv_zip_download_intent( $archive['package'], $archive['revision'], $expected['mode'], $archive['selection'], $browser );
						$frame  = is_wp_error( $intent ) ? $intent : VWV_Package_Host::vwv_bot_scope( $archive['package'], $actor, $archive['selection'] );
						if ( is_wp_error( $intent ) || is_wp_error( $frame ) || $expected['binding'] !== $intent['binding'] || self::vwv_zip_source_scope( $archive['sources'] ) !== $intent['sources'] || is_wp_error( VWV_Package_Host::vwv_bot_candidate( $state, $frame ) ) ) {
							return self::vwv_error( 'proof_changed' );
						}

						return VWV_Policy::vwv_with_transfer_gates(
							$state,
							$actor,
							$value['contexts'],
							static function ( object $gates ) use ( $value, $proof, $actor, $range, $zip, $pins, $frame, $intent, $consume ) {
								return $consume(
									static function ( array $candidate ) use ( $value, $proof, $actor, $range, $zip, $pins, $frame, $intent, $gates ) {
										if ( ( self::$vwv_delivery[ $proof['handle'] ] ?? null ) !== $value || microtime( true ) > $value['expires'] || is_wp_error( VWV_Package_Host::vwv_bot_candidate( $candidate, $frame ) ) || self::vwv_package_zip_metadata( $value ) !== $pins ) {
											return self::vwv_error( 'proof_changed' );
										}
										$plan = self::vwv_admission_plan( $value, $candidate, $actor, $range, $gates );
										if ( is_wp_error( $plan ) ) {
											return $plan;
										}
										$next = VWV_Gate_Runtime::vwv_package_zip_reservation_state( $candidate, $zip, $intent );
										return is_wp_error( $next ) ? $next : array(
											'state' => $next,
											'plan'  => $plan,
										);
									}
								);
							}
						);
					}
				);
			}
		);
	}

	/**
	 * Pins logical ZIP records and settings with metadata-only native checks.
	 *
	 * @since 1.0.0
	 * @param array $value Original live native archive callback value.
	 * @return array|WP_Error Exact logical source pins or current refusal.
	 */
	private static function vwv_package_zip_metadata( array $value ): array|WP_Error {
		$archive = $value['archive'];
		$package = $archive['package'];
		$record  = VWV_Store::vwv_record( $package );
		if ( ! is_array( $record ) || 'protected' !== ( $record['status'] ?? null ) || ( $record['integration']['package']['revision'] ?? null ) !== $archive['revision'] || self::vwv_serial( array( $record['integration']['package'], $record['owner'] ?? null, $record['status'] ) ) !== $archive['fingerprint'] || self::vwv_parent_download( $package ) !== $value['parent'] ) {
			return self::vwv_error( 'proof_changed' );
		}
		$pins = array();
		foreach ( $archive['sources'] as $source ) {
			$child    = VWV_Store::vwv_record( $source['file'] );
			$identity = self::vwv_zip_source_identity( $child, $source );
			if ( is_wp_error( $identity ) || $identity['sha256'] !== $source['sha256'] || $identity['size'] !== $source['size'] || self::vwv_serial(
				array(
					'owner'   => $child['owner'] ?? null,
					'status'  => $child['status'] ?? null,
					'current' => $child['current'] ?? null,
					'version' => $child['versions'][ $source['version'] ] ?? null,
					'package' => $child['integration']['package'] ?? null,
				)
			) !== $source['record'] ) {
				return self::vwv_error( 'proof_changed' );
			}
			$pins[] = $identity['config_fingerprint'];
		}
		return $pins;
	}

	/**
	 * Projects the identical ordered logical scope from native archive sources.
	 *
	 * @since 1.0.0
	 * @param array $values Current native source descriptors.
	 * @return array Ordered entry, file, version and member IDs.
	 */
	private static function vwv_zip_source_scope( array $values ): array {
		$sources = array();
		foreach ( $values as $source ) {
			$sources[] = array(
				'entry'   => $source['id'],
				'file'    => $source['file'],
				'version' => $source['version'],
				'member'  => $source['member'],
			);
		}
		return $sources;
	}

	/**
	 * Opens only a live proof for the exact actor, session and immutable input.
	 *
	 * @since 1.0.0
	 * @param array $proof Opaque request-local handle.
	 * @param int   $actor Actual current user.
	 * @return array|WP_Error Verified internal binding or safe denial.
	 */
	private static function vwv_delivery_proof( array $proof, $actor ) {
		$handle = $proof['handle'] ?? null;
		if ( array_keys( $proof ) !== array( 'handle' ) || ! self::vwv_hex( $handle, 32 ) || ! isset( self::$vwv_delivery[ $handle ] ) ) {
			return self::vwv_error( 'proof' );
		}
		$value         = self::$vwv_delivery[ $handle ];
		$payload       = self::vwv_delivery_payload( $value );
		$stat          = $value['stream']->fstat();
		$original_stat = $value['stat'];
		// Reading changes access time; retain every other native identity field.
		unset( $stat['atime'], $stat[8], $original_stat['atime'], $original_stat[8] );
		if ( is_wp_error( $payload ) || self::vwv_parent_download( $payload['package'] ) !== $value['parent'] || $value['actor'] !== $actor || get_current_user_id() !== $actor || microtime( true ) > $value['expires'] || self::vwv_delivery_session( $payload, $actor ) !== $value['session'] || self::vwv_delivery_fingerprint( $payload, $actor ) !== $value['identity'] || $stat !== $original_stat || ! self::vwv_delivery_digest( $value ) ) {
			return self::vwv_error( 'proof_changed' );
		}
		return $value;
	}

	/**
	 * Rechecks exact pinned archive bytes without changing consumer position.
	 *
	 * Reads are bounded by the verified size and the live proof deadline. A
	 * same-size modification cannot hide behind filesystem timestamp precision.
	 *
	 * @since 1.0.0
	 * @param array $value Private current proof registry entry.
	 * @return bool Whether the exact pinned bytes still match the native archive.
	 */
	private static function vwv_delivery_digest( array $value ) {
		$payload = self::vwv_delivery_payload( $value );
		if ( is_wp_error( $payload ) ) {
			return false;
		}
		$stream   = $value['stream'];
		$position = $stream->ftell();
		$read     = 0;
		$hash     = hash_init( 'sha256' );
		try {
			if ( false === $position || 0 !== $stream->fseek( 0 ) ) {
				return false;
			}
			while ( ! $stream->eof() ) {
				if ( microtime( true ) > $value['expires'] ) {
					return false;
				}
				$chunk = $stream->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $stream->eof() ) || strlen( $chunk ) > $payload['size'] - $read ) {
					return false;
				}
				$read += strlen( $chunk );
				hash_update( $hash, $chunk );
			}
			return $read === $payload['size'] && microtime( true ) <= $value['expires'] && hash_equals( $payload['sha256'], hash_final( $hash ) );
		} catch ( Throwable $exception ) {
			return false;
		} finally {
			if ( false !== $position ) {
				$stream->fseek( $position );
			}
		}
	}

	/**
	 * Binds actual native actor/session without minting permission claims.
	 *
	 * @since 1.0.0
	 * @param array $archive Validated existing descriptor.
	 * @param int   $actor Actual current user.
	 * @return string|WP_Error Private session digest or missing authority.
	 */
	private static function vwv_delivery_session( array $archive, $actor ) {
		if ( ! is_int( $actor ) || $actor < 0 || get_current_user_id() !== $actor ) {
			return self::vwv_error( 'session' );
		}
		if ( $actor ) {
			$token = wp_get_session_token();
			return is_string( $token ) && '' !== $token ? hash_hmac( 'sha256', $token, wp_salt( 'nonce' ) ) : self::vwv_error( 'session' );
		}
		if ( ! is_callable( self::$vwv_session ) ) {
			return self::vwv_error( 'guest_session' );
		}
		try {
			$value = call_user_func( self::$vwv_session, $archive['package'], $actor );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'guest_session' );
		}
		return self::vwv_hex( $value, 64 ) && hash_equals( $archive['session'], $value ) ? $value : self::vwv_error( 'guest_session' );
	}

	/**
	 * Rechecks relevant current metadata and logical/storage/output identities.
	 *
	 * Separate metadata reads are consistency checks, not a global transaction.
	 *
	 * @since 1.0.0
	 * @param array $archive Validated archive descriptor.
	 * @param int   $actor Actual current user.
	 * @return string|WP_Error Relevant pathless digest or drift denial.
	 */
	private static function vwv_delivery_fingerprint( array $archive, $actor ) {
		$record = VWV_Store::vwv_record( $archive['package'] );
		if ( ! is_array( $record ) || 'protected' !== ( $record['status'] ?? null ) || ( $record['integration']['package']['revision'] ?? null ) !== $archive['revision'] || self::vwv_serial( array( $record['integration']['package'], $record['owner'] ?? null, $record['status'] ) ) !== $archive['fingerprint'] || get_current_user_id() !== $actor ) {
			return self::vwv_error( 'package_changed' );
		}
		foreach ( $archive['sources'] as $source ) {
			$child = VWV_Store::vwv_record( $source['file'] );
			$bytes = VWV_File_Runtime::vwv_identity( $source['file'], $source['version'], $source['member'] );
			if ( ! is_array( $child ) || ! is_array( $bytes ) || $bytes['sha256'] !== $source['sha256'] || $bytes['size'] !== $source['size'] || $bytes['storage_fingerprint'] !== $source['storage_fingerprint'] || $bytes['config_fingerprint'] !== $source['config_fingerprint'] || self::vwv_serial(
				array(
					'owner'   => $child['owner'] ?? null,
					'status'  => $child['status'] ?? null,
					'current' => $child['current'] ?? null,
					'version' => $child['versions'][ $source['version'] ] ?? null,
					'package' => $child['integration']['package'] ?? null,
				)
			) !== $source['record'] ) {
				return self::vwv_error( 'source_changed' );
			}
		}
		return self::vwv_serial( array( $archive['seal'], $archive['sources'], $archive['outputs'], $archive['actor'], $archive['session'] ) );
	}

	/**
	 * Reads exact stored-ZIP payload intervals from verified native headers.
	 *
	 * ZIP64, encryption, multi-disk and ambiguous layouts fail explicitly.
	 *
	 * @since 1.0.0
	 * @param string $path Already authorized private archive path.
	 * @param array  $outputs Ordered verified output records.
	 * @param int    $size Exact archive size.
	 * @return array|WP_Error Ordered absolute payload intervals or denial.
	 */
	private static function vwv_zip_intervals( $path, array $outputs, $size ) {
		if ( ! is_int( $size ) || $size < 22 || $size > 269484032 || ! $outputs || count( $outputs ) > 100 ) {
			return self::vwv_error( 'zip_layout' );
		}
		try {
			$input = new SplFileObject( $path, 'rb' );
			$end   = self::vwv_zip_read( $input, $size - 22, 22, $size );
			if ( is_wp_error( $end ) ) {
				return $end;
			}
			$end = unpack( 'Vsignature/vdisk/vdirectory_disk/vdisk_entries/ventries/Vdirectory_size/Vdirectory_offset/vcomment', $end );
			if ( 0x06054b50 !== $end['signature'] || $end['disk'] || $end['directory_disk'] || $end['comment'] || count( $outputs ) !== $end['entries'] || $end['disk_entries'] !== $end['entries'] || $end['directory_size'] > 1048576 || $end['directory_offset'] + $end['directory_size'] !== $size - 22 ) {
				return self::vwv_error( 'zip_layout' );
			}
			$cursor    = $end['directory_offset'];
			$occupied  = array();
			$intervals = array();
			foreach ( $outputs as $output ) {
				$header = self::vwv_zip_read( $input, $cursor, 46, $size );
				if ( is_wp_error( $header ) ) {
					return $header;
				}
				$entry = unpack( 'Vsignature/vmade/vneeded/vflags/vmethod/vtime/vdate/Vcrc/Vcompressed/Vsize/vname/vextra/vcomment/vdisk/vinternal/Vexternal/Voffset', $header );
				if ( 0x02014b50 !== $entry['signature'] || $entry['disk'] || $entry['needed'] > 20 || $entry['flags'] & ~0x0808 || $entry['method'] || $entry['size'] !== $output['size'] || $entry['compressed'] !== $output['size'] || strlen( $output['name'] ) !== $entry['name'] || $entry['offset'] >= $end['directory_offset'] || $cursor + 46 + $entry['name'] + $entry['extra'] + $entry['comment'] > $size - 22 ) {
					return self::vwv_error( 'zip_layout' );
				}
				$name  = self::vwv_zip_read( $input, $cursor + 46, $entry['name'], $size );
				$extra = self::vwv_zip_read( $input, $cursor + 46 + $entry['name'], $entry['extra'], $size );
				if ( $name !== $output['name'] || is_wp_error( $extra ) || ! self::vwv_zip_extra( $extra ) ) {
					return self::vwv_error( 'zip_layout' );
				}
				$cursor += 46 + $entry['name'] + $entry['extra'] + $entry['comment'];
				$local   = self::vwv_zip_read( $input, $entry['offset'], 30, $size );
				if ( is_wp_error( $local ) ) {
					return $local;
				}
				$local = unpack( 'Vsignature/vneeded/vflags/vmethod/vtime/vdate/Vcrc/Vcompressed/Vsize/vname/vextra', $local );
				if ( 0x04034b50 !== $local['signature'] || $local['needed'] !== $entry['needed'] || $local['flags'] !== $entry['flags'] || $local['method'] !== $entry['method'] || $local['name'] !== $entry['name'] || ( ! ( $entry['flags'] & 8 ) && ( $local['crc'] !== $entry['crc'] || $local['compressed'] !== $entry['compressed'] || $local['size'] !== $entry['size'] ) ) ) {
					return self::vwv_error( 'zip_layout' );
				}
				$name  = self::vwv_zip_read( $input, $entry['offset'] + 30, $local['name'], $size );
				$extra = self::vwv_zip_read( $input, $entry['offset'] + 30 + $local['name'], $local['extra'], $size );
				$start = $entry['offset'] + 30 + $local['name'] + $local['extra'];
				$stop  = $start + $output['size'];
				if ( $name !== $output['name'] || is_wp_error( $extra ) || ! self::vwv_zip_extra( $extra ) || $stop > $end['directory_offset'] ) {
					return self::vwv_error( 'zip_layout' );
				}
				$intervals[] = array( $start, $stop );
				if ( $entry['flags'] & 8 ) {
					$descriptor = self::vwv_zip_read( $input, $stop, 4, $size );
					if ( is_wp_error( $descriptor ) ) {
						return $descriptor;
					}
					$signature  = unpack( 'Vvalue', $descriptor );
					$stop      += 0x08074b50 === $signature['value'] ? 4 : 0;
					$descriptor = self::vwv_zip_read( $input, $stop, 12, $size );
					if ( is_wp_error( $descriptor ) ) {
						return $descriptor;
					}
					$descriptor = unpack( 'Vcrc/Vcompressed/Vsize', $descriptor );
					if ( $descriptor['crc'] !== $entry['crc'] || $descriptor['compressed'] !== $entry['compressed'] || $descriptor['size'] !== $entry['size'] ) {
						return self::vwv_error( 'zip_descriptor' );
					}
					$stop += 12;
				}
				$occupied[] = array( $entry['offset'], $stop );
			}
			usort(
				$occupied,
				static function ( $first, $second ) {
					return $first[0] <=> $second[0];
				}
			);
			$stop = 0;
			foreach ( $occupied as $span ) {
				if ( $span[0] !== $stop || $span[1] < $span[0] || $span[1] > $end['directory_offset'] ) {
					return self::vwv_error( 'zip_overlap' );
				}
				$stop = $span[1];
			}
			return $stop === $end['directory_offset'] && $cursor === $size - 22 ? $intervals : self::vwv_error( 'zip_layout' );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'zip_read' );
		}
	}

	/**
	 * Reads a bounded exact native ZIP metadata fragment.
	 *
	 * @since 1.0.0
	 * @param SplFileObject $input Open immutable archive.
	 * @param int           $offset Exact absolute byte offset.
	 * @param int           $length Bounded metadata fragment length.
	 * @param int           $size Verified archive size.
	 * @return string|WP_Error Exact bytes or layout failure.
	 */
	private static function vwv_zip_read( SplFileObject $input, $offset, $length, $size ) {
		if ( $offset < 0 || $length < 0 || $length > 1048576 || $offset > $size || $length > $size - $offset || 0 !== $input->fseek( $offset ) ) {
			return self::vwv_error( 'zip_read' );
		}
		if ( 0 === $length ) {
			return '';
		}
		$result = $input->fread( $length );
		return is_string( $result ) && strlen( $result ) === $length ? $result : self::vwv_error( 'zip_read' );
	}

	/**
	 * Rejects malformed native extra fields and unsupported ZIP64 metadata.
	 *
	 * @since 1.0.0
	 * @param string $bytes Exact bounded extra-field bytes.
	 * @return bool Whether the supported native layout is unambiguous.
	 */
	private static function vwv_zip_extra( $bytes ) {
		$offset = 0;
		$size   = strlen( $bytes );
		while ( $offset < $size ) {
			if ( $size - $offset < 4 ) {
				return false;
			}
			$field = unpack( 'vid/vlength', substr( $bytes, $offset, 4 ) );
			if ( 1 === $field['id'] || $field['length'] > $size - $offset - 4 ) {
				return false;
			}
			$offset += 4 + $field['length'];
		}
		return true;
	}
	/**
	 * Installs a pure server-owned current guest-session reader.
	 *
	 * The reader receives package ID and actual actor and must only read the
	 * genuine current session, without effects, networking or proof minting.
	 *
	 * @since 1.0.0
	 * @param callable $reader Returns an exact current 64-hex session digest.
	 * @return void
	 */
	public static function vwv_set_session( callable $reader ) {
		self::$vwv_session = $reader;
	}

	/**
	 * Trusted actual package-path privacy certificate resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_boundary = null;

	/**
	 * Installs the trusted package pre-write and exact-archive boundary issuer.
	 *
	 * Initial calls receive an absent random workspace and null archive. The
	 * issuer exclusively creates/certifies it before private bytes are written.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Receives workspace and archive; returns certificate or WP_Error.
	 */
	public static function vwv_set_boundary( callable $resolver ) {
		self::$vwv_boundary = $resolver;
	}

	/**
	 * Rejects current parent settings that prohibit raw or archive downloads.
	 *
	 * @since 1.0.0
	 * @param int $package Exact native parent ID.
	 * @return array|WP_Error Current presentation settings or safe denial.
	 */
	private static function vwv_parent_download( $package ) {
		if ( ! is_int( $package ) || $package < 1 ) {
			return self::vwv_error( 'parent' );
		}
		$settings = VWV_File_Services::vwv_settings( $package );
		return is_array( $settings ) && false === ( $settings['view_only'] ?? null ) ? $settings : self::vwv_error( 'parent_view_only' );
	}

	/**
	 * Resolves the private payload type without treating a raw member as a ZIP.
	 *
	 * Only the native callback registry constructs either descriptor form.
	 *
	 * @since 1.0.0
	 * @param array $value Current request-local registry entry.
	 * @return array|WP_Error Exact internal payload or invalid type.
	 */
	private static function vwv_delivery_payload( array $value ) {
		if ( 'member' === ( $value['kind'] ?? null ) ) {
			return is_array( $value['payload'] ?? null ) && 'member' === ( $value['payload']['kind'] ?? null ) ? $value['payload'] : self::vwv_error( 'payload' );
		}
		return ! isset( $value['kind'] ) && is_array( $value['archive'] ?? null ) ? $value['archive'] : self::vwv_error( 'payload' );
	}

	/**
	 * Keeps one actual raw member and both independent policies in one lifetime.
	 *
	 * No ZIP is built. The consumer must reserve, emit through the supplied
	 * pinned stream and finish before returning a pathless result. Account and
	 * guest identity come from the actual current native request, never flags.
	 *
	 * @since 1.0.0
	 * @param int      $package Native package parent.
	 * @param string   $entry Exact stored package entry ID, not a file path.
	 * @param int      $actor Actual current account or independently proven guest.
	 * @param callable $consume Receives final bytes and opaque admission proof.
	 * @return mixed Pathless consumer outcome or safe pre-transport denial.
	 */
	public static function vwv_with_member( $package, $entry, $actor, callable $consume ) {
		if ( ! self::vwv_hex( $entry, 24 ) ) {
			return self::vwv_error( 'selection' );
		}
		$settings = self::vwv_parent_download( $package );
		if ( is_wp_error( $settings ) ) {
			return $settings;
		}
		$limits   = self::vwv_limits();
		$deadline = microtime( true ) + $limits['seconds'];
		try {
			$snapshot = self::vwv_snapshot( $package, $actor, array( $entry ), $limits, $deadline );
			if ( is_wp_error( $snapshot ) ) {
				return $snapshot;
			}
			$source  = $snapshot['sources'][0];
			$current = call_user_func( self::$vwv_context, $package, $source['file'], $actor );
			if ( ! is_array( $current ) || ( $current['session'] ?? null ) !== $snapshot['session'] || ! is_array( $current['package'] ?? null ) || ! is_array( $current['member'] ?? null ) ) {
				return self::vwv_error( 'delivery_context' );
			}
			return VWV_File_Runtime::vwv_with_plaintext(
				$source['file'],
				$source['version'],
				$source['member'],
				'stream',
				$current['member'],
				static function ( $bytes, $identity ) use ( $package, $actor, $snapshot, $source, $current, $settings, $deadline, $consume ) {
					if ( ! is_array( $identity ) || ( $identity['file'] ?? null ) !== $source['file'] || ( $identity['version'] ?? null ) !== $source['version'] || ( $identity['id'] ?? null ) !== $source['member'] || ( $identity['sha256'] ?? null ) !== $source['sha256'] || ( $identity['storage_fingerprint'] ?? null ) !== $source['storage_fingerprint'] || ( $identity['config_fingerprint'] ?? null ) !== $source['config_fingerprint'] ) {
						return self::vwv_error( 'source_changed' );
					}
					return self::vwv_with_member_bytes( $package, $actor, $snapshot, $bytes, $current, $settings, $deadline, $consume );
				}
			);
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'member_delivery' );
		}
	}

	/**
	 * Verifies and pins final plaintext inside the native FileRuntime callback.
	 *
	 * The logical source hash and the final recipient output hash may differ.
	 * Their identities remain separate and both are bound to the opaque proof.
	 *
	 * @since 1.0.0
	 * @param int      $package Actual parent.
	 * @param int      $actor Actual request actor.
	 * @param array    $snapshot Current source and definition snapshot.
	 * @param array    $bytes Actual final FileRuntime descriptor.
	 * @param array    $current Independent sealed parent and member contexts.
	 * @param array    $settings Current parent presentation settings.
	 * @param float    $deadline Cooperative preparation deadline.
	 * @param callable $consume Synchronous trusted pinned transport consumer.
	 * @return mixed Pathless transport outcome or safe denial.
	 */
	private static function vwv_with_member_bytes( $package, $actor, array $snapshot, array $bytes, array $current, array $settings, $deadline, callable $consume ) {
		$source = $snapshot['sources'][0];
		if ( ( $bytes['file'] ?? null ) !== $source['file'] || ( $bytes['version'] ?? null ) !== $source['version'] || ( $bytes['member'] ?? null ) !== $source['member'] || ! is_string( $bytes['path'] ?? null ) || ! is_int( $bytes['size'] ?? null ) || $bytes['size'] < 0 || $bytes['size'] > self::vwv_limits()['member_bytes'] || ! self::vwv_hex( $bytes['sha256'] ?? null, 64 ) || ! is_bool( $bytes['ranges'] ?? null ) || ! self::vwv_text( $bytes['name'] ?? null, 255 ) || ! is_string( $bytes['mime'] ?? null ) || ! preg_match( '~^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$~Di', $bytes['mime'] ) || microtime( true ) > $deadline ) {
			return self::vwv_error( 'member_bytes' );
		}
		$payload         = array_merge(
			$snapshot,
			array(
				'kind'    => 'member',
				'package' => $package,
				'actor'   => $actor,
				'parent'  => $settings,
				'size'    => $bytes['size'],
				'sha256'  => $bytes['sha256'],
				'ranges'  => $bytes['ranges'],
				'outputs' => array(
					array(
						'id'     => $source['id'],
						'name'   => $bytes['name'],
						'mime'   => $bytes['mime'],
						'size'   => $bytes['size'],
						'sha256' => $bytes['sha256'],
					),
				),
			)
		);
		$payload['seal'] = hash_hmac( 'sha256', wp_json_encode( $payload ), wp_salt( 'auth' ) );
		$native          = self::vwv_delivery_session( $payload, $actor );
		$identity        = self::vwv_delivery_fingerprint( $payload, $actor );
		$contexts        = array(
			$package        => $current['package'],
			$source['file'] => $current['member'],
		);
		if ( is_wp_error( $native ) || is_wp_error( $identity ) || self::vwv_parent_download( $package ) !== $settings ) {
			return self::vwv_error( 'member_changed' );
		}
		$handle = '';
		try {
			$stream = new SplFileObject( $bytes['path'], 'rb' );
			$value  = array(
				'kind'      => 'member',
				'payload'   => $payload,
				'parent'    => $settings,
				'actor'     => $actor,
				'session'   => $native,
				'contexts'  => $contexts,
				'intervals' => array( array( 0, $bytes['size'] ) ),
				'identity'  => $identity,
				'expires'   => $deadline,
				'stat'      => $stream->fstat(),
				'stream'    => $stream,
			);
			if ( ( $value['stat']['size'] ?? null ) !== $bytes['size'] || ! self::vwv_delivery_digest( $value ) || self::vwv_delivery_session( $payload, $actor ) !== $native || self::vwv_delivery_fingerprint( $payload, $actor ) !== $identity || self::vwv_parent_download( $package ) !== $settings ) {
				return self::vwv_error( 'member_changed' );
			}
			foreach ( $contexts as $file => $context ) {
				if ( true !== VWV_Policy::vwv_visible( $file, $actor ) || true !== VWV_Policy::vwv_check( $file, $actor, $context ) ) {
					return self::vwv_error( 'delivery_context' );
				}
			}
			$handle                        = bin2hex( random_bytes( 16 ) );
			self::$vwv_delivery[ $handle ] = $value;
			$bytes['stream']               = $stream;
			$bytes['package']              = $package;
			$bytes['entry']                = $source['id'];
			$bytes['selection']            = $snapshot['selection'];
			return call_user_func( $consume, $bytes, array( 'handle' => $handle ) );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'member_delivery' );
		} finally {
			if ( '' !== $handle ) {
				unset( self::$vwv_delivery[ $handle ] );
			}
		}
	}
	/**
	 * Live control handles. Persisted receipt data never owns a lock or effect.
	 *
	 * @since 1.0.0
	 * @var array Request-local opaque handle registry.
	 */
	private static $vwv_artifacts = array();

	/**
	 * Acquires an existing permanent control inode without adoption or replacement.
	 *
	 * @since 1.0.0
	 * @param string     $workspace Exact contained workspace.
	 * @param int        $mode Native shared or exclusive lock.
	 * @param bool       $create Exclusively create a new control only after preflight. Default false.
	 * @param float|null $deadline Optional enclosing cooperative deadline. Default thirty seconds.
	 * @return string|WP_Error Request-local opaque handle.
	 */
	private static function vwv_artifact_lock( $workspace, $mode, $create = false, $deadline = null ) {
		if ( ! self::vwv_directory( $workspace, VWV_Vault::vwv_root() ) ) {
			return self::vwv_error( 'artifact_path' );
		}
		foreach ( self::$vwv_artifacts as $held ) {
			if ( $held['workspace'] === $workspace ) {
				return self::vwv_error( 'artifact_busy' );
			}
		}
		$path = $workspace . '/.vwv-package-state';
		clearstatcache( true, $path );
		if ( is_link( $path ) || ( $create ? file_exists( $path ) : ( ! is_file( $path ) || ! self::vwv_unredirected( $path, VWV_Vault::vwv_root() ) ) ) ) {
			return self::vwv_error( 'artifact_control' );
		}
		try {
			$stream = new SplFileObject( $path, $create ? 'x+b' : 'r+b' );
			if ( ! $stream->flock( $mode | LOCK_NB ) ) {
				return self::vwv_error( 'artifact_busy' );
			}
			$handle                         = bin2hex( random_bytes( 16 ) );
			self::$vwv_artifacts[ $handle ] = array(
				'workspace' => $workspace,
				'stream'    => $stream,
				'stat'      => $stream->fstat(),
				'mode'      => $mode,
				'deadline'  => null === $deadline ? microtime( true ) + 30 : min( $deadline, microtime( true ) + 30 ),
			);
			if ( ! self::vwv_artifact_held( $handle ) || ( $create && 0 !== $stream->getSize() ) ) {
				self::vwv_artifact_release( $handle );
				return self::vwv_error( 'artifact_control' );
			}
			return $handle;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'artifact_control' );
		}
	}

	/**
	 * Checks the held descriptor against the permanent exact native path.
	 *
	 * @since 1.0.0
	 * @param string $handle Live request-local handle.
	 * @return bool Whether the same lock inode remains held and contained.
	 */
	private static function vwv_artifact_held( $handle ) {
		$value = self::$vwv_artifacts[ $handle ] ?? null;
		if ( ! is_array( $value ) || microtime( true ) > $value['deadline'] || ! self::vwv_directory( $value['workspace'], VWV_Vault::vwv_root() ) ) {
			return false;
		}
		$path = $value['workspace'] . '/.vwv-package-state';
		clearstatcache( true, $path );
		if ( ! is_file( $path ) || is_link( $path ) || ! self::vwv_unredirected( $path, VWV_Vault::vwv_root() ) ) {
			return false;
		}
		$path_stat = lstat( $path );
		$held_stat = $value['stream']->fstat();
		return is_array( $path_stat ) && is_array( $held_stat ) && 0100000 === ( $held_stat['mode'] & 0170000 ) && $path_stat['dev'] === $held_stat['dev'] && $path_stat['ino'] === $held_stat['ino'] && $value['stat']['dev'] === $held_stat['dev'] && $value['stat']['ino'] === $held_stat['ino'];
	}

	/**
	 * Releases only this live handle; the permanent inode and bytes remain.
	 *
	 * @since 1.0.0
	 * @param string $handle Live request-local handle.
	 * @return void
	 */
	private static function vwv_artifact_release( $handle ) {
		if ( isset( self::$vwv_artifacts[ $handle ] ) ) {
			self::$vwv_artifacts[ $handle ]['stream']->flock( LOCK_UN );
			unset( self::$vwv_artifacts[ $handle ] );
		}
	}

	/**
	 * Validates the complete bounded HMAC chain through the held descriptor.
	 *
	 * @since 1.0.0
	 * @param string $handle Live request-local handle.
	 * @return array|WP_Error Authenticated frames and derived last state.
	 */
	private static function vwv_artifact_read( $handle ) {
		if ( ! self::vwv_artifact_held( $handle ) ) {
			return self::vwv_error( 'artifact_control' );
		}
		$value = self::$vwv_artifacts[ $handle ];
		$input = $value['stream'];
		$stat  = $input->fstat();
		if ( $stat['size'] < 1 || $stat['size'] > 262144 || 0 !== $input->fseek( 0 ) ) {
			return self::vwv_error( 'artifact_journal' );
		}
		$bytes = $input->fread( $stat['size'] );
		if ( ! is_string( $bytes ) || strlen( $bytes ) !== $stat['size'] ) {
			return self::vwv_error( 'artifact_journal' );
		}
		$frames       = array();
		$offset       = 0;
		$previous     = str_repeat( '0', 64 );
		$state        = '';
		$removed      = array();
		$last_time    = 0;
		$bytes_length = strlen( $bytes );
		while ( $offset < $bytes_length ) {
			$prefix = substr( $bytes, $offset, 9 );
			if ( count( $frames ) >= 256 || ! preg_match( '/^[0-9a-f]{8}:$/D', $prefix ) ) {
				return self::vwv_error( 'artifact_journal' );
			}
			$length = hexdec( substr( $prefix, 0, 8 ) );
			if ( $length < 1 || $length > 65536 || $offset + 75 + $length > strlen( $bytes ) ) {
				return self::vwv_error( 'artifact_journal' );
			}
			$json   = substr( $bytes, $offset + 9, $length );
			$suffix = substr( $bytes, $offset + 9 + $length, 66 );
			$mac    = hash_hmac( 'sha256', 'vwv-package-journal-1:' . $json, wp_salt( 'auth' ) );
			$frame  = json_decode( $json, true, 32 );
			if ( ! hash_equals( ':' . $mac . "\n", $suffix ) || ! is_array( $frame ) || array_keys( $frame ) !== array( 'seq', 'event', 'time', 'data', 'previous' ) || count( $frames ) !== $frame['seq'] || ! is_int( $frame['time'] ) || $frame['time'] < $last_time || $frame['time'] > time() || ! is_array( $frame['data'] ) || $frame['previous'] !== $previous ) {
				return self::vwv_error( 'artifact_journal' );
			}
			$data  = $frame['data'];
			$event = $frame['event'];
			if ( '' === $state ) {
				if ( 'reserved' !== $event || array_keys( $data ) !== array( 'schema', 'operation', 'layout', 'ownership' ) || 1 !== $data['schema'] || ! self::vwv_hex( $data['operation'], 32 ) || ! is_array( $data['layout'] ) || ! is_array( $data['ownership'] ) || VWV_Storage_Boundary::vwv_package_ownership( $value['workspace'], $data['layout'] ) !== $data['ownership'] ) {
					return self::vwv_error( 'artifact_ownership' );
				}
			} elseif ( 'reserved' === $state ) {
				if ( 'complete' !== $event || array_keys( $data ) !== array( 'inventory', 'archive' ) || ! self::vwv_hex( $data['archive'], 64 ) || ! self::vwv_artifact_entries( $data['inventory'] ?? null, $frames[0]['data']['layout'] ) ) {
					return self::vwv_error( 'artifact_terminal' );
				}
			} elseif ( 'complete' === $state ) {
				if ( 'purging' !== $event || array_keys( $data ) !== array( 'operation', 'job', 'payload', 'baseline', 'inventory' ) || ! self::vwv_hex( $data['operation'], 32 ) || ! is_int( $data['job'] ) || $data['job'] < 1 || ! self::vwv_hex( $data['payload'], 64 ) || ! self::vwv_hex( $data['baseline'], 64 ) || self::vwv_serial( $frames[1]['data']['inventory'] ) !== $data['inventory'] ) {
					return self::vwv_error( 'artifact_purge' );
				}
			} elseif ( in_array( $state, array( 'purging', 'removed' ), true ) ) {
				$inventory = $frames[1]['data']['inventory'];
				if ( 'removed' === $event ) {
					$entry = $inventory[ count( $removed ) ] ?? null;
					if ( ! is_array( $entry ) || $data !== $entry ) {
						return self::vwv_error( 'artifact_ack' );
					}
					$removed[] = $entry;
				} elseif ( 'purged' !== $event || array(
					'files' => count( $inventory ),
					'bytes' => array_sum( array_column( $inventory, 'size' ) ),
				) !== $data || count( $removed ) !== count( $inventory ) ) {
					return self::vwv_error( 'artifact_ack' );
				}
			} else {
				return self::vwv_error( 'artifact_journal' );
			}
			$frames[]  = $frame;
			$state     = $event;
			$previous  = $mac;
			$last_time = $frame['time'];
			$offset   += 75 + $length;
		}
		return array(
			'frames'  => $frames,
			'state'   => $state,
			'mac'     => $previous,
			'size'    => strlen( $bytes ),
			'removed' => $removed,
		);
	}

	/**
	 * Validates the exact complete generated inventory without opening payloads.
	 *
	 * @since 1.0.0
	 * @param mixed $entries Candidate complete inventory.
	 * @param array $layout Authenticated generated layout.
	 * @return bool Whether every generated name has one exact typed identity.
	 */
	private static function vwv_artifact_entries( $entries, array $layout ) {
		if ( ! is_array( $entries ) || ! array_is_list( $entries ) || count( $entries ) !== count( $layout['members'] ) + 1 ) {
			return false;
		}
		$names = array_merge(
			array_map(
				static function ( $id ) {
					return $id . '.bin';
				},
				$layout['members']
			),
			array( $layout['zip'] )
		);
		sort( $names, SORT_STRING );
		foreach ( $entries as $index => $entry ) {
			if ( ! is_array( $entry ) || array_keys( $entry ) !== array( 'name', 'dev', 'ino', 'size', 'sha256' ) || $entry['name'] !== $names[ $index ] || ! is_int( $entry['dev'] ) || ! is_int( $entry['ino'] ) || ! is_int( $entry['size'] ) || $entry['size'] < 0 || $entry['size'] > ( str_ends_with( $entry['name'], '.zip' ) ? 269484032 : 67108864 ) || ! self::vwv_hex( $entry['sha256'], 64 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Appends one authenticated frame without replacing, truncating or compacting.
	 *
	 * Flushing acknowledges the native buffer only, not power-loss durability.
	 *
	 * @since 1.0.0
	 * @param string $handle Live exclusive request-local control handle.
	 * @param string $event Exact protocol transition.
	 * @param array  $data Bounded source-independent effect record.
	 * @return true|WP_Error Actual full append and flush result.
	 */
	private static function vwv_artifact_append( $handle, $event, array $data ) {
		try {
			if ( ! self::vwv_artifact_held( $handle ) || LOCK_EX !== self::$vwv_artifacts[ $handle ]['mode'] ) {
				return self::vwv_error( 'artifact_control' );
			}
			$stream  = self::$vwv_artifacts[ $handle ]['stream'];
			$empty   = 0 === $stream->fstat()['size'];
			$journal = $empty ? array(
				'frames' => array(),
				'mac'    => str_repeat( '0', 64 ),
				'size'   => 0,
			) : self::vwv_artifact_read( $handle );
			if ( is_wp_error( $journal ) || ( $empty && 'reserved' !== $event ) || count( $journal['frames'] ) >= 256 ) {
				return self::vwv_error( 'artifact_journal' );
			}
			$json = wp_json_encode(
				array(
					'seq'      => count( $journal['frames'] ),
					'event'    => $event,
					'time'     => time(),
					'data'     => $data,
					'previous' => $journal['mac'],
				)
			);
			if ( ! is_string( $json ) || strlen( $json ) > 65536 ) {
				return self::vwv_error( 'artifact_capacity' );
			}
			$frame = sprintf( '%08x:', strlen( $json ) ) . $json . ':' . hash_hmac( 'sha256', 'vwv-package-journal-1:' . $json, wp_salt( 'auth' ) ) . "\n";
			if ( $journal['size'] + strlen( $frame ) > 262144 || 0 !== $stream->fseek( 0, SEEK_END ) || $stream->fwrite( $frame ) !== strlen( $frame ) || ! $stream->fflush() ) {
				return self::vwv_error( 'artifact_append' );
			}
			return is_wp_error( self::vwv_artifact_read( $handle ) ) ? self::vwv_error( 'artifact_append' ) : true;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'artifact_append' );
		}
	}

	/**
	 * Reserves an exclusively new operation after the genuine boundary preflight.
	 *
	 * @since 1.0.0
	 * @param string $workspace New native workspace.
	 * @param array  $layout Exact generated payload names.
	 * @param float  $deadline Enclosing build deadline.
	 * @return string|WP_Error Live exclusive handle, never persistent authority.
	 */
	private static function vwv_artifact_begin( $workspace, array $layout, $deadline ) {
		if ( ! class_exists( 'VWV_Storage_Boundary', false ) ) {
			return self::vwv_error( 'artifact_ownership' );
		}
		$ownership = VWV_Storage_Boundary::vwv_package_ownership( $workspace, $layout );
		if ( is_wp_error( $ownership ) ) {
			return $ownership;
		}
		$handle = self::vwv_artifact_lock( $workspace, LOCK_EX, true, $deadline );
		if ( is_wp_error( $handle ) ) {
			return $handle;
		}
		$result = self::vwv_artifact_append(
			$handle,
			'reserved',
			array(
				'schema'    => 1,
				'operation' => bin2hex( random_bytes( 16 ) ),
				'layout'    => $layout,
				'ownership' => $ownership,
			)
		);
		if ( is_wp_error( $result ) ) {
			self::vwv_artifact_release( $handle );
			return $result;
		}
		return $handle;
	}

	/**
	 * Hashes an exact generated regular file under the enclosing control lock.
	 *
	 * @since 1.0.0
	 * @param string $handle Live control handle.
	 * @param string $name Exact generated basename.
	 * @return array|WP_Error Native identity and exact bounded digest.
	 */
	private static function vwv_artifact_identity( $handle, $name ) {
		if ( ! self::vwv_artifact_held( $handle ) || ! is_string( $name ) || ! preg_match( '/^(?:[a-f0-9]{24}\.bin|[a-f0-9]{32}\.zip)$/D', $name ) ) {
			return self::vwv_error( 'artifact_file' );
		}
		$value = self::$vwv_artifacts[ $handle ];
		$path  = $value['workspace'] . '/' . $name;
		clearstatcache( true, $path );
		if ( ! is_file( $path ) || is_link( $path ) || ! self::vwv_unredirected( $path, VWV_Vault::vwv_root() ) ) {
			return self::vwv_error( 'artifact_file' );
		}
		try {
			$input     = new SplFileObject( $path, 'rb' );
			$stat      = $input->fstat();
			$path_stat = lstat( $path );
			$maximum   = str_ends_with( $name, '.zip' ) ? 269484032 : 67108864;
			if ( ! is_array( $path_stat ) || 0100000 !== ( $stat['mode'] & 0170000 ) || $path_stat['dev'] !== $stat['dev'] || $path_stat['ino'] !== $stat['ino'] || $stat['size'] < 0 || $stat['size'] > $maximum ) {
				return self::vwv_error( 'artifact_file' );
			}
			$hash = self::vwv_hash( $path, $stat['size'], $value['deadline'] );
			clearstatcache( true, $path );
			if ( is_wp_error( $hash ) || array_intersect_key( $input->fstat(), array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) !== array_intersect_key( $stat, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) || array_intersect_key( lstat( $path ), array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) !== array_intersect_key( $path_stat, array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ) ) {
				return self::vwv_error( 'artifact_file' );
			}
			return array(
				'name'   => $name,
				'dev'    => $stat['dev'],
				'ino'    => $stat['ino'],
				'size'   => $stat['size'],
				'sha256' => $hash,
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'artifact_file' );
		}
	}

	/**
	 * Exhaustively inspects one flat workspace; unknown entries deny cleanup.
	 *
	 * @since 1.0.0
	 * @param string $handle Live control handle.
	 * @param array  $layout Authenticated layout.
	 * @param bool   $missing Permit absent expected files only for read-only status.
	 * @return array|WP_Error Current generated identities without source paths.
	 */
	private static function vwv_artifact_inventory( $handle, array $layout, $missing = false ) {
		if ( ! self::vwv_artifact_held( $handle ) ) {
			return self::vwv_error( 'artifact_control' );
		}
		$workspace = self::$vwv_artifacts[ $handle ]['workspace'];
		$names     = array_merge(
			array_map(
				static function ( $id ) {
					return $id . '.bin';
				},
				$layout['members']
			),
			array( $layout['zip'] )
		);
		$found     = array();
		$inspected = 0;
		foreach ( new DirectoryIterator( $workspace ) as $entry ) {
			if ( $entry->isDot() ) {
				continue;
			}
			++$inspected;
			$name = $entry->getFilename();
			if ( $inspected > 103 || ! self::vwv_artifact_held( $handle ) || $entry->isLink() || ! $entry->isFile() || ! self::vwv_unredirected( $entry->getPathname(), VWV_Vault::vwv_root() ) ) {
				return self::vwv_error( 'artifact_inventory' );
			}
			if ( in_array( $name, array( '.vwv-package', '.vwv-package-state' ), true ) ) {
				continue;
			}
			if ( ! in_array( $name, $names, true ) || isset( $found[ $name ] ) ) {
				return self::vwv_error( 'artifact_inventory' );
			}
			$identity = self::vwv_artifact_identity( $handle, $name );
			if ( is_wp_error( $identity ) ) {
				return $identity;
			}
			$found[ $name ] = $identity;
		}
		if ( ! $missing && count( $found ) !== count( $names ) ) {
			return self::vwv_error( 'artifact_inventory' );
		}
		ksort( $found, SORT_STRING );
		return array_values( $found );
	}

	/**
	 * Records completion only after every native ZIP writer was closed.
	 *
	 * @since 1.0.0
	 * @param string $handle Live exclusive build handle.
	 * @param array  $archive Exact sealed archive descriptor.
	 * @return true|WP_Error Actual terminal append result.
	 */
	private static function vwv_artifact_terminal( $handle, array $archive ) {
		$journal = self::vwv_artifact_read( $handle );
		if ( is_wp_error( $journal ) || 'reserved' !== $journal['state'] ) {
			return self::vwv_error( 'artifact_terminal' );
		}
		$inventory = self::vwv_artifact_inventory( $handle, $journal['frames'][0]['data']['layout'] );
		return is_wp_error( $inventory ) ? $inventory : self::vwv_artifact_append(
			$handle,
			'complete',
			array(
				'inventory' => $inventory,
				'archive'   => self::vwv_serial( $archive ),
			)
		);
	}

	/**
	 * Holds a shared native lock through the entire synchronous delivery callback.
	 *
	 * Legacy marker-only archives retain their existing checks and are never adopted.
	 *
	 * @since 1.0.0
	 * @param array    $archive Existing private descriptor.
	 * @param callable $consume Enclosing current authorization and pinned stream.
	 * @return mixed Actual callback result or denial.
	 */
	private static function vwv_artifact_delivery( array $archive, callable $consume ) {
		if ( ! is_string( $archive['path'] ?? null ) || ! preg_match( '#^packages/[a-f0-9]{32}/[a-f0-9]{32}\.zip$#D', $archive['path'] ) ) {
			return self::vwv_error( 'descriptor' );
		}
		$workspace = VWV_Vault::vwv_root() . '/' . dirname( $archive['path'] );
		$path      = $workspace . '/.vwv-package-state';
		clearstatcache( true, $path );
		if ( ! file_exists( $path ) && ! is_link( $path ) ) {
			return call_user_func( $consume );
		}
		$handle = self::vwv_artifact_lock( $workspace, LOCK_SH );
		if ( is_wp_error( $handle ) ) {
			return $handle;
		}
		try {
			$journal = self::vwv_artifact_read( $handle );
			if ( is_wp_error( $journal ) || 'complete' !== $journal['state'] || self::vwv_serial( $archive ) !== $journal['frames'][1]['data']['archive'] ) {
				return self::vwv_error( 'artifact_terminal' );
			}
			$inventory = self::vwv_artifact_inventory( $handle, $journal['frames'][0]['data']['layout'] );
			if ( is_wp_error( $inventory ) || $inventory !== $journal['frames'][1]['data']['inventory'] ) {
				return self::vwv_error( 'artifact_inventory' );
			}
			return call_user_func( $consume );
		} finally {
			self::vwv_artifact_release( $handle );
		}
	}

	/**
	 * Captures current cleanup authority, privacy and native configuration facts.
	 *
	 * @since 1.0.0
	 * @param int   $job Actual native maintenance job ID.
	 * @param array $payload Exact immutable job payload.
	 * @return array|WP_Error Pure comparison baseline after native reads.
	 */
	private static function vwv_artifact_baseline( $job, array $payload ) {
		try {
			if ( ! class_exists( 'VWV_Maintenance', false ) || ! VWV_Maintenance::vwv_retention_executor() || ! VWV_Jobs::vwv_is_executing_identity( 'maintenance', $job, $payload ) ) {
				return self::vwv_error( 'artifact_claim' );
			}
			$state    = VWV_Admission::vwv_read();
			$settings = VWV_Store::vwv_settings();
			if ( is_wp_error( $state ) || ! is_int( $settings['retention_days'] ?? null ) || $settings['retention_days'] < 0 || $settings['retention_days'] > 3650 || ! is_callable( array( 'VWV_Reports', 'vwv_notice_privacy' ) ) ) {
				return self::vwv_error( 'artifact_configuration' );
			}
			$privacy = VWV_Reports::vwv_notice_privacy( $state, array(), 'package-retention' );
			$config  = array_key_exists( 'file_services', $state ) ? ( $state['file_services']['revision'] ?? null ) : 1;
			$root    = wp_normalize_path( realpath( VWV_Vault::vwv_root() ) );
			$content = wp_normalize_path( realpath( WP_CONTENT_DIR ) );
			if ( is_wp_error( $privacy ) || ! is_int( $config ) || $config < 1 || ! $root || $root !== $content . '/vaultweave-private' || is_link( WP_CONTENT_DIR ) || is_link( VWV_Vault::vwv_root() ) || ! self::vwv_directory( $root, $content ) || ( file_exists( $root . '/packages' ) && ! self::vwv_directory( $root . '/packages', $root ) ) ) {
				return self::vwv_error( 'artifact_configuration' );
			}
			$rules = array();
			foreach ( array( $content, $root, $root . '/packages' ) as $directory ) {
				foreach ( array( '.htaccess', 'web.config' ) as $name ) {
					$path = $directory . '/' . $name;
					clearstatcache( true, $path );
					if ( ! file_exists( $path ) && ! is_link( $path ) ) {
						if ( $directory === $root && '.htaccess' === $name ) {
							return self::vwv_error( 'artifact_rules' );
						}
						$rules[] = null;
						continue;
					}
					if ( ! is_file( $path ) || is_link( $path ) || ! self::vwv_unredirected( $path, $content ) || filesize( $path ) > 65536 ) {
						return self::vwv_error( 'artifact_rules' );
					}
					$rules[] = array( array_intersect_key( lstat( $path ), array_flip( array( 'dev', 'ino', 'mode', 'size', 'mtime', 'ctime' ) ) ), hash_file( 'sha256', $path ) );
				}
			}
			return array(
				'root'     => $root,
				'site'     => home_url( '/' ),
				'config'   => $config,
				'settings' => self::vwv_serial( $settings ),
				'days'     => $settings['retention_days'],
				'privacy'  => $privacy,
				'rules'    => $rules,
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'artifact_configuration' );
		}
	}

	/**
	 * Rechecks the exact claim and unchanged local facts before each effect.
	 *
	 * @since 1.0.0
	 * @param int    $job Actual native job.
	 * @param array  $payload Immutable job payload.
	 * @param array  $baseline Captured current configuration and privacy state.
	 * @param string $handle Actual exclusive control handle.
	 * @param array  $reserved Authenticated original ownership data.
	 * @return bool Whether this exact current request can perform the next effect.
	 */
	private static function vwv_artifact_guard( $job, array $payload, array $baseline, $handle, array $reserved ) {
		return self::vwv_artifact_held( $handle ) && LOCK_EX === self::$vwv_artifacts[ $handle ]['mode'] && self::vwv_artifact_baseline( $job, $payload ) === $baseline && VWV_Storage_Boundary::vwv_package_ownership( self::$vwv_artifacts[ $handle ]['workspace'], $reserved['layout'] ) === $reserved['ownership'] && VWV_Maintenance::vwv_retention_executor() && VWV_Jobs::vwv_is_executing_identity( 'maintenance', $job, $payload ) && self::vwv_artifact_held( $handle );
	}

	/**
	 * Removes one authenticated terminal inventory under one nonreplayable scope.
	 *
	 * @since 1.0.0
	 * @param string $workspace Immediate owned workspace.
	 * @param int    $job Actual maintenance job.
	 * @param array  $payload Immutable job payload.
	 * @param array  $baseline Current native/privacy/configuration facts.
	 * @param float  $deadline Enclosing maintenance deadline.
	 * @return array Actual observed counts, including possible partial effects.
	 */
	private static function vwv_artifact_prune_one( $workspace, $job, array $payload, array $baseline, $deadline ) {
		$result = array(
			'files'    => 0,
			'bytes'    => 0,
			'active'   => 0,
			'kept'     => 0,
			'review'   => 0,
			'eligible' => 0,
			'stop'     => false,
		);
		$path   = $workspace . '/.vwv-package-state';
		clearstatcache( true, $path );
		if ( ! file_exists( $path ) && ! is_link( $path ) ) {
			$result['kept'] = 1;
			return $result;
		}
		$handle = self::vwv_artifact_lock( $workspace, LOCK_EX, false, $deadline );
		if ( is_wp_error( $handle ) ) {
			$result[ 'vwv_package_artifact_busy' === $handle->get_error_code() ? 'active' : 'review' ] = 1;
			return $result;
		}
		try {
			$journal = self::vwv_artifact_read( $handle );
			if ( is_wp_error( $journal ) || ! in_array( $journal['state'], array( 'complete', 'purged' ), true ) ) {
				$result['review'] = 1;
				return $result;
			}
			if ( 'purged' === $journal['state'] ) {
				$result['kept'] = 1;
				return $result;
			}
			$completed = $journal['frames'][1]['time'];
			if ( time() - $completed < max( 3600, $baseline['days'] * DAY_IN_SECONDS ) ) {
				$result['kept'] = 1;
				return $result;
			}
			$reserved  = $journal['frames'][0]['data'];
			$inventory = self::vwv_artifact_inventory( $handle, $reserved['layout'] );
			if ( is_wp_error( $inventory ) || $inventory !== $journal['frames'][1]['data']['inventory'] || count( $journal['frames'] ) + count( $inventory ) + 2 > 256 || $journal['size'] + 2048 * ( count( $inventory ) + 2 ) > 262144 ) {
				$result['review'] = 1;
				return $result;
			}
			$result['eligible'] = 1;
			if ( ! self::vwv_artifact_guard( $job, $payload, $baseline, $handle, $reserved ) ) {
				$result['review'] = 1;
				$result['stop']   = true;
				return $result;
			}
			$purging = self::vwv_artifact_append(
				$handle,
				'purging',
				array(
					'operation' => bin2hex( random_bytes( 16 ) ),
					'job'       => $job,
					'payload'   => self::vwv_serial( $payload ),
					'baseline'  => self::vwv_serial( $baseline ),
					'inventory' => self::vwv_serial( $inventory ),
				)
			);
			if ( is_wp_error( $purging ) ) {
				$result['review'] = 1;
				return $result;
			}
			global $wp_filesystem;
			if ( ! $wp_filesystem && ( ! function_exists( 'WP_Filesystem' ) || ! WP_Filesystem() ) ) {
				$result['review'] = 1;
				return $result;
			}
			if ( ! $wp_filesystem instanceof WP_Filesystem_Direct ) {
				$result['review'] = 1;
				return $result;
			}
			foreach ( $inventory as $entry ) {
				if ( self::vwv_artifact_identity( $handle, $entry['name'] ) !== $entry || ! self::vwv_artifact_guard( $job, $payload, $baseline, $handle, $reserved ) ) {
					$result['review'] = 1;
					$result['stop']   = true;
					return $result;
				}
				$file    = $workspace . '/' . $entry['name'];
				$deleted = $wp_filesystem->delete( $file, false, 'f' );
				clearstatcache( true, $file );
				if ( ! $deleted || file_exists( $file ) || is_link( $file ) ) {
					$result['review'] = 1;
					$result['stop']   = true;
					return $result;
				}
				++$result['files'];
				$result['bytes'] += $entry['size'];
				if ( ! self::vwv_artifact_guard( $job, $payload, $baseline, $handle, $reserved ) || true !== self::vwv_artifact_append( $handle, 'removed', $entry ) ) {
					$result['review'] = 1;
					$result['stop']   = true;
					return $result;
				}
			}
			$remaining = self::vwv_artifact_inventory( $handle, $reserved['layout'], true );
			if ( array() !== $remaining || ! self::vwv_artifact_guard( $job, $payload, $baseline, $handle, $reserved ) || true !== self::vwv_artifact_append(
				$handle,
				'purged',
				array(
					'files' => count( $inventory ),
					'bytes' => array_sum( array_column( $inventory, 'size' ) ),
				)
			) ) {
				$result['review'] = 1;
				$result['stop']   = true;
			}
			return $result;
		} catch ( Throwable $error ) {
			$result['review'] = 1;
			$result['stop']   = true;
			return $result;
		} finally {
			self::vwv_artifact_release( $handle );
		}
	}

	/**
	 * Removes package payloads owned by this installation during WordPress uninstall.
	 *
	 * The ownership marker and journal remain available to verify a retry if a
	 * previous uninstall stopped after removing some of the authenticated bytes.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error Whether every candidate workspace was settled.
	 */
	public static function vwv_uninstall_payloads(): true|WP_Error {
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) || WP_UNINSTALL_PLUGIN !== plugin_basename( dirname( __DIR__ ) . '/vaultweave.php' ) ) {
			return self::vwv_error( 'artifact_uninstall' );
		}
		$settings = get_option( 'vwv_settings', array() );
		if ( ! is_array( $settings ) || true !== ( $settings['delete_on_uninstall'] ?? null ) ) {
			return self::vwv_error( 'artifact_uninstall' );
		}

		$root = VWV_Vault::vwv_root();
		$base = $root . '/packages';
		clearstatcache( true, $root );
		clearstatcache( true, $base );
		if ( is_link( $root ) || is_link( $base ) || ( file_exists( $root ) && ! is_dir( $root ) ) ) {
			return self::vwv_error( 'artifact_path' );
		}
		if ( ! file_exists( $base ) ) {
			return true;
		}
		if ( ! self::vwv_directory( $base, $root ) ) {
			return self::vwv_error( 'artifact_path' );
		}

		try {
			foreach ( new DirectoryIterator( $base ) as $entry ) {
				if ( ! self::vwv_hex( $entry->getFilename(), 32 ) ) {
					continue;
				}
				$workspace = wp_normalize_path( $entry->getPathname() );
				$handle    = self::vwv_artifact_lock( $workspace, LOCK_EX );
				if ( is_wp_error( $handle ) ) {
					return $handle;
				}
				try {
					$result = self::vwv_uninstall_workspace( $handle, $workspace );
					if ( is_wp_error( $result ) ) {
						return $result;
					}
				} finally {
					self::vwv_artifact_release( $handle );
				}
			}
		} catch ( Throwable $error ) {
			return self::vwv_error( 'artifact_scan' );
		}
		return true;
	}

	/**
	 * Removes only current identities from the authenticated terminal inventory.
	 *
	 * @since 1.0.0
	 * @param string $handle Live exclusive workspace control handle.
	 * @param string $workspace Exact native workspace path.
	 * @return true|WP_Error Whether the workspace has no remaining owned payloads.
	 */
	private static function vwv_uninstall_workspace( string $handle, string $workspace ): true|WP_Error {
		$journal = self::vwv_artifact_read( $handle );
		if ( is_wp_error( $journal ) ) {
			return $journal;
		}
		if ( ! in_array( $journal['state'], array( 'reserved', 'complete', 'purged' ), true ) ) {
			return self::vwv_error( 'artifact_terminal' );
		}
		$reserved  = $journal['frames'][0]['data'];
		$inventory = self::vwv_artifact_inventory( $handle, $reserved['layout'], true );
		if ( is_wp_error( $inventory ) ) {
			return $inventory;
		}
		if ( 'reserved' === $journal['state'] ) {
			return array() === $inventory ? true : self::vwv_error( 'artifact_terminal' );
		}
		if ( 'purged' === $journal['state'] ) {
			return array() === $inventory ? true : self::vwv_error( 'artifact_inventory' );
		}
		$expected = array_column( $journal['frames'][1]['data']['inventory'], null, 'name' );
		foreach ( $inventory as $entry ) {
			if ( ( $expected[ $entry['name'] ] ?? null ) !== $entry ) {
				return self::vwv_error( 'artifact_inventory' );
			}
		}

		global $wp_filesystem;
		if ( ! $wp_filesystem instanceof WP_Filesystem_Direct ) {
			return self::vwv_error( 'artifact_control' );
		}
		foreach ( $inventory as $entry ) {
			if ( self::vwv_artifact_identity( $handle, $entry['name'] ) !== $entry || VWV_Storage_Boundary::vwv_package_ownership( $workspace, $reserved['layout'] ) !== $reserved['ownership'] ) {
				return self::vwv_error( 'artifact_ownership' );
			}
			$file    = $workspace . '/' . $entry['name'];
			$deleted = $wp_filesystem->delete( $file, false, 'f' );
			clearstatcache( true, $file );
			if ( ! $deleted || file_exists( $file ) || is_link( $file ) ) {
				return self::vwv_error( 'artifact_uncertain' );
			}
		}

		if ( array() !== self::vwv_artifact_inventory( $handle, $reserved['layout'], true ) || VWV_Storage_Boundary::vwv_package_ownership( $workspace, $reserved['layout'] ) !== $reserved['ownership'] ) {
			return self::vwv_error( 'artifact_inventory' );
		}
		return true;
	}

	/**
	 * Reclaims only authenticated terminal generated package payloads.
	 *
	 * The numeric cursor is continuation only. Explicit native skipping consumes
	 * the same deadline; a very large prefix can exhaust it without progress.
	 * No sorting, filesystem transaction, crash replay or age-only ownership exists.
	 *
	 * @since 1.0.0
	 * @param int   $job_id Actual executing maintenance job ID.
	 * @param array $payload Exact immutable job payload.
	 * @param int   $limit Optional eligible workspace ceiling, one through ten. Default ten.
	 * @return array|WP_Error Actual counts and honest cooperative continuation.
	 */
	public static function vwv_prune( $job_id, array $payload, $limit = 10 ) {
		if ( ! is_int( $job_id ) || $job_id < 1 || ! is_int( $limit ) || $limit < 1 || $limit > 10 ) {
			return self::vwv_error( 'artifact_input' );
		}
		if ( ! class_exists( 'VWV_Maintenance', false ) || ! VWV_Maintenance::vwv_retention_executor() || ! VWV_Jobs::vwv_is_executing_identity( 'maintenance', $job_id, $payload ) ) {
			return self::vwv_error( 'artifact_claim' );
		}
		$base = VWV_Vault::vwv_root() . '/packages';
		clearstatcache( true, $base );
		if ( ! file_exists( $base ) && ! is_link( $base ) ) {
			return array(
				'scanned'    => 0,
				'skipped'    => 0,
				'workspaces' => 0,
				'files'      => 0,
				'bytes'      => 0,
				'active'     => 0,
				'kept'       => 0,
				'review'     => 0,
				'more'       => false,
				'cursor'     => '',
			);
		}
		$deadline = microtime( true ) + 30;
		$baseline = self::vwv_artifact_baseline( $job_id, $payload );
		if ( is_wp_error( $baseline ) ) {
			return $baseline;
		}
		$state  = VWV_Admission::vwv_read();
		$cursor = is_array( $state ) ? ( $state['maintenance']['package_cursor'] ?? '' ) : null;
		if ( ! is_string( $cursor ) || ( '' !== $cursor && ! preg_match( '/^(?:0|[1-9][0-9]{0,8})$/D', $cursor ) ) || ( isset( $state['maintenance'] ) && ! is_array( $state['maintenance'] ) ) ) {
			return self::vwv_error( 'artifact_cursor' );
		}
		$result = array(
			'scanned'    => 0,
			'skipped'    => 0,
			'workspaces' => 0,
			'files'      => 0,
			'bytes'      => 0,
			'active'     => 0,
			'kept'       => 0,
			'review'     => 0,
			'more'       => false,
			'cursor'     => $cursor,
		);
		if ( 0 === $baseline['days'] || ! is_dir( $baseline['root'] . '/packages' ) ) {
			return $result;
		}
		$offset   = '' === $cursor ? 0 : (int) $cursor;
		$position = 0;
		$eligible = 0;
		try {
			$iterator = new DirectoryIterator( $baseline['root'] . '/packages' );
			while ( $iterator->valid() && $position < $offset && microtime( true ) <= $deadline ) {
				if ( ! $iterator->isDot() ) {
					++$position;
					++$result['skipped'];
				}
				$iterator->next();
			}
			if ( $position < $offset && $iterator->valid() ) {
				$result['more'] = true;
				return $result;
			}
			while ( $iterator->valid() && $result['scanned'] < 100 && $eligible < $limit && microtime( true ) <= $deadline ) {
				if ( $iterator->isDot() ) {
					$iterator->next();
					continue;
				}
				++$position;
				++$result['scanned'];
				$name = $iterator->getFilename();
				if ( self::vwv_hex( $name, 32 ) && $iterator->isDir() && ! $iterator->isLink() && self::vwv_directory( $iterator->getPathname(), $baseline['root'] ) ) {
					++$result['workspaces'];
					$one = self::vwv_artifact_prune_one( wp_normalize_path( $iterator->getPathname() ), $job_id, $payload, $baseline, $deadline );
					foreach ( array( 'files', 'bytes', 'active', 'kept', 'review' ) as $key ) {
						$result[ $key ] += $one[ $key ];
					}
					$eligible += $one['eligible'];
					if ( $one['stop'] ) {
						$result['more']             = true;
						$result['possible_effects'] = true;
						$result['cursor']           = (string) $position;
						$error                      = self::vwv_error( 'artifact_uncertain' );
						$error->add_data( $result );
						return $error;
					}
				} else {
					++$result['review'];
				}
				$iterator->next();
			}
			$result['more']   = $iterator->valid();
			$result['cursor'] = $result['more'] ? (string) $position : '';
		} catch ( Throwable $error ) {
			$error = self::vwv_error( 'artifact_scan' );
			$error->add_data( $result );
			return $error;
		}
		if ( self::vwv_artifact_baseline( $job_id, $payload ) !== $baseline ) {
			$error = self::vwv_error( 'artifact_changed' );
			$error->add_data( $result );
			return $error;
		}
		$next  = $result['cursor'];
		$saved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $cursor, $next ) {
				if ( ( isset( $candidate['maintenance'] ) && ! is_array( $candidate['maintenance'] ) ) || ( $candidate['maintenance']['package_cursor'] ?? '' ) !== $cursor ) {
					return self::vwv_error( 'artifact_cursor' );
				}
				$candidate['maintenance']['package_cursor'] = $next;
				return $candidate;
			}
		);
		if ( is_wp_error( $saved ) ) {
			$saved->add_data( $result );
			return $saved;
		}
		return $result;
	}

	/**
	 * Reports authenticated receipt state without deleting or adopting artifacts.
	 *
	 * Legacy counts describe no authenticated inventory, not an empty workspace.
	 *
	 * @since 1.0.0
	 * @param string $workspace_id Strict generated workspace basename.
	 * @return array|WP_Error Safe read-only reconciliation counts.
	 */
	public static function vwv_retention_status( $workspace_id ) {
		if ( ! self::vwv_hex( $workspace_id, 32 ) || ( ! current_user_can( 'manage_vwv' ) && ( ! class_exists( 'VWV_Maintenance', false ) || ! VWV_Maintenance::vwv_retention_executor() ) ) ) {
			return self::vwv_error( 'artifact_status' );
		}
		$workspace = VWV_Vault::vwv_root() . '/packages/' . $workspace_id;
		if ( ! self::vwv_directory( $workspace, VWV_Vault::vwv_root() ) ) {
			return self::vwv_error( 'artifact_path' );
		}
		$result = array(
			'state'     => 'legacy',
			'files'     => 0,
			'bytes'     => 0,
			'remaining' => 0,
			'missing'   => 0,
			'changed'   => 0,
		);
		if ( ! file_exists( $workspace . '/.vwv-package-state' ) && ! is_link( $workspace . '/.vwv-package-state' ) ) {
			return $result;
		}
		$handle = self::vwv_artifact_lock( $workspace, LOCK_SH );
		if ( is_wp_error( $handle ) ) {
			return $handle;
		}
		try {
			$journal = self::vwv_artifact_read( $handle );
			if ( is_wp_error( $journal ) ) {
				$result['state'] = 'review';
				return $result;
			}
			$result['state'] = 'reserved' === $journal['state'] ? 'building' : ( 'removed' === $journal['state'] ? 'purging' : $journal['state'] );
			$expected        = $journal['frames'][1]['data']['inventory'] ?? array();
			$actual          = self::vwv_artifact_inventory( $handle, $journal['frames'][0]['data']['layout'], true );
			if ( is_wp_error( $actual ) ) {
				$result['state'] = 'review';
				return $result;
			}
			$result['files']     = count( $expected );
			$result['bytes']     = array_sum( array_column( $expected, 'size' ) );
			$result['remaining'] = count( $actual );
			$by_name             = array_column( $actual, null, 'name' );
			foreach ( $expected as $entry ) {
				if ( ! isset( $by_name[ $entry['name'] ] ) ) {
					++$result['missing'];
				} elseif ( $entry !== $by_name[ $entry['name'] ] ) {
					++$result['changed'];
				}
			}
			if ( 'complete' === $result['state'] && ( $result['missing'] || $result['changed'] ) ) {
				$result['state'] = 'review';
			}
			return $result;
		} finally {
			self::vwv_artifact_release( $handle );
		}
	}

	/**
	 * Checks the exact live native callback composition without issuing authority.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Callback identity digest or incomplete composition.
	 */
	public static function vwv_transport_generation() {
		$callbacks = array(
			array( self::$vwv_context, array( 'VWV_Package_Host', 'vwv_context' ) ),
			array( self::$vwv_session, array( 'VWV_Package_Host', 'vwv_session' ) ),
			array( self::$vwv_boundary, array( 'VWV_Storage_Boundary', 'vwv_package_certificate' ) ),
		);
		foreach ( $callbacks as $pair ) {
			if ( $pair[0] !== $pair[1] || ! is_callable( $pair[0] ) ) {
				return self::vwv_error( 'transport_composition' );
			}
		}
		foreach ( array( array( 'VWV_File_Runtime', 'vwv_with_plaintext' ), array( 'VWV_Admission', 'vwv_reserve_package' ), array( 'VWV_Package_Host', 'vwv_with_request' ), array( 'VWV_Package_Host', 'vwv_archive' ), array( 'VWV_Access_UI', 'vwv_claims' ) ) as $callback ) {
			if ( ! is_callable( $callback ) ) {
				return self::vwv_error( 'transport_composition' );
			}
		}
		return hash( 'sha256', wp_json_encode( array_column( $callbacks, 1 ) ) );
	}

	/**
	 * Observes one untransformed raw package member inside its genuine native request.
	 *
	 * A trusted caller must first open the native frame with current credentials
	 * for this explicit raw-member operation. The receipt cannot serve bytes,
	 * verify a provider response or reserve an allowance.
	 *
	 * @since 1.0.0
	 * @param int    $package Protected package parent.
	 * @param string $revision Exact currently rendered package definition revision.
	 * @param string $entry One exact raw-member entry in that definition.
	 * @param string $browser Private first-party attempt identifier.
	 * @return array|WP_Error Internal pathless raw intent or refusal.
	 */
	public static function vwv_raw_download_intent( int $package, string $revision, string $entry, string $browser ): array|WP_Error {
		if ( ! VWV_Entitlements::vwv_observation_active() ) {
			return self::vwv_error( 'raw_intent' );
		}
		$current = self::vwv_raw_observation( $package, $revision, $entry, $browser );
		return is_wp_error( $current ) ? $current : $current['intent'];
	}

	/**
	 * Reads effective native rules allowed in metadata-only ZIP preparation.
	 *
	 * The first slice has no credential or external entitlement preparation.
	 * Original Terms, Authenticator, Email and form requirements still apply.
	 *
	 * @since 1.0.0
	 * @param array $state Current authoritative admission state.
	 * @param int   $file Actual parent or selected member file.
	 * @return array|WP_Error Effective rules or unavailable scope.
	 */
	public static function vwv_zip_intent_rules( array $state, int $file ): array|WP_Error {
		$rules    = VWV_Policy::vwv_snapshot( $state, $file );
		$assigned = VWV_Entitlements::vwv_assignments( $state, $file );
		$purchase = VWV_Commerce_Runtime::vwv_requirements( $state, $file );
		if ( is_wp_error( $rules ) || array() !== $assigned || ! is_array( $purchase ) || ! array_key_exists( 'commerce', $purchase ) || ! array_key_exists( 'paypal', $purchase ) || $purchase['commerce'] || $purchase['paypal'] ) {
			return self::vwv_error( 'zip_intent' );
		}
		foreach ( $rules as $rule ) {
			if ( $rule['passwords'] || $rule['entitlements'] ) {
				return self::vwv_error( 'zip_intent' );
			}
		}
		return $rules;
	}

	/**
	 * Binds ordered ZIP intent to an existing authorized native request frame.
	 *
	 * The observation cannot read protected content, build an archive, or
	 * authorize delivery. The caller reestablishes it from the actual retry.
	 *
	 * @since 1.0.0
	 * @param int      $package Current package parent.
	 * @param string   $revision Exact presented definition revision.
	 * @param string   $mode Explicit full_zip or subset_zip operation.
	 * @param string[] $entries Exact current entries in native manifest order.
	 * @param string   $browser Private first-party attempt identifier.
	 * @return array|WP_Error Pathless internal ZIP intent or refusal.
	 */
	public static function vwv_zip_download_intent( int $package, string $revision, string $mode, array $entries, string $browser ): array|WP_Error {
		$actor = get_current_user_id();
		if ( $actor < 1 || ! is_ssl() || isset( $_SERVER['HTTP_REFERER'] ) || ! VWV_Entitlements::vwv_observation_active() || $package < 1 || ! self::vwv_hex( $revision, 32 ) || ! self::vwv_hex( $browser, 64 ) || ! in_array( $mode, array( 'full_zip', 'subset_zip' ), true ) || ! $entries ) {
			return self::vwv_error( 'zip_intent' );
		}

		$frame = VWV_Package_Host::vwv_bot_scope( $package, $actor, $entries );
		$state = VWV_Admission::vwv_read();
		$held  = is_wp_error( $frame ) || is_wp_error( $state ) ? self::vwv_error( 'zip_intent' ) : VWV_Package_Host::vwv_bot_candidate( $state, $frame );
		if ( is_wp_error( $held ) || $entries !== $held['selection'] || $revision !== $held['definition']['revision'] || ( 'full_zip' === $mode && array_column( $held['definition']['members'], 'id' ) !== $entries ) ) {
			return self::vwv_error( 'zip_intent' );
		}

		$children = array_values( array_diff( $held['files'], array( $package ) ) );
		$provider = VWV_Gate_Configuration::vwv_selection( $state, $package, $children );
		$parent   = self::vwv_parent_download( $package );
		if ( ! in_array( $provider, array( 'turnstile', 'recaptcha' ), true ) || is_wp_error( $parent ) ) {
			return self::vwv_error( 'zip_intent' );
		}

		$rules    = array();
		$proofs   = array();
		$deadline = PHP_INT_MAX;
		foreach ( $held['files'] as $file ) {
			$context = $held['contexts'][ $file ];
			$claims  = $context['claims'];
			$policy  = self::vwv_zip_intent_rules( $state, $file );
			if ( is_wp_error( $policy ) || '' !== $claims['referrer'] || '' !== $claims['grant_id'] || $claims['passwords'] || '' !== $claims['password_id'] || true !== VWV_Policy::vwv_check_state( $state, $file, $actor, $context ) ) {
				return self::vwv_error( 'zip_intent' );
			}
			$rules[ $file ] = $policy;
			foreach ( array( 'terms', 'factor', 'form' ) as $kind ) {
				foreach ( array_unique( $claims[ $kind ] ) as $required ) {
					// Match the persisted Workflow scope already verified by Policy.
					$key   = self::vwv_serial( array( $kind, $file, $actor, $required, '' ) );
					$proof = $state['workflows']['proofs'][ $key ] ?? null;
					if ( ! is_array( $proof ) || ! self::vwv_hex( $proof['fingerprint'] ?? null, 64 ) || ! is_int( $proof['accepted'] ?? null ) || ! is_int( $proof['expires'] ?? null ) ) {
						return self::vwv_error( 'zip_intent' );
					}
					$proofs[ $file ][ $kind ][ $required ] = array( $proof['fingerprint'], $proof['accepted'], $proof['expires'] );
					$deadline                              = min( $deadline, $proof['expires'] );
				}
			}
			foreach ( $policy as $rule ) {
				if ( $rule['expires'] > 0 ) {
					$deadline = min( $deadline, $rule['expires'] );
				}
			}
		}

		$limits   = self::vwv_limits();
		$snapshot = self::vwv_snapshot( $package, $actor, $entries, $limits, microtime( true ) + $limits['seconds'], true );
		if ( is_wp_error( $snapshot ) || $revision !== $snapshot['revision'] || $held['session'] !== $snapshot['session'] || $entries !== $snapshot['selection'] ) {
			return self::vwv_error( 'zip_intent' );
		}
		$sources = self::vwv_zip_source_scope( $snapshot['sources'] );
		$target  = array(
			'kind'     => 'full_zip' === $mode ? 'package_zip_full' : 'package_zip_subset',
			'package'  => $package,
			'revision' => $revision,
			'entries'  => $entries,
			'sources'  => $sources,
			'provider' => $provider,
			'deadline' => PHP_INT_MAX === $deadline ? 0 : $deadline,
		);
		$payload = wp_json_encode( array( 'vwv_package_zip_intent_v1', $target, get_current_blog_id(), $browser, $snapshot['session'], $snapshot['fingerprint'], $snapshot['sources'], $parent, $rules, $proofs, $state['gate_configuration'] ?? null ) );
		$current = VWV_Admission::vwv_read();
		if ( $deadline <= time() || ! is_string( $payload ) || is_wp_error( $current ) || isset( $_SERVER['HTTP_REFERER'] ) || VWV_Package_Host::vwv_bot_candidate( $current, $frame ) !== $held ) {
			return self::vwv_error( 'zip_intent' );
		}
		$target['binding'] = hash_hmac( 'sha256', $payload, wp_salt( 'nonce' ) );
		return $target;
	}

	/**
	 * Captures the request-local native frame under the pathless raw receipt.
	 *
	 * @since 1.0.0
	 * @param int    $package Protected package parent.
	 * @param string $revision Exact current package definition revision.
	 * @param string $entry Exact raw-member entry.
	 * @param string $browser Private first-party attempt.
	 * @return array|WP_Error Current raw observation or refusal.
	 */
	private static function vwv_raw_observation( int $package, string $revision, string $entry, string $browser ): array|WP_Error {
		$actor = get_current_user_id();
		if ( $actor < 1 || ! is_ssl() || isset( $_SERVER['HTTP_REFERER'] ) || $package < 1 || ! self::vwv_hex( $revision, 32 ) || ! self::vwv_hex( $entry, 24 ) || ! self::vwv_hex( $browser, 64 ) ) {
			return self::vwv_error( 'raw_intent' );
		}

		$frame = VWV_Package_Host::vwv_bot_scope( $package, $actor, array( $entry ) );
		$state = VWV_Admission::vwv_read();
		$held  = is_wp_error( $frame ) || is_wp_error( $state ) ? self::vwv_error( 'raw_intent' ) : VWV_Package_Host::vwv_bot_candidate( $state, $frame );
		if ( is_wp_error( $held ) || array( $entry ) !== $held['selection'] || $revision !== $held['definition']['revision'] ) {
			return self::vwv_error( 'raw_intent' );
		}

		$parent   = self::vwv_parent_download( $package );
		$limits   = self::vwv_limits();
		$snapshot = self::vwv_snapshot( $package, $actor, array( $entry ), $limits, microtime( true ) + $limits['seconds'], true );
		if ( is_wp_error( $parent ) || is_wp_error( $snapshot ) || $revision !== $snapshot['revision'] || $held['session'] !== $snapshot['session'] ) {
			return self::vwv_error( 'raw_intent' );
		}
		$source   = $snapshot['sources'][0];
		$child    = $source['file'];
		$settings = VWV_File_Services::vwv_settings( $child );
		$provider = VWV_Gate_Configuration::vwv_selection( $state, $package, array( $child ) );
		if ( ! is_array( $settings ) || false !== $settings['view_only'] || false !== $settings['stamp'] || ! in_array( $provider, array( 'turnstile', 'recaptcha' ), true ) ) {
			return self::vwv_error( 'raw_intent' );
		}

		$rules    = array();
		$proofs   = array();
		$deadline = PHP_INT_MAX;
		foreach ( array( $package, $child ) as $file ) {
			$context = $held['contexts'][ $file ];
			$claims  = $context['claims'];
			$policy  = self::vwv_zip_intent_rules( $state, $file );
			if ( is_wp_error( $policy ) || '' !== $claims['referrer'] || $claims['passwords'] || '' !== $claims['password_id'] || true !== VWV_Policy::vwv_check_state( $state, $file, $actor, $context ) ) {
				return self::vwv_error( 'raw_intent' );
			}
			$rules[ $file ] = $policy;
			foreach ( array( 'terms', 'factor', 'form' ) as $kind ) {
				foreach ( array_unique( $claims[ $kind ] ) as $required ) {
					// Match the native Workflow proof already accepted by Policy.
					$key   = self::vwv_serial( array( $kind, $file, $actor, $required, $claims['grant_id'] ) );
					$proof = $state['workflows']['proofs'][ $key ] ?? null;
					if ( ! is_array( $proof ) || ! self::vwv_hex( $proof['fingerprint'] ?? null, 64 ) || ! is_int( $proof['accepted'] ?? null ) || ! is_int( $proof['expires'] ?? null ) ) {
						return self::vwv_error( 'raw_intent' );
					}
					$proofs[ $file ][ $kind ][ $required ] = array( $proof['fingerprint'], $proof['accepted'], $proof['expires'] );
					$deadline                              = min( $deadline, $proof['expires'] );
				}
			}
			$grant_expires = $state['grants'][ $claims['grant_id'] ]['expires'] ?? 0;
			if ( $grant_expires > 0 ) {
				$deadline = min( $deadline, $grant_expires );
			}
			foreach ( $policy as $rule ) {
				if ( $rule['expires'] > 0 ) {
					$deadline = min( $deadline, $rule['expires'] );
				}
			}
		}

		$target  = array(
			'kind'     => 'package_raw',
			'package'  => $package,
			'revision' => $revision,
			'entry'    => $entry,
			'file'     => $child,
			'version'  => $source['version'],
			'member'   => $source['member'],
			'provider' => $provider,
			'deadline' => PHP_INT_MAX === $deadline ? 0 : $deadline,
		);
		$payload = wp_json_encode( array( $target, get_current_blog_id(), $browser, $snapshot['session'], $snapshot['fingerprint'], $source, $parent, $settings, $rules, $proofs, $state['gate_configuration'] ?? null ) );
		$current = VWV_Admission::vwv_read();
		if ( $deadline <= time() || ! is_string( $payload ) || is_wp_error( $current ) || VWV_Package_Host::vwv_bot_candidate( $current, $frame ) !== $held ) {
			return self::vwv_error( 'raw_intent' );
		}
		$target['binding'] = hash_hmac( 'sha256', $payload, wp_salt( 'nonce' ) );
		return array(
			'intent'      => $target,
			'frame'       => $frame,
			'source'      => $source,
			'session'     => $snapshot['session'],
			'fingerprint' => $snapshot['fingerprint'],
		);
	}

	/**
	 * Matches one live package callback to its freshly authorized raw receipt.
	 *
	 * Native reserve still checks pinned bytes and accounting. This lookup
	 * opens no byte stream and cannot construct a delivery frame.
	 *
	 * @since 1.0.0
	 * @param array  $proof Exact callback-owned member delivery proof.
	 * @param array  $range Exact normalized full response.
	 * @param string $browser Private first-party attempt.
	 * @return array|WP_Error Internal preparation facts or refusal.
	 */
	public static function vwv_raw_reservation_observation( array $proof, array $range, string $browser ): array|WP_Error {
		$handle = $proof['handle'] ?? null;
		$value  = array_keys( $proof ) === array( 'handle' ) && self::vwv_hex( $handle, 32 ) ? ( self::$vwv_delivery[ $handle ] ?? null ) : null;
		$actor  = get_current_user_id();
		if ( ! is_array( $value ) || 'member' !== ( $value['kind'] ?? null ) || $actor < 1 || $value['actor'] !== $actor || microtime( true ) >= $value['expires'] ) {
			return self::vwv_error( 'raw_intent' );
		}
		$payload = self::vwv_delivery_payload( $value );
		if ( is_wp_error( $payload ) ) {
			return $payload;
		}
		$source = $payload['sources'][0];
		$full   = array(
			'offset' => 0,
			'length' => $payload['size'],
			'status' => 200,
		);
		if ( $full !== $range || array( $source['id'] ) !== $payload['selection'] || $payload['size'] !== $source['size'] || $payload['sha256'] !== $source['sha256'] ) {
			return self::vwv_error( 'raw_intent' );
		}

		// Native admission still validates its physical storage and settings fingerprints.
		// Compare the shared logical source fields before binding the held member proof.
		$physical = array_fill_keys( array( 'storage_fingerprint', 'config_fingerprint' ), true );
		$current  = self::vwv_raw_observation( $payload['package'], $payload['revision'], $source['id'], $browser );
		if ( is_wp_error( $current ) || array_diff_key( $current['source'], $physical ) !== array_diff_key( $source, $physical ) || $current['session'] !== $payload['session'] || $current['fingerprint'] !== $payload['fingerprint'] ) {
			return self::vwv_error( 'raw_intent' );
		}
		return array(
			'actor'  => $actor,
			'frame'  => $current['frame'],
			'intent' => $current['intent'],
		);
	}

	/**
	 * Resolves bounded archive source identity using stored metadata only.
	 *
	 * Physical integrity and transformed sources belong to verified delivery.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $record Actual selected member file record.
	 * @param array          $entry Current validated native definition entry.
	 * @return array|WP_Error Logical private identity without a physical read.
	 */
	private static function vwv_zip_source_identity( array|WP_Error $record, array $entry ): array|WP_Error {
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$file        = $entry['file'];
		$version     = '' === $entry['version'] ? ( $record['current'] ?? null ) : $entry['version'];
		$versions    = $record['versions'] ?? null;
		$integration = $record['integration'] ?? array();
		$stored      = self::vwv_hex( $version, 24 ) && is_array( $versions ) ? ( $versions[ $version ] ?? null ) : null;
		$members     = is_array( $stored ) ? ( $stored['members'] ?? null ) : null;
		if ( 'protected' !== ( $record['status'] ?? null ) || ! is_array( $integration ) || array_key_exists( 'package', $integration ) || 'private' !== get_post_status( $file ) || ! is_array( $stored ) || ( $stored['id'] ?? null ) !== $version || ! is_array( $members ) || ! array_is_list( $members ) || ! $members ) {
			return self::vwv_error( 'zip_intent' );
		}
		$services = $integration['file_services'] ?? array();
		if ( ! is_array( $services ) ) {
			return self::vwv_error( 'zip_intent' );
		}
		$settings = VWV_File_Services::vwv_settings( $file );
		if ( ! is_array( $settings ) || false !== ( $settings['view_only'] ?? null ) || false !== ( $settings['stamp'] ?? null ) ) {
			return self::vwv_error( 'zip_intent' );
		}

		$selected = null;
		$seen     = array();
		foreach ( $members as $member ) {
			if ( ! is_array( $member ) || ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) || isset( $seen[ $member['id'] ] ) ) {
				return self::vwv_error( 'zip_intent' );
			}
			$seen[ $member['id'] ] = true;
			if ( null === $selected && ( '' === $entry['member'] || $entry['member'] === $member['id'] ) ) {
				$selected = $member;
			}
		}
		$storage = $services['storage'] ?? array();
		if ( null === $selected || ! is_array( $storage ) || array_key_exists( $version . ':' . $selected['id'], $storage ) ) {
			return self::vwv_error( 'zip_intent' );
		}
		$selected['version']             = $version;
		$selected['source_fingerprint']  = self::vwv_serial( array( $selected['path'] ) );
		$selected['storage_fingerprint'] = self::vwv_serial( array( $selected['path'], null ) );
		$selected['config_fingerprint']  = self::vwv_serial( $settings );
		return $selected;
	}
}
