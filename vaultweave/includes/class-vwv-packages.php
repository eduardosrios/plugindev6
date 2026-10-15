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
		$limits = self::vwv_bound( $limits );
		if ( is_wp_error( $limits ) || ! class_exists( 'ZipArchive' ) || ! method_exists( 'ZipArchive', 'registerCancelCallback' ) ) {
			return is_wp_error( $limits ) ? $limits : self::vwv_error( 'zip_unavailable' );
		}
		$deadline = microtime( true ) + $limits['seconds'];
		$snapshot = self::vwv_snapshot( $package, $actor, $selection, $limits, $deadline );
		if ( is_wp_error( $snapshot ) ) {
			return $snapshot;
		}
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
		if ( file_exists( $workspace ) || is_link( $root . '/packages' ) || ! wp_mkdir_p( $workspace ) || ! self::vwv_directory( $workspace, $root ) ) {
			return self::vwv_error( 'private_storage' );
		}
		$relative = $directory . '/' . bin2hex( random_bytes( 16 ) ) . '.zip';
		$path     = $root . '/' . $relative;
		$zip      = new ZipArchive();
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
		foreach ( $snapshot['sources'] as $index => $source ) {
			$staged = $workspace . '/' . $source['id'] . '.bin';
			$copied = self::vwv_copy( $source, $staged, $deadline );
			if ( is_wp_error( $copied ) || ! $zip->addFile( $staged, $source['name'] ) || ! $zip->setCompressionIndex( $index, ZipArchive::CM_STORE ) || ! $zip->setExternalAttributesIndex( $index, ZipArchive::OPSYS_UNIX, 0100644 << 16 ) ) {
				$zip->close();
				return is_wp_error( $copied ) ? $copied : self::vwv_error( 'zip_entry' );
			}
		}
		if ( ! $zip->close() || microtime( true ) > $deadline || ! VWV_Vault::vwv_contained( $path, $root ) || ! self::vwv_unredirected( $path, $root ) ) {
			return self::vwv_error( 'zip_close' );
		}
		$size = filesize( $path );
		if ( ! is_int( $size ) || $size > $snapshot['total'] + 1048576 ) {
			return self::vwv_error( 'archive_size' );
		}
		$hash      = self::vwv_hash( $path, $size, $deadline );
		$inspected = self::vwv_inspect( $path, $snapshot['sources'], $deadline );
		if ( is_wp_error( $hash ) || is_wp_error( $inspected ) ) {
			return is_wp_error( $hash ) ? $hash : $inspected;
		}
		$current = self::vwv_snapshot( $package, $actor, $snapshot['selection'], $limits, $deadline );
		if ( is_wp_error( $current ) || self::vwv_serial( $snapshot ) !== self::vwv_serial( $current ) ) {
			return is_wp_error( $current ) ? $current : self::vwv_error( 'source_changed' );
		}
		$sources = $snapshot['sources'];
		foreach ( $sources as &$source ) {
			unset( $source['absolute_path'] );
		}
		unset( $source );
		return array(
			'schema'      => 1,
			'package'     => $package,
			'revision'    => $snapshot['revision'],
			'fingerprint' => $snapshot['fingerprint'],
			'actor'       => $actor,
			'session'     => $snapshot['session'],
			'selection'   => $snapshot['selection'],
			'sources'     => $sources,
			'total'       => $snapshot['total'],
			'path'        => $relative,
			'size'        => $size,
			'sha256'      => $hash,
			'created'     => time(),
		);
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
		$keys = array( 'schema', 'package', 'revision', 'fingerprint', 'actor', 'session', 'selection', 'sources', 'total', 'path', 'size', 'sha256', 'created' );
		if ( array_diff( array_keys( $archive ), $keys ) || count( $archive ) !== count( $keys ) || 1 !== $archive['schema'] || ! is_int( $archive['package'] ) || 1 > $archive['package'] || ! is_int( $actor ) || get_current_user_id() !== $actor || $archive['actor'] !== $actor || ! self::vwv_hex( $archive['revision'], 32 ) || ! self::vwv_hex( $archive['fingerprint'], 64 ) || ! self::vwv_hex( $archive['session'], 64 ) || ! self::vwv_hex( $archive['sha256'], 64 ) || ! is_array( $archive['selection'] ) || ! is_array( $archive['sources'] ) || ! is_int( $archive['total'] ) || 0 > $archive['total'] || ! is_int( $archive['size'] ) || 1 > $archive['size'] || ! is_int( $archive['created'] ) || ! is_string( $archive['path'] ) || ! preg_match( '#^packages/[a-f0-9]{32}/[a-f0-9]{32}\.zip$#D', $archive['path'] ) ) {
			return self::vwv_error( 'descriptor' );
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
		if ( $sources !== $archive['sources'] || $archive['size'] > $current['total'] + 1048576 ) {
			return self::vwv_error( 'source_changed' );
		}
		$path = VWV_Vault::vwv_root() . '/' . $archive['path'];
		if ( ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || ! self::vwv_unredirected( $path, VWV_Vault::vwv_root() ) ) {
			return self::vwv_error( 'archive_path' );
		}
		$hash = self::vwv_hash( $path, $archive['size'], $deadline );
		if ( is_wp_error( $hash ) || ! hash_equals( $archive['sha256'], $hash ) ) {
			return is_wp_error( $hash ) ? $hash : self::vwv_error( 'archive_integrity' );
		}
		$inspected = self::vwv_inspect( $path, $current['sources'], $deadline );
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
	 * @return array|WP_Error
	 */
	private static function vwv_snapshot( $package, $actor, array $selection, array $limits, $deadline ) {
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
			$member = VWV_Vault::vwv_current( $entry['file'], $entry['version'], $entry['member'] );
			if ( is_wp_error( $child ) || is_wp_error( $member ) || ! is_array( $member ) || ! VWV_Vault::vwv_valid_member( $member ) || ! self::vwv_hex( $member['version'] ?? null, 24 ) || ! is_string( $member['absolute_path'] ?? null ) || ! VWV_Vault::vwv_contained( $member['absolute_path'], VWV_Vault::vwv_root() ) || ! self::vwv_unredirected( VWV_Vault::vwv_root() . '/' . $member['path'], VWV_Vault::vwv_root() ) || ( '' !== $entry['version'] && $member['version'] !== $entry['version'] ) || ( '' !== $entry['member'] && $member['id'] !== $entry['member'] ) || $member['size'] > $limits['member_bytes'] || $total > $limits['total_bytes'] - $member['size'] ) {
				return self::vwv_error( 'source' );
			}
			$identity = strtolower( wp_normalize_path( realpath( $member['absolute_path'] ) ) );
			if ( isset( $resolved[ $identity ] ) ) {
				return self::vwv_error( 'duplicate_source' );
			}
			$hash = self::vwv_hash( $member['absolute_path'], $member['size'], $deadline );
			if ( is_wp_error( $hash ) || ! hash_equals( $member['sha256'], $hash ) ) {
				return self::vwv_error( 'source_integrity' );
			}
			$resolved[ $identity ]   = true;
			$total                  += $member['size'];
			$source                  = $entry;
			$source['version']       = $member['version'];
			$source['member']        = $member['id'];
			$source['size']          = $member['size'];
			$source['sha256']        = $hash;
			$source['record']        = self::vwv_serial(
				array(
					'owner'   => $child['owner'] ?? null,
					'status'  => $child['status'] ?? null,
					'current' => $child['current'] ?? null,
					'version' => $child['versions'][ $member['version'] ] ?? null,
					'package' => $child['integration']['package'] ?? null,
				)
			);
			$source['absolute_path'] = $member['absolute_path'];
			$sources[]               = $source;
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
}
